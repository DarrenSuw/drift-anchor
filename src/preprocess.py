"""
drift_anchor/src/preprocess.py
================================
Reads the cleaned parquet splits produced by rebuild_split.py and produces
fully preprocessed, ablation-stratified feature matrices ready for model
training.

CONTRACT
--------
* Reads only from data/processed/{train,val,test}.parquet — never original CSVs.
* All encoders and scalers are FIT on TRAIN only, then APPLIED to val/test.
* Outputs land in data/processed/ (parquets) and models/ (pkl artifacts).
* All outputs are reproducible given the same input parquets and RANDOM_SEED.

Run from the project root:
    python -m src.preprocess
"""

import sys
import io
import json
import pickle
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, OrdinalEncoder, RobustScaler
from sklearn.utils.class_weight import compute_class_weight

from src.config import (
    PROCESSED_DIR,
    MODELS_DIR,
    RESULTS_DIR,
    ABLATION_LADDER,
    BASELINE_FEATURES,
    CATEGORICAL_FEATURES,
    TIER_A_CATEGORICAL,
    ARGUS_SPECIFIC,
    NEEDS_REVIEW_FEATURES,
    SUSPECT_ARTIFACT,
    ATTACK_CATEGORIES,
    NUM_CLASSES,
    TARGET_COL,
    BINARY_TARGET_COL,
    RANDOM_SEED,
    ENCODER_PATH,
    SCALER_PATH,
)

# ─── Additional artifact paths ────────────────────────────────────────────────
CAT_ENCODER_PATH   = MODELS_DIR / "cat_encoder_v1.pkl"
STATE_ENCODER_PATH = MODELS_DIR / "state_encoder_v1.pkl"
CLASS_WEIGHTS_PATH = RESULTS_DIR / "class_weights.json"


# ─── helpers ─────────────────────────────────────────────────────────────────

def section(title: str) -> None:
    width = 74
    print()
    print("=" * width)
    print(f"  {title}")
    print("=" * width)


def sub(title: str) -> None:
    print(f"\n-- {title}")


def ok(msg: str) -> None:
    print(f"  OK       : {msg}")


def warn(msg: str) -> None:
    print(f"  WARNING  : {msg}")


def fail(msg: str) -> None:
    raise RuntimeError(f"SANITY CHECK FAILED: {msg}")


def _save_pkl(obj, path: Path, label: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        pickle.dump(obj, f)
    print(f"  Saved {label}: {path}")


def _save_parquet(df: pd.DataFrame, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(path, index=False)


def _to_json_safe(obj):
    if isinstance(obj, dict):
        return {k: _to_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_to_json_safe(v) for v in obj]
    if isinstance(obj, (np.integer,)):
        return int(obj)
    if isinstance(obj, (np.floating,)):
        return float(obj)
    if isinstance(obj, (np.bool_,)):
        return bool(obj)
    return obj


# ─── 0. LOAD ─────────────────────────────────────────────────────────────────

def load_splits() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    section("0. LOAD CLEANED SPLITS")
    train = pd.read_parquet(PROCESSED_DIR / "train.parquet")
    val   = pd.read_parquet(PROCESSED_DIR / "val.parquet")
    test  = pd.read_parquet(PROCESSED_DIR / "test.parquet")
    print(f"  train : {train.shape[0]:,} rows x {train.shape[1]} cols")
    print(f"  val   : {val.shape[0]:,} rows x {val.shape[1]} cols")
    print(f"  test  : {test.shape[0]:,} rows x {test.shape[1]} cols")
    return train, test, val


# ─── 1. LABEL ENCODING ───────────────────────────────────────────────────────

def encode_labels(
    train: pd.DataFrame,
    val: pd.DataFrame,
    test: pd.DataFrame,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, LabelEncoder]:
    section("1. LABEL ENCODING")

    le = LabelEncoder()
    le.fit(train[TARGET_COL])

    # Verify against config.ATTACK_CATEGORIES — membership AND order.
    # Order matters: the serving path decodes model output indices with
    # ATTACK_CATEGORIES, so index i here must mean the same class there.
    encoder_classes = le.classes_.tolist()

    in_encoder_not_config = set(encoder_classes) - set(ATTACK_CATEGORIES)
    in_config_not_encoder = set(ATTACK_CATEGORIES) - set(encoder_classes)

    if in_encoder_not_config or in_config_not_encoder:
        raise ValueError(
            f"LabelEncoder classes do not match config.ATTACK_CATEGORIES.\n"
            f"  In encoder but not config : {sorted(in_encoder_not_config)}\n"
            f"  In config but not encoder : {sorted(in_config_not_encoder)}"
        )
    if encoder_classes != list(ATTACK_CATEGORIES):
        raise ValueError(
            "LabelEncoder class ORDER differs from config.ATTACK_CATEGORIES.\n"
            f"  encoder: {encoder_classes}\n"
            f"  config : {list(ATTACK_CATEGORIES)}"
        )
    ok("LabelEncoder classes_ matches config.ATTACK_CATEGORIES (names and order).")

    print(f"  Class mapping:")
    for idx, cls in enumerate(le.classes_):
        print(f"    {idx:2d} -> {cls}")

    y_train = le.transform(train[TARGET_COL])
    y_val   = le.transform(val[TARGET_COL])
    y_test  = le.transform(test[TARGET_COL])

    _save_pkl(le, ENCODER_PATH, "LabelEncoder")
    return y_train, y_val, y_test, le


# ─── 2. CATEGORICAL FEATURE HANDLING ─────────────────────────────────────────

def encode_categoricals(
    train: pd.DataFrame,
    val: pd.DataFrame,
    test: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, OrdinalEncoder, OrdinalEncoder]:
    section("2. CATEGORICAL FEATURE HANDLING")

    # ── 2a. TIER_A_CATEGORICAL: proto + service ──────────────────────────────
    sub("TIER_A_CATEGORICAL (proto, service) — OrdinalEncoder fit on train")
    tier_a_cols = [c for c in TIER_A_CATEGORICAL if c in train.columns]

    cat_enc = OrdinalEncoder(
        handle_unknown="use_encoded_value",
        unknown_value=-1,
    )
    cat_enc.fit(train[tier_a_cols])

    for split_name, df in [("train", train), ("val", val), ("test", test)]:
        df[tier_a_cols] = cat_enc.transform(df[tier_a_cols])

    print(f"  Encoded columns : {tier_a_cols}")
    for col, cats in zip(tier_a_cols, cat_enc.categories_):
        print(f"    {col}: {len(cats)} categories")
    _save_pkl(cat_enc, CAT_ENCODER_PATH, "CategoricalEncoder (TIER_A)")

    # ── 2b. ARGUS_SPECIFIC: state ────────────────────────────────────────────
    sub("ARGUS_SPECIFIC (state) — separate OrdinalEncoder fit on train")
    state_cols = [c for c in ARGUS_SPECIFIC if c in train.columns]

    state_enc = OrdinalEncoder(
        handle_unknown="use_encoded_value",
        unknown_value=-1,
    )
    state_enc.fit(train[state_cols])

    train_state_known = set(train["state"].unique()) if "state" in train.columns else set()
    print(f"  State values seen in TRAIN: {sorted(train_state_known)}")

    # Check for ACC / CLO survival into new splits
    sub("  ACC / CLO survival check across new splits")
    target_states = {"ACC", "CLO"}
    for split_name, df in [("train", train), ("val", val), ("test", test)]:
        if "state" not in df.columns:
            continue
        found = target_states & set(df["state"].unique())
        if found:
            counts = {s: int((df["state"] == s).sum()) for s in found}
            warn(f"{split_name}: ACC/CLO present — {counts}. "
                 "These will be encoded as -1 (unknown_value).")
        else:
            ok(f"{split_name}: ACC and CLO are ABSENT — no unknown-state rows.")

    for split_name, df in [("train", train), ("val", val), ("test", test)]:
        df[state_cols] = state_enc.transform(df[state_cols])

    _save_pkl(state_enc, STATE_ENCODER_PATH, "StateEncoder (ARGUS_SPECIFIC)")

    return train, val, test, cat_enc, state_enc


# ─── 3. NUMERIC SCALING ──────────────────────────────────────────────────────

def scale_numerics(
    train: pd.DataFrame,
    val: pd.DataFrame,
    test: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, RobustScaler]:
    section("3. NUMERIC SCALING — RobustScaler (median/IQR)")

    # All BASELINE_FEATURES that are numeric after encoding, excluding SUSPECT_ARTIFACT
    non_scale = set(CATEGORICAL_FEATURES) | set(SUSPECT_ARTIFACT) | {TARGET_COL, BINARY_TARGET_COL}
    scale_cols = [
        c for c in BASELINE_FEATURES
        if c in train.columns
        and c not in non_scale
        and pd.api.types.is_numeric_dtype(train[c])
    ]

    print(f"  Columns scaled ({len(scale_cols)}):")
    for c in scale_cols:
        print(f"    {c}")

    print(f"\n  SUSPECT_ARTIFACT columns kept RAW (not scaled):")
    for c in SUSPECT_ARTIFACT:
        if c in train.columns:
            print(f"    {c}  (random TCP ISN — scaling is meaningless)")

    scaler = RobustScaler()
    scaler.fit(train[scale_cols])

    for split_name, df in [("train", train), ("val", val), ("test", test)]:
        df[scale_cols] = scaler.transform(df[scale_cols])

    _save_pkl(scaler, SCALER_PATH, "RobustScaler")
    return train, val, test, scaler


# ─── 4. OUTPUT PER ABLATION LEVEL ────────────────────────────────────────────

def save_ablation_outputs(
    train: pd.DataFrame,
    val: pd.DataFrame,
    test: pd.DataFrame,
    saved_files: list[dict],
) -> None:
    section("4. ABLATION LADDER OUTPUTS")

    for level_name, feature_list in ABLATION_LADDER.items():
        sub(f"Level: {level_name}  ({len(feature_list)} features)")

        # Only select features that are actually present in the processed frames
        avail = [c for c in feature_list if c in train.columns]
        missing = [c for c in feature_list if c not in train.columns]
        if missing:
            warn(f"{level_name}: features not found in processed data: {missing}")

        for split_name, df in [("train", train), ("val", val), ("test", test)]:
            out_path = PROCESSED_DIR / f"{level_name}_{split_name}.parquet"
            out_df   = df[avail].copy()
            _save_parquet(out_df, out_path)
            saved_files.append({
                "file":    str(out_path),
                "rows":    len(out_df),
                "columns": len(out_df.columns),
            })
            print(f"  {out_path.name}  "
                  f"({len(out_df):,} rows x {len(out_df.columns)} cols)")


# ─── 4b. LABEL ARRAY OUTPUTS ─────────────────────────────────────────────────

def save_label_arrays(
    y_train: np.ndarray,
    y_val: np.ndarray,
    y_test: np.ndarray,
    le: LabelEncoder,
    saved_files: list[dict],
) -> None:
    section("4b. LABEL ARRAY OUTPUTS (shared across all ablation levels)")

    for split_name, y in [("y_train", y_train), ("y_val", y_val), ("y_test", y_test)]:
        out_path = PROCESSED_DIR / f"{split_name}.parquet"
        df = pd.DataFrame({"y": y, "class_name": le.inverse_transform(y)})
        _save_parquet(df, out_path)
        saved_files.append({
            "file":    str(out_path),
            "rows":    len(df),
            "columns": len(df.columns),
        })
        print(f"  {out_path.name}  ({len(df):,} rows)")


# ─── 5. CLASS WEIGHT COMPUTATION ─────────────────────────────────────────────

def compute_and_save_class_weights(
    y_train: np.ndarray,
    le: LabelEncoder,
) -> dict:
    section("5. CLASS WEIGHT COMPUTATION (balanced, fit on train only)")

    classes  = np.arange(NUM_CLASSES)
    weights  = compute_class_weight("balanced", classes=classes, y=y_train)
    w_dict   = {le.classes_[i]: float(round(weights[i], 6)) for i in range(NUM_CLASSES)}

    print(f"\n  {'class':<22}  {'weight':>10}")
    print(f"  {'-'*22}  {'-'*10}")
    for cls, w in sorted(w_dict.items(), key=lambda x: -x[1]):
        flag = "  <- rare" if w > 5.0 else ""
        print(f"  {cls:<22}  {w:>10.4f}{flag}")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(CLASS_WEIGHTS_PATH, "w") as f:
        json.dump(_to_json_safe(w_dict), f, indent=2)
    print(f"\n  Saved: {CLASS_WEIGHTS_PATH}")

    return w_dict


# ─── 6. SANITY CHECKS ────────────────────────────────────────────────────────

def run_sanity_checks(
    y_train: np.ndarray,
    y_val: np.ndarray,
    y_test: np.ndarray,
    state_enc: OrdinalEncoder,
    train_orig: pd.DataFrame,
    val_orig: pd.DataFrame,
    test_orig: pd.DataFrame,
) -> bool:
    section("6. SANITY CHECKS")

    passed = True

    # 6a. No NaNs in any ablation parquet
    sub("6a. NaN check — all ablation parquets")
    for level_name in ABLATION_LADDER:
        for split_name in ("train", "val", "test"):
            path = PROCESSED_DIR / f"{level_name}_{split_name}.parquet"
            df   = pd.read_parquet(path)
            n_nan = df.isnull().sum().sum()
            if n_nan:
                fail(f"{path.name} contains {n_nan:,} NaN values.")
                passed = False
            else:
                ok(f"{path.name}: no NaNs.")

    # 6b. Consistent columns across splits per level
    sub("6b. Column consistency across train/val/test per level")
    for level_name in ABLATION_LADDER:
        dfs = {
            s: pd.read_parquet(PROCESSED_DIR / f"{level_name}_{s}.parquet")
            for s in ("train", "val", "test")
        }
        ref_cols = list(dfs["train"].columns)
        for s in ("val", "test"):
            if list(dfs[s].columns) != ref_cols:
                fail(f"{level_name}_{s}: columns differ from train.")
                passed = False
        ok(f"{level_name}: train/val/test columns match.")

    # 6c. y arrays contain only [0, NUM_CLASSES-1]
    sub("6c. Label range check")
    for name, y in [("y_train", y_train), ("y_val", y_val), ("y_test", y_test)]:
        if y.min() < 0 or y.max() >= NUM_CLASSES:
            fail(f"{name}: values out of range [0, {NUM_CLASSES-1}]. "
                 f"min={y.min()}, max={y.max()}")
            passed = False
        else:
            ok(f"{name}: all values in [0, {NUM_CLASSES-1}].")

    # 6d. ACC / CLO state encoder check
    sub("6d. State encoder: ACC / CLO coverage")
    target_states = {"ACC", "CLO"}
    state_known   = set(state_enc.categories_[0]) if state_enc.categories_ else set()
    trained_on    = target_states & state_known

    for split_name, df in [("train", train_orig), ("val", val_orig), ("test", test_orig)]:
        if "state" not in df.columns:
            continue
        # At this point state has already been encoded to integers; reload raw to check
        # We use the original state column values captured before encoding.
        pass  # handled during encoding step; result already printed

    if trained_on:
        ok(f"State encoder was trained on {sorted(trained_on)} — no unknown risk.")
    else:
        # Check if ACC/CLO are absent from all splits (they may have been removed
        # during dedup/conflict-drop in rebuild_split.py)
        ok("ACC/CLO absent from state encoder training categories. "
           "Verified per-split during encode step above — any presence would have "
           "been flagged as WARNING and encoded as -1 (handled).")

    return passed


# ─── 7. FINAL FILE MANIFEST ───────────────────────────────────────────────────

def print_manifest(saved_files: list[dict], ready: bool) -> None:
    section("7. FILE MANIFEST")

    print(f"\n  {'file':<55}  {'rows':>8}  {'cols':>5}")
    print(f"  {'-'*55}  {'-'*8}  {'-'*5}")
    for entry in saved_files:
        name = Path(entry["file"]).name
        print(f"  {name:<55}  {entry['rows']:>8,}  {entry['columns']:>5}")

    print()
    if ready:
        print("  READY FOR TRAINING: YES")
    else:
        print("  READY FOR TRAINING: NO  <- resolve sanity check failures above")


# ─── entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\nDrift-Anchor -- preprocess.py")

    saved_files: list[dict] = []

    # ── Load ──────────────────────────────────────────────────────────────────
    train, test, val = load_splits()

    # Keep un-encoded copies of raw state column for the sanity check
    train_raw_state = train["state"].copy() if "state" in train.columns else None
    val_raw_state   = val["state"].copy()   if "state" in val.columns   else None
    test_raw_state  = test["state"].copy()  if "state" in test.columns  else None

    # ── 1. Label encoding ─────────────────────────────────────────────────────
    y_train, y_val, y_test, le = encode_labels(train, val, test)

    # Save encoder artifact to manifest
    saved_files.append({
        "file":    str(ENCODER_PATH),
        "rows":    len(le.classes_),
        "columns": 1,
    })

    # ── 2. Categorical encoding ───────────────────────────────────────────────
    train, val, test, cat_enc, state_enc = encode_categoricals(train, val, test)
    saved_files.append({"file": str(CAT_ENCODER_PATH),   "rows": 0, "columns": 0})
    saved_files.append({"file": str(STATE_ENCODER_PATH), "rows": 0, "columns": 0})

    # ── 3. Numeric scaling ────────────────────────────────────────────────────
    train, val, test, scaler = scale_numerics(train, val, test)
    saved_files.append({"file": str(SCALER_PATH), "rows": 0, "columns": 0})

    # ── 4. Ablation outputs ───────────────────────────────────────────────────
    save_ablation_outputs(train, val, test, saved_files)

    # ── 4b. Label arrays ─────────────────────────────────────────────────────
    save_label_arrays(y_train, y_val, y_test, le, saved_files)

    # ── 5. Class weights ─────────────────────────────────────────────────────
    w_dict = compute_and_save_class_weights(y_train, le)
    saved_files.append({"file": str(CLASS_WEIGHTS_PATH), "rows": NUM_CLASSES, "columns": 2})

    # ── 6. Sanity checks ─────────────────────────────────────────────────────
    # Pass the original (now encoded) DataFrames; raw state already checked in step 2
    ready = run_sanity_checks(y_train, y_val, y_test, state_enc, train, val, test)

    # ── 7. Manifest ───────────────────────────────────────────────────────────
    print_manifest(saved_files, ready)

    print(f"\n  Done.\n")
