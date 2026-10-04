"""
drift_anchor/src/rebuild_split.py
==================================
Reads the original UNSW-NB15 CSVs, resolves duplicates and label conflicts,
and writes a clean stratified 70 / 15 / 15 split to data/processed/.

SAFETY CONTRACT
---------------
* The original CSVs (TRAIN_CSV, TEST_CSV) are never modified or overwritten.
* All outputs land exclusively in data/processed/.
* This script is idempotent: re-running it regenerates outputs from scratch.

Run from the project root:
    python -m src.rebuild_split
"""

import sys
import json
import io
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from src.config import (
    TRAIN_CSV,
    TEST_CSV,
    RESULTS_DIR,
    PROCESSED_DIR,
    RANDOM_SEED,
    TARGET_COL,
    BINARY_TARGET_COL,
    BASELINE_FEATURES,
)

AUDIT_JSON   = RESULTS_DIR / "audit_v2.json"
REPORT_OUT   = RESULTS_DIR / "rebuild_split_report.json"
OUT_TRAIN    = PROCESSED_DIR / "train.parquet"
OUT_VAL      = PROCESSED_DIR / "val.parquet"
OUT_TEST     = PROCESSED_DIR / "test.parquet"

# Columns that are never used as feature-identity keys
NON_FEATURE_COLS = {"id", BINARY_TARGET_COL, TARGET_COL, "_orig_split"}


# ─── helpers ────────────────────────────────────────────────────────────────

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


def block(msg: str) -> None:
    print(f"  BLOCKING : {msg}")


def _feature_cols(df: pd.DataFrame) -> list[str]:
    """All columns present in df that are not id/label/attack_cat/_orig_split."""
    return [c for c in df.columns if c not in NON_FEATURE_COLS]


def _leakage_counts(
    left: pd.DataFrame,
    right: pd.DataFrame,
    name_left: str,
    name_right: str,
) -> dict:
    """
    Report leakage between two DataFrames on all shared feature columns
    (excludes id, label, attack_cat, _orig_split).

    Returns a dict with:
        pair_count          – total matched (left, right) row pairs
        distinct_left_idx   – distinct left-row positions with >= 1 match
        distinct_right_idx  – distinct right-row positions with >= 1 match
    """
    cols = [c for c in left.columns if c in right.columns and c not in NON_FEATURE_COLS]
    merged = pd.merge(
        left[cols].reset_index().rename(columns={"index": "_li"}),
        right[cols].reset_index().rename(columns={"index": "_ri"}),
        on=cols,
    )
    pair_count        = len(merged)
    distinct_left     = merged["_li"].nunique()
    distinct_right    = merged["_ri"].nunique()

    print(f"\n  {name_left} vs {name_right}:")
    print(f"    matched (row-pair) count              : {pair_count:,}")
    print(f"    distinct {name_left} rows with >= 1 match : {distinct_left:,}")
    print(f"    distinct {name_right} rows with >= 1 match : {distinct_right:,}")

    return {
        "left":  name_left,
        "right": name_right,
        "pair_count": pair_count,
        "distinct_left_rows":  distinct_left,
        "distinct_right_rows": distinct_right,
    }


def _class_distribution(df: pd.DataFrame, label: str) -> pd.DataFrame:
    counts = df[TARGET_COL].value_counts()
    pcts   = (counts / len(df) * 100).round(3)
    tbl    = pd.DataFrame({"count": counts, "pct_%": pcts})
    print(f"\n  {label}  (total {len(df):,} rows)")
    print(tbl.to_string())
    return tbl


# ─── 1. LOAD ────────────────────────────────────────────────────────────────

def step_load() -> pd.DataFrame:
    section("1. LOAD — original CSVs (read-only)")
    print(f"  train : {TRAIN_CSV}")
    print(f"  test  : {TEST_CSV}")

    train = pd.read_csv(TRAIN_CSV)
    test  = pd.read_csv(TEST_CSV)

    # Normalise attack_cat whitespace
    for df in (train, test):
        df[TARGET_COL] = df[TARGET_COL].str.strip()

    print(f"  train shape : {train.shape[0]:,} x {train.shape[1]}")
    print(f"  test  shape : {test.shape[0]:,} x {test.shape[1]}")

    # Tag origin (temporary column, not saved)
    train["_orig_split"] = "train"
    test["_orig_split"]  = "test"

    # Drop id before concatenation — row index is meaningless across files
    train = train.drop(columns=["id"], errors="ignore")
    test  = test.drop(columns=["id"],  errors="ignore")

    combined = pd.concat([train, test], ignore_index=True)
    print(f"\n  combined (pre-dedup) : {len(combined):,} rows")
    return combined


# ─── 2. LEAKAGE MATH VERIFICATION ───────────────────────────────────────────

def step_verify_leakage(report: dict) -> None:
    section("2. LEAKAGE MATH VERIFICATION — original train vs test files")

    # Reload originals fresh (untouched)
    train_raw = pd.read_csv(TRAIN_CSV)
    test_raw  = pd.read_csv(TEST_CSV)
    for df in (train_raw, test_raw):
        df[TARGET_COL] = df[TARGET_COL].str.strip()
    train_raw = train_raw.drop(columns=["id"], errors="ignore")
    test_raw  = test_raw.drop(columns=["id"],  errors="ignore")

    sub("Leakage on original files (all columns except id/label/attack_cat)")
    result = _leakage_counts(train_raw, test_raw, "train", "test")

    # Cross-check against audit_v2.json if available
    if AUDIT_JSON.exists():
        with open(AUDIT_JSON) as f:
            audit = json.load(f)
        prev = audit.get("leakage", {}).get("count", "N/A")
        print(f"\n  Previously reported in audit_v2.json : {prev}")
        if prev != "N/A":
            interp = (
                "pair_count matches — the 133,392 figure is the total matched "
                "row-PAIR count (inflated by duplicate rows in train/test)"
                if result["pair_count"] == prev
                else f"pair_count ({result['pair_count']:,}) differs from audit "
                     f"figure ({prev}) — check match_cols logic"
            )
            print(f"  Interpretation : {interp}")
    else:
        print("  audit_v2.json not found — skipping cross-check.")

    report["original_leakage"] = result


# ─── 3. CONCATENATE ─────────────────────────────────────────────────────────
# (done inside step_load — step_combine just records the count)

def record_combined(df: pd.DataFrame, report: dict) -> None:
    report["combined_rows_raw"] = len(df)


# ─── 4. EXACT DEDUPLICATION ─────────────────────────────────────────────────

def step_dedup(df: pd.DataFrame, report: dict) -> pd.DataFrame:
    section("4. EXACT DEDUPLICATION (all columns except _orig_split)")

    dedup_cols = [c for c in df.columns if c != "_orig_split"]
    before     = len(df)
    df_dedup   = df.drop_duplicates(subset=dedup_cols).reset_index(drop=True)
    dropped    = before - len(df_dedup)

    print(f"  Rows before dedup : {before:,}")
    print(f"  Rows dropped      : {dropped:,}")
    print(f"  Rows after dedup  : {len(df_dedup):,}")

    report["dedup"] = {"before": before, "dropped": dropped, "after": len(df_dedup)}
    return df_dedup


# ─── 5. CONFLICT RESOLUTION ─────────────────────────────────────────────────

def step_resolve_conflicts(df: pd.DataFrame, report: dict) -> pd.DataFrame:
    section("5. LABEL CONFLICT RESOLUTION")
    print("  Strategy: drop ALL rows in any feature-identical group that has")
    print("            conflicting attack_cat values (no majority vote).")

    feat_cols  = _feature_cols(df)
    # Only use BASELINE_FEATURES that are actually present
    key_cols   = [c for c in BASELINE_FEATURES if c in feat_cols]

    sub("Identifying conflicting groups")
    nunique_cat = df.groupby(key_cols, sort=False)[TARGET_COL].transform("nunique")
    conflict_mask = nunique_cat > 1

    n_conflicting_rows   = conflict_mask.sum()
    n_conflicting_groups = int((df[conflict_mask].groupby(key_cols).ngroups))

    print(f"  Conflicting groups (same features, different attack_cat) : {n_conflicting_groups:,}")
    print(f"  Conflicting rows to drop                                 : {n_conflicting_rows:,}")

    # Breakdown by attack_cat
    if n_conflicting_rows:
        sub("Conflicting rows by attack_cat")
        by_cat = df[conflict_mask][TARGET_COL].value_counts()
        print(by_cat.to_string())
    else:
        ok("No conflicting groups found.")
        by_cat = pd.Series(dtype=int)

    df_clean = df[~conflict_mask].reset_index(drop=True)
    print(f"\n  Rows after conflict drop : {len(df_clean):,}")

    report["conflict_drop"] = {
        "conflicting_groups": n_conflicting_groups,
        "conflicting_rows":   int(n_conflicting_rows),
        "by_attack_cat":      by_cat.to_dict(),
        "rows_after":         len(df_clean),
    }
    return df_clean


# ─── 6. CLEAN CLASS DISTRIBUTION ────────────────────────────────────────────

def step_clean_distribution(df: pd.DataFrame, report: dict) -> None:
    section("6. CLASS DISTRIBUTION — cleaned full dataset")

    tbl = _class_distribution(df, "Full cleaned dataset")

    flags = []
    for cls, row in tbl.iterrows():
        if row["count"] < 100:
            msg = f"class '{cls}' has only {int(row['count'])} samples — consider oversampling"
            warn(msg); flags.append(msg)

    report["clean_distribution"] = {
        cls: {"count": int(r["count"]), "pct_%": float(r["pct_%"])}
        for cls, r in tbl.iterrows()
    }
    report["clean_distribution_warnings"] = flags


# ─── 7. STRATIFIED SPLIT & SAVE ─────────────────────────────────────────────

def step_split_and_save(df: pd.DataFrame, report: dict) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    section("7. STRATIFIED SPLIT  70 / 15 / 15  (random_state=RANDOM_SEED)")

    # Drop the temporary tagging column before saving
    df_out = df.drop(columns=["_orig_split"], errors="ignore")

    # 70 / 30 first
    train_df, tmp_df = train_test_split(
        df_out,
        test_size=0.30,
        stratify=df_out[TARGET_COL],
        random_state=RANDOM_SEED,
    )

    # 15 / 15 from the 30%
    val_df, test_df = train_test_split(
        tmp_df,
        test_size=0.50,
        stratify=tmp_df[TARGET_COL],
        random_state=RANDOM_SEED,
    )

    train_df = train_df.reset_index(drop=True)
    val_df   = val_df.reset_index(drop=True)
    test_df  = test_df.reset_index(drop=True)

    print(f"\n  train : {len(train_df):,} rows  ({len(train_df)/len(df_out)*100:.1f}%)")
    print(f"  val   : {len(val_df):,} rows  ({len(val_df)/len(df_out)*100:.1f}%)")
    print(f"  test  : {len(test_df):,} rows  ({len(test_df)/len(df_out)*100:.1f}%)")

    sub("Per-split class distributions")
    _class_distribution(train_df, "train")
    _class_distribution(val_df,   "val  ")
    _class_distribution(test_df,  "test ")

    sub("Saving parquet files")
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    train_df.to_parquet(OUT_TRAIN, index=False)
    val_df.to_parquet(OUT_VAL,     index=False)
    test_df.to_parquet(OUT_TEST,   index=False)
    print(f"  Saved: {OUT_TRAIN}")
    print(f"  Saved: {OUT_VAL}")
    print(f"  Saved: {OUT_TEST}")

    def split_dist(sdf: pd.DataFrame) -> dict:
        counts = sdf[TARGET_COL].value_counts()
        return {
            cls: {"count": int(cnt), "pct_%": round(cnt / len(sdf) * 100, 3)}
            for cls, cnt in counts.items()
        }

    report["splits"] = {
        "train": {"rows": len(train_df), "distribution": split_dist(train_df)},
        "val":   {"rows": len(val_df),   "distribution": split_dist(val_df)},
        "test":  {"rows": len(test_df),  "distribution": split_dist(test_df)},
    }

    return train_df, val_df, test_df


# ─── 8. POST-SPLIT LEAKAGE CHECK ────────────────────────────────────────────

def step_post_split_leakage(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    report: dict,
) -> bool:
    section("8. POST-SPLIT LEAKAGE CHECK — pairwise on new splits")

    pairs = [
        (train_df, val_df,   "train", "val"),
        (train_df, test_df,  "train", "test"),
        (val_df,   test_df,  "val",   "test"),
    ]

    results   = []
    is_clean  = True

    for left, right, ln, rn in pairs:
        res = _leakage_counts(left, right, ln, rn)
        results.append(res)
        if res["pair_count"] > 0:
            is_clean = False
            block(
                f"{ln} vs {rn}: {res['pair_count']:,} matched pairs found. "
                "This indicates near-duplicate flows that survived dedup "
                "(e.g., same flow captured with different labels). "
                "The model may learn to recognise specific flows rather than "
                "general attack patterns."
            )
        else:
            ok(f"{ln} vs {rn}: zero leakage.")

    report["post_split_leakage"] = results
    return is_clean


# ─── 9. FINAL SUMMARY ───────────────────────────────────────────────────────

def step_summary(df_combined: pd.DataFrame, report: dict, leakage_clean: bool) -> None:
    section("9. FINAL SUMMARY")

    raw_rows     = report["combined_rows_raw"]
    after_dedup  = report["dedup"]["after"]
    after_conf   = report["conflict_drop"]["rows_after"]

    print(f"\n  Original combined rows      : {raw_rows:,}")
    print(f"  After exact dedup           : {after_dedup:,}  "
          f"(-{raw_rows - after_dedup:,})")
    print(f"  After conflict drop         : {after_conf:,}  "
          f"(-{after_dedup - after_conf:,})")

    for split_name, info in report["splits"].items():
        print(f"  {split_name:<6} rows               : {info['rows']:,}")

    ready = leakage_clean
    report["ready_for_preprocessing"] = ready
    print()
    if ready:
        print("  READY FOR PREPROCESSING: YES")
    else:
        print("  READY FOR PREPROCESSING: NO  <- resolve post-split leakage above")


# ─── JSON serialisation ──────────────────────────────────────────────────────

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


# ─── entry point ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\nDrift-Anchor -- rebuild_split.py")
    print(f"  Outputs -> {PROCESSED_DIR}")
    print(f"  Report  -> {REPORT_OUT}")

    report: dict = {}

    # Step 1: load + tag + drop id + concat
    combined = step_load()
    record_combined(combined, report)

    # Step 2: verify leakage math against original files
    step_verify_leakage(report)

    # Step 4: exact dedup
    combined = step_dedup(combined, report)

    # Step 5: label conflict resolution
    combined = step_resolve_conflicts(combined, report)

    # ── Post-conflict class distribution (200-sample threshold) ──────────────
    print()
    print("  Class distribution after dedup + conflict-drop  (n=151,239 threshold: 200)")
    print(f"  {'attack_cat':<22} {'count':>8}  {'%':>7}  note")
    print(f"  {'-'*22}  {'-'*8}  {'-'*7}  ----")
    total_clean = len(combined)
    for cls, grp in combined.groupby(TARGET_COL, sort=False):
        cnt = len(grp)
        pct = cnt / total_clean * 100
        note = "WARNING: low sample count" if cnt < 200 else ""
        print(f"  {cls:<22}  {cnt:>8,}  {pct:>6.3f}%  {note}")
    print()
    # ─────────────────────────────────────────────────────────────────────────

    # Step 6: class distribution of cleaned full set
    step_clean_distribution(combined, report)

    # Step 7: stratified split + save
    train_df, val_df, test_df = step_split_and_save(combined, report)

    # Step 8: post-split leakage check
    leakage_clean = step_post_split_leakage(train_df, val_df, test_df, report)

    # Step 9: summary
    step_summary(combined, report, leakage_clean)

    # Save report
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(REPORT_OUT, "w") as f:
        json.dump(_to_json_safe(report), f, indent=2)
    print(f"\n  Report saved -> {REPORT_OUT}\n")
