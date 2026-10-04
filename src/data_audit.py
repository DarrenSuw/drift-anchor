"""
drift_anchor/src/data_audit.py  (v2)
=====================================
Read-only integrity audit of the UNSW-NB15 training and testing CSVs.
Prints findings to stdout and saves a machine-readable record to
results/audit_v2.json so downstream scripts can gate on it.

Run from the project root:
    python -m src.data_audit
"""

import sys
import json
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

# Ensure stdout can handle non-ASCII characters on Windows
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import numpy as np
import pandas as pd

from src.config import (
    TRAIN_CSV,
    TEST_CSV,
    RESULTS_DIR,
    BASELINE_FEATURES,
    CATEGORICAL_FEATURES,
    TIER_A_CATEGORICAL,
    ARGUS_SPECIFIC,
    CT_FEATURES,
    SUSPECT_ARTIFACT,
    NEEDS_REVIEW_FEATURES,
    DROP_ALWAYS,
    ATTACK_CATEGORIES,
    TARGET_COL,
    BINARY_TARGET_COL,
    validate_config,
)

AUDIT_OUT = RESULTS_DIR / "audit_v2.json"

# ─── pretty-print helpers ────────────────────────────────────────────────────

def section(title: str) -> None:
    width = 74
    print()
    print("=" * width)
    print(f"  {title}")
    print("=" * width)


def sub(title: str) -> None:
    print(f"\n-- {title}")


def warn(msg: str) -> None:
    print(f"  WARNING  : {msg}")


def block(msg: str) -> None:
    print(f"  BLOCKING : {msg}")


def ok(msg: str) -> None:
    print(f"  OK       : {msg}")


def check(cond: bool, ok_msg: str, fail_msg: str, is_blocking: bool = False) -> str | None:
    """Print ok/warn/block based on condition; return fail_msg if condition is False."""
    if cond:
        ok(ok_msg)
        return None
    else:
        if is_blocking:
            block(fail_msg)
        else:
            warn(fail_msg)
        return fail_msg


# ─── 1. LOAD ────────────────────────────────────────────────────────────────

def step_load() -> tuple[pd.DataFrame, pd.DataFrame]:
    section("1. LOAD")
    print(f"  train : {TRAIN_CSV}")
    print(f"  test  : {TEST_CSV}")

    train = pd.read_csv(TRAIN_CSV)
    test  = pd.read_csv(TEST_CSV)

    # Strip whitespace from attack_cat — common CSV artifact
    for df in (train, test):
        if TARGET_COL in df.columns:
            df[TARGET_COL] = df[TARGET_COL].str.strip()

    print(f"\n  train shape : {train.shape[0]:,} rows × {train.shape[1]} cols")
    print(f"  test  shape : {test.shape[0]:,} rows × {test.shape[1]} cols")
    print()
    print(train.head(3).to_string())
    return train, test


# ─── 2. SCHEMA & LABEL VALIDATION ───────────────────────────────────────────

def step_schema(train: pd.DataFrame, test: pd.DataFrame, report: dict) -> None:
    section("2. SCHEMA & LABEL VALIDATION")

    blocking: list[str] = []

    # 2a. validate_config gate
    sub("validate_config — BASELINE_FEATURES present in train CSV")
    try:
        validate_config(list(train.columns))
        ok("All BASELINE_FEATURES found in train CSV.")
    except ValueError as exc:
        block(str(exc))
        blocking.append(str(exc))

    sub("validate_config — BASELINE_FEATURES present in test CSV")
    try:
        validate_config(list(test.columns))
        ok("All BASELINE_FEATURES found in test CSV.")
    except ValueError as exc:
        block(str(exc))
        blocking.append(str(exc))

    # 2b. attack_cat value set
    sub("attack_cat unique values vs ATTACK_CATEGORIES")
    expected = set(ATTACK_CATEGORIES)
    train_cats = set(train[TARGET_COL].dropna().unique())
    test_cats  = set(test[TARGET_COL].dropna().unique())

    in_data_not_config = train_cats - expected
    in_config_not_data = expected - train_cats

    if in_data_not_config:
        msg = f"attack_cat values in train CSV but NOT in config: {sorted(in_data_not_config)}"
        block(msg); blocking.append(msg)
    else:
        ok("No extra attack_cat values in train (all accounted for by config).")

    if in_config_not_data:
        msg = f"ATTACK_CATEGORIES missing from train CSV: {sorted(in_config_not_data)}"
        warn(msg)
    else:
        ok("All ATTACK_CATEGORIES appear at least once in train.")

    test_extras = test_cats - expected
    if test_extras:
        msg = f"attack_cat values in test CSV but NOT in config: {sorted(test_extras)}"
        block(msg); blocking.append(msg)
    else:
        ok("No extra attack_cat values in test.")

    # 2c. label consistency: label==0 iff attack_cat=="Normal"
    sub("label consistency: label==0 ↔ attack_cat=='Normal'")
    for name, df in [("train", train), ("test", test)]:
        normal_not_zero = ((df[TARGET_COL] == "Normal") & (df[BINARY_TARGET_COL] != 0)).sum()
        zero_not_normal = ((df[BINARY_TARGET_COL] == 0) & (df[TARGET_COL] != "Normal")).sum()
        if normal_not_zero or zero_not_normal:
            msg = (f"{name}: label/attack_cat mismatch — "
                   f"Normal≠0: {normal_not_zero:,}, 0≠Normal: {zero_not_normal:,}")
            block(msg); blocking.append(msg)
        else:
            ok(f"{name}: label==0 ↔ attack_cat=='Normal' holds for all rows.")

    report["schema"] = {
        "blocking": blocking,
        "train_cats_extra": sorted(in_data_not_config),
        "config_cats_missing_from_train": sorted(in_config_not_data),
        "test_cats_extra": sorted(test_extras),
    }
    report["_blocking"].extend(blocking)


# ─── 3. DUPLICATES & LABEL CONFLICTS ────────────────────────────────────────

def step_duplicates(
    train: pd.DataFrame,
    test: pd.DataFrame,
    report: dict,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    section("3. DUPLICATES & LABEL CONFLICTS")

    warnings: list[str] = []

    # Drop 'id' before any duplicate logic
    def drop_id(df: pd.DataFrame) -> pd.DataFrame:
        return df.drop(columns=["id"], errors="ignore")

    train_ni = drop_id(train)
    test_ni  = drop_id(test)

    # 3a. Exact duplicates (all columns+label identical)
    sub("Exact duplicate rows (all features + label)")
    train_exact = train_ni.duplicated().sum()
    test_exact  = test_ni.duplicated().sum()
    print(f"  train exact duplicates : {train_exact:,}")
    print(f"  test  exact duplicates : {test_exact:,}")
    if train_exact:
        warnings.append(f"train has {train_exact:,} exact duplicate rows")
    if test_exact:
        warnings.append(f"test has {test_exact:,} exact duplicate rows")

    # 3b. Label conflicts: same features, different attack_cat
    sub("Label conflicts: identical BASELINE_FEATURES but different attack_cat")
    feat_cols = [c for c in BASELINE_FEATURES if c in train_ni.columns]

    for name, df in [("train", train_ni), ("test", test_ni)]:
        # group by features, collect unique attack_cats per group
        grouped = (
            df[feat_cols + [TARGET_COL]]
            .groupby(feat_cols, sort=False)[TARGET_COL]
            .nunique()
        )
        conflicts = int((grouped > 1).sum())
        print(f"  {name}: {conflicts:,} feature-identical groups with conflicting attack_cat")
        if conflicts:
            msg = f"{name}: {conflicts:,} feature groups have conflicting attack_cat labels"
            warnings.append(msg)

    report["duplicates"] = {
        "train_exact": int(train_exact),
        "test_exact": int(test_exact),
        "warnings": warnings,
    }
    report["_warnings"].extend(warnings)
    return train_ni, test_ni


# ─── 4. LEAKAGE ─────────────────────────────────────────────────────────────

def step_leakage(
    train: pd.DataFrame,
    test: pd.DataFrame,
    report: dict,
) -> None:
    section("4. LEAKAGE — test rows matching train on all feature columns")

    blocking: list[str] = []

    # Match on all columns except id, label, attack_cat
    exclude = {"id", BINARY_TARGET_COL, TARGET_COL}
    match_cols = [c for c in train.columns if c not in exclude and c in test.columns]

    merged = pd.merge(
        test[match_cols + [TARGET_COL, BINARY_TARGET_COL]].assign(_side="test"),
        train[match_cols + [TARGET_COL, BINARY_TARGET_COL]].assign(_side="train"),
        on=match_cols,
        suffixes=("_test", "_train"),
    )

    n_leaked = len(merged)
    print(f"\n  Matched rows (test ∩ train on all feature cols) : {n_leaked:,}")

    if n_leaked:
        msg = f"LEAKAGE: {n_leaked:,} test rows match train rows on all feature columns"
        block(msg); blocking.append(msg)

        sub("Breakdown by attack_cat (test label)")
        cat_breakdown = merged[f"{TARGET_COL}_test"].value_counts()
        print(cat_breakdown.to_string())

        sub("Breakdown by proto")
        if "proto" in merged.columns:
            proto_breakdown = merged["proto"].value_counts()
            print(proto_breakdown.to_string())

        # Agreement on attack_cat between matched pairs
        agree = (merged[f"{TARGET_COL}_test"] == merged[f"{TARGET_COL}_train"]).sum()
        print(f"\n  Matched pairs with SAME attack_cat in both splits : {agree:,}")
        print(f"  Matched pairs with DIFFERENT attack_cat           : {n_leaked - agree:,}")

        # stcpb==0 among leaked rows
        if "stcpb" in merged.columns:
            zeros = (merged["stcpb"] == 0).sum()
            print(f"  Leaked rows where stcpb==0                        : {zeros:,}")

        report["leakage"] = {
            "count": n_leaked,
            "cat_breakdown": cat_breakdown.to_dict(),
            "same_cat_count": int(agree),
            "blocking": blocking,
        }
    else:
        ok("No leakage found — test and train are disjoint on all feature columns.")
        report["leakage"] = {"count": 0, "blocking": []}

    report["_blocking"].extend(blocking)


# ─── 5. CLASS PRIORS ────────────────────────────────────────────────────────

def step_class_priors(
    train: pd.DataFrame,
    test: pd.DataFrame,
    report: dict,
) -> None:
    section("5. CLASS PRIORS — train% vs test% per class")

    warnings: list[str] = []

    train_counts = train[TARGET_COL].value_counts()
    test_counts  = test[TARGET_COL].value_counts()

    all_classes = sorted(set(train_counts.index) | set(test_counts.index))
    rows = []
    for cls in all_classes:
        tc = int(train_counts.get(cls, 0))
        sc = int(test_counts.get(cls, 0))
        tp = round(tc / len(train) * 100, 3)
        sp = round(sc / len(test)  * 100, 3)
        rows.append({"class": cls, "train_n": tc, "train_%": tp, "test_n": sc, "test_%": sp})

    prior_df = pd.DataFrame(rows).set_index("class")
    print()
    print(prior_df.to_string())

    for r in rows:
        cls = r["class"]
        if r["train_n"] < 100:
            msg = f"class '{cls}' has only {r['train_n']} samples in TRAIN"
            warn(msg); warnings.append(msg)
        if r["test_n"] < 100:
            msg = f"class '{cls}' has only {r['test_n']} samples in TEST"
            warn(msg); warnings.append(msg)

    report["class_priors"] = rows
    report["_warnings"].extend(warnings)


# ─── 6. CATEGORICAL INSPECTION ───────────────────────────────────────────────

def step_categoricals(
    train: pd.DataFrame,
    test: pd.DataFrame,
    report: dict,
) -> None:
    section("6. CATEGORICAL FEATURE INSPECTION")

    warnings: list[str] = []
    cat_report: dict = {}

    for col in CATEGORICAL_FEATURES:
        sub(f"'{col}'")
        if col not in train.columns:
            print(f"  MISSING from train CSV — skipping.")
            continue

        train_vals = set(train[col].dropna().unique())
        test_vals  = set(test[col].dropna().unique()) if col in test.columns else set()
        unseen     = sorted(test_vals - train_vals)

        print(f"  Train unique ({len(train_vals)}): {sorted(train_vals)}")
        print(f"  Test  unique ({len(test_vals)}): {sorted(test_vals)}")

        if unseen:
            msg = f"'{col}': test-only values {unseen} — will crash ordinal encoder at inference"
            warn(msg); warnings.append(msg)
        else:
            ok(f"No unseen values in test for '{col}'.")

        # state × attack_cat crosstab
        if col == "state":
            sub("  state × attack_cat crosstab — TRAIN")
            ct_train = pd.crosstab(train[col], train[TARGET_COL])
            print(ct_train.to_string())
            sub("  state × attack_cat crosstab — TEST")
            ct_test = pd.crosstab(test[col], test[TARGET_COL])
            print(ct_test.to_string())
            cat_report["state_crosstab_train"] = ct_train.to_dict()
            cat_report["state_crosstab_test"]  = ct_test.to_dict()

        # proto: share NOT tcp/udp/icmp
        if col == "proto":
            sub("  proto — share of rows NOT tcp/udp/icmp")
            core_protos = {"tcp", "udp", "icmp"}
            for name, df in [("train", train), ("test", test)]:
                total = len(df)
                other = (df["proto"].str.lower().isin(core_protos) == False).sum()
                pct   = round(other / total * 100, 3)
                print(f"  {name}: {other:,} / {total:,} rows ({pct}%) use non-tcp/udp/icmp proto")

            sub("  proto — non-tcp/udp/icmp share per attack_cat (train)")
            by_cat = (
                train.assign(_other=~train["proto"].str.lower().isin(core_protos))
                .groupby(TARGET_COL)["_other"]
                .mean()
                .mul(100)
                .round(2)
                .sort_values(ascending=False)
            )
            print(by_cat.to_string())
            cat_report["proto_other_by_cat"] = by_cat.to_dict()

        cat_report[col] = {"unseen_in_test": unseen, "train_n_unique": len(train_vals)}

    report["categoricals"] = cat_report
    report["_warnings"].extend(warnings)


# ─── 7. NEEDS_REVIEW FEATURE PROFILES ────────────────────────────────────────

def step_needs_review(train: pd.DataFrame, report: dict) -> None:
    section("7. NEEDS_REVIEW FEATURE PROFILES (rate, is_ftp_login, is_sm_ips_ports)")

    nr_report: dict = {}
    for col in NEEDS_REVIEW_FEATURES:
        sub(f"'{col}'")
        if col not in train.columns:
            print(f"  NOT FOUND in train CSV.")
            nr_report[col] = {"found": False}
            continue

        is_binary = train[col].nunique() <= 10
        print(f"  dtype       : {train[col].dtype}")
        print(f"  n_unique    : {train[col].nunique()}")
        print(f"  null count  : {train[col].isnull().sum()}")
        print()

        if is_binary:
            vc = train[col].value_counts()
            print("  Value counts:")
            print(vc.to_string())
            print()
            print("  Value counts by attack_cat:")
            print(train.groupby(TARGET_COL)[col].value_counts().to_string())
            nr_report[col] = {"found": True, "value_counts": vc.to_dict()}
        else:
            desc = train[col].describe().round(4)
            print(desc.to_string())
            print()
            print("  describe() by attack_cat:")
            print(train.groupby(TARGET_COL)[col].describe().round(4).to_string())
            nr_report[col] = {"found": True, "describe": desc.to_dict()}

    report["needs_review"] = nr_report


# ─── 8. FEATURE STATISTICS ───────────────────────────────────────────────────

def step_feature_stats(train: pd.DataFrame, report: dict) -> bool:
    """Returns True if any zero-variance features found."""
    section("8. FEATURE STATISTICS — all numeric columns")

    numeric_cols = [c for c in train.columns if pd.api.types.is_numeric_dtype(train[c])]
    stats = train[numeric_cols].agg(["min", "max", "mean", "std"]).T.round(4)
    stats.columns = ["min", "max", "mean", "std"]
    print(stats.to_string())

    # Zero-variance
    zero_var = [c for c in numeric_cols if train[c].min() == train[c].max()]
    sub("Zero-variance features (min == max)")
    if zero_var:
        for c in zero_var:
            print(f"  FLAG : '{c}' = {train[c].min()} for all rows")
    else:
        ok("None found.")

    # Extreme ranges — exclude SUSPECT_ARTIFACT (TCP ISN) from log-transform advice
    extreme = [c for c in numeric_cols if train[c].max() > 1e9 and c not in SUSPECT_ARTIFACT]
    sub("Extreme range features (max > 1e9 — consider capping or log-transform)")
    if extreme:
        for c in extreme:
            print(f"  FLAG : '{c}'  max={train[c].max():.4e}")
    else:
        ok("None found.")

    # stcpb / dtcpb deep profile
    sub("TCP ISN columns (stcpb / dtcpb) — random sequence numbers, NOT log-transform candidates")
    for col in SUSPECT_ARTIFACT:
        if col not in train.columns:
            continue
        zero_frac = (train[col] == 0).mean()
        n_distinct = train[col].nunique()
        print(f"  {col}: {n_distinct:,} distinct values, {zero_frac:.2%} zeros overall")
        zero_by_cat = (
            train.groupby(TARGET_COL)[col]
            .apply(lambda s: (s == 0).mean())
            .round(4)
        )
        print(f"  fraction zeros by attack_cat:")
        print(zero_by_cat.to_string())

    report["feature_stats"] = {
        "zero_variance": zero_var,
        "extreme_range": extreme,
    }
    return len(zero_var) > 0


# ─── 9. SUMMARY REPORT ───────────────────────────────────────────────────────

def step_summary(report: dict) -> None:
    section("9. SUMMARY REPORT")

    blocking = report.get("_blocking", [])
    warnings = report.get("_warnings", [])

    if blocking:
        print(f"\n  BLOCKING issues ({len(blocking)}):")
        for b in blocking:
            print(f"    [X] {b}")
    else:
        print("\n  No BLOCKING issues found.")

    if warnings:
        print(f"\n  WARNINGS ({len(warnings)}):")
        for w in warnings:
            print(f"    [!] {w}")
    else:
        print("\n  No warnings.")

    print()
    ready = len(blocking) == 0
    print("  READY FOR TRAINING: YES" if ready else "  READY FOR TRAINING: NO")

    report["summary"] = {
        "blocking": blocking,
        "warnings": warnings,
        "ready_for_training": ready,
    }


# ─── JSON serialisation helper ───────────────────────────────────────────────

def _to_json_safe(obj):
    """Recursively convert numpy scalars / non-serialisable types."""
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


# ─── Entry point ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\nDrift-Anchor · UNSW-NB15 Data Audit  (v2)")
    print(f"Output will be written to: {AUDIT_OUT}")

    report: dict = {"_blocking": [], "_warnings": []}

    train_df, test_df = step_load()

    step_schema(train_df, test_df, report)

    # drop 'id' for the rest of the audit (keep originals for cross-ref)
    train_ni, test_ni = step_duplicates(train_df, test_df, report)

    # leakage uses original DFs (id already excluded inside the function)
    step_leakage(train_df, test_df, report)

    step_class_priors(train_df, test_df, report)
    step_categoricals(train_df, test_df, report)
    step_needs_review(train_df, report)
    step_feature_stats(train_df, report)

    step_summary(report)

    # ── Save JSON ──────────────────────────────────────────────────────────
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    safe_report = _to_json_safe(report)
    # strip internal keys prefixed with _
    public_report = {k: v for k, v in safe_report.items() if not k.startswith("_")}
    with open(AUDIT_OUT, "w") as f:
        json.dump(public_report, f, indent=2)

    print(f"\n  Audit saved → {AUDIT_OUT}\n")
