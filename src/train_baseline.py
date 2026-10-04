"""
drift_anchor/src/train_baseline.py
=====================================
Trains one XGBoost model per ABLATION_LADDER level and produces a full
evaluation report on the held-out test split.

CONTRACT
--------
* Reads only data/processed/{level}_{split}.parquet and y_{split}.parquet.
* Never touches the original CSVs or re-fits any encoder/scaler.
* All fitted models saved to models/; all metrics to results/.
* Idempotent: re-running overwrites outputs deterministically.

Run from the project root:
    python -m src.train_baseline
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
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    accuracy_score,
)
from xgboost import XGBClassifier

from src.config import (
    PROCESSED_DIR,
    MODELS_DIR,
    RESULTS_DIR,
    ABLATION_LADDER,
    NUM_CLASSES,
    ATTACK_CATEGORIES,
    RANDOM_SEED,
    BASELINE_MODEL_PATH,
    METRICS_PATH,
)

CLASS_WEIGHTS_PATH = RESULTS_DIR / "class_weights.json"
RNG = np.random.default_rng(RANDOM_SEED)

# ─── Run-mode constants ───────────────────────────────────────────────────────
# Set QUICK_TEST = True to train only L0_full with capped weights and report
# best_iteration / val_mlogloss — fast convergence check before a full run.
QUICK_TEST       = False

# Set COMPARE_LEVELS = True to load metrics_baseline_v1.json and print a
# side-by-side per-class F1 comparison across levels — no retraining.
COMPARE_LEVELS   = True

# Cap per-class sample weights at this value. Uncapped weights (Worms=95x,
# Backdoor=43x) prevent convergence — the gradient updates for rare classes
# are so large that val-loss descends without plateau across 10k trees.
CAPPED_WEIGHT_MAX = 10.0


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
    print(f"  OK      : {msg}")


def warn(msg: str) -> None:
    print(f"  WARNING : {msg}")


def _save_pkl(obj, path: Path, label: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        pickle.dump(obj, f)
    print(f"  Saved {label}: {path.name}")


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


# ─── 1. LOAD ─────────────────────────────────────────────────────────────────

def load_labels() -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    y_train = pd.read_parquet(PROCESSED_DIR / "y_train.parquet")["y"].to_numpy()
    y_val   = pd.read_parquet(PROCESSED_DIR / "y_val.parquet")["y"].to_numpy()
    y_test  = pd.read_parquet(PROCESSED_DIR / "y_test.parquet")["y"].to_numpy()
    return y_train, y_val, y_test


def load_class_weights() -> dict[str, float]:
    with open(CLASS_WEIGHTS_PATH) as f:
        return json.load(f)


def build_sample_weights(
    y_train: np.ndarray,
    class_weights: dict[str, float],
    le_classes: list[str],
) -> np.ndarray:
    """
    Map integer labels -> per-sample weights using class_weights, clipped to
    CAPPED_WEIGHT_MAX. Prints original vs capped weight per class.
    """
    print(f"  {'class':<22}  {'original':>10}  {'capped':>10}  {'clipped?':>8}")
    print(f"  {'-'*22}  {'-'*10}  {'-'*10}  {'-'*8}")
    capped = {}
    for cls in sorted(class_weights, key=lambda c: -class_weights[c]):
        orig = class_weights[cls]
        cap  = min(orig, CAPPED_WEIGHT_MAX)
        capped[cls] = cap
        flag = "YES" if orig > CAPPED_WEIGHT_MAX else "-"
        print(f"  {cls:<22}  {orig:>10.4f}  {cap:>10.4f}  {flag:>8}")

    weight_array = np.array([capped[le_classes[i]] for i in range(NUM_CLASSES)])
    return weight_array[y_train]


def load_level(level: str) -> tuple[np.ndarray, np.ndarray, np.ndarray, list[str]]:
    X_train = pd.read_parquet(PROCESSED_DIR / f"{level}_train.parquet")
    X_val   = pd.read_parquet(PROCESSED_DIR / f"{level}_val.parquet")
    X_test  = pd.read_parquet(PROCESSED_DIR / f"{level}_test.parquet")
    feature_names = list(X_train.columns)
    return (
        X_train.to_numpy(dtype=np.float32),
        X_val.to_numpy(dtype=np.float32),
        X_test.to_numpy(dtype=np.float32),
        feature_names,
    )


# ─── 5 (pre-flight). WEIGHT INSTABILITY GUARD ────────────────────────────────

def check_weight_instability(class_weights: dict[str, float]) -> list[str]:
    """Return list of class names with weight > 50 (checked before training)."""
    flagged = [cls for cls, w in class_weights.items() if w > 50.0]
    if flagged:
        section("WEIGHT INSTABILITY WARNING")
        for cls in flagged:
            warn(f"Class '{cls}' has weight={class_weights[cls]:.2f} (> 50). "
                 "This may destabilise training. Monitor its test F1 post-training.")
    return flagged


# ─── 2. TRAIN ────────────────────────────────────────────────────────────────

def train_level(
    level: str,
    X_train: np.ndarray,
    X_val: np.ndarray,
    y_train: np.ndarray,
    y_val: np.ndarray,
    sample_weight_train: np.ndarray,
    feature_names: list[str],
) -> XGBClassifier:
    sub(f"Training  [{level}]  ({X_train.shape[1]} features, {len(X_train):,} rows)")

    N_EST = 3000
    model = XGBClassifier(
        objective="multi:softprob",
        num_class=NUM_CLASSES,
        n_estimators=N_EST,
        learning_rate=0.05,
        max_depth=6,
        subsample=0.8,
        colsample_bytree=0.8,
        # XGBoost early-stops on the LAST metric in this list.
        # "merror" is listed first (logged only); "mlogloss" is last (drives stopping).
        eval_metric=["merror", "mlogloss"],
        early_stopping_rounds=50,
        random_state=RANDOM_SEED,
        n_jobs=-1,
        tree_method="hist",
        verbosity=0,
    )

    model.fit(
        X_train,
        y_train,
        sample_weight=sample_weight_train,
        eval_set=[(X_val, y_val)],   # no sample_weight on eval_set
        verbose=False,
    )

    best_iter = model.best_iteration
    hit_ceil  = (N_EST - best_iter) <= 50

    # Extract both metrics at best_iteration from evals_result
    evals = model.evals_result().get("validation_0", {})
    val_mlogloss = evals.get("mlogloss", [None])[best_iter]
    val_merror   = evals.get("merror",   [None])[best_iter]

    print(f"  best_iteration : {best_iter}  /  {N_EST}")
    print(f"  val_mlogloss   : {val_mlogloss:.6f}")
    print(f"  val_merror     : {val_merror:.6f}  ({val_merror*100:.3f}% error)")
    if hit_ceil:
        print(f"  *** CEILING HIT: [{level}] stopped at {best_iter}/{N_EST}. "
              f"Model may still be improving — results are NOT converged. ***")
    else:
        saved = N_EST - best_iter - 1
        print(f"  Early stopping fired at {best_iter}; saved {saved} wasted trees. Converged.")
    return model


# ─── 3. EVALUATE ─────────────────────────────────────────────────────────────

def _fpr_normal(y_true: np.ndarray, y_pred: np.ndarray, normal_idx: int) -> float:
    """
    FPR for the Normal class:
      FP = Normal rows predicted as attack (Normal true, non-Normal predicted)
      TN = Normal rows correctly predicted as Normal
    """
    normal_mask = y_true == normal_idx
    fp = int(((y_true == normal_idx) & (y_pred != normal_idx)).sum())
    tn = int(((y_true == normal_idx) & (y_pred == normal_idx)).sum())
    if fp + tn == 0:
        return float("nan")
    return fp / (fp + tn)


def _bootstrap_worms_f1(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    worms_idx: int,
    n_boot: int = 1000,
) -> dict:
    worms_mask = y_true == worms_idx
    n_worms    = int(worms_mask.sum())

    worms_true = y_true[worms_mask]
    worms_pred = y_pred[worms_mask]

    if n_worms == 0:
        return {"mean_f1": float("nan"), "ci_low": float("nan"),
                "ci_high": float("nan"), "n_test": 0}

    rng   = np.random.default_rng(RANDOM_SEED)
    f1s   = []
    for _ in range(n_boot):
        idx  = rng.integers(0, n_worms, size=n_worms)
        yt   = worms_true[idx]
        yp   = worms_pred[idx]
        # binary: 1 if Worms, 0 otherwise
        f1s.append(f1_score(yt == worms_idx, yp == worms_idx,
                             zero_division=0))

    arr = np.array(f1s)
    return {
        "mean_f1":  float(arr.mean()),
        "ci_low":   float(arr.mean() - 2 * arr.std()),
        "ci_high":  float(arr.mean() + 2 * arr.std()),
        "n_test":   n_worms,
    }


def evaluate_level(
    level: str,
    model: XGBClassifier,
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: list[str],
    high_weight_classes: list[str],
) -> dict:
    section(f"EVALUATION — {level}")

    le_classes = sorted(ATTACK_CATEGORIES)   # matches LabelEncoder order
    normal_idx = le_classes.index("Normal")
    worms_idx  = le_classes.index("Worms")

    y_pred = model.predict(X_test)

    # ── a/b. Classification report ───────────────────────────────────────────
    sub("Classification report (test split)")
    report_str = classification_report(
        y_test, y_pred,
        target_names=le_classes,
        digits=4,
        zero_division=0,
    )
    print(report_str)

    report_dict = classification_report(
        y_test, y_pred,
        target_names=le_classes,
        output_dict=True,
        zero_division=0,
    )

    macro_f1    = float(report_dict["macro avg"]["f1-score"])
    weighted_f1 = float(report_dict["weighted avg"]["f1-score"])
    accuracy    = float(accuracy_score(y_test, y_pred))

    print(f"  Accuracy    : {accuracy:.4f}")
    print(f"  Macro F1    : {macro_f1:.4f}")
    print(f"  Weighted F1 : {weighted_f1:.4f}")

    # ── c. FPR on Normal ────────────────────────────────────────────────────
    fpr_normal = _fpr_normal(y_test, y_pred, normal_idx)
    sub("False Positive Rate on Normal")
    print(f"  FPR(Normal) : {fpr_normal:.6f}  "
          f"({fpr_normal*100:.3f}% of Normal traffic flagged as attack)")

    # ── d. Confusion matrix ──────────────────────────────────────────────────
    sub("Confusion matrix (rows=true, cols=predicted)")
    cm = confusion_matrix(y_test, y_pred, labels=list(range(NUM_CLASSES)))
    cm_df = pd.DataFrame(cm, index=le_classes, columns=le_classes)
    print(cm_df.to_string())
    cm_path = RESULTS_DIR / f"confusion_{level}.csv"
    cm_path.parent.mkdir(parents=True, exist_ok=True)
    cm_df.to_csv(cm_path)
    print(f"\n  Saved confusion matrix: {cm_path.name}")

    # ── e. Worms bootstrap CI ────────────────────────────────────────────────
    sub("Worms F1 — bootstrap 95% CI (1000 resamples)")
    worms_boot = _bootstrap_worms_f1(y_test, y_pred, worms_idx)
    print(f"  n_worms_test : {worms_boot['n_test']}")
    print(f"  Worms F1     : {worms_boot['mean_f1']:.4f}  "
          f"95% CI [{worms_boot['ci_low']:.4f}, {worms_boot['ci_high']:.4f}]")

    # ── f. Feature importance (gain), top 15 ────────────────────────────────
    sub("Feature importance — top 15 by gain")
    gain_scores = model.get_booster().get_score(importance_type="gain")
    # Map internal feature names (f0, f1, ...) to actual names
    fi_named = {
        feature_names[int(k[1:])]: v
        for k, v in gain_scores.items()
        if k[1:].isdigit() and int(k[1:]) < len(feature_names)
    }
    top15 = sorted(fi_named.items(), key=lambda x: -x[1])[:15]
    print(f"  {'feature':<28}  {'gain':>12}")
    print(f"  {'-'*28}  {'-'*12}")
    for feat, gain in top15:
        print(f"  {feat:<28}  {gain:>12.2f}")

    # ── g. Worms feature profile (L0_full + L5_no_ttl_proxies) ──────────────
    if level in ("L0_full", "L5_no_ttl_proxies"):
        _worms_feature_profile(X_test, y_test, feature_names, fi_named, worms_idx, level)

    # ── 5 (post). Weight instability check ───────────────────────────────────
    weight_instability_risk = False
    for cls in high_weight_classes:
        cls_f1 = report_dict.get(cls, {}).get("f1-score", 1.0)
        if cls_f1 < 0.10:
            weight_instability_risk = True
            warn(f"'{cls}' test F1={cls_f1:.4f} < 0.10 despite high weight. "
                 "weight_instability_risk=true flagged in JSON.")

    # ── Build result dict ────────────────────────────────────────────────────
    per_class = {
        cls: {
            "precision": round(report_dict[cls]["precision"], 6),
            "recall":    round(report_dict[cls]["recall"],    6),
            "f1":        round(report_dict[cls]["f1-score"],  6),
            "support":   int(report_dict[cls]["support"]),
        }
        for cls in le_classes
    }

    result = {
        "best_iteration":          model.best_iteration,
        "val_mlogloss":            round(model.best_score, 6),
        "macro_f1":                round(macro_f1, 6),
        "weighted_f1":             round(weighted_f1, 6),
        "accuracy":                round(accuracy, 6),
        "fpr_normal":              round(fpr_normal, 6),
        "per_class":               per_class,
        "worms_bootstrap":         worms_boot,
        "top15_features":          top15,
        "weight_instability_risk": weight_instability_risk,
    }
    return result


# ─── Worms feature profile ──────────────────────────────────────────────────

def _worms_feature_profile(
    X_test: np.ndarray,
    y_test: np.ndarray,
    feature_names: list[str],
    fi_named: dict[str, float],
    worms_idx: int,
    level: str = "L0_full",
) -> None:
    """
    For every feature available at this level, compare the value distribution
    for Worms vs all other rows. Explicitly flag any feature with <= 3 distinct
    values among Worms test rows — these are candidate simulation fingerprints.

    Top-10 by gain are shown in full (min/p25/median/p75/max).
    All remaining features are shown only if they have <= 3 Worms-distinct values
    (low-cardinality scan).
    """
    sub(f"Worms feature profile ({level}) — top-10 + full low-cardinality scan")

    worms_mask  = y_test == worms_idx
    n_worms     = int(worms_mask.sum())
    n_non_worms = int((~worms_mask).sum())
    print(f"  n_worms_test={n_worms}, n_non_worms_test={n_non_worms}")
    print()

    feat_col_idx = {f: i for i, f in enumerate(feature_names)}

    # ── Build stats for EVERY feature ──
    all_rows = []
    for feat in feature_names:
        if feat not in feat_col_idx:
            continue
        col    = X_test[:, feat_col_idx[feat]]
        w_vals  = col[worms_mask]
        nw_vals = col[~worms_mask]
        all_rows.append({
            "feature":      feat,
            "gain":         fi_named.get(feat, 0.0),
            "worms_min":    float(np.min(w_vals))             if len(w_vals)  else float("nan"),
            "worms_p25":    float(np.percentile(w_vals,  25)) if len(w_vals)  else float("nan"),
            "worms_median": float(np.median(w_vals))          if len(w_vals)  else float("nan"),
            "worms_p75":    float(np.percentile(w_vals,  75)) if len(w_vals)  else float("nan"),
            "worms_max":    float(np.max(w_vals))             if len(w_vals)  else float("nan"),
            "worms_nuniq":  int(len(np.unique(w_vals))),
            "other_median": float(np.median(nw_vals))         if len(nw_vals) else float("nan"),
            "other_nuniq":  int(len(np.unique(nw_vals))),
        })

    hdr = (f"  {'feature':<28}  {'gain':>8}  "
           f"{'w_min':>8}  {'w_med':>8}  {'w_max':>8}  {'w_uniq':>6}  "
           f"{'o_med':>8}  {'o_uniq':>6}")
    sep = (f"  {'-'*28}  {'-'*8}  "
           f"{'-'*8}  {'-'*8}  {'-'*8}  {'-'*6}  "
           f"{'-'*8}  {'-'*6}")

    def _print_row(r: dict) -> None:
        print(f"  {r['feature']:<28}  {r['gain']:>8.2f}  "
              f"{r['worms_min']:>8.3f}  {r['worms_median']:>8.3f}  "
              f"{r['worms_max']:>8.3f}  {r['worms_nuniq']:>6}  "
              f"{r['other_median']:>8.3f}  {r['other_nuniq']:>6}")

    # ── Section 1: top 10 by gain (always shown) ──
    top10 = sorted(all_rows, key=lambda x: -x["gain"])[:10]
    print("  -- Top 10 by gain --")
    print(hdr)
    print(sep)
    for r in top10:
        flag = "  *** SUSPECT" if r["worms_nuniq"] <= 3 else ""
        _print_row(r)
        if flag:
            print(f"       ^^ {r['worms_nuniq']} distinct Worms value(s) — possible fingerprint{flag}")
    print()

    # ── Section 2: all features with <= 3 Worms-distinct values (full scan) ──
    low_card = [r for r in all_rows if r["worms_nuniq"] <= 3]
    low_card_sorted = sorted(low_card, key=lambda x: (x["worms_nuniq"], -x["gain"]))

    print(f"  -- Full low-cardinality scan: features with <= 3 distinct Worms values "
          f"({len(low_card)} of {len(all_rows)} features) --")
    if not low_card_sorted:
        print("  None found — no obvious remaining simulation fingerprints.")
    else:
        print(hdr)
        print(sep)
        for r in low_card_sorted:
            _print_row(r)
        print()
        print(f"  *** {len(low_card_sorted)} feature(s) have <= 3 distinct values "
              f"in Worms test rows. These are candidate simulation fingerprints.")


# ─── 4. SUMMARY TABLE ────────────────────────────────────────────────────────

def print_ablation_summary(all_results: dict) -> None:
    section("ABLATION LADDER SUMMARY")

    le_classes = sorted(ATTACK_CATEGORIES)
    worms_idx  = le_classes.index("Worms")

    header = (f"  {'Level':<30}  {'Feats':>5}  {'Macro F1':>9}  "
              f"{'FPR(Norm)':>10}  {'Worms F1':>9}  {'Best iter':>9}")
    print(header)
    print(f"  {'-'*30}  {'-'*5}  {'-'*9}  {'-'*10}  {'-'*9}  {'-'*9}")

    best_level  = None
    best_macro  = -1.0

    for level, res in all_results.items():
        n_feats     = len(ABLATION_LADDER[level])
        macro_f1    = res["macro_f1"]
        fpr_normal  = res["fpr_normal"]
        worms_f1    = res["worms_bootstrap"]["mean_f1"]
        best_iter   = res["best_iteration"]

        marker = "  <-- best" if macro_f1 > best_macro else ""
        if macro_f1 > best_macro:
            best_macro = macro_f1
            best_level = level

        print(f"  {level:<30}  {n_feats:>5}  {macro_f1:>9.4f}  "
              f"{fpr_normal:>10.6f}  {worms_f1:>9.4f}  {best_iter:>9}{marker}")

    print(f"\n  Best model by macro F1: {best_level}  (macro F1={best_macro:.4f})")
    return best_level


# ─── entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\nDrift-Anchor -- train_baseline.py")

    # ── Level comparison mode (no retraining) ──────────────────────────────
    if COMPARE_LEVELS:
        section("LEVEL COMPARISON — per-class F1: L0_full vs L1_no_ct (from saved JSON)")

        if not METRICS_PATH.exists():
            print(f"  ERROR: {METRICS_PATH} not found. Run full training first.")
            import sys; sys.exit(1)

        with open(METRICS_PATH) as f:
            metrics = json.load(f)

        le_classes = sorted(ATTACK_CATEGORIES)
        l0 = metrics.get("L0_full", {})
        l1 = metrics.get("L1_no_ct", {})

        if not l0 or not l1:
            print("  ERROR: L0_full or L1_no_ct not found in metrics JSON.")
            import sys; sys.exit(1)

        l0_pc = l0["per_class"]
        l1_pc = l1["per_class"]

        # Header
        print(f"\n  {'class':<22}  {'L0 F1':>8}  {'L1 F1':>8}  {'delta':>8}  note")
        print(f"  {'-'*22}  {'-'*8}  {'-'*8}  {'-'*8}  ----")

        deltas = []
        for cls in le_classes:
            f0 = l0_pc.get(cls, {}).get("f1", float("nan"))
            f1 = l1_pc.get(cls, {}).get("f1", float("nan"))
            delta = f1 - f0
            deltas.append((cls, f0, f1, delta))

        # Sort by delta ascending so biggest drops appear first
        deltas_sorted = sorted(deltas, key=lambda x: x[3])

        # Threshold: flag anything that drops more than the median absolute drop
        drops = [abs(d) for _, _, _, d in deltas if d < 0]
        flag_thresh = sorted(drops)[len(drops) // 2] if drops else 0.0  # median drop

        for cls, f0, f1, delta in deltas_sorted:
            arrow = "v" if delta < 0 else ("^" if delta > 0 else "=")
            note  = ""
            if delta < 0 and abs(delta) >= flag_thresh:
                note = f"DROP {arrow} (ct_* removed)"
            elif delta < 0:
                note = f"drop {arrow}"
            elif delta > 0.005:
                note = f"gain {arrow}"
            print(f"  {cls:<22}  {f0:>8.4f}  {f1:>8.4f}  {delta:>+8.4f}  {note}")

        print()
        print(f"  Macro F1 : L0={l0['macro_f1']:.4f}  L1={l1['macro_f1']:.4f}  "
              f"delta={l1['macro_f1']-l0['macro_f1']:+.4f}")
        print(f"  FPR(Norm): L0={l0['fpr_normal']:.4f}  L1={l1['fpr_normal']:.4f}  "
              f"delta={l1['fpr_normal']-l0['fpr_normal']:+.4f}")
        print(f"  Best iter: L0={l0['best_iteration']}  L1={l1['best_iteration']}")

        import sys; sys.exit(0)


    # Sorted class names as used by LabelEncoder
    le_classes = sorted(ATTACK_CATEGORIES)

    # ── Load shared labels and weights ────────────────────────────────────────
    section("1. LOAD — labels and class weights")
    y_train, y_val, y_test = load_labels()
    class_weights           = load_class_weights()
    sample_weight_train     = build_sample_weights(y_train, class_weights, le_classes)

    print(f"  y_train : {len(y_train):,} samples, {NUM_CLASSES} classes")
    print(f"  y_val   : {len(y_val):,} samples")
    print(f"  y_test  : {len(y_test):,} samples")

    # ── Pre-flight weight instability check ───────────────────────────────────
    high_weight_classes = check_weight_instability(class_weights)

    # ── Train + evaluate each ablation level ──────────────────────────────────
    section("2. TRAIN — XGBoost per ablation level")

    if QUICK_TEST:
        warn("QUICK_TEST=True: training L0_full only with capped weights. "
             "Checking convergence before full run.")
        X_train, X_val, X_test, feature_names = load_level("L0_full")
        model = train_level(
            "L0_full", X_train, X_val,
            y_train, y_val,
            sample_weight_train,
            feature_names,
        )
        # Also evaluate to get macro F1 for comparison with previous runs
        result = evaluate_level(
            "L0_full", model, X_test, y_test,
            feature_names, high_weight_classes,
        )
        N_EST_QT = 3000
        ceiling  = (N_EST_QT - model.best_iteration) <= 50
        print(f"\n  ========== QUICK_TEST VERDICT ==========")
        print(f"    best_iteration : {model.best_iteration}  /  {N_EST_QT}")
        evals = model.evals_result().get("validation_0", {})
        print(f"    val_mlogloss   : {evals['mlogloss'][model.best_iteration]:.6f}")
        print(f"    val_merror     : {evals['merror'][model.best_iteration]:.6f}")
        print(f"    macro F1 (test): {result['macro_f1']:.4f}  "
              f"(target: 0.733–0.736 from prior converged runs)")
        if ceiling:
            print(f"    STATUS: CEILING HIT — still not converged.")
        else:
            print(f"    STATUS: Early stopping fired cleanly. Hyperparameters locked.")
        print(f"  ========================================")
        print(f"\n  QUICK_TEST done. Set QUICK_TEST=False to run full 6-level pass.\n")
        import sys; sys.exit(0)

    all_results: dict  = {}
    all_models:  dict  = {}

    for level in ABLATION_LADDER:
        X_train, X_val, X_test, feature_names = load_level(level)
        model = train_level(
            level, X_train, X_val,
            y_train, y_val,
            sample_weight_train,
            feature_names,
        )
        all_models[level]  = (model, feature_names)
        result             = evaluate_level(
            level, model, X_test, y_test,
            feature_names, high_weight_classes,
        )
        all_results[level] = result

    # ── Ablation summary + best model ────────────────────────────────────────
    best_level = print_ablation_summary(all_results)

    # ── Save best model ───────────────────────────────────────────────────────
    section("4. SAVE")
    best_model, _ = all_models[best_level]
    _save_pkl(best_model, BASELINE_MODEL_PATH, f"Best model ({best_level})")

    # ── Save full metrics JSON ────────────────────────────────────────────────
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(METRICS_PATH, "w") as f:
        json.dump(_to_json_safe(all_results), f, indent=2)
    print(f"  Saved metrics: {METRICS_PATH.name}")

    # ── Print confusion matrix paths ──────────────────────────────────────────
    for level in ABLATION_LADDER:
        cm_path = RESULTS_DIR / f"confusion_{level}.csv"
        print(f"  Saved confusion matrix: {cm_path.name}")

    print(f"\n  Done.\n")

