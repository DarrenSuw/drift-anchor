"""
Honest model selection: train every ablation level, choose the deployable
model and its alert threshold on VALIDATION data only, then score the
untouched test split exactly once.

    python -m src.train_select [--levels L0_full L6_live]

Protocol
--------
* train : fit (capped class weights, as train_baseline.py)
* val   : early stopping, level selection, alert threshold, calibration
* test  : reported once, never used for any decision

The alert decision is binary: attack_score = 1 - P(Normal) >= threshold,
with the threshold set so validation benign traffic alerts at most
DEPLOY_TARGET_FPR. The attack type is the argmax over attack classes.

Writes models/levels/<level>.ubj and results/eval_v2.json; render the
report with python -m src.report_eval.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import f1_score
from xgboost import XGBClassifier

from src.config import (
    ABLATION_LADDER,
    ATTACK_CATEGORIES,
    MODELS_DIR,
    NUM_CLASSES,
    PROCESSED_DIR,
    RANDOM_SEED,
    RESULTS_DIR,
    SERVABLE_LEVELS,
)

LEVELS_DIR = MODELS_DIR / "levels"
EVAL_PATH = RESULTS_DIR / "eval_v2.json"
CLASS_WEIGHTS_PATH = RESULTS_DIR / "class_weights.json"
CAPPED_WEIGHT_MAX = 10.0
TARGET_FPRS = (0.001, 0.005, 0.01, 0.05)
DEPLOY_TARGET_FPR = 0.01
N_BOOT = 1000
SCORE_BINS = np.linspace(0.0, 1.0, 21)

NORMAL = ATTACK_CATEGORIES.index("Normal")
ATTACK_IDX = [i for i in range(NUM_CLASSES) if i != NORMAL]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_split(split: str) -> tuple[pd.DataFrame, np.ndarray]:
    X = pd.read_parquet(PROCESSED_DIR / f"L0_full_{split}.parquet")
    y = pd.read_parquet(PROCESSED_DIR / f"y_{split}.parquet")["y"].to_numpy()
    return X, y


def sample_weights(y: np.ndarray) -> np.ndarray:
    weights = json.loads(CLASS_WEIGHTS_PATH.read_text())
    per_class = np.array([min(weights[c], CAPPED_WEIGHT_MAX) for c in ATTACK_CATEGORIES])
    return per_class[y]


def train(X_train, y_train, w, X_val, y_val) -> XGBClassifier:
    clf = XGBClassifier(
        objective="multi:softprob",
        num_class=NUM_CLASSES,
        n_estimators=3000,
        learning_rate=0.05,
        max_depth=6,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="mlogloss",
        early_stopping_rounds=50,
        random_state=RANDOM_SEED,
        n_jobs=-1,
        tree_method="hist",
        verbosity=0,
    )
    clf.fit(X_train, y_train, sample_weight=w, eval_set=[(X_val, y_val)], verbose=False)
    return clf


# ─── decision metrics ────────────────────────────────────────────────────────

def attack_score(proba: np.ndarray) -> np.ndarray:
    return 1.0 - proba[:, NORMAL]


def attack_type(proba: np.ndarray) -> np.ndarray:
    return np.asarray(ATTACK_IDX)[np.argmax(proba[:, ATTACK_IDX], axis=1)]


def threshold_for_fpr(benign_scores: np.ndarray, target_fpr: float) -> float:
    """Lowest threshold at which at most target_fpr of benign scores alert (score >= t)."""
    desc = np.sort(benign_scores)[::-1]
    k = int(np.floor(target_fpr * len(desc)))
    if k >= len(desc):
        return 0.0
    return float(np.nextafter(desc[k], np.inf))


def operating_point(score: np.ndarray, y: np.ndarray, threshold: float) -> dict:
    benign, attack = y == NORMAL, y != NORMAL
    alert = score >= threshold
    tp, fp = int((alert & attack).sum()), int((alert & benign).sum())
    fpr = fp / max(int(benign.sum()), 1)
    return {
        "threshold": threshold,
        "detection_rate": tp / max(int(attack.sum()), 1),
        "fpr": fpr,
        "alerts_per_1m_benign": fpr * 1e6,
        "precision": tp / max(tp + fp, 1),
    }


def ece(prob: np.ndarray, outcome: np.ndarray, bins: int = 10) -> float:
    idx = np.minimum((prob * bins).astype(int), bins - 1)
    total = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            total += m.mean() * abs(prob[m].mean() - outcome[m].mean())
    return float(total)


def split_metrics(proba: np.ndarray, y: np.ndarray, alert_threshold: float) -> dict:
    """Attack-type accuracy depends on which attacks you count, so report both
    cuts explicitly: a nominal 0.5 and the threshold actually deployed. At
    ~0.956 the deployed cut admits far fewer attacks, so the 0.5 figure is the
    more flattering one and must never be quoted as the alerting accuracy."""
    pred = np.argmax(proba, axis=1)
    per_class = f1_score(y, pred, labels=range(NUM_CLASSES), average=None, zero_division=0)
    benign = y == NORMAL
    score = attack_score(proba)

    def type_accuracy(cut: float) -> float | None:
        hit = (~benign) & (score >= cut)
        return float((attack_type(proba[hit]) == y[hit]).mean()) if hit.any() else None

    return {
        "macro_f1": float(per_class.mean()),
        "per_class_f1": {c: round(float(f), 6) for c, f in zip(ATTACK_CATEGORIES, per_class)},
        "argmax_fpr_normal": float((pred[benign] != NORMAL).mean()),
        "attack_type_accuracy_at_score_0.5": type_accuracy(0.5),
        "attack_type_accuracy_on_alerted": type_accuracy(alert_threshold),
        "attack_type_accuracy_alert_threshold": alert_threshold,
    }


def bootstrap(proba: np.ndarray, y: np.ndarray, threshold: float, n: int = N_BOOT) -> dict:
    rng = np.random.default_rng(RANDOM_SEED)
    pred, score = np.argmax(proba, axis=1), attack_score(proba)
    macro, tpr, fpr = [], [], []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        macro.append(f1_score(y[i], pred[i], labels=range(NUM_CLASSES), average="macro", zero_division=0))
        op = operating_point(score[i], y[i], threshold)
        tpr.append(op["detection_rate"])
        fpr.append(op["fpr"])

    def ci(v):
        return [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))]
    return {"macro_f1_95ci": ci(macro), "detection_rate_95ci": ci(tpr), "fpr_95ci": ci(fpr)}


# ─── per level ───────────────────────────────────────────────────────────────

def run_level(level: str, data: dict, w: np.ndarray) -> dict:
    cols = ABLATION_LADDER[level]
    (Xtr, ytr), (Xva, yva), (Xte, yte) = (
        (data[s][0][cols].to_numpy(np.float32), data[s][1]) for s in ("train", "val", "test"))
    t0 = time.time()
    clf = train(Xtr, ytr, w, Xva, yva)
    seconds = time.time() - t0

    booster = clf.get_booster()
    booster.feature_names = cols
    booster.set_attr(best_iteration=str(clf.best_iteration), ablation_level=level,
                     class_names=json.dumps(ATTACK_CATEGORIES))
    LEVELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = LEVELS_DIR / f"{level}.ubj"
    booster.save_model(str(model_path))

    p_val, p_test = clf.predict_proba(Xva), clf.predict_proba(Xte)
    s_val, s_test = attack_score(p_val), attack_score(p_test)
    val_thresholds = {f: threshold_for_fpr(s_val[yva == NORMAL], f) for f in TARGET_FPRS}
    deploy_t = val_thresholds[DEPLOY_TARGET_FPR]

    iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
    iso.fit(s_val, (yva != NORMAL).astype(float))

    return {
        "level": level,
        "servable": level in SERVABLE_LEVELS,
        "n_features": len(cols),
        "features": cols,
        "best_iteration": int(clf.best_iteration),
        "train_seconds": round(seconds, 1),
        # Binds this report to the exact booster it describes; src.export_bundle
        # refuses to export a model the report was not written for.
        "model_sha256": sha256_file(model_path),
        "val": {
            **split_metrics(p_val, yva, deploy_t),
            "operating_points": {str(f): operating_point(s_val, yva, t) for f, t in val_thresholds.items()},
        },
        "test": {
            **split_metrics(p_test, yte, deploy_t),
            # Thresholds come from val; test only reports what they do.
            "operating_points": {str(f): operating_point(s_test, yte, t) for f, t in val_thresholds.items()},
            "bootstrap_at_deploy_threshold": bootstrap(p_test, yte, deploy_t),
            "attack_score_ece_raw": ece(s_test, (yte != NORMAL).astype(float)),
            "attack_score_ece_calibrated": ece(iso.predict(s_test), (yte != NORMAL).astype(float)),
        },
        "decision": {
            "score": "1 - P(Normal)",
            "target_fpr": DEPLOY_TARGET_FPR,
            "threshold": deploy_t,
            "calibration": {"method": "isotonic(val)",
                            "x": iso.X_thresholds_.tolist(), "y": iso.y_thresholds_.tolist()},
            "val_score_histogram": {"edges": SCORE_BINS.tolist(),
                                    "counts": np.histogram(s_val, SCORE_BINS)[0].tolist()},
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--levels", nargs="*", default=list(ABLATION_LADDER))
    args = ap.parse_args()

    data = {s: load_split(s) for s in ("train", "val", "test")}
    w = sample_weights(data["train"][1])
    previous = json.loads(EVAL_PATH.read_text())["levels"] if EVAL_PATH.exists() else {}

    results = dict(previous)
    for level in args.levels:
        print(f"[{level}] training on {len(ABLATION_LADDER[level])} features ...", flush=True)
        results[level] = run_level(level, data, w)
        r = results[level]
        op = r["val"]["operating_points"][str(DEPLOY_TARGET_FPR)]
        print(f"[{level}] best_iter={r['best_iteration']} {r['train_seconds']}s  "
              f"val macroF1={r['val']['macro_f1']:.4f}  val DR@1%FPR={op['detection_rate']:.4f}", flush=True)
        write_report(results, data)


def write_report(results: dict, data: dict) -> None:
    # Selection uses validation numbers only.
    def key(lvl):
        return results[lvl]["val"]["operating_points"][str(DEPLOY_TARGET_FPR)]["detection_rate"]
    servable = [lvl for lvl in results if results[lvl]["servable"]]
    report = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "xgboost_version": xgb.__version__,
        "protocol": "select + threshold + calibrate on val; test reported once",
        "selection_metric": f"val detection rate at {DEPLOY_TARGET_FPR:.0%} benign FPR",
        "deploy_target_fpr": DEPLOY_TARGET_FPR,
        "selected_deployable": max(servable, key=key) if servable else None,
        "best_overall_on_val": max(results, key=key),
        "split_sizes": {s: int(len(data[s][1])) for s in data},
        "levels": results,
    }
    EVAL_PATH.parent.mkdir(parents=True, exist_ok=True)
    EVAL_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"selected deployable: {report['selected_deployable']}  "
          f"(best overall on val: {report['best_overall_on_val']})  -> {EVAL_PATH}")


if __name__ == "__main__":
    main()
