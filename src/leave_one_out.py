"""
Leave-one-attack-out: does the served feature set detect an attack family
it never saw in training?

    python -m src.leave_one_out [--level L6_live] [--classes DoS Worms]

The test split says how well the model separates the nine attack families
it was trained on. A deployed detector meets families it was not trained on,
so this study removes one family at a time and asks what is left.

Protocol, per held-out family c (and once with nothing held out, the
reference):

* train : the training split without c (rows and their class weights)
* val   : the validation split without c: early stopping, and the alert
          threshold, set so validation benign traffic alerts at most
          DEPLOY_TARGET_FPR (1%), exactly as src.train_select deploys
* test  : the untouched test split, all families. Reported:
            - detection of c (the family the model never saw), with a
              Wilson 95% interval, next to the reference model's detection
              of c: the drop is the cost of not having seen it
            - AUROC of c against test benign (no threshold involved)
            - benign FPR and detection of the families it did see, so a
              fold that "detects" c by alerting on everything is visible
            - which seen family the alerts on c are attributed to
            - exact-duplicate overlap: how many test rows of c have a
              feature vector that also occurs in that fold's training data,
              and under which label. A held-out family that is caught only
              because its rows are literally present under another label is
              not evidence of generalisation.

Same features, hyperparameters, capped class weights and seed as
src.train_select, through XGBoost's native API (the sklearn wrapper refuses
a label set with a gap, and the class order is a contract: output index ==
ATTACK_CATEGORIES index, held-out family included, so it is simply never a
training target).

Writes results/leave_one_out.json.
"""
from __future__ import annotations

import argparse
import json
import math
import time
from collections import Counter
from datetime import datetime, timezone

import numpy as np
import xgboost as xgb
from sklearn.metrics import roc_auc_score

from src.config import ABLATION_LADDER, ATTACK_CATEGORIES, NUM_CLASSES, RANDOM_SEED, RESULTS_DIR
from src.train_select import (
    ATTACK_IDX,
    DEPLOY_TARGET_FPR,
    NORMAL,
    attack_score,
    attack_type,
    load_split,
    sample_weights,
    threshold_for_fpr,
)

OUT_PATH = RESULTS_DIR / "leave_one_out.json"
ATTACK_FAMILIES = [ATTACK_CATEGORIES[i] for i in ATTACK_IDX]

# Mirrors src.train_select.train (XGBClassifier) in native-API terms.
PARAMS = {
    "objective": "multi:softprob",
    "num_class": NUM_CLASSES,
    "eta": 0.05,
    "max_depth": 6,
    "subsample": 0.8,
    "colsample_bytree": 0.8,
    "eval_metric": "mlogloss",
    "seed": RANDOM_SEED,
    "tree_method": "hist",
    "verbosity": 0,
}
NUM_ROUNDS = 3000
EARLY_STOPPING = 50


def wilson_interval(hits: int, n: int, z: float = 1.96) -> list[float] | None:
    """95% Wilson score interval for a binomial proportion; sound at the
    small counts of the rare families (24 Worms test rows) and at 0 or n."""
    if n <= 0:
        return None
    p = hits / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [max(0.0, centre - half), min(1.0, centre + half)]


def without_class(X: np.ndarray, y: np.ndarray, w: np.ndarray | None, cls: int | None):
    """Drop every row of class `cls` (None: keep everything)."""
    if cls is None:
        return X, y, w
    keep = y != cls
    return X[keep], y[keep], (w[keep] if w is not None else None)


def _row_keys(X: np.ndarray) -> np.ndarray:
    X = np.ascontiguousarray(X)
    return X.view(np.dtype((np.void, X.dtype.itemsize * X.shape[1]))).ravel()


def exact_overlap(X_train: np.ndarray, y_train: np.ndarray, X_query: np.ndarray) -> dict:
    """For each query row, does the identical feature vector occur in training,
    and with which labels? Counts rows, not distinct vectors."""
    labels_of: dict[bytes, set[int]] = {}
    for key, label in zip(_row_keys(X_train), y_train):
        labels_of.setdefault(key.tobytes(), set()).add(int(label))
    seen_as_normal = seen_as_attack = 0
    for key in _row_keys(X_query):
        labels = labels_of.get(key.tobytes())
        if not labels:
            continue
        seen_as_normal += NORMAL in labels
        seen_as_attack += any(label != NORMAL for label in labels)
    n = len(X_query)
    return {
        "rows": n,
        "in_training_as_attack": seen_as_attack,
        "in_training_as_normal": seen_as_normal,
        "share_in_training_as_attack": seen_as_attack / n if n else None,
        "share_in_training_as_normal": seen_as_normal / n if n else None,
    }


def fit(X_train, y_train, w_train, X_val, y_val) -> xgb.Booster:
    dtrain = xgb.DMatrix(X_train, label=y_train, weight=w_train)
    dval = xgb.DMatrix(X_val, label=y_val)  # unweighted, as train_select's eval_set
    return xgb.train(PARAMS, dtrain, NUM_ROUNDS, evals=[(dval, "val")],
                     early_stopping_rounds=EARLY_STOPPING, verbose_eval=False)


def predict(booster: xgb.Booster, X: np.ndarray) -> np.ndarray:
    proba = booster.predict(xgb.DMatrix(X), iteration_range=(0, booster.best_iteration + 1))
    return np.asarray(proba).reshape(len(X), NUM_CLASSES)


def detection(score: np.ndarray, threshold: float) -> dict:
    hits, n = int((score >= threshold).sum()), len(score)
    return {"detected": hits, "rows": n, "rate": hits / n if n else None, "rate_95ci": wilson_interval(hits, n)}


def evaluate_fold(proba_test: np.ndarray, y_test: np.ndarray, threshold: float, held_out: int | None) -> dict:
    """Everything reported for one trained model on the test split."""
    score = attack_score(proba_test)
    benign = y_test == NORMAL
    per_family = {ATTACK_CATEGORIES[c]: detection(score[y_test == c], threshold) for c in ATTACK_IDX}
    seen = (~benign) & (y_test != held_out) if held_out is not None else ~benign
    out = {
        "threshold": threshold,
        "test_benign_fpr": float((score[benign] >= threshold).mean()),
        "seen_families_detection": detection(score[seen], threshold),
        "per_family_detection": per_family,
    }
    if held_out is not None:
        mask = y_test == held_out
        alerted = mask & (score >= threshold)
        both = mask | benign
        out["held_out"] = {
            **per_family[ATTACK_CATEGORIES[held_out]],
            "auroc_vs_benign": float(roc_auc_score(y_test[both] == held_out, score[both])),
            "alerts_attributed_to": dict(Counter(
                ATTACK_CATEGORIES[k] for k in attack_type(proba_test[alerted])).most_common()),
        }
    return out


def summarise(folds: dict[str, dict], classes: list[str]) -> list[dict]:
    """One row per held-out family. Every comparison is like for like: the
    reference model on exactly the rows the fold is scored on, because the
    families left in a fold differ in difficulty (dropping hard Fuzzers
    raises a fold's "seen" detection without the model getting better)."""
    reference = folds["none (reference)"]["per_family_detection"]
    rows = []
    for name in classes:
        fold, h = folds[name], folds[name]["held_out"]
        seen = [f for f in reference if f != name]
        ref_seen_hits = sum(reference[f]["detected"] for f in seen)
        ref_seen_rows = sum(reference[f]["rows"] for f in seen)
        rows.append({
            "held_out": name,
            "test_rows": h["rows"],
            "reference_detection": reference[name]["rate"],
            "held_out_detection": h["rate"],
            "held_out_detection_95ci": h["rate_95ci"],
            "drop": reference[name]["rate"] - h["rate"],
            "auroc_vs_benign": h["auroc_vs_benign"],
            "benign_fpr": fold["test_benign_fpr"],
            "seen_families_detection": fold["seen_families_detection"]["rate"],
            "reference_on_seen_families": ref_seen_hits / ref_seen_rows if ref_seen_rows else None,
            "top_attribution": next(iter(h["alerts_attributed_to"]), None),
            "share_identical_in_training_as_attack": h["exact_overlap_with_training"]["share_in_training_as_attack"],
        })
    return rows


def run(level: str, classes: list[str]) -> dict:
    cols = ABLATION_LADDER[level]
    splits = {}
    for s in ("train", "val", "test"):
        X, y = load_split(s)
        splits[s] = (X[cols].to_numpy(np.float32), y)
    (Xtr, ytr), (Xva, yva), (Xte, yte) = splits["train"], splits["val"], splits["test"]
    wtr = sample_weights(ytr)

    folds: dict[str, dict] = {}
    for name in [None, *classes]:
        held = ATTACK_CATEGORIES.index(name) if name else None
        label = name or "none (reference)"
        t0 = time.time()
        Xa, ya, wa = without_class(Xtr, ytr, wtr, held)
        Xv, yv, _ = without_class(Xva, yva, None, held)
        booster = fit(Xa, ya, wa, Xv, yv)
        threshold = threshold_for_fpr(attack_score(predict(booster, Xv))[yv == NORMAL], DEPLOY_TARGET_FPR)
        fold = evaluate_fold(predict(booster, Xte), yte, threshold, held)
        fold["best_iteration"] = int(booster.best_iteration)
        fold["train_rows"] = int(len(ya))
        if held is not None:
            fold["held_out"]["exact_overlap_with_training"] = exact_overlap(Xa, ya, Xte[yte == held])
        fold["train_seconds"] = round(time.time() - t0, 1)
        folds[label] = fold
        msg = f"[{label}] {fold['train_seconds']}s  benign FPR {fold['test_benign_fpr']:.4f}"
        if held is not None:
            h = fold["held_out"]
            msg += f"  held-out detection {h['rate']:.3f}  AUROC {h['auroc_vs_benign']:.3f}"
        print(msg, flush=True)

    summary = summarise(folds, classes)
    return {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "xgboost_version": xgb.__version__,
        "level": level,
        "features": cols,
        "protocol": ("per fold: drop the family from train and val; early stopping and the "
                     f"{DEPLOY_TARGET_FPR:.0%}-benign-FPR threshold on val; score the full test split once"),
        "seed": RANDOM_SEED,
        "summary": summary,
        "folds": folds,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--level", default="L6_live", choices=sorted(ABLATION_LADDER))
    ap.add_argument("--classes", nargs="*", default=ATTACK_FAMILIES, choices=ATTACK_FAMILIES)
    args = ap.parse_args()
    report = run(args.level, args.classes)
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
