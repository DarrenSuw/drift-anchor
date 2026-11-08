"""
Is the served model's complexity earned, and how much of its number is luck?

    python -m src.baselines [--level L6_live]

Three questions the headline evaluation (src.train_select) leaves open,
each answered under the deployed protocol: attack score = 1 - P(Normal),
alert threshold set so validation benign traffic alerts at 1%
(DEPLOY_TARGET_FPR), test split scored once, never used for a decision.

1. Simpler baselines. Multinomial logistic regression (one-hot categoricals,
   signed-log numerics) and a random forest, on the same 21 L6_live
   features with the same capped class weights. If either matched XGBoost,
   the gradient-boosted model would not be earning its keep.
2. Seed variance. The deployed XGBoost configuration retrained with five
   seeds (row and column subsampling are the random parts). The headline's
   bootstrap interval covers test sampling only; this is the other half.
3. Hyperparameter sensitivity. learning rate x depth, chosen on
   *validation* detection only. The deployed configuration (0.05, 6) was
   never tuned; this says whether it should have been.

Writes results/baselines.json.
"""
from __future__ import annotations

import argparse
import json
import time
from datetime import datetime, timezone

import numpy as np
import xgboost as xgb
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from src.config import ABLATION_LADDER, CATEGORICAL_FEATURES, NUM_CLASSES, RANDOM_SEED, RESULTS_DIR
from src.train_select import (
    DEPLOY_TARGET_FPR,
    NORMAL,
    attack_score,
    bootstrap,
    load_split,
    operating_point,
    sample_weights,
    threshold_for_fpr,
)

OUT_PATH = RESULTS_DIR / "baselines.json"
SEEDS = (RANDOM_SEED, 1, 2, 3, 4)
DEPLOYED = {"eta": 0.05, "max_depth": 6}
GRID = [{"eta": eta, "max_depth": depth} for eta in (0.05, 0.1) for depth in (4, 6, 8)]
N_BOOT = 500


# ─── models ──────────────────────────────────────────────────────────────────

def xgb_params(eta: float, max_depth: int, seed: int) -> dict:
    """src.train_select.train's XGBClassifier, in native-API terms."""
    return {"objective": "multi:softprob", "num_class": NUM_CLASSES, "eta": eta, "max_depth": max_depth,
            "subsample": 0.8, "colsample_bytree": 0.8, "eval_metric": "mlogloss", "seed": seed,
            "tree_method": "hist", "verbosity": 0}


def fit_xgb(Xtr, ytr, wtr, Xva, yva, eta: float, max_depth: int, seed: int):
    booster = xgb.train(xgb_params(eta, max_depth, seed), xgb.DMatrix(Xtr, label=ytr, weight=wtr), 3000,
                        evals=[(xgb.DMatrix(Xva, label=yva), "val")], early_stopping_rounds=50,
                        verbose_eval=False)

    def predict(X):
        return np.asarray(booster.predict(xgb.DMatrix(X), iteration_range=(0, booster.best_iteration + 1))
                          ).reshape(len(X), NUM_CLASSES)
    predict.booster = booster  # for callers that keep the model
    return predict, {"best_iteration": int(booster.best_iteration)}


class LinearFeatures:
    """For the linear baseline only: one-hot categoricals, and numerics put on
    a log scale (the robust-scaled byte and rate columns span orders of
    magnitude, which a linear model cannot use raw), then standardised. All
    fitted on train."""

    def __init__(self, columns: list[str]):
        self.cat = [i for i, c in enumerate(columns) if c in CATEGORICAL_FEATURES]
        self.num = [i for i, c in enumerate(columns) if c not in CATEGORICAL_FEATURES]
        self.onehot = OneHotEncoder(handle_unknown="ignore", sparse_output=False)
        self.scaler = StandardScaler()

    @staticmethod
    def signed_log(x: np.ndarray) -> np.ndarray:
        return np.sign(x) * np.log1p(np.abs(x))

    def fit(self, X: np.ndarray) -> "LinearFeatures":
        self.onehot.fit(X[:, self.cat])
        self.scaler.fit(self.signed_log(X[:, self.num]))
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        return np.hstack([self.scaler.transform(self.signed_log(X[:, self.num])),
                          self.onehot.transform(X[:, self.cat])])


def _full_proba(model, X: np.ndarray) -> np.ndarray:
    """predict_proba with a column for every class, in class-index order."""
    proba = np.zeros((len(X), NUM_CLASSES))
    proba[:, model.classes_] = model.predict_proba(X)
    return proba


def fit_logistic(Xtr, ytr, wtr, columns):
    feats = LinearFeatures(columns).fit(Xtr)
    model = LogisticRegression(max_iter=2000, C=1.0)
    model.fit(feats.transform(Xtr), ytr, sample_weight=wtr)
    return (lambda X: _full_proba(model, feats.transform(X))), {"n_iter": int(np.max(model.n_iter_))}


def fit_forest(Xtr, ytr, wtr):
    model = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, n_jobs=-1, random_state=RANDOM_SEED)
    model.fit(Xtr, ytr, sample_weight=wtr)
    return (lambda X: _full_proba(model, X)), {"n_estimators": 300, "min_samples_leaf": 2}


# ─── evaluation ──────────────────────────────────────────────────────────────

def evaluate(predict, Xva, yva, Xte, yte, with_test: bool = True) -> dict:
    """Deployed protocol: threshold from validation benign at 1% FPR; test
    scored once. Threshold-free AUROC / average precision (attack vs benign)
    alongside, so a model is not judged at one operating point only."""
    s_val = attack_score(predict(Xva))
    t = threshold_for_fpr(s_val[yva == NORMAL], DEPLOY_TARGET_FPR)
    out = {"threshold": t, "val": operating_point(s_val, yva, t)}
    if with_test:
        p_test = predict(Xte)
        s_test = attack_score(p_test)
        attack = (yte != NORMAL).astype(int)
        out["test"] = {
            **operating_point(s_test, yte, t),
            "detection_rate_95ci": bootstrap(p_test, yte, t, n=N_BOOT)["detection_rate_95ci"],
            "auroc": float(roc_auc_score(attack, s_test)),
            "average_precision": float(average_precision_score(attack, s_test)),
        }
    return out


def seed_summary(runs: list[dict]) -> dict:
    """Spread of the test detection rate (and FPR) across retraining seeds."""
    dr = np.array([r["test"]["detection_rate"] for r in runs])
    fpr = np.array([r["test"]["fpr"] for r in runs])
    return {"seeds": len(runs),
            "detection_rate_mean": float(dr.mean()), "detection_rate_sd": float(dr.std(ddof=1)) if len(dr) > 1 else 0.0,
            "detection_rate_range": [float(dr.min()), float(dr.max())],
            "fpr_mean": float(fpr.mean()), "fpr_range": [float(fpr.min()), float(fpr.max())]}


def best_on_val(grid_runs: list[dict]) -> dict:
    return max(grid_runs, key=lambda r: r["val"]["detection_rate"])


def run(level: str) -> dict:
    cols = ABLATION_LADDER[level]
    data = {}
    for s in ("train", "val", "test"):
        X, y = load_split(s)
        data[s] = (X[cols].to_numpy(np.float32), y)
    (Xtr, ytr), (Xva, yva), (Xte, yte) = data["train"], data["val"], data["test"]
    wtr = sample_weights(ytr)

    def timed(name, fit):
        t0 = time.time()
        predict, info = fit()
        info["train_seconds"] = round(time.time() - t0, 1)
        print(f"[{name}] trained in {info['train_seconds']}s", flush=True)
        return predict, info

    models = {}
    for name, fit in (("logistic_regression", lambda: fit_logistic(Xtr, ytr, wtr, cols)),
                      ("random_forest", lambda: fit_forest(Xtr, ytr, wtr))):
        predict, info = timed(name, fit)
        models[name] = {**info, **evaluate(predict, Xva, yva, Xte, yte)}

    seeds = []
    for seed in SEEDS:
        predict, info = timed(f"xgboost seed {seed}", lambda: fit_xgb(Xtr, ytr, wtr, Xva, yva, seed=seed, **DEPLOYED))
        seeds.append({"seed": seed, **info, **evaluate(predict, Xva, yva, Xte, yte)})
    models["xgboost_deployed_config"] = {**seeds[0], "note": f"seed {SEEDS[0]}; the served release's configuration"}

    # Tuning: validation only. Test is computed for the configuration
    # validation picks, and for nothing else.
    grid = []
    for cfg in GRID:
        if cfg == DEPLOYED:
            grid.append({**cfg, **{k: seeds[0][k] for k in ("best_iteration", "threshold", "val")}})
            continue
        predict, info = timed(f"xgboost eta={cfg['eta']} depth={cfg['max_depth']}",
                              lambda: fit_xgb(Xtr, ytr, wtr, Xva, yva, seed=SEEDS[0], **cfg))
        grid.append({**cfg, **info, **evaluate(predict, Xva, yva, Xte, yte, with_test=False)})
    pick = best_on_val(grid)
    picked = {k: pick[k] for k in ("eta", "max_depth")}
    if picked == DEPLOYED:
        picked_test = seeds[0]["test"]
    else:
        predict, _ = fit_xgb(Xtr, ytr, wtr, Xva, yva, seed=SEEDS[0], **picked)
        picked_test = evaluate(predict, Xva, yva, Xte, yte)["test"]

    return {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "xgboost_version": xgb.__version__,
        "level": level,
        "features": cols,
        "protocol": (f"threshold at {DEPLOY_TARGET_FPR:.0%} validation-benign FPR; test scored once; "
                     "tuning by validation detection only"),
        "models": models,
        "seed_variance": {"runs": seeds, "summary": seed_summary(seeds)},
        "tuning": {"grid": grid, "picked_on_val": picked, "picked_is_deployed": picked == DEPLOYED,
                   "picked_test": picked_test},
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--level", default="L6_live", choices=sorted(ABLATION_LADDER))
    args = ap.parse_args()
    report = run(args.level)
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name, m in report["models"].items():
        t = m["test"]
        print(f"{name:26s} test DR {t['detection_rate']:.4f} FPR {t['fpr']:.4f} AUROC {t['auroc']:.4f}")
    print("seeds:", json.dumps(report["seed_variance"]["summary"]))
    print("tuning pick:", report["tuning"]["picked_on_val"], "deployed?", report["tuning"]["picked_is_deployed"])
    print(f"wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
