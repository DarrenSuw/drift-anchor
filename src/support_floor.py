"""
A support floor for categorical values: a candidate fix for a dataset
artefact that the cross-dataset evaluation exposed.

    python -m src.support_floor

The finding (scripts/cic_ids2018.py, on CSE-CIC-IDS2018's ordinary hosts):
most of the served model's false alerts on modern benign traffic are TLS
flows. In UNSW-NB15's training split all 63 flows with service `ssl` are
attacks, and so are all 18 `dhcp` flows. A tree model learns "this value
means attack" from a few dozen rows, and on a network where most traffic
is TLS, that becomes thousands of false alerts a day.

The rule, fixed before its effect on any held-out data was looked at:
a categorical value with fewer than MIN_SUPPORT training rows carries too
little evidence to be a feature on its own, so it is treated as unknown,
exactly as a value never seen in training already is (code -1; the
serving transform maps unknown categories to -1, so this needs no serving
change, only a vocabulary with those entries masked).

Everything else is the deployed protocol: L6_live features, the same
hyperparameters, capped class weights and seed, threshold at 1%
validation-benign FPR, test scored once. Compared with the deployed
configuration retrained the same way (src.baselines, seed 42).

Outcome (scripts/cic_false_alarms.py): retraining the deployed recipe with
no mask lowers the false alarms just as far, so the gain over the release
is retraining variation; the false alarms come from the flows' shape.

Writes results/support_floor.json and models/candidates/support_floor/
(model.ubj, candidate.json) for scripts/cic_ids2018.py to score.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

import numpy as np

from src.baselines import DEPLOYED, evaluate, fit_xgb
from src.config import ABLATION_LADDER, ATTACK_CATEGORIES, MODELS_DIR, RANDOM_SEED, RESULTS_DIR
from src.train_select import NORMAL, load_split, sample_weights

MIN_SUPPORT = 100
LEVEL = "L6_live"
CATEGORICAL = ("proto", "service", "state")
OUT_PATH = RESULTS_DIR / "support_floor.json"
CANDIDATE_DIR = MODELS_DIR / "candidates" / "support_floor"
SOURCE_BUNDLE = "xgb-live-v2.1"  # whose encoding and scaling the training splits carry
UNKNOWN = -1.0


def rare_codes(X: np.ndarray, columns: list[str], categorical=CATEGORICAL,
               min_support: int = MIN_SUPPORT) -> dict[str, list[int]]:
    """Per categorical column, the codes with fewer than min_support rows in X
    (training data only). Codes already unknown (-1) are left alone."""
    out = {}
    for col in categorical:
        if col not in columns:
            continue
        codes, counts = np.unique(X[:, columns.index(col)], return_counts=True)
        out[col] = sorted(int(c) for c, n in zip(codes, counts) if n < min_support and c != UNKNOWN)
    return out


def mask_rare(X: np.ndarray, columns: list[str], rare: dict[str, list[int]]) -> np.ndarray:
    """A copy of X with every rare code replaced by the unknown code."""
    X = X.copy()
    for col, codes in rare.items():
        if codes:
            j = columns.index(col)
            X[np.isin(X[:, j], codes), j] = UNKNOWN
    return X


def describe(rare: dict[str, list[int]], vocab: dict[str, list[str]], X: np.ndarray, y: np.ndarray,
             columns: list[str]) -> list[dict]:
    """Which values are masked, with their training support and attack share."""
    rows = []
    for col, codes in rare.items():
        j = columns.index(col)
        for c in codes:
            m = X[:, j] == c
            rows.append({"column": col, "value": vocab[col][c] if 0 <= c < len(vocab[col]) else str(c),
                         "train_rows": int(m.sum()), "train_attack_share": float((y[m] != NORMAL).mean())})
    return rows


def main() -> None:
    cols = ABLATION_LADDER[LEVEL]
    data = {}
    for s in ("train", "val", "test"):
        X, y = load_split(s)
        data[s] = (X[cols].to_numpy(np.float32), y)
    (Xtr, ytr), (Xva, yva), (Xte, yte) = data["train"], data["val"], data["test"]
    rare = rare_codes(Xtr, cols)
    source = json.loads((MODELS_DIR / "bundles" / SOURCE_BUNDLE / "bundle.json").read_text())
    vocab = source["categorical"]
    masked = describe(rare, vocab, Xtr, ytr, cols)
    print("masking:", [(m["column"], m["value"], m["train_rows"]) for m in masked], flush=True)

    Xtr_m, Xva_m, Xte_m = (mask_rare(X, cols, rare) for X in (Xtr, Xva, Xte))
    predict, info = fit_xgb(Xtr_m, ytr, sample_weights(ytr), Xva_m, yva, seed=RANDOM_SEED, **DEPLOYED)
    candidate = {**info, **evaluate(predict, Xva_m, yva, Xte_m, yte)}
    baseline = json.loads((RESULTS_DIR / "baselines.json").read_text())["models"]["xgboost_deployed_config"]

    # Save the candidate so the cross-dataset evaluation can score it.
    CANDIDATE_DIR.mkdir(parents=True, exist_ok=True)
    predict.booster.save_model(str(CANDIDATE_DIR / "model.ubj"))
    masked_vocab = {col: [f"<rare:{v}>" if i in rare.get(col, []) else v for i, v in enumerate(vals)]
                    for col, vals in vocab.items()}
    (CANDIDATE_DIR / "candidate.json").write_text(json.dumps({
        "threshold": candidate["threshold"], "feature_names": cols, "categorical": masked_vocab,
        "class_names": ATTACK_CATEGORIES, "best_iteration": info["best_iteration"],
        # Scored only next to the release whose transform it was trained in.
        "source_bundle": SOURCE_BUNDLE, "source_model_sha256": source["metadata"]["model_sha256"]},
        indent=2), encoding="utf-8")

    report = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "rule": f"categorical values with fewer than {MIN_SUPPORT} training rows are treated as unknown (-1)",
        "min_support": MIN_SUPPORT,
        "masked_values": masked,
        "candidate": candidate,
        "deployed_config": {k: baseline[k] for k in ("threshold", "val", "test")},
        "delta_test_detection": candidate["test"]["detection_rate"] - baseline["test"]["detection_rate"],
        "delta_test_fpr": candidate["test"]["fpr"] - baseline["test"]["fpr"],
    }
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    c, b = candidate["test"], baseline["test"]
    print(f"candidate test DR {c['detection_rate']:.4f} FPR {c['fpr']:.4f}  |  deployed config DR "
          f"{b['detection_rate']:.4f} FPR {b['fpr']:.4f}")
    print(f"wrote {OUT_PATH} and {CANDIDATE_DIR}")


if __name__ == "__main__":
    main()
