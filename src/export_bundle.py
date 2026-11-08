"""
Export a trained ablation level as a serving bundle.

    python -m src.export_bundle --level L6_live --version xgb-live-v2.1

Reads (local, gitignored):
    models/levels/<level>.ubj        booster from src.train_select
    results/eval_v2.json             validation-chosen threshold + calibration
    models/cat_encoder_v1.pkl        OrdinalEncoder(proto, service)
    models/state_encoder_v1.pkl      OrdinalEncoder(state)
    models/scaler_v1.pkl             RobustScaler (per-column; subset by level)
    data/processed/train.parquet     raw training values -> drift reference

Writes models/bundles/<version>/{model.ubj, bundle.json}. Pickles never
leave this machine: the Lambda only sees native XGBoost + JSON.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pickle
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import xgboost as xgb

from src.config import (
    ABLATION_LADDER,
    ATTACK_CATEGORIES,
    CAT_ENCODER_PATH,
    MODELS_DIR,
    PROCESSED_DIR,
    SCALER_PATH,
    STATE_ENCODER_PATH,
)
from src.inference.bundle import BUNDLE_SCHEMA, InferenceBundle
from src.inference.drift import categorical_reference, numeric_reference
from src.train_select import EVAL_PATH, LEVELS_DIR


def _load(path: Path):
    with open(path, "rb") as f:
        return pickle.load(f)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def drift_reference(features: list[str], categorical: set[str], decision: dict) -> dict:
    raw = pd.read_parquet(PROCESSED_DIR / "train.parquet", columns=features)
    refs = {f: categorical_reference(raw[f]) if f in categorical else numeric_reference(raw[f].to_numpy())
            for f in features}
    hist = decision["val_score_histogram"]
    counts = np.asarray(hist["counts"], dtype=np.float64)
    score_ref = {"type": "numeric", "edges": hist["edges"][1:-1],
                 "proportions": (counts / counts.sum()).tolist()}
    return {"source": "train split (features), val split (attack_score)",
            "features": refs, "attack_score": score_ref}


def export(level: str, version: str, out_root: Path = MODELS_DIR / "bundles") -> Path:
    report = json.loads(EVAL_PATH.read_text())
    result = report["levels"][level]
    features = list(ABLATION_LADDER[level])
    if result["features"] != features:
        raise SystemExit(f"{EVAL_PATH.name} was produced for a different {level} feature list")

    model_path = LEVELS_DIR / f"{level}.ubj"
    # run_level writes the booster before the report, so an interrupted or
    # partial retrain can leave a newer model beside an older threshold and
    # calibration. Export only the pair that was evaluated together.
    trained_sha = _sha256(model_path)
    recorded_sha = result.get("model_sha256")
    if recorded_sha and recorded_sha != trained_sha:
        raise SystemExit(
            f"{model_path.name} (sha256 {trained_sha[:12]}) is not the model "
            f"{EVAL_PATH.name} was written for (sha256 {recorded_sha[:12]}): "
            f"re-run python -m src.train_select --levels {level}"
        )

    booster = xgb.Booster()
    booster.load_model(str(model_path))
    best_iteration = int(booster.attr("best_iteration"))

    categorical: dict[str, list[str]] = {}
    for enc in (_load(CAT_ENCODER_PATH), _load(STATE_ENCODER_PATH)):
        for col, cats in zip(enc.feature_names_in_.tolist(), enc.categories_):
            if col in features:
                categorical[col] = [str(c) for c in cats.tolist()]

    scaler = _load(SCALER_PATH)
    keep = [i for i, c in enumerate(scaler.feature_names_in_) if c in features]

    decision = result["decision"]
    spec = {
        "schema": BUNDLE_SCHEMA,
        "version": version,
        "feature_names": features,
        "class_names": list(ATTACK_CATEGORIES),
        "categorical": categorical,
        "scaler": {
            "columns": [str(scaler.feature_names_in_[i]) for i in keep],
            "center": [float(scaler.center_[i]) for i in keep],
            "scale": [float(scaler.scale_[i]) for i in keep],
        },
        "best_iteration": best_iteration,
        "decision": {
            "benign_class": "Normal",
            "score": decision["score"],
            "threshold": decision["threshold"],
            "target_fpr": decision["target_fpr"],
            "calibration": decision["calibration"],
        },
        "reference": drift_reference(features, set(categorical), decision),
        "metadata": {
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ablation_level": level,
            "selection": report["selection_metric"],
            "val_operating_point": result["val"]["operating_points"][str(decision["target_fpr"])],
            "test_operating_point": result["test"]["operating_points"][str(decision["target_fpr"])],
            "test_macro_f1": result["test"]["macro_f1"],
            "source_model_sha256": trained_sha,
            # Serving must run this XGBoost version or newer (checked at load).
            "xgboost_version": xgb.__version__,
        },
    }

    out_dir = out_root / version
    out_dir.mkdir(parents=True, exist_ok=True)
    booster.set_attr(bundle_version=version)
    booster.save_model(str(out_dir / "model.ubj"))
    # Written after the model exists so the spec names the exact file it
    # belongs to; InferenceBundle.load refuses any other pairing.
    spec["metadata"]["model_sha256"] = _sha256(out_dir / "model.ubj")
    (out_dir / "bundle.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")

    InferenceBundle.load(out_dir)  # round-trip validation
    return out_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--level", help="ablation level (default: the validation-selected deployable)")
    parser.add_argument("--version", required=True, help="bundle version, e.g. xgb-live-v2.1")
    args = parser.parse_args()
    level = args.level or json.loads(EVAL_PATH.read_text())["selected_deployable"]
    out_dir = export(level, args.version)
    print(f"Bundle {args.version} ({level}) written to {out_dir}")


if __name__ == "__main__":
    main()
