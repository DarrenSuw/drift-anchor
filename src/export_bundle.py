"""
Export the trained model + fitted transforms as a serving bundle.

    python -m src.export_bundle [--version xgb-l0-v1]

Reads (local, gitignored):
    models/xgboost_baseline_v1.pkl   XGBClassifier (best ablation level)
    models/cat_encoder_v1.pkl        OrdinalEncoder(proto, service)
    models/state_encoder_v1.pkl      OrdinalEncoder(state)
    models/scaler_v1.pkl             RobustScaler
    models/encoder_v1.pkl            LabelEncoder (class order)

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

import xgboost as xgb

from src.config import (
    BASELINE_FEATURES,
    BASELINE_MODEL_PATH,
    CAT_ENCODER_PATH,
    ENCODER_PATH,
    MODELS_DIR,
    SCALER_PATH,
    STATE_ENCODER_PATH,
)
from src.inference.bundle import BUNDLE_SCHEMA, InferenceBundle


def _load(path: Path):
    with open(path, "rb") as f:
        return pickle.load(f)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def export(version: str, out_root: Path = MODELS_DIR / "bundles") -> Path:
    clf = _load(BASELINE_MODEL_PATH)
    cat_enc = _load(CAT_ENCODER_PATH)
    state_enc = _load(STATE_ENCODER_PATH)
    scaler = _load(SCALER_PATH)
    label_enc = _load(ENCODER_PATH)

    booster = clf.get_booster()
    n_features = booster.num_features()
    if n_features != len(BASELINE_FEATURES):
        raise SystemExit(
            f"Saved model has {n_features} features; this exporter supports the "
            f"L0_full feature set ({len(BASELINE_FEATURES)}). Re-train or extend the exporter."
        )
    best_iteration = int(clf.best_iteration)
    class_names = label_enc.classes_.tolist()

    categorical: dict[str, list[str]] = {}
    for enc in (cat_enc, state_enc):
        for col, cats in zip(enc.feature_names_in_.tolist(), enc.categories_):
            categorical[col] = [str(c) for c in cats.tolist()]

    spec = {
        "schema": BUNDLE_SCHEMA,
        "version": version,
        "feature_names": list(BASELINE_FEATURES),
        "class_names": class_names,
        "categorical": categorical,
        "scaler": {
            "columns": scaler.feature_names_in_.tolist(),
            "center": scaler.center_.tolist(),
            "scale": scaler.scale_.tolist(),
        },
        "best_iteration": best_iteration,
        "metadata": {
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ablation_level": "L0_full",
            "source_model_sha256": _sha256(BASELINE_MODEL_PATH),
            "num_boosted_rounds": booster.num_boosted_rounds(),
            # Serving must run this XGBoost version or newer (checked at load).
            "xgboost_version": xgb.__version__,
        },
    }

    out_dir = out_root / version
    out_dir.mkdir(parents=True, exist_ok=True)
    booster.feature_names = list(BASELINE_FEATURES)
    booster.set_attr(
        class_names=json.dumps(class_names),
        bundle_version=version,
        best_iteration=str(best_iteration),
    )
    booster.save_model(str(out_dir / "model.ubj"))
    (out_dir / "bundle.json").write_text(json.dumps(spec, indent=2), encoding="utf-8")

    InferenceBundle.load(out_dir)  # round-trip validation
    return out_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--version", default="xgb-l0-v1")
    args = parser.parse_args()
    out_dir = export(args.version)
    print(f"Bundle written to {out_dir}")


if __name__ == "__main__":
    main()
