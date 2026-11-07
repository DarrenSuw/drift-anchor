"""Shared fixtures: a tiny but real inference bundle for handler tests."""
import json
import os

import numpy as np
import pytest
import xgboost as xgb

os.environ.setdefault("AWS_DEFAULT_REGION", "ap-southeast-1")

from src.config import ATTACK_CATEGORIES, BASELINE_FEATURES  # noqa: E402

THRESHOLD = 0.5
CATEGORICAL = {"proto": ["tcp", "udp"], "service": ["-", "http"], "state": ["FIN", "INT"]}


def raw_features(dur: float, proto: str = "tcp") -> dict:
    """A complete raw feature dict whose class is decided by `dur`."""
    feats = {name: 0.0 for name in BASELINE_FEATURES}
    feats.update(dur=dur, proto=proto, service="-", state="FIN")
    return feats


@pytest.fixture(scope="session")
def tiny_bundle_dir(tmp_path_factory):
    """
    10-class booster where class = floor(dur * 10): dur=0.65 -> index 6
    (Normal), dur=0.35 -> index 3 (Exploits). Identity scaler on 'dur'.
    """
    rng = np.random.default_rng(0)
    n = 4000
    X = np.zeros((n, len(BASELINE_FEATURES)), dtype=np.float32)
    dur_idx = BASELINE_FEATURES.index("dur")
    X[:, dur_idx] = rng.uniform(0, 1, n)
    y = np.minimum((X[:, dur_idx] * 10).astype(int), 9)
    dtrain = xgb.DMatrix(X, label=y, feature_names=BASELINE_FEATURES)
    booster = xgb.train(
        {"objective": "multi:softprob", "num_class": 10, "max_depth": 3, "eta": 0.5},
        dtrain, num_boost_round=30,
    )
    out = tmp_path_factory.mktemp("bundle")
    booster.save_model(str(out / "model.ubj"))
    (out / "bundle.json").write_text(json.dumps({
        "schema": "drift-anchor/inference-bundle/v2",
        "version": "test-v1",
        "feature_names": BASELINE_FEATURES,
        "class_names": ATTACK_CATEGORIES,
        "categorical": CATEGORICAL,
        "scaler": {"columns": ["dur"], "center": [0.0], "scale": [1.0]},
        "best_iteration": 29,
        "decision": {
            "benign_class": "Normal",
            "threshold": THRESHOLD,
            "calibration": {"x": [0.0, 1.0], "y": [0.0, 1.0]},
        },
        "reference": {
            "features": {
                "dur": {"type": "numeric", "edges": [0.25, 0.5, 0.75],
                        "proportions": [0.25, 0.25, 0.25, 0.25]},
                "proto": {"type": "categorical", "categories": ["tcp", "udp"],
                          "proportions": [0.5, 0.5, 0.0]},
            },
            "attack_score": {"type": "numeric", "edges": [0.5], "proportions": [0.5, 0.5]},
        },
        "metadata": {},
    }))
    return out
