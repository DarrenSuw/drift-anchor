"""
Class-order contract between training (LabelEncoder) and serving (bundle).

The model emits probabilities indexed by LabelEncoder code. LabelEncoder sorts
classes; config.ATTACK_CATEGORIES and the exported bundle must agree with it,
or every prediction is silently relabelled (index 6 = Normal once decoded as
"Generic").
"""
import json
import pickle
from pathlib import Path

import pytest
from sklearn.preprocessing import LabelEncoder

from src.config import ATTACK_CATEGORIES, ENCODER_PATH, MODELS_DIR

BUNDLE_JSON = MODELS_DIR / "bundles" / "xgb-live-v2.1" / "bundle.json"


def test_config_matches_label_encoder_order():
    le = LabelEncoder().fit(list(reversed(ATTACK_CATEGORIES)))
    assert le.classes_.tolist() == ATTACK_CATEGORIES
    assert ATTACK_CATEGORIES[6] == "Normal"


@pytest.mark.skipif(not Path(ENCODER_PATH).exists(), reason="trained encoder not present")
def test_config_matches_saved_encoder():
    with open(ENCODER_PATH, "rb") as f:
        le = pickle.load(f)
    assert le.classes_.tolist() == ATTACK_CATEGORIES


@pytest.mark.skipif(not BUNDLE_JSON.exists(), reason="exported bundle not present")
def test_exported_bundle_class_order():
    spec = json.loads(BUNDLE_JSON.read_text())
    assert spec["class_names"] == ATTACK_CATEGORIES
