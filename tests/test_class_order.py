"""
Class-order contract between training (LabelEncoder) and serving (scorer).

The model emits probabilities indexed by LabelEncoder code. LabelEncoder sorts
classes, so the serving decode list must be sorted too. These tests pin that
contract so a reorder of config.ATTACK_CATEGORIES fails CI instead of silently
relabelling every prediction.
"""
import json
import os
import pickle
from pathlib import Path

import numpy as np
import pytest
from sklearn.preprocessing import LabelEncoder

from src.config import ATTACK_CATEGORIES, ENCODER_PATH

os.environ.setdefault("AWS_DEFAULT_REGION", "ap-southeast-1")
from src.aws_lambda import scorer  # noqa: E402  (needs region set first)


def test_config_matches_label_encoder_order():
    le = LabelEncoder().fit(list(reversed(ATTACK_CATEGORIES)))
    assert le.classes_.tolist() == ATTACK_CATEGORIES


@pytest.mark.skipif(not Path(ENCODER_PATH).exists(), reason="trained encoder not present")
def test_config_matches_saved_encoder():
    with open(ENCODER_PATH, "rb") as f:
        le = pickle.load(f)
    assert le.classes_.tolist() == ATTACK_CATEGORIES


class _FakeBooster:
    """Stands in for xgb.Booster: one-hot prediction at a chosen index."""

    def __init__(self, hot_index, class_names_attr=None):
        self.hot_index = hot_index
        self._attr = class_names_attr

    def predict(self, dmatrix):
        proba = np.zeros((1, len(ATTACK_CATEGORIES)), dtype=np.float32)
        proba[0, self.hot_index] = 1.0
        return proba

    def attr(self, key):
        return self._attr if key == "class_names" else None


@pytest.fixture
def fake_model(monkeypatch):
    def _install(booster):
        monkeypatch.setattr(scorer, "model", booster)
        return booster
    return _install


@pytest.mark.parametrize("cls", ATTACK_CATEGORIES)
def test_scorer_decodes_each_label_encoder_index(fake_model, cls):
    le_index = ATTACK_CATEGORIES.index(cls)
    fake_model(_FakeBooster(le_index))
    name, confidence, proba = scorer.run_inference({})
    assert name == cls
    assert confidence == 1.0
    assert list(proba) == ATTACK_CATEGORIES


def test_normal_index_decodes_to_normal(fake_model):
    # Regression: index 6 used to decode to "Generic".
    fake_model(_FakeBooster(6))
    name, _, _ = scorer.run_inference({})
    assert name == "Normal"


def test_model_class_names_attribute_takes_precedence(fake_model):
    custom = [f"c{i}" for i in range(len(ATTACK_CATEGORIES))]
    fake_model(_FakeBooster(3, class_names_attr=json.dumps(custom)))
    name, _, _ = scorer.run_inference({})
    assert name == "c3"


def test_class_count_mismatch_raises(fake_model):
    fake_model(_FakeBooster(0, class_names_attr=json.dumps(["a", "b"])))
    with pytest.raises(ValueError, match="classes"):
        scorer.run_inference({})
