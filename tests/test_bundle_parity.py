"""
Training/serving parity for the released inference bundle.

Runs only where the gitignored artifacts exist (data/processed, models/):
  1. bundle.transform(raw test rows) == preprocess.py output for the level
  2. serving-path decision reproduces the recorded test operating point and
     macro F1 from results/eval_v2.json (threshold chosen on validation)
  3. TreeSHAP contributions sum to the margin
Regenerate with `python -m src.export_bundle --version <v>`.
"""
import json

import numpy as np
import pandas as pd
import pytest
from sklearn.metrics import f1_score

from src.config import MODELS_DIR, PROCESSED_DIR, RESULTS_DIR

VERSION = "xgb-live-v2.1"
BUNDLE_DIR = MODELS_DIR / "bundles" / VERSION
RAW_TEST = PROCESSED_DIR / "test.parquet"
L0_TEST = PROCESSED_DIR / "L0_full_test.parquet"
Y_TEST = PROCESSED_DIR / "y_test.parquet"
EVAL = RESULTS_DIR / "eval_v2.json"

pytestmark = pytest.mark.skipif(
    not all(p.exists() for p in (BUNDLE_DIR / "bundle.json", RAW_TEST, L0_TEST, Y_TEST, EVAL)),
    reason="local training artifacts / bundle not present",
)


@pytest.fixture(scope="module")
def bundle():
    from src.inference.bundle import InferenceBundle
    return InferenceBundle.load(BUNDLE_DIR)


@pytest.fixture(scope="module")
def recorded(bundle):
    return json.loads(EVAL.read_text())["levels"][bundle.metadata["ablation_level"]]


@pytest.fixture(scope="module")
def raw_records(bundle):
    return pd.read_parquet(RAW_TEST)[bundle.feature_names].to_dict(orient="records")


@pytest.fixture(scope="module")
def proba(bundle, raw_records):
    return bundle.predict_proba(bundle.transform(raw_records))


def test_transform_matches_preprocess(bundle, raw_records):
    expected = pd.read_parquet(L0_TEST)[bundle.feature_names].to_numpy(dtype=np.float32)
    np.testing.assert_allclose(bundle.transform(raw_records), expected, rtol=1e-6, atol=1e-6)


def test_serving_decision_reproduces_recorded_operating_point(bundle, recorded, proba):
    y = pd.read_parquet(Y_TEST)["class_name"].to_numpy()
    op = recorded["test"]["operating_points"][str(recorded["decision"]["target_fpr"])]
    assert bundle.threshold == op["threshold"]
    alert = bundle.attack_score(proba) >= bundle.threshold
    benign = y == bundle.benign_class
    assert alert[~benign].mean() == pytest.approx(op["detection_rate"], abs=1e-9)
    assert alert[benign].mean() == pytest.approx(op["fpr"], abs=1e-9)


def test_serving_path_reproduces_recorded_macro_f1(bundle, recorded, proba):
    y = pd.read_parquet(Y_TEST)["class_name"].to_numpy()
    pred = np.array(bundle.class_names)[proba.argmax(axis=1)]
    assert f1_score(y, pred, average="macro") == pytest.approx(recorded["test"]["macro_f1"], abs=1e-6)


def test_calibration_is_monotone(bundle):
    s = np.linspace(0, 1, 101)
    assert np.all(np.diff(bundle.attack_probability(s)) >= 0)


def test_contributions_sum_to_margin(bundle, raw_records):
    X = bundle.transform(raw_records[:20])
    contribs = bundle.contributions(X)
    margin = bundle.booster.predict(
        bundle._dmatrix(X), output_margin=True, iteration_range=bundle.iteration_range
    ).reshape(len(X), len(bundle.class_names))
    np.testing.assert_allclose(contribs.sum(axis=2), margin, rtol=1e-3, atol=1e-3)
