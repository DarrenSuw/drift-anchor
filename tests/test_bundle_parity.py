"""
Training/serving parity for the exported inference bundle.

Runs only where the gitignored artifacts exist (data/processed, models/):
  1. bundle.transform(raw test rows) == preprocess.py output (L0_full_test)
  2. bundle.predict_proba == XGBClassifier.predict_proba (the training object)
  3. Macro F1 through the serving path reproduces the recorded L0 metric
Regenerate the bundle with `python -m src.export_bundle` before running.
"""
import json
import pickle
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.metrics import f1_score

from src.config import BASELINE_FEATURES, BASELINE_MODEL_PATH, METRICS_PATH, PROCESSED_DIR, MODELS_DIR

BUNDLE_DIR = MODELS_DIR / "bundles" / "xgb-l0-v1"
RAW_TEST = PROCESSED_DIR / "test.parquet"
L0_TEST = PROCESSED_DIR / "L0_full_test.parquet"
Y_TEST = PROCESSED_DIR / "y_test.parquet"

pytestmark = pytest.mark.skipif(
    not all(p.exists() for p in (BUNDLE_DIR / "bundle.json", RAW_TEST, L0_TEST, Y_TEST, BASELINE_MODEL_PATH)),
    reason="local training artifacts / bundle not present",
)


@pytest.fixture(scope="module")
def bundle():
    from src.inference.bundle import InferenceBundle
    return InferenceBundle.load(BUNDLE_DIR)


@pytest.fixture(scope="module")
def raw_records():
    df = pd.read_parquet(RAW_TEST)[BASELINE_FEATURES]
    return df.to_dict(orient="records")


@pytest.fixture(scope="module")
def X_train_side():
    return pd.read_parquet(L0_TEST)[BASELINE_FEATURES].to_numpy(dtype=np.float32)


def test_transform_matches_preprocess(bundle, raw_records, X_train_side):
    X_serve = bundle.transform(raw_records)
    assert X_serve.shape == X_train_side.shape
    np.testing.assert_allclose(X_serve, X_train_side, rtol=1e-6, atol=1e-6)


def test_probabilities_match_training_classifier(bundle, X_train_side):
    with open(BASELINE_MODEL_PATH, "rb") as f:
        clf = pickle.load(f)
    n = 3000  # subset keeps the test fast; full split is covered by the F1 test
    expected = clf.predict_proba(X_train_side[:n])
    got = bundle.predict_proba(X_train_side[:n])
    np.testing.assert_allclose(got, expected, rtol=1e-5, atol=1e-6)


def test_serving_path_reproduces_recorded_macro_f1(bundle, raw_records):
    y_true = pd.read_parquet(Y_TEST)["class_name"].to_numpy()
    proba = bundle.predict_proba(bundle.transform(raw_records))
    y_pred = np.array(bundle.class_names)[proba.argmax(axis=1)]
    macro = f1_score(y_true, y_pred, average="macro")
    recorded = json.loads(Path(METRICS_PATH).read_text())["L0_full"]["macro_f1"]
    assert macro == pytest.approx(recorded, abs=1e-5)


def test_contributions_sum_to_margin(bundle, X_train_side):
    X = X_train_side[:20]
    contribs = bundle.contributions(X)
    margin = bundle.booster.predict(
        bundle._dmatrix(X), output_margin=True, iteration_range=bundle.iteration_range
    ).reshape(len(X), len(bundle.class_names))
    np.testing.assert_allclose(contribs.sum(axis=2), margin, rtol=1e-3, atol=1e-3)
