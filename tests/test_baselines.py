"""src/baselines.py: baselines, seed variance and tuning under the deployed protocol."""
import numpy as np
import pytest
from sklearn.linear_model import LogisticRegression

from src import baselines as bl
from src import leave_one_out as loo
from src.config import ATTACK_CATEGORIES, NUM_CLASSES
from src.train_select import NORMAL

DOS = ATTACK_CATEGORIES.index("DoS")


def test_linear_features_one_hot_categoricals_and_log_scale_numerics():
    cols = ["sbytes", "proto", "dur"]
    X = np.array([[1000.0, 0, 0.5], [-10.0, 1, 2.0], [0.0, 1, 0.0]], dtype=np.float32)
    f = bl.LinearFeatures(cols).fit(X)
    Z = f.transform(X)
    assert Z.shape == (3, 2 + 2)  # two numerics, proto one-hot over {0, 1}
    assert np.allclose(Z[:, :2].mean(axis=0), 0, atol=1e-6)  # standardised on train
    unseen = f.transform(np.array([[5.0, -1, 1.0]], dtype=np.float32))  # -1: category unseen in train
    assert unseen[0, 2:].sum() == 0  # ignored, not an error
    assert bl.LinearFeatures.signed_log(np.array([-np.e + 1, 0.0, np.e - 1])) == pytest.approx([-1, 0, 1])


def test_full_proba_puts_columns_at_their_class_index():
    """A model that never saw some classes still returns all ten columns in
    contract order, so 1 - P(Normal) reads the right column."""
    rng = np.random.default_rng(0)
    X = rng.normal(size=(60, 2))
    y = np.array([NORMAL] * 30 + [DOS] * 30)
    model = LogisticRegression().fit(X, y)
    proba = bl._full_proba(model, X)
    assert proba.shape == (60, NUM_CLASSES)
    assert list(model.classes_) == [DOS, NORMAL]  # sorted, not the order seen
    assert np.allclose(proba[:, model.classes_], model.predict_proba(X))
    assert np.allclose(1 - proba[:, NORMAL], model.predict_proba(X)[:, 0])
    assert np.allclose(np.delete(proba, [NORMAL, DOS], axis=1), 0)


def test_evaluate_sets_the_threshold_on_validation_only():
    yva = np.array([NORMAL] * 100 + [DOS] * 10)
    yte = np.array([NORMAL] * 100 + [DOS] * 10)
    Xva = np.arange(110, dtype=float)[:, None]
    Xte = Xva + 0.5

    def predict(X):  # attack score rises with X; attacks sit above every benign row
        s = X[:, 0] / 110.0
        p = np.zeros((len(X), NUM_CLASSES))
        p[:, NORMAL], p[:, DOS] = 1 - s, s
        return p
    out = bl.evaluate(predict, Xva, yva, Xte, yte)
    assert out["val"]["fpr"] <= 0.01
    assert out["test"]["detection_rate"] == 1.0
    assert out["test"]["auroc"] == pytest.approx(1.0) and out["test"]["average_precision"] == pytest.approx(1.0)
    assert "test" not in bl.evaluate(predict, Xva, yva, Xte, yte, with_test=False)


def test_seed_summary_and_tuning_pick():
    runs = [{"test": {"detection_rate": d, "fpr": 0.01}} for d in (0.77, 0.78, 0.76)]
    s = bl.seed_summary(runs)
    assert s["detection_rate_mean"] == pytest.approx(0.77)
    assert s["detection_rate_sd"] == pytest.approx(0.01)
    assert s["detection_rate_range"] == [0.76, 0.78]
    grid = [{"eta": 0.05, "max_depth": 6, "val": {"detection_rate": 0.7}},
            {"eta": 0.1, "max_depth": 8, "val": {"detection_rate": 0.8}}]
    assert bl.best_on_val(grid)["max_depth"] == 8


def test_xgb_params_match_the_other_studies():
    """Same configuration as src.leave_one_out (and src.train_select) apart
    from what this study varies."""
    p = bl.xgb_params(eta=0.05, max_depth=6, seed=loo.PARAMS["seed"])
    assert p == loo.PARAMS
    assert bl.DEPLOYED in bl.GRID
