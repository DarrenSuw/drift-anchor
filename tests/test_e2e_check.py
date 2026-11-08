"""The post-deploy smoke check must catch a wrong explanation, not just a missing one."""
import importlib.util
from pathlib import Path

import numpy as np
import pytest

_spec = importlib.util.spec_from_file_location(
    "e2e_check", Path(__file__).resolve().parents[1] / "scripts" / "e2e_check.py")
e2e = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(e2e)

NAMES = [f"f{i}" for i in range(8)]
LOCAL = np.array([3.0, 2.0, 1.0, 0.5, 0.25, 0.25, 0.0, -1.0])  # f4/f5 tie for 5th


def _top(*pairs):
    return [{"feature": f, "shap": v} for f, v in pairs]


def test_offline_top_features_pass():
    cloud = _top(("f0", 3.0), ("f1", 2.0), ("f2", 1.0), ("f3", 0.5), ("f4", 0.25))
    assert e2e.explanation_problem(cloud, LOCAL, NAMES) is None


def test_tied_feature_swap_still_passes():
    cloud = _top(("f0", 3.0), ("f1", 2.0), ("f2", 1.0), ("f3", 0.5), ("f5", 0.25))
    assert e2e.explanation_problem(cloud, LOCAL, NAMES) is None


@pytest.mark.parametrize("cloud, why", [
    (_top(("f0", 3.0), ("f1", 2.0), ("f2", 1.0), ("f3", 0.5), ("f6", 0.0)), "not in the offline top"),
    (_top(("f0", 3.0), ("f1", 2.5), ("f2", 1.0), ("f3", 0.5), ("f4", 0.25)), "vs offline"),
    (_top(("f0", 3.0), ("f1", 2.0)), "expected 5"),
    (_top(("f0", 3.0), ("f1", 2.0), ("f2", 1.0), ("f3", 0.5), ("zz", 0.25)), "unknown feature"),
])
def test_wrong_explanations_fail(cloud, why):
    assert why in e2e.explanation_problem(cloud, LOCAL, NAMES)


def test_feature_comparison_allows_storage_rounding_only():
    sent = {"dur": 0.123456789, "proto": "tcp", "spkts": 4, "rate": float("nan")}
    assert e2e.same_features({"dur": 0.123457, "proto": "tcp", "spkts": 4, "rate": None}, sent)
    assert not e2e.same_features({"dur": 0.1235, "proto": "tcp", "spkts": 4, "rate": None}, sent)
    assert not e2e.same_features({"dur": 0.123457, "proto": "udp", "spkts": 4, "rate": None}, sent)
    assert not e2e.same_features({"dur": 0.123457, "proto": "tcp", "spkts": 4}, sent)
    assert not e2e.same_features(None, sent)
    # Rounding moves a value by < 1e-6 whatever its size; a large value that
    # changed by 1 is a different flow, not a rounding artefact.
    assert not e2e.same_features({"sbytes": 1000001}, {"sbytes": 1000000})
    assert e2e.same_features({"sbytes": 1000000.0000004}, {"sbytes": 1000000})
