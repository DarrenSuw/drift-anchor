"""scripts/sensor_thresholds.py: per-sensor thresholds from vouched-for days."""
import importlib.util
from pathlib import Path

import numpy as np
import pytest

from src.train_select import threshold_for_fpr as training_rule

_spec_file = importlib.util.spec_from_file_location(
    "sensor_thresholds", Path(__file__).resolve().parents[1] / "scripts" / "sensor_thresholds.py")
st = importlib.util.module_from_spec(_spec_file)
_spec_file.loader.exec_module(st)


@pytest.mark.parametrize("fpr", [0.001, 0.01, 0.05])
def test_threshold_rule_matches_training(fpr):
    s = np.random.default_rng(0).random(5000)
    assert st.threshold_for_fpr(s, fpr) == training_rule(s, fpr)
    assert (s >= st.threshold_for_fpr(s, fpr)).mean() <= fpr


def test_scores_per_sensor_drop_smoke_sensors_and_retried_flows():
    rows = [{"sensor_id": "lab", "flow_id": "a", "attack_score": 0.1},
            {"sensor_id": "lab", "flow_id": "a", "attack_score": 0.1},     # retried across midnight
            {"sensor_id": "lab", "flow_id": "b", "attack_score": 0.2},
            {"sensor_id": "e2e-ab12", "flow_id": "c", "attack_score": 0.9}]
    assert st.per_sensor_scores(rows) == {"lab": [0.1, 0.2]}


def _scores(n, hi):
    return list(np.linspace(0, hi, n))


def test_a_noisy_sensor_gets_a_higher_threshold_and_a_quiet_one_is_floored():
    scores = {"noisy": _scores(2000, 1.0), "quiet": _scores(2000, 0.5), "tiny": _scores(10, 1.0)}
    r = st.build_thresholds(scores, bundle_threshold=0.9, version="v", days=["2026-11-14"])
    assert r["sensors"]["noisy"]["threshold"] > 0.9
    assert r["sensors"]["noisy"]["alert_rate_at_this_threshold"] <= 0.01
    assert r["sensors"]["noisy"]["alert_rate_at_bundle_threshold"] > 0.09
    quiet = r["sensors"]["quiet"]
    assert quiet["threshold"] == 0.9 and quiet["floored_at_bundle_threshold"]  # never below the release
    assert quiet["fpr_quantile_threshold"] < 0.9
    assert "tiny" in r["skipped"] and "tiny" not in r["sensors"]


def test_allow_lower_and_the_sensor_filter():
    scores = {"quiet": _scores(2000, 0.5), "other": _scores(2000, 1.0)}
    r = st.build_thresholds(scores, 0.9, "v", [], allow_lower=True, only={"quiet"})
    assert list(r["sensors"]) == ["quiet"]
    assert r["sensors"]["quiet"]["threshold"] < 0.9 and not r["sensors"]["quiet"]["floored_at_bundle_threshold"]


def test_the_scorer_reads_what_the_script_writes(monkeypatch):
    """Round trip: the file this script writes is the file the scorer loads."""
    import json
    from unittest.mock import MagicMock

    from aws_lambda import scorer

    report = st.build_thresholds({"noisy": _scores(2000, 1.0)}, 0.9, "v1", ["2026-11-14"])
    body = MagicMock()
    body.read.return_value = json.dumps(report).encode()
    fake = MagicMock()
    fake.get_object.return_value = {"Body": body}
    monkeypatch.setattr(scorer, "s3", fake)
    monkeypatch.setattr(scorer, "_thresholds", None)
    loaded = scorer.get_sensor_thresholds("v1", now=1.0)
    assert loaded == {"noisy": report["sensors"]["noisy"]["threshold"]}
    assert fake.get_object.call_args.kwargs["Key"] == "references/v1/thresholds.json"
