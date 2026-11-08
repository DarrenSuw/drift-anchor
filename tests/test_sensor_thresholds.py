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


def test_threshold_clears_the_logs_rounding():
    """Review regression: the log keeps 6 decimals, the scorer compares raw
    scores. Flows logged at v may really score up to v + 5e-7; a threshold
    just above v would let all of them alert."""
    logged = np.array([0.5] * 50 + [0.1] * 950)          # 5% at one repeated value
    t = st.threshold_for_fpr(logged, 0.01, resolution=st.LOG_RESOLUTION)
    real = 0.5 + 4.9e-7                                   # rounds to 0.5 in the log
    assert round(real, 6) == 0.5 and t > real
    assert st.threshold_for_fpr(np.array([1.0] * 10), 0.01, resolution=1e-6) == 1.0  # stays a valid threshold


def test_updating_one_sensor_keeps_the_others():
    old = st.build_thresholds({"a": _scores(2000, 1.0), "b": _scores(2000, 1.0)}, 0.9, "v", [])
    new = st.build_thresholds({"b": _scores(2000, 0.95)}, 0.9, "v", [])
    merged, kept = st.merge_with_existing(new, old)
    assert kept == ["a"] and set(merged["sensors"]) == {"a", "b"}
    assert merged["sensors"]["b"] == new["sensors"]["b"] and merged["sensors"]["a"] == old["sensors"]["a"]
    assert st.merge_with_existing(new, old, replace=True) == (new, [])
    other_release = dict(old, model_version="v0")
    assert st.merge_with_existing(new, other_release) == (new, [])


class _FakeS3:
    def __init__(self, objects):
        self.objects = objects

    def get_paginator(self, name):
        objs = self.objects

        class P:
            def paginate(self, Bucket, Prefix):
                return [{"Contents": [{"Key": k} for k in objs if k.startswith(Prefix)]}]
        return P()

    def get_object(self, Bucket, Key):
        import io
        return {"Body": io.BytesIO(self.objects[Key])}


def test_reader_keeps_every_selected_row_and_only_what_it_needs():
    import gzip
    import json
    rows = ([{"model_version": "v", "sensor_id": "small", "flow_id": f"s{i}", "attack_score": 0.1,
              "features": {"x": 1}} for i in range(3)]
            + [{"model_version": "v", "sensor_id": "busy", "flow_id": "b", "attack_score": 0.2}]
            + [{"model_version": "v", "sensor_id": "e2e-x", "flow_id": "e", "attack_score": 0.9},
               {"model_version": "old", "sensor_id": "small", "flow_id": "o", "attack_score": 0.9}])
    body = gzip.compress("\n".join(json.dumps(r) for r in rows).encode())
    s3 = _FakeS3({"predictions/dt=2026-11-14/a.jsonl.gz": body})
    got = st.read_sensor_rows(s3, "bucket", "2026-11-14", "v", {"small"})
    assert [r["flow_id"] for r in got] == ["s0", "s1", "s2"]
    assert set(got[0]) == {"sensor_id", "flow_id", "attack_score"}
    assert len(st.read_sensor_rows(s3, "bucket", "2026-11-14", "v", None)) == 4  # all real sensors


def test_upload_needs_named_sensors(monkeypatch):
    monkeypatch.setattr(st.sys, "argv", ["sensor_thresholds.py", "--end", "2026-11-14", "--upload"])
    with pytest.raises(SystemExit, match="--sensors"):
        st.main()


def test_kept_thresholds_keep_their_own_history():
    """Review regression: after updating b, a's entry still says which days
    and settings produced it, though the file's top level is b's run."""
    old = st.build_thresholds({"a": _scores(2000, 1.0)}, 0.9, "v", ["2026-11-01"], allow_lower=True)
    new = st.build_thresholds({"b": _scores(2000, 1.0)}, 0.9, "v", ["2026-11-14"])
    merged, _ = st.merge_with_existing(new, old)
    assert merged["days"] == ["2026-11-14"]
    assert merged["sensors"]["a"]["days"] == ["2026-11-01"] and merged["sensors"]["a"]["allow_lower"] is True
    assert merged["sensors"]["b"]["days"] == ["2026-11-14"] and merged["sensors"]["b"]["target_fpr"] == 0.01
