"""Drift monitor: PSI maths and the daily report Lambda."""
import gzip
import io
import json
from unittest.mock import MagicMock

import numpy as np
import pytest

from aws_lambda import drift
from inference.drift import categorical_reference, numeric_reference, proportions, psi


def test_psi_is_zero_for_identical_and_grows_with_shift():
    rng = np.random.default_rng(0)
    base = rng.normal(0, 1, 20000)
    ref = numeric_reference(base)
    assert psi(ref["proportions"], proportions(ref, rng.normal(0, 1, 20000))) < 0.01
    assert psi(ref["proportions"], proportions(ref, rng.normal(1.5, 1, 20000))) > 0.25


def test_categorical_reference_has_other_bucket():
    ref = categorical_reference(["tcp"] * 8 + ["udp"] * 2)
    assert ref["categories"] == ["tcp", "udp"]
    assert proportions(ref, ["icmp", "tcp"]).tolist() == [0.5, 0.0, 0.5]


def test_constant_feature_reference_is_valid():
    ref = numeric_reference(np.zeros(100))
    assert sum(ref["proportions"]) == pytest.approx(1.0)
    assert psi(ref["proportions"], proportions(ref, np.zeros(10))) == pytest.approx(0.0)


def _spec():
    return {
        "version": "v-test",
        "decision": {"threshold": 0.5, "target_fpr": 0.01},
        "reference": {
            "features": {"dur": numeric_reference(np.linspace(0, 1, 1000)),
                         "proto": categorical_reference(["tcp"] * 9 + ["udp"])},
            "attack_score": {"type": "numeric", "edges": [0.5], "proportions": [0.5, 0.5]},
        },
    }


def _rows(n, dur_shift=0.0, version="v-test"):
    rng = np.random.default_rng(1)
    return [{"model_version": version, "attack_score": float(s), "alert": bool(s >= 0.5),
             "features": {"dur": float(d) + dur_shift, "proto": "tcp" if i % 10 else "udp"}}
            for i, (d, s) in enumerate(zip(rng.uniform(0, 1, n), rng.uniform(0, 1, n)))]


def test_report_flags_shifted_feature_only():
    report = drift.build_report("2026-11-07", _spec(), _rows(2000, dur_shift=0.8), {})
    assert report["status"] == "ok"
    assert report["drifted_features"] == ["dur"]
    assert report["feature_psi"]["proto"] < 0.1
    assert report["attack_score_psi"] < 0.1


def test_report_needs_minimum_rows():
    assert drift.build_report("2026-11-07", _spec(), _rows(10), {})["status"] == "insufficient_data"


def test_handler_reads_day_writes_report_and_metrics(monkeypatch, capsys):
    rows = _rows(500) + _rows(50, version="old-model")
    body = gzip.compress("\n".join(json.dumps(r) for r in rows).encode())
    s3 = MagicMock()
    s3.get_paginator.return_value.paginate.return_value = [{"Contents": [{"Key": "predictions/dt=2026-11-07/a.jsonl.gz"}]}]

    def get_object(Bucket, Key):
        if Key.startswith("references/"):
            raise _no_such_key()
        data = json.dumps(_spec()).encode() if Key.endswith("bundle.json") else body
        return {"Body": io.BytesIO(data)}
    s3.get_object.side_effect = get_object
    table = MagicMock()
    table.query.return_value = {"Items": [
        {"model_version": "v-test", "feedback_verdict": "true_positive"},
        {"model_version": "v-test", "feedback_verdict": "false_positive"},
        {"model_version": "v-test"},
    ]}
    ddb = MagicMock()
    ddb.Table.return_value = table
    monkeypatch.setattr(drift, "s3", s3)
    monkeypatch.setattr(drift, "ddb", ddb)
    monkeypatch.setattr(drift, "FEEDBACK_LOOKBACK_DAYS", 1)

    out = drift.lambda_handler({"day": "2026-11-07"}, None)
    assert out["rows"] == 500 and out["status"] == "ok"
    assert out["reference"] == "training"  # no site baseline built yet
    put = s3.put_object.call_args.kwargs
    assert put["Key"] == "reports/drift/dt=2026-11-07/v-test.json"
    report = json.loads(put["Body"])
    assert report["feedback"]["observed_precision"] == 0.5 and report["feedback"]["alerts"] == 3
    emf = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert "MaxFeaturePSI" in emf and emf["ModelVersion"] == "v-test"


def test_handler_rejects_bad_day():
    with pytest.raises(ValueError):
        drift.lambda_handler({"day": "11/07/2026"}, None)


def test_read_predictions_keeps_one_row_per_flow(monkeypatch):
    """A retried SQS batch re-logs flows it already wrote; counting both
    copies would bias PSI and the alert rate toward the retried traffic."""
    rows = [{"flow_id": "f1", "model_version": "v-test", "attack_score": 0.9, "alert": True},
            {"flow_id": "f2", "model_version": "v-test", "attack_score": 0.1, "alert": False}]
    first = gzip.compress("\n".join(json.dumps(r) for r in rows).encode())
    retry = gzip.compress(json.dumps(rows[0]).encode())
    s3 = MagicMock()
    s3.get_paginator.return_value.paginate.return_value = [
        {"Contents": [{"Key": "predictions/dt=2026-11-07/a.jsonl.gz"},
                      {"Key": "predictions/dt=2026-11-07/b.jsonl.gz"}]}]
    s3.get_object.side_effect = [{"Body": io.BytesIO(first)}, {"Body": io.BytesIO(retry)}]
    monkeypatch.setattr(drift, "s3", s3)

    got, synthetic = drift.read_predictions("2026-11-07", "v-test")
    assert [r["flow_id"] for r in got] == ["f1", "f2"]
    assert synthetic == 0


def test_synthetic_traffic_stays_out_of_drift_and_precision(monkeypatch):
    """The deploy smoke test sends training-distribution flows, half of them
    attacks, under an e2e- sensor. Counted as real traffic, every deploy
    would pull PSI toward zero and precision toward the test sample."""
    rows = [{"flow_id": "real", "sensor_id": "zeek-1", "model_version": "v", "attack_score": 0.1},
            {"flow_id": "e2e-ab:1", "sensor_id": "e2e-ab", "model_version": "v", "attack_score": 0.99}]
    s3 = MagicMock()
    s3.get_paginator.return_value.paginate.return_value = [
        {"Contents": [{"Key": "predictions/dt=2026-11-07/a.jsonl.gz"}]}]
    s3.get_object.return_value = {
        "Body": io.BytesIO(gzip.compress("\n".join(json.dumps(r) for r in rows).encode()))}
    table = MagicMock()
    table.query.return_value = {"Items": [
        {"model_version": "v", "sensor_id": "zeek-1", "feedback_verdict": "false_positive"},
        {"model_version": "v", "sensor_id": "e2e-ab", "feedback_verdict": "true_positive"},
    ]}
    ddb = MagicMock()
    ddb.Table.return_value = table
    monkeypatch.setattr(drift, "s3", s3)
    monkeypatch.setattr(drift, "ddb", ddb)

    got, synthetic = drift.read_predictions("2026-11-07", "v")
    assert [r["flow_id"] for r in got] == ["real"] and synthetic == 1

    fb = drift.feedback_summary("2026-11-07", "v", lookback_days=1)
    assert fb["alerts"] == 1 and fb["synthetic_alerts_excluded"] == 1
    assert fb["observed_precision"] == 0.0


def test_feedback_summary_covers_a_trailing_window(monkeypatch):
    """A verdict recorded days after the alert must still reach a report."""
    by_day = {
        "2026-11-05": [{"model_version": "v", "feedback_verdict": "true_positive"}],
        "2026-11-07": [{"model_version": "v"}],
    }
    seen = []

    def query(**kwargs):
        day = kwargs["KeyConditionExpression"]._values[1]
        seen.append(day)
        return {"Items": by_day.get(day, [])}

    table = MagicMock()
    table.query.side_effect = query
    ddb = MagicMock()
    ddb.Table.return_value = table
    monkeypatch.setattr(drift, "ddb", ddb)

    out = drift.feedback_summary("2026-11-07", "v", lookback_days=3)
    assert seen == ["2026-11-05", "2026-11-06", "2026-11-07"]
    assert out["alerts"] == 2 and out["reviewed"] == 1
    assert out["observed_precision"] == 1.0
    assert out["window_start"] == "2026-11-05" and out["window_end"] == "2026-11-07"


def _no_such_key():
    from botocore.exceptions import ClientError
    return ClientError({"Error": {"Code": "NoSuchKey", "Message": ""}}, "GetObject")


def _site(dur_center):
    """A site baseline whose dur sits around dur_center (training: uniform 0..1)."""
    rng = np.random.default_rng(3)
    return {"source": "site baseline (2000 flows)", "created_at": "2026-11-08T00:00:00+00:00",
            "days": ["2026-11-01"], "rows": 2000,
            "features": {"dur": numeric_reference(rng.normal(dur_center, 0.05, 2000)),
                         "proto": categorical_reference(["tcp"] * 9 + ["udp"])},
            "attack_score": {"type": "numeric", "edges": [0.5], "proportions": [0.5, 0.5]}}


def test_site_baseline_is_primary_and_training_psi_is_kept():
    """A site whose normal traffic differs from training drifts against the
    training reference every day; against its own baseline it does not."""
    rng = np.random.default_rng(4)
    rows = [{"model_version": "v-test", "attack_score": 0.1, "alert": False,
             "features": {"dur": float(d), "proto": "tcp" if i % 10 else "udp"}}
            for i, d in enumerate(rng.normal(2.0, 0.05, 2000))]
    report = drift.build_report("2026-11-07", _spec(), rows, {}, _site(2.0))
    assert report["reference"] == "site" and report["site_reference"]["rows"] == 2000
    assert report["drifted_features"] == [] and report["max_feature_psi"] < 0.1
    assert report["vs_training_reference"]["drifted_features"] == ["dur"]


def test_without_a_site_baseline_the_training_reference_is_used():
    report = drift.build_report("2026-11-07", _spec(), _rows(2000, dur_shift=0.8), {})
    assert report["reference"] == "training" and report["site_reference"] is None
    assert "vs_training_reference" not in report


def test_load_site_reference(monkeypatch):
    s3 = MagicMock()
    monkeypatch.setattr(drift, "s3", s3)
    monkeypatch.setattr(drift, "DATA_BUCKET", "data")
    s3.get_object.side_effect = _no_such_key()
    assert drift.load_site_reference("v-test") is None
    s3.get_object.side_effect = None
    s3.get_object.return_value = {"Body": io.BytesIO(json.dumps(_site(2.0)).encode())}
    assert drift.load_site_reference("v-test")["rows"] == 2000
    assert s3.get_object.call_args.kwargs["Key"] == "references/v-test/site.json"


def test_load_site_reference_does_not_hide_access_errors(monkeypatch):
    """AccessDenied must fail the run (and the drift-job alarm), not read as
    'no baseline' and silently fall back to the training reference."""
    from botocore.exceptions import ClientError
    s3 = MagicMock()
    s3.get_object.side_effect = ClientError({"Error": {"Code": "AccessDenied", "Message": ""}}, "GetObject")
    monkeypatch.setattr(drift, "s3", s3)
    with pytest.raises(ClientError):
        drift.load_site_reference("v-test")



def test_detector_alerts_do_not_count_toward_model_precision(monkeypatch):
    items = [{"model_version": "v", "feedback_verdict": "true_positive"},
             {"model_version": "v", "detector": "model", "feedback_verdict": "false_positive"},
             {"model_version": "v", "detector": "trw_scan", "feedback_verdict": "true_positive"},
             {"model_version": "v", "detector": "trw_scan"}]
    table = MagicMock()
    table.query.return_value = {"Items": items}
    ddb = MagicMock()
    ddb.Table.return_value = table
    monkeypatch.setattr(drift, "ddb", ddb)
    out = drift.feedback_summary("2026-11-07", "v", lookback_days=1)
    assert out["alerts"] == 2 and out["observed_precision"] == 0.5
    assert out["detector_alerts"] == {"trw_scan": {"alerts": 2, "true_positive": 1, "false_positive": 0}}
