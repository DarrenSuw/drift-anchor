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

    out = drift.lambda_handler({"day": "2026-11-07"}, None)
    assert out["rows"] == 500 and out["status"] == "ok"
    put = s3.put_object.call_args.kwargs
    assert put["Key"] == "reports/drift/dt=2026-11-07/v-test.json"
    report = json.loads(put["Body"])
    assert report["feedback"]["observed_precision"] == 0.5 and report["feedback"]["alerts"] == 3
    emf = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert "MaxFeaturePSI" in emf and emf["ModelVersion"] == "v-test"


def test_handler_rejects_bad_day():
    with pytest.raises(ValueError):
        drift.lambda_handler({"day": "11/07/2026"}, None)
