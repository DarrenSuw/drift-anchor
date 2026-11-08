"""Scorer Lambda: SQS batch -> predictions, idempotent alerts, partial failures."""
import gzip
import json
from decimal import Decimal
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from aws_lambda import scorer
from contracts import build_flow_message
from inference.bundle import InferenceBundle

from tests.conftest import raw_features


def _record(message_id, message):
    return {"messageId": message_id, "body": json.dumps(message)}


def _msg(uid, dur, **feature_overrides):
    feats = raw_features(dur)
    feats.update(feature_overrides)
    row = {"uid": uid, "ts": 1791226826.5, "id.orig_h": "10.0.0.5", "id.orig_p": 4444,
           "id.resp_h": "10.0.0.100", "id.resp_p": 22, "proto": "tcp"}
    return build_flow_message(row, feats, sensor_id="lab")


@pytest.fixture
def aws(monkeypatch, tiny_bundle_dir):
    table = MagicMock()
    fake_ddb = MagicMock()
    fake_ddb.Table.return_value = table
    fake_sns, fake_s3 = MagicMock(), MagicMock()
    monkeypatch.setattr(scorer, "ddb", fake_ddb)
    monkeypatch.setattr(scorer, "sns", fake_sns)
    monkeypatch.setattr(scorer, "s3", fake_s3)
    monkeypatch.setattr(scorer, "SNS_TOPIC_ARN", "arn:aws:sns:x:1:t")
    monkeypatch.setattr(scorer, "DATA_BUCKET", "data-bucket")
    monkeypatch.setattr(scorer, "_bundle", InferenceBundle.load(tiny_bundle_dir))
    # No per-sensor thresholds unless a test uploads some.
    fake_s3.get_object.side_effect = ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")
    monkeypatch.setattr(scorer, "_thresholds", None)
    monkeypatch.setattr(scorer, "_thresholds_loaded_at", 0.0)
    return table, fake_sns, fake_s3


def test_attack_flow_writes_one_alert_with_decimals_and_shap(aws):
    table, sns, _ = aws
    resp = scorer.lambda_handler({"Records": [_record("m1", _msg("C1", 0.35))]}, None)
    assert resp == {"batchItemFailures": []}
    table.put_item.assert_called_once()
    kwargs = table.put_item.call_args.kwargs
    item = kwargs["Item"]
    assert kwargs["ConditionExpression"] == "attribute_not_exists(alert_id)"
    # Raw features ride on the alert, so a verdict on it is a training example.
    assert item["features"]["dur"] == Decimal("0.35") and item["features"]["proto"] == "tcp"
    assert item["predicted_class"] == "Exploits"
    assert isinstance(item["confidence"], Decimal)
    assert item["attack_score"] >= item["alert_threshold"] == Decimal("0.5")
    assert all(isinstance(v, Decimal) for v in item["class_probabilities"].values())
    assert item["alert_id"] == scorer.alert_id_for("lab:C1", "test-v1")
    assert item["day"] == "2026-10-05" and item["ts_ms"] == 1791226826500
    assert item["explanation_type"] == "treeshap_per_flow"
    assert item["top_features"][0]["feature"] == "dur"
    assert not any(isinstance(v, float) for v in _walk(item))
    sns.publish.assert_called_once()


def _walk(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v)
    else:
        yield obj


def test_normal_flow_is_scored_but_not_alerted(aws):
    table, sns, s3 = aws
    resp = scorer.lambda_handler({"Records": [_record("m1", _msg("C2", 0.65))]}, None)
    assert resp == {"batchItemFailures": []}
    table.put_item.assert_not_called()
    sns.publish.assert_not_called()
    body = gzip.decompress(s3.put_object.call_args.kwargs["Body"]).decode()
    pred = json.loads(body)
    assert pred["alert"] is False and pred["model_version"] == "test-v1"
    assert pred["attack_score"] < 0.5


def test_batch_is_predicted_once(aws, monkeypatch):
    calls = []
    real = scorer._bundle.predict_proba
    monkeypatch.setattr(scorer._bundle, "predict_proba", lambda X: calls.append(len(X)) or real(X))
    records = [_record(f"m{i}", _msg(f"C{i}", 0.65)) for i in range(7)]
    scorer.lambda_handler({"Records": records}, None)
    assert calls == [7]


def test_duplicate_alert_is_not_renotified(aws):
    table, sns, _ = aws
    table.put_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException", "Message": "exists"}}, "PutItem")
    resp = scorer.lambda_handler({"Records": [_record("m1", _msg("C1", 0.35))]}, None)
    assert resp == {"batchItemFailures": []}
    sns.publish.assert_not_called()


def test_alert_write_error_fails_only_that_record(aws):
    table, _, _ = aws
    table.put_item.side_effect = ClientError(
        {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow"}}, "PutItem")
    records = [_record("attack", _msg("C1", 0.35)), _record("benign", _msg("C2", 0.65))]
    resp = scorer.lambda_handler({"Records": records}, None)
    assert resp == {"batchItemFailures": [{"itemIdentifier": "attack"}]}


def test_sns_failure_does_not_fail_record(aws):
    _, sns, _ = aws
    sns.publish.side_effect = RuntimeError("sns down")
    resp = scorer.lambda_handler({"Records": [_record("m1", _msg("C1", 0.35))]}, None)
    assert resp == {"batchItemFailures": []}


def test_prediction_log_failure_retries_the_batch(aws):
    """The prediction log is the only record of benign flows: acknowledging a
    batch whose S3 write failed would lose them permanently."""
    _, _, s3 = aws
    s3.put_object.side_effect = RuntimeError("s3 down")
    records = [_record("attack", _msg("C1", 0.35)), _record("benign", _msg("C2", 0.65))]
    resp = scorer.lambda_handler({"Records": records}, None)
    assert {f["itemIdentifier"] for f in resp["batchItemFailures"]} == {"attack", "benign"}


def test_prediction_log_failure_does_not_double_report_a_bad_record(aws):
    _, _, s3 = aws
    s3.put_object.side_effect = RuntimeError("s3 down")
    records = [_record("ok", _msg("C1", 0.35)), {"messageId": "bad", "body": "not json"}]
    failures = [f["itemIdentifier"] for f in
                scorer.lambda_handler({"Records": records}, None)["batchItemFailures"]]
    assert sorted(failures) == ["bad", "ok"]


@pytest.mark.parametrize("body", ["not json", json.dumps({"schema": "x"}), json.dumps([1])])
def test_malformed_messages_are_reported_for_dlq(aws, body):
    resp = scorer.lambda_handler({"Records": [{"messageId": "bad", "body": body}]}, None)
    assert resp == {"batchItemFailures": [{"itemIdentifier": "bad"}]}


def test_missing_feature_is_reported_and_others_still_scored(aws):
    table, _, _ = aws
    bad = _msg("C9", 0.35)
    del bad["features"]["sbytes"]
    records = [_record("bad", bad), _record("good", _msg("C1", 0.35))]
    resp = scorer.lambda_handler({"Records": records}, None)
    assert resp == {"batchItemFailures": [{"itemIdentifier": "bad"}]}
    assert table.put_item.call_count == 1


def test_duplicate_flow_in_batch_scored_once(aws):
    table, _, _ = aws
    m = _msg("C1", 0.35)
    scorer.lambda_handler({"Records": [_record("a", m), _record("b", m)]}, None)
    assert table.put_item.call_count == 1


def test_unknown_category_encodes_like_training(tiny_bundle_dir):
    bundle = InferenceBundle.load(tiny_bundle_dir)
    X = bundle.transform([raw_features(0.5, proto="sctp"), raw_features(0.5, proto="udp")])
    proto_idx = bundle.feature_names.index("proto")
    assert X[0, proto_idx] == -1.0 and X[1, proto_idx] == 1.0


def test_bundle_refuses_older_xgboost_runtime(tiny_bundle_dir, tmp_path):
    import shutil
    spec = json.loads((tiny_bundle_dir / "bundle.json").read_text())
    spec["metadata"]["xgboost_version"] = "99.0.0"
    shutil.copy(tiny_bundle_dir / "model.ubj", tmp_path / "model.ubj")
    (tmp_path / "bundle.json").write_text(json.dumps(spec))
    with pytest.raises(RuntimeError, match="Rebuild the Lambda layer"):
        InferenceBundle.load(tmp_path)


def test_threshold_comes_from_bundle(aws, monkeypatch):
    table, _, s3 = aws
    monkeypatch.setattr(scorer._bundle, "threshold", 1.0)
    scorer.lambda_handler({"Records": [_record("m1", _msg("C1", 0.35))]}, None)
    table.put_item.assert_not_called()
    pred = json.loads(gzip.decompress(s3.put_object.call_args.kwargs["Body"]).decode())
    assert pred["alert"] is False and pred["attack_type"] == "Exploits"


def test_metrics_report_alert_rate(aws, capsys):
    records = [_record("a", _msg("C1", 0.35)), _record("b", _msg("C2", 0.65))]
    scorer.lambda_handler({"Records": records}, None)
    emf = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert emf["AlertRate"] == 0.5 and emf["FlowsScored"] == 2


def test_synthetic_alert_is_stored_but_not_notified_or_counted(aws, capsys):
    """The post-deploy smoke test sends attacks under an e2e- sensor on every
    deploy: its alerts must exist for the check, but must not page anyone or
    move the alert-rate metric that the alarm and dashboard read."""
    table, sns, s3 = aws
    test_attack = build_flow_message(
        {"uid": "S1", "ts": 1791226826.5, "proto": "tcp"}, raw_features(0.35), sensor_id="e2e-ab12")
    records = [_record("t", test_attack), _record("n", _msg("C1", 0.65))]
    out = scorer.lambda_handler({"Records": records}, None)
    assert out == {"batchItemFailures": []}
    table.put_item.assert_called_once()  # the smoke check reads this alert
    sns.publish.assert_not_called()
    rows = [json.loads(line) for line in
            gzip.decompress(s3.put_object.call_args.kwargs["Body"]).decode().splitlines()]
    assert len(rows) == 2  # both are still in the prediction log
    emf = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert emf["FlowsScored"] == 1 and emf["AlertRate"] == 0.0
    assert emf["AlertsWritten"] == 0 and emf["SyntheticFlows"] == 1


def test_synthetic_only_batch_emits_no_alert_rate(aws, capsys):
    test_attack = build_flow_message(
        {"uid": "S1", "ts": 1791226826.5, "proto": "tcp"}, raw_features(0.35), sensor_id="e2e-ab12")
    scorer.lambda_handler({"Records": [_record("t", test_attack)]}, None)
    emf = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert "AlertRate" not in emf and emf["FlowsScored"] == 0 and emf["SyntheticFlows"] == 1



def _scan_msg(uid, dur, sensor="lab"):
    msg = _msg(uid, dur)
    msg["sensor_id"] = sensor
    msg["detections"] = [{"detector": "trw_scan", "verdict": "scanner", "src_ip": "10.0.0.5",
                          "first_contacts": 4, "failed_first_contacts": 4,
                          "log_likelihood_ratio": 5.5452, "threshold": 4.5951,
                          "params": {"theta0": 0.8, "theta1": 0.2, "alpha": 0.01, "beta": 0.99}}]
    return msg


def test_sensor_detection_becomes_its_own_alert(aws):
    """A scan the model scores as benign (dur 0.65 here) still alerts, as the
    detector's alert, with its evidence and no borrowed model explanation."""
    table, sns, s3 = aws
    out = scorer.lambda_handler({"Records": [_record("m1", _scan_msg("C9", 0.65))]}, None)
    assert out == {"batchItemFailures": []}
    table.put_item.assert_called_once()
    item = table.put_item.call_args.kwargs["Item"]
    assert item["detector"] == "trw_scan" and item["predicted_class"] == "Reconnaissance"
    assert item["explanation_type"] == "sequential_hypothesis_test" and item["top_features"] == []
    assert item["confidence"] is None and item["evidence"]["failed_first_contacts"] == 4
    assert item["alert_id"] != scorer.alert_id_for(item["flow_id"], item["model_version"])
    sns.publish.assert_called_once()
    assert "trw_scan" in sns.publish.call_args.kwargs["Subject"]
    row = json.loads(gzip.decompress(s3.put_object.call_args.kwargs["Body"]).decode())
    assert row["detections"] == ["trw_scan"] and row["alert"] is False


def test_model_and_detector_alert_on_the_same_flow_separately(aws):
    table, sns, _ = aws
    scorer.lambda_handler({"Records": [_record("m1", _scan_msg("C9", 0.35))]}, None)
    items = [c.kwargs["Item"] for c in table.put_item.call_args_list]
    assert sorted(i["detector"] for i in items) == ["model", "trw_scan"]
    assert len({i["alert_id"] for i in items}) == 2
    assert sns.publish.call_count == 2


def test_synthetic_detection_is_stored_but_not_notified(aws):
    table, sns, _ = aws
    scorer.lambda_handler({"Records": [_record("m1", _scan_msg("C9", 0.65, sensor="e2e-ab12"))]}, None)
    table.put_item.assert_called_once()
    sns.publish.assert_not_called()


def test_detection_alert_write_failure_retries_the_record_once(aws):
    table, _, _ = aws
    table.put_item.side_effect = ClientError({"Error": {"Code": "ProvisionedThroughputExceededException",
                                                        "Message": ""}}, "PutItem")
    out = scorer.lambda_handler({"Records": [_record("m1", _scan_msg("C9", 0.35))]}, None)
    assert out == {"batchItemFailures": [{"itemIdentifier": "m1"}]}  # both writes failed, one retry


# ─── per-sensor thresholds ───────────────────────────────────────────────────

def _thresholds(s3, sensors, version="test-v1"):
    body = MagicMock()
    body.read.return_value = json.dumps({"model_version": version, "sensors": sensors}).encode()
    s3.get_object.side_effect = None
    s3.get_object.return_value = {"Body": body}


def _logged(s3):
    return [json.loads(line) for line in gzip.decompress(s3.put_object.call_args.kwargs["Body"]).decode().splitlines()]


def test_a_noisy_sensor_gets_its_own_higher_threshold(aws):
    table, sns, s3 = aws
    _thresholds(s3, {"lab": {"threshold": 1.0}})  # the tiny bundle scores this flow 0.9999
    scorer.lambda_handler({"Records": [_record("m1", _msg("C1", 0.35))]}, None)
    table.put_item.assert_not_called()
    sns.publish.assert_not_called()
    (row,) = _logged(s3)
    assert row["alert"] is False and row["threshold"] == 1.0  # which bar decided it is on record


def test_alert_records_which_threshold_decided_it(aws, monkeypatch):
    table, _, s3 = aws
    monkeypatch.setattr(scorer._bundle, "threshold", 0.999)
    _thresholds(s3, {"lab": {"threshold": 0.5}})
    scorer.lambda_handler({"Records": [_record("m1", _msg("C1", 0.35))]}, None)
    item = table.put_item.call_args.kwargs["Item"]
    assert item["alert_threshold"] == Decimal("0.5") and item["threshold_source"] == "sensor"


def test_sensors_without_a_threshold_use_the_bundles(aws):
    table, _, s3 = aws
    _thresholds(s3, {"other-sensor": {"threshold": 0.999}})
    scorer.lambda_handler({"Records": [_record("m1", _msg("C1", 0.35))]}, None)
    item = table.put_item.call_args.kwargs["Item"]
    assert item["alert_threshold"] == Decimal("0.5") and item["threshold_source"] == "bundle"
    assert "threshold" not in _logged(s3)[0]


def test_smoke_test_sensors_always_use_the_bundle_threshold(aws):
    """The deploy smoke test must keep checking the release's own decision."""
    table, _, s3 = aws
    _thresholds(s3, {"e2e-ab12": {"threshold": 0.999}})
    test_attack = build_flow_message(
        {"uid": "S1", "ts": 1791226826.5, "proto": "tcp"}, raw_features(0.35), sensor_id="e2e-ab12")
    scorer.lambda_handler({"Records": [_record("t", test_attack)]}, None)
    assert table.put_item.call_args.kwargs["Item"]["threshold_source"] == "bundle"


def test_thresholds_for_another_release_are_ignored(aws):
    table, _, s3 = aws
    _thresholds(s3, {"lab": {"threshold": 0.999}}, version="some-other-release")
    scorer.lambda_handler({"Records": [_record("m1", _msg("C1", 0.35))]}, None)
    table.put_item.assert_called_once()


def test_unreadable_thresholds_keep_the_last_good_copy(aws):
    _, _, s3 = aws
    _thresholds(s3, {"lab": {"threshold": 0.9}})
    assert scorer.get_sensor_thresholds("test-v1", now=1000.0) == {"lab": 0.9}
    s3.get_object.side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, "GetObject")
    assert scorer.get_sensor_thresholds("test-v1", now=1100.0) == {"lab": 0.9}   # still cached
    assert scorer.get_sensor_thresholds("test-v1", now=2000.0) == {"lab": 0.9}   # refresh failed: kept
    s3.get_object.side_effect = ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")
    assert scorer.get_sensor_thresholds("test-v1", now=3000.0) == {}             # removed: back to the bundle


def test_out_of_range_thresholds_are_dropped(aws):
    _, _, s3 = aws
    _thresholds(s3, {"lab": {"threshold": 1.5}, "ok": {"threshold": 0.97}})
    assert scorer.get_sensor_thresholds("test-v1", now=1.0) == {"ok": 0.97}
