"""API Lambda: routing, bounded queries, pagination, feedback validation."""
import base64
import json
from decimal import Decimal
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from aws_lambda import api

AID = "0123456789abcdef0123456789abcdef"


def _event(route, *, query=None, path=None, body=None, b64=False):
    raw_path = route.split(" ", 1)[1]
    if b64 and body is not None:
        body = base64.b64encode(body.encode()).decode()
    return {
        "version": "2.0",
        "routeKey": route,
        "rawPath": raw_path,
        "queryStringParameters": query,
        "pathParameters": path,
        "body": body,
        "isBase64Encoded": b64,
        "requestContext": {"http": {"method": route.split()[0]},
                           "authorizer": {"iam": {"userArn": "arn:aws:iam::1:user/analyst"}}},
    }


@pytest.fixture
def table(monkeypatch):
    t = MagicMock()
    fake = MagicMock()
    fake.Table.return_value = t
    monkeypatch.setattr(api, "ddb", fake)
    return t


@pytest.fixture
def s3(monkeypatch):
    fake = MagicMock()
    monkeypatch.setattr(api, "s3", fake)
    monkeypatch.setattr(api, "DATA_BUCKET", "data-bucket")
    return fake


TRIAGED = {"alert_id": AID, "model_version": "xgb-live-v2.1", "status": "triaged",
           "feedback_verdict": "true_positive", "attack_score": Decimal("0.99"),
           "feedback_at_ms": Decimal("1794100000123"),
           "features": {"dur": Decimal("0.35"), "proto": "tcp"}}


def test_list_alerts_queries_day_index_newest_first(table):
    table.query.return_value = {
        "Items": [{"alert_id": AID, "confidence": Decimal("0.91"), "ts_ms": Decimal(5)}],
        "LastEvaluatedKey": {"alert_id": AID, "day": "2026-11-07", "ts_ms": Decimal(5)},
    }
    resp = api.lambda_handler(_event("GET /alerts", query={"day": "2026-11-07", "limit": "500"}), None)
    assert resp["statusCode"] == 200
    kwargs = table.query.call_args.kwargs
    assert kwargs["IndexName"] == "by-day"
    assert kwargs["ScanIndexForward"] is False
    assert kwargs["Limit"] == api.MAX_LIMIT
    body = json.loads(resp["body"])
    assert body["alerts"][0]["confidence"] == 0.91 and body["alerts"][0]["ts_ms"] == 5
    # token round-trips into ExclusiveStartKey
    api.lambda_handler(_event("GET /alerts", query={"day": "2026-11-07", "next": body["next"]}), None)
    assert table.query.call_args.kwargs["ExclusiveStartKey"]["alert_id"] == AID
    table.scan.assert_not_called()


def _token(key: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(key).encode()).decode()


@pytest.mark.parametrize("query", [
    {"day": "07-11-2026"},
    {"limit": "ten"},
    {"next": "!!notbase64"},
    # Right field names, wrong types: these used to reach DynamoDB and fail
    # there, turning a bad request into a 500.
    {"next": _token({"alert_id": AID, "day": "2026-11-07", "ts_ms": "five"})},
    {"next": _token({"alert_id": 1, "day": "2026-11-07", "ts_ms": 5})},
    {"next": _token({"alert_id": AID, "day": None, "ts_ms": 5})},
])
def test_list_alerts_rejects_bad_params(table, query):
    resp = api.lambda_handler(_event("GET /alerts", query=query), None)
    assert resp["statusCode"] == 400
    table.query.assert_not_called()


def test_get_alert_found_and_missing(table):
    table.get_item.return_value = {"Item": {"alert_id": AID}}
    assert api.lambda_handler(_event("GET /alerts/{alert_id}", path={"alert_id": AID}), None)["statusCode"] == 200
    table.get_item.return_value = {}
    assert api.lambda_handler(_event("GET /alerts/{alert_id}", path={"alert_id": AID}), None)["statusCode"] == 404
    assert api.lambda_handler(_event("GET /alerts/{alert_id}", path={"alert_id": "x"}), None)["statusCode"] == 400


@pytest.mark.parametrize("b64", [False, True])
def test_feedback_records_verdict_and_caller(table, b64):
    table.update_item.return_value = {"Attributes": {"alert_id": AID, "status": "triaged"}}
    body = json.dumps({"alert_id": AID, "verdict": "false_positive", "note": "backup job"})
    resp = api.lambda_handler(_event("POST /feedback", body=body, b64=b64), None)
    assert resp["statusCode"] == 200
    values = table.update_item.call_args.kwargs["ExpressionAttributeValues"]
    assert values[":v"] == "false_positive"
    assert values[":by"] == "arn:aws:iam::1:user/analyst"
    condition = table.update_item.call_args.kwargs["ConditionExpression"]
    assert condition.startswith("attribute_exists(alert_id) AND ")
    assert "feedback_at_ms < :at" in condition  # only a newer verdict replaces the stored one


@pytest.mark.parametrize("body", [
    "nope",
    json.dumps({"alert_id": AID, "verdict": "maybe"}),
    json.dumps({"alert_id": "short", "verdict": "true_positive"}),
    json.dumps({"alert_id": AID, "verdict": "true_positive", "note": "x" * 1001}),
    # Valid JSON of the wrong type: an unhashable verdict used to raise
    # TypeError inside the set test and surface as a 500.
    json.dumps({"alert_id": AID, "verdict": []}),
    json.dumps({"alert_id": AID, "verdict": {}}),
    json.dumps({"alert_id": AID, "verdict": 1}),
    json.dumps({"alert_id": ["x"], "verdict": "true_positive"}),
    json.dumps({"alert_id": AID, "verdict": "true_positive", "note": 5}),
])
def test_feedback_validation(table, body):
    assert api.lambda_handler(_event("POST /feedback", body=body), None)["statusCode"] == 400
    table.update_item.assert_not_called()


def test_feedback_on_unknown_alert_is_404(table):
    table.update_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException", "Message": ""}}, "UpdateItem")
    body = json.dumps({"alert_id": AID, "verdict": "true_positive"})
    assert api.lambda_handler(_event("POST /feedback", body=body), None)["statusCode"] == 404


def test_unknown_route_404_and_no_table_access(table):
    resp = api.lambda_handler(_event("GET /metrics"), None)
    assert resp["statusCode"] == 404
    table.query.assert_not_called()
    table.scan.assert_not_called()


def test_feedback_writes_a_durable_label_record(table, s3):
    """Alerts expire after 30 days; the verdict must outlive them, with the
    raw features, as a training example."""
    table.update_item.return_value = {"Attributes": TRIAGED}
    body = json.dumps({"alert_id": AID, "verdict": "true_positive"})
    assert api.lambda_handler(_event("POST /feedback", body=body), None)["statusCode"] == 200
    put = s3.put_object.call_args.kwargs
    assert put["Bucket"] == "data-bucket"
    assert put["Key"] == f"labels/xgb-live-v2.1/{AID}/1794100000123.json"
    label = json.loads(put["Body"])
    assert label["feedback_verdict"] == "true_positive"
    assert label["features"] == {"dur": 0.35, "proto": "tcp"} and label["attack_score"] == 0.99


def test_label_write_failure_is_a_500_so_the_client_retries(table, s3):
    table.update_item.return_value = {"Attributes": TRIAGED}
    s3.put_object.side_effect = RuntimeError("s3 down")
    body = json.dumps({"alert_id": AID, "verdict": "true_positive"})
    assert api.lambda_handler(_event("POST /feedback", body=body), None)["statusCode"] == 500


def test_no_label_for_rejected_or_unknown_feedback(table, s3):
    bad = json.dumps({"alert_id": AID, "verdict": "maybe"})
    assert api.lambda_handler(_event("POST /feedback", body=bad), None)["statusCode"] == 400
    table.update_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException", "Message": ""}}, "UpdateItem")
    unknown = json.dumps({"alert_id": AID, "verdict": "true_positive"})
    assert api.lambda_handler(_event("POST /feedback", body=unknown), None)["statusCode"] == 404
    s3.put_object.assert_not_called()


def test_stale_concurrent_verdict_is_a_409_and_writes_no_label(table, s3):
    """Two overlapping requests: the one stamped earlier must not become the
    last label, so DynamoDB refuses it and it never reaches S3."""
    table.update_item.side_effect = ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException", "Message": ""},
         "Item": {"alert_id": {"S": AID}}}, "UpdateItem")
    body = json.dumps({"alert_id": AID, "verdict": "false_positive"})
    assert api.lambda_handler(_event("POST /feedback", body=body), None)["statusCode"] == 409
    assert table.update_item.call_args.kwargs["ReturnValuesOnConditionCheckFailure"] == "ALL_OLD"
    s3.put_object.assert_not_called()
