"""
Read/feedback API Lambda behind the HTTP API (payload format 2.0, IAM auth).

Routes:
  GET  /alerts?day=YYYY-MM-DD&limit=N&next=TOKEN   newest first, paginated
  GET  /alerts/{alert_id}                           one alert
  POST /feedback  {"alert_id", "verdict", "note"?}  analyst verdict on an alert

Never scores or scans: reads go through the by-day GSI (Query), so cost is
proportional to the page requested.

Every accepted verdict is also written to S3 as a label record,
labels/<model_version>/<alert_id>/<feedback_at_ms>.json: the alert (raw
features included) plus the verdict. Verdicts on one alert are strictly
ordered: DynamoDB accepts one only if it is newer than the stored one, and
each accepted verdict gets its own key, so concurrent requests can never
leave an older verdict as the last label (the export keeps the newest). Alerts expire from DynamoDB after 30 days and the
prediction log after 90; labels never expire, because analyst verdicts are
the only ground truth a retrain can get from production
(scripts/export_feedback.py turns them into a training table).
"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

ALERTS_TABLE = os.environ.get("ALERTS_TABLE", "drift-anchor-alerts")
DATA_BUCKET = os.environ.get("DATA_BUCKET", "")
LABEL_PREFIX = "labels"
DAY_INDEX = "by-day"
MAX_LIMIT = 100
VERDICTS = {"true_positive", "false_positive"}
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ID_RE = re.compile(r"^[0-9a-f]{32}$")

ddb = boto3.resource("dynamodb")
s3 = boto3.client("s3")


class BadRequest(ValueError):
    pass


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return int(obj) if obj == obj.to_integral_value() else float(obj)
    raise TypeError(f"not serialisable: {type(obj).__name__}")


def respond(status: int, payload: Any) -> dict:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(payload, default=_json_default),
    }


def _encode_token(key: dict | None) -> str | None:
    if not key:
        return None
    return base64.urlsafe_b64encode(json.dumps(key, default=_json_default).encode()).decode()


def _decode_token(token: str) -> dict:
    try:
        key = json.loads(base64.urlsafe_b64decode(token.encode()))
    except (ValueError, binascii.Error) as e:
        raise BadRequest("invalid pagination token") from e
    if not isinstance(key, dict) or not {"alert_id", "day", "ts_ms"} <= set(key):
        raise BadRequest("invalid pagination token")
    # Right names, wrong types still reaches DynamoDB and fails there as a 500.
    if not (isinstance(key["alert_id"], str) and isinstance(key["day"], str)):
        raise BadRequest("invalid pagination token")
    if isinstance(key["ts_ms"], bool) or not isinstance(key["ts_ms"], (int, float)):
        raise BadRequest("invalid pagination token")
    return {"alert_id": key["alert_id"], "day": key["day"], "ts_ms": key["ts_ms"]}


def list_alerts(params: dict) -> dict:
    day = params.get("day") or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    if not isinstance(day, str) or not _DAY_RE.match(day):
        raise BadRequest("day must be YYYY-MM-DD")
    try:
        limit = min(max(int(params.get("limit", 50)), 1), MAX_LIMIT)
    except (TypeError, ValueError) as e:
        raise BadRequest("limit must be an integer") from e

    query = {
        "IndexName": DAY_INDEX,
        "KeyConditionExpression": Key("day").eq(day),
        "ScanIndexForward": False,
        "Limit": limit,
    }
    if params.get("next"):
        query["ExclusiveStartKey"] = _decode_token(params["next"])
    resp = ddb.Table(ALERTS_TABLE).query(**query)
    return respond(200, {
        "day": day,
        "alerts": resp.get("Items", []),
        "next": _encode_token(resp.get("LastEvaluatedKey")),
    })


def get_alert(alert_id: str) -> dict:
    if not _ID_RE.match(alert_id or ""):
        raise BadRequest("invalid alert_id")
    item = ddb.Table(ALERTS_TABLE).get_item(Key={"alert_id": alert_id}).get("Item")
    return respond(200, item) if item else respond(404, {"error": "alert not found"})


def post_feedback(body: str | None, caller: str) -> dict:
    try:
        payload = json.loads(body or "")
    except json.JSONDecodeError as e:
        raise BadRequest("body must be JSON") from e
    if not isinstance(payload, dict):
        raise BadRequest("body must be a JSON object")
    alert_id = payload.get("alert_id", "")
    verdict = payload.get("verdict")
    note = payload.get("note", "")
    if not isinstance(alert_id, str) or not _ID_RE.match(alert_id):
        raise BadRequest("invalid alert_id")
    # `verdict in VERDICTS` raises TypeError on an unhashable JSON value
    # (list/dict), which would surface as a 500 for a plainly bad request.
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        raise BadRequest(f"verdict must be one of {sorted(VERDICTS)}")
    if not isinstance(note, str) or len(note) > 1000:
        raise BadRequest("note must be a string of at most 1000 characters")

    try:
        resp = ddb.Table(ALERTS_TABLE).update_item(
            Key={"alert_id": alert_id},
            UpdateExpression=(
                "SET #status = :triaged, feedback_verdict = :v, feedback_note = :n, "
                "feedback_by = :by, feedback_at_ms = :at"
            ),
            # Newer than the stored verdict, or none yet. Without this, two
            # overlapping requests could land in DynamoDB in one order and
            # their label records in the other.
            ConditionExpression=(
                "attribute_exists(alert_id) AND "
                "(attribute_not_exists(feedback_at_ms) OR feedback_at_ms < :at)"
            ),
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
            ExpressionAttributeNames={"#status": "status"},
            ExpressionAttributeValues={
                ":triaged": "triaged", ":v": verdict, ":n": note,
                ":by": caller, ":at": int(time.time() * 1000),
            },
            ReturnValues="ALL_NEW",
        )
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            if not e.response.get("Item"):
                return respond(404, {"error": "alert not found"})
            # A verdict stamped later than this one is already stored.
            return respond(409, {"error": "a newer verdict was recorded for this alert"})
        raise
    alert = resp["Attributes"]
    # After the update, so the record is the alert exactly as triaged. If the
    # write fails the caller gets a 500 and retries: the retry is a newer
    # verdict with its own key, and the export keeps the newest per alert.
    write_label(alert)
    return respond(200, alert)


def label_key(alert: dict) -> str:
    return (f"{LABEL_PREFIX}/{alert['model_version']}/{alert['alert_id']}/"
            f"{int(alert['feedback_at_ms'])}.json")


def write_label(alert: dict) -> None:
    if not DATA_BUCKET:
        return
    s3.put_object(
        Bucket=DATA_BUCKET,
        Key=label_key(alert),
        Body=json.dumps(alert, default=_json_default, sort_keys=True).encode(),
        ContentType="application/json",
    )


def lambda_handler(event: dict, context: Any) -> dict:
    route = event.get("routeKey", "")
    params = event.get("queryStringParameters") or {}
    path_params = event.get("pathParameters") or {}
    iam = ((event.get("requestContext") or {}).get("authorizer") or {}).get("iam") or {}
    caller = iam.get("userArn") or "unknown"
    try:
        if route == "GET /alerts":
            return list_alerts(params)
        if route == "GET /alerts/{alert_id}":
            return get_alert(path_params.get("alert_id", ""))
        if route == "POST /feedback":
            body = event.get("body")
            if event.get("isBase64Encoded") and body:
                body = base64.b64decode(body).decode()
            return post_feedback(body, caller)
        return respond(404, {"error": "not found"})
    except BadRequest as e:
        return respond(400, {"error": str(e)})
    except Exception:
        logger.exception("Unhandled error on %s", route)
        return respond(500, {"error": "internal error"})
