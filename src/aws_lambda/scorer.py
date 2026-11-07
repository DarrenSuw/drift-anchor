"""
Scorer Lambda — SQS (FLOW_FEATURES_V1 messages) -> predictions + alerts.

Flow per invocation (one SQS batch):
  1. Parse + validate every record against the contract.
  2. Transform all valid records with the inference bundle (training-exact
     encoding/scaling) and predict the whole batch in one DMatrix.
  3. For non-Normal predictions at or above ALERT_THRESHOLD: compute per-flow
     TreeSHAP contributions, write an idempotent alert (alert_id derived from
     flow_id + model version, conditional put), then notify SNS.
  4. Append every prediction (with raw features) to S3 as gzip JSONL for
     drift analysis / retraining (Athena-queryable, partitioned by day).
  5. Emit CloudWatch metrics via Embedded Metric Format (stdout JSON).
  6. Return partial batch failures so only failed records are retried; after
     maxReceiveCount they land in the DLQ.

Packaging: the Lambda zip root is src/, so modules import as top-level
`inference`, `contracts`. No dependency on src.config — the bundle carries
feature order, class order and transforms.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import boto3
import numpy as np
from botocore.exceptions import ClientError

from contracts import ContractError, validate_flow_message
from inference.bundle import FeatureError, InferenceBundle

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

MODEL_BUCKET = os.environ.get("MODEL_BUCKET", "")
MODEL_PREFIX = os.environ.get("MODEL_PREFIX", "models/xgb-l0-v1/")
ALERTS_TABLE = os.environ.get("ALERTS_TABLE", "drift-anchor-alerts")
DATA_BUCKET = os.environ.get("DATA_BUCKET", "")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
ALERT_THRESHOLD = float(os.environ.get("ALERT_THRESHOLD", "0.70"))
ALERT_TTL_DAYS = int(os.environ.get("ALERT_TTL_DAYS", "30"))
BENIGN_CLASS = os.environ.get("BENIGN_CLASS", "Normal")
TOP_K = 5

s3 = boto3.client("s3")
sns = boto3.client("sns")
ddb = boto3.resource("dynamodb")

_bundle: InferenceBundle | None = None


# ─── Model loading ───────────────────────────────────────────────────────────

def get_bundle() -> InferenceBundle:
    """Download and load the bundle once per container (cached while warm)."""
    global _bundle
    if _bundle is None:
        local = Path("/tmp/bundle") / MODEL_PREFIX.strip("/").replace("/", "_")
        local.mkdir(parents=True, exist_ok=True)
        for name in ("bundle.json", "model.ubj"):
            s3.download_file(MODEL_BUCKET, f"{MODEL_PREFIX.rstrip('/')}/{name}", str(local / name))
        _bundle = InferenceBundle.load(local)
        logger.info("Loaded bundle %s from s3://%s/%s", _bundle.version, MODEL_BUCKET, MODEL_PREFIX)
    return _bundle


# ─── Helpers ─────────────────────────────────────────────────────────────────

def to_dynamo(value: Any) -> Any:
    """DynamoDB rejects Python floats; convert recursively to Decimal."""
    if isinstance(value, float):
        if not np.isfinite(value):
            return None
        return Decimal(repr(round(value, 6)))
    if isinstance(value, dict):
        return {k: to_dynamo(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_dynamo(v) for v in value]
    return value


def alert_id_for(flow_id: str, model_version: str) -> str:
    return hashlib.sha256(f"{flow_id}|{model_version}".encode()).hexdigest()[:32]


def _utc_day(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


def emit_metrics(model_version: str, **counts: float) -> None:
    """CloudWatch Embedded Metric Format: metrics from a log line, no API call."""
    print(json.dumps({
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": "DriftAnchor",
                "Dimensions": [["ModelVersion"]],
                "Metrics": [{"Name": k, "Unit": "None" if k.endswith("Rate") else "Count"}
                            for k in counts],
            }],
        },
        "ModelVersion": model_version,
        **counts,
    }))


# ─── Alert persistence ───────────────────────────────────────────────────────

def build_alert(message: dict, bundle: InferenceBundle, proba: np.ndarray,
                class_idx: int, contrib_row: np.ndarray) -> dict:
    now = time.time()
    return {
        "alert_id": alert_id_for(message["flow_id"], bundle.version),
        "flow_id": message["flow_id"],
        "sensor_id": message["sensor_id"],
        "day": _utc_day(message["ts"]),
        "ts_ms": int(message["ts"] * 1000),
        "src_ip": message.get("src_ip"),
        "src_port": message.get("src_port"),
        "dst_ip": message.get("dst_ip"),
        "dst_port": message.get("dst_port"),
        "proto": message.get("proto"),
        "predicted_class": bundle.class_names[class_idx],
        "confidence": float(proba[class_idx]),
        "class_probabilities": {c: float(p) for c, p in zip(bundle.class_names, proba)},
        "top_features": bundle.top_contributions(contrib_row, class_idx, k=TOP_K),
        "explanation_type": "treeshap_per_flow",
        "model_version": bundle.version,
        "alert_threshold": ALERT_THRESHOLD,
        "status": "open",
        "created_at_ms": int(now * 1000),
        "expires_at": int(now) + ALERT_TTL_DAYS * 86400,
    }


def put_alert(alert: dict) -> bool:
    """Conditional put. Returns False if this alert already exists (retry)."""
    try:
        ddb.Table(ALERTS_TABLE).put_item(
            Item=to_dynamo(alert),
            ConditionExpression="attribute_not_exists(alert_id)",
        )
        return True
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            return False
        raise


def notify(alert: dict) -> bool:
    if not SNS_TOPIC_ARN:
        return False
    top = ", ".join(f"{f['feature']} ({f['shap']:+.2f})" for f in alert["top_features"])
    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=f"Drift-Anchor: {alert['predicted_class']} ({alert['confidence']:.0%})"[:100],
        Message=(
            f"Predicted: {alert['predicted_class']}  confidence {alert['confidence']:.2%}\n"
            f"Flow: {alert['src_ip']}:{alert['src_port']} -> {alert['dst_ip']}:{alert['dst_port']}"
            f" {alert['proto']}  ({alert['flow_id']})\n"
            f"Model: {alert['model_version']}\n"
            f"Top contributing features (per-flow TreeSHAP): {top}\n"
            f"Alert id: {alert['alert_id']}\n"
        ),
    )
    return True


def write_predictions(rows: list[dict], request_id: str) -> None:
    if not DATA_BUCKET or not rows:
        return
    day = _utc_day(time.time())
    body = gzip.compress("\n".join(json.dumps(r) for r in rows).encode())
    s3.put_object(
        Bucket=DATA_BUCKET,
        Key=f"predictions/dt={day}/{request_id}.jsonl.gz",
        Body=body,
        ContentType="application/x-ndjson",
        ContentEncoding="gzip",
    )


# ─── Handler ─────────────────────────────────────────────────────────────────

def lambda_handler(event: dict, context: Any) -> dict:
    records = event.get("Records") or []
    failures: list[str] = []
    valid: list[tuple[str, dict]] = []
    invalid = 0
    seen: set[str] = set()

    for record in records:
        message_id = record.get("messageId", "")
        try:
            message = validate_flow_message(json.loads(record.get("body") or ""))
        except (json.JSONDecodeError, ContractError) as e:
            # Retrying cannot fix a malformed message: let it reach the DLQ.
            logger.warning("Invalid message %s: %s", message_id, e)
            failures.append(message_id)
            invalid += 1
            continue
        if message["flow_id"] in seen:  # duplicate delivery within one batch
            continue
        seen.add(message["flow_id"])
        valid.append((message_id, message))

    bundle = get_bundle()

    rows: list[np.ndarray] = []
    scored: list[tuple[str, dict]] = []
    for message_id, message in valid:
        try:
            rows.append(bundle.transform([message["features"]])[0])
            scored.append((message_id, message))
        except FeatureError as e:
            logger.warning("Unusable features in %s (%s): %s", message_id, message["flow_id"], e)
            failures.append(message_id)
            invalid += 1

    alerts_written = duplicates = notify_failures = 0
    predictions: list[dict] = []
    benign_idx = bundle.class_names.index(BENIGN_CLASS)

    if scored:
        X = np.vstack(rows)
        proba = bundle.predict_proba(X)
        pred = proba.argmax(axis=1)
        alert_rows = [i for i in range(len(scored))
                      if pred[i] != benign_idx and proba[i, pred[i]] >= ALERT_THRESHOLD]
        contribs = bundle.contributions(X[alert_rows]) if alert_rows else None
        contrib_for = {row: contribs[j] for j, row in enumerate(alert_rows)}

        for i, (message_id, message) in enumerate(scored):
            predictions.append({
                "flow_id": message["flow_id"],
                "sensor_id": message["sensor_id"],
                "ts": message["ts"],
                "model_version": bundle.version,
                "predicted_class": bundle.class_names[pred[i]],
                "confidence": float(proba[i, pred[i]]),
                "probabilities": [round(float(p), 6) for p in proba[i]],
                "features": message["features"],
            })
            if i not in contrib_for:
                continue
            alert = build_alert(message, bundle, proba[i], int(pred[i]), contrib_for[i])
            try:
                if not put_alert(alert):
                    duplicates += 1
                    continue
            except Exception:
                logger.exception("Alert write failed for %s", message["flow_id"])
                failures.append(message_id)  # retry this record
                continue
            alerts_written += 1
            try:
                notify(alert)
            except Exception:
                # Alert is persisted; notification is best effort.
                logger.exception("SNS publish failed for alert %s", alert["alert_id"])
                notify_failures += 1

    try:
        write_predictions(predictions, getattr(context, "aws_request_id", None) or uuid.uuid4().hex)
    except Exception:
        logger.exception("Prediction log write failed (%d rows)", len(predictions))

    n = len(predictions)
    attack = sum(1 for p in predictions if p["predicted_class"] != BENIGN_CLASS)
    emit_metrics(
        bundle.version,
        FlowsScored=n,
        AlertsWritten=alerts_written,
        DuplicateAlerts=duplicates,
        InvalidMessages=invalid,
        NotificationFailures=notify_failures,
        PredictedAttackRate=(attack / n) if n else 0.0,
    )
    return {"batchItemFailures": [{"itemIdentifier": mid} for mid in failures]}
