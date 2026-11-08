"""
Scorer Lambda — SQS (FLOW_FEATURES_V1 messages) -> predictions + alerts.

Flow per invocation (one SQS batch):
  1. Parse + validate every record against the contract.
  2. Transform all valid records with the inference bundle (training-exact
     encoding/scaling) and predict the whole batch in one DMatrix.
  3. Alert when attack_score = 1 - P(Normal) reaches the threshold: the
     sensor's own, if the operator has set one from days of its traffic they
     vouch for (scripts/sensor_thresholds.py ->
     s3://DATA_BUCKET/references/<version>/thresholds.json), else the
     bundle's (chosen on validation data for a target benign FPR). Benign
     traffic differs by sensor: on CSE-CIC-IDS2018 the release's one
     threshold false-alarms on 6.7% of ordinary hosts' flows, a per-sensor
     one on 0.9% (results/cic_site_adaptation.json). Compute per-flow
     TreeSHAP contributions, write an idempotent alert (alert_id derived from
     flow_id + model version, conditional put), then notify SNS.
     A message may also carry `detections` from stateful sensor-side
     detectors (src/ingestion/scan_detector.py: per-source port-scan test).
     Each becomes its own alert, tagged with its detector and carrying its
     evidence instead of a model score explanation: the model cannot see a
     scan in one flow, and the training data barely contains one.
  4. Append every prediction (with raw features) to S3 as gzip JSONL for
     drift analysis / retraining (Athena-queryable, partitioned by day).
  5. Emit CloudWatch metrics via Embedded Metric Format (stdout JSON).
     Synthetic traffic (`e2e-` sensors: the post-deploy smoke test) is scored
     and stored exactly like real traffic, so the check sees the real path,
     but it is never notified and never counted in the traffic metrics.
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
from typing import Any

import boto3
import numpy as np
from botocore.exceptions import ClientError

from contracts import ContractError, is_synthetic_sensor, validate_flow_message
from inference.bundle import FeatureError, InferenceBundle

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

MODEL_BUCKET = os.environ.get("MODEL_BUCKET", "")
MODEL_PREFIX = os.environ.get("MODEL_PREFIX", "")
ALERTS_TABLE = os.environ.get("ALERTS_TABLE", "drift-anchor-alerts")
DATA_BUCKET = os.environ.get("DATA_BUCKET", "")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
ALERT_TTL_DAYS = int(os.environ.get("ALERT_TTL_DAYS", "30"))
# How long a warm container trusts its copy of the per-sensor thresholds, so
# an operator's upload takes effect within minutes, without a redeploy.
THRESHOLDS_TTL_S = float(os.environ.get("THRESHOLDS_TTL_S", "300"))
# Decimals of attack_score in the prediction log. Thresholds derived from the
# log (scripts/sensor_thresholds.py) account for this rounding.
SCORE_DECIMALS = 6
TOP_K = 5

s3 = boto3.client("s3")
sns = boto3.client("sns")
ddb = boto3.resource("dynamodb")

_bundle: InferenceBundle | None = None
_thresholds: dict[str, float] | None = None
_thresholds_loaded_at = 0.0


# ─── Model loading ───────────────────────────────────────────────────────────

def get_bundle() -> InferenceBundle:
    """Download and load the bundle once per container (cached while warm)."""
    global _bundle
    if _bundle is None:
        _bundle = InferenceBundle.from_s3(s3, MODEL_BUCKET, MODEL_PREFIX, "/tmp/bundle")
        logger.info("Loaded bundle %s from s3://%s/%s (threshold %.4f)",
                    _bundle.version, MODEL_BUCKET, MODEL_PREFIX, _bundle.threshold)
    return _bundle


def thresholds_key(version: str) -> str:
    return f"references/{version}/thresholds.json"


def get_sensor_thresholds(version: str, now: float | None = None) -> dict[str, float]:
    """sensor_id -> threshold, refreshed every THRESHOLDS_TTL_S. No file
    means none set. A failed read keeps the last good copy (or none):
    scoring must never stop because this file is unreadable."""
    global _thresholds, _thresholds_loaded_at
    now = time.time() if now is None else now
    if _thresholds is not None and now - _thresholds_loaded_at < THRESHOLDS_TTL_S:
        return _thresholds
    try:
        obj = s3.get_object(Bucket=DATA_BUCKET, Key=thresholds_key(version))
        spec = json.loads(obj["Body"].read())
        if spec.get("model_version") != version:
            raise ValueError(f"thresholds are for {spec.get('model_version')!r}, not {version!r}")
        loaded = {sensor: float(v["threshold"]) for sensor, v in spec.get("sensors", {}).items()
                  if not is_synthetic_sensor(sensor) and 0.0 <= float(v["threshold"]) <= 1.0}
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
            loaded = {}
        else:
            logger.exception("Could not read per-sensor thresholds; keeping the last copy")
            loaded = _thresholds or {}
    except Exception:
        logger.exception("Unusable per-sensor thresholds; keeping the last copy")
        loaded = _thresholds or {}
    _thresholds, _thresholds_loaded_at = loaded, now
    return _thresholds


def threshold_for(sensor_id: str, bundle: InferenceBundle, sensor_thresholds: dict[str, float]):
    """(threshold, source). Synthetic sensors always use the bundle's, so the
    smoke test keeps checking the release's own decision."""
    if not is_synthetic_sensor(sensor_id) and sensor_id in sensor_thresholds:
        return sensor_thresholds[sensor_id], "sensor"
    return bundle.threshold, "bundle"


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
                score: float, class_idx: int, contrib_row: np.ndarray,
                threshold: float | None = None, threshold_source: str = "bundle") -> dict:
    threshold = bundle.threshold if threshold is None else threshold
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
        # Calibrated P(attack); the attack type is a best guess on top of it.
        "confidence": float(bundle.attack_probability(np.array([score]))[0]),
        "attack_score": float(score),
        "class_probabilities": {c: float(p) for c, p in zip(bundle.class_names, proba)},
        "top_features": bundle.top_contributions(contrib_row, k=TOP_K),
        "explanation_type": "treeshap_per_flow",
        "detector": "model",
        # Raw features, so an analyst verdict on this alert is a complete
        # training example on its own (see the API's label record).
        "features": message["features"],
        "model_version": bundle.version,
        "alert_threshold": threshold,
        "threshold_source": threshold_source,
        "status": "open",
        "created_at_ms": int(now * 1000),
        "expires_at": int(now) + ALERT_TTL_DAYS * 86400,
    }


DETECTOR_CLASS = {"trw_scan": "Reconnaissance"}


def build_detection_alert(message: dict, bundle: InferenceBundle, detection: dict, score: float) -> dict:
    """An alert raised by a sensor-side detector rather than the model."""
    now = time.time()
    detector = detection["detector"]
    return {
        # Keyed by detector too: the model may alert on the same flow.
        "alert_id": alert_id_for(f"{message['flow_id']}|{detector}", bundle.version),
        "flow_id": message["flow_id"],
        "sensor_id": message["sensor_id"],
        "day": _utc_day(message["ts"]),
        "ts_ms": int(message["ts"] * 1000),
        "src_ip": message.get("src_ip"),
        "src_port": message.get("src_port"),
        "dst_ip": message.get("dst_ip"),
        "dst_port": message.get("dst_port"),
        "proto": message.get("proto"),
        "detector": detector,
        "predicted_class": DETECTOR_CLASS.get(detector, "Unknown"),
        # No calibrated probability: the detector's error rates are its
        # alpha/beta parameters, recorded in the evidence.
        "confidence": None,
        "attack_score": float(score),  # what the model made of the same flow
        "top_features": [],
        "explanation_type": "sequential_hypothesis_test",
        "evidence": detection,
        "features": message["features"],
        "model_version": bundle.version,
        "alert_threshold": None,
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
    if alert.get("detector", "model") != "model":
        ev = alert.get("evidence") or {}
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=f"Drift-Anchor: {alert['predicted_class']} from {ev.get('src_ip')} ({alert['detector']})"[:100],
            Message=(
                f"Detector: {alert['detector']} (sequential test, params {ev.get('params')})\n"
                f"Source {ev.get('src_ip')}: {ev.get('failed_first_contacts')} of "
                f"{ev.get('first_contacts')} first contacts failed; log LR "
                f"{ev.get('log_likelihood_ratio')} >= {ev.get('threshold')}\n"
                f"Triggering flow: {alert['src_ip']}:{alert['src_port']} -> "
                f"{alert['dst_ip']}:{alert['dst_port']} {alert['proto']}  ({alert['flow_id']})\n"
                f"Model score for that flow: {alert['attack_score']:.4f} (model {alert['model_version']})\n"
                f"Alert id: {alert['alert_id']}\n"
            ),
        )
        return True
    top = ", ".join(f"{f['feature']} ({f['shap']:+.2f})" for f in alert["top_features"])
    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=f"Drift-Anchor: {alert['predicted_class']} (P(attack) {alert['confidence']:.0%})"[:100],
        Message=(
            f"Likely type: {alert['predicted_class']}  P(attack) {alert['confidence']:.2%}"
            f"  (score {alert['attack_score']:.4f} >= threshold {alert['alert_threshold']:.4f})\n"
            f"Flow: {alert['src_ip']}:{alert['src_port']} -> {alert['dst_ip']}:{alert['dst_port']}"
            f" {alert['proto']}  ({alert['flow_id']})\n"
            f"Model: {alert['model_version']}\n"
            f"Features pushing away from benign (per-flow TreeSHAP): {top}\n"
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
    synthetic = 0

    def persist(alert: dict, message_id: str, is_test: bool) -> None:
        nonlocal alerts_written, duplicates, notify_failures
        try:
            if not put_alert(alert):
                duplicates += not is_test
                return
        except Exception:
            logger.exception("Alert write failed for %s", alert["flow_id"])
            if message_id not in failures:
                failures.append(message_id)  # retry this record
            return
        if is_test:
            return  # stored for the smoke check; nobody is paged
        alerts_written += 1
        try:
            notify(alert)
        except Exception:
            # Alert is persisted; notification is best effort.
            logger.exception("SNS publish failed for alert %s", alert["alert_id"])
            notify_failures += 1
    predictions: list[dict] = []

    if scored:
        X = np.vstack(rows)
        proba = bundle.predict_proba(X)
        score = bundle.attack_score(proba)
        kind = bundle.attack_type(proba)
        sensor_thresholds = get_sensor_thresholds(bundle.version)
        decision = [threshold_for(message["sensor_id"], bundle, sensor_thresholds) for _, message in scored]
        alert_rows = [i for i in range(len(scored)) if score[i] >= decision[i][0]]
        contribs = bundle.contributions(X[alert_rows]) if alert_rows else None
        contrib_for = {row: contribs[j] for j, row in enumerate(alert_rows)}

        for i, (message_id, message) in enumerate(scored):
            is_test = is_synthetic_sensor(message["sensor_id"])
            synthetic += is_test
            detections = message.get("detections") or []
            predictions.append({
                "flow_id": message["flow_id"],
                "sensor_id": message["sensor_id"],
                "ts": message["ts"],
                "model_version": bundle.version,
                "attack_score": round(float(score[i]), SCORE_DECIMALS),
                "alert": bool(score[i] >= decision[i][0]),
                **({"threshold": decision[i][0]} if decision[i][1] == "sensor" else {}),
                "attack_type": bundle.class_names[kind[i]],
                "probabilities": [round(float(p), 6) for p in proba[i]],
                "features": message["features"],
                **({"detections": [d["detector"] for d in detections]} if detections else {}),
            })
            for detection in detections:
                persist(build_detection_alert(message, bundle, detection, float(score[i])),
                        message_id, is_test)
            if i in contrib_for:
                persist(build_alert(message, bundle, proba[i], float(score[i]), int(kind[i]), contrib_for[i],
                                    threshold=decision[i][0], threshold_source=decision[i][1]),
                        message_id, is_test)

    try:
        write_predictions(predictions, getattr(context, "aws_request_id", None) or uuid.uuid4().hex)
    except Exception:
        # The prediction log is the only record of benign flows — acknowledging
        # these messages would lose them for good. Retry every record that is
        # not already failing: alerts are idempotent (conditional put) and the
        # drift reader de-duplicates on flow_id, so a replay is harmless.
        logger.exception("Prediction log write failed (%d rows) — retrying batch", len(predictions))
        already = set(failures)
        failures.extend(mid for mid, _ in scored if mid and mid not in already)

    real = [p for p in predictions if not is_synthetic_sensor(p["sensor_id"])]
    n = len(real)
    counts = dict(
        FlowsScored=n,
        AlertsWritten=alerts_written,
        DuplicateAlerts=duplicates,
        InvalidMessages=invalid,
        NotificationFailures=notify_failures,
        SyntheticFlows=synthetic,
    )
    if n:
        # No datapoint for a batch with no real traffic: a 0 would pull the
        # alarm's average down just as a smoke batch's ~45% would push it up.
        counts["AlertRate"] = sum(1 for p in real if p["alert"]) / n
    emit_metrics(bundle.version, **counts)
    return {"batchItemFailures": [{"itemIdentifier": mid} for mid in failures]}
