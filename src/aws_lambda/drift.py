"""
Drift monitor Lambda — runs once a day (EventBridge Scheduler).

For one UTC day of the scorer's prediction log
(s3://DATA_BUCKET/predictions/dt=YYYY-MM-DD/*.jsonl.gz), restricted to the
serving model version:
  * PSI of every model feature and of the attack score against the site
    baseline, s3://DATA_BUCKET/references/<version>/site.json, when one has
    been built (scripts/site_baseline.py), and always against the training
    reference shipped in the bundle. The site baseline is primary: any
    network differs from the 2015 training testbed on nearly every feature
    (scripts/zeek_lab.py measured 20 of 21 features over 0.25 on plain
    benign web traffic), so only PSI against the site's own traffic says
    whether *this* site changed. Without a baseline the report says so and
    falls back to the training reference.
  * alert rate vs the rate the threshold was chosen for
  * analyst feedback for that day's alerts (true/false positive verdicts
    from POST /feedback) -> observed precision
Writes s3://DATA_BUCKET/reports/drift/dt=<day>/<version>.json and emits
MaxFeaturePSI / AttackScorePSI via Embedded Metric Format (an alarm fires
on MaxFeaturePSI). Event {"day": "YYYY-MM-DD"} overrides the default
(yesterday).

Only needs bundle.json (no model load), numpy, and a handful of S3 calls,
so a daily run stays far inside the free tier.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from contracts import is_synthetic_sensor
from inference.drift import feature_psi, proportions, psi

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

MODEL_BUCKET = os.environ.get("MODEL_BUCKET", "")
MODEL_PREFIX = os.environ.get("MODEL_PREFIX", "")
DATA_BUCKET = os.environ.get("DATA_BUCKET", "")
ALERTS_TABLE = os.environ.get("ALERTS_TABLE", "")
MIN_ROWS = int(os.environ.get("DRIFT_MIN_ROWS", "200"))
MAX_ROWS = int(os.environ.get("DRIFT_MAX_ROWS", "200000"))
# Alert days whose verdicts are re-counted each run, so a verdict recorded
# days after the alert still reaches a report.
FEEDBACK_LOOKBACK_DAYS = int(os.environ.get("DRIFT_FEEDBACK_LOOKBACK_DAYS", "7"))
# Sensors whose traffic is test traffic (scripts/e2e_check.py, run after every
# deploy). It is drawn from the training distribution and half of it is
# attacks, so counting it would pull PSI toward zero and the alert rate and
# precision toward whatever the test sample happens to contain.
PSI_MAJOR = 0.25

s3 = boto3.client("s3")
ddb = boto3.resource("dynamodb")


def site_reference_key(version: str) -> str:
    return f"references/{version}/site.json"


def load_site_reference(version: str) -> dict | None:
    """The site baseline for this release, or None if none has been built."""
    try:
        obj = s3.get_object(Bucket=DATA_BUCKET, Key=site_reference_key(version))
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
            return None
        raise
    return json.loads(obj["Body"].read())


def load_spec() -> dict:
    obj = s3.get_object(Bucket=MODEL_BUCKET, Key=f"{MODEL_PREFIX.strip('/')}/bundle.json")
    return json.loads(obj["Body"].read())


def read_predictions(day: str, version: str) -> tuple[list[dict], int]:
    """Real traffic only, one row per flow; also returns how many synthetic
    rows were left out.

    A retried batch re-logs flows it already wrote, so counting both copies
    would skew PSI and the alert rate toward whatever failed; the first copy
    of each flow_id wins."""
    rows: list[dict] = []
    seen: set[str] = set()
    synthetic = 0
    pages = s3.get_paginator("list_objects_v2").paginate(
        Bucket=DATA_BUCKET, Prefix=f"predictions/dt={day}/")
    for page in pages:
        for obj in page.get("Contents", []):
            body = gzip.decompress(s3.get_object(Bucket=DATA_BUCKET, Key=obj["Key"])["Body"].read())
            for line in body.decode().splitlines():
                row = json.loads(line)
                if row.get("model_version") != version or "attack_score" not in row:
                    continue
                if is_synthetic_sensor(row.get("sensor_id")):
                    synthetic += 1
                    continue
                flow_id = row.get("flow_id")
                if flow_id is not None:
                    if flow_id in seen:
                        continue
                    seen.add(flow_id)
                rows.append(row)
                if len(rows) >= MAX_ROWS:
                    return rows, synthetic
    return rows, synthetic


def _days_ending(day: str, count: int) -> list[str]:
    end = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return [(end - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(count - 1, -1, -1)]


def feedback_summary(day: str, version: str, lookback_days: int | None = None) -> dict:
    """Precision over a trailing window of alert days, not just `day`.

    Analysts triage on their own schedule, so a verdict recorded today usually
    lands on an alert from an earlier day. A single-day query would read that
    alert only in the run that already happened, and the verdict would never
    appear in any report.
    """
    days = _days_ending(day, max(FEEDBACK_LOOKBACK_DAYS if lookback_days is None else lookback_days, 1))
    counts = {"true_positive": 0, "false_positive": 0}
    alerts = synthetic = 0
    # Precision is the model's; alerts from sensor-side detectors (scan test)
    # are counted on their own so they can neither inflate nor dilute it.
    by_detector: dict[str, dict[str, int]] = {}
    table = ddb.Table(ALERTS_TABLE)
    for d in days:
        kwargs: dict[str, Any] = {"IndexName": "by-day", "KeyConditionExpression": Key("day").eq(d)}
        while True:
            page = table.query(**kwargs)
            for item in page.get("Items", []):
                if item.get("model_version") != version:
                    continue
                if is_synthetic_sensor(item.get("sensor_id")):
                    synthetic += 1
                    continue
                verdict = item.get("feedback_verdict")
                detector = item.get("detector") or "model"
                if detector != "model":
                    d = by_detector.setdefault(detector, {"alerts": 0, "true_positive": 0, "false_positive": 0})
                    d["alerts"] += 1
                    if verdict in counts:
                        d[verdict] += 1
                    continue
                alerts += 1
                if verdict in counts:
                    counts[verdict] += 1
            if "LastEvaluatedKey" not in page:
                break
            kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
    reviewed = counts["true_positive"] + counts["false_positive"]
    return {"window_days": len(days), "window_start": days[0], "window_end": days[-1],
            "alerts": alerts, "synthetic_alerts_excluded": synthetic, "reviewed": reviewed, **counts,
            "observed_precision": counts["true_positive"] / reviewed if reviewed else None,
            "detector_alerts": by_detector}


def psi_against(reference: dict, rows: list[dict]) -> dict:
    columns = {name: [r["features"].get(name) for r in rows]
               for name in reference.get("features", {})}
    columns = {k: v for k, v in columns.items() if all(x is not None for x in v)}
    per_feature = feature_psi(reference, columns)
    score_ref = reference["attack_score"]
    return {
        "attack_score_psi": psi(score_ref["proportions"],
                                proportions(score_ref, [r["attack_score"] for r in rows])),
        "feature_psi": dict(sorted(per_feature.items(), key=lambda kv: -kv[1])),
        "max_feature_psi": max(per_feature.values(), default=0.0),
        "drifted_features": [f for f, v in per_feature.items() if v > PSI_MAJOR],
    }


def build_report(day: str, spec: dict, rows: list[dict], feedback: dict,
                 site: dict | None = None) -> dict:
    report: dict[str, Any] = {
        "day": day,
        "model_version": spec["version"],
        "rows": len(rows),
        "feedback": feedback,
        "psi_major_threshold": PSI_MAJOR,
        # Which reference the top-level PSI fields (and the alarm metric) use.
        "reference": "site" if site else "training",
        "site_reference": ({k: site.get(k) for k in ("source", "created_at", "days", "rows")}
                           if site else None),
    }
    if len(rows) < MIN_ROWS:
        report["status"] = "insufficient_data"
        return report

    vs_training = psi_against(spec.get("reference", {}), rows)
    primary = psi_against(site, rows) if site else vs_training
    report.update({
        "status": "ok",
        **primary,
        "alert_rate": sum(1 for r in rows if r.get("alert")) / len(rows),
        "decision": {k: spec.get("decision", {}).get(k) for k in ("threshold", "target_fpr")},
    })
    if site:
        report["vs_training_reference"] = vs_training
    return report


def emit_metrics(version: str, metrics: dict[str, float]) -> None:
    print(json.dumps({
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": "DriftAnchor",
                "Dimensions": [["ModelVersion"]],
                "Metrics": [{"Name": k, "Unit": "None"} for k in metrics],
            }],
        },
        "ModelVersion": version,
        **metrics,
    }))


def _yesterday() -> str:
    return (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")


def lambda_handler(event: dict, context: Any) -> dict:
    day = (event or {}).get("day") or _yesterday()
    datetime.strptime(day, "%Y-%m-%d")  # reject malformed overrides
    spec = load_spec()
    rows, synthetic = read_predictions(day, spec["version"])
    site = load_site_reference(spec["version"])
    report = build_report(day, spec, rows, feedback_summary(day, spec["version"]), site)
    report["synthetic_rows_excluded"] = synthetic
    s3.put_object(
        Bucket=DATA_BUCKET,
        Key=f"reports/drift/dt={day}/{spec['version']}.json",
        Body=json.dumps(report, indent=2).encode(),
        ContentType="application/json",
    )
    if report["status"] == "ok":
        emit_metrics(spec["version"], {
            "MaxFeaturePSI": report["max_feature_psi"],
            "AttackScorePSI": report["attack_score_psi"],
        })
    logger.info("Drift %s %s: %s rows, status %s", day, spec["version"], len(rows), report["status"])
    return {k: report.get(k) for k in ("day", "model_version", "rows", "synthetic_rows_excluded",
                                       "status", "reference", "max_feature_psi", "attack_score_psi",
                                       "drifted_features")}
