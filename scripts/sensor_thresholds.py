"""
Per-sensor alert thresholds, from days of each sensor's traffic you vouch for.

    python scripts/sensor_thresholds.py --end 2026-11-14 --days 7 --all-sensors   # dry run
    python scripts/sensor_thresholds.py --end 2026-11-14 --days 7 --sensors s1 s2 --upload

Why: one threshold cannot fit every sensor. The release's was chosen so 1%
of UNSW-NB15's validation benign flows alert. On CSE-CIC-IDS2018 the same
threshold false-alarms on 6.7% of ordinary hosts' flows and 9.7% of a
server's, while a threshold set per sensor on its own recent traffic brings
both under 1% (results/cic_site_adaptation.json). Benign traffic sits in a
different place on the score at every sensor.

What it does: reads N days of the prediction log for the served release,
one row per flow (smoke-test sensors never get a threshold), and for each
sensor with at least --min-rows flows sets the lowest threshold at which at
most --target-fpr of those flows would have alerted. Writes
s3://<data bucket>/references/<version>/thresholds.json, which the scorer
reads within THRESHOLDS_TTL_S (5 minutes) of an upload; delete it to go back
to the bundle's threshold everywhere.

Two guards, both deliberate:
  * The days are a claim that the traffic was benign. Built automatically,
    a threshold would quietly rise over whatever attack ran during them and
    stop alerting on it. Pick days you trust, name the sensors you trust
    them for (--sensors), and rebuild after a known change, like the site
    baseline (scripts/site_baseline.py).
  * By default a sensor's threshold is never set *below* the release's: the
    point is to stop a noisy sensor flooding analysts, not to lower the bar
    on the strength of benign days alone. --allow-lower lifts that floor.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from contracts import is_synthetic_sensor  # noqa: E402

MIN_ROWS = 1000      # at 1%, the threshold then rests on at least 10 flows above it
TARGET_FPR = 0.01    # the release's own target (src/train_select.py DEPLOY_TARGET_FPR)
LOG_RESOLUTION = 1e-6  # the prediction log rounds attack_score to 6 decimals (scorer.SCORE_DECIMALS)


def threshold_for_fpr(benign_scores, target_fpr: float, resolution: float = 0.0) -> float:
    """Lowest threshold at which at most target_fpr of benign scores alert
    (score >= t). Same rule as src.train_select.threshold_for_fpr, without
    its training dependencies.

    resolution: the rounding of the input scores. The prediction log keeps
    SCORE_DECIMALS decimals, but the scorer compares unrounded scores, so a
    flow logged as v may really score up to v + resolution/2. The threshold
    is placed above that whole interval; otherwise repetitive traffic that
    scores just above its logged value would all alert."""
    desc = np.sort(np.asarray(benign_scores, dtype=np.float64))[::-1]
    k = int(np.floor(target_fpr * len(desc)))
    if k >= len(desc):
        return 0.0
    return float(min(np.nextafter(desc[k] + resolution / 2, np.inf), 1.0))


def per_sensor_scores(rows: list[dict]) -> dict[str, list[float]]:
    """attack_score per real sensor, one row per flow across the whole window
    (a delivery retried across midnight is logged on two days)."""
    seen: set[str] = set()
    out: dict[str, list[float]] = defaultdict(list)
    for row in rows:
        sensor = row.get("sensor_id")
        if not sensor or is_synthetic_sensor(sensor):
            continue
        flow_id = row.get("flow_id")
        if flow_id is not None:
            if flow_id in seen:
                continue
            seen.add(flow_id)
        out[sensor].append(float(row["attack_score"]))
    return dict(out)


def build_thresholds(scores: dict[str, list[float]], bundle_threshold: float, version: str, days: list[str],
                     target_fpr: float = TARGET_FPR, min_rows: int = MIN_ROWS,
                     allow_lower: bool = False, only: set[str] | None = None) -> dict:
    sensors, skipped = {}, {}
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for sensor, vals in sorted(scores.items()):
        if only is not None and sensor not in only:
            continue
        if len(vals) < min_rows:
            skipped[sensor] = f"{len(vals)} flows, need {min_rows}"
            continue
        s = np.asarray(vals)
        q = threshold_for_fpr(s, target_fpr, resolution=LOG_RESOLUTION)
        t = q if allow_lower else max(q, bundle_threshold)
        sensors[sensor] = {
            "threshold": t,
            "fpr_quantile_threshold": q,
            "floored_at_bundle_threshold": t != q,
            "rows": int(len(s)),
            "alert_rate_at_bundle_threshold": float((s >= bundle_threshold).mean()),
            "alert_rate_at_this_threshold": float((s >= t).mean()),
            # Provenance on the entry itself: a later run for other sensors
            # keeps this entry, and must not make it look like that run's.
            "days": list(days),
            "created_at": created_at,
            "target_fpr": target_fpr,
            "allow_lower": allow_lower,
            "bundle_threshold": bundle_threshold,
        }
    return {
        "model_version": version,
        # Top level: the latest run. Each sensor entry carries its own run's.
        "created_at": created_at,
        "days": days,
        "target_fpr": target_fpr,
        "bundle_threshold": bundle_threshold,
        "allow_lower": allow_lower,
        "sensors": sensors,
        "skipped": skipped,
    }


def merge_with_existing(new: dict, existing: dict | None, replace: bool = False) -> tuple[dict, list[str]]:
    """Keep the existing file's thresholds for sensors this run did not set,
    so updating one sensor never silently drops another's (which would send
    it back to the release threshold and restart its alert flood). Returns
    (merged report, sensors kept from the existing file)."""
    if replace or not existing or existing.get("model_version") != new["model_version"]:
        return new, []
    kept = sorted(set(existing.get("sensors", {})) - set(new["sensors"]))
    merged = dict(new)
    merged["sensors"] = {**{s: existing["sensors"][s] for s in kept}, **new["sensors"]}
    return merged, kept


def read_sensor_rows(s3, bucket: str, day: str, version: str, sensors: set[str] | None) -> list[dict]:
    """One day of the prediction log, every row of the selected real sensors.
    Unlike the drift job's reader there is no row cap (a busy day must not
    make a small sensor look short of data), and only the three fields this
    needs are kept."""
    import gzip

    rows = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=f"predictions/dt={day}/"):
        for obj in page.get("Contents", []):
            body = gzip.decompress(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read())
            for line in body.decode().splitlines():
                row = json.loads(line)
                sensor = row.get("sensor_id")
                if (row.get("model_version") != version or "attack_score" not in row
                        or not sensor or is_synthetic_sensor(sensor)
                        or (sensors is not None and sensor not in sensors)):
                    continue
                rows.append({"sensor_id": sensor, "flow_id": row.get("flow_id"),
                             "attack_score": row["attack_score"]})
    return rows


def tf_output(name: str) -> str:
    return subprocess.check_output(
        ["terraform", f"-chdir={ROOT / 'infra'}", "output", "-raw", name], text=True
    ).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--end", required=True, help="last UTC day of the window, YYYY-MM-DD")
    ap.add_argument("--days", type=int, default=7)
    who = ap.add_mutually_exclusive_group()
    who.add_argument("--sensors", nargs="+", help="the sensors you vouch for these days for")
    who.add_argument("--all-sensors", action="store_true", help="vouch for every sensor's traffic")
    ap.add_argument("--target-fpr", type=float, default=TARGET_FPR)
    ap.add_argument("--min-rows", type=int, default=MIN_ROWS)
    ap.add_argument("--allow-lower", action="store_true", help="let a threshold fall below the release's")
    ap.add_argument("--upload", action="store_true", help="write it where the scorer reads it")
    ap.add_argument("--replace", action="store_true",
                    help="drop thresholds of sensors not in this run (default: keep them)")
    ap.add_argument("--region", default="ap-southeast-1")
    args = ap.parse_args()
    datetime.strptime(args.end, "%Y-%m-%d")
    if not 0 < args.target_fpr < 1:
        raise SystemExit("--target-fpr must be between 0 and 1")
    if args.upload and not (args.sensors or args.all_sensors):
        raise SystemExit("--upload needs --sensors (the ones you vouch for) or --all-sensors")

    # The drift module builds its AWS clients at import (it is a Lambda).
    os.environ.setdefault("AWS_DEFAULT_REGION", args.region)
    import boto3
    from botocore.exceptions import ClientError
    from aws_lambda import drift, scorer

    s3 = boto3.client("s3", region_name=args.region)
    drift.s3, drift.DATA_BUCKET = s3, tf_output("data_bucket_name")
    model_bucket, model_prefix = tf_output("model_bucket_name"), tf_output("model_prefix")
    spec = json.loads(s3.get_object(Bucket=model_bucket, Key=f"{model_prefix}/bundle.json")["Body"].read())
    bundle_threshold = float(spec["decision"]["threshold"])

    days = drift._days_ending(args.end, max(args.days, 1))
    selected = set(args.sensors) if args.sensors else None
    rows: list[dict] = []
    for day in days:
        rows += read_sensor_rows(s3, drift.DATA_BUCKET, day, spec["version"], selected)
    report = build_thresholds(per_sensor_scores(rows), bundle_threshold, spec["version"], days,
                              args.target_fpr, args.min_rows, args.allow_lower, selected)
    for sensor in sorted((selected or set()) - set(report["sensors"]) - set(report["skipped"])):
        report["skipped"][sensor] = "no flows in the window"
    print(f"{spec['version']}, {days[0]}..{days[-1]}, release threshold {bundle_threshold:.4f}:")
    for sensor, v in report["sensors"].items():
        print(f"  {sensor}: {v['rows']:,} flows, {100 * v['alert_rate_at_bundle_threshold']:.2f}% alert today -> "
              f"threshold {v['threshold']:.4f} ({100 * v['alert_rate_at_this_threshold']:.2f}%)"
              f"{' [floored at the release threshold]' if v['floored_at_bundle_threshold'] else ''}")
    for sensor, why in report["skipped"].items():
        print(f"  {sensor}: skipped ({why})")
    if not report["sensors"]:
        print("FAIL: no sensor has enough flows; widen the window (--days)")
        return 1
    key = scorer.thresholds_key(spec["version"])
    try:
        existing = json.loads(s3.get_object(Bucket=drift.DATA_BUCKET, Key=key)["Body"].read())
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") not in ("NoSuchKey", "404"):
            raise
        existing = None
    report, kept = merge_with_existing(report, existing, args.replace)
    for sensor in kept:
        print(f"  {sensor}: kept from the current file ({report['sensors'][sensor]['threshold']:.4f})")
    if existing and args.replace:
        dropped = sorted(set(existing.get("sensors", {})) - set(report["sensors"]))
        print(f"  --replace: dropping {', '.join(dropped) or 'nothing'}")
    if not args.upload:
        print(f"dry run: would write s3://{drift.DATA_BUCKET}/{key}")
        return 0
    s3.put_object(Bucket=drift.DATA_BUCKET, Key=key, Body=json.dumps(report).encode(),
                  ContentType="application/json")
    print(f"wrote s3://{drift.DATA_BUCKET}/{key}; the scorer picks it up within 5 minutes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
