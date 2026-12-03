"""
Build the site baseline the daily drift job compares against.

    python scripts/site_baseline.py --end 2026-11-14 --days 7          # dry run: print the summary
    python scripts/site_baseline.py --end 2026-11-14 --days 7 --upload

Reads N days of the prediction log for the release the stack serves,
keeps real traffic that did **not** alert (one row per flow across the whole
window), and writes a reference in the bundle's format
(inference.drift.site_reference) to
s3://<data bucket>/references/<version>/site.json. From then on the drift
job measures PSI against it, and reports PSI against the training
reference alongside.

Why an explicit operator step rather than something the drift job does by
itself: a baseline is a claim that this traffic is normal. Built
automatically, it would quietly absorb whatever was happening during those
days, attacks included. Leaving out flows that alerted removes what the
model caught, not what it missed (the Zeek lab shows a SYN scan scoring
0.16 against a 0.956 threshold), so pick days you have reason to trust and
rebuild after a known change in the network. Smoke-test sensors are always
left out, as are other model versions and duplicate deliveries.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from inference.drift import site_reference  # noqa: E402

MIN_ROWS = 1000  # below this, sampling noise alone moves PSI (zeek_lab: ~145 benign flows read 0.28-0.64)


def select_baseline_rows(
    rows: list[dict],
    exclude_flow_ids: set[str] | None = None,
    filter_model_alerts: bool = True,
) -> tuple[list[dict], int, int]:
    """One row per flow across the whole window, flagged flows left out.

    The drift reader de-duplicates within a day, but the scorer logs under
    the day it writes, so a delivery retried across midnight appears on two
    days. When `exclude_flow_ids` is given (e.g. flows flagged by Suricata or
    weird.log) and `filter_model_alerts=False`, model-alerted flows stay in the
    baseline so the reference is not circularly filtered by the model itself.
    Returns (rows, excluded count, duplicates left out).
    """
    seen: set[str] = set()
    quiet: list[dict] = []
    excluded = duplicates = 0
    for row in rows:
        flow_id = row.get("flow_id")
        if flow_id is not None:
            if flow_id in seen:
                duplicates += 1
                continue
            seen.add(flow_id)
        if exclude_flow_ids and flow_id in exclude_flow_ids:
            excluded += 1
            continue
        if filter_model_alerts and row.get("alert"):
            excluded += 1
            continue
        quiet.append(row)
    return quiet, excluded, duplicates


def build_site_baseline(quiet: list[dict], spec: dict, days: list[str]) -> dict:
    """Reference from already-selected baseline rows (see select_baseline_rows)."""
    if not quiet:
        raise ValueError("no baseline rows: the window has no non-alerting real traffic")
    training = spec["reference"]
    ref = site_reference([r["features"] for r in quiet], [r["attack_score"] for r in quiet],
                         spec.get("categorical", {}), training["features"],
                         training["attack_score"]["edges"])
    ref.update({
        "model_version": spec["version"],
        "days": days,
        "rows": len(quiet),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    })
    return ref


def tf_output(name: str) -> str:
    return subprocess.check_output(
        ["terraform", f"-chdir={ROOT / 'infra'}", "output", "-raw", name], text=True
    ).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--end", required=True, help="last UTC day of the window, YYYY-MM-DD")
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--min-rows", type=int, default=MIN_ROWS)
    ap.add_argument("--exclude-flow-ids", type=Path,
                    help="JSON list of flow_ids flagged by an independent check (e.g. Suricata/weird.log)")
    ap.add_argument("--keep-model-alerts", action="store_true",
                    help="keep flows the model alerted on (use with --exclude-flow-ids to avoid circularity)")
    ap.add_argument("--upload", action="store_true", help="write it where the drift job reads it")
    ap.add_argument("--region", default="ap-southeast-1")
    args = ap.parse_args()
    datetime.strptime(args.end, "%Y-%m-%d")

    # The drift module builds its AWS clients at import (it is a Lambda), so
    # the region has to be settled first, on machines without a default one.
    os.environ.setdefault("AWS_DEFAULT_REGION", args.region)
    import boto3
    from aws_lambda import drift

    s3 = boto3.client("s3", region_name=args.region)
    drift.s3, drift.DATA_BUCKET = s3, tf_output("data_bucket_name")
    model_bucket, model_prefix = tf_output("model_bucket_name"), tf_output("model_prefix")
    spec = json.loads(s3.get_object(Bucket=model_bucket, Key=f"{model_prefix}/bundle.json")["Body"].read())

    days = drift._days_ending(args.end, max(args.days, 1))
    rows: list[dict] = []
    synthetic = 0
    for day in days:
        day_rows, day_synthetic = drift.read_predictions(day, spec["version"])
        rows += day_rows
        synthetic += day_synthetic
    exclude_ids = set(json.loads(args.exclude_flow_ids.read_text(encoding="utf-8"))) if args.exclude_flow_ids else None
    quiet, excluded, duplicates = select_baseline_rows(
        rows, exclude_flow_ids=exclude_ids, filter_model_alerts=not args.keep_model_alerts
    )
    print(f"{spec['version']}, {days[0]}..{days[-1]}: {len(rows)} real flows; left out {excluded} flagged, "
          f"{duplicates} duplicate across days, {synthetic} synthetic -> {len(quiet)} baseline rows")
    if len(quiet) < args.min_rows:
        print(f"FAIL: {len(quiet)} baseline rows, need at least {args.min_rows}; widen the window (--days)")
        return 1
    ref = build_site_baseline(quiet, spec, days)
    key = drift.site_reference_key(spec["version"])
    if not args.upload:
        print(f"dry run: {len(ref['features'])} features; would write s3://{drift.DATA_BUCKET}/{key}")
        return 0
    s3.put_object(Bucket=drift.DATA_BUCKET, Key=key, Body=json.dumps(ref).encode(),
                  ContentType="application/json")
    print(f"wrote s3://{drift.DATA_BUCKET}/{key}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
