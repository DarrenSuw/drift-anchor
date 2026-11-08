"""
Turn analyst verdicts into a training table.

    python scripts/export_feedback.py                      # every release
    python scripts/export_feedback.py --version xgb-live-v2.1 --out data/feedback/v21.parquet

Reads the label records the API writes on every accepted POST /feedback
(s3://<data bucket>/labels/<model_version>/<alert_id>/<feedback_at_ms>.json:
the alert with its raw features, plus the verdict) and writes one row per
reviewed alert, from its newest verdict:

    <the 39 raw BASELINE_FEATURES>   exactly what the scorer saw
    is_attack                        1 = true_positive, 0 = false_positive
    attack_type                      the model's guess on a true positive
                                     (an analyst confirms "attack", not the
                                     type); "Normal" on a false positive
    verdict, model_version, alert_id, flow_id, sensor_id, ts_ms,
    attack_score, feedback_at_ms

What this is not: a sample of traffic. Only alerts get reviewed, so every
row scored above the threshold of the release that produced it. The table
is hard examples near and above the decision boundary — useful for
fine-tuning and for checking a candidate against the cases analysts
disputed, not for estimating detection rate or FPR, which need traffic
the model let through.

Synthetic sensors (the post-deploy smoke test) are left out unless
--include-synthetic is given. Labels written before alerts carried their
features are counted and skipped. The output is always rewritten, with the
same columns, even when no label qualifies, so a stale export of another
release can never be mistaken for this one. Reads the bucket name from
`terraform output`; costs a LIST plus one GET per label.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from src.config import BASELINE_FEATURES, DATA_DIR  # noqa: E402
from contracts import is_synthetic_sensor  # noqa: E402

LABEL_PREFIX = "labels/"
VERDICT_TO_ATTACK = {"true_positive": 1, "false_positive": 0}
META = ["verdict", "detector", "model_version", "alert_id", "flow_id", "sensor_id", "ts_ms",
        "attack_score", "feedback_at_ms"]


COLUMNS = [*BASELINE_FEATURES, "is_attack", "attack_type", *META]


def newest_per_alert(labels: list[dict]) -> tuple[list[dict], int]:
    """One label per alert: the verdict stamped last. Returns (labels, superseded)."""
    newest: dict[str, dict] = {}
    for label in labels:
        aid = label.get("alert_id")
        stamp = label.get("feedback_at_ms") or 0
        if aid not in newest or stamp > (newest[aid].get("feedback_at_ms") or 0):
            newest[aid] = label
    return list(newest.values()), len(labels) - len(newest)


def labels_to_rows(labels: list[dict], include_synthetic: bool = False) -> tuple[list[dict], Counter]:
    """Training rows from label records, plus a count of what was skipped and why."""
    rows: list[dict] = []
    skipped: Counter = Counter()
    labels, superseded = newest_per_alert(labels)
    if superseded:
        skipped["superseded by a newer verdict on the same alert"] += superseded
    for label in labels:
        verdict = label.get("feedback_verdict")
        if verdict not in VERDICT_TO_ATTACK:
            skipped["no verdict"] += 1
            continue
        if not include_synthetic and is_synthetic_sensor(label.get("sensor_id")):
            skipped["synthetic sensor"] += 1
            continue
        features = label.get("features")
        if not isinstance(features, dict):
            skipped["no features (labelled before alerts carried them)"] += 1
            continue
        missing = [f for f in BASELINE_FEATURES if f not in features]
        if missing:
            skipped["incomplete features"] += 1
            continue
        is_attack = VERDICT_TO_ATTACK[verdict]
        row = {f: features[f] for f in BASELINE_FEATURES}
        row["is_attack"] = is_attack
        row["attack_type"] = label.get("predicted_class") if is_attack else "Normal"
        row.update({k: label.get(k) for k in META})
        row["verdict"] = verdict
        row["detector"] = label.get("detector") or "model"
        rows.append(row)
    return rows, skipped


def summarise(rows: list[dict]) -> list[str]:
    # Per release, and per detector: the scan test's precision is not the model's.
    by_version: dict[str, Counter] = {}
    for r in rows:
        key = r["model_version"] if r["detector"] == "model" else f"{r['model_version']} ({r['detector']})"
        by_version.setdefault(key, Counter())[r["verdict"]] += 1
    lines = []
    for version, c in sorted(by_version.items()):
        tp, fp = c["true_positive"], c["false_positive"]
        lines.append(f"  {version}: {tp + fp} reviewed, {tp} true positive, {fp} false positive, "
                     f"observed precision {tp / (tp + fp):.3f}")
    return lines


def tf_output(name: str) -> str:
    return subprocess.check_output(
        ["terraform", f"-chdir={ROOT / 'infra'}", "output", "-raw", name], text=True
    ).strip()


def read_labels(s3, bucket: str, version: str | None) -> list[dict]:
    prefix = LABEL_PREFIX + (f"{version}/" if version else "")
    labels = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith(".json"):
                labels.append(json.loads(s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()))
    return labels


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", help="only labels for this model release")
    ap.add_argument("--out", type=Path, default=DATA_DIR / "feedback" / "labels.parquet")
    ap.add_argument("--include-synthetic", action="store_true",
                    help="keep e2e- sensor labels (for testing the export itself)")
    ap.add_argument("--region", default="ap-southeast-1")
    args = ap.parse_args()

    import boto3
    import pandas as pd

    bucket = tf_output("data_bucket_name")
    labels = read_labels(boto3.client("s3", region_name=args.region), bucket, args.version)
    rows, skipped = labels_to_rows(labels, args.include_synthetic)
    where = f"s3://{bucket}/{LABEL_PREFIX}{args.version + '/' if args.version else ''}"
    print(f"{len(labels)} label records in {where}; {len(rows)} training rows")
    for reason, n in sorted(skipped.items()):
        print(f"  skipped {n}: {reason}")
    if rows:
        print("\n".join(summarise(rows)))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows, columns=COLUMNS).to_parquet(args.out, index=False)
    print(f"wrote {len(rows)} rows to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
