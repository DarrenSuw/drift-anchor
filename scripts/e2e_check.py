"""
End-to-end check of the deployed pipeline against the offline model.

    python scripts/e2e_check.py --n 200

1. Picks N rows from the held-out test split (raw features, mixed classes).
2. Publishes them to the flow queue as FLOW_FEATURES_V1 messages with fresh
   flow ids (so a re-run never collides with earlier alerts).
3. Predicts the same rows locally with the same bundle the scorer runs.
4. Waits for the scorer, then checks the alerts table: every locally
   expected alert (attack_score >= the bundle's threshold) must exist with the
   same attack type / calibrated confidence / score, and no flow that should
   not alert may have an alert.

Requires: deployed stack (terraform apply), AWS credentials, local
data/processed/test.parquet and models/bundles/<version>/. Reads queue and
table names from `terraform output`.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import boto3  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from src.config import BASELINE_FEATURES, PROCESSED_DIR  # noqa: E402
from contracts import FLOW_FEATURES_V1, EXTRACTOR_VERSION  # noqa: E402
from inference.bundle import InferenceBundle  # noqa: E402
from aws_lambda.scorer import alert_id_for  # noqa: E402


def tf_output(name: str) -> str:
    return subprocess.check_output(
        ["terraform", f"-chdir={ROOT / 'infra'}", "output", "-raw", name], text=True
    ).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--version", default="xgb-live-v2.1")
    ap.add_argument("--timeout", type=int, default=180, help="seconds to wait for alerts")
    ap.add_argument("--region", default="ap-southeast-1")
    args = ap.parse_args()

    queue_url = tf_output("sqs_queue_url")
    table_name = tf_output("alerts_table_name")
    bundle = InferenceBundle.load(ROOT / "models" / "bundles" / args.version)

    raw = pd.read_parquet(PROCESSED_DIR / "test.parquet")
    labels = pd.read_parquet(PROCESSED_DIR / "y_test.parquet")["class_name"].to_numpy()
    # Half attacks, half Normal, so both the alert and no-alert paths are hit.
    rng = np.random.default_rng(7)
    attack_idx = np.flatnonzero(labels != "Normal")
    normal_idx = np.flatnonzero(labels == "Normal")
    k = args.n // 2
    idx = np.concatenate([rng.choice(attack_idx, k, replace=False),
                          rng.choice(normal_idx, args.n - k, replace=False)])
    records = raw.iloc[idx][BASELINE_FEATURES].to_dict(orient="records")

    run = uuid.uuid4().hex[:8]
    now = time.time()
    messages = [{
        "schema": FLOW_FEATURES_V1,
        "flow_id": f"e2e-{run}:{int(i)}",
        "sensor_id": f"e2e-{run}",
        "ts": now,
        "src_ip": None, "src_port": None, "dst_ip": None, "dst_port": None, "proto": rec["proto"],
        "extractor_version": EXTRACTOR_VERSION,
        "features": rec,
    } for i, rec in zip(idx, records)]

    proba = bundle.predict_proba(bundle.transform(records))
    score = bundle.attack_score(proba)
    kind = bundle.attack_type(proba)
    conf = bundle.attack_probability(score)
    expected = {}
    for m, s_, k, c in zip(messages, score, kind, conf):
        if s_ >= bundle.threshold:
            expected[alert_id_for(m["flow_id"], bundle.version)] = (bundle.class_names[k], float(c), float(s_))
    not_expected = [alert_id_for(m["flow_id"], bundle.version) for m in messages
                    if alert_id_for(m["flow_id"], bundle.version) not in expected]

    sqs = boto3.client("sqs", region_name=args.region)
    for start in range(0, len(messages), 10):
        batch = messages[start:start + 10]
        resp = sqs.send_message_batch(QueueUrl=queue_url, Entries=[
            {"Id": str(j), "MessageBody": json.dumps(m)} for j, m in enumerate(batch)])
        if resp.get("Failed"):
            print(f"SQS send failures: {resp['Failed']}")
            return 1
    print(f"run {run}: sent {len(messages)} flows; expecting {len(expected)} alerts "
          f"(threshold {bundle.threshold:.6f}, model {bundle.version})")

    table = boto3.resource("dynamodb", region_name=args.region).Table(table_name)
    found: dict[str, dict] = {}
    deadline = time.time() + args.timeout
    while time.time() < deadline and len(found) < len(expected):
        for aid in expected:
            if aid not in found:
                item = table.get_item(Key={"alert_id": aid}).get("Item")
                if item:
                    found[aid] = item
        if len(found) < len(expected):
            time.sleep(5)

    problems = []
    for aid, (cls, conf, sc) in expected.items():
        item = found.get(aid)
        if item is None:
            problems.append(f"missing alert {aid} (expected {cls})")
        elif (item["predicted_class"] != cls or abs(float(item["confidence"]) - conf) > 1e-4
              or abs(float(item["attack_score"]) - sc) > 1e-4):
            problems.append(f"mismatch {aid}: cloud {item['predicted_class']} {item['confidence']}"
                            f" {item['attack_score']} vs local {cls} {conf:.6f} {sc:.6f}")
        elif item.get("explanation_type") != "treeshap_per_flow" or not item.get("top_features"):
            problems.append(f"alert {aid} lacks per-flow explanation")
    spurious = [aid for aid in not_expected if table.get_item(Key={"alert_id": aid}).get("Item")]
    problems += [f"unexpected alert {aid}" for aid in spurious]

    print(f"alerts found {len(found)}/{len(expected)}; unexpected {len(spurious)}")
    if problems:
        print("FAIL")
        for p in problems[:20]:
            print("  " + p)
        return 1
    print("PASS: cloud alerts match the offline model exactly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
