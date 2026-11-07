"""
End-to-end check of the deployed pipeline against the offline model.

    python scripts/e2e_check.py --n 200                       # local: test split + local bundle
    python scripts/e2e_check.py --fixture tests/fixtures/smoke_flows.json \
        --bundle-source s3                                    # CI: after every deploy

1. Takes flows from the held-out test split (N rows, half attacks) or from a
   committed fixture (no dataset needed).
2. Publishes them to the flow queue as FLOW_FEATURES_V1 messages with fresh
   flow ids under a synthetic `e2e-` sensor, so a re-run never collides with
   earlier alerts and the drift monitor can leave the traffic out.
3. Predicts the same rows locally with the bundle the scorer runs: the local
   export, or (--bundle-source s3) the exact release the stack points at.
4. Waits for the scorer, then checks the alerts table: every locally expected
   alert (attack_score >= the bundle's threshold) must exist with the same
   attack type / calibrated confidence / score and a per-flow explanation,
   and no flow that should not alert may have an alert.

Reads queue, table and model location from `terraform output`.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import boto3  # noqa: E402
import numpy as np  # noqa: E402

from src.config import BASELINE_FEATURES, PROCESSED_DIR  # noqa: E402
from contracts import FLOW_FEATURES_V1, EXTRACTOR_VERSION  # noqa: E402
from inference.bundle import InferenceBundle  # noqa: E402
from aws_lambda.scorer import alert_id_for  # noqa: E402

SYNTHETIC_SENSOR_PREFIX = "e2e-"


def tf_output(name: str) -> str:
    return subprocess.check_output(
        ["terraform", f"-chdir={ROOT / 'infra'}", "output", "-raw", name], text=True
    ).strip()


def records_from_fixture(path: Path) -> list[dict]:
    fixture = json.loads(path.read_text(encoding="utf-8"))
    if fixture.get("features") != BASELINE_FEATURES:
        raise SystemExit(f"{path} was built for a different feature list; "
                         f"re-run scripts/make_smoke_fixture.py")
    return [flow["features"] for flow in fixture["flows"]]


def records_from_test_split(n: int) -> list[dict]:
    import pandas as pd  # only this mode needs the dataset

    raw = pd.read_parquet(PROCESSED_DIR / "test.parquet")
    labels = pd.read_parquet(PROCESSED_DIR / "y_test.parquet")["class_name"].to_numpy()
    # Half attacks, half Normal, so both the alert and no-alert paths are hit.
    rng = np.random.default_rng(7)
    k = n // 2
    idx = np.concatenate([rng.choice(np.flatnonzero(labels != "Normal"), k, replace=False),
                          rng.choice(np.flatnonzero(labels == "Normal"), n - k, replace=False)])
    return raw.iloc[idx][BASELINE_FEATURES].to_dict(orient="records")


def load_bundle(source: str, version: str, region: str, cache: str) -> InferenceBundle:
    if source == "local":
        return InferenceBundle.load(ROOT / "models" / "bundles" / version)
    # The release the stack actually serves — not whatever is on this machine.
    s3 = boto3.client("s3", region_name=region)
    return InferenceBundle.from_s3(s3, tf_output("model_bucket_name"), tf_output("model_prefix"), cache)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=200, help="rows from the test split (ignored with --fixture)")
    ap.add_argument("--fixture", type=Path, help="JSON from scripts/make_smoke_fixture.py")
    ap.add_argument("--bundle-source", choices=("local", "s3"), default="local")
    ap.add_argument("--version", default="xgb-live-v2.1", help="local bundle (ignored with --bundle-source s3)")
    ap.add_argument("--timeout", type=int, default=180, help="seconds to wait for alerts")
    ap.add_argument("--region", default="ap-southeast-1")
    args = ap.parse_args()

    queue_url = tf_output("sqs_queue_url")
    table_name = tf_output("alerts_table_name")
    with tempfile.TemporaryDirectory() as cache:
        bundle = load_bundle(args.bundle_source, args.version, args.region, cache)
    records = records_from_fixture(args.fixture) if args.fixture else records_from_test_split(args.n)

    run = uuid.uuid4().hex[:8]
    sensor = f"{SYNTHETIC_SENSOR_PREFIX}{run}"
    now = time.time()
    messages = [{
        "schema": FLOW_FEATURES_V1,
        "flow_id": f"{sensor}:{i}",
        "sensor_id": sensor,
        "ts": now,
        "src_ip": None, "src_port": None, "dst_ip": None, "dst_port": None, "proto": rec["proto"],
        "extractor_version": EXTRACTOR_VERSION,
        "features": rec,
    } for i, rec in enumerate(records)]

    proba = bundle.predict_proba(bundle.transform(records))
    score = bundle.attack_score(proba)
    kind = bundle.attack_type(proba)
    conf = bundle.attack_probability(score)
    ids = [alert_id_for(m["flow_id"], bundle.version) for m in messages]
    expected = {aid: (bundle.class_names[k], float(c), float(s_))
                for aid, s_, k, c in zip(ids, score, kind, conf) if s_ >= bundle.threshold}
    not_expected = [aid for aid in ids if aid not in expected]
    if not expected or not not_expected:
        # A sample with no alerts (or nothing but alerts) cannot catch a scorer
        # that alerts on everything (or nothing).
        print(f"FAIL: sample is one-sided ({len(expected)} expected alerts of {len(ids)})")
        return 1

    sqs = boto3.client("sqs", region_name=args.region)
    for start in range(0, len(messages), 10):
        batch = messages[start:start + 10]
        resp = sqs.send_message_batch(QueueUrl=queue_url, Entries=[
            {"Id": str(j), "MessageBody": json.dumps(m)} for j, m in enumerate(batch)])
        if resp.get("Failed"):
            print(f"SQS send failures: {resp['Failed']}")
            return 1
    print(f"run {run}: sent {len(messages)} flows; expecting {len(expected)} alerts "
          f"(threshold {bundle.threshold:.6f}, model {bundle.version}, bundle from {args.bundle_source})")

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
    for aid, (cls, conf_, sc) in expected.items():
        item = found.get(aid)
        if item is None:
            problems.append(f"missing alert {aid} (expected {cls})")
        elif (item["predicted_class"] != cls or abs(float(item["confidence"]) - conf_) > 1e-4
              or abs(float(item["attack_score"]) - sc) > 1e-4):
            problems.append(f"mismatch {aid}: cloud {item['predicted_class']} {item['confidence']}"
                            f" {item['attack_score']} vs local {cls} {conf_:.6f} {sc:.6f}")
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
