"""
Release an exported bundle to the model store (separate from `terraform apply`).

    python scripts/release_model.py --version xgb-live-v2

1. Loads models/bundles/<version>/ with the serving code (schema, version
   guard, feature/scaler consistency) — a broken bundle never uploads.
2. Uploads bundle.json + model.ubj to s3://<prefix>-model-store-<account>/models/<version>/
   with their sha256 in object metadata.
3. Versions are immutable: if the release exists with different content the
   upload is refused (pass --force to overwrite deliberately).

Then point the stack at it: model_version in infra/variables.tf, and apply.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import boto3  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

from inference.bundle import BUNDLE_FILES, InferenceBundle  # noqa: E402

CONTENT_TYPES = {"bundle.json": "application/json", "model.ubj": "application/octet-stream"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def remote_sha(s3, bucket: str, key: str) -> str | None:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["Metadata"].get("sha256", "")
    except ClientError as e:
        if e.response["Error"]["Code"] in ("404", "NoSuchKey", "NotFound"):
            return None
        raise


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--prefix", default="drift-anchor")
    ap.add_argument("--region", default="ap-southeast-1")
    ap.add_argument("--force", action="store_true", help="overwrite a release whose content differs")
    args = ap.parse_args()

    local = ROOT / "models" / "bundles" / args.version
    bundle = InferenceBundle.load(local)
    if bundle.version != args.version:
        print(f"bundle.json says version {bundle.version!r}, not {args.version!r}")
        return 1

    account = boto3.client("sts", region_name=args.region).get_caller_identity()["Account"]
    bucket = f"{args.prefix}-model-store-{account}"
    s3 = boto3.client("s3", region_name=args.region)

    for name in BUNDLE_FILES:
        path, key = local / name, f"models/{args.version}/{name}"
        digest, existing = sha256(path), remote_sha(s3, bucket, f"models/{args.version}/{name}")
        if existing == digest:
            print(f"unchanged  s3://{bucket}/{key}")
            continue
        if existing is not None and not args.force:
            print(f"refusing: s3://{bucket}/{key} already exists with different content "
                  f"(releases are immutable; bump the version or pass --force)")
            return 1
        s3.upload_file(str(path), bucket, key, ExtraArgs={
            "ContentType": CONTENT_TYPES[name], "Metadata": {"sha256": digest}})
        print(f"uploaded   s3://{bucket}/{key}  sha256={digest[:12]}")

    print(f"Released {args.version} (threshold {bundle.threshold:.6f}, "
          f"{len(bundle.feature_names)} features). Set model_version and apply.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
