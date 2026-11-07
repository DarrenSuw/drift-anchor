"""
Build (and optionally publish) the Lambda ML layer from requirements-lambda.txt.

    python scripts/build_layer.py                 # build .build/layer.zip only
    python scripts/build_layer.py --publish       # build + publish a new layer version

No Docker: pip downloads the exact manylinux x86_64 / CPython 3.12 binary
wheels the Lambda runtime needs, whatever OS this runs on. Prints the new
LayerVersionArn — put it in infra/terraform.tfvars as ml_layer_arn.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / ".build" / "layer"
ZIP = ROOT / ".build" / "layer.zip"
LAYER_UNZIPPED_LIMIT = 250 * 1024 * 1024
DIRECT_UPLOAD_LIMIT = 50 * 1024 * 1024


def build() -> Path:
    shutil.rmtree(BUILD, ignore_errors=True)
    target = BUILD / "python"
    subprocess.run([
        sys.executable, "-m", "pip", "install",
        "-r", str(ROOT / "requirements-lambda.txt"),
        "--target", str(target),
        # Lambda python3.12 = Amazon Linux 2023 (glibc 2.34): 2_28 wheels run.
        "--platform", "manylinux_2_28_x86_64",
        "--platform", "manylinux2014_x86_64",
        "--python-version", "3.12",
        "--implementation", "cp",
        "--only-binary=:all:",
        "--no-compile", "--quiet",
    ], check=True)
    # Trim what Lambda never imports.
    for pattern in ("**/__pycache__", "**/tests", "**/*.dist-info/RECORD"):
        for p in target.glob(pattern):
            shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()

    unzipped = sum(f.stat().st_size for f in target.rglob("*") if f.is_file())
    if unzipped > LAYER_UNZIPPED_LIMIT:
        raise SystemExit(f"Layer is {unzipped / 2**20:.0f} MB unzipped (> 250 MB limit)")

    ZIP.unlink(missing_ok=True)
    with zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(BUILD.rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(BUILD).as_posix())
    print(f"Built {ZIP} ({ZIP.stat().st_size / 2**20:.1f} MB zipped, "
          f"{unzipped / 2**20:.1f} MB unzipped)")
    return ZIP


def publish(zip_path: Path, name: str, region: str, s3_bucket: str | None) -> str:
    import boto3

    lam = boto3.client("lambda", region_name=region)
    if zip_path.stat().st_size > DIRECT_UPLOAD_LIMIT:
        if not s3_bucket:
            raise SystemExit("Zip > 50 MB: pass --s3-bucket to upload via S3")
        key = f"layers/{name}/{zip_path.name}"
        boto3.client("s3", region_name=region).upload_file(str(zip_path), s3_bucket, key)
        content = {"S3Bucket": s3_bucket, "S3Key": key}
    else:
        content = {"ZipFile": zip_path.read_bytes()}
    reqs = (ROOT / "requirements-lambda.txt").read_text().split("\n")
    pins = ", ".join(line for line in reqs if line and not line.startswith("#"))
    resp = lam.publish_layer_version(
        LayerName=name,
        Description=pins[:256],
        Content=content,
        CompatibleRuntimes=["python3.12"],
        CompatibleArchitectures=["x86_64"],
    )
    return resp["LayerVersionArn"]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--publish", action="store_true")
    ap.add_argument("--name", default="drift-anchor-ml-deps")
    ap.add_argument("--region", default="ap-southeast-1")
    ap.add_argument("--s3-bucket", help="staging bucket for zips over 50 MB")
    args = ap.parse_args()
    zip_path = build()
    if args.publish:
        arn = publish(zip_path, args.name, args.region, args.s3_bucket)
        # The stack builds the ARN from name + version; setting the old
        # ml_layer_arn would be silently ignored and keep the previous layer.
        version = arn.rsplit(":", 1)[-1]
        print(f"LayerVersionArn: {arn}\n"
              f"Set ml_layer_name = \"{args.name}\" and ml_layer_version = {version} "
              f"in infra/variables.tf (or -var) and apply.")


if __name__ == "__main__":
    main()
