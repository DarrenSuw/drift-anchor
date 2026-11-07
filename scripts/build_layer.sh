#!/usr/bin/env bash
# build_layer.sh — Build the drift-anchor ML Lambda layer using Docker.
# Must be run from the project root. Requires Docker and AWS CLI.
set -euo pipefail

LAYER_NAME="drift-anchor-ml-deps"
REGION="${AWS_DEFAULT_REGION:-ap-southeast-1}"

echo "==> Creating build directory..."
mkdir -p build/python

echo "==> Installing dependencies into build/python using Lambda runtime image..."
# --entrypoint pip: the Lambda base image's default entrypoint starts the
# runtime emulator instead of running the command passed to it.
# Dependencies come from requirements-lambda.txt (exact pins).
docker run --rm \
  --entrypoint pip \
  -v "$(pwd)/build:/build" \
  -v "$(pwd)/requirements-lambda.txt:/requirements-lambda.txt:ro" \
  public.ecr.aws/lambda/python:3.12 \
  install -r /requirements-lambda.txt \
    --target /build/python \
    --no-cache-dir \
    --quiet

echo "==> Zipping layer..."
cd build
zip -r ../layer_dependencies.zip python/ -q
cd ..

echo "==> Publishing layer to AWS (region: ${REGION})..."
RESPONSE=$(aws lambda publish-layer-version \
  --layer-name "${LAYER_NAME}" \
  --zip-file fileb://layer_dependencies.zip \
  --compatible-runtimes python3.12 \
  --region "${REGION}" \
  --output json)

LAYER_ARN=$(echo "${RESPONSE}" | python3 -c "import sys,json; print(json.load(sys.stdin)['LayerVersionArn'])")
echo ""
echo "==> Layer published successfully!"
echo "    LayerVersionArn: ${LAYER_ARN}"
echo ""
echo "    Add to terraform.tfvars:"
echo "    ml_layer_arn = \"${LAYER_ARN}\""

echo "==> Cleaning up..."
rm -rf build/ layer_dependencies.zip

echo "==> Done."
