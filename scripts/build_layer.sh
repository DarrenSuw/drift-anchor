#!/usr/bin/env bash
# build_layer.sh — Build the drift-anchor ML Lambda layer using Docker.
# Must be run from the project root. Requires Docker and AWS CLI.
set -euo pipefail

LAYER_NAME="drift-anchor-ml-deps"
REGION="${AWS_DEFAULT_REGION:-ap-southeast-1}"

echo "==> Creating build directory..."
mkdir -p build/python

echo "==> Installing dependencies into build/python using Lambda runtime image..."
docker run --rm \
  -v "$(pwd)/build:/build" \
  public.ecr.aws/lambda/python:3.12 \
  pip install xgboost scikit-learn shap numpy pyarrow \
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
