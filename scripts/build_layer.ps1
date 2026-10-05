# build_layer.ps1 — Build the drift-anchor ML Lambda layer using Docker.
# Run from the project root: .\scripts\build_layer.ps1
# Requires: Docker Desktop (running), AWS CLI (configured)
param(
    [string]$Region = "ap-southeast-1",
    [string]$LayerName = "drift-anchor-ml-deps"
)

$ErrorActionPreference = "Stop"

Write-Host "==> Creating build directory..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path "build/python" | Out-Null

Write-Host "==> Installing dependencies into build/python using Lambda runtime image..." -ForegroundColor Cyan
Write-Host "    (This may take a few minutes on first run)" -ForegroundColor Gray

docker run --rm `
  -v "${PWD}/build:/build" `
  public.ecr.aws/lambda/python:3.12 `
  pip install xgboost scikit-learn shap numpy pyarrow `
    --target /build/python `
    --no-cache-dir `
    --quiet

if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker pip install failed. Is Docker Desktop running?"
    exit 1
}

Write-Host "==> Zipping layer..." -ForegroundColor Cyan
# Remove any existing zip first
if (Test-Path "layer_dependencies.zip") {
    Remove-Item "layer_dependencies.zip"
}
Compress-Archive -Path "build/python" -DestinationPath "layer_dependencies.zip"

Write-Host "==> Publishing layer to AWS (region: $Region)..." -ForegroundColor Cyan
$Response = aws lambda publish-layer-version `
  --layer-name $LayerName `
  --zip-file fileb://layer_dependencies.zip `
  --compatible-runtimes python3.12 `
  --region $Region `
  --output json | ConvertFrom-Json

if ($LASTEXITCODE -ne 0) {
    Write-Error "aws lambda publish-layer-version failed. Check your AWS credentials and region."
    exit 1
}

$LayerArn = $Response.LayerVersionArn
Write-Host ""
Write-Host "==> Layer published successfully!" -ForegroundColor Green
Write-Host "    LayerVersionArn: $LayerArn" -ForegroundColor Yellow
Write-Host ""
Write-Host "    Add to terraform.tfvars:" -ForegroundColor Cyan
Write-Host "    ml_layer_arn = `"$LayerArn`"" -ForegroundColor Yellow

Write-Host "==> Cleaning up..." -ForegroundColor Cyan
Remove-Item -Recurse -Force "build/"
Remove-Item "layer_dependencies.zip"

Write-Host "==> Done." -ForegroundColor Green
