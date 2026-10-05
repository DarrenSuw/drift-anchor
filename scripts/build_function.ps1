# build_function.ps1 — Package and deploy Lambda function code (no Docker needed).
# Run from the project root: .\scripts\build_function.ps1
# Requires: AWS CLI (configured)
param(
    [string]$Region = "ap-southeast-1"
)

$ErrorActionPreference = "Stop"

function Deploy-LambdaFunction {
    param(
        [string]$FunctionName,
        [string]$HandlerSource,
        [string]$ZipName
    )

    Write-Host ""
    Write-Host "==> Building $FunctionName..." -ForegroundColor Cyan

    # Create a clean deploy directory
    if (Test-Path "deploy") { Remove-Item -Recurse -Force "deploy" }
    New-Item -ItemType Directory -Force -Path "deploy" | Out-Null

    # Copy main handler to root
    Copy-Item $HandlerSource "deploy/handler.py"

    # Also place config & ingestion at zip root
    Copy-Item "src/config.py" "deploy/config.py" -ErrorAction SilentlyContinue
    if (Test-Path "src/ingestion") {
        Copy-Item -Recurse "src/ingestion" "deploy/ingestion"
        if (-not (Test-Path "deploy/ingestion/__init__.py")) {
            New-Item -ItemType File -Path "deploy/ingestion/__init__.py" | Out-Null
        }
    }

    # Mirror entire src/ tree inside deploy/src to satisfy `from src.config` imports
    New-Item -ItemType Directory -Force -Path "deploy/src" | Out-Null
    Copy-Item -Recurse "src/*" "deploy/src/" -Exclude "aws_lambda"
    if (-not (Test-Path "deploy/src/__init__.py")) {
        New-Item -ItemType File -Path "deploy/src/__init__.py" | Out-Null
    }

    # Zip the deploy directory
    if (Test-Path $ZipName) { Remove-Item $ZipName }
    Compress-Archive -Path "deploy/*" -DestinationPath $ZipName

    Write-Host "    Packaged -> $ZipName" -ForegroundColor Gray

    # Deploy to AWS Lambda
    Write-Host "    Deploying to drift-anchor-$FunctionName..." -ForegroundColor Gray
    aws lambda update-function-code `
      --function-name "drift-anchor-$FunctionName" `
      --zip-file "fileb://$ZipName" `
      --region $Region `
      --output json | Out-Null

    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Failed to update drift-anchor-$FunctionName. Does the function exist? Run terraform apply first."
    } else {
        Write-Host "    Deployed drift-anchor-$FunctionName successfully!" -ForegroundColor Green
    }

    # Clean up
    Remove-Item -Recurse -Force "deploy"
    Remove-Item $ZipName
}

Deploy-LambdaFunction `
    -FunctionName "feature-processor" `
    -HandlerSource "src/aws_lambda/feature_processor.py" `
    -ZipName "feature_processor.zip"

Deploy-LambdaFunction `
    -FunctionName "scorer" `
    -HandlerSource "src/aws_lambda/scorer.py" `
    -ZipName "scorer.zip"

Write-Host ""
Write-Host "==> All functions deployed." -ForegroundColor Green
