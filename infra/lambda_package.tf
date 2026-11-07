# ─── Lambda code package ─────────────────────────────────────────────────────
# Terraform owns the real handler code: one zip of src/ (zip root = src/),
# shared by the scorer and API functions. Only serving-side modules are
# included; research scripts and the sensor-side ingestion package are not.
# Dependencies (numpy, xgboost) come from the ML layer.
data "archive_file" "lambda_src" {
  type        = "zip"
  source_dir  = "${path.root}/../src"
  output_path = "${path.root}/.build/lambda_src.zip"

  excludes = [
    "**/__pycache__/**",
    "__pycache__/**",
    "config.py",
    "data_audit.py",
    "rebuild_split.py",
    "preprocess.py",
    "train_baseline.py",
    "train_select.py",
    "report_eval.py",
    "export_bundle.py",
    "ingestion/**",
  ]
}

locals {
  lambda_zip_path = data.archive_file.lambda_src.output_path
  lambda_zip_hash = data.archive_file.lambda_src.output_base64sha256
}
