# ─── Lambda code package ─────────────────────────────────────────────────────
# Terraform owns the real handler code: one zip of src/ (zip root = src/),
# shared by the scorer and API functions. Only serving-side modules are
# included; research scripts and the sensor-side ingestion package are not.
# Dependencies (numpy, xgboost) come from the ML layer.
data "archive_file" "lambda_src" {
  type        = "zip"
  source_dir  = "${path.root}/../src"
  output_path = "${path.root}/.build/lambda_src.zip"
  # Zips record each file's mode, and Windows reports 0666 where Linux CI
  # sees 0644, so the same source hashed differently per machine and every
  # local plan showed a phantom code change. Pinned to CI's value; with LF
  # line endings (.gitattributes) a local build is byte-identical to CI's.
  output_file_mode = "0644"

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
