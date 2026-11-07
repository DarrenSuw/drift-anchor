# ─── Placeholder Lambda zip ───────────────────────────────────────────────────
data "archive_file" "scorer_stub" {
  type        = "zip"
  output_path = "${path.module}/scorer_stub.zip"

  source {
    filename = "handler.py"
    content  = <<-PYTHON
      import json, logging
      logger = logging.getLogger()
      logger.setLevel("INFO")
      def lambda_handler(event, context):
          logger.info(json.dumps(event))
          return {"statusCode": 200, "body": "ok"}
    PYTHON
  }
}

# ─── S3 — model store ────────────────────────────────────────────────────────
# Account ID in the bucket name ensures global uniqueness without random suffixes.
resource "aws_s3_bucket" "model_store" {
  bucket = "${var.prefix}-model-store-${var.aws_account_id}"
  tags   = var.common_tags
}

resource "aws_s3_bucket_versioning" "model_store" {
  bucket = aws_s3_bucket.model_store.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "model_store" {
  bucket                  = aws_s3_bucket.model_store.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ─── DynamoDB — features table ───────────────────────────────────────────────
resource "aws_dynamodb_table" "features" {
  name         = "${var.prefix}-features"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "flow_id"

  attribute {
    name = "flow_id"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  tags = var.common_tags
}

# ─── DynamoDB — alerts table ─────────────────────────────────────────────────
resource "aws_dynamodb_table" "alerts" {
  name         = "${var.prefix}-alerts"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "alert_id"
  range_key    = "timestamp"

  attribute {
    name = "alert_id"
    type = "S"
  }

  attribute {
    name = "timestamp"
    type = "S"
  }

  attribute {
    name = "severity"
    type = "S"
  }

  global_secondary_index {
    name            = "by-severity"
    hash_key        = "severity"
    range_key       = "timestamp"
    projection_type = "ALL"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  tags = var.common_tags
}

# ─── IAM ─────────────────────────────────────────────────────────────────────
data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "scorer" {
  statement {
    sid     = "S3ModelRead"
    actions = ["s3:GetObject"]
    resources = [
      aws_s3_bucket.model_store.arn,
      "${aws_s3_bucket.model_store.arn}/*",
    ]
  }

  statement {
    sid       = "DynamoDBReadFeatures"
    actions   = ["dynamodb:GetItem", "dynamodb:Scan"]
    resources = [aws_dynamodb_table.features.arn]
  }

  statement {
    sid       = "DynamoDBWriteAlerts"
    actions   = ["dynamodb:PutItem", "dynamodb:Scan"] # Scan: GET /alerts (bounded page)
    resources = [aws_dynamodb_table.alerts.arn]
  }

  statement {
    sid       = "SNSPublish"
    actions   = ["sns:Publish"]
    resources = [var.alerts_topic_arn]
  }

  statement {
    sid = "CloudWatchLogs"
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = ["arn:aws:logs:*:*:*"]
  }
}

resource "aws_iam_role" "scorer" {
  name               = "${var.prefix}-scorer-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json

  inline_policy {
    name   = "scorer-policy"
    policy = data.aws_iam_policy_document.scorer.json
  }

  tags = var.common_tags
}

# ─── Lambda — scorer ─────────────────────────────────────────────────────────
resource "aws_lambda_function" "scorer" {
  function_name    = "${var.prefix}-scorer"
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.scorer_stub.output_path
  source_code_hash = data.archive_file.scorer_stub.output_base64sha256

  # 60s timeout to absorb cold-start model load from S3
  timeout     = 60
  memory_size = 512
  role        = aws_iam_role.scorer.arn
  layers      = [var.ml_layer_arn]

  environment {
    variables = {
      MODEL_BUCKET    = aws_s3_bucket.model_store.bucket
      MODEL_KEY       = "models/xgboost_baseline_v1.ubj"
      FEATURES_TABLE  = aws_dynamodb_table.features.name
      ALERTS_TABLE    = aws_dynamodb_table.alerts.name
      SNS_TOPIC_ARN   = var.alerts_topic_arn
      LOG_LEVEL       = "INFO"
      ALERT_THRESHOLD = "0.70"
    }
  }

  # Real handler code is deployed by scripts/build_function.ps1, not by
  # Terraform. Without this, an apply could push the stub back over it.
  # Remove once Terraform packages the real code itself (P1).
  lifecycle {
    ignore_changes = [filename, source_code_hash]
  }

  tags = var.common_tags
}
