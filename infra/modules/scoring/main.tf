# ─── S3 — model store (versioned releases) ───────────────────────────────────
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

resource "aws_s3_bucket_lifecycle_configuration" "model_store" {
  bucket = aws_s3_bucket.model_store.id

  rule {
    id     = "expire-overwritten-bundles"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

# Model release: scripts/release_model.py uploads models/bundles/<version>/.
# Changing var.model_version repoints the scorer; plan fails if the release
# is missing, so infra can never point at a model that does not exist.
locals {
  model_prefix = "models/${var.model_version}"
}

data "aws_s3_object" "bundle" {
  for_each = toset(["bundle.json", "model.ubj"])
  bucket   = aws_s3_bucket.model_store.id
  key      = "${local.model_prefix}/${each.key}"
}

# ─── S3 — data lake (prediction log for drift analysis / retraining) ────────
resource "aws_s3_bucket" "data" {
  bucket = "${var.prefix}-data-${var.aws_account_id}"
  tags   = var.common_tags
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "data" {
  bucket = aws_s3_bucket.data.id

  rule {
    id     = "expire-predictions"
    status = "Enabled"
    filter {
      prefix = "predictions/"
    }
    expiration {
      days = var.prediction_retention_days
    }
  }
}

# ─── DynamoDB — alerts ───────────────────────────────────────────────────────
# alert_id = sha256(flow_id|model_version)[:32] -> idempotent writes.
# by-day GSI: newest-first listing for one UTC day via Query (no Scan).
resource "aws_dynamodb_table" "alerts" {
  name         = "${var.prefix}-alerts"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "alert_id"

  attribute {
    name = "alert_id"
    type = "S"
  }

  attribute {
    name = "day"
    type = "S"
  }

  attribute {
    name = "ts_ms"
    type = "N"
  }

  global_secondary_index {
    name            = "by-day"
    hash_key        = "day"
    range_key       = "ts_ms"
    projection_type = "ALL"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = false
  }

  tags = var.common_tags

  # Any change to the key schema or the GSI key attributes replaces the table
  # in place — the alerts, and the analyst verdicts on them, would be dropped
  # with no backup (PITR is off to stay inside the free tier). Fail the plan
  # instead: migrate into a newly named table, then retire this one.
  lifecycle {
    prevent_destroy = true
  }
}

# ─── IAM — scorer ────────────────────────────────────────────────────────────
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
    sid       = "ReadModelBundle"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.model_store.arn}/${local.model_prefix}/*"]
  }

  statement {
    sid       = "WritePredictionLog"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.data.arn}/predictions/*"]
  }

  # Per-sensor alert thresholds (scripts/sensor_thresholds.py), read with a
  # short cache. The list grant on the prefix makes a missing file read as
  # NoSuchKey (use the bundle's threshold) rather than AccessDenied.
  statement {
    sid       = "ReadSensorThresholds"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.data.arn}/references/*"]
  }

  statement {
    sid       = "ListSensorThresholds"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.data.arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["references/*"]
    }
  }

  statement {
    sid       = "ConsumeFlowQueue"
    actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
    resources = [var.queue_arn]
  }

  statement {
    sid       = "WriteAlerts"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.alerts.arn]
  }

  statement {
    sid       = "NotifyAlerts"
    actions   = ["sns:Publish"]
    resources = [var.alerts_topic_arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.scorer.arn}:*"]
  }
}

resource "aws_iam_role" "scorer" {
  name                 = "${var.prefix}-scorer-role"
  assume_role_policy   = data.aws_iam_policy_document.lambda_assume_role.json
  permissions_boundary = var.permissions_boundary_arn
  tags                 = var.common_tags
}

resource "aws_iam_role_policy" "scorer" {
  name   = "scorer-policy"
  role   = aws_iam_role.scorer.id
  policy = data.aws_iam_policy_document.scorer.json
}

# ─── Lambda — scorer ─────────────────────────────────────────────────────────
resource "aws_cloudwatch_log_group" "scorer" {
  name              = "/aws/lambda/${var.prefix}-scorer"
  retention_in_days = var.log_retention_days
  tags              = var.common_tags
}

resource "aws_lambda_function" "scorer" {
  function_name    = "${var.prefix}-scorer"
  runtime          = "python3.12"
  handler          = "aws_lambda.scorer.lambda_handler"
  filename         = var.lambda_zip_path
  source_code_hash = var.lambda_zip_hash

  # Cold start downloads + parses a ~60 MB booster; more memory = more CPU.
  timeout     = var.scorer_timeout_seconds
  memory_size = 1024
  role        = aws_iam_role.scorer.arn
  layers      = [var.ml_layer_arn]

  environment {
    variables = {
      MODEL_BUCKET  = aws_s3_bucket.model_store.bucket
      MODEL_PREFIX  = local.model_prefix
      DATA_BUCKET   = aws_s3_bucket.data.bucket
      ALERTS_TABLE  = aws_dynamodb_table.alerts.name
      SNS_TOPIC_ARN = var.alerts_topic_arn
      LOG_LEVEL     = "INFO"
      # Changes with the bundle contents, so a re-release under the same
      # version name still recycles warm containers.
      BUNDLE_ETAG = data.aws_s3_object.bundle["bundle.json"].etag
    }
  }

  tags = var.common_tags

  depends_on = [aws_cloudwatch_log_group.scorer, aws_iam_role_policy.scorer]
}

resource "aws_lambda_event_source_mapping" "flow_queue" {
  event_source_arn                   = var.queue_arn
  function_name                      = aws_lambda_function.scorer.arn
  batch_size                         = 100
  maximum_batching_window_in_seconds = 5
  function_response_types            = ["ReportBatchItemFailures"]
  # Off = no SQS long-polling at all (the only always-on request source).
  enabled = var.pipeline_enabled

  scaling_config {
    # Caps concurrent scorers (and cold starts / spend) under a flood.
    maximum_concurrency = var.scorer_max_concurrency
  }
}
