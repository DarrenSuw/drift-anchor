# ─── Monitoring: daily drift report ──────────────────────────────────────────
# EventBridge Scheduler -> drift Lambda (aws_lambda/drift.py): PSI of the
# served features and attack score vs the bundle's training reference, plus
# analyst feedback precision. One run a day = a few S3 requests and seconds
# of Lambda — inside the always-free tiers.

data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "drift" {
  statement {
    sid       = "ReadBundleSpec"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.model_bucket_name}/${var.model_prefix}/bundle.json"]
  }

  statement {
    sid       = "ListPredictionLog"
    actions   = ["s3:ListBucket"]
    resources = ["arn:aws:s3:::${var.data_bucket_name}"]
    # references/: without list access on the prefix, S3 reports a missing
    # site baseline as AccessDenied rather than NoSuchKey.
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["predictions/*", "references/*"]
    }
  }

  statement {
    sid       = "ReadPredictionLog"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.data_bucket_name}/predictions/*"]
  }

  statement {
    sid       = "ReadSiteBaseline"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.data_bucket_name}/references/*"]
  }

  statement {
    sid       = "WriteDriftReports"
    actions   = ["s3:PutObject"]
    resources = ["arn:aws:s3:::${var.data_bucket_name}/reports/drift/*"]
  }

  statement {
    sid       = "ReadFeedback"
    actions   = ["dynamodb:Query"]
    resources = ["${var.alerts_table_arn}/index/by-day"]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.drift.arn}:*"]
  }
}

resource "aws_iam_role" "drift" {
  name                 = "${var.prefix}-drift-role"
  assume_role_policy   = data.aws_iam_policy_document.lambda_assume_role.json
  permissions_boundary = var.permissions_boundary_arn
  tags                 = var.common_tags
}

resource "aws_iam_role_policy" "drift" {
  name   = "drift-policy"
  role   = aws_iam_role.drift.id
  policy = data.aws_iam_policy_document.drift.json
}

resource "aws_cloudwatch_log_group" "drift" {
  name              = "/aws/lambda/${var.prefix}-drift"
  retention_in_days = var.log_retention_days
  tags              = var.common_tags
}

resource "aws_lambda_function" "drift" {
  function_name    = "${var.prefix}-drift"
  runtime          = "python3.12"
  handler          = "aws_lambda.drift.lambda_handler"
  filename         = var.lambda_zip_path
  source_code_hash = var.lambda_zip_hash
  timeout          = 300
  memory_size      = 512
  role             = aws_iam_role.drift.arn
  layers           = [var.ml_layer_arn]

  environment {
    variables = {
      MODEL_BUCKET = var.model_bucket_name
      MODEL_PREFIX = var.model_prefix
      DATA_BUCKET  = var.data_bucket_name
      ALERTS_TABLE = var.alerts_table_name
      LOG_LEVEL    = "INFO"
    }
  }

  tags       = var.common_tags
  depends_on = [aws_cloudwatch_log_group.drift, aws_iam_role_policy.drift]
}

# ─── Schedule ────────────────────────────────────────────────────────────────
data "aws_iam_policy_document" "scheduler_assume_role" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name                 = "${var.prefix}-drift-scheduler-role"
  assume_role_policy   = data.aws_iam_policy_document.scheduler_assume_role.json
  permissions_boundary = var.permissions_boundary_arn
  tags                 = var.common_tags
}

resource "aws_iam_role_policy" "scheduler" {
  name = "invoke-drift"
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "lambda:InvokeFunction"
      Resource = aws_lambda_function.drift.arn
    }]
  })
}

resource "aws_scheduler_schedule" "drift" {
  name                         = "${var.prefix}-daily-drift"
  schedule_expression          = var.schedule_expression
  schedule_expression_timezone = "UTC"
  state                        = var.enabled ? "ENABLED" : "DISABLED"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.drift.arn
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({})

    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}

# ─── Alarms ──────────────────────────────────────────────────────────────────
# A failed run emits no PSI at all, and the drift alarm below treats missing
# data as healthy — so without this one, drift monitoring could stay broken
# indefinitely and look fine. Scheduler retries twice before this fires.
resource "aws_cloudwatch_metric_alarm" "drift_job_failed" {
  alarm_name          = "${var.prefix}-drift-job-failed"
  alarm_description   = "The daily drift job errored, so PSI for that day was never computed — check /aws/lambda/${var.prefix}-drift."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 86400
  statistic           = "Sum"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.ops_topic_arn]
  dimensions = {
    FunctionName = aws_lambda_function.drift.function_name
  }
  tags = var.common_tags
}

resource "aws_cloudwatch_metric_alarm" "feature_drift" {
  alarm_name          = "${var.prefix}-feature-drift"
  alarm_description   = "A served feature's daily PSI vs the site baseline (training reference until one is uploaded) exceeds the threshold — read reports/drift/ for which one. Benign workload changes trip it too: rebuild the baseline after them."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "MaxFeaturePSI"
  namespace           = "DriftAnchor"
  period              = 86400
  statistic           = "Maximum"
  threshold           = var.psi_alarm_threshold
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.ops_topic_arn]
  dimensions = {
    ModelVersion = var.model_version
  }
  tags = var.common_tags
}
