# ─── Placeholder Lambda zip ───────────────────────────────────────────────────
# One-line stub that logs the event and returns 200.
# Real handler deployed via GitHub Actions (CI/CD Phase 3.5).
data "archive_file" "feature_processor_stub" {
  type        = "zip"
  output_path = "${path.module}/feature_processor_stub.zip"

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

# ─── SQS — dead-letter queue ─────────────────────────────────────────────────
resource "aws_sqs_queue" "feature_queue_dlq" {
  name                      = "${var.prefix}-feature-queue-dlq"
  message_retention_seconds = 1209600 # 14 days

  tags = var.common_tags
}

# ─── SQS — main feature queue ────────────────────────────────────────────────
resource "aws_sqs_queue" "feature_queue" {
  name                       = "${var.prefix}-feature-queue"
  visibility_timeout_seconds = 60
  message_retention_seconds  = 86400 # 1 day
  receive_wait_time_seconds  = 20    # long polling — reduces empty receives

  tags = var.common_tags
}

# Redrive policy: messages that fail 3 receive attempts go to the DLQ.
# Using a separate resource (not inline) to avoid provider conflicts.
resource "aws_sqs_queue_redrive_policy" "feature_queue" {
  queue_url = aws_sqs_queue.feature_queue.id
  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.feature_queue_dlq.arn
    maxReceiveCount     = 3
  })
}

# Restrict the DLQ to only accept redriven messages from the source queue.
resource "aws_sqs_queue_redrive_allow_policy" "feature_queue_dlq" {
  queue_url = aws_sqs_queue.feature_queue_dlq.id
  redrive_allow_policy = jsonencode({
    redrivePermission = "byQueue"
    sourceQueueArns   = [aws_sqs_queue.feature_queue.arn]
  })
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

data "aws_iam_policy_document" "feature_processor" {
  # Least-privilege: only the specific queue, not all SQS
  statement {
    sid = "SQSConsume"
    actions = [
      "sqs:ReceiveMessage",
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes",
    ]
    resources = [aws_sqs_queue.feature_queue.arn]
  }

  # Only the features table, not all DynamoDB
  statement {
    sid       = "DynamoDBWrite"
    actions   = ["dynamodb:PutItem"]
    resources = [var.features_table_arn]
  }

  # Standard Lambda CloudWatch Logs permissions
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

resource "aws_iam_role" "feature_processor" {
  name               = "${var.prefix}-feature-processor-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json

  inline_policy {
    name   = "feature-processor-policy"
    policy = data.aws_iam_policy_document.feature_processor.json
  }

  tags = var.common_tags
}

# ─── Lambda ───────────────────────────────────────────────────────────────────
resource "aws_lambda_function" "feature_processor" {
  function_name    = "${var.prefix}-feature-processor"
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.feature_processor_stub.output_path
  source_code_hash = data.archive_file.feature_processor_stub.output_base64sha256
  timeout          = 30
  memory_size      = 256
  role             = aws_iam_role.feature_processor.arn
  layers           = [var.ml_layer_arn]

  environment {
    variables = {
      DYNAMODB_TABLE = var.features_table_name
      LOG_LEVEL      = "INFO"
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

# ─── SQS → Lambda trigger ────────────────────────────────────────────────────
resource "aws_lambda_event_source_mapping" "feature_queue" {
  event_source_arn = aws_sqs_queue.feature_queue.arn
  function_name    = aws_lambda_function.feature_processor.arn
  batch_size       = 10
  enabled          = true
}
