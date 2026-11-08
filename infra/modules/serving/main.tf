# ─── SNS — email subscription (optional) ─────────────────────────────────────
resource "aws_sns_topic_subscription" "alerts_email" {
  count     = var.alert_email != "" ? 1 : 0
  topic_arn = var.sns_topic_arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ─── IAM — API Lambda (read alerts, record feedback; never scores) ──────────
data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "api" {
  statement {
    sid       = "ReadAlerts"
    actions   = ["dynamodb:GetItem", "dynamodb:Query"]
    resources = [var.alerts_table_arn, "${var.alerts_table_arn}/index/by-day"]
  }

  statement {
    sid       = "RecordFeedback"
    actions   = ["dynamodb:UpdateItem"]
    resources = [var.alerts_table_arn]
  }

  # Durable label records (labels/<model_version>/<alert_id>.json): write
  # only, and only under labels/ — the API never reads the prediction log.
  statement {
    sid       = "WriteLabels"
    actions   = ["s3:PutObject"]
    resources = ["${var.data_bucket_arn}/labels/*"]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.api.arn}:*"]
  }
}

resource "aws_iam_role" "api" {
  name                 = "${var.prefix}-api-role"
  assume_role_policy   = data.aws_iam_policy_document.lambda_assume_role.json
  permissions_boundary = var.permissions_boundary_arn
  tags                 = var.common_tags
}

resource "aws_iam_role_policy" "api" {
  name   = "api-policy"
  role   = aws_iam_role.api.id
  policy = data.aws_iam_policy_document.api.json
}

# ─── Lambda — API ────────────────────────────────────────────────────────────
resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/lambda/${var.prefix}-api"
  retention_in_days = var.log_retention_days
  tags              = var.common_tags
}

resource "aws_lambda_function" "api" {
  function_name    = "${var.prefix}-api"
  runtime          = "python3.12"
  handler          = "aws_lambda.api.lambda_handler"
  filename         = var.lambda_zip_path
  source_code_hash = var.lambda_zip_hash
  timeout          = 10
  memory_size      = 256
  role             = aws_iam_role.api.arn

  environment {
    variables = {
      ALERTS_TABLE = var.alerts_table_name
      DATA_BUCKET  = var.data_bucket_name
      LOG_LEVEL    = "INFO"
    }
  }

  tags = var.common_tags

  depends_on = [aws_cloudwatch_log_group.api, aws_iam_role_policy.api]
}

# ─── API Gateway — HTTP API (IAM-authorised) ─────────────────────────────────
# Every route requires SigV4-signed requests from an IAM principal with
# execute-api:Invoke (e.g. `awscurl`). No browser client exists yet, so no
# CORS; add a Cognito JWT authorizer when a dashboard is built.
resource "aws_apigatewayv2_api" "api" {
  name          = "${var.prefix}-api"
  protocol_type = "HTTP"
  tags          = var.common_tags
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.api.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_rate_limit  = var.throttle_rate_limit
    throttling_burst_limit = var.throttle_burst_limit
  }

  tags = var.common_tags
}

resource "aws_apigatewayv2_integration" "api" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.api.arn
  payload_format_version = "2.0"
}

resource "aws_lambda_permission" "api_gateway" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.api.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api.execution_arn}/*/*"
}

resource "aws_apigatewayv2_route" "routes" {
  for_each = toset(["GET /alerts", "GET /alerts/{alert_id}", "POST /feedback"])

  api_id             = aws_apigatewayv2_api.api.id
  route_key          = each.key
  authorization_type = "AWS_IAM"
  target             = "integrations/${aws_apigatewayv2_integration.api.id}"
}

# ─── CloudWatch alarms -> ops topic (each has a real metric producer) ───────

# Scorer invocation errors (crashes, timeouts, cold-start model load failures).
resource "aws_cloudwatch_metric_alarm" "scorer_errors" {
  alarm_name          = "${var.prefix}-scorer-errors"
  alarm_description   = "Scorer Lambda invocation errors >= 1 in 5 minutes."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.ops_topic_arn]
  dimensions = {
    FunctionName = var.scorer_function_name
  }
  tags = var.common_tags
}

# Messages the scorer could not process after retries.
resource "aws_cloudwatch_metric_alarm" "dlq_not_empty" {
  alarm_name          = "${var.prefix}-dlq-not-empty"
  alarm_description   = "Flow messages are landing in the DLQ (malformed or repeatedly failing)."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 300
  statistic           = "Maximum"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.ops_topic_arn]
  dimensions = {
    QueueName = var.dlq_name
  }
  tags = var.common_tags
}

# Share of scored flows that alert (scorer EMF). The threshold was chosen for
# ~1% on benign traffic, so a sustained jump usually means input drift or a
# broken sensor, not an attack wave. Daily PSI (monitoring module) says which.
resource "aws_cloudwatch_metric_alarm" "attack_rate" {
  alarm_name          = "${var.prefix}-alert-rate"
  alarm_description   = "Alert rate above threshold for 15 minutes — check sensor/drift."
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 3
  metric_name         = "AlertRate"
  namespace           = "DriftAnchor"
  period              = 300
  statistic           = "Average"
  threshold           = var.alert_rate_alarm_threshold
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.ops_topic_arn]
  dimensions = {
    ModelVersion = var.model_version
  }
  tags = var.common_tags
}
