# ─── SNS — email subscription (optional) ─────────────────────────────────────
# count = 0 when alert_email is empty — no subscription created by default.
resource "aws_sns_topic_subscription" "alerts_email" {
  count     = var.alert_email != "" ? 1 : 0
  topic_arn = var.sns_topic_arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ─── API Gateway — HTTP API ───────────────────────────────────────────────────
resource "aws_apigatewayv2_api" "api" {
  name          = "${var.prefix}-api"
  protocol_type = "HTTP"

  cors_configuration {
    allow_origins = ["*"] # tighten to specific origins in production
    allow_methods = ["GET", "POST", "OPTIONS"]
    allow_headers = ["Content-Type", "Authorization"]
  }

  tags = var.common_tags
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.api.id
  name        = "$default"
  auto_deploy = true

  # The API has no authorizer yet (P1). Throttling caps how hard an anonymous
  # caller can drive Lambda and DynamoDB spend in the meantime.
  default_route_settings {
    throttling_rate_limit  = var.throttle_rate_limit
    throttling_burst_limit = var.throttle_burst_limit
  }

  tags = var.common_tags
}

# ─── API Gateway — Lambda integration ────────────────────────────────────────
resource "aws_lambda_permission" "api_gateway" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = var.scorer_function_name
  principal     = "apigateway.amazonaws.com"
  # Wildcard method/route: any stage, any method, any resource
  source_arn = "${aws_apigatewayv2_api.api.execution_arn}/*/*"
}

resource "aws_apigatewayv2_integration" "scorer" {
  api_id                 = aws_apigatewayv2_api.api.id
  integration_type       = "AWS_PROXY"
  integration_uri        = var.scorer_arn
  payload_format_version = "2.0"
}

# ─── Routes ───────────────────────────────────────────────────────────────────
resource "aws_apigatewayv2_route" "get_alerts" {
  api_id    = aws_apigatewayv2_api.api.id
  route_key = "GET /alerts"
  target    = "integrations/${aws_apigatewayv2_integration.scorer.id}"
}

# GET /metrics and POST /feedback were removed: no handler implements them,
# and before the scorer's routing fix they triggered a full feature-table
# rescore. Re-add them alongside a dedicated API Lambda (P1).

# ─── CloudWatch Alarms ────────────────────────────────────────────────────────

# Custom metric: FPR on Normal class >= 25% signals model drift.
# Published by the scorer Lambda via PutMetricData.
resource "aws_cloudwatch_metric_alarm" "high_fpr" {
  alarm_name          = "${var.prefix}-high-fpr-alarm"
  alarm_description   = "FPR(Normal) >= 25% sustained over 10 minutes — model drift likely."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 2
  metric_name         = "FPR_Normal"
  namespace           = "DriftAnchor"
  period              = 300
  statistic           = "Average"
  threshold           = 0.25
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.sns_topic_arn]

  tags = var.common_tags
}

# Standard Lambda error count alarm.
resource "aws_cloudwatch_metric_alarm" "scorer_errors" {
  alarm_name          = "${var.prefix}-scorer-errors"
  alarm_description   = "Scorer Lambda Errors >= 5 in 1 minute — investigate immediately."
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "Errors"
  namespace           = "AWS/Lambda"
  period              = 60
  statistic           = "Sum"
  threshold           = 5
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.sns_topic_arn]

  dimensions = {
    FunctionName = var.scorer_function_name
  }

  tags = var.common_tags
}
