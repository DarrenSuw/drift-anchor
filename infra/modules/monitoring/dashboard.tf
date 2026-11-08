# ─── Operations dashboard ────────────────────────────────────────────────────
# One page answering "is it working, and is it still the model we validated?"
# Inside the always-free tier: 3 dashboards of up to 50 metrics; this one
# shows about 18 and creates no custom metrics of its own (alarm status widgets
# are free). Every alarm's state is in the status row; where a threshold is
# more than "any non-zero value", its line is drawn on the chart too.
#
# The page opens on the last 3 days. CloudWatch has no per-widget time range,
# and the drift job writes one PSI point a day: the console's default 3 hours
# would almost always show an empty drift chart. periodOverride = inherit
# keeps each chart's own period, so the 5-minute charts stay 5-minute.

locals {
  ns  = "DriftAnchor"
  dim = ["ModelVersion", var.model_version]

  dashboard_widgets = [
    {
      type = "text", x = 0, y = 0, width = 24, height = 2
      properties = {
        markdown = join("", [
          "## Drift-Anchor — serving `${var.model_version}`\n",
          "Traffic, decisions and pipeline health (5-minute) on top; drift against the ",
          "training reference (daily) below. Smoke-test traffic (`e2e-` sensors) is scored ",
          "like any other but counted only as synthetic flows: it never pages anyone and ",
          "never moves the real-traffic metrics, the alert-rate alarm or drift.",
        ])
      }
    },
    {
      type = "alarm", x = 0, y = 2, width = 24, height = 3
      properties = {
        title  = "Alarms (all notify the ops topic)"
        sortBy = "stateUpdatedTimestamp"
        alarms = concat(var.serving_alarm_arns, [
          aws_cloudwatch_metric_alarm.drift_job_failed.arn,
          aws_cloudwatch_metric_alarm.feature_drift.arn,
        ])
      }
    },
    {
      type = "metric", x = 0, y = 5, width = 8, height = 6
      properties = {
        title  = "Flows scored and alerts written (real traffic) vs smoke tests"
        region = var.aws_region, view = "timeSeries", stat = "Sum", period = 300
        metrics = [
          concat([local.ns, "FlowsScored"], local.dim),
          concat([local.ns, "AlertsWritten"], local.dim),
          concat([local.ns, "SyntheticFlows"], local.dim),
        ]
      }
    },
    {
      type = "metric", x = 8, y = 5, width = 8, height = 6
      properties = {
        title   = "Alert rate (share of flows alerting)"
        region  = var.aws_region, view = "timeSeries", stat = "Average", period = 300
        metrics = [concat([local.ns, "AlertRate"], local.dim)]
        yAxis   = { left = { min = 0, max = 1 } }
        annotations = { horizontal = [
          { label = "alarm", value = var.alert_rate_alarm_threshold },
        ] }
      }
    },
    {
      type = "metric", x = 16, y = 5, width = 8, height = 6
      properties = {
        title  = "Rejected input and delivery problems"
        region = var.aws_region, view = "timeSeries", stat = "Sum", period = 300
        metrics = [
          concat([local.ns, "InvalidMessages"], local.dim),
          concat([local.ns, "NotificationFailures"], local.dim),
          concat([local.ns, "DuplicateAlerts"], local.dim),
        ]
      }
    },
    {
      type = "metric", x = 0, y = 11, width = 8, height = 6
      properties = {
        title  = "Scorer health"
        region = var.aws_region, view = "timeSeries", period = 300
        metrics = [
          ["AWS/Lambda", "Errors", "FunctionName", var.scorer_function_name, { stat = "Sum" }],
          ["AWS/Lambda", "Throttles", "FunctionName", var.scorer_function_name, { stat = "Sum" }],
          ["AWS/Lambda", "Duration", "FunctionName", var.scorer_function_name, { stat = "p95", yAxis = "right" }],
        ]
        annotations = { horizontal = [
          { label = "scorer-errors alarm (≥ 1 in 5 min)", value = 1, yAxis = "left" },
        ] }
      }
    },
    {
      type = "metric", x = 8, y = 11, width = 8, height = 6
      properties = {
        title  = "Queue backlog and dead letters"
        region = var.aws_region, view = "timeSeries", stat = "Maximum", period = 300
        metrics = [
          ["AWS/SQS", "ApproximateNumberOfMessagesVisible", "QueueName", var.queue_name],
          ["AWS/SQS", "ApproximateAgeOfOldestMessage", "QueueName", var.queue_name, { yAxis = "right" }],
          ["AWS/SQS", "ApproximateNumberOfMessagesVisible", "QueueName", var.dlq_name, { label = "DLQ depth" }],
        ]
      }
    },
    {
      type = "metric", x = 16, y = 11, width = 8, height = 6
      properties = {
        title  = "API and drift job errors"
        region = var.aws_region, view = "timeSeries", stat = "Sum", period = 3600
        metrics = [
          ["AWS/Lambda", "Errors", "FunctionName", var.api_function_name, { label = "API errors" }],
          ["AWS/Lambda", "Invocations", "FunctionName", var.api_function_name, { label = "API calls" }],
          ["AWS/Lambda", "Errors", "FunctionName", aws_lambda_function.drift.function_name, { label = "drift job errors" }],
        ]
      }
    },
    {
      type = "metric", x = 0, y = 17, width = 24, height = 6
      properties = {
        title  = "Daily drift vs site baseline (PSI)"
        region = var.aws_region, view = "timeSeries", stat = "Maximum", period = 86400
        metrics = [
          concat([local.ns, "MaxFeaturePSI"], local.dim),
          concat([local.ns, "AttackScorePSI"], local.dim),
        ]
        annotations = { horizontal = [
          { label = "major shift (alarm)", value = var.psi_alarm_threshold },
          { label = "moderate", value = 0.1 },
        ] }
      }
    },
  ]
}

resource "aws_cloudwatch_dashboard" "ops" {
  dashboard_name = "${var.prefix}-ops"
  dashboard_body = jsonencode({
    start          = "-P3D"
    periodOverride = "inherit"
    widgets        = local.dashboard_widgets
  })
}
