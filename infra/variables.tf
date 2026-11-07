# Every variable has a default: CI applies this stack with no secrets or
# account-specific inputs (account id comes from the caller identity).

variable "aws_region" {
  description = "AWS region to deploy into (ap-southeast-1, nearest to Malaysia)."
  type        = string
  default     = "ap-southeast-1"
}

variable "environment" {
  description = "Deployment environment tag."
  type        = string
  default     = "dev"
}

variable "prefix" {
  description = "Name prefix applied to all resource names."
  type        = string
  default     = "drift-anchor"
}

variable "alert_email" {
  description = "Optional email subscription to per-detection alerts (can be noisy). Pipeline alarms go to the bootstrap ops topic instead."
  type        = string
  default     = ""
}

variable "ml_layer_name" {
  description = "Lambda layer with numpy + xgboost (scripts/build_layer.py --publish)."
  type        = string
  default     = "drift-anchor-ml-deps"
}

variable "ml_layer_version" {
  description = "Pinned layer version. Must ship xgboost >= the bundle's export version (checked at load)."
  type        = number
  default     = 5
}

variable "model_version" {
  description = "Released bundle to serve (scripts/release_model.py uploads it first; plan fails if absent)."
  type        = string
  default     = "xgb-live-v2.1"
}

variable "pipeline_enabled" {
  description = "false = stop SQS polling and the daily drift job (zero idle requests); data is kept."
  type        = bool
  default     = true
}

variable "api_throttle_rate_limit" {
  description = "Steady-state requests per second allowed on the HTTP API default stage."
  type        = number
  default     = 5
}

variable "api_throttle_burst_limit" {
  description = "Burst request limit on the HTTP API default stage."
  type        = number
  default     = 10
}

variable "scorer_max_concurrency" {
  description = "Maximum concurrent scorer invocations driven by SQS (minimum 2)."
  type        = number
  default     = 2
}

variable "prediction_retention_days" {
  description = "Days to keep the S3 prediction log (and drift reports)."
  type        = number
  default     = 90
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the Lambdas."
  type        = number
  default     = 14
}

variable "alert_rate_alarm_threshold" {
  description = "Share of flows alerting (0-1) above which the alarm fires. The threshold targets 1% on benign traffic."
  type        = number
  default     = 0.5
}

variable "drift_schedule" {
  description = "EventBridge Scheduler expression (UTC) for the daily drift job."
  type        = string
  default     = "cron(30 1 * * ? *)"
}

variable "drift_psi_alarm_threshold" {
  description = "MaxFeaturePSI above which the drift alarm fires (0.25 = major shift)."
  type        = number
  default     = 0.25
}
