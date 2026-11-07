variable "prefix" {
  description = "Name prefix for all resources in this module."
  type        = string
}

variable "lambda_zip_path" {
  description = "Path of the packaged src/ zip."
  type        = string
}

variable "lambda_zip_hash" {
  description = "Base64 SHA-256 of the packaged zip."
  type        = string
}

variable "alerts_table_name" {
  description = "DynamoDB alerts table name."
  type        = string
}

variable "alerts_table_arn" {
  description = "DynamoDB alerts table ARN."
  type        = string
}

variable "scorer_function_name" {
  description = "Scorer Lambda name (error alarm dimension)."
  type        = string
}

variable "dlq_name" {
  description = "Dead-letter queue name (depth alarm dimension)."
  type        = string
}

variable "model_version" {
  description = "Released model version (attack-rate alarm dimension)."
  type        = string
}

variable "attack_rate_alarm_threshold" {
  description = "PredictedAttackRate (0-1) above which the drift-proxy alarm fires."
  type        = number
}

variable "sns_topic_arn" {
  description = "ARN of the SNS alerts topic (created at root level)."
  type        = string
}

variable "sns_topic_name" {
  description = "Name of the SNS alerts topic. Passed through to outputs."
  type        = string
}

variable "alert_email" {
  description = "Email address for SNS subscription. Empty string = no subscription created."
  type        = string
  default     = ""
}

variable "throttle_rate_limit" {
  description = "Steady-state requests per second on the default stage."
  type        = number
}

variable "throttle_burst_limit" {
  description = "Burst request limit on the default stage."
  type        = number
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the API Lambda."
  type        = number
}

variable "common_tags" {
  description = "Tags applied to all taggable resources."
  type        = map(string)
}
