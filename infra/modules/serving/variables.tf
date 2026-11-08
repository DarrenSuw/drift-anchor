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

variable "data_bucket_name" {
  description = "Bucket the API writes analyst label records to (labels/)."
  type        = string
}

variable "data_bucket_arn" {
  type = string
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

variable "alert_rate_alarm_threshold" {
  description = "AlertRate (0-1) above which the alarm fires."
  type        = number
}

variable "sns_topic_arn" {
  description = "ARN of the SNS alerts topic (created at root level)."
  type        = string
}

variable "ops_topic_arn" {
  description = "SNS topic for pipeline alarms (bootstrap-owned)."
  type        = string
}

variable "permissions_boundary_arn" {
  description = "Boundary policy every role in this module carries."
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
