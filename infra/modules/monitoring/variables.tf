variable "prefix" {
  type = string
}

variable "lambda_zip_path" {
  type = string
}

variable "lambda_zip_hash" {
  type = string
}

variable "ml_layer_arn" {
  description = "Layer providing numpy for the PSI computation."
  type        = string
}

variable "model_bucket_name" {
  type = string
}

variable "model_prefix" {
  description = "S3 prefix of the served bundle (its bundle.json holds the drift reference)."
  type        = string
}

variable "data_bucket_name" {
  type = string
}

variable "alerts_table_name" {
  type = string
}

variable "alerts_table_arn" {
  type = string
}

variable "model_version" {
  description = "Served model version (alarm dimension)."
  type        = string
}

variable "schedule_expression" {
  type = string
}

variable "enabled" {
  type = bool
}

variable "psi_alarm_threshold" {
  type = number
}

variable "ops_topic_arn" {
  type = string
}

variable "permissions_boundary_arn" {
  type = string
}

variable "log_retention_days" {
  type = number
}

variable "common_tags" {
  type = map(string)
}

variable "aws_region" {
  description = "Region the dashboard's metrics live in."
  type        = string
}

variable "scorer_function_name" {
  type = string
}

variable "api_function_name" {
  type = string
}

variable "queue_name" {
  description = "Flow queue (backlog and age of oldest message)."
  type        = string
}

variable "dlq_name" {
  type = string
}

variable "serving_alarm_arns" {
  description = "Alarms owned by the serving module, shown in the dashboard's status row."
  type        = list(string)
}

variable "alert_rate_alarm_threshold" {
  description = "Drawn on the alert-rate chart so it reads like the alarm."
  type        = number
}
