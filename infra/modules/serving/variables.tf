variable "prefix" {
  description = "Name prefix for all resources in this module."
  type        = string
}

variable "scorer_arn" {
  description = "ARN of the scorer Lambda function (from scoring module)."
  type        = string
}

variable "scorer_function_name" {
  description = "Name of the scorer Lambda function. Used for Lambda permission and CloudWatch alarm dimensions."
  type        = string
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

variable "common_tags" {
  description = "Tags applied to all taggable resources."
  type        = map(string)
}
