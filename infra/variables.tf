variable "aws_region" {
  description = "AWS region to deploy into. Defaults to ap-southeast-1 (Singapore, nearest to Malaysia)."
  type        = string
  default     = "ap-southeast-1"
}

variable "aws_account_id" {
  description = "AWS account ID. Required — used to ensure globally unique S3 bucket names."
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev / staging / prod). Included in resource tags."
  type        = string
  default     = "dev"
}

variable "prefix" {
  description = "Name prefix applied to all resource names. Change to deploy a parallel stack."
  type        = string
  default     = "drift-anchor"
}

variable "alert_email" {
  description = "Email address to subscribe to the SNS alerts topic. Leave empty to skip subscription."
  type        = string
  default     = ""
}

variable "ml_layer_arn" {
  description = "ARN of the Lambda Layer containing ML dependencies (see requirements-lambda.txt). Obtained by running scripts/build_layer.ps1 and copying the printed LayerVersionArn."
  type        = string
}

variable "budget_email" {
  description = "Email that receives AWS Budgets cost alerts (50%/100% actual, 100% forecast). Required."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.budget_email))
    error_message = "budget_email must be a valid email address."
  }
}

variable "monthly_budget_usd" {
  description = "Monthly account-wide cost budget in USD."
  type        = number
  default     = 10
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
