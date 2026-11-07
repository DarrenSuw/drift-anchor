variable "prefix" {
  description = "Name prefix for all resources in this module."
  type        = string
}

variable "aws_account_id" {
  description = "AWS account ID. Appended to S3 bucket names for global uniqueness."
  type        = string
}

variable "alerts_topic_arn" {
  description = "ARN of the SNS alerts topic."
  type        = string
}

variable "queue_arn" {
  description = "ARN of the flow queue the scorer consumes."
  type        = string
}

variable "ml_layer_arn" {
  description = "ARN of the Lambda layer with numpy + xgboost (requirements-lambda.txt)."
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

variable "model_version" {
  description = "Bundle version to release (folder name under models/bundles/)."
  type        = string
}

variable "bundle_dir" {
  description = "Local directory containing bundle.json and model.ubj for model_version."
  type        = string
}

variable "alert_threshold" {
  description = "Minimum predicted-class probability for a non-Normal prediction to raise an alert."
  type        = number
}

variable "scorer_timeout_seconds" {
  description = "Scorer Lambda timeout."
  type        = number
}

variable "scorer_max_concurrency" {
  description = "Maximum concurrent scorer invocations driven by the queue (2-1000)."
  type        = number
}

variable "prediction_retention_days" {
  description = "Days to keep the prediction log in S3."
  type        = number
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the scorer."
  type        = number
}

variable "common_tags" {
  description = "Tags applied to all taggable resources."
  type        = map(string)
}
