variable "prefix" {
  description = "Name prefix for all resources in this module."
  type        = string
}

variable "aws_account_id" {
  description = "AWS account ID. Appended to the S3 bucket name to ensure global uniqueness."
  type        = string
}

variable "alerts_topic_arn" {
  description = "ARN of the SNS alerts topic. Granted sns:Publish in the scorer IAM policy."
  type        = string
}

variable "common_tags" {
  description = "Tags applied to all taggable resources."
  type        = map(string)
}

variable "ml_layer_arn" {
  description = "ARN of the Lambda Layer containing ML dependencies (xgboost, shap, numpy, etc). Published by scripts/build_layer.ps1."
  type        = string
}
