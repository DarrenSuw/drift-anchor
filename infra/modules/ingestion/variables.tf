variable "prefix" {
  description = "Name prefix for all resources in this module."
  type        = string
}

variable "features_table_arn" {
  description = "ARN of the DynamoDB features table (from scoring module). Used in the IAM policy."
  type        = string
}

variable "features_table_name" {
  description = "Name of the DynamoDB features table (from scoring module). Passed to Lambda env."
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
