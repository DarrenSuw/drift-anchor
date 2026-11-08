output "model_bucket_name" {
  description = "S3 bucket holding model bundles."
  value       = aws_s3_bucket.model_store.bucket
}

output "model_prefix" {
  description = "S3 prefix of the released bundle."
  value       = local.model_prefix
}

output "data_bucket_name" {
  description = "S3 bucket holding the prediction log (predictions/dt=YYYY-MM-DD/)."
  value       = aws_s3_bucket.data.bucket
}

output "data_bucket_arn" {
  description = "ARN of the data bucket (prediction log, drift reports, analyst labels)."
  value       = aws_s3_bucket.data.arn
}

output "alerts_table_name" {
  description = "DynamoDB alerts table name."
  value       = aws_dynamodb_table.alerts.name
}

output "alerts_table_arn" {
  description = "DynamoDB alerts table ARN."
  value       = aws_dynamodb_table.alerts.arn
}

output "scorer_function_name" {
  description = "Name of the scorer Lambda function."
  value       = aws_lambda_function.scorer.function_name
}
