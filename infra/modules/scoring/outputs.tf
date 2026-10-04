output "model_bucket_name" {
  description = "S3 bucket name for the model store."
  value       = aws_s3_bucket.model_store.bucket
}

output "model_bucket_arn" {
  description = "ARN of the model store S3 bucket."
  value       = aws_s3_bucket.model_store.arn
}

output "features_table_name" {
  description = "DynamoDB features table name."
  value       = aws_dynamodb_table.features.name
}

output "features_table_arn" {
  description = "DynamoDB features table ARN."
  value       = aws_dynamodb_table.features.arn
}

output "alerts_table_name" {
  description = "DynamoDB alerts table name."
  value       = aws_dynamodb_table.alerts.name
}

output "alerts_table_arn" {
  description = "DynamoDB alerts table ARN."
  value       = aws_dynamodb_table.alerts.arn
}

output "scorer_arn" {
  description = "ARN of the scorer Lambda function."
  value       = aws_lambda_function.scorer.arn
}

output "scorer_function_name" {
  description = "Name of the scorer Lambda function. Used by serving module for Lambda permission and CloudWatch alarm."
  value       = aws_lambda_function.scorer.function_name
}
