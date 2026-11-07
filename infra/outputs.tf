output "api_url" {
  description = "Invoke URL for the HTTP API ($default stage). Requests must be SigV4-signed (IAM auth)."
  value       = module.serving.api_url
}

output "sqs_queue_url" {
  description = "Flow queue URL — set as DRIFT_ANCHOR_SQS_URL on the sensor."
  value       = module.ingestion.queue_url
}

output "model_bucket_name" {
  description = "S3 bucket holding model bundles."
  value       = module.scoring.model_bucket_name
}

output "model_prefix" {
  description = "S3 prefix of the released bundle."
  value       = module.scoring.model_prefix
}

output "data_bucket_name" {
  description = "S3 bucket with the prediction log (predictions/dt=YYYY-MM-DD/*.jsonl.gz)."
  value       = module.scoring.data_bucket_name
}

output "alerts_table_name" {
  description = "DynamoDB alerts table name."
  value       = module.scoring.alerts_table_name
}

output "scorer_function_name" {
  description = "Scorer Lambda name."
  value       = module.scoring.scorer_function_name
}

output "sns_topic_arn" {
  description = "ARN of the SNS alerts topic."
  value       = aws_sns_topic.alerts.arn
}

output "drift_function_name" {
  description = "Daily drift Lambda (invoke with {\"day\": \"YYYY-MM-DD\"} to backfill)."
  value       = module.monitoring.drift_function_name
}

output "api_function_name" {
  description = "API Lambda name."
  value       = module.serving.api_function_name
}

output "dashboard_url" {
  description = "CloudWatch operations dashboard."
  value       = "https://${var.aws_region}.console.aws.amazon.com/cloudwatch/home?region=${var.aws_region}#dashboards/dashboard/${module.monitoring.dashboard_name}"
}
