output "api_url" {
  description = "Invoke URL for the HTTP API Gateway ($default stage)."
  value       = module.serving.api_url
}

output "sqs_queue_url" {
  description = "URL of the SQS feature queue — set as DRIFT_ANCHOR_SQS_URL in the ingestion layer."
  value       = module.ingestion.queue_url
}

output "model_bucket_name" {
  description = "S3 bucket name for the model store. Upload xgboost_baseline_v1.pkl to models/ here."
  value       = module.scoring.model_bucket_name
}

output "features_table_name" {
  description = "DynamoDB table name for extracted feature vectors."
  value       = module.scoring.features_table_name
}

output "alerts_table_name" {
  description = "DynamoDB table name for scored alerts."
  value       = module.scoring.alerts_table_name
}

output "sns_topic_arn" {
  description = "ARN of the SNS alerts topic."
  value       = aws_sns_topic.alerts.arn
}
