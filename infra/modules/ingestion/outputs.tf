output "queue_url" {
  description = "URL of the SQS feature queue. Set as DRIFT_ANCHOR_SQS_URL in the publisher."
  value       = aws_sqs_queue.feature_queue.id
}

output "queue_arn" {
  description = "ARN of the SQS feature queue."
  value       = aws_sqs_queue.feature_queue.arn
}

output "dlq_arn" {
  description = "ARN of the dead-letter queue."
  value       = aws_sqs_queue.feature_queue_dlq.arn
}

output "feature_processor_arn" {
  description = "ARN of the feature-processor Lambda function."
  value       = aws_lambda_function.feature_processor.arn
}
