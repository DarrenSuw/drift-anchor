output "queue_url" {
  description = "URL of the flow queue. Set as DRIFT_ANCHOR_SQS_URL on the sensor."
  value       = aws_sqs_queue.feature_queue.id
}

output "queue_arn" {
  description = "ARN of the flow queue."
  value       = aws_sqs_queue.feature_queue.arn
}

output "dlq_arn" {
  description = "ARN of the dead-letter queue."
  value       = aws_sqs_queue.feature_queue_dlq.arn
}

output "dlq_name" {
  description = "Name of the dead-letter queue (for the DLQ depth alarm)."
  value       = aws_sqs_queue.feature_queue_dlq.name
}
