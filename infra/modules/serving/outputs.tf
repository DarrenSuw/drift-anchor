output "api_url" {
  description = "Invoke URL for the HTTP API ($default stage)."
  value       = aws_apigatewayv2_stage.default.invoke_url
}

output "sns_topic_arn" {
  description = "ARN of the SNS alerts topic."
  value       = var.sns_topic_arn
}

output "sns_topic_name" {
  description = "Name of the SNS alerts topic."
  value       = var.sns_topic_name
}
