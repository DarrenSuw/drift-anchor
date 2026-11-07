output "api_url" {
  description = "Invoke URL for the HTTP API ($default stage). Requests must be SigV4-signed."
  value       = aws_apigatewayv2_stage.default.invoke_url
}

output "api_function_name" {
  description = "Name of the API Lambda function."
  value       = aws_lambda_function.api.function_name
}

output "sns_topic_arn" {
  description = "ARN of the SNS alerts topic."
  value       = var.sns_topic_arn
}

output "sns_topic_name" {
  description = "Name of the SNS alerts topic."
  value       = var.sns_topic_name
}
