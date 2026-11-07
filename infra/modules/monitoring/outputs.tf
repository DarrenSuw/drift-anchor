output "drift_function_name" {
  value = aws_lambda_function.drift.function_name
}

output "dashboard_name" {
  value = aws_cloudwatch_dashboard.ops.dashboard_name
}
