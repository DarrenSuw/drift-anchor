output "state_bucket" {
  value = aws_s3_bucket.state.bucket
}

output "gha_plan_role_arn" {
  value = aws_iam_role.gha_plan.arn
}

output "gha_deploy_role_arn" {
  value = aws_iam_role.gha_deploy.arn
}

output "workload_boundary_arn" {
  value = aws_iam_policy.boundary.arn
}

output "ops_topic_arn" {
  value = aws_sns_topic.ops.arn
}
