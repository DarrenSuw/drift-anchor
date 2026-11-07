terraform {
  required_version = "~> 1.7"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
    }
  }

  # TODO Phase 3.5: migrate state to S3 backend before production deployment.
  # backend "s3" {
  #   bucket         = "drift-anchor-tfstate"
  #   key            = "terraform.tfstate"
  #   region         = "ap-southeast-1"
  #   encrypt        = true
  #   dynamodb_table = "drift-anchor-tfstate-lock"
  # }
}

provider "aws" {
  region = var.aws_region
}

# archive provider requires no configuration — declared here so modules
# can use data "archive_file" without provider inheritance issues.
provider "archive" {}

locals {
  prefix = var.prefix
  common_tags = {
    Project     = "drift-anchor"
    ManagedBy   = "terraform"
    Environment = var.environment
  }
}

# ─── SNS topic created at root level ──────────────────────────────────────────
# The SNS topic is intentionally NOT in the serving module. If it were, a
# circular dependency would form: serving needs scorer_arn (from scoring) and
# scoring needs sns_topic_arn (from serving). Creating it here breaks the cycle:
# both scoring and serving receive sns_topic_arn as an input variable.
resource "aws_sns_topic" "alerts" {
  name = "${local.prefix}-alerts"
  tags = local.common_tags
}

# ─── Module calls ─────────────────────────────────────────────────────────────
# Data flow: sensor -> ingestion (SQS + DLQ) -> scoring (scorer Lambda,
# alerts table, prediction log, model bundle) -> serving (IAM-authorised API
# for alerts/feedback, alarms).

locals {
  scorer_timeout_seconds = 60
}

module "ingestion" {
  source = "./modules/ingestion"

  prefix                   = local.prefix
  consumer_timeout_seconds = local.scorer_timeout_seconds
  common_tags              = local.common_tags
}

module "scoring" {
  source = "./modules/scoring"

  prefix                    = local.prefix
  aws_account_id            = var.aws_account_id
  alerts_topic_arn          = aws_sns_topic.alerts.arn
  queue_arn                 = module.ingestion.queue_arn
  ml_layer_arn              = var.ml_layer_arn
  lambda_zip_path           = local.lambda_zip_path
  lambda_zip_hash           = local.lambda_zip_hash
  model_version             = var.model_version
  bundle_dir                = "${path.root}/../models/bundles/${var.model_version}"
  alert_threshold           = var.alert_threshold
  scorer_timeout_seconds    = local.scorer_timeout_seconds
  scorer_max_concurrency    = var.scorer_max_concurrency
  prediction_retention_days = var.prediction_retention_days
  log_retention_days        = var.log_retention_days
  common_tags               = local.common_tags
}

module "serving" {
  source = "./modules/serving"

  prefix                      = local.prefix
  lambda_zip_path             = local.lambda_zip_path
  lambda_zip_hash             = local.lambda_zip_hash
  alerts_table_name           = module.scoring.alerts_table_name
  alerts_table_arn            = module.scoring.alerts_table_arn
  scorer_function_name        = module.scoring.scorer_function_name
  dlq_name                    = module.ingestion.dlq_name
  model_version               = var.model_version
  attack_rate_alarm_threshold = var.attack_rate_alarm_threshold
  sns_topic_arn               = aws_sns_topic.alerts.arn
  sns_topic_name              = aws_sns_topic.alerts.name
  alert_email                 = var.alert_email
  throttle_rate_limit         = var.api_throttle_rate_limit
  throttle_burst_limit        = var.api_throttle_burst_limit
  log_retention_days          = var.log_retention_days
  common_tags                 = local.common_tags
}

# The scorer's log group already exists (Lambda auto-created it). Adopt it
# so Terraform can set retention instead of failing on "already exists".
import {
  to = module.scoring.aws_cloudwatch_log_group.scorer
  id = "/aws/lambda/${local.prefix}-scorer"
}
