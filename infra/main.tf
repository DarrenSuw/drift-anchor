terraform {
  required_version = "~> 1.10"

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

  # State bucket, ops topic, permissions boundary and CI roles come from
  # infra/bootstrap (applied once by an admin).
  backend "s3" {
    bucket       = "drift-anchor-tfstate-123456789012"
    key          = "app/terraform.tfstate"
    region       = "ap-southeast-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.aws_region
}

provider "archive" {}

data "aws_caller_identity" "current" {}

locals {
  prefix     = var.prefix
  account_id = data.aws_caller_identity.current.account_id
  common_tags = {
    Project     = "drift-anchor"
    ManagedBy   = "terraform"
    Environment = var.environment
  }
  ml_layer_arn             = "arn:aws:lambda:${var.aws_region}:${local.account_id}:layer:${var.ml_layer_name}:${var.ml_layer_version}"
  permissions_boundary_arn = "arn:aws:iam::${local.account_id}:policy/${local.prefix}-workload-boundary"
  scorer_timeout_seconds   = 60
}

# Pipeline alarms go to the bootstrap-owned ops topic (owner's email).
data "aws_sns_topic" "ops" {
  name = "${local.prefix}-ops"
}

# ─── SNS topic for detections ────────────────────────────────────────────────
# Root level: serving needs scorer outputs and scoring needs this ARN.
resource "aws_sns_topic" "alerts" {
  name = "${local.prefix}-alerts"
  tags = local.common_tags
}

# ─── Modules ─────────────────────────────────────────────────────────────────
# sensor -> ingestion (SQS + DLQ) -> scoring (scorer Lambda, alerts table,
# prediction log) -> serving (IAM API, alarms) ; monitoring (daily drift).

module "ingestion" {
  source = "./modules/ingestion"

  prefix                   = local.prefix
  consumer_timeout_seconds = local.scorer_timeout_seconds
  common_tags              = local.common_tags
}

module "scoring" {
  source = "./modules/scoring"

  prefix                    = local.prefix
  aws_account_id            = local.account_id
  alerts_topic_arn          = aws_sns_topic.alerts.arn
  queue_arn                 = module.ingestion.queue_arn
  ml_layer_arn              = local.ml_layer_arn
  lambda_zip_path           = local.lambda_zip_path
  lambda_zip_hash           = local.lambda_zip_hash
  model_version             = var.model_version
  pipeline_enabled          = var.pipeline_enabled
  permissions_boundary_arn  = local.permissions_boundary_arn
  scorer_timeout_seconds    = local.scorer_timeout_seconds
  scorer_max_concurrency    = var.scorer_max_concurrency
  prediction_retention_days = var.prediction_retention_days
  log_retention_days        = var.log_retention_days
  common_tags               = local.common_tags
}

module "serving" {
  source = "./modules/serving"

  prefix                     = local.prefix
  lambda_zip_path            = local.lambda_zip_path
  lambda_zip_hash            = local.lambda_zip_hash
  alerts_table_name          = module.scoring.alerts_table_name
  alerts_table_arn           = module.scoring.alerts_table_arn
  data_bucket_name           = module.scoring.data_bucket_name
  data_bucket_arn            = module.scoring.data_bucket_arn
  scorer_function_name       = module.scoring.scorer_function_name
  dlq_name                   = module.ingestion.dlq_name
  model_version              = var.model_version
  alert_rate_alarm_threshold = var.alert_rate_alarm_threshold
  sns_topic_arn              = aws_sns_topic.alerts.arn
  ops_topic_arn              = data.aws_sns_topic.ops.arn
  alert_email                = var.alert_email
  permissions_boundary_arn   = local.permissions_boundary_arn
  throttle_rate_limit        = var.api_throttle_rate_limit
  throttle_burst_limit       = var.api_throttle_burst_limit
  log_retention_days         = var.log_retention_days
  common_tags                = local.common_tags
}

module "monitoring" {
  source = "./modules/monitoring"

  prefix                   = local.prefix
  lambda_zip_path          = local.lambda_zip_path
  lambda_zip_hash          = local.lambda_zip_hash
  ml_layer_arn             = local.ml_layer_arn
  model_bucket_name        = module.scoring.model_bucket_name
  model_prefix             = module.scoring.model_prefix
  data_bucket_name         = module.scoring.data_bucket_name
  alerts_table_name        = module.scoring.alerts_table_name
  alerts_table_arn         = module.scoring.alerts_table_arn
  model_version            = var.model_version
  schedule_expression      = var.drift_schedule
  enabled                  = var.pipeline_enabled
  psi_alarm_threshold      = var.drift_psi_alarm_threshold
  ops_topic_arn            = data.aws_sns_topic.ops.arn
  permissions_boundary_arn = local.permissions_boundary_arn
  log_retention_days       = var.log_retention_days
  common_tags              = local.common_tags

  aws_region                 = var.aws_region
  scorer_function_name       = module.scoring.scorer_function_name
  api_function_name          = module.serving.api_function_name
  queue_name                 = element(split(":", module.ingestion.queue_arn), 5)
  dlq_name                   = module.ingestion.dlq_name
  alert_rate_alarm_threshold = var.alert_rate_alarm_threshold
  serving_alarm_arns         = module.serving.alarm_arns
}

# ─── Ownership hand-offs ─────────────────────────────────────────────────────
# Budget now lives in infra/bootstrap (CI must not be able to change it).
removed {
  from = aws_budgets_budget.monthly
  lifecycle {
    destroy = false
  }
}

# Model bundles are released by scripts/release_model.py, not Terraform
# (CI has no model artifacts; a release is a data change, not infra).
removed {
  from = module.scoring.aws_s3_object.bundle_files
  lifecycle {
    destroy = false
  }
}
