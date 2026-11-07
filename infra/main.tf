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
# Order: scoring first (outputs features_table_arn/name needed by ingestion;
# outputs scorer_arn/scorer_function_name needed by serving).

module "scoring" {
  source = "./modules/scoring"

  prefix           = local.prefix
  aws_account_id   = var.aws_account_id
  alerts_topic_arn = aws_sns_topic.alerts.arn
  common_tags      = local.common_tags
  ml_layer_arn     = var.ml_layer_arn
}

module "ingestion" {
  source = "./modules/ingestion"

  prefix              = local.prefix
  features_table_arn  = module.scoring.features_table_arn
  features_table_name = module.scoring.features_table_name
  common_tags         = local.common_tags
  ml_layer_arn        = var.ml_layer_arn
}

module "serving" {
  source = "./modules/serving"

  prefix               = local.prefix
  scorer_arn           = module.scoring.scorer_arn
  scorer_function_name = module.scoring.scorer_function_name
  sns_topic_arn        = aws_sns_topic.alerts.arn
  sns_topic_name       = aws_sns_topic.alerts.name
  alert_email          = var.alert_email
  throttle_rate_limit  = var.api_throttle_rate_limit
  throttle_burst_limit = var.api_throttle_burst_limit
  common_tags          = local.common_tags
}
