# ─── Account bootstrap — applied once by an admin, never by CI ───────────────
# Owns what the app pipeline must not be able to change about itself:
#   * Terraform state bucket (S3-native locking, no DynamoDB table)
#   * account cost budget and the ops alarm topic (personal email lives here)
#   * GitHub Actions OIDC trust + plan/deploy roles (no long-lived AWS keys)
#   * permissions boundary every app-created role must carry
#   * API invoke permission for human analysts
#
#   cd infra/bootstrap && terraform init && terraform apply
terraform {
  required_version = "~> 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  backend "s3" {
    bucket       = "drift-anchor-tfstate-123456789012"
    key          = "bootstrap/terraform.tfstate"
    region       = "ap-southeast-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = { Project = "drift-anchor", ManagedBy = "terraform", Stack = "bootstrap" }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account_id    = data.aws_caller_identity.current.account_id
  state_bucket  = "${var.prefix}-tfstate-${local.account_id}"
  boundary_name = "${var.prefix}-workload-boundary"
  boundary_arn  = "arn:aws:iam::${local.account_id}:policy/${local.boundary_name}"

  github_owner = split("/", var.github_repository)[0]
  github_name  = split("/", var.github_repository)[1]

  # Two `sub` prefixes, not one: GitHub is migrating to an immutable subject
  # that embeds the numeric owner and repository ids, and this repository is
  # already issued the new form. Accepting only the legacy spelling is what
  # rejected every CI run. Both are pinned to this repository by id or by
  # name, so neither is a wildcard over the account.
  github_subs = [
    "repo:${var.github_repository}",
    "repo:${local.github_owner}@${var.github_owner_id}/${local.github_name}@${var.github_repository_id}",
  ]
}

# ─── Terraform state ─────────────────────────────────────────────────────────
resource "aws_s3_bucket" "state" {
  bucket = local.state_bucket
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
  }
}

data "aws_iam_policy_document" "state_tls_only" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    resources = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = data.aws_iam_policy_document.state_tls_only.json
}

# ─── Cost guardrail + ops notifications ──────────────────────────────────────
# Account-wide on purpose: the point is to catch ANY surprise spend.
resource "aws_budgets_budget" "monthly" {
  name         = "${var.prefix}-monthly-cost"
  budget_type  = "COST"
  limit_amount = format("%.1f", var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = [
      { type = "ACTUAL", threshold = 1 },
      { type = "ACTUAL", threshold = 50 },
      { type = "ACTUAL", threshold = 100 },
      { type = "FORECASTED", threshold = 100 },
    ]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value.threshold
      threshold_type             = "PERCENTAGE"
      notification_type          = notification.value.type
      subscriber_email_addresses = [var.owner_email]
    }
  }
}

# Pipeline health alarms (errors, DLQ, drift) — low volume, unlike detections.
resource "aws_sns_topic" "ops" {
  name = "${var.prefix}-ops"
}

resource "aws_sns_topic_subscription" "ops_email" {
  topic_arn = aws_sns_topic.ops.arn
  protocol  = "email"
  endpoint  = var.owner_email
}

# ─── Permissions boundary for every role the app stack creates ───────────────
# The deploy role can only create/modify drift-anchor-* roles that carry this
# boundary, so CI cannot mint a role more powerful than a workload needs.
data "aws_iam_policy_document" "boundary" {
  statement {
    sid = "WorkloadServices"
    actions = [
      "logs:CreateLogStream", "logs:PutLogEvents",
      "s3:GetObject", "s3:PutObject", "s3:ListBucket",
      "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
      "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query",
      "sns:Publish",
      "lambda:InvokeFunction",
    ]
    resources = ["*"]
  }

  # Denying the deploy role itself is not enough: it may create roles that
  # carry this boundary, and the allow above would let such a role write
  # Terraform state. CI could then reach the admin stack through a workload
  # role instead of its own identity. A boundary caps every role made with
  # it, so the deny belongs here as well. No workload touches state.
  statement {
    sid     = "NeverTouchTerraformState"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.state.arn,
      "${aws_s3_bucket.state.arn}/*",
    ]
  }

  # Same reasoning for identity: a boundary-carrying role must never be able
  # to grant permissions, to itself or anything else.
  statement {
    sid       = "NeverGrantPermissions"
    effect    = "Deny"
    actions   = ["iam:*", "sts:AssumeRole"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "boundary" {
  name        = local.boundary_name
  description = "Maximum permissions for drift-anchor workload roles"
  policy      = data.aws_iam_policy_document.boundary.json
}

# ─── GitHub Actions OIDC ─────────────────────────────────────────────────────
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
  # AWS stopped verifying thumbprints for this well-known issuer, but an
  # absent/computed one has to be stored anyway — pin GitHub's published
  # values so the resource never drifts against whatever TLS chain the
  # applying machine happened to see.
  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1",
    "1c58a3a8518e8759bf075b76b750d4f2df264fcd",
  ]
}

# The trigger decides the suffix: pull requests and pushes to main may run a
# read-only plan; only the production environment, which is the approval gate,
# may deploy.
data "aws_iam_policy_document" "gha_trust" {
  for_each = {
    plan = flatten([for s in local.github_subs :
    ["${s}:pull_request", "${s}:ref:refs/heads/main"]])
    deploy = [for s in local.github_subs : "${s}:environment:production"]
  }
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = each.value
    }
  }
}

# Plan: strictly read-only (CI plans with -lock=false).
resource "aws_iam_role" "gha_plan" {
  name                 = "${var.prefix}-gha-plan"
  assume_role_policy   = data.aws_iam_policy_document.gha_trust["plan"].json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "gha_plan_readonly" {
  role       = aws_iam_role.gha_plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

# Deploy: PowerUser (no IAM) + IAM limited to boundary-carrying app roles.
resource "aws_iam_role" "gha_deploy" {
  name                 = "${var.prefix}-gha-deploy"
  assume_role_policy   = data.aws_iam_policy_document.gha_trust["deploy"].json
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "gha_deploy_poweruser" {
  role       = aws_iam_role.gha_deploy.name
  policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
}

data "aws_iam_policy_document" "gha_deploy_iam" {
  statement {
    sid = "ManageBoundedAppRoles"
    actions = [
      "iam:CreateRole", "iam:PutRolePermissionsBoundary",
      "iam:PutRolePolicy", "iam:DeleteRolePolicy",
      "iam:AttachRolePolicy", "iam:DetachRolePolicy",
    ]
    resources = ["arn:aws:iam::${local.account_id}:role/${var.prefix}-*"]
    condition {
      test     = "StringEquals"
      variable = "iam:PermissionsBoundary"
      values   = [local.boundary_arn]
    }
  }

  statement {
    sid = "MaintainAppRoles"
    actions = [
      "iam:DeleteRole", "iam:TagRole", "iam:UntagRole",
      "iam:UpdateRole", "iam:UpdateAssumeRolePolicy",
    ]
    resources = ["arn:aws:iam::${local.account_id}:role/${var.prefix}-*"]
  }

  statement {
    sid       = "PassAppRolesToServices"
    actions   = ["iam:PassRole"]
    resources = ["arn:aws:iam::${local.account_id}:role/${var.prefix}-*"]
    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["lambda.amazonaws.com", "scheduler.amazonaws.com"]
    }
  }

  statement {
    sid       = "ReadIam"
    actions   = ["iam:Get*", "iam:List*"]
    resources = ["*"]
  }

  statement {
    sid         = "NeverTouchPipelineIdentity"
    effect      = "Deny"
    not_actions = ["iam:Get*", "iam:List*"]
    resources = [
      "arn:aws:iam::${local.account_id}:role/${var.prefix}-gha-*",
      local.boundary_arn,
    ]
  }

  statement {
    sid       = "KeepBoundary"
    effect    = "Deny"
    actions   = ["iam:DeleteRolePermissionsBoundary"]
    resources = ["*"]
  }

  statement {
    sid       = "ProtectBudget"
    effect    = "Deny"
    actions   = ["budgets:ModifyBudget", "budgets:CreateBudgetAction", "budgets:UpdateBudgetAction", "budgets:DeleteBudgetAction"]
    resources = ["*"]
  }

  # Bucket-level settings that could expose or expire state indirectly —
  # handing access to another principal counts as reaching the state.
  statement {
    sid    = "ProtectStateBucket"
    effect = "Deny"
    actions = [
      "s3:DeleteBucket", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy",
      "s3:PutLifecycleConfiguration", "s3:PutBucketVersioning",
      "s3:PutBucketAcl", "s3:PutBucketOwnershipControls",
      "s3:PutBucketPublicAccessBlock", "s3:PutReplicationConfiguration",
    ]
    resources = [aws_s3_bucket.state.arn]
  }

  # PowerUserAccess grants full S3 on objects, so bucket-level denies are not
  # enough: without this, a compromised deploy job could rewrite the admin
  # stack's own state (and its lock) and then grant itself anything. This
  # bucket holds exactly two prefixes, app/ and bootstrap/ — CI owns the
  # first, including its .tflock, and is denied the second outright.
  statement {
    sid       = "NeverTouchBootstrapState"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = ["${aws_s3_bucket.state.arn}/bootstrap/*"]
  }

  statement {
    sid       = "ProtectOpsTopic"
    effect    = "Deny"
    actions   = ["sns:DeleteTopic", "sns:Subscribe", "sns:Unsubscribe", "sns:SetTopicAttributes"]
    resources = [aws_sns_topic.ops.arn]
  }
}

resource "aws_iam_role_policy" "gha_deploy_iam" {
  name   = "bounded-iam"
  role   = aws_iam_role.gha_deploy.id
  policy = data.aws_iam_policy_document.gha_deploy_iam.json
}

# ─── Analyst access to the IAM-authorised alerts API ─────────────────────────
data "aws_iam_policy_document" "api_invoke" {
  statement {
    actions = ["execute-api:Invoke"]
    resources = [
      "arn:aws:execute-api:${var.aws_region}:${local.account_id}:*/*/GET/alerts",
      "arn:aws:execute-api:${var.aws_region}:${local.account_id}:*/*/GET/alerts/*",
      "arn:aws:execute-api:${var.aws_region}:${local.account_id}:*/*/POST/feedback",
    ]
  }
}

# Inline, not managed: an IAM user can hold at most 10 managed policies.
resource "aws_iam_user_policy" "api_invoke" {
  for_each = toset(var.analyst_user_names)
  name     = "${var.prefix}-api-invoke"
  user     = each.value
  policy   = data.aws_iam_policy_document.api_invoke.json
}

# ─── Admin deployer extras ───────────────────────────────────────────────────
# The human admin user applies the app stack locally too; its AWS-managed
# policies do not cover EventBridge Scheduler or Free Tier usage reads.
data "aws_iam_policy_document" "admin_extras" {
  statement {
    sid       = "ManageDriftSchedules"
    actions   = ["scheduler:*"]
    resources = ["arn:aws:scheduler:${var.aws_region}:${local.account_id}:schedule/default/${var.prefix}-*"]
  }

  statement {
    sid       = "ListSchedules"
    actions   = ["scheduler:ListSchedules", "scheduler:ListScheduleGroups"]
    resources = ["*"]
  }

  statement {
    sid       = "ReadFreeTierUsage"
    actions   = ["freetier:GetFreeTierUsage", "freetier:GetAccountPlanState"]
    resources = ["*"]
  }

  # Diagnosing a rejected OIDC assume-role needs the presented `sub` claim,
  # which only the CloudTrail event carries. Lookup over the free 90-day
  # event history; no trail, no storage cost.
  statement {
    sid       = "ReadCloudTrailEvents"
    actions   = ["cloudtrail:LookupEvents"]
    resources = ["*"]
  }
}

resource "aws_iam_user_policy" "admin_extras" {
  name   = "${var.prefix}-admin-extras"
  user   = var.admin_user_name
  policy = data.aws_iam_policy_document.admin_extras.json
}
