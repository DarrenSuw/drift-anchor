variable "aws_region" {
  description = "Region of the app stack and the state bucket."
  type        = string
  default     = "ap-southeast-1"
}

variable "prefix" {
  description = "Name prefix shared with the app stack."
  type        = string
  default     = "drift-anchor"
}

variable "owner_email" {
  description = "Receives budget alerts and pipeline alarms (ops topic). Set in terraform.tfvars."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.owner_email))
    error_message = "owner_email must be a valid email address."
  }
}

variable "monthly_budget_usd" {
  description = "Monthly account-wide cost budget in USD. The 1% notification fires on the first cent."
  type        = number
  default     = 10
}

variable "github_repository" {
  description = "owner/name allowed to assume the CI roles via OIDC."
  type        = string
  default     = "DarrenSuw/drift-anchor"

  validation {
    condition     = length(split("/", var.github_repository)) == 2
    error_message = "github_repository must be owner/name."
  }
}

# GitHub is moving the OIDC `sub` claim to an immutable form that embeds these
# ids (repo:owner@<owner_id>/name@<repo_id>:...), so that renaming a repo or
# account cannot hand its trust to someone else. Both forms are accepted; the
# ids come from https://api.github.com/users/<owner> and
# https://api.github.com/repos/<owner>/<name>.
variable "github_owner_id" {
  description = "Numeric GitHub account id of the repository owner."
  type        = number
  default     = 230840171
}

variable "github_repository_id" {
  description = "Numeric GitHub repository id."
  type        = number
  default     = 1405100060
}

variable "analyst_user_names" {
  description = "IAM users allowed to call the alerts API."
  type        = list(string)
  default     = ["driftanchor-deployer"]
}

variable "admin_user_name" {
  description = "IAM user that applies the stacks locally."
  type        = string
  default     = "driftanchor-deployer"
}
