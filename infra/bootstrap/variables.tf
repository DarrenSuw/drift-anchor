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
