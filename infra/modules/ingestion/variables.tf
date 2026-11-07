variable "prefix" {
  description = "Name prefix for all resources in this module."
  type        = string
}

variable "consumer_timeout_seconds" {
  description = "Timeout of the Lambda consuming the queue; visibility timeout is 6x this."
  type        = number
}

variable "common_tags" {
  description = "Tags applied to all taggable resources."
  type        = map(string)
}
