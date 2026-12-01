variable "namespace" {
  description = "Exact app namespace selected by a separately approved native-backup plan. This is configuration DATA, not proof of an installed or admitted workload."
  type        = string
  nullable    = false

  validation {
    condition     = length(var.namespace) <= 63 && can(regex("^app-[a-z0-9]([a-z0-9-]*[a-z0-9])?$", var.namespace))
    error_message = "namespace must be one exact app-* DNS label of at most 63 characters."
  }
}

variable "cron_job_name" {
  description = "Exact production backup CronJob name rendered by day2-app. The guard permits this CronJob only while explicitly suspended."
  type        = string
  nullable    = false

  validation {
    condition     = length(var.cron_job_name) <= 52 && can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", var.cron_job_name))
    error_message = "cron_job_name must be one exact DNS label of at most 52 characters."
  }
}

variable "backup_service_account_name" {
  description = "Exact existing backup KSA name; it selects requests to deny, never authenticates a creator or uploader."
  type        = string
  nullable    = false

  validation {
    condition     = length(var.backup_service_account_name) <= 63 && can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", var.backup_service_account_name))
    error_message = "backup_service_account_name must be one exact DNS label of at most 63 characters."
  }
}

variable "kubeconfig_path" {
  description = "Private operator kubeconfig path for a later separately approved apply; never rendered into a workload or output."
  type        = string
  default     = ""
}

variable "kube_context" {
  description = "Selected cluster context for a later separately approved apply."
  type        = string
  default     = ""
}
