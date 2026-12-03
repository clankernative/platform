variable "rollout_node_placement" {
  description = "Select a GKE node pool reserved by the exact day2.dev/rollout=<reservation>:NoSchedule taint."
  type        = object({ pool_name = string, reservation = string })
  default     = null

  validation {
    condition = var.rollout_node_placement == null || try(
      can(regex("^[a-z][a-z0-9-]{0,38}[a-z0-9]$", var.rollout_node_placement.pool_name)) &&
    can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.rollout_node_placement.reservation)), false)
    error_message = "Rollout placement requires an exact node pool name and reservation label."
  }
}

locals {
  rollout_node_selector = var.rollout_node_placement == null ? {} : {
    "cloud.google.com/gke-nodepool" = var.rollout_node_placement.pool_name
  }
  rollout_tolerations = var.rollout_node_placement == null ? [] : [{
    key   = "day2.dev/rollout"
    value = var.rollout_node_placement.reservation
  }]
  app_node_selector = merge(var.node_selector, local.rollout_node_selector, local.native_node_selector)
  app_tolerations = concat(local.rollout_tolerations, var.native_enrollment_placement == null ? [] : [{
    key   = "day2.dev/native-enrollment"
    value = var.native_enrollment_placement.profile
  }])
}
