output "policy_names" {
  description = "Desired policy names only, not proof that an API server installed or enforced them."
  value       = { for kind, policy in kubernetes_manifest.guard : kind => policy.manifest.metadata.name }
}

output "binding_names" {
  description = "Desired Deny binding names only, not scheduled-CREATE provenance."
  value       = { for kind, binding in kubernetes_manifest.binding : kind => binding.manifest.metadata.name }
}

output "desired_guard_sha256" {
  description = "Digest of the complete desired guard/binding manifests for a later exact plan/readback comparison; grants no authority."
  value = sha256(jsonencode({
    policies = { for kind, policy in kubernetes_manifest.guard : kind => policy.manifest }
    bindings = { for kind, binding in kubernetes_manifest.binding : kind => binding.manifest }
  }))
}
