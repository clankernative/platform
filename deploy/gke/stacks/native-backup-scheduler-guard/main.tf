# Closed production guard: no creator principal, receipt, enable flag or
# permission is accepted here. Genuine scheduled-CREATE admission is not yet
# implemented/qualified. day2-app independently keeps native backup suspended.
locals {
  # Stable per namespace/CronJob, including when the selected KSA changes.
  guard_name = "day2-native-backup-${substr(sha256(jsonencode([var.namespace, var.cron_job_name])), 0, 20)}"
  subjects = {
    for value in ["object", "oldObject"] : value => {
      cronjobs = join(" || ", [
        "${value}.metadata.name == '${var.cron_job_name}'",
        "(has(${value}.spec.jobTemplate.spec.template.spec.serviceAccountName) && ${value}.spec.jobTemplate.spec.template.spec.serviceAccountName == '${var.backup_service_account_name}')",
      ])
      jobs = join(" || ", [
        "(has(${value}.spec.template.spec.serviceAccountName) && ${value}.spec.template.spec.serviceAccountName == '${var.backup_service_account_name}')",
        "(has(${value}.metadata.ownerReferences) && ${value}.metadata.ownerReferences.exists(owner, owner.apiVersion == 'batch/v1' && owner.kind == 'CronJob' && owner.name == '${var.cron_job_name}'))",
      ])
      pods = "(has(${value}.spec.serviceAccountName) && ${value}.spec.serviceAccountName == '${var.backup_service_account_name}')"
    }
  }
  # Only negative cleanup is allowed after creation. Finalizer removal may be
  # necessary to complete a requested deletion. It cannot change execution,
  # identity, provenance or selection, nor add a finalizer or a new consumer.
  cleanup_only = join(" && ", [
    "request.operation == 'UPDATE'",
    "request.subResource == ''",
    "object.metadata.uid == oldObject.metadata.uid",
    "object.metadata.name == oldObject.metadata.name",
    "object.metadata.namespace == oldObject.metadata.namespace",
    "object.spec == oldObject.spec",
    "(has(object.metadata.labels) ? object.metadata.labels : {}) == (has(oldObject.metadata.labels) ? oldObject.metadata.labels : {})",
    "(has(object.metadata.annotations) ? object.metadata.annotations : {}) == (has(oldObject.metadata.annotations) ? oldObject.metadata.annotations : {})",
    "(has(object.metadata.ownerReferences) ? object.metadata.ownerReferences : []) == (has(oldObject.metadata.ownerReferences) ? oldObject.metadata.ownerReferences : [])",
    "(has(object.metadata.finalizers) ? object.metadata.finalizers : []).all(finalizer, finalizer in (has(oldObject.metadata.finalizers) ? oldObject.metadata.finalizers : []))",
    "size(has(object.metadata.finalizers) ? object.metadata.finalizers : []) <= size(has(oldObject.metadata.finalizers) ? oldObject.metadata.finalizers : [])",
  ])
  guards = {
    cronjobs = {
      api_group  = "batch"
      resources  = ["cronjobs"]
      validation = "object.metadata.name == '${var.cron_job_name}' && has(object.spec.suspend) && object.spec.suspend == true && has(object.spec.jobTemplate.spec.template.spec.serviceAccountName) && object.spec.jobTemplate.spec.template.spec.serviceAccountName == '${var.backup_service_account_name}'"
      message    = "Native backup is closed: only the selected explicitly suspended CronJob is permitted."
    }
    jobs = {
      api_group  = "batch"
      resources  = ["jobs"]
      validation = local.cleanup_only
      message    = "Native backup Job creation and execution/provenance mutation are closed; only finalizer cleanup may proceed."
    }
    pods = {
      api_group  = ""
      resources  = ["pods", "pods/ephemeralcontainers", "pods/resize"]
      validation = local.cleanup_only
      message    = "Native backup Pod creation and execution/provenance mutation are closed; only finalizer cleanup may proceed."
    }
  }
}

resource "kubernetes_manifest" "guard" {
  for_each = local.guards

  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicy"
    metadata = {
      name = "${local.guard_name}-${each.key}"
    }
    spec = {
      failurePolicy = "Fail"
      matchConstraints = {
        matchPolicy = "Equivalent"
        resourceRules = [{
          apiGroups   = [each.value.api_group]
          apiVersions = ["v1"]
          operations  = ["CREATE", "UPDATE"]
          resources   = each.value.resources
          scope       = "Namespaced"
        }]
      }
      # No caller-controlled object/namespace label can deselect these checks.
      # UPDATE also checks the old object, so changing the KSA or parent/name
      # selection in the same request cannot escape a previously matched guard.
      matchConditions = [
        {
          name       = "selected-namespace"
          expression = "request.namespace == '${var.namespace}'"
        },
        {
          name       = "selected-backup-before-or-after"
          expression = "(${local.subjects.object[each.key]}) || (request.operation == 'UPDATE' && (${local.subjects.oldObject[each.key]}))"
        },
      ]
      validations = [{
        expression = each.value.validation
        message    = each.value.message
      }]
    }
  }
}

resource "kubernetes_manifest" "binding" {
  for_each = local.guards

  manifest = {
    apiVersion = "admissionregistration.k8s.io/v1"
    kind       = "ValidatingAdmissionPolicyBinding"
    metadata = {
      name = "${local.guard_name}-${each.key}"
    }
    spec = {
      policyName        = kubernetes_manifest.guard[each.key].manifest.metadata.name
      validationActions = ["Deny"]
    }
  }
}
