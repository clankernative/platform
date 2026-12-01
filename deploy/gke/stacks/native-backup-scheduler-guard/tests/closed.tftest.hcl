# Offline rendering controls. No API-server admission, workload, owner, CREATE
# provenance or F completion is constructed by a mocked plan.
mock_provider "kubernetes" {}

variables {
  namespace                   = "app-native-fixture"
  cron_job_name               = "day2-native-fixture-backup"
  backup_service_account_name = "backup"
}

run "closed_guard_has_exact_namespaced_resources_and_no_cleanup_status_delete_rule" {
  command = plan

  assert {
    condition = (
      toset(keys(kubernetes_manifest.guard)) == toset(["cronjobs", "jobs", "pods"]) &&
      toset(keys(kubernetes_manifest.binding)) == toset(["cronjobs", "jobs", "pods"]) &&
      alltrue([for guard in kubernetes_manifest.guard :
        guard.manifest.apiVersion == "admissionregistration.k8s.io/v1" &&
        guard.manifest.kind == "ValidatingAdmissionPolicy" &&
        guard.manifest.spec.failurePolicy == "Fail" &&
        guard.manifest.spec.matchConstraints.matchPolicy == "Equivalent" &&
        guard.manifest.spec.matchConstraints.resourceRules[0].operations == ["CREATE", "UPDATE"] &&
        guard.manifest.spec.matchConstraints.resourceRules[0].scope == "Namespaced" &&
        guard.manifest.spec.matchConstraints.resourceRules[0].apiVersions == ["v1"] &&
        guard.manifest.spec.matchConditions[0].expression == "request.namespace == 'app-native-fixture'"
      ]) &&
      kubernetes_manifest.guard["cronjobs"].manifest.spec.matchConstraints.resourceRules[0].apiGroups == ["batch"] &&
      kubernetes_manifest.guard["cronjobs"].manifest.spec.matchConstraints.resourceRules[0].resources == ["cronjobs"] &&
      kubernetes_manifest.guard["jobs"].manifest.spec.matchConstraints.resourceRules[0].apiGroups == ["batch"] &&
      kubernetes_manifest.guard["jobs"].manifest.spec.matchConstraints.resourceRules[0].resources == ["jobs"] &&
      kubernetes_manifest.guard["pods"].manifest.spec.matchConstraints.resourceRules[0].apiGroups == [""] &&
      kubernetes_manifest.guard["pods"].manifest.spec.matchConstraints.resourceRules[0].resources == ["pods", "pods/ephemeralcontainers", "pods/resize"]
    )
    error_message = "Only exact namespaced workload mutations are guarded, including injection/resize; status and DELETE remain outside these rules."
  }

  assert {
    condition = alltrue([for kind, binding in kubernetes_manifest.binding :
      binding.manifest.kind == "ValidatingAdmissionPolicyBinding" &&
      binding.manifest.spec == {
        policyName        = kubernetes_manifest.guard[kind].manifest.metadata.name
        validationActions = ["Deny"]
      } &&
      toset(keys(kubernetes_manifest.guard[kind].manifest.spec)) == toset(["failurePolicy", "matchConstraints", "matchConditions", "validations"])
    ])
    error_message = "Every exact policy needs its own Deny binding, without params, labels, missing-parameter Allow or another selection escape."
  }
}

run "cronjob_cannot_be_enabled_or_cloned_under_another_name" {
  command = plan

  assert {
    condition = (
      kubernetes_manifest.guard["cronjobs"].manifest.spec.validations[0].expression == "object.metadata.name == 'day2-native-fixture-backup' && has(object.spec.suspend) && object.spec.suspend == true && has(object.spec.jobTemplate.spec.template.spec.serviceAccountName) && object.spec.jobTemplate.spec.template.spec.serviceAccountName == 'backup'" &&
      kubernetes_manifest.guard["cronjobs"].manifest.spec.matchConditions[1].expression == join("", [
        "(object.metadata.name == 'day2-native-fixture-backup' || (has(object.spec.jobTemplate.spec.template.spec.serviceAccountName) && object.spec.jobTemplate.spec.template.spec.serviceAccountName == 'backup'))",
        " || (request.operation == 'UPDATE' && (oldObject.metadata.name == 'day2-native-fixture-backup' || (has(oldObject.spec.jobTemplate.spec.template.spec.serviceAccountName) && oldObject.spec.jobTemplate.spec.template.spec.serviceAccountName == 'backup')))",
      ])
    )
    error_message = "The named CronJob remains suspended regardless of KSA edits, and a different CronJob using the backup KSA cannot evade the guard."
  }
}

run "jobs_and_pods_have_no_create_or_execution_update_path" {
  command = plan

  assert {
    condition = alltrue([for kind in ["jobs", "pods"] :
      kubernetes_manifest.guard[kind].manifest.spec.validations[0].expression == join(" && ", [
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
    ])
    error_message = "Only same-object finalizer removal is permitted, never CREATE, KSA/spec/identity/provenance changes or added finalizers."
  }

  assert {
    condition = (
      kubernetes_manifest.guard["jobs"].manifest.spec.matchConditions[1].expression == join("", [
        "((has(object.spec.template.spec.serviceAccountName) && object.spec.template.spec.serviceAccountName == 'backup') || (has(object.metadata.ownerReferences) && object.metadata.ownerReferences.exists(owner, owner.apiVersion == 'batch/v1' && owner.kind == 'CronJob' && owner.name == 'day2-native-fixture-backup')))",
        " || (request.operation == 'UPDATE' && ((has(oldObject.spec.template.spec.serviceAccountName) && oldObject.spec.template.spec.serviceAccountName == 'backup') || (has(oldObject.metadata.ownerReferences) && oldObject.metadata.ownerReferences.exists(owner, owner.apiVersion == 'batch/v1' && owner.kind == 'CronJob' && owner.name == 'day2-native-fixture-backup'))))",
      ]) &&
      kubernetes_manifest.guard["pods"].manifest.spec.matchConditions[1].expression == "((has(object.spec.serviceAccountName) && object.spec.serviceAccountName == 'backup')) || (request.operation == 'UPDATE' && ((has(oldObject.spec.serviceAccountName) && oldObject.spec.serviceAccountName == 'backup')))"
    )
    error_message = "Both old and new objects must be classified; changing KSA or owner/name in one request cannot drop an existing match."
  }
}

run "guard_names_do_not_change_when_ksa_selection_changes" {
  command = plan
  variables { backup_service_account_name = "backup-replacement" }

  assert {
    condition = (
      output.policy_names == {
        for kind in ["cronjobs", "jobs", "pods"] : kind => "day2-native-backup-${substr(sha256(jsonencode(["app-native-fixture", "day2-native-fixture-backup"])), 0, 20)}-${kind}"
      } &&
      output.binding_names == output.policy_names &&
      output.desired_guard_sha256 == sha256(jsonencode({
        policies = { for kind, policy in kubernetes_manifest.guard : kind => policy.manifest }
        bindings = { for kind, binding in kubernetes_manifest.binding : kind => binding.manifest }
      })) &&
      strcontains(kubernetes_manifest.guard["pods"].manifest.spec.matchConditions[1].expression, "'backup-replacement'")
    )
    error_message = "A reviewed KSA change updates the same guards in place and changes their desired digest; it is not an enforcement or new-slot receipt."
  }
}

run "reject_namespace_escape" {
  command = plan
  variables { namespace = "kube-system" }
  expect_failures = [var.namespace]
}

run "reject_cel_injection_in_namespace" {
  command = plan
  variables { namespace = "app-x' || true || '" }
  expect_failures = [var.namespace]
}

run "reject_cronjob_wildcard" {
  command = plan
  variables { cron_job_name = "*" }
  expect_failures = [var.cron_job_name]
}

run "reject_overlong_cronjob" {
  command = plan
  variables { cron_job_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }
  expect_failures = [var.cron_job_name]
}

run "reject_service_account_escape" {
  command = plan
  variables { backup_service_account_name = "backup' || true || '" }
  expect_failures = [var.backup_service_account_name]
}
