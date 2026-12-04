# Structural plan tests only. Synthetic selections do not supply native
# closed-schema admission, enrollment, first holder, storage/P3 or current roles.
mock_provider "kubernetes" {}

variables {
  app_id                      = "example_app"
  namespace                   = "app-example"
  image                       = "registry.example.com/day2/example@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  artifact_id                 = "9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
  installation                = "exampleco"
  environment                 = "production"
  hosted_domain               = "example.com"
  edge_origin                 = "https://example.test.example.com"
  runtime_resources           = { memory_mib = 512, cpu_millis = 1000, process_limit = 1024, http_concurrency = 4, shutdown_seconds = 30 }
  pod_pids_limit              = 1024
  backup_bucket               = "example-tools-example-backups"
  admins                      = ["qa@example.com"]
  security_shell_contract     = { namespace = "day2-security", name = "security-shell-contract" }
  node_selector               = { "iam.gke.io/gke-metadata-server-enabled" = "true" }
  native_enrollment_placement = { pool_name = "native-pool", profile = "native-fixture" }
  oauth_instance_json = jsonencode(merge(jsondecode(file("tests/oauth-instance.json")), {
    control = merge(jsondecode(file("tests/oauth-instance.json")).control, {
      security_bootstraps = { native = jsondecode(file("tests/native-bootstrap.fixture.json")) }
    })
  }))
  native_enrollment_json = jsonencode({
    revision  = 1,
    bootstrap = jsondecode(file("tests/native-bootstrap.fixture.json"))
    store     = jsondecode(file("tests/oauth-instance.json")).control.security_epochs.app_epoch
    runtime   = { architecture = "amd64", node_name = "native-node", node_uid = "native-node-uid" }
  })
}

override_data {
  target = data.kubernetes_config_map_v1.platform_contract
  values = { data = {
    APP_DOMAIN                           = "example.test.example.com"
    APP_NAMESPACE                        = "app-example"
    IAP_JWT_AUDIENCE                     = "/projects/123456789012/global/backendServices/987654321"
    REQUIRED_SERVICE_LABEL_KEY           = "day2.dev/app"
    REQUIRED_SERVICE_LABEL_VALUE         = "example_app"
    SERVICE_ACCOUNT_NAME                 = "runtime"
    OAUTH_APP_PROJECT                    = "example-tools"
    OAUTH_APP_SERVICE_ACCOUNT            = "app-native@example-tools.iam.gserviceaccount.com"
    OAUTH_APP_SERVICE_ACCOUNT_UID        = "100000000000000000007"
    OAUTH_APP_SECRET_IDS                 = "[\"custody_verifier\",\"custody_encryption\",\"shell_attestation\"]"
    OAUTH_APP_PROVIDER_CLIENT_SECRET_IDS = "[\"google_calendar\"]"
    OAUTH_SHELL_NAMESPACE                = "day2-security"
    OAUTH_SHELL_CONTRACT                 = "security-shell-contract"
  } }
}
override_data {
  target = data.kubernetes_config_map_v1.security_shell_contract
  values = { data = {
    EDGE_ROLE                   = "security_shell"
    SECURITY_SHELL_ORIGIN       = "https://security.tools.example.com"
    IAP_JWT_AUDIENCE            = "/projects/123456789012/global/backendServices/987654322"
    REAUTH_CALLBACK_URL         = "https://security.tools.example.com/_day2/reauth/callback"
    OAUTH_SHELL_SERVICE_ACCOUNT = "shell@example-tools.iam.gserviceaccount.com"
  } }
}
override_data {
  target = data.kubernetes_resource.oauth_runtime
  values = { object = { metadata = { name = "runtime", namespace = "app-example", annotations = { "iam.gke.io/gcp-service-account" = "app-native@example-tools.iam.gserviceaccount.com" } } } }
}
override_data {
  target = data.kubernetes_resource.native_namespace
  values = { object = { metadata = { name = "app-example", uid = "app-namespace-uid" } } }
}
override_data {
  target = data.kubernetes_resource.native_account
  values = { object = { metadata = { name = "runtime", namespace = "app-example", uid = "app-account-uid", annotations = { "iam.gke.io/gcp-service-account" = "app-native@example-tools.iam.gserviceaccount.com" } } } }
}
override_data {
  target = data.kubernetes_resources.workload
  values = { objects = [{ metadata = { name = "day2-example-app", namespace = "app-example", uid = "app-workload-uid" }, spec = { template = { spec = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }] } } } }] }
}

run "native_app_preserves_uid_and_uses_unprivileged_same_volume_attachment" {
  command = plan
  assert {
    condition = (
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].host_pid &&
      !kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].host_network &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].node_selector["cloud.google.com/gke-nodepool"] == "native-pool" &&
      !kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].automount_service_account_token &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].node_selector["kubernetes.io/hostname"] == "native-node" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].node_selector["day2.dev.node-restriction.kubernetes.io/enrollment"] == "native-fixture" &&
      !kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].security_context[0].privileged &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].security_context[0].capabilities[0].drop == tolist(["ALL"]) &&
      tonumber(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].security_context[0].run_as_user) == 10001
    )
    error_message = "Only the selected native node/host PID namespace may be added; the App remains unprivileged under its own KSA."
  }
  assert {
    condition = (
      kubernetes_config_map_v1.native_policy[0].immutable &&
      kubernetes_config_map_v1.native_policy[0].metadata[0].name == "day2-native-enrollment-policy-r1" &&
      one([for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : mount if mount.mount_path == "/etc/day2/native-enrollment.json"]).sub_path == "native-enrollment.json" &&
      one([for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : mount if mount.mount_path == "/run/day2-native-enrollment"]).read_only &&
      one([for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : mount if mount.mount_path == "/state"]).name == "state" &&
      length(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container) == 0 &&
      length(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].liveness_probe) == 0 &&
      kubernetes_cron_job_v1.backup.spec[0].suspend
    )
    error_message = "Native mode must retain the same PVC, a regular immutable policy and read-only socket parent, without mutating original ownership or running unsupported ordinary backup/restart paths."
  }
  assert {
    condition = (
      one([for volume in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : volume if volume.name == "native-subject"]).projected[0].sources[0].service_account_token[0].audience == "day2-native-app-fixture" &&
      length(one([for volume in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : volume if volume.name == "native-api"]).projected[0].sources) == 2
    )
    error_message = "Only the exact App subject audience and its own API token/CA are projected."
  }
}

run "native_app_refuses_missing_enrollment" {
  command = plan
  variables { native_enrollment_json = null }
  expect_failures = [terraform_data.native_admission]
}

run "policy_revision_name_is_independent_of_full_policy_bytes" {
  command = plan
  variables {
    native_enrollment_json = jsonencode({
      revision  = 2
      bootstrap = jsondecode(file("tests/native-bootstrap.fixture.json"))
      store     = jsondecode(file("tests/oauth-instance.json")).control.security_epochs.app_epoch
      runtime   = { architecture = "amd64", node_name = "native-node", node_uid = "native-node-uid" }
    })
  }
  assert {
    condition = (kubernetes_config_map_v1.native_policy[0].metadata[0].name == "day2-native-enrollment-policy-r2" &&
      kubernetes_config_map_v1.native_policy[0].immutable &&
      kubernetes_config_map_v1.native_policy[0].data["native-enrollment.json"] == var.native_enrollment_json &&
    one([for v in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : v if v.name == "native-policy"]).config_map[0].name == "day2-native-enrollment-policy-r2")
    error_message = "Only independent canonical revision selects the same immutable policy for App and Job; all policy bytes stay present."
  }
}

run "native_policy_refuses_zero_revision" {
  command = plan
  variables {
    native_enrollment_json = jsonencode({
      revision  = 0
      bootstrap = jsondecode(file("tests/native-bootstrap.fixture.json"))
      store     = jsondecode(file("tests/oauth-instance.json")).control.security_epochs.app_epoch
      runtime   = { architecture = "amd64", node_name = "native-node", node_uid = "native-node-uid" }
    })
  }
  expect_failures = [terraform_data.native_admission]
}

run "native_policy_refuses_missing_revision" {
  command = plan
  variables {
    native_enrollment_json = jsonencode({
      bootstrap = jsondecode(file("tests/native-bootstrap.fixture.json"))
      store     = jsondecode(file("tests/oauth-instance.json")).control.security_epochs.app_epoch
      runtime   = { architecture = "amd64", node_name = "native-node", node_uid = "native-node-uid" }
    })
  }
  expect_failures = [terraform_data.native_admission]
}

run "native_backup_is_suspended_without_source_storage_or_role_mounts" {
  command = plan
  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].suspend &&
      kubernetes_cron_job_v1.backup.spec[0].concurrency_policy == "Forbid" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].backoff_limit == 0 &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].restart_policy == "Never" &&
      !kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].automount_service_account_token &&
      !kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].host_pid &&
      !kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].host_network &&
      !kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].host_ipc
    )
    error_message = "Native backup must stay suspended, use one non-retrying Job and gain no native process namespace or mounted credential."
  }
  assert {
    condition = (
      toset([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume.name]) == toset(["instance", "native-policy", "backup-job-inputs", "scheduled-backup-peer", "tmp", "backup"]) &&
      one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume if volume.name == "scheduled-backup-peer"]).host_path[0].path == "/run/day2-native-enrollment/scheduled-backup" &&
      one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume if volume.name == "scheduled-backup-peer"]).host_path[0].type == "Directory" &&
      toset([for mount in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].volume_mount : mount.mount_path]) == toset(["/srv/day2/instance.json", "/etc/day2/native-enrollment.json", "/etc/day2/backup-job/job-name", "/etc/day2/backup-job/job-uid", "/etc/day2/backup-job/pod-uid", "/run/day2-native-enrollment/scheduled-backup", "/tmp", "/backup"]) &&
      one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume if volume.name == "native-policy"]).config_map[0].name == kubernetes_config_map_v1.native_policy[0].metadata[0].name &&
      one([for mount in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].volume_mount : mount if mount.name == "native-policy"]).read_only &&
      alltrue([for mount in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].volume_mount : mount.read_only if mount.name == "backup-job-inputs"]) &&
      length([for mount in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].volume_mount : mount if mount.name == "backup-job-inputs"]) == 3 &&
      { for item in one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume if volume.name == "backup-job-inputs"]).downward_api[0].items : item.path => item.field_ref[0].field_path } == {
        "job-name" = "metadata.labels['batch.kubernetes.io/job-name']"
        "job-uid"  = "metadata.labels['batch.kubernetes.io/controller-uid']"
        "pod-uid"  = "metadata.uid"
      } &&
      one([for mount in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].volume_mount : mount if mount.name == "scheduled-backup-peer"]).read_only
    )
    error_message = "The native Job gets only the same read-only public policy, three downward metadata files, public instance config, scratch and dedicated socket child; no state, token, storage/enrollment parent, device or directory creation."
  }
  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].node_selector == kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].node_selector &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].service_account_name == "backup" &&
      contains(kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].args, "--operation-lock")
    )
    error_message = "Use the actual selected native node and existing uploader KSA, with shared operation exclusion mandatory; neither is requester authority."
  }
}

run "native_backup_refuses_operation_lock_opt_out" {
  command = plan
  variables { backup_operation_lock = false }
  expect_failures = [kubernetes_cron_job_v1.backup]
}

run "native_app_refuses_missing_native_placement" {
  command = plan
  variables { native_enrollment_placement = null }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_foreign_epoch_store" {
  command = plan
  variables {
    native_enrollment_json = jsonencode({
      revision  = 1,
      bootstrap = jsondecode(file("tests/native-bootstrap.fixture.json"))
      store     = { scope = { installation = "other", environment = "production", app = "example_app" } }
      runtime   = { architecture = "amd64", node_name = "native-node", node_uid = "native-node-uid" }
    })
  }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_recreated_service_account" {
  command = plan
  override_data {
    target = data.kubernetes_resource.native_account
    values = { object = { metadata = { name = "runtime", namespace = "app-example", uid = "recreated-account-uid", annotations = { "iam.gke.io/gcp-service-account" = "app-native@example-tools.iam.gserviceaccount.com" } } } }
  }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_recreated_workload" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{ metadata = { name = "day2-example-app", namespace = "app-example", uid = "recreated-workload-uid" } }] }
  }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_another_image" {
  command = plan
  variables { image = "registry.example.com/day2/example@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_conflicting_node_pin" {
  command = plan
  variables { node_selector = { "iam.gke.io/gke-metadata-server-enabled" = "true", "kubernetes.io/hostname" = "other-node" } }
  expect_failures = [terraform_data.native_admission]
}

run "native_inputs_cannot_enable_an_unselected_app" {
  command = plan
  variables {
    oauth_instance_json = file("tests/oauth-instance.json")
    image               = "registry.example.com/day2/example@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_noncanonical_runtime_architecture" {
  command = plan
  variables {
    native_enrollment_json = jsonencode({
      revision  = 1,
      bootstrap = jsondecode(file("tests/native-bootstrap.fixture.json"))
      store     = jsondecode(file("tests/oauth-instance.json")).control.security_epochs.app_epoch
      runtime   = { architecture = "x86_64", node_name = "native-node", node_uid = "native-node-uid" }
    })
  }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_other_runtime_architecture" {
  command = plan
  variables {
    native_enrollment_json = jsonencode({
      revision  = 1,
      bootstrap = jsondecode(file("tests/native-bootstrap.fixture.json"))
      store     = jsondecode(file("tests/oauth-instance.json")).control.security_epochs.app_epoch
      runtime   = { architecture = "arm64", node_name = "native-node", node_uid = "native-node-uid" }
    })
  }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_contradictory_pool_selector" {
  command = plan
  variables { node_selector = { "iam.gke.io/gke-metadata-server-enabled" = "true", "cloud.google.com/gke-nodepool" = "other-pool" } }
  expect_failures = [terraform_data.native_admission]
}

run "native_app_refuses_contradictory_profile_selector" {
  command = plan
  variables { node_selector = { "iam.gke.io/gke-metadata-server-enabled" = "true", "day2.dev.node-restriction.kubernetes.io/enrollment" = "other-profile" } }
  expect_failures = [terraform_data.native_admission]
}
