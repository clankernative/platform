# Offline: the kubernetes provider is mocked and the platform contract is an
# override, so this never contacts a cluster.
mock_provider "kubernetes" {}

run "private_image_pack_is_read_only_on_the_exclusive_host" {
  command = plan
  variables { private_images_pvc = "private-images-0123456789abcdef0123456789abcdef" }
  assert {
    condition = (
      one([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : item.persistent_volume_claim[0].claim_name if item.name == "private-images"]) == var.private_images_pvc &&
      one([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : item.persistent_volume_claim[0].read_only if item.name == "private-images"]) &&
      one([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : item.mount_path if item.name == "private-images" && item.read_only]) == "/srv/day2/private-images" &&
      !contains([for item in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : item.name], "private-images")
    )
    error_message = "The exclusive host must receive the selected pack beside the instance file through a read-only PVC and mount."
  }
}

run "private_image_pack_is_read_only_on_the_rolling_host" {
  command = plan
  variables {
    private_images_pvc = "private-images-0123456789abcdef0123456789abcdef"
    rolling_deploys    = true
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [] }
  }
  override_data {
    target = data.kubernetes_resources.exclusive_workload
    values = { objects = [] }
  }
  assert {
    condition = (
      one([for item in kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].volume : item.persistent_volume_claim[0].claim_name if item.name == "private-images"]) == var.private_images_pvc &&
      one([for item in kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].volume : item.persistent_volume_claim[0].read_only if item.name == "private-images"]) &&
      one([for item in kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].container[0].volume_mount : item.mount_path if item.name == "private-images" && item.read_only]) == "/srv/day2/private-images"
    )
    error_message = "The rolling host must receive the selected pack beside the instance file through a read-only PVC and mount."
  }
}

run "private_image_pack_refuses_the_writable_state_claim" {
  command = plan
  variables { private_images_pvc = "data" }
  expect_failures = [var.private_images_pvc]
}

run "managed_secret_material_is_absent_without_selection" {
  command = plan
  assert {
    condition = (
      !contains(keys(jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app), "managed_secrets") &&
      length(terraform_data.managed_secret_admission) == 0 &&
      !contains([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container : item.name], "managed-secret-token") &&
      !contains([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : item.name], "managed-secret-source")
    )
    error_message = "An unselected app receives no secret namespace or material delivery."
  }
}

run "managed_secret_material_is_explicit_private_and_host_only" {
  command = plan
  variables {
    managed_secrets = { project_number = 123456789012, token_secret_name = "app-secret-provider-token" }
  }
  assert {
    condition = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.managed_secrets == {
      project_number    = 123456789012
      access_token_file = "/run/day2-app-secrets/access-token"
    }
    error_message = "The instance must bind the exact selected project and fixed private material path."
  }
  assert {
    condition = (
      one([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container : item.command if item.name == "managed-secret-token"]) == tolist(["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0600", "/run/day2-app-secret-source/access-token", "/run/day2-app-secrets/access-token"]) &&
      one([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : item.secret[0].secret_name if item.name == "managed-secret-source"]) == "app-secret-provider-token" &&
      one([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : item.empty_dir[0].medium if item.name == "managed-secret-token"]) == "Memory" &&
      one([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : item.read_only if item.name == "managed-secret-token"]) &&
      !contains([for item in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : item.name], "managed-secret-source") &&
      !kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].automount_service_account_token &&
      !contains([for item in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : item.name], "managed-secret-token")
    )
    error_message = "Only the init container reads the named source; only the app host receives its private regular-file copy."
  }
}

run "managed_secret_refuses_zero_project" {
  command = plan
  variables { managed_secrets = { project_number = 0, token_secret_name = "app-secret-provider-token" } }
  expect_failures = [var.managed_secrets]
}

run "managed_secret_refuses_fractional_project" {
  command = plan
  variables { managed_secrets = { project_number = 1.5, token_secret_name = "app-secret-provider-token" } }
  expect_failures = [var.managed_secrets]
}

run "managed_secret_refuses_null_fields" {
  command = plan
  variables { managed_secrets = { project_number = null, token_secret_name = null } }
  expect_failures = [var.managed_secrets]
}

run "managed_secret_refuses_inexact_project_number" {
  command = plan
  variables { managed_secrets = { project_number = 9007199254740992, token_secret_name = "app-secret-provider-token" } }
  expect_failures = [var.managed_secrets]
}

run "managed_secret_refuses_path_instead_of_secret_name" {
  command = plan
  variables { managed_secrets = { project_number = 123456789012, token_secret_name = "../../other-token" } }
  expect_failures = [var.managed_secrets]
}

run "managed_secret_refuses_rolling_material_delivery" {
  command = plan
  variables {
    managed_secrets = { project_number = 123456789012, token_secret_name = "app-secret-provider-token" }
    rolling_deploys = true
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [] }
  }
  override_data {
    target = data.kubernetes_resources.exclusive_workload
    values = { objects = [] }
  }
  expect_failures = [terraform_data.managed_secret_admission[0]]
}

run "backup_keeps_its_default_cpu_reservation" {
  command = plan

  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].resources[0].requests.cpu == "100m" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].resources[0].limits.cpu == "1"
    )
    error_message = "Existing installations keep the 100m reservation and one-core backup limit."
  }
}

run "backup_can_fit_fractional_headroom_without_changing_hard_limits" {
  command = plan

  variables {
    backup_cpu_request_millis = 50
  }

  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].resources[0].requests.cpu == "50m" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].resources[0].limits.cpu == "1" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].resources[0].requests.cpu == "1000m" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].resources[0].limits.cpu == "1000m"
    )
    error_message = "Only the backup scheduling reservation changes; backup and serving CPU limits stay intact."
  }
}

run "backup_refuses_a_zero_cpu_reservation" {
  command = plan
  variables { backup_cpu_request_millis = 0 }
  expect_failures = [var.backup_cpu_request_millis]
}

run "backup_refuses_fractional_millicores" {
  command = plan
  variables { backup_cpu_request_millis = 50.5 }
  expect_failures = [var.backup_cpu_request_millis]
}

run "backup_refuses_a_reservation_above_its_limit" {
  command = plan
  variables { backup_cpu_request_millis = 1001 }
  expect_failures = [var.backup_cpu_request_millis]
}

run "loopback_services_are_absent_by_default" {
  command = plan

  assert {
    condition = (
      length(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container) == 1 &&
      length(kubernetes_manifest.loopback_service_secrets) == 0 &&
      !contains(keys(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].annotations), "day2.dev/loopback-services-sha256") &&
      !strcontains(jsonencode(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0]), "loopback-service")
    )
    error_message = "Without loopback_services the workload has no companion container, secret class, or companion mounts."
  }
}

run "loopback_service_uses_exact_secret_readonly_config_and_backed_up_state" {
  command = plan
  variables {
    loopback_services = {
      executor = {
        image                 = "registry.example.com/freetool/executor@sha256:1111111111111111111111111111111111111111111111111111111111111111"
        port                  = 43210
        config_secret_version = "projects/example-tools/secrets/executor-private-config/versions/4"
        state_subpath         = "companions/executor"
        state_database_file   = "executor.sqlite"
        health_check = {
          path    = "/healthz"
          command = ["/usr/local/bin/freetool-executor", "healthcheck"]
        }
        resources = { cpu_millis = 250, memory_mib = 256 }
      }
    }
  }

  assert {
    condition     = length(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].annotations["day2.dev/loopback-services-sha256"]) == 64
    error_message = "A companion config or image change triggers a pod rollout."
  }

  assert {
    condition = (
      length(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container) == 2 &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].name == "executor" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].image == "registry.example.com/freetool/executor@sha256:1111111111111111111111111111111111111111111111111111111111111111" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].port[0].container_port == 43210
    )
    error_message = "The typed companion is a second digest-pinned container with its configured port and service argument."
  }

  assert {
    condition     = kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].args[0] == "serve"
    error_message = "The companion starts the service command."
  }

  assert {
    condition     = kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].args[1] == "/run/day2/private-config.json"
    error_message = "The companion receives the mounted private config file as its argument."
  }

  assert {
    condition = (
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].liveness_probe[0].exec[0].command[0] == "/usr/local/bin/freetool-executor" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].liveness_probe[0].exec[0].command[1] == "healthcheck" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].liveness_probe[0].exec[0].command[2] == "http://127.0.0.1:43210/healthz"
    )
    error_message = "The liveness probe executes the configured health command against the service's loopback path."
  }

  assert {
    condition = (
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].security_context[0].run_as_user == "10001" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].security_context[0].run_as_non_root &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].security_context[0].read_only_root_filesystem &&
      !kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].security_context[0].allow_privilege_escalation &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].resources[0].limits.cpu == "250m" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].resources[0].limits.memory == "256Mi" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].resources[0].requests == kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].resources[0].limits
    )
    error_message = "The companion shares day2's non-root read-only security posture and has Guaranteed bounded resources."
  }

  assert {
    condition = jsondecode(kubernetes_manifest.loopback_service_secrets[0].manifest.spec.parameters.secrets) == [
      { resourceName = "projects/example-tools/secrets/executor-private-config/versions/4", path = "executor.json" },
    ]
    error_message = "The SecretProviderClass names only the selected exact Secret Manager version."
  }

  assert {
    condition = anytrue([
      for init in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container :
      init.name == "loopback-service-config-files" && contains(init.command, "10001") && contains(init.command, "0600") && contains(init.command, "/run/day2/loopback-config-sources/executor.json")
    ])
    error_message = "The exact config is staged as a regular file owned by UID 10001 with mode 0600."
  }

  assert {
    condition = anytrue([
      for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].volume_mount :
      mount.name == "loopback-service-configs" && mount.mount_path == "/run/day2/private-config.json" && mount.sub_path == "executor.json" && mount.read_only
    ])
    error_message = "The companion mounts its private config file read-only at the service argument path."
  }

  assert {
    condition = anytrue([
      for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[1].volume_mount :
      mount.name == "state" && mount.sub_path == "companions/executor" && mount.mount_path == "/var/lib/day2/loopback-state"
    ])
    error_message = "The companion mounts its selected PVC state subpath."
  }

  assert {
    condition = anytrue([
      for init in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container :
      init.name == "loopback-state-executor" && contains(init.command, "10001:10001") && contains(init.command, "/loopback-state")
    ])
    error_message = "The companion PVC subpath is owned by UID 10001."
  }

  assert {
    condition = (
      contains(kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].args, "companions/executor") &&
      contains(kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].args, "companions/executor/executor.sqlite")
    )
    error_message = "The verified backup selects companion state and its SQLite online snapshot."
  }
}

run "two_loopback_companions_keep_private_config_isolated" {
  command = plan
  variables {
    loopback_services = {
      executor = {
        image                 = "registry.example.com/freetool/executor@sha256:1111111111111111111111111111111111111111111111111111111111111111"
        port                  = 43210
        config_secret_version = "projects/example-tools/secrets/executor-private-config/versions/4"
        state_subpath         = "companions/executor"
        health_check          = { path = "/healthz", command = ["/usr/local/bin/executor", "healthcheck"] }
        resources             = { cpu_millis = 250, memory_mib = 256 }
      }
      vault = {
        image                 = "registry.example.com/freetool/vault@sha256:2222222222222222222222222222222222222222222222222222222222222222"
        port                  = 43211
        config_secret_version = "projects/example-tools/secrets/vault-private-config/versions/7"
        state_subpath         = "companions/vault"
        health_check          = { path = "/healthz", command = ["/usr/local/bin/vault", "healthcheck"] }
        resources             = { cpu_millis = 250, memory_mib = 256 }
      }
    }
  }

  assert {
    condition = length([
      for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : mount
      if mount.name == "loopback-service-configs"
    ]) == 0
    error_message = "The main day2 host must not mount any companion's private configuration."
  }

  assert {
    condition = alltrue([
      for companion_name in ["executor", "vault"] :
      length([
        for container in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container : container
        if container.name == companion_name && length([
          for mount in container.volume_mount : mount
          if mount.name == "loopback-service-configs" && mount.sub_path == "${companion_name}.json" && mount.read_only
        ]) == 1
      ]) == 1
    ])
    error_message = "Each companion must receive exactly its own read-only private config file."
  }

  assert {
    condition = alltrue([
      for container in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container :
      length(container.volume_mount) == length(distinct([for mount in container.volume_mount : mount.mount_path]))
    ])
    error_message = "Mount paths must be unique within every container."
  }
}

run "rejects_floating_loopback_image_and_secret_version" {
  command = plan
  variables {
    loopback_services = {
      executor = {
        image                 = "registry.example.com/freetool/executor:latest"
        port                  = 43210
        config_secret_version = "projects/example-tools/secrets/executor-private-config/versions/latest"
        state_subpath         = "companions/executor"
        health_check          = { path = "/healthz", command = ["/bin/check"] }
        resources             = { cpu_millis = 250, memory_mib = 256 }
      }
    }
  }
  expect_failures = [var.loopback_services]
}

run "rejects_loopback_service_port_collision_and_state_traversal" {
  command = plan
  variables {
    loopback_services = {
      executor = {
        image                 = "registry.example.com/freetool/executor@sha256:1111111111111111111111111111111111111111111111111111111111111111"
        port                  = 8080
        config_secret_version = "projects/example-tools/secrets/executor-private-config/versions/4"
        state_subpath         = "companions/../executor"
        health_check          = { path = "/healthz", command = ["/bin/check"] }
        resources             = { cpu_millis = 250, memory_mib = 256 }
      }
    }
  }
  expect_failures = [var.loopback_services]
}

run "rejects_overlapping_loopback_state_subpaths" {
  command = plan
  variables {
    loopback_services = {
      first = {
        image                 = "registry.example.com/first@sha256:1111111111111111111111111111111111111111111111111111111111111111"
        port                  = 43210
        config_secret_version = "projects/example-tools/secrets/first/versions/1"
        state_subpath         = "companions/shared"
        health_check          = { path = "/healthz", command = ["/bin/check"] }
        resources             = { cpu_millis = 100, memory_mib = 64 }
      }
      second = {
        image                 = "registry.example.com/second@sha256:2222222222222222222222222222222222222222222222222222222222222222"
        port                  = 43211
        config_secret_version = "projects/example-tools/secrets/second/versions/1"
        state_subpath         = "companions/shared/nested"
        health_check          = { path = "/healthz", command = ["/bin/check"] }
        resources             = { cpu_millis = 100, memory_mib = 64 }
      }
    }
  }
  expect_failures = [var.loopback_services]
}

run "wires_private_app_calls_into_the_normal_host" {
  command = plan
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = { data = {
      APP_DOMAIN                   = "example.test.example.com"
      IAP_JWT_AUDIENCE             = "/projects/123/global/backendServices/1"
      APP_CALL_ISSUER_AUDIENCE     = "/projects/123/global/backendServices/2"
      APP_CALL_RECEIVER_AUDIENCE   = "/projects/123/global/backendServices/3"
      APP_CALL_WORKLOAD_EMAIL      = "example-call@example-tools.iam.gserviceaccount.com"
      PVC_NAME                     = "data"
      SERVICE_NAME                 = "app"
      REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
      REQUIRED_SERVICE_LABEL_VALUE = "app"
    } }
  }
  variables {
    app_calls = {
      workload_key                = { id = "workload-1", secret_version = "projects/123/secrets/workload/versions/1" }
      issuer_key                  = { issuer = "example-issuer", id = "issuer-1", secret_version = "projects/123/secrets/issuer/versions/1" }
      serving_snapshot_config_map = "active-app-serving"
      serving = { example_app = {
        target         = { company = "exampleco", environment = "production", app = "example_app" }
        project_number = 123
        location       = "us-central1-a"
        cluster        = "day2"
        namespace      = "app-example"
        workload       = "day2-example-app"
        workload_email = "example-call@example-tools.iam.gserviceaccount.com"
        deployment     = { id = "deployment", revision = "sha256:0000000000000000000000000000000000000000000000000000000000000000" }
      } }
      outgoing = {}
      incoming = {}
    }
  }
  assert {
    condition     = contains(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].args, "--app-calls") && jsondecode(kubernetes_config_map_v1.app_calls[0].data["host.json"]).workload_email == "example-call@example-tools.iam.gserviceaccount.com"
    error_message = "The real day2-serve entrypoint must receive its fixed private host bindings."
  }
  assert {
    condition     = kubernetes_stateful_set_v1.day2[0].metadata[0].annotations["day2.dev/artifact"] == "sha256:9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb" && length(kubernetes_manifest.app_call_keys) == 1
    error_message = "Serving evidence must expose the exact artifact and keys must use the managed CSI mount."
  }
  assert {
    condition = jsondecode(kubernetes_manifest.app_call_keys[0].manifest.spec.parameters.secrets) == [
      { resourceName = "projects/123/secrets/issuer/versions/1", path = "issuer" },
      { resourceName = "projects/123/secrets/workload/versions/1", path = "workload" },
    ]
    error_message = "App-call projections must use the JSON array admitted by the release verifier."
  }
  assert {
    condition     = length([for volume in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : volume if volume.name == "app-call-selection" && volume.config_map[0].optional]) == 1
    error_message = "The host can become ready before activation publishes the selector; calls still fail closed until it exists."
  }
}

run "infrastructure_preserves_software_after_release_handoff" {
  command = plan
  variables {
    release_managed = true
    app_calls = {
      workload_key                = { id = "workload-1", secret_version = "projects/123/secrets/workload/versions/1" }
      issuer_key                  = { issuer = "example-issuer", id = "issuer-1", secret_version = "projects/123/secrets/issuer/versions/1" }
      serving_snapshot_config_map = "active-app-serving"
      serving                     = {}
      outgoing                    = {}
      incoming                    = {}
    }
  }
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = { data = {
      APP_DOMAIN                   = "example.test.example.com"
      IAP_JWT_AUDIENCE             = "/projects/123/global/backendServices/1"
      APP_CALL_ISSUER_AUDIENCE     = "/projects/123/global/backendServices/2"
      APP_CALL_RECEIVER_AUDIENCE   = "/projects/123/global/backendServices/3"
      APP_CALL_WORKLOAD_EMAIL      = "example-call@example-tools.iam.gserviceaccount.com"
      PVC_NAME                     = "data"
      SERVICE_NAME                 = "app"
      REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
      REQUIRED_SERVICE_LABEL_VALUE = "app"
    } }
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/release-effect"    = "effect-two", "day2.dev/release-id" = "release-two"
        "day2.dev/activation"        = "{\"format\":1,\"phase\":\"activated\"}"
        "day2.dev/activated-image"   = "registry.example.com/app@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        "unrelated.example.com/note" = "dropped"
      } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {
          "day2.dev/installation"    = "exampleco", "day2.dev/environment" = "production", "day2.dev/app" = "example_app"
          "day2.dev/artifact"        = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          "day2.dev/instance-sha256" = "released-instance", "day2.dev/release-id" = "release-two"
        } }
        spec = {
          containers = [{ name = "day2", image = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", env = [{ name = "DAY2_EXPECTED_ARTIFACT", value = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }] }]
          volumes    = [{ name = "instance", configMap = { name = "day2-release-two" } }]
        }
      } }
    }] }
  }
  assert {
    condition     = kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].image == "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" && kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].env[0].value == "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    error_message = "An infrastructure plan must keep the released image and artifact guard."
  }
  assert {
    condition     = kubernetes_stateful_set_v1.day2[0].metadata[0].annotations["day2.dev/activated-image"] == "registry.example.com/app@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" && jsondecode(kubernetes_stateful_set_v1.day2[0].metadata[0].annotations["day2.dev/activation"]).phase == "activated" && !contains(keys(kubernetes_stateful_set_v1.day2[0].metadata[0].annotations), "unrelated.example.com/note")
    error_message = "Infrastructure must keep a maintenance activation stamp until the release consumes it, and only the release-owned annotations."
  }
  # The stamp names another image than the live one: the old image must not
  # restart on the migrated state, and the plan says why it stays stopped.
  assert {
    condition     = kubernetes_stateful_set_v1.day2[0].spec[0].replicas == "0"
    error_message = "A pending activation must hold a release-managed workload at its live zero replicas."
  }
  expect_failures = [check.maintenance_activation]
  assert {
    condition     = kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume[0].config_map[0].name == "day2-release-two" && kubernetes_stateful_set_v1.day2[0].metadata[0].annotations["day2.dev/release-effect"] == "effect-two" && kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].annotations["day2.dev/release-id"] == "release-two"
    error_message = "Infrastructure must preserve the immutable release instance and reconciliation markers."
  }
  assert {
    condition     = output.release_deployment.credentials == null
    error_message = "An app without provider credentials releases no registration metadata."
  }
  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].image == "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" &&
      one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume.config_map[0].name if volume.name == "instance"]) == "day2-release-two"
    )
    error_message = "Scheduled backups must load the released artifact and instance instead of the bootstrap selection."
  }
}

# A directly deployed app (release_managed = false) between `day2 platform
# maintain activate` and the apply that rolls it: stopped, stamped with the
# image whose build its database now runs, the old image still in the template.
run "direct_apply_rolls_exactly_the_activated_build" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activated-image" = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000"
      } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {
          "day2.dev/artifact" = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        } }
        spec = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }] }
      } }
    }] }
  }
  assert {
    condition     = local.activation_pending && kubernetes_stateful_set_v1.day2[0].spec[0].replicas == "1" && kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].image == var.image && kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].annotations["day2.dev/artifact"] == "sha256:9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
    error_message = "Set to the activated build, the apply rolls it and restores the one replica."
  }
  assert {
    condition     = !contains(keys(kubernetes_stateful_set_v1.day2[0].metadata[0].annotations), "day2.dev/activated-image")
    error_message = "A directly deployed app never declares the stamp, so the rolling apply removes it."
  }
}

run "direct_apply_refuses_a_build_other_than_the_activated_one" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activated-image" = "registry.example.com/day2/example@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
      } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {
          "day2.dev/artifact" = "sha256:9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
        } }
        spec = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }] }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

# The same artifact baked into another platform build's runtime is another
# day2-serve on the same store; nothing has opened the store with it yet.
run "direct_apply_refuses_an_unactivated_image_of_the_live_artifact" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {} }
      spec = { replicas = 1, template = {
        metadata = { annotations = {
          "day2.dev/artifact" = "sha256:9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
        } }
        spec = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }] }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

run "an_activation_stamp_equal_to_the_live_image_is_inert" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activated-image" = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000"
      } }
      spec = { replicas = 1, template = {
        metadata = { annotations = {
          "day2.dev/artifact" = "sha256:9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
        } }
        spec = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  assert {
    condition     = !local.activation_pending && kubernetes_stateful_set_v1.day2[0].spec[0].replicas == "1"
    error_message = "A stamp the workload already runs authorizes and holds nothing; an apply of the live image needs no activation."
  }
}


run "first_install_plans_without_a_workload" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [] }
  }
  assert {
    condition     = local.live == null && !local.activation_pending && kubernetes_stateful_set_v1.day2[0].spec[0].replicas == "1"
    error_message = "The first install reads no StatefulSet and plans the profile's one replica."
  }
}

# The release owns what registration derives from its instance: an infrastructure
# apply with another candidate image and artifact keeps the released ones.
run "infrastructure_preserves_released_credential_registration" {
  command = plan
  variables {
    release_managed = true
    image           = "registry.example.com/day2/example@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    app_calls = {
      workload_key                = { id = "workload-1", secret_version = "projects/123/secrets/workload/versions/1" }
      issuer_key                  = { issuer = "example-issuer", id = "issuer-1", secret_version = "projects/123/secrets/issuer/versions/1" }
      serving_snapshot_config_map = "active-app-serving"
      serving                     = {}
      outgoing                    = {}
      incoming                    = {}
    }
    resource_catalog = {
      version = 1
      connections = { alerts = {
        revision = 1
        provider = "slack_webhook"
        live     = { provider = "slack_webhook", credential_ref = { id = "alerts-webhook", revision = 1 } }
      } }
      resources = {}
      policies  = {}
    }
    credential_operator = "operator@example.com"
    provider_credentials = [{
      credential_ref = { id = "alerts-webhook", revision = 1 }
      secret_version = "projects/123/secrets/alerts-webhook/versions/4"
      fingerprint    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    }]
  }
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = { data = {
      APP_DOMAIN                   = "example.test.example.com"
      IAP_JWT_AUDIENCE             = "/projects/123/global/backendServices/1"
      APP_CALL_ISSUER_AUDIENCE     = "/projects/123/global/backendServices/2"
      APP_CALL_RECEIVER_AUDIENCE   = "/projects/123/global/backendServices/3"
      APP_CALL_WORKLOAD_EMAIL      = "example-call@example-tools.iam.gserviceaccount.com"
      PVC_NAME                     = "data"
      SERVICE_NAME                 = "app"
      REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
      REQUIRED_SERVICE_LABEL_VALUE = "app"
    } }
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/release-effect" = "effect-two", "day2.dev/release-id" = "release-two"
        # Equal to the live image: inert, nothing pending.
        "day2.dev/activated-image" = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
      } }
      spec = { template = {
        metadata = { annotations = {
          "day2.dev/installation"       = "exampleco", "day2.dev/environment" = "production", "day2.dev/app" = "example_app"
          "day2.dev/artifact"           = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          "day2.dev/instance-sha256"    = "released-instance", "day2.dev/release-id" = "release-two"
          "day2.dev/credentials-sha256" = "released-credentials"
        } }
        spec = {
          initContainers = [
            { name = "state-ownership", image = "registry.example.com/busybox@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", command = ["/busybox/chown", "10001:10001", "/srv/day2/.state"] },
            { name = "credential-files", image = "registry.example.com/busybox@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", command = ["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0400", "-t", "/run/day2/credentials", "/run/day2/credential-sources/ef04e428d3b9a659ce6eaee5c890220e9ff59ac9f9b3889f2176569021744d2a"] },
            { name = "credential-registration", image = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", command = ["/usr/local/bin/day2-provision-credentials"], args = ["/srv/day2/operator-instance.json", "example_app", "operator@example.com", "/srv/day2/provisioning.json"] },
          ]
          containers = [{ name = "day2", image = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", env = [{ name = "DAY2_EXPECTED_ARTIFACT", value = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }] }]
          volumes = [
            { name = "instance", configMap = { name = "day2-release-two" } },
            { name = "credential-sources", csi = { driver = "secrets-store-gke.csi.k8s.io", volumeAttributes = { secretProviderClass = "day2-example-app-credentials" } } },
            { name = "credentials", emptyDir = { medium = "Memory", sizeLimit = "1Mi" } },
            { name = "credential-metadata", configMap = { name = "day2-release-two-credentials" } },
          ]
        }
      } }
    }] }
  }
  assert {
    condition = (
      one([for init in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container : init.image if init.name == "credential-registration"]) == "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].image == "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    )
    error_message = "Registration must keep the released image, which alone contains the released artifact."
  }
  assert {
    condition     = !local.activation_pending && kubernetes_stateful_set_v1.day2[0].spec[0].replicas == "1"
    error_message = "Without a pending activation a release-managed workload keeps the profile's one replica."
  }
  assert {
    condition = (
      one([for init in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container : init.command if init.name == "credential-files"]) == tolist(["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0400", "-t", "/run/day2/credentials", "/run/day2/credential-sources/ef04e428d3b9a659ce6eaee5c890220e9ff59ac9f9b3889f2176569021744d2a"]) &&
      one([for volume in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : volume.config_map[0].name if volume.name == "credential-metadata"]) == "day2-release-two-credentials" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].annotations["day2.dev/credentials-sha256"] == "released-credentials" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume[0].config_map[0].name == "day2-release-two"
    )
    error_message = "Infrastructure must preserve the released credential files, metadata ConfigMap and digest."
  }
  assert {
    condition = (
      output.release_deployment.image == var.image &&
      output.release_deployment.credentials.projection == "day2-example-app-credentials" &&
      output.release_deployment.credentials.operator == "operator@example.com" &&
      jsonencode(output.release_deployment.credentials.entries) == jsonencode([{
        key            = "ef04e428d3b9a659ce6eaee5c890220e9ff59ac9f9b3889f2176569021744d2a"
        credential_ref = { id = "alerts-webhook", revision = 1 }
        secret_version = { project_number = 123, secret = "alerts-webhook", version = 4 }
        fingerprint    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
      }]) &&
      jsonencode(output.release_deployment.credentials.metadata) == jsonencode(kubernetes_config_map_v1.credentials[0].data) &&
      jsondecode(output.release_deployment.credentials.metadata["provisioning.json"]).instance_digest == "sha256:${sha256(output.release_deployment.credentials.metadata["operator-instance.json"])}" &&
      jsonencode({ for key, value in jsondecode(output.release_deployment.credentials.metadata["operator-instance.json"]) : key => value if key != "control" }) == jsonencode(output.release_deployment.instance)
    )
    error_message = "The candidate must carry the exact registration metadata rendered from the instance it releases, and the pinned versions."
  }
}

run "release_management_refuses_a_changed_credential_set" {
  command = plan
  variables {
    release_managed = true
    app_calls = {
      workload_key                = { id = "workload-1", secret_version = "projects/123/secrets/workload/versions/1" }
      issuer_key                  = { issuer = "example-issuer", id = "issuer-1", secret_version = "projects/123/secrets/issuer/versions/1" }
      serving_snapshot_config_map = "active-app-serving"
      serving                     = {}
      outgoing                    = {}
      incoming                    = {}
    }
    resource_catalog = {
      version = 1
      connections = { alerts = {
        revision = 2
        provider = "slack_webhook"
        live     = { provider = "slack_webhook", credential_ref = { id = "alerts-webhook", revision = 2 } }
      } }
      resources = {}
      policies  = {}
    }
    credential_operator = "operator@example.com"
    # A rotation: the next revision's key is not the installed one.
    provider_credentials = [{
      credential_ref = { id = "alerts-webhook", revision = 2 }
      secret_version = "projects/123/secrets/alerts-webhook/versions/5"
      fingerprint    = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    }]
  }
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = { data = {
      APP_DOMAIN                   = "example.test.example.com"
      IAP_JWT_AUDIENCE             = "/projects/123/global/backendServices/1"
      APP_CALL_ISSUER_AUDIENCE     = "/projects/123/global/backendServices/2"
      APP_CALL_RECEIVER_AUDIENCE   = "/projects/123/global/backendServices/3"
      APP_CALL_WORKLOAD_EMAIL      = "example-call@example-tools.iam.gserviceaccount.com"
      PVC_NAME                     = "data"
      SERVICE_NAME                 = "app"
      REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
      REQUIRED_SERVICE_LABEL_VALUE = "app"
    } }
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {} }
      spec = { template = {
        metadata = { annotations = {
          "day2.dev/installation" = "exampleco", "day2.dev/environment" = "production", "day2.dev/app" = "example_app"
          "day2.dev/artifact"     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        } }
        spec = {
          initContainers = [
            { name = "credential-files", image = "registry.example.com/busybox@sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", command = ["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0400", "-t", "/run/day2/credentials", "/run/day2/credential-sources/ef04e428d3b9a659ce6eaee5c890220e9ff59ac9f9b3889f2176569021744d2a"] },
            { name = "credential-registration", image = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", command = ["/usr/local/bin/day2-provision-credentials"], args = ["/srv/day2/operator-instance.json", "example_app", "operator@example.com", "/srv/day2/provisioning.json"] },
          ]
          containers = [{ name = "day2", image = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", env = [{ name = "DAY2_EXPECTED_ARTIFACT", value = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }] }]
          volumes = [
            { name = "instance", configMap = { name = "day2-release-two" } },
            { name = "credential-sources", csi = { driver = "secrets-store-gke.csi.k8s.io", volumeAttributes = { secretProviderClass = "day2-example-app-credentials" } } },
            { name = "credentials", emptyDir = { medium = "Memory", sizeLimit = "1Mi" } },
            { name = "credential-metadata", configMap = { name = "day2-release-two-credentials" } },
          ]
        }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

run "release_management_refuses_credentials_added_after_handoff" {
  command = plan
  variables {
    release_managed = true
    app_calls = {
      workload_key                = { id = "workload-1", secret_version = "projects/123/secrets/workload/versions/1" }
      issuer_key                  = { issuer = "example-issuer", id = "issuer-1", secret_version = "projects/123/secrets/issuer/versions/1" }
      serving_snapshot_config_map = "active-app-serving"
      serving                     = {}
      outgoing                    = {}
      incoming                    = {}
    }
    resource_catalog = {
      version = 1
      connections = { alerts = {
        revision = 1
        provider = "slack_webhook"
        live     = { provider = "slack_webhook", credential_ref = { id = "alerts-webhook", revision = 1 } }
      } }
      resources = {}
      policies  = {}
    }
    credential_operator = "operator@example.com"
    provider_credentials = [{
      credential_ref = { id = "alerts-webhook", revision = 1 }
      secret_version = "projects/123/secrets/alerts-webhook/versions/4"
      fingerprint    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    }]
  }
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = { data = {
      APP_DOMAIN                   = "example.test.example.com"
      IAP_JWT_AUDIENCE             = "/projects/123/global/backendServices/1"
      APP_CALL_ISSUER_AUDIENCE     = "/projects/123/global/backendServices/2"
      APP_CALL_RECEIVER_AUDIENCE   = "/projects/123/global/backendServices/3"
      APP_CALL_WORKLOAD_EMAIL      = "example-call@example-tools.iam.gserviceaccount.com"
      PVC_NAME                     = "data"
      SERVICE_NAME                 = "app"
      REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
      REQUIRED_SERVICE_LABEL_VALUE = "app"
    } }
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {} }
      spec = { template = {
        metadata = { annotations = {
          "day2.dev/installation" = "exampleco", "day2.dev/environment" = "production", "day2.dev/app" = "example_app"
          "day2.dev/artifact"     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        } }
        spec = {
          containers = [{ name = "day2", image = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", env = [{ name = "DAY2_EXPECTED_ARTIFACT", value = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }] }]
          volumes    = [{ name = "instance", configMap = { name = "day2-release-two" } }]
        }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

override_data {
  target = data.kubernetes_config_map_v1.security_shell_contract
  values = {
    data = {
      EDGE_ROLE                   = "security_shell"
      SECURITY_SHELL_ORIGIN       = "https://security.tools.example.com"
      IAP_JWT_AUDIENCE            = "/projects/123456789012/global/backendServices/987654322"
      REAUTH_CALLBACK_URL         = "https://security.tools.example.com/_day2/reauth/callback"
      OAUTH_SHELL_SERVICE_ACCOUNT = "security-shell@example-tools.iam.gserviceaccount.com"
    }
  }
}

override_data {
  target = data.kubernetes_config_map_v1.platform_contract
  values = {
    data = {
      APP_DOMAIN                   = "example.test.example.com"
      IAP_JWT_AUDIENCE             = "/projects/123456789012/global/backendServices/987654321"
      PVC_NAME                     = "data"
      SERVICE_NAME                 = "app"
      REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
      REQUIRED_SERVICE_LABEL_VALUE = "app"
      O11Y_SERVICE_LABEL_KEY       = "telemetry.example.com/service"
      O11Y_SERVICE_LABEL_VALUE     = "example-api"
    }
  }
}

variables {
  app_id        = "example_app"
  namespace     = "app-example"
  image         = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000"
  artifact_id   = "9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
  installation  = "exampleco"
  environment   = "production"
  hosted_domain = "example.com"
  edge_origin   = "https://example.test.example.com"
  runtime_resources = {
    memory_mib       = 512
    cpu_millis       = 1000
    process_limit    = 1024
    http_concurrency = 4
    shutdown_seconds = 30
  }
  pod_pids_limit = 1024
  backup_bucket  = "example-tools-example-backups"
  admins         = ["qa@example.com"]
}

run "renders_instance_from_platform_contract" {
  command = plan

  assert {
    condition = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]) == {
      installation = "exampleco"
      environment  = "production"
      identity     = { scheme = "google_iap", hosted_domain = "example.com" }
      apps = {
        example_app = {
          artifact           = "artifacts/9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
          readers            = []
          writers            = []
          rendered_authority = { admins = ["qa@example.com"] }
          runtime = {
            kind = "linux_sqlite_single_v1"
            resources = {
              memory_mib                = 512
              cpu_millis                = 1000
              process_limit             = 1024
              process_limit_enforced_by = "pod"
              http_concurrency          = 4
              shutdown_seconds          = 30
            }
          }
          edge = {
            origin       = "https://example.test.example.com"
            iap_audience = "/projects/123456789012/global/backendServices/987654321"
          }
        }
      }
    }
    error_message = "instance.json must match day2's Instance shape, declare pod-held process limits and carry the contract's IAP audience"
  }

  assert {
    condition = (
      kubernetes_stateful_set_v1.day2[0].metadata[0].name == "day2-example-app" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].replicas == "1" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].service_account_name == "runtime" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].node_selector["kubernetes.io/arch"] == "amd64" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].labels["platform.example.com/service"] == "app" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].labels["telemetry.example.com/service"] == "example-api"
    )
    error_message = "one replica, contract service account and labels, x86_64 nodes"
  }

  assert {
    condition = (
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].command == tolist(["/usr/local/bin/day2-serve"]) &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].args == tolist(["/srv/day2/instance.json", "example_app", "--edge"]) &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].resources[0].limits["cpu"] == "1000m" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].resources[0].limits["memory"] == "512Mi" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].resources[0].requests["memory"] == "512Mi"
    )
    error_message = "day2-serve --edge with limits equal to the runtime profile"
  }

  assert {
    condition = (
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].security_context[0].run_as_user == "10001" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].security_context[0].read_only_root_filesystem == true &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].security_context[0].allow_privilege_escalation == false &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].security_context[0].capabilities[0].drop == tolist(["ALL"]) &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].security_context[0].seccomp_profile[0].type == "RuntimeDefault"
    )
    error_message = "non-root 10001, read-only root, no privilege escalation, no capabilities, RuntimeDefault seccomp"
  }
}

# Mock-only pass-through witness, not a real Linux qualification receipt.
run "preserves_exact_artifact_native_security_requirements" {
  command = plan
  variables {
    security_requirements = {
      version            = 1
      artifact           = "sha256:9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
      platform_inventory = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      roc_version        = "mocked-compiler"
      containment = {
        kind = "linux_qualified_v1"
        evidence = {
          receipt_digest     = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          platform_inventory = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          toolchain          = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          runtime_image      = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
          runtime_supervisor = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
          runtime_sandbox    = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
          checks             = ["mock-only-witness"]
        }
      }
    }
  }
  assert {
    condition     = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.security == var.security_requirements
    error_message = "Pass the operator-reviewed native object unchanged; Terraform must not invent qualification or replace native admission."
  }
}

run "rejects_security_requirements_for_another_artifact" {
  command = plan
  variables {
    security_requirements = {
      version     = 1
      artifact    = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
      containment = { kind = "linux_qualified_v1" }
    }
  }
  expect_failures = [var.security_requirements]
}

run "rejects_macos_security_requirements_for_gke" {
  command = plan
  variables {
    security_requirements = {
      version     = 1
      artifact    = "sha256:9ef287e05cb53f593b35c140140e83306e8c487cca417ff9f23f58568340b6bb"
      containment = { kind = "macos_sandbox_v1" }
    }
  }
  expect_failures = [var.security_requirements]
}

run "native_placement_selects_dedicated_pool_and_only_read_only_issuer_socket" {
  command = plan
  variables {
    native_enrollment_placement = { pool_name = "native-enrollment", profile = "calendar" }
  }
  assert {
    condition = (
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].host_pid &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].node_selector["cloud.google.com/gke-nodepool"] == "native-enrollment" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].node_selector["day2.dev.node-restriction.kubernetes.io/enrollment"] == "calendar" &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].toleration[0].value == "calendar" &&
      length([for volume in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : volume if length(volume.host_path) > 0 && volume.host_path[0].path == "/run/day2-native-enrollment"]) == 1 &&
      length([for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : mount if mount.mount_path == "/run/day2-native-enrollment" && mount.read_only]) == 1
    )
    error_message = "Enrolled App must select its dedicated pool and readonly issuer socket without runtime or root-key mounts."
  }
}

run "renders_the_installation_shell_from_its_contract" {
  command = plan
  variables {
    security_shell_contract = { namespace = "day2-security", name = "security-shell-contract" }
  }
  assert {
    condition     = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).oauth_shell_transport.service_account == "security-shell@example-tools.iam.gserviceaccount.com"
    error_message = "The runtime must receive the dedicated shell workload identity from the same installation contract."
  }
  assert {
    condition = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).security_shell == {
      origin       = "https://security.tools.example.com"
      iap_audience = "/projects/123456789012/global/backendServices/987654322"
    }
    error_message = "The per-app runtime instance must carry the origin and audience read from the installation shell contract."
  }
}

run "refuses_an_unresolved_shell_contract" {
  command = plan
  variables {
    security_shell_contract = { namespace = "day2-security", name = "security-shell-contract" }
  }
  override_data {
    target = data.kubernetes_config_map_v1.security_shell_contract
    values = {
      data = {
        EDGE_ROLE             = "security_shell"
        SECURITY_SHELL_ORIGIN = "https://security.tools.example.com"
        IAP_JWT_AUDIENCE      = ""
        REAUTH_CALLBACK_URL   = "https://security.tools.example.com/_day2/reauth/callback"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "refuses_an_app_contract_as_the_shell" {
  command = plan
  variables {
    security_shell_contract = { namespace = "app-example", name = "platform-contract" }
  }
  override_data {
    target = data.kubernetes_config_map_v1.security_shell_contract
    values = {
      data = {
        EDGE_ROLE             = "app"
        SECURITY_SHELL_ORIGIN = "https://security.tools.example.com"
        IAP_JWT_AUDIENCE      = "/projects/123456789012/global/backendServices/987654322"
        REAUTH_CALLBACK_URL   = "https://security.tools.example.com/_day2/reauth/callback"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "refuses_the_app_origin_as_the_shell" {
  command = plan
  variables {
    security_shell_contract = { namespace = "day2-security", name = "security-shell-contract" }
  }
  override_data {
    target = data.kubernetes_config_map_v1.security_shell_contract
    values = {
      data = {
        EDGE_ROLE             = "security_shell"
        SECURITY_SHELL_ORIGIN = "https://example.test.example.com"
        IAP_JWT_AUDIENCE      = "/projects/123456789012/global/backendServices/987654322"
        REAUTH_CALLBACK_URL   = "https://example.test.example.com/_day2/reauth/callback"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "refuses_the_app_audience_as_the_shell" {
  command = plan
  variables {
    security_shell_contract = { namespace = "day2-security", name = "security-shell-contract" }
  }
  override_data {
    target = data.kubernetes_config_map_v1.security_shell_contract
    values = {
      data = {
        EDGE_ROLE             = "security_shell"
        SECURITY_SHELL_ORIGIN = "https://security.tools.example.com"
        IAP_JWT_AUDIENCE      = "/projects/123456789012/global/backendServices/987654321"
        REAUTH_CALLBACK_URL   = "https://security.tools.example.com/_day2/reauth/callback"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "accepts_a_pod_bound_tighter_than_the_profile" {
  command = plan

  variables {
    runtime_resources = {
      memory_mib       = 512
      cpu_millis       = 1000
      process_limit    = 4096
      http_concurrency = 4
      shutdown_seconds = 30
    }
    pod_pids_limit = 1024
  }
}

run "refuses_a_pod_bound_looser_than_the_profile" {
  command = plan

  variables {
    pod_pids_limit = 2048
  }

  expect_failures = [kubernetes_config_map_v1.instance]
}

run "refuses_a_pod_bound_gke_cannot_set" {
  command = plan

  variables {
    pod_pids_limit = 512
  }

  expect_failures = [var.pod_pids_limit]
}

run "renders_authority_from_the_artifact_for_admins" {
  command = plan

  variables {
    admins = ["qa@example.com", "ci@example-tools.iam.gserviceaccount.com", "qa@example.com"]
  }

  assert {
    condition = (
      jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.rendered_authority == { admins = ["ci@example-tools.iam.gserviceaccount.com", "qa@example.com"] } &&
      jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.readers == [] &&
      jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.writers == [] &&
      !contains(keys(jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app), "authority")
    )
    error_message = "admins select an authority day2 renders from the artifact: no explicit policy, and membership left to day2"
  }
}

run "renders_organization_admins_separately_from_app_owners" {
  command = plan

  variables {
    admins     = ["owner@example.com"]
    org_admins = ["it@example.com"]
  }

  assert {
    condition = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.rendered_authority == {
      admins     = ["owner@example.com"]
      org_admins = ["it@example.com"]
    }
    error_message = "The rendered authority must preserve the owners and organization administrators independently."
  }
}

run "refuses_an_app_without_admins" {
  command = plan

  variables {
    admins = []
  }

  expect_failures = [var.admins]
}

run "refuses_rendered_authority_without_a_person" {
  command = plan

  variables {
    admins = ["ci@example-tools.iam.gserviceaccount.com"]
  }

  expect_failures = [var.admins]
}

run "refuses_an_uppercase_admin" {
  command = plan

  variables {
    admins = ["QA@example.com"]
  }

  expect_failures = [var.admins]
}

run "refuses_a_rendered_admin_outside_the_hosted_domain" {
  command = plan

  variables {
    admins = ["qa@example.com", "ada@other.example"]
  }

  expect_failures = [kubernetes_config_map_v1.instance]
}

run "refuses_origin_that_differs_from_contract" {
  command = plan

  variables {
    edge_origin = "https://other.example.com"
  }

  expect_failures = [kubernetes_config_map_v1.instance]
}

run "refuses_profile_above_namespace_maximum" {
  command = plan

  variables {
    runtime_resources = {
      memory_mib       = 8192
      cpu_millis       = 1000
      process_limit    = 1024
      http_concurrency = 4
      shutdown_seconds = 30
    }
  }

  expect_failures = [kubernetes_config_map_v1.instance]
}

run "state_ownership_is_idempotent_with_only_cap_chown" {
  command = plan

  assert {
    condition = (
      jsonencode(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container[0].command) == jsonencode(["/busybox/chown", "10001:10001", "/srv/day2/.state"]) &&
      jsonencode(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container[0].security_context[0].capabilities[0].add) == jsonencode(["CHOWN"])
    )
    error_message = "the state-ownership init container only chowns (idempotent under CAP_CHOWN); day2 itself chmods .state to 0700 as its owner"
  }
}

run "backup_operation_lock_is_per_app" {
  command = plan

  variables {
    backup_operation_lock = false
  }

  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].args == tolist(["/srv/day2/instance.json", "example_app", "/backup/snapshot", "--upload-gcs", "example-tools-example-backups", "--object-prefix", "example_app"]) &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].command == tolist(["/usr/local/bin/day2-backup"])
    )
    error_message = "An app on an image whose day2-backup predates the operation lock can keep scheduled backups by opting out; only the flag is omitted."
  }
}

run "ordinary_backup_keeps_its_selection_with_optional_native_placement" {
  command = plan
  variables {
    native_enrollment_placement = { pool_name = "native-pool", profile = "native-fixture" }
    node_selector               = { "example.com/backup-node" = "selected" }
  }
  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].node_selector == tomap({ "example.com/backup-node" = "selected" }) &&
      !kubernetes_cron_job_v1.backup.spec[0].suspend &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].backoff_limit == 1 &&
      length([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume if volume.name == "scheduled-backup-peer"]) == 0 &&
      length(one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume if volume.name == "state"]).persistent_volume_claim) == 1
    )
    error_message = "Without a native bootstrap, optional enrollment placement must not change the ordinary backup's selector, scheduling, retry or RWO storage behavior."
  }
}

run "backs_up_hourly_beside_the_app_pod_to_the_backup_bucket" {
  command = plan

  assert {
    condition = (
      kubernetes_cron_job_v1.backup.metadata[0].name == "day2-example-app-backup" &&
      kubernetes_cron_job_v1.backup.metadata[0].namespace == "app-example" &&
      kubernetes_cron_job_v1.backup.spec[0].schedule == "17 * * * *" &&
      kubernetes_cron_job_v1.backup.spec[0].timezone == "Etc/UTC" &&
      kubernetes_cron_job_v1.backup.spec[0].concurrency_policy == "Forbid" &&
      kubernetes_cron_job_v1.backup.spec[0].starting_deadline_seconds == 600 &&
      kubernetes_cron_job_v1.backup.spec[0].successful_jobs_history_limit == 3 &&
      kubernetes_cron_job_v1.backup.spec[0].failed_jobs_history_limit == 3 &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].backoff_limit == 1 &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].active_deadline_seconds == 1800
    )
    error_message = "One hourly UTC backup at a time, bounded start and run deadlines, one retry and short history."
  }

  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].service_account_name == "backup" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].automount_service_account_token == false &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].restart_policy == "Never" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].node_selector["kubernetes.io/arch"] == "amd64"
    )
    error_message = "The backup pod runs as the backup service account (Workload Identity) with no mounted token."
  }

  assert {
    condition = (
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].metadata[0].labels["platform.example.com/service"] == "backup" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].metadata[0].labels["telemetry.example.com/service"] == "example-api" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].metadata[0].labels["app.kubernetes.io/name"] == "day2-example-app-backup" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].metadata[0].labels["platform.example.com/service"] == "backup"
    )
    error_message = "Backup pods carry the tenancy service=backup and o11y labels, and neither the Service selector value nor the StatefulSet's name."
  }

  assert {
    condition = (
      length(kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].affinity[0].pod_affinity[0].required_during_scheduling_ignored_during_execution) == 1 &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].affinity[0].pod_affinity[0].required_during_scheduling_ignored_during_execution[0].topology_key == "kubernetes.io/hostname" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].affinity[0].pod_affinity[0].required_during_scheduling_ignored_during_execution[0].label_selector[0].match_labels == tomap({ "app.kubernetes.io/name" = "day2-example-app" }) &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].labels["app.kubernetes.io/name"] == "day2-example-app"
    )
    error_message = "The ReadWriteOnce state volume requires the backup pod on the app pod's node."
  }

  assert {
    condition = (
      length(kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container) == 1 &&
      length(kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].init_container) == 0 &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].image == kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].image &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].command == tolist(["/usr/local/bin/day2-backup"]) &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].args == tolist(["/srv/day2/instance.json", "example_app", "/backup/snapshot", "--operation-lock", "--upload-gcs", "example-tools-example-backups", "--object-prefix", "example_app"]) &&
      length(kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].env) == 0 &&
      jsonencode([for mount in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].volume_mount : [mount.name, mount.mount_path, mount.sub_path == null ? "" : mount.sub_path, mount.read_only == true]]) == jsonencode([
        ["instance", "/srv/day2/instance.json", "instance.json", true],
        ["state", "/srv/day2/.state", "", false],
        ["tmp", "/tmp", "", false],
        ["backup", "/backup", "", false],
      ]) &&
      jsonencode([for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount : [mount.name, mount.mount_path, mount.sub_path == null ? "" : mount.sub_path, mount.read_only == true] if mount.name != "tmp"]) == jsonencode([
        ["instance", "/srv/day2/instance.json", "instance.json", true],
        ["state", "/srv/day2/.state", "", false],
      ]) &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume[0].config_map[0].name == "day2-example-app-instance" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume[1].persistent_volume_claim[0].claim_name == "data"
    )
    error_message = "One container: day2-backup from the StatefulSet's exact app image, with the same instance, state and artifact paths, uploading to the app-edge bucket."
  }

  assert {
    condition = (
      one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume.empty_dir[0] if volume.name == "tmp"]).medium == "Memory" &&
      one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume.empty_dir[0] if volume.name == "tmp"]).size_limit ==
      one([for volume in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].volume : volume.empty_dir[0] if volume.name == "tmp"]).size_limit
    )
    error_message = "day2-backup copies the worker executable into /tmp as day2-serve does, so the backup Job's memory /tmp is the app pod's size."
  }

  assert {
    condition = alltrue([
      for container in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container :
      container.security_context[0].run_as_user == "10001" &&
      container.security_context[0].run_as_non_root == true &&
      container.security_context[0].read_only_root_filesystem == true &&
      container.security_context[0].allow_privilege_escalation == false &&
      container.security_context[0].privileged == false &&
      container.security_context[0].capabilities[0].drop == tolist(["ALL"]) &&
      length(coalesce(container.security_context[0].capabilities[0].add, [])) == 0 &&
      container.security_context[0].seccomp_profile[0].type == "RuntimeDefault" &&
      can(regex("@sha256:[0-9a-f]{64}$", container.image))
    ])
    error_message = "The backup container is non-root 10001 with a read-only root, no capabilities, RuntimeDefault seccomp and a digest-pinned image."
  }

  # No shell and no second image: nothing in the backup pod but day2-backup.
  assert {
    condition = alltrue([
      for forbidden in ["/bin/sh", "curl", "busybox", "tar -", "SCRIPT"] :
      !strcontains(jsonencode(kubernetes_cron_job_v1.backup.spec), forbidden)
    ])
    error_message = "The backup pod runs no shell script or uploader image."
  }
}

run "backup_schedule_is_configurable" {
  command = plan

  variables {
    backup_schedule = "5 */6 * * *"
  }

  assert {
    condition     = kubernetes_cron_job_v1.backup.spec[0].schedule == "5 */6 * * *"
    error_message = "backup_schedule sets the CronJob schedule."
  }
}

run "refuses_a_backup_bucket_that_is_not_a_bucket_name" {
  command = plan

  variables {
    backup_bucket = "gs://example-tools-example-backups"
  }

  expect_failures = [var.backup_bucket]
}

run "refuses_a_backup_deadline_past_the_hour" {
  command = plan

  variables {
    backup_active_deadline_seconds = 7200
  }

  expect_failures = [var.backup_active_deadline_seconds]
}

run "renders_explicit_schedules_and_signed_ingress" {
  command = plan
  variables {
    resource_catalog = {
      version = 1
      connections = {
        forge = {
          revision = 1
          provider = "gitea_actions"
          live = {
            provider           = "gitea_actions"
            endpoint           = "https://git.example.com"
            credential_ref     = { id = "token", revision = 1 }
            signing_secret_ref = { id = "signer", revision = 1 }
          }
        }
      }
      resources = {}
      policies  = {}
    }
    schedules = { "example.refresh" = { actor = "owner@example.com", disabled = true } }
    ingress   = { gitea = { actor = "owner@example.com", connection = { id = "forge", revision = 1 } } }
  }
  assert {
    condition = (
      jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.schedules["example.refresh"].disabled &&
      jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.ingress.gitea.connection.id == "forge" &&
      jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).resources.connections.forge.live.signing_secret_ref.id == "signer"
    )
    error_message = "Explicit trigger actors, pauses and secret references must survive rendering."
  }
}

run "rejects_signed_ingress_without_catalog" {
  command = plan
  variables {
    ingress = { gitea = { actor = "owner@example.com", connection = { id = "forge", revision = 1 } } }
  }
  expect_failures = [var.ingress]
}

# Keys are day2's reference_key: SHA-256 of {"id":...,"revision":...}. The
# literals were computed outside OpenTofu so a change in encoding fails here.
run "provisions_outbound_and_verification_secrets_from_exact_versions" {
  command = plan
  variables {
    resource_catalog = {
      version = 1
      connections = {
        forge = {
          revision = 1
          provider = "gitea_actions"
          live = {
            provider           = "gitea_actions"
            endpoint           = "https://git.example.com"
            credential_ref     = { id = "forge-token", revision = 1 }
            signing_secret_ref = { id = "forge-signer", revision = 1 }
          }
        }
        # A second provider shape: the catalog is a tuple of unlike objects.
        alerts = {
          revision = 1
          provider = "slack_webhook"
          live = {
            provider       = "slack_webhook"
            credential_ref = { id = "alerts-webhook", revision = 1 }
          }
        }
      }
      resources = {}
      policies  = {}
    }
    ingress             = { gitea = { actor = "owner@example.com", connection = { id = "forge", revision = 1 } } }
    credential_operator = "operator@example.com"
    provider_credentials = [
      {
        credential_ref = { id = "forge-token", revision = 1 }
        secret_version = "projects/example-tools/secrets/forge-token/versions/3"
        fingerprint    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
      },
      {
        credential_ref = { id = "forge-signer", revision = 1 }
        secret_version = "projects/example-tools/secrets/forge-signer/versions/1"
        fingerprint    = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
      },
    ]
  }

  assert {
    condition = (
      jsondecode(kubernetes_config_map_v1.credentials[0].data["credential-a5a7f32250a55cfbb38de1f5486d175644a40d22f95411b6acd303ca29c08d4c.json"]) == {
        connection           = { provider = "gitea_actions", endpoint = "https://git.example.com", credential_ref = { id = "forge-token", revision = 1 }, signing_secret_ref = { id = "forge-signer", revision = 1 } }
        credential_file      = "/run/day2/credentials/a5a7f32250a55cfbb38de1f5486d175644a40d22f95411b6acd303ca29c08d4c"
        expected_fingerprint = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
      } &&
      jsondecode(kubernetes_config_map_v1.credentials[0].data["credential-51af0efaac59f9189aad4f7e27487636512661c49b0b7d003e22971c8a7c2602.json"]).reference == { id = "forge-signer", revision = 1 }
    )
    error_message = "The outbound token mounts without a reference; the signing secret names its own."
  }

  assert {
    condition = (
      jsondecode(kubernetes_config_map_v1.credentials[0].data["provisioning.json"]).instance_digest == "sha256:${sha256(kubernetes_config_map_v1.credentials[0].data["operator-instance.json"])}" &&
      alltrue([for pin in jsondecode(kubernetes_config_map_v1.credentials[0].data["provisioning.json"]).inputs :
      pin.digest == "sha256:${sha256(kubernetes_config_map_v1.credentials[0].data[pin.file])}"]) &&
      jsondecode(kubernetes_config_map_v1.credentials[0].data["operator-instance.json"]).control == {
        version = 1, state_directory = "/srv/day2/.state/operator-control", operators = ["operator@example.com"], sources = {}, apps = {}
      } &&
      !can(jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).control)
    )
    error_message = "The plan must pin the exact operator-only instance and inputs; the serving instance has no control section."
  }

  assert {
    condition = (
      jsondecode(kubernetes_manifest.credentials[0].manifest.spec.parameters.secrets) == [
        { resourceName = "projects/example-tools/secrets/forge-token/versions/3", path = "a5a7f32250a55cfbb38de1f5486d175644a40d22f95411b6acd303ca29c08d4c" },
        { resourceName = "projects/example-tools/secrets/forge-signer/versions/1", path = "51af0efaac59f9189aad4f7e27487636512661c49b0b7d003e22971c8a7c2602" },
      ] &&
      kubernetes_manifest.credentials[0].manifest.spec.provider == "gke"
    )
    error_message = "Credential projections must use a JSON array containing exactly the named versions."
  }

  assert {
    condition = (
      [for init in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container : init.name] == ["state-ownership", "credential-files", "credential-registration"] &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container[1].security_context[0].capabilities[0].add == tolist(["CHOWN", "FOWNER"]) &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container[1].command == tolist(["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0400", "-t", "/run/day2/credentials",
        "/run/day2/credential-sources/a5a7f32250a55cfbb38de1f5486d175644a40d22f95411b6acd303ca29c08d4c",
      "/run/day2/credential-sources/51af0efaac59f9189aad4f7e27487636512661c49b0b7d003e22971c8a7c2602"]) &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container[2].image == var.image &&
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container[2].args == tolist(["/srv/day2/operator-instance.json", "example_app", "operator@example.com", "/srv/day2/provisioning.json"]) &&
      try(length(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container[2].security_context[0].capabilities[0].add), 0) == 0 &&
      alltrue([for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container[2].volume_mount :
      mount.sub_path != "" if mount.name == "credential-metadata"]) &&
      anytrue([for mount in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].container[0].volume_mount :
      mount.name == "credentials" && mount.mount_path == "/run/day2/credentials" && mount.read_only])
    )
    error_message = "Credentials are copied as root with CHOWN and FOWNER only, registered by the runtime image as 10001 from regular files, and mounted read-only into day2."
  }
}

run "renders_no_credential_machinery_without_credentials" {
  command = plan

  assert {
    condition = (
      length(kubernetes_config_map_v1.credentials) == 0 && length(kubernetes_manifest.credentials) == 0 &&
      [for init in kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].init_container : init.name] == ["state-ownership"] &&
      !contains(keys(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].metadata[0].annotations), "day2.dev/credentials-sha256")
    )
    error_message = "An app without provider credentials must render exactly as before."
  }
}

run "refuses_a_floating_secret_version" {
  command = plan
  variables {
    provider_credentials = [{
      credential_ref = { id = "forge-token", revision = 1 }
      secret_version = "projects/example-tools/secrets/forge-token/versions/latest"
      fingerprint    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    }]
  }
  expect_failures = [var.provider_credentials]
}

run "refuses_a_credential_no_connection_declares" {
  command = plan
  variables {
    resource_catalog = {
      version     = 1
      connections = {}
      resources   = {}
      policies    = {}
    }
    credential_operator = "operator@example.com"
    provider_credentials = [{
      credential_ref = { id = "stray", revision = 1 }
      secret_version = "projects/example-tools/secrets/stray/versions/1"
      fingerprint    = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    }]
  }
  expect_failures = [kubernetes_config_map_v1.credentials]
}

run "renders_journal_trace_retention_only_when_set" {
  command = plan
  variables {
    journal_trace_hours = 2
  }
  assert {
    condition     = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.journal == { trace_hours = 2 }
    error_message = "journal_trace_hours must render as the app's journal policy."
  }
}

run "omits_journal_policy_by_default" {
  command = plan
  assert {
    condition     = !can(jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.journal)
    error_message = "Without journal_trace_hours the app keeps day2's default retention."
  }
}

run "renders_request_timing_only_when_set" {
  command = plan
  variables {
    request_timing = false
  }
  assert {
    condition     = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.request_timing == false
    error_message = "request_timing must render as the app's request timing choice."
  }
}

run "omits_request_timing_by_default" {
  command = plan
  assert {
    condition     = !can(jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.request_timing)
    error_message = "Without request_timing the app keeps day2's edge default."
  }
}

run "refuses_fractional_trace_retention" {
  command = plan
  variables {
    journal_trace_hours = 1.5
  }
  expect_failures = [var.journal_trace_hours]
}

run "renders_freetool_app_resource_scope" {
  command = plan
  variables {
    resource_catalog = {
      version = 1
      connections = {
        freetool_executor = {
          revision = 1
          provider = "freetool_executor"
          live = {
            provider       = "freetool_executor"
            endpoint       = "http://127.0.0.1:43210"
            credential_ref = { id = "freetool_transport_key", revision = 1 }
          }
        }
      }
      resources = {
        freetool_resource = {
          revision   = 1
          connection = { id = "freetool_executor", revision = 1 }
          target = {
            kind                = "freetool_executor"
            service_id          = "freetool_executor"
            scope               = { kind = "any_app_resource" }
            credential_managers = ["operator@example.com"]
          }
        }
      }
      policies = {}
      budgets  = {}
    }
  }
  assert {
    condition = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).resources.resources.freetool_resource.target == {
      kind                = "freetool_executor"
      service_id          = "freetool_executor"
      scope               = { kind = "any_app_resource" }
      credential_managers = ["operator@example.com"]
    }
    error_message = "day2-app must render the explicit any_app_resource Freetool scope without rewriting it."
  }
}

run "cli_bootstrap_registration_comes_from_the_edge_contract" {
  command = plan
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = {
      data = {
        APP_DOMAIN                   = "example.test.example.com"
        IAP_JWT_AUDIENCE             = "/projects/123456789012/global/backendServices/987654321"
        PVC_NAME                     = "data"
        SERVICE_NAME                 = "app"
        REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
        REQUIRED_SERVICE_LABEL_VALUE = "app"
        CLI_DESKTOP_CLIENT           = "{\"client_id\":\"123-desktop.apps.googleusercontent.com\",\"client_secret\":\"synthetic-desktop-registration-value\"}"
      }
    }
  }
  assert {
    condition = jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).identity == {
      scheme             = "google_iap"
      hosted_domain      = "example.com"
      cli_desktop_client = { client_id = "123-desktop.apps.googleusercontent.com", client_secret = "synthetic-desktop-registration-value" }
    }
    error_message = "The runtime must publish the edge-selected registration with the existing instance identity, without a second client selection."
  }
}

run "cli_bootstrap_refuses_a_malformed_contract_registration" {
  command = plan
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = {
      data = {
        APP_DOMAIN                   = "example.test.example.com"
        IAP_JWT_AUDIENCE             = "/projects/123456789012/global/backendServices/987654321"
        PVC_NAME                     = "data"
        SERVICE_NAME                 = "app"
        REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
        REQUIRED_SERVICE_LABEL_VALUE = "app"
        CLI_DESKTOP_CLIENT           = "{\"client_id\":\"https://evil.example/client\",\"client_secret\":\"synthetic-desktop-registration-value\"}"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "cli_bootstrap_refuses_partial_registration" {
  command = plan
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = {
      data = {
        APP_DOMAIN                   = "example.test.example.com"
        IAP_JWT_AUDIENCE             = "/projects/123456789012/global/backendServices/987654321"
        PVC_NAME                     = "data"
        SERVICE_NAME                 = "app"
        REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
        REQUIRED_SERVICE_LABEL_VALUE = "app"
        CLI_DESKTOP_CLIENT           = "{\"client_id\":\"123-desktop.apps.googleusercontent.com\"}"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "cli_bootstrap_refuses_unparseable_registration" {
  command = plan
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = {
      data = {
        APP_DOMAIN                   = "example.test.example.com"
        IAP_JWT_AUDIENCE             = "/projects/123456789012/global/backendServices/987654321"
        PVC_NAME                     = "data"
        SERVICE_NAME                 = "app"
        REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
        REQUIRED_SERVICE_LABEL_VALUE = "app"
        CLI_DESKTOP_CLIENT           = "invalid JSON"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "cli_bootstrap_refuses_numeric_registration_values" {
  command = plan
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = {
      data = {
        APP_DOMAIN                   = "example.test.example.com"
        IAP_JWT_AUDIENCE             = "/projects/123456789012/global/backendServices/987654321"
        PVC_NAME                     = "data"
        SERVICE_NAME                 = "app"
        REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
        REQUIRED_SERVICE_LABEL_VALUE = "app"
        CLI_DESKTOP_CLIENT           = "{\"client_id\":\"123-desktop.apps.googleusercontent.com\",\"client_secret\":1234567890123456}"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "cli_bootstrap_refuses_unselected_registration_fields" {
  command = plan
  override_data {
    target = data.kubernetes_config_map_v1.platform_contract
    values = {
      data = {
        APP_DOMAIN                   = "example.test.example.com"
        IAP_JWT_AUDIENCE             = "/projects/123456789012/global/backendServices/987654321"
        PVC_NAME                     = "data"
        SERVICE_NAME                 = "app"
        REQUIRED_SERVICE_LABEL_KEY   = "platform.example.com/service"
        REQUIRED_SERVICE_LABEL_VALUE = "app"
        CLI_DESKTOP_CLIENT           = "{\"client_id\":\"123-desktop.apps.googleusercontent.com\",\"client_secret\":\"synthetic-desktop-registration-value\",\"refresh_token\":\"synthetic-user-token\"}"
      }
    }
  }
  expect_failures = [kubernetes_config_map_v1.instance]
}

run "rolling_sqlite_keeps_incumbent_and_requires_same_node" {
  command = plan
  variables { rolling_deploys = true }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [] }
  }
  override_data {
    target = data.kubernetes_resources.exclusive_workload
    values = { objects = [] }
  }
  assert {
    condition = (
      length(kubernetes_stateful_set_v1.day2) == 0 &&
      kubernetes_deployment_v1.rolling[0].spec[0].replicas == "1" &&
      kubernetes_deployment_v1.rolling[0].spec[0].strategy[0].rolling_update[0].max_surge == "1" &&
      kubernetes_deployment_v1.rolling[0].spec[0].strategy[0].rolling_update[0].max_unavailable == "0" &&
      kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].affinity[0].pod_affinity[0].required_during_scheduling_ignored_during_execution[0].topology_key == "kubernetes.io/hostname" &&
      kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].affinity[0].pod_affinity[0].required_during_scheduling_ignored_during_execution[0].label_selector[0].match_labels["day2.dev/state-claim"] == "data" &&
      jsondecode(kubernetes_config_map_v1.instance.data["instance.json"]).apps.example_app.runtime.kind == "linux_sqlite_rwo_v1"
    )
    error_message = "A rolling app must retain one available replica and place its surge replica on the same PVC node."
  }
}

run "rolling_node_reservation_includes_the_backup" {
  command = plan
  variables {
    rolling_deploys        = true
    rollout_node_placement = { pool_name = "golinks-release", reservation = "golinks" }
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [] }
  }
  override_data {
    target = data.kubernetes_resources.exclusive_workload
    values = { objects = [] }
  }
  assert {
    condition = alltrue([
      for pod in [
        kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0],
        kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0],
      ] : pod.node_selector["cloud.google.com/gke-nodepool"] == "golinks-release" &&
      pod.node_selector["kubernetes.io/arch"] == "amd64" &&
      one(pod.toleration).key == "day2.dev/rollout" &&
      one(pod.toleration).operator == "Equal" &&
      one(pod.toleration).value == "golinks" &&
      one(pod.toleration).effect == "NoSchedule" &&
      one([for volume in pod.volume : volume if volume.name == "state"]).persistent_volume_claim[0].claim_name == "data"
    ])
    error_message = "The rolling workload and scheduled backup must select the same reserved pool and use the existing claim."
  }
}

run "current_statefulset_can_select_its_rollout_reservation" {
  command = plan
  variables {
    rollout_node_placement = { pool_name = "golinks-release", reservation = "golinks" }
  }
  assert {
    condition = (
      kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].node_selector["cloud.google.com/gke-nodepool"] == "golinks-release" &&
      one(kubernetes_stateful_set_v1.day2[0].spec[0].template[0].spec[0].toleration).value == "golinks"
    )
    error_message = "The current StatefulSet can use the reserved pool before the reviewed controller handoff."
  }
}

run "rollout_reservation_refuses_conflicting_node_pool" {
  command = plan
  variables {
    rollout_node_placement = { pool_name = "golinks-release", reservation = "golinks" }
    node_selector          = { "cloud.google.com/gke-nodepool" = "other-pool" }
  }
  expect_failures = [terraform_data.rolling_admission]
}

run "rolling_refuses_implicit_statefulset_replacement" {
  command = plan
  variables { rolling_deploys = true }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [] }
  }
  override_data {
    target = data.kubernetes_resources.exclusive_workload
    values = { objects = [{ metadata = { name = "day2-example-app" } }] }
  }
  expect_failures = [terraform_data.rolling_admission]
}

run "rolling_handoff_keeps_backups_with_the_released_workload" {
  command = plan
  variables {
    rolling_deploys = true
    release_managed = true
    image           = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    artifact_id     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    selected_rolling_release = {
      controller_uid  = "deployment-uid"
      pvc_uid         = "claim-uid"
      request_id      = "release-two"
      request_digest  = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
      instance_digest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
    }
  }
  override_data {
    target = data.kubernetes_resources.exclusive_workload
    values = { objects = [] }
  }
  override_data {
    target = data.kubernetes_resource.selected_rolling_claim
    values = { object = { metadata = { uid = "claim-uid" }, status = { phase = "Bound" } } }
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", uid = "deployment-uid", generation = 2, annotations = { "day2.dev/rollout" = "release-two" } }
      status   = { observedGeneration = 2, replicas = 1, updatedReplicas = 1, availableReplicas = 1 }
      spec = { replicas = 1, template = {
        metadata = {
          labels = { "day2.dev/rollout" = "release-two" }
          annotations = {
            "day2.dev/installation"    = "exampleco", "day2.dev/environment" = "production", "day2.dev/app" = "example_app"
            "day2.dev/artifact"        = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            "day2.dev/instance-sha256" = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
          }
        }
        spec = {
          containers = [{ name = "day2", image = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", env = [{ name = "DAY2_EXPECTED_ARTIFACT", value = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }] }]
          volumes = [
            { name = "instance", configMap = { name = "day2-rollout-56404488263ac013-instance" } },
            { name = "state", persistentVolumeClaim = { claimName = "data" } },
          ]
        }
      } }
    }] }
  }
  assert {
    condition = (
      kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].container[0].image == "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].image == kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].container[0].image &&
      one([for volume in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : volume.config_map[0].name if volume.name == "instance"]) == "day2-rollout-${substr(sha256("release-two"), 0, 16)}-instance"
    )
    error_message = "A rolling release must keep its image and provide that image and instance to scheduled backups."
  }
}

run "runtime_handoff_keeps_adopted_startup_selection_and_backups" {
  command = plan
  variables {
    rolling_deploys = true
    release_managed = true
  }
  override_data {
    target = data.kubernetes_resources.exclusive_workload
    values = { objects = [] }
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = { "day2.dev/rollout" = "runtime-release" } }
      spec = { replicas = 1, template = {
        metadata = {
          labels = { "day2.dev/runtime-pair" = "ef69b01dfcf72692" }
          annotations = {
            "day2.dev/installation"    = "exampleco", "day2.dev/environment" = "production", "day2.dev/app" = "example_app"
            "day2.dev/artifact"        = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            "day2.dev/instance-sha256" = "released-instance"
          }
        }
        spec = {
          containers = [{
            name  = "day2"
            image = "registry.example.com/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            args  = ["/srv/day2/instance.json", "example_app", "--runtime-candidate", "/run/day2-pair/candidate.json", "/tmp/day2-runtime-pair"]
            env   = [{ name = "DAY2_EXPECTED_ARTIFACT", value = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }]
            volumeMounts = [
              for file in ["candidate.json", "source.json"] : { name = "runtime-pair", mountPath = "/run/day2-pair/${file}", subPath = file, readOnly = true }
            ]
          }]
          affinity = { nodeAffinity = { requiredDuringSchedulingIgnoredDuringExecution = { nodeSelectorTerms = [{
            matchFields = [{ key = "metadata.name", operator = "In", values = ["node-a"] }]
          }] } } }
          volumes = [
            for name in ["instance", "runtime-pair"] : { name = name, configMap = { name = "day2-pair-ef69b01dfcf72692-selection" } }
          ]
        }
      } }
    }] }
  }
  assert {
    condition = (
      kubernetes_deployment_v1.rolling[0].spec[0].template[0].metadata[0].labels["day2.dev/runtime-pair"] == substr(sha256("runtime-release"), 0, 16) &&
      kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].container[0].args[2] == "--runtime-candidate" &&
      length(kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].init_container) == 0 &&
      toset([for m in kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].container[0].volume_mount : m.sub_path if m.name == "runtime-pair" && m.read_only]) == toset(["candidate.json", "source.json"]) &&
      one(one(kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].affinity[0].node_affinity[0].required_during_scheduling_ignored_during_execution[0].node_selector_term).match_fields).values == toset(["node-a"])
    )
    error_message = "Infrastructure must preserve the adopted runtime's entrypoint, mounted selection and same-node placement."
  }
  assert {
    condition = (
      one([for v in kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].volume : v.config_map[0].name if v.name == "runtime-pair"]) ==
      one([for v in kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].volume : v.config_map[0].name if v.name == "instance"]) &&
      kubernetes_cron_job_v1.backup.spec[0].job_template[0].spec[0].template[0].spec[0].container[0].image ==
      kubernetes_deployment_v1.rolling[0].spec[0].template[0].spec[0].container[0].image
    )
    error_message = "Scheduled backups must use the adopted runtime image and instance."
  }
}

run "active_runtime_handoff_refuses_infrastructure_reconciliation" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { annotations = { "day2.dev/runtime-pair" = "active-runtime-request" } }
      spec     = { template = { spec = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] } } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

run "rolling_refuses_unadmitted_direct_image_change" {
  command = plan
  variables { rolling_deploys = true }
  override_data {
    target = data.kubernetes_resources.exclusive_workload
    values = { objects = [] }
  }
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{ spec = { template = { spec = { containers = [{ name = "day2", image = "registry.example/app@sha256:1111111111111111111111111111111111111111111111111111111111111111" }] } } } }] }
  }
  expect_failures = [terraform_data.rolling_admission]
}

run "active_activation_prepared_refuses_infrastructure_reconciliation" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activation" = "{\"format\":1,\"phase\":\"prepared\"}"
      } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {} }
        spec     = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

run "active_activation_stopped_refuses_infrastructure_reconciliation" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activation" = "{\"format\":1,\"phase\":\"stopped\"}"
      } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {} }
        spec     = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

run "active_activation_fenced_refuses_infrastructure_reconciliation" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activation" = "{\"format\":1,\"phase\":\"fenced\"}"
      } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {} }
        spec     = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

run "active_activation_recovering_refuses_infrastructure_reconciliation" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activation" = "{\"format\":1,\"phase\":\"recovering\"}"
      } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {} }
        spec     = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

run "active_activation_unknown_refuses_infrastructure_reconciliation" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activation" = "{\"format\":1,\"phase\":\"unknown\"}"
      } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {} }
        spec     = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}

run "completed_activation_restored_retains_its_checkpoint" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activation" = "{\"format\":1,\"phase\":\"restored\"}"
      } }
      spec = { replicas = 1, template = {
        metadata = { annotations = {} }
        spec     = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  assert {
    condition     = jsondecode(kubernetes_stateful_set_v1.day2[0].metadata[0].annotations["day2.dev/activation"]).phase == "restored"
    error_message = "Infrastructure retains the closed checkpoint instead of stripping recovery evidence."
  }
}

run "completed_activation_activated_retains_its_checkpoint" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = {
        "day2.dev/activation" = "{\"format\":1,\"phase\":\"activated\"}"
      } }
      spec = { replicas = 1, template = {
        metadata = { annotations = {} }
        spec     = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  assert {
    condition     = jsondecode(kubernetes_stateful_set_v1.day2[0].metadata[0].annotations["day2.dev/activation"]).phase == "activated"
    error_message = "Infrastructure retains the closed checkpoint instead of stripping recovery evidence."
  }
}

run "malformed_activation_checkpoint_refuses_infrastructure_reconciliation" {
  command = plan
  override_data {
    target = data.kubernetes_resources.workload
    values = { objects = [{
      metadata = { name = "day2-example-app", namespace = "app-example", annotations = { "day2.dev/activation" = "not-json" } }
      spec = { replicas = 0, template = {
        metadata = { annotations = {} }
        spec     = { containers = [{ name = "day2", image = "registry.example.com/day2/example@sha256:0000000000000000000000000000000000000000000000000000000000000000" }] }
      } }
    }] }
  }
  expect_failures = [terraform_data.release_admission]
}
