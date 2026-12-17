# Workload consuming the public app-edge stack contract.

data "kubernetes_config_map_v1" "platform_contract" {
  metadata {
    name      = var.platform_contract_config_map
    namespace = var.namespace
  }
}

data "kubernetes_config_map_v1" "security_shell_contract" {
  count = var.security_shell_contract == null ? 0 : 1
  metadata {
    name      = var.security_shell_contract.name
    namespace = var.security_shell_contract.namespace
  }
}

locals {
  contract = data.kubernetes_config_map_v1.platform_contract.data

  shell_contract        = var.security_shell_contract == null ? {} : data.kubernetes_config_map_v1.security_shell_contract[0].data
  shell_origin          = trimspace(lookup(local.shell_contract, "SECURITY_SHELL_ORIGIN", ""))
  shell_audience        = trimspace(lookup(local.shell_contract, "IAP_JWT_AUDIENCE", ""))
  shell_service_account = trimspace(lookup(local.shell_contract, "OAUTH_SHELL_SERVICE_ACCOUNT", ""))

  contract_iap_audience      = trimspace(lookup(local.contract, "IAP_JWT_AUDIENCE", ""))
  iap_audience               = var.iap_audience_override != "" ? var.iap_audience_override : local.contract_iap_audience
  contract_app_domain        = trimspace(lookup(local.contract, "APP_DOMAIN", ""))
  cli_desktop_client_present = contains(keys(local.contract), "CLI_DESKTOP_CLIENT")
  cli_desktop_client         = try(jsondecode(lookup(local.contract, "CLI_DESKTOP_CLIENT", "null")), null)
  pvc_name                   = lookup(local.contract, "PVC_NAME", "data")
  service_name               = lookup(local.contract, "SERVICE_NAME", "app")
  # The label the platform's Service selects. Required from the contract; the
  # fallback only keeps the plan renderable until the precondition reports it.
  contract_label_key   = trimspace(lookup(local.contract, "REQUIRED_SERVICE_LABEL_KEY", ""))
  contract_label_value = trimspace(lookup(local.contract, "REQUIRED_SERVICE_LABEL_VALUE", ""))
  required_label_key   = local.contract_label_key != "" ? local.contract_label_key : "day2.dev/app"
  required_label_value = local.contract_label_value != "" ? local.contract_label_value : var.app_id
  # Published by platforms whose telemetry agent resolves services by pod label.
  contract_pod_labels = (
    trimspace(lookup(local.contract, "O11Y_SERVICE_LABEL_KEY", "")) != "" && trimspace(lookup(local.contract, "O11Y_SERVICE_LABEL_VALUE", "")) != ""
    ? { (trimspace(local.contract["O11Y_SERVICE_LABEL_KEY"])) = trimspace(local.contract["O11Y_SERVICE_LABEL_VALUE"]) }
    : {}
  )

  workload_name = var.workload_name != "" ? var.workload_name : "day2-${replace(var.app_id, "_", "-")}"

  root_dir      = "/srv/day2"
  instance_path = "${local.root_dir}/instance.json"
  state_dir     = "${local.root_dir}/.state"

  rendered_authority = merge(
    { admins = sort(distinct(var.admins)) },
    length(var.org_admins) == 0 ? {} : { org_admins = sort(distinct(var.org_admins)) },
    length(var.service_queries) == 0 ? {} : { service_queries = var.service_queries },
  )

  # Shape: platform/crates/day2/src/artifact.rs (Instance, AppBinding, Edge,
  # IdentityProvider) and day2-capabilities/src/runtime.rs (RuntimeProfile).
  # Every struct denies unknown fields; do not add keys here.
  base_instance = merge({
    installation = var.installation
    environment  = var.environment
    identity = merge({
      scheme        = "google_iap"
      hosted_domain = var.hosted_domain
    }, local.cli_desktop_client == null ? {} : { cli_desktop_client = local.cli_desktop_client })
    apps = {
      (var.app_id) = merge({
        artifact = "artifacts/${var.artifact_id}"
        # The rendered authority derives membership from the artifact.
        readers            = []
        writers            = []
        rendered_authority = local.rendered_authority
        runtime = {
          kind = var.rolling_deploys ? "linux_sqlite_rwo_v1" : "linux_sqlite_single_v1"
          resources = {
            memory_mib    = var.runtime_resources.memory_mib
            cpu_millis    = var.runtime_resources.cpu_millis
            process_limit = var.runtime_resources.process_limit
            # Kubernetes bounds processes per pod (kubelet podPidsLimit), in a
            # cgroup the container cannot see; its own pids.max reads "max".
            # This declares that the pod holds the bound (checked below
            # against pod_pids_limit).
            process_limit_enforced_by = "pod"
            http_concurrency          = var.runtime_resources.http_concurrency
            shutdown_seconds          = var.runtime_resources.shutdown_seconds
          }
        }
        edge = {
          origin       = var.edge_origin
          iap_audience = local.iap_audience
        }
        },
        var.security_requirements == null ? {} : { security = var.security_requirements },
        length(var.resource_policies) == 0 ? {} : { resource_policies = var.resource_policies },
        length(var.schedules) == 0 ? {} : { schedules = var.schedules },
        length(var.ingress) == 0 ? {} : { ingress = var.ingress },
        local.managed_secret_binding,
        var.request_timing == null ? {} : { request_timing = var.request_timing },
      var.journal_trace_hours == null ? {} : { journal = { trace_hours = var.journal_trace_hours } })
    }
    }, var.resource_catalog == null ? {} : { resources = var.resource_catalog }, var.security_shell_contract == null ? {} : {
    security_shell = {
      origin       = local.shell_origin
      iap_audience = local.shell_audience
    }
    oauth_shell_transport = { service_account = local.shell_service_account }
  })
  instance = merge(local.base_instance, local.oauth_metadata, {
    apps = {
      (var.app_id) = merge(local.base_instance.apps[var.app_id], var.oauth_instance_json == null ? {} : { oauth_connections = local.oauth_connections })
    }
  })
  instance_json = jsonencode(local.instance)

  selector_labels = {
    (local.required_label_key) = local.required_label_value
    "app.kubernetes.io/name"   = local.workload_name
  }
  pod_labels = merge(var.extra_pod_labels, local.contract_pod_labels, local.selector_labels, {
    "app.kubernetes.io/managed-by" = "opentofu"
    "app.kubernetes.io/part-of"    = "day2"
    "day2.dev/state-claim"         = local.pvc_name
  })

  # Limits equal the runtime profile. day2-serve reads its private cgroup and
  # requires memory.max <= memory_mib MiB and cpu.max quota/period <= cpu_millis.
  # With the default 100ms CFS period, "<cpu_millis>m" yields exactly
  # "<cpu_millis*100> 100000". Requests equal limits (Guaranteed QoS).
  container_limits = {
    cpu               = "${var.runtime_resources.cpu_millis}m"
    memory            = "${var.runtime_resources.memory_mib}Mi"
    ephemeral-storage = "256Mi"
  }

  loopback_config_path = "/run/day2/private-config.json"
  loopback_config_dir  = "/run/day2/loopback-service-configs"
  loopback_source_dir  = "/run/day2/loopback-config-sources"
}

resource "kubernetes_config_map_v1" "instance" {
  depends_on = [terraform_data.oauth_admission, terraform_data.native_admission, terraform_data.managed_secret_admission]
  metadata {
    name      = "${local.workload_name}-instance"
    namespace = var.namespace
    labels = {
      "app.kubernetes.io/name"       = local.workload_name
      "app.kubernetes.io/managed-by" = "opentofu"
    }
  }

  data = {
    "instance.json" = local.instance_json
  }

  lifecycle {
    precondition {
      condition = !local.cli_desktop_client_present ? true : try(
        toset(keys(local.cli_desktop_client)) == toset(["client_id", "client_secret"]) &&
        local.cli_desktop_client.client_id == tostring(local.cli_desktop_client.client_id) &&
        local.cli_desktop_client.client_secret == tostring(local.cli_desktop_client.client_secret) &&
        can(regex("^[A-Za-z0-9-]{1,200}\\.apps\\.googleusercontent\\.com$", local.cli_desktop_client.client_id)) &&
        can(regex("^[A-Za-z0-9_-]{16,256}$", local.cli_desktop_client.client_secret)), false
      )
      error_message = "The platform contract's CLI_DESKTOP_CLIENT must be a complete bounded Google Desktop registration with exactly client_id and client_secret."
    }
    precondition {
      condition = var.security_shell_contract == null ? true : (
        lookup(local.shell_contract, "EDGE_ROLE", "") == "security_shell" &&
        can(regex("^[a-z0-9_-]+@[a-z][a-z0-9-]{4,28}[a-z0-9]\\.iam\\.gserviceaccount\\.com$", local.shell_service_account)) &&
        can(regex("^https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", local.shell_origin)) &&
        can(regex("^/projects/[0-9]{1,24}/global/backendServices/[0-9]{1,24}$", local.shell_audience)) &&
        local.shell_origin != var.edge_origin && local.shell_audience != local.iap_audience &&
        lookup(local.shell_contract, "REAUTH_CALLBACK_URL", "") == "${local.shell_origin}/_day2/reauth/callback"
      )
      error_message = "The selected security shell contract must publish a dedicated HTTPS origin, resolved IAP audience and derived reauthentication callback; an app edge or bootstrap contract cannot be used."
    }

    precondition {
      condition     = can(regex("^/projects/[0-9]{1,24}/global/backendServices/[0-9]{1,24}$", local.iap_audience))
      error_message = "IAP_JWT_AUDIENCE in ${var.namespace}/${var.platform_contract_config_map} is missing or malformed. Apply the platform's app stack first (it resolves the IAP backend service after the Ingress exists)."
    }

    precondition {
      condition     = local.contract_label_key != "" && local.contract_label_value != ""
      error_message = "The platform contract must publish REQUIRED_SERVICE_LABEL_KEY and REQUIRED_SERVICE_LABEL_VALUE: the pod label its Service selects."
    }

    precondition {
      condition     = local.contract_app_domain != "" && "https://${local.contract_app_domain}" == var.edge_origin
      error_message = "edge_origin (${var.edge_origin}) must equal https:// plus the platform contract's APP_DOMAIN (${local.contract_app_domain}). Day2 refuses requests whose Host differs from the edge origin."
    }

    precondition {
      condition     = alltrue([for actor in var.admins : endswith(actor, ".gserviceaccount.com") || endswith(actor, "@${var.hosted_domain}")])
      error_message = "Every person in admins must be at the hosted domain (${var.hosted_domain}): the rendered membership admits only that domain, so anyone else could never run an Owners operation."
    }

    precondition {
      condition     = var.pod_pids_limit <= var.runtime_resources.process_limit
      error_message = "pod_pids_limit (${var.pod_pids_limit}) must not exceed runtime_resources.process_limit (${var.runtime_resources.process_limit}). The instance declares process_limit_enforced_by = \"pod\", so the node pool's podPidsLimit is the only process bound; it must be at least as tight as the admitted profile."
    }

    precondition {
      condition     = var.runtime_resources.cpu_millis <= var.container_max.cpu_millis && var.runtime_resources.memory_mib <= var.container_max.memory_mib
      error_message = "runtime_resources exceed the namespace LimitRange maximum (container_max); raise the platform's per-app guardrail override first."
    }

    precondition {
      condition     = length(local.instance_json) <= 1048576
      error_message = "day2 refuses instance files larger than 1 MiB."
    }

    precondition {
      condition     = length(local.loopback_services) == 0 || var.native_enrollment_placement == null
      error_message = "loopback services are unavailable in native enrollment mode, whose storage owner and backup path are separate."
    }
  }
}

resource "kubernetes_stateful_set_v1" "day2" {
  count      = var.rolling_deploys ? 0 : 1
  depends_on = [terraform_data.release_admission]
  metadata {
    name        = local.workload_name
    namespace   = var.namespace
    labels      = local.pod_labels
    annotations = merge(local.app_call_annotations, var.release_managed ? { "day2.dev/artifact" = local.release_artifact } : {}, local.release_annotations)
  }

  spec {
    # day2's runtime profile fixes replicas at 1, and day2-serve holds an
    # exclusive lock on .state/<app>.serve.lock. A StatefulSet never starts a
    # replacement pod while the old one may still be running. A pending
    # maintenance activation holds a release-managed app stopped (release.tf).
    replicas              = local.replicas
    service_name          = local.service_name
    pod_management_policy = "OrderedReady"

    selector {
      match_labels = local.selector_labels
    }

    update_strategy {
      type = "RollingUpdate"
    }

    template {
      metadata {
        labels = local.pod_labels
        annotations = merge({
          "day2.dev/installation" = var.installation
          "day2.dev/environment"  = var.environment
          "day2.dev/app"          = var.app_id
          "day2.dev/artifact"     = "sha256:${var.artifact_id}"
          # subPath mounts do not follow ConfigMap updates; roll the pod instead.
          "day2.dev/instance-sha256" = sha256(local.instance_json)
          }, local.has_credentials ? {
          "day2.dev/credentials-sha256" = sha256(local.provisioning_plan_json)
          } : {}, length(local.loopback_services) == 0 ? {} : {
          "day2.dev/loopback-services-sha256" = sha256(jsonencode(var.loopback_services))
        }, var.app_calls == null ? {} : { "day2.dev/app-calls-sha256" = sha256(jsonencode(local.app_call_config)) }, local.release_template_annotations)
      }

      spec {
        # Ordinary App mode needs no Kubernetes API token. Native epoch reads
        # project only their explicit API/subject tokens below; automount stays off.
        service_account_name             = var.service_account_name
        automount_service_account_token  = false
        enable_service_links             = false
        termination_grace_period_seconds = var.runtime_resources.shutdown_seconds + 15

        host_pid      = var.native_enrollment_placement != null
        host_network  = false
        host_ipc      = false
        node_selector = local.app_node_selector

        dynamic "toleration" {
          for_each = local.app_tolerations
          content {
            key      = toleration.value.key
            operator = "Equal"
            value    = toleration.value.value
            effect   = "NoSchedule"
          }
        }

        # No fsGroup on purpose: kubelet's fsGroup handling would re-add group
        # rwx and setgid to the state directory day2 keeps at 0700.
        security_context {
          run_as_non_root = true
          run_as_user     = 10001
          run_as_group    = 10001

          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        dynamic "init_container" {
          # Native storage already has its actual Controller-owned metadata.
          # No startup chown may change that original mount/root observation.
          for_each = var.state_ownership_init_enabled && !local.native_enabled ? [true] : []

          content {
            name              = "state-ownership"
            image             = var.state_ownership_image
            image_pull_policy = "IfNotPresent"
            # The app image is distroless and has no shell, so this runs in a
            # separate pinned image that carries busybox. Only chown: CAP_CHOWN
            # permits it whoever owns the directory, so it is idempotent on
            # every later start. day2 chmods .state to 0700 itself as its
            # owner. (A chmod here would need CAP_FOWNER once the directory is
            # 10001's, and failed every start after the first.)
            command = ["/busybox/chown", "10001:10001", local.state_dir]

            security_context {
              run_as_non_root            = false
              run_as_user                = 0
              run_as_group               = 0
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              privileged                 = false

              capabilities {
                drop = ["ALL"]
                add  = ["CHOWN"]
              }

              seccomp_profile {
                type = "RuntimeDefault"
              }
            }

            resources {
              requests = {
                cpu               = "50m"
                memory            = "32Mi"
                ephemeral-storage = "16Mi"
              }
              limits = {
                cpu               = "100m"
                memory            = "32Mi"
                ephemeral-storage = "16Mi"
              }
            }

            volume_mount {
              name       = "state"
              mount_path = local.state_dir
            }
          }
        }

        dynamic "init_container" {
          for_each = var.managed_secrets == null ? [] : [true]
          content {
            name    = "managed-secret-token"
            image   = var.state_ownership_image
            command = ["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0600", "${local.managed_secret_source}/access-token", "${local.managed_secret_dir}/access-token"]
            security_context {
              run_as_non_root            = false
              run_as_user                = 0
              run_as_group               = 0
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              privileged                 = false
              capabilities {
                drop = ["ALL"]
                add  = ["CHOWN", "FOWNER"]
              }
              seccomp_profile { type = "RuntimeDefault" }
            }
            resources {
              requests = { cpu = "50m", memory = "32Mi", ephemeral-storage = "16Mi" }
              limits   = { cpu = "100m", memory = "32Mi", ephemeral-storage = "16Mi" }
            }
            volume_mount {
              name       = "managed-secret-source"
              mount_path = local.managed_secret_source
              read_only  = true
            }
            volume_mount {
              name       = "managed-secret-token"
              mount_path = local.managed_secret_dir
            }
          }
        }

        # See credentials.tf. BusyBox install sets the owner before the mode,
        # so changing the mode of the now-10001-owned file needs CAP_FOWNER.
        dynamic "init_container" {
          for_each = var.app_calls == null ? [] : [true]
          content {
            name    = "app-call-key-files"
            image   = var.state_ownership_image
            command = ["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0400", "-t", "${local.app_call_dir}/keys", "${local.app_call_dir}/sources/issuer", "${local.app_call_dir}/sources/workload"]
            security_context {
              run_as_non_root            = false
              run_as_user                = 0
              run_as_group               = 0
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              capabilities {
                drop = ["ALL"]
                add  = ["CHOWN", "FOWNER"]
              }
              seccomp_profile { type = "RuntimeDefault" }
            }
            resources {
              requests = { cpu = "50m", memory = "32Mi", ephemeral-storage = "16Mi" }
              limits   = { cpu = "100m", memory = "32Mi", ephemeral-storage = "16Mi" }
            }
            volume_mount {
              name       = "app-call-key-sources"
              mount_path = "${local.app_call_dir}/sources"
              read_only  = true
            }
            volume_mount {
              name       = "app-call-keys"
              mount_path = "${local.app_call_dir}/keys"
            }
          }
        }

        dynamic "init_container" {
          for_each = local.has_credentials ? [true] : []

          content {
            name              = "credential-files"
            image             = var.state_ownership_image
            image_pull_policy = "IfNotPresent"
            # A release-managed workload keeps the released files (release.tf).
            command = var.release_managed ? local.release_credential_files : concat(
              ["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0400", "-t", local.credential_dir],
              [for credential in local.credentials : "${local.credential_source_dir}/${credential.key}"],
            )

            security_context {
              run_as_non_root            = false
              run_as_user                = 0
              run_as_group               = 0
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              privileged                 = false

              capabilities {
                drop = ["ALL"]
                add  = ["CHOWN", "FOWNER"]
              }

              seccomp_profile {
                type = "RuntimeDefault"
              }
            }

            resources {
              requests = {
                cpu               = "50m"
                memory            = "32Mi"
                ephemeral-storage = "16Mi"
              }
              limits = {
                cpu               = "100m"
                memory            = "32Mi"
                ephemeral-storage = "16Mi"
              }
            }

            volume_mount {
              name       = "credential-sources"
              mount_path = local.credential_source_dir
              read_only  = true
            }

            volume_mount {
              name       = "credentials"
              mount_path = local.credential_dir
            }
          }
        }

        dynamic "init_container" {
          for_each = length(local.loopback_services) == 0 ? [] : [true]

          content {
            name              = "loopback-service-config-files"
            image             = var.state_ownership_image
            image_pull_policy = "IfNotPresent"
            command = concat(
              ["/busybox/install", "-o", "10001", "-g", "10001", "-m", "0600", "-t", local.loopback_config_dir],
              [for name in sort(keys(local.loopback_services)) : "${local.loopback_source_dir}/${name}.json"],
            )

            security_context {
              run_as_non_root            = false
              run_as_user                = 0
              run_as_group               = 0
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              privileged                 = false
              capabilities {
                drop = ["ALL"]
                add  = ["CHOWN", "FOWNER"]
              }
              seccomp_profile { type = "RuntimeDefault" }
            }

            resources {
              requests = { cpu = "50m", memory = "32Mi", ephemeral-storage = "16Mi" }
              limits   = { cpu = "100m", memory = "32Mi", ephemeral-storage = "16Mi" }
            }

            volume_mount {
              name       = "loopback-config-sources"
              mount_path = local.loopback_source_dir
              read_only  = true
            }
            volume_mount {
              name       = "loopback-service-configs"
              mount_path = local.loopback_config_dir
            }
          }
        }

        dynamic "init_container" {
          for_each = local.loopback_services

          content {
            name              = "loopback-state-${init_container.key}"
            image             = var.state_ownership_image
            image_pull_policy = "IfNotPresent"
            command           = ["/busybox/chown", "10001:10001", "/loopback-state"]

            security_context {
              run_as_non_root            = false
              run_as_user                = 0
              run_as_group               = 0
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              privileged                 = false
              capabilities {
                drop = ["ALL"]
                add  = ["CHOWN"]
              }
              seccomp_profile { type = "RuntimeDefault" }
            }

            resources {
              requests = { cpu = "50m", memory = "32Mi", ephemeral-storage = "16Mi" }
              limits   = { cpu = "100m", memory = "32Mi", ephemeral-storage = "16Mi" }
            }

            volume_mount {
              name       = "state"
              mount_path = "/loopback-state"
              sub_path   = init_container.value.state_subpath
            }
          }
        }

        dynamic "init_container" {
          for_each = local.has_credentials ? [true] : []

          content {
            name = "credential-registration"
            # The released artifact is baked into the released image only.
            image             = var.release_managed ? local.release_credential_image : var.image
            image_pull_policy = "IfNotPresent"
            command           = ["/usr/local/bin/day2-provision-credentials"]
            args              = local.credential_registration_args

            security_context {
              run_as_non_root            = true
              run_as_user                = 10001
              run_as_group               = 10001
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              privileged                 = false

              capabilities {
                drop = ["ALL"]
              }

              seccomp_profile {
                type = "RuntimeDefault"
              }
            }

            resources {
              requests = local.container_limits
              limits   = local.container_limits
            }

            # Every input is a regular file (subPath): provisioning refuses
            # symlinks, which a ConfigMap directory mount would present.
            volume_mount {
              name       = "credential-metadata"
              mount_path = local.operator_instance
              sub_path   = "operator-instance.json"
              read_only  = true
            }

            volume_mount {
              name       = "credential-metadata"
              mount_path = local.provisioning_plan
              sub_path   = "provisioning.json"
              read_only  = true
            }

            dynamic "volume_mount" {
              for_each = keys(local.provisioning_inputs)

              content {
                name       = "credential-metadata"
                mount_path = "${local.provisioning_dir}/${volume_mount.value}"
                sub_path   = volume_mount.value
                read_only  = true
              }
            }

            volume_mount {
              name       = "credentials"
              mount_path = local.credential_dir
              read_only  = true
            }

            volume_mount {
              name       = "state"
              mount_path = local.state_dir
            }

            volume_mount {
              name       = "tmp"
              mount_path = "/tmp"
            }
          }
        }

        container {
          name              = "day2"
          image             = local.release_image
          image_pull_policy = "IfNotPresent"
          dynamic "volume_mount" {
            for_each = var.native_enrollment_placement == null ? [] : [true]
            content {
              name       = "native-enrollment"
              mount_path = "/run/day2-native-enrollment"
              read_only  = true
            }
          }
          command = ["/usr/local/bin/day2-serve"]
          args    = concat([local.instance_path, var.app_id, "--edge"], var.app_calls == null ? [] : ["--app-calls", "${local.app_call_dir}/host.json"])
          env {
            name  = "DAY2_EXPECTED_ARTIFACT"
            value = local.release_artifact
          }
          dynamic "volume_mount" {
            for_each = var.app_calls == null ? {} : {
              host      = { name = "app-call-config", path = "${local.app_call_dir}/host.json", sub_path = "host.json" }
              selection = { name = "app-call-selection", path = "${local.app_call_dir}/selection", sub_path = null }
              keys      = { name = "app-call-keys", path = "${local.app_call_dir}/keys", sub_path = null }
            }
            content {
              name       = volume_mount.value.name
              mount_path = volume_mount.value.path
              sub_path   = volume_mount.value.sub_path
              read_only  = true
            }
          }

          port {
            name           = "http"
            container_port = 8080
            protocol       = "TCP"
          }

          security_context {
            run_as_non_root            = true
            run_as_user                = 10001
            run_as_group               = 10001
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            privileged                 = false

            capabilities {
              drop = ["ALL"]
            }

            seccomp_profile {
              type = "RuntimeDefault"
            }
          }

          resources {
            requests = local.container_limits
            limits   = local.container_limits
          }

          # The instance must be a regular file on a read-only mount (a
          # ConfigMap directory mount would be a symlink), hence subPath.
          volume_mount {
            name       = "instance"
            mount_path = local.instance_path
            sub_path   = "instance.json"
            read_only  = true
          }

          volume_mount {
            name       = "state"
            mount_path = local.state_dir
          }

          dynamic "volume_mount" {
            for_each = var.private_images_pvc == null ? [] : [var.private_images_pvc]
            content {
              name       = "private-images"
              mount_path = "${dirname(local.instance_path)}/private-images"
              read_only  = true
            }
          }

          dynamic "volume_mount" {
            for_each = var.managed_secrets == null ? [] : [true]
            content {
              name       = "managed-secret-token"
              mount_path = local.managed_secret_dir
              read_only  = true
            }
          }

          volume_mount {
            name       = "tmp"
            mount_path = "/tmp"
          }

          dynamic "volume_mount" {
            for_each = local.native_mounts
            content {
              name       = volume_mount.value.name
              mount_path = volume_mount.value.path
              sub_path   = volume_mount.value.sub_path
              read_only  = volume_mount.value.read_only
            }
          }

          # The registered mounts' paths; see credentials.tf.
          dynamic "volume_mount" {
            for_each = local.has_credentials ? [true] : []

            content {
              name       = "credentials"
              mount_path = local.credential_dir
              read_only  = true
            }
          }

          # /srv/day2/artifacts/<artifact_id> is baked into the image and read-only
          # through readOnlyRootFilesystem; no volume may be mounted under it.

          readiness_probe {
            http_get {
              path = "/health/ready"
              port = "http"
            }
            period_seconds    = 5
            timeout_seconds   = 2
            failure_threshold = 3
          }

          dynamic "liveness_probe" {
            for_each = local.native_enabled ? [] : [true]
            content {
              http_get {
                path = "/health/live"
                port = "http"
              }
              initial_delay_seconds = 10
              period_seconds        = 10
              timeout_seconds       = 2
              failure_threshold     = 6
            }
          }
        }

        dynamic "container" {
          for_each = local.loopback_services
          content {
            name              = container.key
            image             = container.value.image
            image_pull_policy = "IfNotPresent"
            args              = ["serve", local.loopback_config_path]

            port {
              name           = container.key
              container_port = container.value.port
              protocol       = "TCP"
            }

            security_context {
              run_as_non_root            = true
              run_as_user                = 10001
              run_as_group               = 10001
              allow_privilege_escalation = false
              read_only_root_filesystem  = true
              privileged                 = false
              capabilities {
                drop = ["ALL"]
              }
              seccomp_profile { type = "RuntimeDefault" }
            }

            resources {
              requests = {
                cpu               = "${container.value.resources.cpu_millis}m"
                memory            = "${container.value.resources.memory_mib}Mi"
                ephemeral-storage = "64Mi"
              }
              limits = {
                cpu               = "${container.value.resources.cpu_millis}m"
                memory            = "${container.value.resources.memory_mib}Mi"
                ephemeral-storage = "64Mi"
              }
            }

            volume_mount {
              name       = "loopback-service-configs"
              mount_path = local.loopback_config_path
              sub_path   = container.value.config_key
              read_only  = true
            }
            volume_mount {
              name       = "state"
              mount_path = "/var/lib/day2/loopback-state"
              sub_path   = container.value.state_subpath
            }

            liveness_probe {
              exec {
                command = concat(
                  container.value.health_check.command,
                  ["http://127.0.0.1:${container.value.port}${container.value.health_check.path}"],
                )
              }
              initial_delay_seconds = 10
              period_seconds        = 10
              timeout_seconds       = 2
              failure_threshold     = 3
            }
          }
        }

        volume {
          name = "instance"

          config_map {
            name         = local.release_instance
            default_mode = "0444"

            items {
              key  = "instance.json"
              path = "instance.json"
            }
          }
        }

        volume {
          name = "state"

          persistent_volume_claim {
            claim_name = local.pvc_name
          }
        }

        dynamic "volume" {
          for_each = var.private_images_pvc == null ? [] : [var.private_images_pvc]
          content {
            name = "private-images"
            persistent_volume_claim {
              claim_name = volume.value
              read_only  = true
            }
          }
        }

        dynamic "volume" {
          for_each = var.managed_secrets == null ? [] : [var.managed_secrets]
          content {
            name = "managed-secret-source"
            secret {
              secret_name  = volume.value.token_secret_name
              default_mode = "0400"
              optional     = false
              items {
                key  = "access-token"
                path = "access-token"
              }
            }
          }
        }

        dynamic "volume" {
          for_each = var.managed_secrets == null ? [] : [true]
          content {
            name = "managed-secret-token"
            empty_dir {
              medium     = "Memory"
              size_limit = "1Mi"
            }
          }
        }

        dynamic "volume" {
          for_each = local.native_enabled ? [true] : []
          content {
            name = "native-policy"
            config_map {
              name         = kubernetes_config_map_v1.native_policy[0].metadata[0].name
              default_mode = "0444"
            }
          }
        }
        dynamic "volume" {
          for_each = local.native_enabled ? [true] : []
          content {
            name = "native-api"
            projected {
              default_mode = "0444"
              sources {
                service_account_token {
                  path               = "token"
                  expiration_seconds = 3600
                }
              }
              sources {
                config_map {
                  name = "kube-root-ca.crt"
                  items {
                    key  = "ca.crt"
                    path = "ca.crt"
                  }
                }
              }
            }
          }
        }
        dynamic "volume" {
          for_each = local.native_enabled ? [true] : []
          content {
            name = "native-subject"
            projected {
              default_mode = "0444"
              sources {
                service_account_token {
                  path               = "subject-token"
                  audience           = try(local.native_role.token_review_audience, "")
                  expiration_seconds = 600
                }
              }
            }
          }
        }

        volume {
          name = "tmp"

          empty_dir {
            medium     = "Memory"
            size_limit = var.tmp_size_limit
          }
        }
        dynamic "volume" {
          for_each = var.app_calls == null ? {} : {
            config    = { name = "app-call-config", config_map = kubernetes_config_map_v1.app_calls[0].metadata[0].name }
            selection = { name = "app-call-selection", config_map = var.app_calls.serving_snapshot_config_map }
          }
          content {
            name = volume.value.name
            config_map {
              name         = volume.value.config_map
              default_mode = "0444"
              optional     = volume.key == "selection"
            }
          }
        }
        dynamic "volume" {
          for_each = var.app_calls == null ? [] : [true]
          content {
            name = "app-call-key-sources"
            csi {
              driver            = "secrets-store-gke.csi.k8s.io"
              read_only         = true
              volume_attributes = { secretProviderClass = kubernetes_manifest.app_call_keys[0].manifest.metadata.name }
            }
          }
        }
        dynamic "volume" {
          for_each = var.app_calls == null ? [] : [true]
          content {
            name = "app-call-keys"
            empty_dir {
              medium     = "Memory"
              size_limit = "1Mi"
            }
          }
        }

        dynamic "volume" {
          for_each = var.native_enrollment_placement == null ? [] : [true]
          content {
            name = "native-enrollment"
            host_path {
              path = "/run/day2-native-enrollment"
              type = "Directory"
            }
          }
        }
        dynamic "volume" {
          for_each = local.has_credentials ? [true] : []

          content {
            name = "credential-sources"

            csi {
              driver    = "secrets-store-gke.csi.k8s.io"
              read_only = true
              volume_attributes = {
                secretProviderClass = kubernetes_manifest.credentials[0].manifest.metadata.name
              }
            }
          }
        }

        dynamic "volume" {
          for_each = local.has_credentials ? [true] : []

          content {
            name = "credentials"

            empty_dir {
              medium     = "Memory"
              size_limit = "1Mi"
            }
          }
        }

        dynamic "volume" {
          for_each = length(local.loopback_services) == 0 ? [] : [true]
          content {
            name = "loopback-config-sources"
            csi {
              driver    = "secrets-store-gke.csi.k8s.io"
              read_only = true
              volume_attributes = {
                secretProviderClass = kubernetes_manifest.loopback_service_secrets[0].manifest.metadata.name
              }
            }
          }
        }

        dynamic "volume" {
          for_each = length(local.loopback_services) == 0 ? [] : [true]
          content {
            name = "loopback-service-configs"
            empty_dir {
              medium     = "Memory"
              size_limit = "4Mi"
            }
          }
        }

        dynamic "volume" {
          for_each = local.has_credentials ? [true] : []

          content {
            name = "credential-metadata"

            # Derived from the released instance; the bootstrap ConfigMap
            # serves only until the first release.
            config_map {
              name         = var.release_managed ? local.release_credential_metadata : kubernetes_config_map_v1.credentials[0].metadata[0].name
              default_mode = "0444"
            }
          }
        }
      }
    }
  }

  timeouts {
    create = "15m"
    update = "15m"
  }
}

# --- Scheduled off-cluster backup -------------------------------------------
# Every run is one container of the app's own image running day2-backup: an
# online snapshot beside the serving pod, without its exclusive serving lease,
# holding the shared backup/release operation lock through verification (the same
# native backup and verification as `day2 platform backup`), then uploaded file
# by file to the app-edge backup bucket under <app_id>/<UTC stamp>/ with a
# COMPLETE marker written last. The uploader identity (Workload Identity via
# the GKE metadata server; no key, no mounted token) may only create objects,
# and every upload uses ifGenerationMatch=0. The state PVC is ReadWriteOnce, so
# the pod must run on the app pod's node: while the app is stopped
# (maintenance) a run stays Pending and fails at its deadline instead of
# competing for the volume.

locals {
  backup_name = "${local.workload_name}-backup"
  # Outside the Service selector (the required label says backup, not app) and
  # outside the StatefulSet's app.kubernetes.io/name, which the maintenance
  # procedure uses to find the app's pods.
  backup_labels = merge(var.extra_pod_labels, local.contract_pod_labels, {
    (local.required_label_key)     = "backup"
    "app.kubernetes.io/name"       = local.backup_name
    "app.kubernetes.io/component"  = "backup"
    "app.kubernetes.io/managed-by" = "opentofu"
    "app.kubernetes.io/part-of"    = "day2"
  })
  backup_output = "/backup"
  # day2-backup appends /<UTC yyyymmddThhmmssZ> to the object prefix itself.
  # --operation-lock must directly follow the output directory: maintenance
  # recognizes coordinated backups by that exact position. An app on an image
  # whose day2-backup predates the flag opts out per app (backup_operation_lock).
  backup_args = concat(
    [local.instance_path, var.app_id, "${local.backup_output}/snapshot"],
    var.backup_operation_lock ? ["--operation-lock"] : [],
    flatten([for subpath in local.loopback_state_subpaths : ["--include-state-subpath", subpath]]),
    flatten([for path in local.loopback_sqlite_state : ["--include-state-sqlite", path]]),
    ["--upload-gcs", var.backup_bucket, "--object-prefix", var.app_id],
  )
}

resource "kubernetes_cron_job_v1" "backup" {
  lifecycle {
    precondition {
      condition     = !local.native_enabled || var.backup_operation_lock
      error_message = "Native scheduled backup cannot opt out of shared backup/release exclusion, even while suspended."
    }
    precondition {
      condition = !local.native_enabled || try(local.native_enrollment.scheduled_backup, null) == null || try(
        local.native_enrollment.scheduled_backup.request.bucket == var.backup_bucket, false
      )
      error_message = "The protected native request must select this app's existing private backup bucket."
    }
  }
  metadata {
    name      = local.backup_name
    namespace = var.namespace
    labels    = local.backup_labels
  }

  spec {
    schedule                      = var.backup_schedule
    timezone                      = "Etc/UTC"
    concurrency_policy            = "Forbid"
    starting_deadline_seconds     = var.backup_starting_deadline_seconds
    successful_jobs_history_limit = 3
    failed_jobs_history_limit     = 3
    # Ordinary backup tooling cannot acquire/adopt a native original holder.
    # A native backup implementation needs its own supported owner path.
    suspend = local.native_enabled

    job_template {
      metadata {
        labels = local.backup_labels
      }

      spec {
        backoff_limit           = local.native_enabled ? 0 : 1
        active_deadline_seconds = var.backup_active_deadline_seconds

        template {
          metadata {
            labels = local.backup_labels
          }

          spec {
            # The tenancy policy admits serviceAccountName=backup only for Jobs
            # labelled service=backup with token automount off. Workload Identity
            # needs no mounted token: the GKE metadata server issues it.
            service_account_name            = var.backup_service_account_name
            automount_service_account_token = false
            enable_service_links            = false
            restart_policy                  = "Never"
            host_pid                        = false
            host_network                    = false
            host_ipc                        = false

            node_selector = local.native_enabled ? local.app_node_selector : merge(var.node_selector, local.rollout_node_selector)

            dynamic "toleration" {
              for_each = local.rollout_tolerations
              content {
                key      = toleration.value.key
                operator = "Equal"
                value    = toleration.value.value
                effect   = "NoSchedule"
              }
            }

            security_context {
              run_as_non_root = true
              run_as_user     = 10001
              run_as_group    = 10001

              seccomp_profile {
                type = "RuntimeDefault"
              }
            }

            affinity {
              pod_affinity {
                required_during_scheduling_ignored_during_execution {
                  label_selector {
                    match_labels = {
                      "app.kubernetes.io/name" = local.workload_name
                    }
                  }
                  topology_key = "kubernetes.io/hostname"
                }
              }
            }

            # The app's released image (the same digest as its workload), so the
            # active artifact the database names is present at the same path.
            container {
              name              = "backup"
              image             = local.release_image
              image_pull_policy = "IfNotPresent"
              command           = ["/usr/local/bin/day2-backup"]
              args              = local.backup_args

              security_context {
                run_as_non_root            = true
                run_as_user                = 10001
                run_as_group               = 10001
                allow_privilege_escalation = false
                read_only_root_filesystem  = true
                privileged                 = false

                capabilities {
                  drop = ["ALL"]
                }

                seccomp_profile {
                  type = "RuntimeDefault"
                }
              }

              resources {
                requests = {
                  cpu               = "${var.backup_cpu_request_millis}m"
                  memory            = "256Mi"
                  ephemeral-storage = "64Mi"
                }
                limits = {
                  cpu               = "1"
                  memory            = var.backup_memory
                  ephemeral-storage = var.backup_scratch_size_limit
                }
              }

              # Ordinary backup reads its RWO store. A native Job gets no state
              # volume or native role: only the dedicated read-only socket
              # child. It stays suspended until its genuine requester/source/
              # transfer/uploader route and later execution are approved.
              volume_mount {
                name       = "instance"
                mount_path = local.instance_path
                sub_path   = "instance.json"
                read_only  = true
              }

              dynamic "volume_mount" {
                for_each = local.native_enabled ? [] : [true]
                content {
                  name       = "state"
                  mount_path = local.state_dir
                }
              }

              dynamic "volume_mount" {
                for_each = local.native_enabled ? [true] : []
                content {
                  name       = "scheduled-backup-peer"
                  mount_path = "/run/day2-native-enrollment/scheduled-backup"
                  read_only  = true
                }
              }

              dynamic "volume_mount" {
                for_each = local.native_enabled ? [true] : []
                content {
                  name       = "native-policy"
                  mount_path = "/etc/day2/native-enrollment.json"
                  sub_path   = "native-enrollment.json"
                  read_only  = true
                }
              }

              dynamic "volume_mount" {
                for_each = local.native_enabled ? toset(["job-name", "job-uid", "pod-uid"]) : toset([])
                content {
                  name       = "backup-job-inputs"
                  mount_path = "/etc/day2/backup-job/${volume_mount.value}"
                  sub_path   = volume_mount.value
                  read_only  = true
                }
              }

              volume_mount {
                name       = "tmp"
                mount_path = "/tmp"
              }

              volume_mount {
                name       = "backup"
                mount_path = local.backup_output
              }
            }

            volume {
              name = "instance"

              config_map {
                name         = local.release_instance
                default_mode = "0444"

                items {
                  key  = "instance.json"
                  path = "instance.json"
                }
              }
            }

            dynamic "volume" {
              for_each = local.native_enabled ? [] : [true]
              content {
                name = "state"
                persistent_volume_claim {
                  claim_name = local.pvc_name
                }
              }
            }

            dynamic "volume" {
              for_each = local.native_enabled ? [true] : []
              content {
                name = "scheduled-backup-peer"
                host_path {
                  path = "/run/day2-native-enrollment/scheduled-backup"
                  type = "Directory"
                }
              }
            }

            dynamic "volume" {
              for_each = local.native_enabled ? [true] : []
              content {
                name = "native-policy"
                config_map {
                  name         = kubernetes_config_map_v1.native_policy[0].metadata[0].name
                  default_mode = "0444"
                  items {
                    key  = "native-enrollment.json"
                    path = "native-enrollment.json"
                  }
                }
              }
            }

            dynamic "volume" {
              for_each = local.native_enabled ? [true] : []
              content {
                name = "backup-job-inputs"
                downward_api {
                  default_mode = "0444"
                  items {
                    path = "job-name"
                    field_ref { field_path = "metadata.labels['batch.kubernetes.io/job-name']" }
                  }
                  items {
                    path = "job-uid"
                    field_ref { field_path = "metadata.labels['batch.kubernetes.io/controller-uid']" }
                  }
                  items {
                    path = "pod-uid"
                    field_ref { field_path = "metadata.uid" }
                  }
                }
              }
            }

            volume {
              name = "tmp"

              # day2-backup loads the artifact as day2-serve does, copying its
              # worker executable here first: the same size as the app's /tmp.
              empty_dir {
                medium     = "Memory"
                size_limit = var.tmp_size_limit
              }
            }

            # The verified bundle before upload; gone with the pod.
            volume {
              name = "backup"

              empty_dir {
                size_limit = var.backup_scratch_size_limit
              }
            }
          }
        }
      }
    }
  }
}
