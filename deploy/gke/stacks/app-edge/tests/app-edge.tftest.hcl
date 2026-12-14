# Offline: every provider is mocked and the backend service is overridden per
# run, so this never contacts a cloud or a cluster.
mock_provider "google" {}
mock_provider "kubernetes" {}
mock_provider "cloudflare" {}

run "basic_runtime_identity_is_narrow_and_explicit" {
  command = plan
  variables {
    runtime_identity = {
      service_account_id             = "example-runtime"
      token_creator_service_accounts = ["projects/directory-project/serviceAccounts/directory@directory-project.iam.gserviceaccount.com"]
    }
    runtime_secret_ids = []
  }
  override_data {
    target = data.google_compute_backend_service.app
    values = {
      generated_id = 1
      description  = "{\"kubernetes.io/service-name\":\"app-example/app\"}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }
  override_resource {
    target = google_service_account.runtime_identity
    values = { email = "example-runtime@example-tools.iam.gserviceaccount.com", name = "projects/example-tools/serviceAccounts/example-runtime@example-tools.iam.gserviceaccount.com" }
  }
  assert {
    condition = (
      google_service_account.runtime_identity[0].account_id == "example-runtime" &&
      google_service_account_iam_member.runtime_workload_identity[0].role == "roles/iam.workloadIdentityUser" &&
      google_service_account_iam_member.runtime_workload_identity[0].member == "serviceAccount:example-tools.svc.id.goog[app-example/runtime]" &&
      google_service_account_iam_member.runtime_token_creator["projects/directory-project/serviceAccounts/directory@directory-project.iam.gserviceaccount.com"].role == "roles/iam.serviceAccountTokenCreator" &&
      google_service_account_iam_member.runtime_token_creator["projects/directory-project/serviceAccounts/directory@directory-project.iam.gserviceaccount.com"].member == "serviceAccount:example-runtime@example-tools.iam.gserviceaccount.com" &&
      kubernetes_service_account_v1.runtime.metadata[0].annotations["iam.gke.io/gcp-service-account"] == "example-runtime@example-tools.iam.gserviceaccount.com" &&
      length(google_project_iam_custom_role.app_call_signer) == 0 &&
      length(google_project_iam_custom_role.oauth_edge_reads) == 0 &&
      length(google_secret_manager_secret_iam_member.runtime) == 0 &&
      length(google_secret_manager_secret_iam_member.oauth_keys) == 0
    )
    error_message = "Basic identity must bind only the runtime KSA and explicitly selected token-creator target, without app-call/OAuth/secret authority."
  }
}

run "image_pusher_is_limited_to_this_repository" {
  command = plan
  variables {
    image_pushers = ["serviceAccount:builder@example-tools.iam.gserviceaccount.com"]
  }
  override_data {
    target = data.google_compute_backend_service.app
    values = {
      generated_id = 1
      description  = "{\"kubernetes.io/service-name\":\"app-example/app\"}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }
  assert {
    condition = (
      google_artifact_registry_repository_iam_member.image_pusher["serviceAccount:builder@example-tools.iam.gserviceaccount.com"].repository == "example" &&
      google_artifact_registry_repository_iam_member.image_pusher["serviceAccount:builder@example-tools.iam.gserviceaccount.com"].role == "roles/artifactregistry.writer" &&
      length(google_storage_bucket_iam_member.deployer_state_bucket_object_admin) == 1 &&
      length(kubernetes_role_binding_v1.deployer) == 1
    )
    error_message = "Image pushers must receive writer only on this app repository and must not gain state or Kubernetes deployer access."
  }
}

run "rejects_malformed_basic_identity_target" {
  command = plan
  variables {
    runtime_identity = {
      service_account_id             = "example-runtime"
      token_creator_service_accounts = ["projects/other-project/serviceAccounts/not-matching@directory-project.iam.gserviceaccount.com"]
    }
    backend_service_name = ""
  }
  expect_failures = [var.runtime_identity]
}

run "rejects_basic_identity_with_secret_access" {
  command = plan
  variables {
    runtime_identity = {
      service_account_id             = "example-runtime"
      token_creator_service_accounts = []
    }
    runtime_secret_ids   = ["provider-secret"]
    backend_service_name = ""
  }
  expect_failures = [var.runtime_identity]
}

run "rejects_basic_identity_with_app_calls" {
  command = plan
  variables {
    runtime_identity = {
      service_account_id             = "example-runtime"
      token_creator_service_accounts = ["projects/directory-project/serviceAccounts/directory@directory-project.iam.gserviceaccount.com"]
    }
    backend_service_name = ""
    app_calls = {
      service_account_id = "example-call"
      issuer_backend     = ""
      receiver_backend   = ""
      incoming_workloads = []
      serving_readers    = []
      workload_name      = "day2-example"
      serving_api_cidr   = "10.1.0.2/32"
    }
  }
  override_resource {
    target = google_service_account.app_calls
    values = { email = "example-call@example-tools.iam.gserviceaccount.com", name = "projects/example-tools/serviceAccounts/example-call@example-tools.iam.gserviceaccount.com" }
  }
  expect_failures = [var.runtime_identity]
}

run "credential_api_is_disabled_by_default" {
  command = plan
  variables { backend_service_name = "" }
  assert {
    condition = (
      length(kubernetes_service_v1.credential_api) == 0 && length(kubernetes_manifest.credential_api) == 0 &&
      length(google_service_account.runtime_identity) == 0 && length(google_service_account_iam_member.runtime_workload_identity) == 0 &&
      length(google_service_account_iam_member.runtime_token_creator) == 0 && length(google_artifact_registry_repository_iam_member.image_pusher) == 0
    )
    error_message = "An ordinary app must have no optional identity, token-creator, image-pusher or credential-backend effects."
  }
}

run "credential_api_keeps_the_human_default_protected" {
  command = plan
  variables {
    credential_api       = true
    backend_service_name = ""
  }
  assert {
    condition     = kubernetes_manifest.credential_api[0].manifest.spec.iap.enabled == false && kubernetes_manifest.backend_config.manifest.spec.iap.enabled == true
    error_message = "Credential verification belongs to the host; human authentication remains on IAP."
  }
  assert {
    condition = kubernetes_ingress_v1.app.spec[0].default_backend[0].service[0].name == "app" && length([
      for path in kubernetes_ingress_v1.app.spec[0].rule[0].http[0].path : path
      if path.backend[0].service[0].name == "credential-api" && path.path == "/_day2/credentials/api/*" && path.path_type == "ImplementationSpecific"
      ]) == 1 && length([
      for path in kubernetes_ingress_v1.app.spec[0].rule[0].http[0].path : path
      if path.backend[0].service[0].name == "credential-api"
    ]) == 1
    error_message = "Only the reserved credential API prefix may reach the credential backend."
  }
}

run "app_call_gates_and_serving_reads_are_exactly_scoped" {
  command = plan
  variables {
    app_calls = {
      service_account_id = "example-call"
      issuer_backend     = "issuer-backend"
      receiver_backend   = "receiver-backend"
      incoming_workloads = ["caller@example-tools.iam.gserviceaccount.com"]
      serving_readers    = ["caller@example-tools.iam.gserviceaccount.com"]
      workload_name      = "day2-example"
      serving_api_cidr   = "10.1.0.2/32"
    }
    runtime_secret_ids = ["example-workload-key", "example-issuer-key"]
  }
  override_data {
    target = data.google_compute_backend_service.app
    values = {
      generated_id = 1
      description  = "{\"kubernetes.io/service-name\":\"app-example/app\"}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }
  override_data {
    target = data.google_compute_backend_service.app_call_issuer
    values = {
      generated_id = 2
      description  = "{\"kubernetes.io/service-name\":\"app-example/app-issuer\"}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }
  override_data {
    target = data.google_compute_backend_service.app_call_receiver
    values = {
      generated_id = 3
      description  = "{\"kubernetes.io/service-name\":\"app-example/app-receiver\"}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }
  override_resource {
    target = google_service_account.app_calls
    values = { email = "example-call@example-tools.iam.gserviceaccount.com", name = "projects/example-tools/serviceAccounts/example-call@example-tools.iam.gserviceaccount.com" }
  }
  assert {
    condition     = toset(keys(google_secret_manager_secret_iam_member.runtime)) == toset(["example-workload-key", "example-issuer-key"]) && alltrue([for grant in google_secret_manager_secret_iam_member.runtime : grant.member == "serviceAccount:example-call@example-tools.iam.gserviceaccount.com" && grant.role == "roles/secretmanager.secretAccessor"])
    error_message = "CSI access must follow the linked app-call identity and stay limited to the two named keys."
  }
  assert {
    condition     = toset(google_iap_web_backend_service_iam_binding.app_calls["issuer"].members) == toset(["serviceAccount:example-call@example-tools.iam.gserviceaccount.com"]) && toset(google_iap_web_backend_service_iam_binding.app_calls["receiver"].members) == toset(["serviceAccount:caller@example-tools.iam.gserviceaccount.com"])
    error_message = "Only the source workload can issue; only selected incoming workloads can enter the receiver gate."
  }
  assert {
    condition     = toset(google_project_iam_custom_role.app_call_signer[0].permissions) == toset(["iam.serviceAccounts.signJwt"]) && toset(google_project_iam_custom_role.app_call_discovery[0].permissions) == toset(["container.clusters.get"])
    error_message = "No broad token-creator or cluster-reader IAM authority is needed."
  }
  assert {
    condition     = alltrue([for rule in kubernetes_role_v1.app_call_serving[0].rule : toset(rule.verbs) == toset(["get"]) && length(rule.resource_names) == 1]) && kubernetes_service_account_v1.runtime.metadata[0].annotations["iam.gke.io/gcp-service-account"] == "example-call@example-tools.iam.gserviceaccount.com"
    error_message = "Provider evidence must be readable only for the exact host, pod and workload identity."
  }
  assert {
    condition     = kubernetes_config_map_v1.platform_contract.data["APP_CALL_ISSUER_AUDIENCE"] == "/projects/123456789012/global/backendServices/2" && kubernetes_config_map_v1.platform_contract.data["APP_CALL_RECEIVER_AUDIENCE"] == "/projects/123456789012/global/backendServices/3"
    error_message = "The host must receive independently resolved IAP audiences."
  }
}

variables {
  project_id           = "example-tools"
  project_number       = "123456789012"
  cluster_name         = "day2"
  cluster_location     = "us-central1-a"
  app_id               = "example"
  domain               = "example.apps.example.com"
  cloudflare_zone_id   = "0123456789abcdef0123456789abcdef"
  backend_service_name = "k8s1-0000000-app-example-app-8080-00000000"
  iap_members          = ["domain:example.com", "user:owner@example.com"]
  deployer_subjects    = ["user:owner@example.com"]
  sqlite_storage_gb    = 5
  storage_class_name   = "app-sqlite-rwo"
  kube_dns_service_ip  = "10.30.0.10"
  cluster_cidrs        = ["10.20.0.0/16", "10.30.0.0/20", "10.10.0.0/20"]
}

run "publishes_the_contract_day2_app_reads" {
  command = plan

  variables {
    iap_service_accounts = ["comp@example-tools.iam.gserviceaccount.com"]
  }

  # A real 19-digit backend ID: the audience must render it exactly.
  override_data {
    target = data.google_compute_backend_service.app
    values = {
      generated_id = 5486495053471409653
      description  = "{\"kubernetes.io/service-name\":\"app-example\\/app\",\"kubernetes.io/service-port\":\"http\",\"x-features\":[\"NEG\"]}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }

  assert {
    condition = kubernetes_config_map_v1.platform_contract.data == tomap({
      APP_DOMAIN                   = "example.apps.example.com"
      APP_NAMESPACE                = "app-example"
      IAP_JWT_AUDIENCE             = "/projects/123456789012/global/backendServices/5486495053471409653"
      O11Y_SERVICE_LABEL_KEY       = "o11y.wonderly.info/service"
      O11Y_SERVICE_LABEL_VALUE     = "example-api"
      PVC_NAME                     = "data"
      REQUIRED_SERVICE_LABEL_KEY   = "internal-tools.wonderly.io/service"
      REQUIRED_SERVICE_LABEL_VALUE = "app"
      SERVICE_NAME                 = "app"
      SERVICE_ACCOUNT_NAME         = "runtime"
    })
    error_message = "The contract must hold exactly the keys day2-app reads (plus APP_NAMESPACE), with the backend's numeric ID in the audience."
  }

  assert {
    condition = (
      kubernetes_config_map_v1.platform_contract.metadata[0].name == "platform-contract" &&
      kubernetes_persistent_volume_claim_v1.data.metadata[0].name == kubernetes_config_map_v1.platform_contract.data["PVC_NAME"] &&
      kubernetes_service_v1.app.metadata[0].name == kubernetes_config_map_v1.platform_contract.data["SERVICE_NAME"] &&
      kubernetes_service_v1.app.spec[0].selector == tomap({ "internal-tools.wonderly.io/service" = "app" }) &&
      kubernetes_service_v1.app.metadata[0].labels["o11y.wonderly.info/service"] == "example-api"
    )
    error_message = "The contract must describe the PVC, Service and selector label this root creates."
  }

  assert {
    condition = (
      length(google_iap_web_backend_service_iam_binding.app_access) == 1 &&
      google_iap_web_backend_service_iam_binding.app_access[0].web_backend_service == "k8s1-0000000-app-example-app-8080-00000000" &&
      google_iap_web_backend_service_iam_binding.app_access[0].role == "roles/iap.httpsResourceAccessor" &&
      toset(google_iap_web_backend_service_iam_binding.app_access[0].members) == toset([
        "domain:example.com", "user:owner@example.com",
        "serviceAccount:comp@example-tools.iam.gserviceaccount.com",
      ])
    )
    error_message = "IAP access must be one authoritative httpsResourceAccessor binding on the app's backend service."
  }

  assert {
    condition = (
      kubernetes_manifest.backend_config.manifest.spec.iap.enabled &&
      kubernetes_manifest.backend_config.manifest.spec.healthCheck.requestPath == "/health/ready" &&
      kubernetes_manifest.frontend_config.manifest.spec.redirectToHttps.enabled &&
      kubernetes_manifest.managed_certificate.manifest.spec.domains == ["example.apps.example.com"] &&
      kubernetes_ingress_v1.app.metadata[0].annotations["networking.gke.io/managed-certificates"] == "managed-cert-example-apps-example-com" &&
      kubernetes_manifest.managed_certificate.manifest.metadata.name == "managed-cert-example-apps-example-com" &&
      kubernetes_ingress_v1.app.metadata[0].annotations["kubernetes.io/ingress.global-static-ip-name"] == "example-ip" &&
      kubernetes_ingress_v1.app.spec[0].rule[0].host == "example.apps.example.com"
    )
    error_message = "The edge must be IAP-protected, HTTPS-only and health-checked on /health/ready."
  }

  assert {
    condition = (
      kubernetes_network_policy_v1.allow_ingress_from_load_balancer.spec[0].pod_selector[0].match_labels == tomap({ "internal-tools.wonderly.io/service" = "app" }) &&
      tolist([for from in kubernetes_network_policy_v1.allow_ingress_from_load_balancer.spec[0].ingress[0].from : from.ip_block[0].cidr]) == tolist(["35.191.0.0/16", "130.211.0.0/22"]) &&
      kubernetes_network_policy_v1.allow_ingress_from_load_balancer.spec[0].ingress[0].ports[0].port == "8080" &&
      kubernetes_network_policy_v1.allow_public_internet_egress.spec[0].egress[0].to[0].ip_block[0].except == tolist(["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "10.20.0.0/16", "10.30.0.0/20", "10.10.0.0/20"])
    )
    error_message = "Only the Google load balancer may reach port 8080; public egress must exclude private, link-local and cluster ranges."
  }

  assert {
    condition = (
      google_gke_backup_backup_plan.app.cluster == "projects/example-tools/locations/us-central1-a/clusters/day2" &&
      google_gke_backup_backup_plan.app.backup_config[0].selected_namespaces[0].namespaces == tolist(["app-example"]) &&
      google_gke_backup_backup_plan.app.backup_config[0].include_volume_data &&
      google_storage_bucket.state.name == "example-tools-example-state" &&
      !google_storage_bucket.state.force_destroy &&
      length(kubernetes_role_binding_v1.deployer) == 1 &&
      length(google_artifact_registry_repository_iam_member.deployer_writer) == 0
    )
    error_message = "Backup, state bucket and deployer access must target this app only."
  }
}

run "bootstrap_publishes_no_audience_and_grants_nothing" {
  command = plan

  variables {
    backend_service_name = ""
  }

  assert {
    condition     = kubernetes_config_map_v1.platform_contract.data["IAP_JWT_AUDIENCE"] == "" && length(google_iap_web_backend_service_iam_binding.app_access) == 0
    error_message = "Before the backend is known, the contract must not invent an audience and no IAP grant may exist."
  }
}

run "refuses_a_backend_of_another_service" {
  command = plan

  override_data {
    target = data.google_compute_backend_service.app
    values = {
      generated_id = 42
      description  = "{\"kubernetes.io/service-name\":\"app-other\\/app\"}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }

  expect_failures = [google_iap_web_backend_service_iam_binding.app_access]
}

run "refuses_a_backend_without_iap" {
  command = plan

  override_data {
    target = data.google_compute_backend_service.app
    values = {
      generated_id = 42
      description  = "{\"kubernetes.io/service-name\":\"app-example\\/app\"}"
      iap          = [{ enabled = false, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }

  expect_failures = [google_iap_web_backend_service_iam_binding.app_access]
}

run "refuses_public_iap_access" {
  command = plan

  variables {
    iap_members = ["allUsers"]
  }

  expect_failures = [var.iap_members]
}

run "rejects_non_service_account_iap_callers" {
  command = plan

  variables {
    iap_service_accounts = ["employee@example.com"]
  }

  expect_failures = [var.iap_service_accounts]
}

run "offsite_backups_are_write_only_and_retained" {
  command = plan

  variables {
    backend_service_name = ""
  }

  assert {
    condition = (
      google_storage_bucket.backups.name == "example-tools-example-backups" &&
      output.backup_bucket == "example-tools-example-backups" &&
      google_storage_bucket.backups.uniform_bucket_level_access &&
      google_storage_bucket.backups.public_access_prevention == "enforced" &&
      !google_storage_bucket.backups.force_destroy &&
      google_storage_bucket.backups.retention_policy[0].retention_period == 2592000 &&
      !google_storage_bucket.backups.retention_policy[0].is_locked &&
      length(google_storage_bucket.backups.lifecycle_rule) == 1 &&
      one(google_storage_bucket.backups.lifecycle_rule[0].condition).age == 31 &&
      one(google_storage_bucket.backups.lifecycle_rule[0].action).type == "Delete"
    )
    error_message = "The backup bucket must be private, keep backups 30 days under an unlocked retention policy and delete them at 31 days."
  }

  assert {
    condition = (
      google_service_account.backup.account_id == "example-backup" &&
      google_storage_bucket_iam_member.backup_object_creator.bucket == "example-tools-example-backups" &&
      google_storage_bucket_iam_member.backup_object_creator.role == "roles/storage.objectCreator" &&
      google_storage_bucket_iam_member.backup_object_creator.member == "serviceAccount:example-backup@example-tools.iam.gserviceaccount.com" &&
      output.backup_service_account == "example-backup@example-tools.iam.gserviceaccount.com" &&
      length(google_storage_bucket_iam_member.backup_readers) == 0
    )
    error_message = "The backup service account may only create objects in the backup bucket; nobody reads backups unless listed."
  }

  assert {
    condition = (
      google_service_account_iam_member.backup_workload_identity.role == "roles/iam.workloadIdentityUser" &&
      google_service_account_iam_member.backup_workload_identity.member == "serviceAccount:example-tools.svc.id.goog[app-example/backup]" &&
      kubernetes_service_account_v1.backup.metadata[0].name == "backup" &&
      kubernetes_service_account_v1.backup.metadata[0].namespace == "app-example" &&
      google_service_account_iam_member.backup_workload_identity.service_account_id == "projects/example-tools/serviceAccounts/example-backup@example-tools.iam.gserviceaccount.com" &&
      kubernetes_service_account_v1.backup.metadata[0].annotations["iam.gke.io/gcp-service-account"] == "example-backup@example-tools.iam.gserviceaccount.com" &&
      kubernetes_service_account_v1.backup.automount_service_account_token == false
    )
    error_message = "Only the app namespace's backup Kubernetes service account may act as the uploader, and it mounts no token."
  }
}

run "offsite_backup_retention_and_readers_are_configurable" {
  command = plan

  variables {
    backend_service_name          = ""
    offsite_backup_retention_days = 7
    offsite_backup_readers        = ["group:day2-restore@example.com"]
  }

  assert {
    condition = (
      google_storage_bucket.backups.retention_policy[0].retention_period == 604800 &&
      one(google_storage_bucket.backups.lifecycle_rule[0].condition).age == 8 &&
      google_storage_bucket_iam_member.backup_readers["group:day2-restore@example.com"].role == "roles/storage.objectViewer"
    )
    error_message = "Retention days drive both the retention policy and the lifecycle deletion; readers get objectViewer only."
  }
}

run "refuses_unbounded_backup_retention" {
  command = plan

  variables {
    backend_service_name          = ""
    offsite_backup_retention_days = 0
  }

  expect_failures = [var.offsite_backup_retention_days]
}

run "refuses_a_backup_account_id_gcp_cannot_create" {
  command = plan

  variables {
    backend_service_name = ""
    app_id               = "a-very-long-application-name"
  }

  expect_failures = [google_service_account.backup]
}

# prevent_destroy cannot be observed in a plan, so these read the source.
run "retained_objects_keep_prevent_destroy" {
  command = plan

  variables {
    backend_service_name = ""
  }

  assert {
    condition = alltrue([
      for header in [
        "\"kubernetes_namespace_v1\" \"app\"",
        "\"kubernetes_persistent_volume_claim_v1\" \"data\"",
        "\"google_storage_bucket\" \"state\"",
        "\"google_gke_backup_backup_plan\" \"app\"",
        "\"google_artifact_registry_repository\" \"app\"",
        "\"google_storage_bucket\" \"backups\"",
      ] :
      strcontains(one([for block in split("\nresource ", file("${path.module}/main.tf")) : block if startswith(block, header)]), "prevent_destroy = true")
    ])
    error_message = "The namespace, data PVC, state bucket, backup plan, image repository and backup bucket must keep prevent_destroy = true."
  }
}

run "no_first_generation_platform_resources" {
  command = plan

  variables {
    backend_service_name = ""
  }

  assert {
    condition = alltrue([
      for forbidden in [
        "data \"external\"",
        "terraform_data",
        "terraform_remote_state",
        "local-exec",
        # Secrets and their values stay outside this root. It may only grant
        # the runtime principal read access to named secrets (runtime-secrets.tf);
        # day2-app, not this root, projects them.
        "google_secret_manager_secret\"",
        "google_secret_manager_secret_version",
        "SecretProviderClass\"",
        "app-owner-read-only",
        "app-debug-access",
        "allow-egress-to-observability",
        "control_plane",
        "app-it",
      ] :
      !strcontains(join("\n", [for name in fileset(path.module, "*.tf") : file("${path.module}/${name}") if name != "moved.tf"]), forbidden)
    ])
    error_message = "This root must not declare the first-generation platform's secrets or secret projection, owner/debug RBAC, observability wiring, control-plane grants or script hooks."
  }
}

run "provider_bypass_is_exact_and_human_backend_remains_iap" {
  command = plan
  variables {
    backend_service_name = ""
    signed_webhook_paths = ["/ingress/gitea"]
  }
  assert {
    condition = (
      length(kubernetes_service_v1.signed_webhooks) == 1 &&
      kubernetes_manifest.signed_webhooks[0].manifest.spec.iap.enabled == false &&
      kubernetes_manifest.backend_config.manifest.spec.iap.enabled == true &&
      kubernetes_ingress_v1.app.spec[0].default_backend[0].service[0].name == "app" &&
      length([for path in kubernetes_ingress_v1.app.spec[0].rule[0].http[0].path : path if path.path == "/ingress/gitea" && path.path_type == "Exact" && path.backend[0].service[0].name == "signed-webhooks"]) == 1
    )
    error_message = "Only the exact signed ingress endpoint may bypass IAP; default and human routes must retain it."
  }
}

run "refuses_public_human_route" {
  command = plan
  variables {
    backend_service_name = ""
    signed_webhook_paths = ["/"]
  }
  expect_failures = [var.signed_webhook_paths]
}

run "refuses_wildcard_provider_route" {
  command = plan
  variables {
    backend_service_name = ""
    signed_webhook_paths = ["/ingress/*"]
  }
  expect_failures = [var.signed_webhook_paths]
}

run "download_bypass_is_exact_and_human_backend_remains_iap" {
  command = plan
  variables {
    backend_service_name  = ""
    public_download_paths = ["/downloads/golinks.crx", "/downloads/updates.xml"]
  }
  assert {
    condition = (
      length(kubernetes_service_v1.public_downloads) == 1 &&
      kubernetes_manifest.public_downloads[0].manifest.spec.iap.enabled == false &&
      kubernetes_manifest.backend_config.manifest.spec.iap.enabled == true &&
      kubernetes_ingress_v1.app.spec[0].default_backend[0].service[0].name == "app" &&
      length([for path in kubernetes_ingress_v1.app.spec[0].rule[0].http[0].path : path if contains(var.public_download_paths, path.path) && path.path_type == "Exact" && path.backend[0].service[0].name == "public-downloads"]) == 2
    )
    error_message = "Only the two exact download URLs may bypass IAP; default and human routes must retain it."
  }
}

run "no_download_backend_without_explicit_selection" {
  command = plan
  variables {
    backend_service_name = ""
  }
  assert {
    condition     = length(kubernetes_service_v1.public_downloads) == 0 && length(kubernetes_manifest.public_downloads) == 0
    error_message = "Apps without public downloads must not create an anonymous backend."
  }
}

run "refuses_download_wildcards" {
  command = plan
  variables {
    backend_service_name  = ""
    public_download_paths = ["/downloads/*"]
  }
  expect_failures = [var.public_download_paths]
}

run "refuses_download_human_routes" {
  command = plan
  variables {
    backend_service_name  = ""
    public_download_paths = ["/"]
  }
  expect_failures = [var.public_download_paths]
}

run "refuses_download_traversal" {
  command = plan
  variables {
    backend_service_name  = ""
    public_download_paths = ["/downloads/../secrets.xml"]
  }
  expect_failures = [var.public_download_paths]
}

run "refuses_download_private_keys" {
  command = plan
  variables {
    backend_service_name  = ""
    public_download_paths = ["/downloads/private.pem"]
  }
  expect_failures = [var.public_download_paths]
}

run "grants_the_runtime_principal_only_its_named_secrets" {
  command = plan
  variables {
    backend_service_name = ""
    runtime_secret_ids   = ["example-gitea-token", "example-slack-webhook"]
  }
  assert {
    condition = (
      toset(keys(google_secret_manager_secret_iam_member.runtime)) == toset(["example-gitea-token", "example-slack-webhook"]) &&
      alltrue([for grant in google_secret_manager_secret_iam_member.runtime :
        grant.role == "roles/secretmanager.secretAccessor" && grant.project == var.project_id &&
        grant.member == "principal://iam.googleapis.com/projects/${var.project_number}/locations/global/workloadIdentityPools/${var.project_id}.svc.id.goog/subject/ns/${var.namespace_prefix}${var.app_id}/sa/runtime"
      ])
    )
    error_message = "Only the runtime service account's Workload Identity principal may read exactly the named secrets."
  }
}

run "refuses_a_secret_resource_name" {
  command = plan
  variables {
    backend_service_name = ""
    runtime_secret_ids   = ["projects/example/secrets/token"]
  }
  expect_failures = [var.runtime_secret_ids]
}

run "cli_login_is_absent_by_default" {
  command = plan
  variables { backend_service_name = "" }
  assert {
    condition = (
      length(kubernetes_service_v1.cli_discovery) == 0 && length(kubernetes_manifest.cli_discovery) == 0 &&
      length(google_iap_settings.cli_login) == 0 && !contains(keys(kubernetes_config_map_v1.platform_contract.data), "CLI_DESKTOP_CLIENT")
    )
    error_message = "Ordinary apps must not publish CLI metadata or acquire a programmatic OAuth allowlist."
  }
}

run "cli_login_keeps_the_human_backend_and_bootstrap_path_separate" {
  command = plan
  variables {
    cli_desktop_client = { client_id = "123-desktop.apps.googleusercontent.com", client_secret = "synthetic-desktop-registration-value" }
  }
  override_data {
    target = data.google_compute_backend_service.app
    values = {
      generated_id = 5486495053471409653
      description  = "{\"kubernetes.io/service-name\":\"app-example/app\"}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }
  assert {
    condition = (
      kubernetes_manifest.cli_discovery[0].manifest.spec.iap.enabled == false &&
      kubernetes_manifest.backend_config.manifest.spec.iap.enabled == true &&
      kubernetes_ingress_v1.app.spec[0].default_backend[0].service[0].name == "app" &&
      length([for path in kubernetes_ingress_v1.app.spec[0].rule[0].http[0].path : path if path.backend[0].service[0].name == "cli-discovery"]) == 1 &&
      length([for path in kubernetes_ingress_v1.app.spec[0].rule[0].http[0].path : path if path.backend[0].service[0].name == "cli-discovery" && path.path == "/.well-known/day2-cli.json" && path.path_type == "Exact"]) == 1
    )
    error_message = "Only the exact public bootstrap path may reach the non-IAP backend; human routes must retain their IAP default."
  }
  assert {
    condition = (
      google_iap_settings.cli_login[0].name == "projects/123456789012/iap_web/compute/services/5486495053471409653" &&
      toset(google_iap_settings.cli_login[0].access_settings[0].oauth_settings[0].programmatic_clients) == toset([var.cli_desktop_client.client_id]) &&
      jsondecode(kubernetes_config_map_v1.platform_contract.data["CLI_DESKTOP_CLIENT"]) == var.cli_desktop_client &&
      toset(google_iap_web_backend_service_iam_binding.app_access[0].members) == toset(var.iap_members)
    )
    error_message = "The exact company desktop client must be selected on this human backend and in runtime metadata, without changing human IAM membership."
  }
}

run "cli_login_requires_a_resolved_human_backend" {
  command = plan
  variables {
    backend_service_name = ""
    cli_desktop_client   = { client_id = "123-desktop.apps.googleusercontent.com", client_secret = "synthetic-desktop-registration-value" }
  }
  expect_failures = [kubernetes_config_map_v1.platform_contract]
}

run "cli_login_refuses_arbitrary_client_destinations" {
  command = plan
  variables {
    cli_desktop_client = { client_id = "https://evil.example/client", client_secret = "synthetic-desktop-registration-value" }
  }
  override_data {
    target = data.google_compute_backend_service.app
    values = {
      generated_id = 1
      description  = "{\"kubernetes.io/service-name\":\"app-example/app\"}"
      iap          = [{ enabled = true, oauth2_client_id = "", oauth2_client_secret = "", oauth2_client_secret_sha256 = "" }]
    }
  }
  expect_failures = [var.cli_desktop_client]
}

run "cli_login_refuses_malformed_registration_values" {
  command = plan
  variables {
    backend_service_name = ""
    cli_desktop_client   = { client_id = "123-desktop.apps.googleusercontent.com", client_secret = "short" }
  }
  expect_failures = [var.cli_desktop_client]
}
