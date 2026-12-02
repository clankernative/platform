# Offline: the google provider is mocked.
mock_provider "google" {}

variables {
  project_id        = "example-project"
  region            = "us-central1"
  state_bucket_name = "example-project-tofu-state"
  state_prefixes = {
    foundation = "foundation/"
    cluster    = "platform/cluster/"
    tenancy    = "platform/tenancy/"
    app        = "platform/app/"
    day2       = "day2/"
  }
  state_writer_members = ["serviceAccount:apply@example-project.iam.gserviceaccount.com"]
  state_reader_members = ["user:operator@example.com"]
}

run "state_bucket_is_private_versioned_and_kept" {
  command = plan

  assert {
    condition = (
      google_storage_bucket.opentofu_state.name == "example-project-tofu-state" &&
      google_storage_bucket.opentofu_state.location == "us-central1" &&
      google_storage_bucket.opentofu_state.storage_class == "STANDARD" &&
      google_storage_bucket.opentofu_state.uniform_bucket_level_access == true &&
      google_storage_bucket.opentofu_state.public_access_prevention == "enforced" &&
      google_storage_bucket.opentofu_state.force_destroy == false &&
      google_storage_bucket.opentofu_state.versioning[0].enabled == true
    )
    error_message = "state bucket: uniform access, public access prevented, versioned, never force-destroyed"
  }

  assert {
    condition = google_storage_bucket.opentofu_state.labels == tomap({
      managed_by  = "opentofu"
      stack       = "foundation"
      environment = "prod"
    })
    error_message = "state bucket labels match the live bucket"
  }

  assert {
    condition = toset([
      for config in google_project_iam_audit_config.storage.audit_log_config : config.log_type
    ]) == toset(["ADMIN_READ", "DATA_READ", "DATA_WRITE"])
    error_message = "storage audit logs cover admin reads and data reads and writes"
  }
}

run "enables_exactly_the_day2_apis" {
  command = plan

  assert {
    condition = toset(keys(google_project_service.api)) == toset([
      "artifactregistry.googleapis.com",
      "compute.googleapis.com",
      "container.googleapis.com",
      "gkebackup.googleapis.com",
      "iam.googleapis.com",
      "iamcredentials.googleapis.com",
      "iap.googleapis.com",
      "secretmanager.googleapis.com",
      "serviceusage.googleapis.com",
      "storage.googleapis.com",
      "sts.googleapis.com",
    ])
    error_message = "the API set is the one the day2 stacks use"
  }

  assert {
    condition     = alltrue([for api in google_project_service.api : api.disable_on_destroy == false])
    error_message = "no API is ever disabled by this root"
  }
}

run "selected_audit_api_preserves_the_foundation_contract" {
  command = plan

  variables {
    enable_cloud_asset_api = true
  }

  assert {
    condition = (
      length(google_project_service.api) == 12 &&
      google_project_service.api["cloudasset.googleapis.com"].project == "example-project" &&
      google_project_service.api["cloudasset.googleapis.com"].disable_on_destroy == false &&
      contains(output.enabled_apis, "cloudasset.googleapis.com")
    )
    error_message = "the selected audit API is enabled in the query project and is never disabled on destroy"
  }

  assert {
    condition = (
      google_storage_bucket.opentofu_state.name == "example-project-tofu-state" &&
      length(google_storage_bucket_iam_binding.state_object_writers) == 5 &&
      length(google_storage_bucket_iam_binding.state_object_readers) == 5 &&
      alltrue([for binding in google_storage_bucket_iam_binding.state_object_writers :
      binding.members == toset(["serviceAccount:apply@example-project.iam.gserviceaccount.com"])]) &&
      alltrue([for binding in google_storage_bucket_iam_binding.state_object_readers :
      binding.members == toset(["user:operator@example.com"])])
    )
    error_message = "selecting audit metadata does not change the state bucket or its selected readers and writers"
  }
}

run "state_access_is_per_prefix" {
  command = plan

  assert {
    condition = (
      toset(keys(google_storage_bucket_iam_binding.state_object_writers)) == toset(["foundation", "cluster", "tenancy", "app", "day2"]) &&
      toset(keys(google_storage_bucket_iam_binding.state_object_readers)) == toset(["foundation", "cluster", "tenancy", "app", "day2"])
    )
    error_message = "one reader and one writer binding per state prefix"
  }

  assert {
    condition = alltrue([
      for key, binding in google_storage_bucket_iam_binding.state_object_writers :
      binding.role == "roles/storage.objectAdmin" &&
      binding.members == toset(["serviceAccount:apply@example-project.iam.gserviceaccount.com"]) &&
      binding.condition[0].title == "write_${key}_state"
    ])
    error_message = "writers get object admin under their own condition"
  }

  assert {
    condition = alltrue([
      for key, binding in google_storage_bucket_iam_binding.state_object_readers :
      binding.role == "roles/storage.objectViewer" &&
      binding.members == toset(["user:operator@example.com"]) &&
      binding.condition[0].title == "read_${key}_state"
    ])
    error_message = "readers get object viewer only"
  }

  assert {
    condition = (
      google_storage_bucket_iam_binding.state_object_writers["cluster"].condition[0].expression ==
      "resource.name.startsWith('projects/_/buckets/example-project-tofu-state/objects/platform/cluster/')" &&
      google_storage_bucket_iam_binding.state_object_writers["cluster"].condition[0].description ==
      "CI-only write access to remote OpenTofu state objects under platform/cluster/" &&
      google_storage_bucket_iam_binding.state_object_readers["cluster"].condition[0].description ==
      "Read-only access to remote OpenTofu state objects under platform/cluster/"
    )
    error_message = "conditions keep the exact text the live bindings were created with"
  }
}

run "no_readers_means_no_reader_bindings" {
  command = plan

  variables {
    state_reader_members = []
  }

  assert {
    condition     = length(google_storage_bucket_iam_binding.state_object_readers) == 0
    error_message = "an empty reader list creates no empty-member bindings"
  }
}

run "shared_secrets_are_containers" {
  command = plan

  assert {
    condition     = google_secret_manager_secret.cloudflare_api_token.secret_id == "cloudflare-api-token"
    error_message = "the shared secret id other stacks and bootstrap look up"
  }
}

# Without forge.oidc the renderer sets neither app CI variable: no pool, no
# provider, and the rest of the root exactly as before.
run "app_ci_is_off_without_forge_oidc" {
  command = plan

  assert {
    condition = (
      length(google_iam_workload_identity_pool.app_ci) == 0 &&
      length(google_iam_workload_identity_pool_provider.app_ci) == 0 &&
      length(google_iam_workload_identity_pool_provider.app_ci_pull_request) == 0 &&
      length(google_project_service.api) == 11 &&
      length(google_storage_bucket_iam_binding.state_object_writers) == 5
    )
    error_message = "without app_ci the root creates no federation and nothing else changes"
  }
}

run "app_ci_admits_main_pushes_and_dispatches_of_the_required_workflow" {
  command = plan

  variables {
    app_ci = {
      issuer_uri = "https://oidc.example.com"
      repository = "tools/day2-ci"
    }
    app_ci_forge = {
      repository_id = "412"
      owner_id      = "74"
    }
  }

  override_resource {
    target = google_iam_workload_identity_pool.app_ci
    values = {
      name = "projects/123456789012/locations/global/workloadIdentityPools/day2-ci"
    }
  }

  assert {
    condition = (
      length(google_iam_workload_identity_pool.app_ci) == 1 &&
      google_iam_workload_identity_pool.app_ci[0].project == "example-project" &&
      google_iam_workload_identity_pool.app_ci[0].workload_identity_pool_id == "day2-ci" &&
      google_iam_workload_identity_pool_provider.app_ci[0].project == "example-project" &&
      google_iam_workload_identity_pool_provider.app_ci[0].workload_identity_pool_id == "day2-ci" &&
      google_iam_workload_identity_pool_provider.app_ci[0].workload_identity_pool_provider_id == "gitea"
    )
    error_message = "one pool, day2-ci, whose push provider is gitea"
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.app_ci[0].attribute_condition == "assertion.is_scoped == 'true' && assertion.workflow_repository_id == '412' && assertion.repository_owner_id == '74' && assertion.workflow_ref.startsWith('tools/day2-ci/.gitea/scoped_workflows/verification.yml@') && assertion.event_name in ['push', 'workflow_dispatch'] && assertion.ref == 'refs/heads/main'"
    error_message = "only the pinned scoped verification workflow on main, triggered by a push or manual dispatch"
  }

  assert {
    condition = google_iam_workload_identity_pool_provider.app_ci[0].attribute_mapping == tomap({
      "google.subject"          = "'gitea:' + assertion.sub"
      "attribute.repository_id" = "assertion.repository_id"
    })
    error_message = "the subject and the consuming repository's id, nothing else"
  }

  assert {
    condition = (
      google_iam_workload_identity_pool_provider.app_ci[0].oidc[0].issuer_uri == "https://oidc.example.com" &&
      google_iam_workload_identity_pool_provider.app_ci[0].oidc[0].allowed_audiences == tolist([
        "https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/day2-ci/providers/gitea",
      ])
    )
    error_message = "the forge.oidc issuer, and only the canonical provider URL ci store requests as its audience"
  }
}

run "app_ci_pull_request_provider_admits_only_pull_requests_under_their_own_attribute" {
  command = plan

  variables {
    app_ci = {
      issuer_uri = "https://oidc.example.com"
      repository = "tools/day2-ci"
    }
    app_ci_forge = {
      repository_id = "412"
      owner_id      = "74"
    }
  }

  override_resource {
    target = google_iam_workload_identity_pool.app_ci
    values = {
      name = "projects/123456789012/locations/global/workloadIdentityPools/day2-ci"
    }
  }

  assert {
    condition = (
      length(google_iam_workload_identity_pool_provider.app_ci_pull_request) == 1 &&
      google_iam_workload_identity_pool_provider.app_ci_pull_request[0].project == "example-project" &&
      google_iam_workload_identity_pool_provider.app_ci_pull_request[0].workload_identity_pool_id == "day2-ci" &&
      google_iam_workload_identity_pool_provider.app_ci_pull_request[0].workload_identity_pool_provider_id == "gitea-pr"
    )
    error_message = "a second provider in day2-ci, gitea-pr"
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.app_ci_pull_request[0].attribute_condition == "assertion.is_scoped == 'true' && assertion.workflow_repository_id == '412' && assertion.repository_owner_id == '74' && assertion.workflow_ref.startsWith('tools/day2-ci/.gitea/scoped_workflows/verification.yml@') && assertion.event_name == 'pull_request' && assertion.ref.startsWith('refs/pull/')"
    error_message = "only the scoped verification workflow of the pinned day2-ci, in the pinned org, on a pull request"
  }

  # A principal set names an attribute of the whole pool: mapping
  # attribute.repository_id here would let a pull request token match the
  # push grant.
  assert {
    condition = (
      google_iam_workload_identity_pool_provider.app_ci_pull_request[0].attribute_mapping == tomap({
        "google.subject"                       = "'gitea:' + assertion.sub"
        "attribute.pull_request_repository_id" = "assertion.repository_id"
      }) &&
      !contains(keys(google_iam_workload_identity_pool_provider.app_ci_pull_request[0].attribute_mapping), "attribute.repository_id")
    )
    error_message = "the subject and the consuming repository's id under its own attribute, never attribute.repository_id"
  }

  assert {
    condition = (
      google_iam_workload_identity_pool_provider.app_ci_pull_request[0].oidc[0].issuer_uri == "https://oidc.example.com" &&
      google_iam_workload_identity_pool_provider.app_ci_pull_request[0].oidc[0].allowed_audiences == tolist([
        "https://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/day2-ci/providers/gitea-pr",
      ])
    )
    error_message = "the forge.oidc issuer, and only its own canonical provider URL, never the push provider's"
  }
}

run "refuses_app_ci_without_its_forge_ids" {
  command = plan

  variables {
    app_ci = {
      issuer_uri = "https://oidc.example.com"
      repository = "tools/day2-ci"
    }
  }

  expect_failures = [var.app_ci_forge]
}

run "refuses_forge_ids_without_app_ci" {
  command = plan

  variables {
    app_ci_forge = {
      repository_id = "412"
      owner_id      = "74"
    }
  }

  expect_failures = [var.app_ci_forge]
}

run "refuses_another_ci_repository" {
  command = plan

  variables {
    app_ci = {
      issuer_uri = "https://oidc.example.com"
      repository = "tools/links"
    }
    app_ci_forge = {
      repository_id = "412"
      owner_id      = "74"
    }
  }

  expect_failures = [var.app_ci]
}

run "refuses_an_issuer_with_a_path" {
  command = plan

  variables {
    app_ci = {
      issuer_uri = "https://oidc.example.com/token"
      repository = "tools/day2-ci"
    }
    app_ci_forge = {
      repository_id = "412"
      owner_id      = "74"
    }
  }

  expect_failures = [var.app_ci]
}

run "refuses_a_malformed_forge_id" {
  command = plan

  variables {
    app_ci = {
      issuer_uri = "https://oidc.example.com"
      repository = "tools/day2-ci"
    }
    app_ci_forge = {
      repository_id = "0"
      owner_id      = "74"
    }
  }

  expect_failures = [var.app_ci_forge]
}

run "declares_only_project_layer_types" {
  command = plan

  module {
    source = "./tests/source-scan"
  }

  assert {
    condition = output.resource_types == toset([
      "google_iam_workload_identity_pool",
      "google_iam_workload_identity_pool_provider",
      "google_project_iam_audit_config",
      "google_project_service",
      "google_secret_manager_secret",
      "google_storage_bucket",
      "google_storage_bucket_iam_binding",
    ])
    error_message = "the root declares only the project layer's resource types, app CI's federation included"
  }

  # App CI's pool federates and nothing more: no service account to impersonate
  # and no grant, here or anywhere else in this root.
  assert {
    condition = length(setintersection(output.resource_types, toset([
      "terraform_data",
      "google_project_iam_custom_role",
      "google_project_iam_member",
      "google_service_account",
      "google_service_account_iam_member",
      "google_service_account_iam_binding",
      "google_iam_deny_policy",
      "google_logging_project_sink",
      "google_apikeys_key",
      "google_storage_bucket_iam_member",
    ]))) == 0
    error_message = "no resource type from outside the project layer (CI service accounts and their impersonation, mirrors, FCM role, deny guardrail, log sink, Maps key, catalog bookkeeping)"
  }

  assert {
    condition     = length(output.data_sources) == 0 && length(output.modules) == 0
    error_message = "no data sources or child modules"
  }
}

run "refuses_prefix_without_trailing_slash" {
  command = plan

  variables {
    state_prefixes = { day2 = "day2" }
  }

  expect_failures = [var.state_prefixes]
}

run "refuses_malformed_member" {
  command = plan

  variables {
    state_writer_members = ["apply@example-project.iam.gserviceaccount.com"]
  }

  expect_failures = [var.state_writer_members]
}

run "refuses_no_writers" {
  command = plan

  variables {
    state_writer_members = []
  }

  expect_failures = [var.state_writer_members]
}
