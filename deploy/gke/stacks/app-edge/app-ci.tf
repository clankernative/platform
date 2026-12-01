# App CI's results (docs/INSTANCE.md, "App CI"): the bucket the required org
# workflow's store step writes this app's checked artifact and receipt to, for
# each push to main of the app's repository, and below pr/ for each of its
# pull request runs that built.
#
# Only runs of the app's own repository, federated through the instance's
# day2-ci pool (project root), may create objects here: push runs on main
# anywhere, and read them too; pull request runs only below pr/, through an
# IAM condition on the object name, which the bucket's uniform bucket-level
# access makes possible. A pull request can also read a main receipt or
# artifact by name. The apply identity reads objects when it builds
# candidates; a deploy never names one below pr/.
# Uploads are write-once and no grant here overwrites or deletes an object;
# lifecycle deletes each one 30 days after it was written. No versioning and no
# soft delete keep a deleted object.
#
# Without forge.oidc, app_ci is null and nothing here exists. Once the bucket
# exists it keeps prevent_destroy: its global name must never be released for
# another project to take while a build may still read it.

locals {
  # The project root's derived pool, day2-ci; one principal set per repository
  # id and provider: the push provider maps attribute.repository_id, the pull
  # request provider attribute.pull_request_repository_id.
  app_ci_store_member        = var.app_ci_forge == null ? "" : "principalSet://iam.googleapis.com/projects/${var.project_number}/locations/global/workloadIdentityPools/day2-ci/attribute.repository_id/${var.app_ci_forge.repository_id}"
  app_ci_pull_request_member = var.app_ci_forge == null ? "" : "principalSet://iam.googleapis.com/projects/${var.project_number}/locations/global/workloadIdentityPools/day2-ci/attribute.pull_request_repository_id/${var.app_ci_forge.repository_id}"
}

resource "google_storage_bucket" "app_ci" {
  count = var.app_ci == null ? 0 : 1

  name                        = var.app_ci.bucket
  project                     = var.project_id
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = false
  }

  soft_delete_policy {
    retention_duration_seconds = 0
  }

  lifecycle_rule {
    condition {
      age = 30
    }

    action {
      type = "Delete"
    }
  }

  labels = {
    app        = var.app_id
    managed_by = "opentofu"
    purpose    = "day2-ci"
  }

  lifecycle {
    prevent_destroy = true
  }
}

# The store step creates objects with ifGenerationMatch=0; the app's own runs
# may also read its stored results. Neither role overwrites or deletes.
resource "google_storage_bucket_iam_member" "app_ci_store" {
  for_each = var.app_ci == null ? toset([]) : toset(["roles/storage.objectCreator", "roles/storage.objectViewer"])

  bucket = google_storage_bucket.app_ci[0].name
  role   = each.value
  member = local.app_ci_store_member
}

# A pull request run's store step creates its objects below pr/ only.
# Main's push run reads pr/ with its own objectViewer grant above.
resource "google_storage_bucket_iam_member" "app_ci_pull_request_store" {
  count = var.app_ci == null ? 0 : 1

  bucket = google_storage_bucket.app_ci[0].name
  role   = "roles/storage.objectCreator"
  member = local.app_ci_pull_request_member

  condition {
    title       = "pull-request-results"
    description = "Pull request runs create results only below pr/."
    expression  = "resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.app_ci[0].name}/objects/pr/\")"
  }
}

resource "google_storage_bucket_iam_member" "app_ci_pull_request_read_main" {
  count = var.app_ci == null ? 0 : 1

  bucket = google_storage_bucket.app_ci[0].name
  role   = "roles/storage.objectViewer"
  member = local.app_ci_pull_request_member

  # The condition matches objects, never the bucket, so it does not grant
  # listing. ci reuse gets the merge base's run and attempt from the forge.
  condition {
    title       = "pull-request-read-main"
    description = "Pull request runs can read checked main results by name."
    expression  = "resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.app_ci[0].name}/objects/\") && !resource.name.startsWith(\"projects/_/buckets/${google_storage_bucket.app_ci[0].name}/objects/pr/\") && (resource.name.endsWith(\"/receipt.json\") || resource.name.endsWith(\"/artifact.tar.gz\"))"
  }
}

resource "google_storage_bucket_iam_member" "app_ci_reader" {
  count = var.app_ci == null ? 0 : 1

  bucket = google_storage_bucket.app_ci[0].name
  role   = "roles/storage.objectViewer"
  member = var.app_ci.reader
}
