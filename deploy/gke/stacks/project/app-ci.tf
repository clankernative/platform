# App CI's workload identity federation (docs/INSTANCE.md, "App CI"), once per
# instance. git-oidc mints the forge's Actions jobs their OIDC tokens. Two
# providers admit only the required org-scoped workflow of <org>/day2-ci, run
# for a repository in the instance's org, with the workflow's source and the
# org pinned by their native forge ids: `gitea` a push to the main branch,
# `gitea-pr` a pull request (git-oidc mints one only for a same-repository pull
# request run of a scoped workflow it grants exactly: workflow repository
# <org>/day2-ci, this audience and .gitea/scoped_workflows/verification.yml).
#
# The pool impersonates no service account and grants nothing itself. Each
# app's CI results bucket (app-edge) grants objects to principal sets of its
# own repository's id, so a run reaches only its own app's results. A principal
# set names an attribute of the whole pool, so the two providers map the
# repository's id to different attributes: a push run's to
# attribute.repository_id, which may create and read results anywhere in the
# bucket, a pull request run's to attribute.pull_request_repository_id, which
# may only create them below pr/. A pull request token therefore never matches
# the push grant.
#
# It is part of the project layer because it is the instance's identity, made
# once: applied first, so the pool exists before any app edge names its
# principal sets, and beside the IAM, STS and IAM credentials APIs it needs.
# The instance's own CI federation (deploy/integrations/gitea-instance-ci)
# stays opt-in and separate.
#
# Without forge.oidc, app_ci is null and nothing here exists.

locals {
  # InstanceSpec's derived pool and providers; the store step's audience names
  # the pool and the run event's provider.
  app_ci_pool_id                  = "day2-ci"
  app_ci_provider_id              = "gitea"
  app_ci_pull_request_provider_id = "gitea-pr"
  app_ci_workflow                 = var.app_ci == null ? "" : "${var.app_ci.repository}/.gitea/scoped_workflows/verification.yml@"
  # The claims both providers require: the scoped workflow of the pinned
  # day2-ci, in the pinned org.
  app_ci_scoped = var.app_ci == null ? [] : [
    "assertion.is_scoped == 'true'",
    "assertion.workflow_repository_id == '${var.app_ci_forge.repository_id}'",
    "assertion.repository_owner_id == '${var.app_ci_forge.owner_id}'",
    "assertion.workflow_ref.startsWith('${local.app_ci_workflow}')",
  ]
}

resource "google_iam_workload_identity_pool" "app_ci" {
  count = var.app_ci == null ? 0 : 1

  project                   = var.project_id
  workload_identity_pool_id = local.app_ci_pool_id
  display_name              = "day2 app CI"
  description               = "Runs of the required app workflow in ${var.app_ci.repository}: push runs on main and pull request runs, one principal set per app repository id and kind."

  depends_on = [google_project_service.api]
}

resource "google_iam_workload_identity_pool_provider" "app_ci" {
  count = var.app_ci == null ? 0 : 1

  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.app_ci[0].workload_identity_pool_id
  workload_identity_pool_provider_id = local.app_ci_provider_id
  display_name                       = "Gitea app CI"
  description                        = "Workflow tokens of ${var.app_ci.repository} (id ${var.app_ci_forge.repository_id}) for repositories of org id ${var.app_ci_forge.owner_id}."

  # The subject is gitea:repo:<org>/<app>:ref:refs/heads/main, at most 76 bytes
  # for a 24-byte org and a 20-byte app ID: under Google's 127-byte limit.
  attribute_mapping = {
    "google.subject"          = "'gitea:' + assertion.sub"
    "attribute.repository_id" = "assertion.repository_id"
  }

  # git-oidc mints is_scoped and the workflow_* claims from the run record; a
  # token without them is refused here.
  attribute_condition = join(" && ", concat(local.app_ci_scoped, [
    "assertion.event_name in ['push', 'workflow_dispatch']",
    "assertion.ref == 'refs/heads/main'",
  ]))

  oidc {
    issuer_uri = var.app_ci.issuer_uri
    # The canonical provider URL, which `day2 ci store` requests as its audience.
    allowed_audiences = ["https://iam.googleapis.com/${google_iam_workload_identity_pool.app_ci[0].name}/providers/${local.app_ci_provider_id}"]
  }
}

# Pull request runs of the same workflow, whose results only main's push run
# reuses, after binding each to its own head's source. It maps the repository's
# id to its own attribute, never attribute.repository_id, which the push grant
# names pool-wide.
resource "google_iam_workload_identity_pool_provider" "app_ci_pull_request" {
  count = var.app_ci == null ? 0 : 1

  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.app_ci[0].workload_identity_pool_id
  workload_identity_pool_provider_id = local.app_ci_pull_request_provider_id
  display_name                       = "Gitea app CI pull requests"
  description                        = "Pull request workflow tokens of ${var.app_ci.repository} (id ${var.app_ci_forge.repository_id}) for repositories of org id ${var.app_ci_forge.owner_id}."

  # The subject is gitea:repo:<org>/<app>:ref:refs/pull/<number>/head, at most
  # 95 bytes for a 24-byte org, a 20-byte app ID and a 19-digit number: under
  # Google's 127-byte limit.
  attribute_mapping = {
    "google.subject"                       = "'gitea:' + assertion.sub"
    "attribute.pull_request_repository_id" = "assertion.repository_id"
  }

  attribute_condition = join(" && ", concat(local.app_ci_scoped, [
    "assertion.event_name == 'pull_request'",
    "assertion.ref.startsWith('refs/pull/')",
  ]))

  oidc {
    issuer_uri = var.app_ci.issuer_uri
    # Its own canonical provider URL, which `day2 ci store` requests for a
    # pull request run.
    allowed_audiences = ["https://iam.googleapis.com/${google_iam_workload_identity_pool.app_ci[0].name}/providers/${local.app_ci_pull_request_provider_id}"]
  }
}
