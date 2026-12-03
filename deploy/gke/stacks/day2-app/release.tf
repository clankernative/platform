# Installation still owns namespace, identity, storage, edge and pod guardrails.
# Once enabled on an installed workload, take software fields from the live
# release instead of restoring the bootstrap candidate during an infra apply.
# That includes everything provider-credential registration derives from the
# released instance: its image, its metadata ConfigMap and the files it copies.
variable "release_managed" {
  description = "Hand software deployment to day2-gke-release on an already installed app-call workload. Bootstrap with false, then enable. Provider credentials keep their installed key set while enabled; OAuth runtime is not in this release profile."
  type        = bool
  default     = false
}

variable "selected_rolling_release" {
  description = "The ready rolling selection checked by the instance planner for the existing Deployment."
  type = object({
    controller_uid  = string
    pvc_uid         = string
    request_id      = string
    request_digest  = string
    instance_digest = string
  })
  default = null
}

data "kubernetes_resource" "selected_rolling_claim" {
  count       = var.selected_rolling_release == null ? 0 : 1
  api_version = "v1"
  kind        = "PersistentVolumeClaim"
  metadata {
    name      = local.pvc_name
    namespace = var.namespace
  }
}

# The live workload, read for every app: a list, so the first install (no
# StatefulSet yet) reads empty instead of failing.
data "kubernetes_resources" "workload" {
  api_version    = "apps/v1"
  kind           = var.rolling_deploys ? "Deployment" : "StatefulSet"
  namespace      = var.namespace
  field_selector = "metadata.name=${local.workload_name}"
}

locals {
  # Null before the first install.
  live                      = try(one(data.kubernetes_resources.workload.objects), null)
  activation_checkpoint_raw = try(local.live.metadata.annotations["day2.dev/activation"], null)
  activation_checkpoint     = try(jsondecode(local.activation_checkpoint_raw), null)
  activation_blocked = local.activation_checkpoint_raw != null && !try(
    local.activation_checkpoint.format == 1 && contains(["restored", "activated"], local.activation_checkpoint.phase),
  false)
  # The image the live workload runs. An initialized app's day2-serve admits and
  # upgrades its store when it starts, so any other image (a new artifact, or
  # the same artifact over another platform build's runtime) is rolled onto it
  # only after `day2 platform maintain activate` rehearsed that admission on a
  # copy of the store, activated the image's artifact and stamped the image.
  live_image = try(one([
    for container in local.live.spec.template.spec.containers : container.image if container.name == "day2"
  ]), null)
  # `day2 platform maintain activate` leaves the app at zero replicas and
  # stamps the image whose artifact its database now runs. Until the workload is
  # rolled to it, the live (old) image must not restart on the migrated state. A
  # stamp equal to the live image is inert.
  activated_image    = try(local.live.metadata.annotations["day2.dev/activated-image"], null)
  activation_pending = local.activated_image != null && local.activated_image != local.live_image
  # A release-managed workload waits for day2-gke-release at its live replicas;
  # an infrastructure apply never starts the old image. Otherwise the profile's one.
  replicas = var.release_managed && local.activation_pending ? local.live.spec.replicas : 1

  released = var.release_managed ? local.live : null
  # day2.dev/activated-image: `day2 platform maintain activate` stamps it and
  # the release that rolls the workload to that image removes it. A directly
  # deployed app never declares it: the kubernetes provider removes annotations
  # the stack does not declare, so the apply that rolls the workload to the
  # activated image consumes the stamp too. Were it kept, it would equal the
  # live image and be inert.
  # Keep the durable checkpoint for managed and direct deployments. An active
  # checkpoint blocks plans below; a completed one remains recovery evidence.
  release_annotations = merge(local.activation_checkpoint_raw == null ? {} : {
    "day2.dev/activation"                                       = local.activation_checkpoint_raw
    }, var.release_managed ? merge({ "day2.dev/release-managed" = "true" }, {
      for key, value in try(local.released.metadata.annotations, {}) : key => value
      if contains(["day2.dev/release-effect", "day2.dev/release-id", "day2.dev/activated-image", "day2.dev/rollout"], key)
  }) : {})
  release_template_annotations = var.release_managed ? {
    for key, value in local.released.spec.template.metadata.annotations : key => value
    if contains(["day2.dev/artifact", "day2.dev/instance-sha256", "day2.dev/release-id", "day2.dev/credentials-sha256"], key)
  } : {}
  release_image = var.release_managed ? one([
    for container in local.released.spec.template.spec.containers : container.image if container.name == "day2"
  ]) : var.image
  release_artifact = var.release_managed ? local.released.spec.template.metadata.annotations["day2.dev/artifact"] : "sha256:${var.artifact_id}"
  release_instance = var.release_managed ? one([
    for volume in local.released.spec.template.spec.volumes : volume.configMap.name if volume.name == "instance"
  ]) : kubernetes_config_map_v1.instance.metadata[0].name

  # The release owns these; null when the live workload has no credentials.
  release_credential_image = try(one([
    for init in local.released.spec.template.spec.initContainers : init.image if init.name == "credential-registration"
  ]), null)
  release_credential_args = try(one([
    for init in local.released.spec.template.spec.initContainers : init.args if init.name == "credential-registration"
  ]), null)
  release_credential_files = try(one([
    for init in local.released.spec.template.spec.initContainers : init.command if init.name == "credential-files"
  ]), null)
  release_credential_keys = try([
    for source in local.release_credential_files : trimprefix(source, "${local.credential_source_dir}/")
    if startswith(source, "${local.credential_source_dir}/")
  ], [])
  release_credential_metadata = try(one([
    for volume in local.released.spec.template.spec.volumes : volume.configMap.name if volume.name == "credential-metadata"
  ]), null)
  release_credential_sources = try(one([
    for volume in local.released.spec.template.spec.volumes : volume.csi.volumeAttributes.secretProviderClass if volume.name == "credential-sources"
  ]), null)
}

resource "terraform_data" "release_admission" {
  depends_on = [terraform_data.native_admission]
  lifecycle {
    precondition {
      condition = var.selected_rolling_release == null || try(
        var.rolling_deploys && var.release_managed &&
        local.live.metadata.uid == var.selected_rolling_release.controller_uid &&
        local.live.spec.replicas == 1 && local.live.status.replicas == 1 &&
        local.live.status.observedGeneration == local.live.metadata.generation &&
        local.live.status.updatedReplicas == 1 && local.live.status.availableReplicas == 1 &&
        data.kubernetes_resource.selected_rolling_claim[0].object.metadata.uid == var.selected_rolling_release.pvc_uid &&
        data.kubernetes_resource.selected_rolling_claim[0].object.status.phase == "Bound" &&
        one([for volume in local.live.spec.template.spec.volumes : volume.persistentVolumeClaim.claimName if volume.name == "state"]) == local.pvc_name &&
        local.live.metadata.annotations["day2.dev/rollout"] == var.selected_rolling_release.request_id &&
        local.release_image == var.image &&
        local.release_artifact == "sha256:${var.artifact_id}" &&
        local.live.spec.template.metadata.annotations["day2.dev/instance-sha256"] == trimprefix(var.selected_rolling_release.instance_digest, "sha256:") &&
        local.release_instance == "day2-rollout-${substr(sha256(var.selected_rolling_release.request_id), 0, 16)}-instance" &&
        can(regex("^sha256:[0-9a-f]{64}$", var.selected_rolling_release.request_digest)),
        false
      )
      error_message = "The live Deployment does not match the saved rolling selection. Finish the exact rollout before reconciling infrastructure."
    }

    precondition {
      condition     = try(local.live.metadata.annotations["day2.dev/runtime-pair"], null) == null
      error_message = "A runtime handoff owns this Deployment. Resume the saved runtime-rollout before applying infrastructure."
    }

    precondition {
      condition = local.runtime_pair_selection == null || try(
        local.runtime_pair_enabled &&
        local.runtime_pair_selection == substr(sha256(local.live.metadata.annotations["day2.dev/rollout"]), 0, 16) &&
        local.release_instance == "day2-pair-${local.runtime_pair_selection}-selection" &&
        jsonencode(local.runtime_pair_container.args) == jsonencode(local.runtime_pair_args) &&
        one([for v in local.live.spec.template.spec.volumes : v.configMap.name if v.name == "runtime-pair"]) == local.release_instance &&
        toset([for mount in local.runtime_pair_container.volumeMounts : mount.subPath if
          mount.name == "runtime-pair" && mount.readOnly && mount.mountPath == "/run/day2-pair/${mount.subPath}"
        ]) == toset(local.runtime_pair_files) &&
        can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", local.runtime_pair_node)) &&
        length(try(local.runtime_pair_term.matchExpressions, [])) == 0 &&
        alltrue([for f in local.runtime_pair_term.matchFields :
          f.key == "metadata.name" && f.operator == "In" && one(f.values) == local.runtime_pair_node
        ]),
        false
      )
      error_message = "The adopted runtime requires its release-managed rolling template, exact selection mounts and same-node constraint."
    }

    precondition {
      condition     = !local.activation_blocked
      error_message = "${var.app_id}: an activation checkpoint is active or unrecognized. Complete or recover the exact saved activation before planning infrastructure for this app; do not remove the checkpoint or restart its old image."
    }
    # A directly deployed app is rolled by this apply, so it must roll exactly
    # the image `maintain activate` stamped, or wait.
    precondition {
      condition     = local.native_enabled || var.release_managed || !local.activation_pending || local.activated_image == var.image
      error_message = "${var.app_id}: `day2 platform maintain activate` activated ${coalesce(local.activated_image, "-")} and stopped ${local.workload_name}; its database no longer runs the deployed build. Set image (and its artifact_id) to that build and apply again."
    }

    # Native mode never opens/upgrades that ordinary database. Its mandatory
    # existing-file Runtime consumes the actual enrolled App/Controller first
    # holder and current admission instead. Complete native deployment inputs
    # are checked above, while native code alone supplies that authority. This
    # preserves the workload UID; no fabricated migration stamp or STS recreate.
    # Ordinary mode may not roll to an image nothing has activated: even
    # with the same artifact_id, another image runs another platform build's
    # day2-serve, whose store admission and upgrades only `maintain activate`
    # rehearses before it starts on the store.
    precondition {
      condition     = var.rolling_deploys || local.native_enabled || var.release_managed || local.activation_pending || local.live == null || local.live_image == var.image
      error_message = "${var.app_id}: ${local.workload_name} runs ${coalesce(local.live_image, "-")}, not ${var.image}. Run `day2 platform maintain activate` with ${var.image} as the target first; it opens a copy of the store with that build before the app's database moves to it."
    }

    precondition {
      condition = !var.release_managed || try(
        (var.rolling_deploys || var.app_calls != null) && var.oauth_instance_json == null &&
        local.released.metadata.name == local.workload_name && local.released.metadata.namespace == var.namespace &&
        local.released.spec.template.metadata.annotations["day2.dev/installation"] == var.installation &&
        local.released.spec.template.metadata.annotations["day2.dev/environment"] == var.environment &&
        local.released.spec.template.metadata.annotations["day2.dev/app"] == var.app_id &&
        can(regex("^sha256:[0-9a-f]{64}$", local.release_artifact)) &&
        can(regex("@sha256:[0-9a-f]{64}$", local.release_image)) &&
        one([for container in local.released.spec.template.spec.containers : one([
          for entry in container.env : entry.value if entry.name == "DAY2_EXPECTED_ARTIFACT"
        ]) if container.name == "day2"]) == local.release_artifact,
      false)
      error_message = "Release handoff requires the installed single-app, two-key app-call profile (no OAuth runtime) with matching scope and immutable image/artifact guard."
    }

    # An infrastructure apply keeps the released registration image, metadata
    # and copied files, so it must not change what they register. Rotating or
    # adding a provider credential is not a release-managed change yet.
    precondition {
      condition = !var.release_managed || try(
        local.has_credentials == (local.release_credential_image != null) &&
        local.has_credentials == (local.release_credential_metadata != null) && (!local.has_credentials || (
          local.release_credential_image == local.release_image &&
          local.release_credential_sources == "${local.workload_name}-credentials" &&
          jsonencode(local.release_credential_args) == jsonencode(local.credential_registration_args) &&
          length(local.release_credential_keys) == length(local.credentials) &&
          toset(local.release_credential_keys) == toset([for credential in local.credentials : credential.key]) &&
          alltrue([for credential in local.credentials : can(regex("^projects/[0-9]+/", credential.secret_version))])
        )),
      false)
      error_message = "A release-managed workload keeps its installed provider credential set, registrant and released registration image, and names credential versions by project number. Disable release_managed to add, remove or rotate a provider credential."
    }
  }
}

check "maintenance_activation" {
  assert {
    condition     = !(var.release_managed && local.activation_pending)
    error_message = "${var.app_id}: activation of ${coalesce(local.activated_image, "-")} pending; replicas held at ${try(local.live.spec.replicas, 0)} until day2-gke-release rolls it."
  }
}
