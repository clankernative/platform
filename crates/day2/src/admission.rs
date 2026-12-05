//! Compiler-enforced separation between authored applications and generated codecs.
//!
//! Two mandatory compiler checks use the same authored modules. The admission SDK
//! renames construction methods; only trusted generated code follows those names.
//! The normal SDK lacks the admission names. Authored code must typecheck against
//! both interfaces, so neither factory spelling is available to applications.
//! No authored Roc source is searched or rewritten, and generated implementations
//! and opaque representations remain the same in both profiles.

use crate::{output_schema, schema::Schema};
use anyhow::{Context, Result, ensure};
use day2_assets as assets;
use std::{fs, path::Path};

// These are exact edits to trusted SDK sources, not an application-language parser.
// An SDK change requires an explicit update here rather than silently weakening
// the restricted interface. Every other SDK byte is retained.
const FACTORIES: &[(&str, &str)] = &[
    (
        "CredentialMetadataAccess.roc",
        "\tdefine : Str -> CredentialMetadataAccess\n\tdefine = |credential_family| { family: credential_family, action: \"metadata\" }\n\n\tdefine_issue : Str -> CredentialMetadataAccess\n\tdefine_issue = |credential_family| { family: credential_family, action: \"issue\" }\n\n\tdefine_rotate : Str -> CredentialMetadataAccess\n\tdefine_rotate = |credential_family| { family: credential_family, action: \"rotate\" }\n\n\tdefine_revoke : Str -> CredentialMetadataAccess\n\tdefine_revoke = |credential_family| { family: credential_family, action: \"revoke\" }\n",
    ),
    (
        "Model.roc",
        "\tdefine : Str, Str, (Str -> Try(a, Str)), (a -> Str) -> Model(a)\n\tdefine = |model_name, prefix, decode, encoder| { name: model_name, prefix, decode, encode: encoder }\n",
    ),
    (
        "Input.roc",
        "\tdefine : Str, (Str -> Try(a, Str)), (a -> Str) -> Input(a)\n\tdefine = |input_name, decoder, encoder| { name: input_name, decoder, encoder }\n",
    ),
    (
        "Output.roc",
        "\tdefine : Str, (a -> Str) -> Output(a)\n\tdefine = |key, encoder| { key, encoder }\n",
    ),
    (
        "Field.roc",
        "\tdefine : Str -> Field(a)\n\tdefine = |field_name| { name: field_name, witness: [] }\n",
    ),
    (
        "Asset.roc",
        "\tdefine : Str -> Asset\n\tdefine = |asset_key| { key: asset_key }\n",
    ),
];

const SEALED: &[(&str, &str, &str)] = &[
    (
        "Connection.roc",
        "resolve",
        "b79b6f5f2d789837920c6c3102877b3ef61479415a3d85a4f1ea5c60994fb54b",
    ),
    (
        "ConnectionAccess.roc",
        "define",
        "3afad645a9729ae965fbb91acc17ee529e5f940464418b9a5eaa010c8a8838bb",
    ),
    (
        "ConnectionRequirement.roc",
        "",
        "3f684824313f32d39576c860022a12724fa148e7836403dec08148ddfeb1ac90",
    ),
    (
        "GoogleCalendar.roc",
        "list_events",
        "0cf174ecd525ca29728b55be4a6386d0feaaf98443e31ded535c62c51932ed67",
    ),
    (
        "GitlabProjects.roc",
        "",
        "99e92a091091b6f9e197f296eac6eb22723a487f7a2957829f81febc75f6b2b6",
    ),
    (
        "SecurityAction.roc",
        "define",
        "141a28a1825246247d4ef2ccfd7d3a17054c555a723cf3fc0dbb0b17600a1856",
    ),
    (
        "ProductReturnRef.roc",
        "define",
        "b778eb0fb0685f433cb932abc3f97c2e7848402278f64e9b623f0856ae3e82fe",
    ),
    (
        "InteractiveContext.roc",
        "from_context",
        "23e122f711e131180ba8191996772c41993fffc1e345ff25295e1d6449886527",
    ),
    (
        "Credential.roc",
        "",
        "5fc3e39507360a0423e5c070f2f78b7c31925e3589af3ba3f5305cf938671251",
    ),
    (
        "FreetoolExecutor.roc",
        "",
        "14f6bea669cc8f00e668f7dc57f833cd43edc245f498d13ec776a30275fad4ca",
    ),
    (
        "SlackWebhook.roc",
        "",
        "198ee562a477efee5d456d72a95fbf2d83674d8c59a0f8cfb512530150fbaec8",
    ),
    (
        "Ramp.roc",
        "",
        "d16c1f51fa93b557097dc9a377f35f21a41c02b88ae09390a5acf1fd9cc7cac2",
    ),
    (
        "Slack.roc",
        "",
        "bddae0f023114db9f74806a5e9dcae905b490dcc012a409060ed33641ef1ccaf",
    ),
    (
        "Snowflake.roc",
        "",
        "db87bb1fb394de8d5ec59f28026d3780c5cac493a9fa69f7ca7fa5763c4d3ba0",
    ),
    (
        "OpenAi.roc",
        "",
        "588a116a5536a68582bd21e7ff71322da636d72fa0898365e322db01eabc651c",
    ),
    (
        "GoogleDirectory.roc",
        "",
        "412a00e9ffc8988c224efb3da3fb96ed3f00e3fb0c58bfa966461687ee355767",
    ),
    (
        "WorkspaceDirectory.roc",
        "",
        "35150e9c7f4ca19459d8e9fdc5f9dd9a47bb4553bed5f1e4370e32476c4930e1",
    ),
    (
        "GoogleWorkspace.roc",
        "",
        "0ddcbc8e3c4ad5abb0f408db5c3c205cdeaf3d867fc8cf7666c36c6fabd7930c",
    ),
    (
        "Linear.roc",
        "",
        "f8695efa1f64c52898737f7369afead1fe4d298547fad77cbdca722623fae729",
    ),
    (
        "OperatorAlerts.roc",
        "",
        "883e696ac97640d73181b0f829a98a98b492c03534f36a6c28231fe94239c40c",
    ),
    (
        "Resource.roc",
        "token",
        "66b5198906b37de5e4e2539ceb86f66557e8b54bb691a2b55a52ebd3fd6dd0f7",
    ),
    (
        "Carta.roc",
        "",
        "ba0354ce03ffa7e9310f74b0599835538a943c51714b246b7af5ca442e557f6b",
    ),
    (
        "Audit.roc",
        "",
        "f404132bf8e805004716d8cccc4ecf2a48ec34d188b814a457b52620749a4fff",
    ),
    (
        "ObjectStore.roc",
        "",
        "e944b953ebf16fa5735c983e6928bdacac27b75002ad0ccd1ce43ade6aa2e1f1",
    ),
    (
        "GiteaActions.roc",
        "",
        "b31a62d8f671720124813ad2fc399ba2d7a1f418917585a46998f7f96013ac9f",
    ),
    (
        "GitHubActions.roc",
        "",
        "ec8b99e1af651a481cd15ac742038f8854cdba67ef9f8dc6ff37582da07447df",
    ),
    (
        "LinearWork.roc",
        "",
        "1e6178051dec13bb3e6d0f523b1bb84ca17f90ac3366627a16b336429c11e124",
    ),
    (
        "Predicate.roc",
        "define",
        "49e26c11f0c968381194e31b2feebc6689834015965f83592770ed2fe6b1091d",
    ),
    (
        "Order.roc",
        "define",
        "65da0bd2034c609ff2e10ac69cb35b316726647c880459229e6207c7804dd3a8",
    ),
    (
        "Selection.roc",
        "indexed",
        "f7f94d4f2a181a8fb789bb6cfd4bb91798aa4ca0993da64a01d76045cf3e7287",
    ),
    (
        "IndexedPage.roc",
        "define",
        "cccbb1c2cfdcd6c5185ca9067a1d16fe10c2c1f848cc5c095dd54e4e980a7391",
    ),
    (
        "Query.roc",
        "",
        "c78f76f6425f6d657b338f2bb5887a06073d80fbca104a9d57ef6aea33ed7777",
    ),
    (
        "Api.roc",
        "",
        "460eb0ee59968979a74e4768964aa7e09425437e2ee8049d6db7867ddf7690b5",
    ),
    (
        "Effects.roc",
        "program",
        "3f8b36149e329a52cf7ebacd57a7909232e443a64e1b039b60cd6f9323c4e795",
    ),
    (
        "Notifications.roc",
        "",
        "7c81817aa1d71f517ea5c375dfdc6971e6e874e1d86eb6a49245cc3f931bd134",
    ),
    (
        "Handler.roc",
        "program",
        "bba8c429f8d793398dbdf267d6ce5ea889c9507477a13d311fa9e589a341f6e9",
    ),
    (
        "Observe.roc",
        "program",
        "a99390e8fc67c05209ca9d87a378e6e53d596ff938bdf235772cbdb3b4aa3ab0",
    ),
    (
        "Failure.roc",
        "define",
        "7986ca8c11501d56f18c0bba6a1b6b837bd1494535b54cc8f15a652f68fcaf09",
    ),
    (
        "Text.roc",
        "from_spec",
        "afbe0661da55fb9bad5b21a13bc1439eeea10dfa742fb093fd29a9083650bda4",
    ),
    (
        "Path.roc",
        "define",
        "585a7c2acafb4c14c6ad9850b00bfb5b7a779cd266a7a71a30526916c34aeb6c",
    ),
    (
        "Write.roc",
        "define",
        "c6fdb87639a336fcae4d7e11eaffe9cae4b62d77a6382c6f0e434a839a38c793",
    ),
    (
        "Read.roc",
        "define",
        "41bfd9c9ab216f3fd575b6ee487ab01b0682461b554cb5171d379d4dc6e2a56c",
    ),
    (
        "CommandBinding.roc",
        "define",
        "e8e7c67e712d503d6b4bd50a9b67d5c584d4020274feea5a38dd1ec75ab7b83a",
    ),
    (
        "QueryBinding.roc",
        "define",
        "9369fa928c6c2dcd5ee525c5a6c5a4a009e852373446ffe585ad6ff64e5f33cc",
    ),
    (
        "Context.roc",
        "from_wire",
        "3cfa16ca524528cedbdafcdcc4b7feaeb66db920b3806b0023831b6b2d0d4fa5",
    ),
    (
        "Product.roc",
        "step",
        "70ea8aa49599a5ed455e651a3dc9dbf81770ad647d5e5a045bfdc6ac0d7b48ef",
    ),
    (
        "Tx.roc",
        "evaluate",
        "563be3ee5d6b0b4ea2c859be028fc62f8a653ab48a998bb699888b4985581b48",
    ),
    (
        "Operation.roc",
        "",
        "f6f80b48d57038bcc229f6fc84932eb7abb2498eb76f118ce2c4b6ca673dffd7",
    ),
];

/// Every construction call the restricted profile renames, as (owner, method).
///
/// A sealed module's own definitions are renamed by the per-module arms below;
/// these are the *call sites*, and they are what a module written against the
/// normal SDK spells. The restricted profile does not define the original
/// spellings, so a module carrying one of these must be rewritten or it cannot
/// compile — which is why `a_module_the_admission_stage_copies_verbatim_cannot_
/// use_a_restricted_name` reads this same table rather than a second copy of it.
const RESTRICTED_CALLS: &[(&str, &str)] = &[
    ("ConnectionAccess", "define"),
    ("SecurityAction", "define"),
    ("ProductReturnRef", "define"),
    ("CredentialMetadataAccess", "define"),
    ("CredentialMetadataAccess", "define_issue"),
    ("CredentialMetadataAccess", "define_rotate"),
    ("CredentialMetadataAccess", "define_revoke"),
    ("InteractiveContext", "from_context"),
    ("Tx", "host_reject"),
    ("Tx", "from_host"),
    ("Tx", "begin_decision"),
    ("Tx", "invoke_command"),
    ("Tx", "begin_effects"),
    ("Tx", "begin_completion"),
    ("Tx", "capability"),
    ("Tx", "selection_page"),
    ("Handler", "program"),
    ("Effects", "program"),
    ("Effects", "capability"),
    ("Observe", "capability"),
    ("Effects", "from_host"),
    ("Observe", "from_host"),
    ("Resource", "token"),
];

pub fn reserved_module(name: &str) -> bool {
    crate::sdk::reserved_module(name)
}

fn restrict_sealed(module: &str, source: &str) -> Result<String> {
    let (_, method, digest) = SEALED
        .iter()
        .find(|(name, _, _)| *name == module)
        .context("unknown sealed SDK module")?;
    ensure!(
        crate::digest(source.as_bytes()) == format!("sha256:{digest}"),
        "sealed SDK interface changed in {module}; review and refresh admission pin"
    );
    let mut restricted = source.to_string();
    if module == "Selection.roc" {
        for suffix in [" :", " ="] {
            let original = format!("\tall{suffix}");
            ensure!(
                source.matches(&original).count() == 1,
                "selection factory boundary changed"
            );
            restricted = restricted.replacen(&original, &format!("\tadmission_all{suffix}"), 1);
        }
        restricted = restricted
            .replace("..all(", "..admission_all(")
            .replace("Predicate.define(", "Predicate.admission_define(");
    }
    if module == "Tx.roc" {
        for method in [
            "host_reject",
            "from_host",
            "begin_decision",
            "invoke_command",
            "begin_effects",
            "begin_completion",
            "capability",
            "selection_page",
        ] {
            ensure!(
                source.matches(&format!("\t{method} :")).count() == 1,
                "host failure boundary changed"
            );
            restricted = restricted.replace(method, &format!("admission_{method}"));
        }
    } else {
        for (owner, method) in RESTRICTED_CALLS {
            restricted = restricted.replace(
                &format!("{owner}.{method}("),
                &format!("{owner}.admission_{method}("),
            );
        }
    }
    if ["Observe.roc", "Effects.roc"].contains(&module) {
        for name in ["capability", "from_host"] {
            restricted = restricted
                .replace(&format!("\t{name} :"), &format!("\tadmission_{name} :"))
                .replace(&format!("\t{name} ="), &format!("\tadmission_{name} ="));
        }
    }
    if module == "Handler.roc" {
        restricted = restricted.replace(").program()", ").admission_program()");
    }
    if module == "Resource.roc" {
        restricted = restricted
            .replace("\tdecode :", "\tadmission_decode :")
            .replace("\tdecode =", "\tadmission_decode =")
            .replace(".and_then(decode)", ".and_then(admission_decode)");
    }
    if module == "Api.roc" {
        for name in ["command_program", "query_program"] {
            for suffix in [" :", " ="] {
                let original = format!("\t{name}{suffix}");
                ensure!(
                    restricted.matches(&original).count() == 1,
                    "operation program boundary changed"
                );
                restricted =
                    restricted.replacen(&original, &format!("\tadmission_{name}{suffix}"), 1);
            }
        }
    }
    if ["CommandBinding.roc", "QueryBinding.roc"].contains(&module) {
        restricted = restricted
            .replace("\tbind :", "\tadmission_bind :")
            .replace("\tbind =", "\tadmission_bind =")
            .replace(" define(command,", " admission_define(command,");
    }
    if !method.is_empty() {
        for suffix in [" :", " ="] {
            let original = format!("\t{method}{suffix}");
            ensure!(
                restricted.matches(&original).count() == 1,
                "sealed SDK method boundary changed"
            );
            restricted =
                restricted.replacen(&original, &format!("\tadmission_{method}{suffix}"), 1);
        }
    }
    if module == "Operation.roc" {
        ensure!(
            restricted.contains("Context.from_wire("),
            "trusted context adapter missing"
        );
        restricted = restricted.replace("Context.from_wire(", "Context.admission_from_wire(");
    }
    if module == "Product.roc" {
        let call = "guarded.evaluate(request.observations)";
        ensure!(
            restricted.matches(call).count() == 1,
            "trusted transaction evaluator boundary changed"
        );
        restricted =
            restricted.replacen(call, "guarded.admission_evaluate(request.observations)", 1);
    }
    Ok(restricted)
}

fn restrict_sdk(module: &str, source: &str) -> Result<String> {
    let reviewed_digest = match module {
        "CredentialMetadataAccess.roc" => {
            "730b36abd6ed3e52db0fad73e2680e867b12768e7c41d8a74b21c0761336e8a7"
        }
        "Model.roc" => "d62cf8e8eed4a7d1739793a75bb5fb8233561d52d0e5024b1e12bc5a875cdc40",
        "Input.roc" => "66eddbe8fb29493a21cb2a2e44e09e0e92f1fd857979774f49059e3328127064",
        "Output.roc" => "d8e95f12bdb90baf693fe3de58094c9dda1afb23e5a49a15c92e077eb6cac42b",
        "Field.roc" => "6ce7b2b532dcaf02fddd051dd015312b6a44c4de2d34ec97d4bc72c7016bec05",
        "Asset.roc" => "69094730b08a412b7fef3d7326a1b3dc85d1107e619c89283e6cd675ad6179a5",
        _ => anyhow::bail!("unknown restricted SDK module"),
    };
    ensure!(
        crate::digest(source.as_bytes()) == format!("sha256:{reviewed_digest}"),
        "generated-only factory interface changed in {module}; review all constructors and refresh the admission pin"
    );
    let block = FACTORIES
        .iter()
        .find_map(|(name, block)| (*name == module).then_some(*block))
        .context("unknown restricted SDK module")?;
    ensure!(
        source.matches(block).count() == 1,
        "generated-only factory boundary changed in {module}; review the restricted SDK interface"
    );
    let renamed = block
        .replace("\tdefine ", "\tadmission_define ")
        .replace("\tdefine_issue ", "\tadmission_define_issue ")
        .replace("\tdefine_rotate ", "\tadmission_define_rotate ")
        .replace("\tdefine_revoke ", "\tadmission_define_revoke ")
        .replace("\tall ", "\tadmission_all ")
        .replace("\tindexed ", "\tadmission_indexed ");
    Ok(source.replacen(block, &renamed, 1))
}

fn copy_modules(source: &Path, target: &Path, depth: usize, count: &mut usize) -> Result<()> {
    ensure!(depth <= 16, "admission module depth budget");
    ensure!(
        fs::symlink_metadata(source)?.file_type().is_dir(),
        "admission source must be a real directory"
    );
    fs::create_dir(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        ensure!(!kind.is_symlink(), "admission rejects module symlinks");
        let path = entry.path();
        let destination = target.join(entry.file_name());
        if kind.is_dir() {
            copy_modules(&path, &destination, depth + 1, count)?;
        } else if path.extension().is_some_and(|extension| extension == "roc") {
            ensure!(kind.is_file(), "admission rejects special module files");
            *count += 1;
            ensure!(*count <= 512, "admission module count budget");
            ensure!(
                entry.metadata()?.len() <= 2_000_000,
                "admission module byte budget"
            );
            fs::write(destination, fs::read(path)?)?;
        }
    }
    Ok(())
}

/// Prepare a fresh sibling directory for `roc check --no-cache app/main.roc`.
/// This directory is not a release artifact. The caller must require successful
/// pinned, sandboxed checks of BOTH this directory and the original stage, then
/// build only the original stage. Renamed methods are deliberately available in
/// just this profile, so omitting the original check would reopen the boundary.
pub fn prepare(
    stage: &Path,
    target: &Path,
    schema: &Schema,
    outputs: &output_schema::Catalog,
    images: &assets::Catalog,
    imports: Option<&crate::instance_catalog::ImportedContracts>,
) -> Result<()> {
    let stage = stage.canonicalize()?;
    ensure!(!target.exists(), "admission target must be fresh");
    let parent = target
        .parent()
        .context("admission target parent")?
        .canonicalize()?;
    ensure!(
        !parent.starts_with(&stage),
        "admission check must be isolated from the executable stage"
    );
    fs::create_dir(target)?;
    let mut count = 0;
    copy_modules(&stage.join("app"), &target.join("app"), 0, &mut count)?;
    copy_modules(&stage.join("sdk"), &target.join("sdk"), 0, &mut count)?;
    if let Some(imports) = imports {
        fs::write(
            target.join("app").join(crate::import_codegen::MODULE),
            crate::import_codegen::admission_module(imports)?,
        )?;
    }
    for (module, _) in FACTORIES {
        let path = target.join("sdk").join(module);
        let restricted = restrict_sdk(module, &fs::read_to_string(&path)?)?;
        fs::write(path, restricted)?;
    }
    for (module, _, _) in SEALED {
        let path = target.join("sdk").join(module);
        let restricted = restrict_sealed(module, &fs::read_to_string(&path)?)?;
        fs::write(path, restricted)?;
    }
    for (module, source) in [
        ("Data.roc", schema.admission_data_module()?),
        ("Domains.roc", crate::domain::module(schema, true)?),
        ("Inputs.roc", schema.admission_inputs_module()?),
        ("Outputs.roc", output_schema::admission_roc_module(outputs)?),
        ("Assets.roc", assets::admission_roc_module(images)?),
    ] {
        fs::write(target.join("app").join(module), source)?;
    }
    crate::store::index_page::qualify(schema)?;
    if stage.join("registry.json").exists() {
        let catalog: crate::registry::Catalog =
            serde_json::from_slice(&fs::read(stage.join("registry.json"))?)?;
        let connections = if catalog.connections.is_empty() {
            Vec::new()
        } else {
            serde_json::from_slice(&fs::read(stage.join("connections.json"))?)?
        };
        let credentials = if catalog.credentials.is_empty() {
            Vec::new()
        } else {
            crate::json::decode(&fs::read(stage.join("credential-manifest.json"))?)?
        };
        for (module, source) in
            catalog.modules(schema, outputs, &connections, &credentials, true)?
        {
            fs::write(target.join("app").join(module), source)?;
        }
        fs::write(
            target.join("app/main.roc"),
            crate::registry::entrypoint(true),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricted_sdk_has_no_stale_factory_patches() {
        let sdk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk");
        for (module, _) in FACTORIES {
            let source =
                fs::read_to_string(crate::sdk::source_path(&sdk, module).unwrap()).unwrap();
            let restricted = restrict_sdk(module, &source).unwrap();
            assert_eq!(
                restricted
                    .replace("admission_define", "define")
                    .replace("admission_all", "all")
                    .replace("admission_indexed", "indexed"),
                source
            );
            assert!(restrict_sdk(module, &restricted).is_err());
            assert!(
                restrict_sdk(
                    module,
                    &format!("{source}\n# unreviewed interface change\n")
                )
                .is_err()
            );
        }
    }

    #[test]
    fn changed_sdk_factory_is_not_silently_admitted() {
        assert!(restrict_sdk("Model.roc", "Model(a) :: Str.{}\n").is_err());
        assert!(restrict_sdk("Other.roc", "Other :: [].{}\n").is_err());
    }

    #[test]
    fn sealed_registry_and_context_interfaces_are_review_pinned() {
        let sdk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk");
        for (module, _, _) in SEALED {
            let source =
                fs::read_to_string(crate::sdk::source_path(&sdk, module).unwrap()).unwrap();
            let restricted = restrict_sealed(module, &source).unwrap();
            assert_eq!(restricted.replace("admission_", ""), source);
            if *module == "ConnectionRequirement.roc" {
                // Public pure intent constructors have no host factory to
                // rename. Their complete reviewed bytes are still pinned.
                assert_eq!(restricted, source);
            } else {
                assert!(restrict_sealed(module, &restricted).is_err());
            }
            assert!(restrict_sealed(module, &format!("{source}\n# changed\n")).is_err());
        }
        for name in crate::sdk::module_files() {
            assert!(
                reserved_module(name),
                "SDK module must not be shadowable: {name}"
            );
        }
    }

    /// The admission stage copies every SDK module it is not told to rewrite.
    ///
    /// That copy is verbatim, so a module spelling a construction call the
    /// restricted profile has renamed compiles against the normal SDK and fails
    /// against the restricted one — at `roc check`, at the end of the build,
    /// pointing at the missing *member* rather than the missing seal. Adding
    /// `ObjectStore.roc` without a `SEALED` entry produced exactly that:
    /// "Effects is in scope, but it has no associated capability."
    ///
    /// The list is what falls behind, so this enumerates from the SDK catalog
    /// instead: every module the stage would copy, checked against the same
    /// `RESTRICTED_CALLS` the rewriter uses.
    #[test]
    fn a_module_the_admission_stage_copies_verbatim_cannot_use_a_restricted_name() {
        let sdk = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk");
        let mut copied = 0;
        for name in crate::sdk::module_files() {
            if SEALED.iter().any(|(module, _, _)| *module == name)
                || FACTORIES.iter().any(|(module, _)| *module == name)
            {
                continue;
            }
            copied += 1;
            let source = fs::read_to_string(crate::sdk::source_path(&sdk, name).unwrap()).unwrap();
            for (owner, method) in RESTRICTED_CALLS {
                assert!(
                    !source.contains(&format!("{owner}.{method}(")),
                    "{name} calls {owner}.{method} but the admission stage copies it \
                     verbatim; seal it in SEALED so the call is renamed, or the \
                     restricted profile cannot compile it"
                );
            }
        }
        // A gate that inspected nothing would pass for the case it exists to
        // catch, and the copied set is the larger one.
        assert!(
            copied > 0,
            "no module is copied verbatim — gate inspected nothing"
        );
    }
}
