#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail};
use day2::{
    artifact::LoadedArtifact,
    protocol::Trace,
    store::{Fault, Runtime, replay},
};
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let output = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["operation-guard", state, app, socket, seconds] => {
            day2::deployment::guard(Path::new(state), app, Path::new(socket), seconds.parse()?)?;
            return Ok(());
        }
        ["operation-ping", socket] => {
            day2::deployment::ping(Path::new(socket))?;
            serde_json::json!({"supervisor":true})
        }
        ["operation-claim", state, app] => {
            let _lease = day2::deployment::OperationLease::acquire(Path::new(state), app)?;
            serde_json::json!({"claimed":true})
        }
        ["oauth-setup", instance] => day2::deployment::oauth_setup(Path::new(instance))?,
        ["native-storage-metadata", instance, app] => {
            day2::deployment::native_storage_metadata(Path::new(instance), app)?
        }
        ["native-profile-manifest", document] => {
            day2::deployment::native_profile_manifest(Path::new(document))?
        }
        ["docs-preview", artifact, port] => {
            let artifact = LoadedArtifact::load(Path::new(artifact))?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(day2::web::serve_docs_preview(artifact, port.parse()?))?;
            return Ok(());
        }
        ["serve-local", instance, app, actor, port] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(async {
                let server = day2::web::LocalServer::bind(runtime,actor,port.parse()?).await?;
                println!("{}",serde_json::json!({"origin":server.origin,"login_url":server.login_url,"mcp_url":format!("{}/mcp",server.origin),"mode":"local-development-only"}));
                server.serve(async { let _ = tokio::signal::ctrl_c().await; }).await
            })?;
            return Ok(());
        }
        ["init", instance, app] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            runtime.initialize()?;
            serde_json::json!({"scope": runtime.scope(), "database": runtime.db(), "artifact": runtime.artifact().id()})
        }
        [
            "rollout-prepare",
            instance,
            app,
            candidate,
            source_image,
            target_image,
            id,
            operator,
        ] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            serde_json::to_value(day2::rollout::prepare(
                &runtime,
                Path::new(candidate),
                source_image,
                target_image,
                id,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?)?
        }
        ["runtime-pair-protocols", instance, app] => serde_json::to_value(
            day2::runtime_pair::protocols(&Runtime::load(Path::new(instance), app)?)?,
        )?,
        ["runtime-pair-rehearsal-wait", root] => {
            day2::runtime_pair::rehearsal_wait(Path::new(root))?;
            serde_json::json!({"staged":true})
        }
        [
            mode @ ("runtime-pair-prepare" | "runtime-pair-prepare-trial"),
            instance,
            app,
            candidate,
            request,
            receipt,
            operator,
        ] => {
            let read = |path: &str| -> Result<Vec<u8>> {
                use std::io::Read;
                let mut bytes = Vec::new();
                fs::File::open(path)?
                    .take(1_048_577)
                    .read_to_end(&mut bytes)?;
                anyhow::ensure!(bytes.len() <= 1_048_576, "runtime_pair_input_budget");
                Ok(bytes)
            };
            let prepare = if *mode == "runtime-pair-prepare-trial" {
                day2::runtime_pair::prepare_trial
            } else {
                day2::runtime_pair::prepare
            };
            serde_json::to_value(prepare(
                &Runtime::load(Path::new(instance), app)?,
                &read(candidate)?,
                &day2::json::decode(&read(request)?)?,
                &read(receipt)?,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?)?
        }
        ["runtime-pair-admit", instance, app, id, operator] => {
            serde_json::to_value(day2::runtime_pair::admit(
                &Runtime::load(Path::new(instance), app)?,
                id,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?)?
        }
        ["runtime-pair-handoff", instance, app, id, action, operator] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            let operator = day2::authority_state::LocalOperator::assert_local(operator)?;
            match *action {
                "promote" => serde_json::to_value(day2::runtime_pair::promote_handoff(
                    &runtime, id, &operator,
                )?)?,
                "observe" => serde_json::to_value(day2::runtime_pair::next_observation(
                    &runtime, id, &operator,
                )?)?,
                "pending" => {
                    serde_json::json!({"pending":day2::runtime_pair::inspect_source_pending(&runtime,id,&operator)?})
                }
                "aborted" => serde_json::to_value(day2::runtime_pair::inspect_aborted(
                    &runtime, id, &operator,
                )?)?,
                _ => anyhow::bail!("runtime_pair_handoff_action_invalid"),
            }
        }
        [
            "runtime-pair-handoff",
            instance,
            app,
            id,
            action,
            file,
            operator,
        ] => {
            let action = serde_json::from_value(serde_json::json!(action))
                .map_err(|_| anyhow::anyhow!("runtime_pair_handoff_action_invalid"))?;
            serde_json::to_value(day2::runtime_pair::apply_observation(
                &Runtime::load(Path::new(instance), app)?,
                id,
                action,
                Path::new(file),
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?)?
        }
        ["rollout-inspect", instance, app] => {
            serde_json::to_value(day2::rollout::inspect_file(Path::new(instance), app)?)?
        }
        ["rollout-bind", instance, app, id, placement, operator] => {
            day2::rollout::bind_placement(
                &Runtime::load(Path::new(instance), app)?,
                id,
                day2::json::decode(&fs::read(placement)?)?,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?;
            serde_json::json!({"bound":true})
        }
        [
            "rollout-transition",
            instance,
            app,
            id,
            expected,
            next,
            operator,
        ] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            let phase = |value: &str| -> Result<day2::rollout::Phase> {
                Ok(serde_json::from_value(serde_json::json!(value))?)
            };
            serde_json::to_value(day2::rollout::transition(
                &runtime,
                id,
                phase(expected)?,
                phase(next)?,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?)?
        }
        // What day2-serve admits about the store before it serves, without
        // serving. Maintenance runs it on a migrated and activated copy.
        ["admit", instance, app] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            day2::deployment::admit_store(&runtime)?;
            serde_json::json!({"admitted": true, "scope": runtime.scope(), "artifact": runtime.artifact().id()})
        }
        [
            "activate-maintenance",
            instance,
            app,
            desired,
            target,
            operator,
            expected,
            id,
        ] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            let target = LoadedArtifact::load(Path::new(target))?;
            let receipt = day2::deployment::activate_maintenance(
                &runtime,
                &target,
                Path::new(desired),
                &day2::authority_state::LocalOperator::assert_local(operator)?,
                &day2::json::decode(expected.as_bytes())?,
                id,
            )?;
            serde_json::json!({"artifact":target.id(),"receipt":receipt,"mode":"local-operator-only"})
        }
        ["admit-maintenance", instance, app, operator] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            day2::deployment::admit_maintenance_store(
                &runtime,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?;
            serde_json::json!({"admitted": true, "scope": runtime.scope(), "artifact": runtime.artifact().id()})
        }
        ["invoke", instance, app, operation, actor, id, input] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
            serde_json::to_value(runtime.invoke(
                operation,
                actor,
                id,
                &serde_json::from_str(input)?,
                now,
                Fault::None,
            )?)?
        }
        ["rollout-probe", instance, app, probe_file, id, operator] => {
            day2::rollout::request_probe(
                &Runtime::load(Path::new(instance), app)?,
                id,
                day2::json::decode(&fs::read(probe_file)?)?,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?;
            serde_json::json!({"requested":true})
        }
        ["import", instance, app, operation, operator, source] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
            let source = std::io::BufReader::new(fs::File::open(source)?);
            // The report goes to stdout line by line, so it is the mapping from
            // source keys to new ids; the summary follows it.
            let summary = day2::import::run(
                &runtime,
                operation,
                operator,
                source,
                now,
                std::io::stdout().lock(),
            )?;
            let refused = summary.refused;
            println!("{}", serde_json::to_string(&summary)?);
            if refused > 0 {
                std::process::exit(2);
            }
            return Ok(());
        }
        ["resume", instance, app, id] => serde_json::to_value(
            Runtime::load(Path::new(instance), app)?.execute(id, Fault::None)?,
        )?,
        ["inspect", instance, app] => Runtime::load(Path::new(instance), app)?.inspect()?,
        ["recovery-abandon", instance, app, operator, requests] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            let requests: Vec<day2::recovery::Request> = day2::json::decode(requests.as_bytes())?;
            serde_json::to_value(day2::recovery::abandon(
                &runtime,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
                &requests,
            )?)?
        }
        ["reconcile-usage", instance, app, operator, request] => {
            day2::resource_admin::reconcile_usage_stopped(
                &Runtime::load(Path::new(instance), app)?,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
                &day2::json::decode(request.as_bytes())?,
            )?
        }
        ["audit-events", instance, app, actor, before] => {
            let mut events = Runtime::load(Path::new(instance), app)?
                .audit_events(actor, before.parse().context("invalid audit cursor")?)?;
            let has_more = events.len() > 50;
            events.truncate(50);
            let next_before = events.last().map_or(0, |event| event.sequence);
            serde_json::json!({"items":events,"has_more":has_more,"next_before":next_before})
        }
        ["check-properties", instance, app, evidence_dir] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            serde_json::to_value(day2::properties::require(
                &runtime,
                Path::new(evidence_dir),
            )?)?
        }
        ["replay-properties", artifact, path] => {
            let artifact = LoadedArtifact::load(Path::new(artifact))?;
            serde_json::to_value(day2::properties::replay_file(&artifact, Path::new(path))?)?
        }
        ["describe", instance, app] => serde_json::to_value(
            Runtime::load(Path::new(instance), app)?
                .artifact()
                .contract(),
        )?,
        ["migration-plan", instance, app, target, output] => {
            use std::io::Write;
            let runtime = Runtime::load(Path::new(instance), app)?;
            let target = LoadedArtifact::load(Path::new(target))?;
            let plan = day2::migration::plan(&runtime, &target)?;
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)?;
            file.write_all(&serde_json::to_vec_pretty(&plan)?)?;
            file.sync_all()?;
            serde_json::json!({"plan":output,"id":plan.id()?})
        }
        ["migration-apply", instance, app, target, input, operator] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            let target = LoadedArtifact::load(Path::new(target))?;
            let plan = serde_json::from_slice(&fs::read(input)?)?;
            let abandoned = day2::migration::apply(
                &runtime,
                &target,
                &plan,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
            )?;
            serde_json::json!({"applied":true,"activation_required":target.id(),"abandoned":abandoned})
        }
        [
            "activate",
            instance,
            app,
            target,
            operator,
            expected,
            request_id,
        ] => {
            let runtime = Runtime::load(Path::new(instance), app)?;
            let target = LoadedArtifact::load(Path::new(target))?;
            let receipt = day2::migration::activate_checked(
                &runtime,
                &target,
                &day2::authority_state::LocalOperator::assert_local(operator)?,
                &day2::json::decode(expected.as_bytes())?,
                request_id,
                runtime.instance_path(),
            )?;
            serde_json::json!({"activated":target.id(),"receipt":receipt,"mode":"local-operator-only"})
        }
        ["trace", instance, app, id] => {
            serde_json::to_value(Runtime::load(Path::new(instance), app)?.trace(id)?)?
        }
        ["replay", artifact, trace] => {
            let trace: Trace = serde_json::from_slice(&fs::read(trace)?)?;
            replay(&LoadedArtifact::load(Path::new(artifact))?, &trace)?;
            serde_json::json!({"replayed": trace.request.context.invocation_id})
        }
        ["replay-verification", artifact, evidence] => {
            day2::development::replay_verification_file(
                &LoadedArtifact::load(Path::new(artifact))?,
                Path::new(evidence),
            )?;
            serde_json::json!({"replayed": evidence})
        }
        ["lab-crash", instance, app, id, write] => {
            let write = write.parse().context("write index")?;
            serde_json::to_value(
                Runtime::load(Path::new(instance), app)?
                    .execute(id, Fault::ExitAfterWrite(write))?,
            )?
        }
        _ => bail!(
            "usage: day2 native-storage-metadata INSTANCE APP | native-profile-manifest REVIEWED_STATIC_PROFILE_DOCUMENT | init INSTANCE APP | admit INSTANCE APP | invoke INSTANCE APP OPERATION ACTOR ID JSON | resume INSTANCE APP ID | inspect INSTANCE APP | recovery-abandon INSTANCE APP LOCAL_OPERATOR REQUESTS_JSON | reconcile-usage INSTANCE APP LOCAL_OPERATOR RECONCILIATION_JSON | audit-events INSTANCE APP ACTOR BEFORE | describe INSTANCE APP | check-properties INSTANCE APP EVIDENCE_DIR | replay-properties ARTIFACT EVIDENCE | replay-verification ARTIFACT EVIDENCE | trace INSTANCE APP ID | replay ARTIFACT TRACE | migration-plan INSTANCE APP TARGET PLAN_FILE | migration-apply INSTANCE APP TARGET PLAN_FILE LOCAL_OPERATOR | activate INSTANCE APP TARGET LOCAL_OPERATOR EXPECTED_STAMP_JSON REQUEST_ID | lab-crash INSTANCE APP ID WRITE_INDEX"
        ),
    };
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}
