use super::{Host, SignIn, secure, security};
use crate::{
    artifact::Instance,
    error::Failure,
    iap::ASSERTION_HEADER,
    store::{Fault, Runtime},
    web_api,
};
use anyhow::{Context, Result, ensure};
use axum::{
    body::to_bytes,
    extract::Request,
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

pub(super) const PREFIX: &str = "/_platform/service-query/";

pub(super) fn bindings(runtime: &Runtime) -> Result<BTreeMap<String, String>> {
    let instance = Instance::load(runtime.instance_path())?;
    let Some(authority) = instance
        .apps
        .get(runtime.app())
        .and_then(|app| app.rendered_authority.as_ref())
    else {
        return Ok(BTreeMap::new());
    };
    if authority.service_queries.is_empty() {
        return Ok(BTreeMap::new());
    }
    ensure!(
        crate::digest(&serde_json::to_vec(&instance)?) == runtime.instance_digest(),
        "service_query_instance_changed"
    );
    authority
        .service_queries
        .iter()
        .map(|(operation, caller)| Ok((operation.clone(), caller.actor()?)))
        .collect()
}

pub(super) async fn handle(host: Arc<Host>, request: Request) -> Response {
    if !matches!(host.sign_in, SignIn::Edge(_)) {
        return secure(StatusCode::NOT_FOUND.into_response());
    }
    let Some(operation) = request.uri().path().strip_prefix(PREFIX) else {
        return secure(StatusCode::NOT_FOUND.into_response());
    };
    let Some(expected) = host.service_queries.get(operation).cloned() else {
        return secure(StatusCode::NOT_FOUND.into_response());
    };
    if request.method() != Method::POST || request.uri().query().is_some() {
        return secure(StatusCode::METHOD_NOT_ALLOWED.into_response());
    }
    let Ok(permit) = host.app_capacity.clone().try_acquire_owned() else {
        return secure(StatusCode::SERVICE_UNAVAILABLE.into_response());
    };
    let (parts, body) = request.into_parts();
    let body = match crate::managed_credentials::effects::timeout(
        Duration::from_secs(3),
        to_bytes(body, 65_536),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return secure(StatusCode::PAYLOAD_TOO_LARGE.into_response()),
        Err(_) => return secure(StatusCode::REQUEST_TIMEOUT.into_response()),
    };
    drop(permit);
    let Ok(permit) = host.app_execute_capacity.clone().try_acquire_owned() else {
        return secure(StatusCode::SERVICE_UNAVAILABLE.into_response());
    };
    let native = host.oauth.is_some();
    let execute = move || -> Result<Response> {
        let _permit = permit;
        let SignIn::Edge(verifier) = &host.sign_in else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        let at = host.wall_seconds()?;
        let assertion = web_api::single_header(&parts.headers, ASSERTION_HEADER)
            .context(Failure::InvalidIdentityAssertion)?;
        let actor = verifier.verify_service_query(assertion, at)?;
        ensure!(actor == expected, Failure::Forbidden);
        let name = parts
            .uri
            .path()
            .strip_prefix(PREFIX)
            .context(Failure::Forbidden)?;
        let artifact = host.runtime.artifact();
        let operation = artifact.operation(name).context(Failure::Forbidden)?;
        ensure!(operation.kind == "query", Failure::Forbidden);
        let definition = artifact
            .contract()
            .app_contract
            .as_ref()
            .and_then(|contract| contract.operations.get(name));
        ensure!(
            definition
                .is_some_and(|definition| definition.audience.is_some()
                    && definition.observations.is_empty()),
            Failure::Forbidden
        );
        ensure!(
            web_api::single_header(&parts.headers, "content-type") == Some("application/json"),
            Failure::UnsupportedContentType
        );
        let input = crate::json::decode(&body).context(Failure::InvalidInput)?;
        let id = format!("service-query-{}", security::random(host.entropy.as_ref())?);
        crate::request_timing::route(name);
        let outcome = host
            .runtime
            .invoke(name, &actor, &id, &input, at, Fault::None)?;
        if outcome.status != "success" {
            let (status, code, message) = web_api::outcome_failure(&host.runtime, &outcome.error);
            return Ok(web_api::error(status, &code, &message));
        }
        Ok(web_api::json_response(StatusCode::OK, outcome.result))
    };
    let response = if native {
        execute()
    } else {
        crate::managed_credentials::effects::spawn_blocking(execute)
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("service query task failed")))
    };
    secure(response.unwrap_or_else(|error| web_api::failure(&error)))
}
