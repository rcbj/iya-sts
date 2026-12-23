// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PROTECTION API, the discovery document and the description page
//! (`uma/uma.ts`; Federated Authorization for UMA 2.0, sections 3 and 4).
//!
//! **OFF COMES FIRST, THEN WHO IS ASKING, THEN WHAT**: nobody learns from an
//! answer what a resource server they are not has registered.

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_http::express;
use sts_uma::permissions::{self, Permission};
use sts_uma::properties::{
    API_OBJECT, BASE_PATH, CLAIMS_PATH, GRANT_TYPE, METADATA_PATH, PERM_PATH,
    PROTOCOL, RREG_PATH, SCOPE,
};
use sts_uma::refusal::Refusal;
use sts_uma::{description, js};

use super::pat::{Asking, Caller, Unadmitted};
use super::stores::By;
use super::{turn, Arrived, Call, Uma};

const JSON_TYPE: HeaderValue =
    HeaderValue::from_static("application/json; charset=utf-8");
const NO_STORE: HeaderValue = HeaderValue::from_static("no-store");

/// An answer of this family's: JSON, and never stored by anybody.
#[tracing::instrument(level = "debug", skip(body))]
pub fn answer(status: u16, body: &Json) -> Response {
    said(status, body.to_string())
}

fn said(status: u16, text: String) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, JSON_TYPE);
    headers.insert(header::CACHE_CONTROL, NO_STORE);
    let status = StatusCode::from_u16(status)
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    express::send(status, headers, text, true)
}

/// A refusal, as `{error, error_description}` and what else it carries.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refused(refusal: Refusal) -> Response {
    let mut body = Map::new();
    if !refusal.error.is_empty() {
        body.insert("error".into(), json!(refusal.error));
    }
    body.insert("error_description".into(), json!(refusal.why));
    body.extend(refusal.extra);
    let out = answer(refusal.status, &Json::Object(body));
    sts_http::mark(out, refusal.code)
}

fn put(out: &mut Response, name: header::HeaderName, value: &str) {
    match HeaderValue::from_str(value) {
        Ok(value) => {
            out.headers_mut().insert(name, value);
        }
        Err(e) => tracing::debug!("uma: {name} was not sent: {e}"),
    }
}

/// Who was not admitted is told why, and how to come back.
#[tracing::instrument(level = "debug", skip_all)]
pub fn unadmitted(no: Unadmitted) -> Response {
    let refusal = Refusal::new(no.status, no.code, no.error, no.why);
    let mut out = refused(refusal);
    if let Some(challenge) = &no.challenge {
        put(&mut out, header::WWW_AUTHENTICATE, challenge);
    }
    if let Some(nonce) = &no.nonce {
        let name = header::HeaderName::from_static("dpop-nonce");
        put(&mut out, name, nonce);
    }
    out
}

/// What is not known yet: the request is to be sent again.
#[tracing::instrument(level = "debug", skip_all)]
pub fn busy(no: turn::Busy) -> Response {
    let said = "temporarily_unavailable";
    let mut out = refused(Refusal::new(503, no.code, said, no.why));
    put(&mut out, header::RETRY_AFTER, "1");
    out
}

/// `offCheck()`.
// A hot path (every request): no span.
fn off(uma: &Uma) -> Option<Response> {
    let no =
        |code, why: String| Some(refused(Refusal::new(501, code, "", why)));
    if !uma.enabled() {
        return no(
            codes::STS_UMA_0108,
            "User-Managed Access is turned off in this realm (uma.enabled)."
                .to_string(),
        );
    }
    if !uma.has_api_object() {
        return no(
            codes::STS_UMA_0109,
            format!(
                "This realm has no {API_OBJECT} application, the UMA \
                 protection API's resource object, so the API is off here."
            ),
        );
    }
    None
}

// `admit()`.
fn admit(call: &Call<'_>) -> Result<Caller, Response> {
    if let Some(off) = off(call.uma) {
        return Err(off);
    }
    let sent = call.sent;
    let header = |name| sent.headers.get(name)?.to_str().ok();
    let asking = Asking {
        base: &sent.base,
        method: &sent.method,
        htu: &format!("{}{}", sent.base, sent.path),
        authorization: header("authorization").unwrap_or(""),
        dpop: header("dpop"),
        certificate: sent.certificate.as_deref(),
    };
    let asked = call.uma.authenticate(&asking);
    turn::wait(call.rt, asked).map_err(unadmitted)
}

fn body_of(sent: &Arrived) -> Option<Json> {
    serde_json::from_slice(&sent.body)
        .inspect_err(|e| tracing::debug!("uma: the body is no JSON: {e}"))
        .ok()
}

fn is_of(row: &Json, caller: &Caller) -> bool {
    js::member(row, "owner") == caller.owner
        && js::member(row, "resourceServer") == caller.resource_server
}

fn scopes_of(row: &Json) -> Vec<String> {
    js::list(row.get("resource_scopes"))
}

struct Said<'a> {
    action: &'a str,
    target: &'a str,
    summary: String,
}

// `record()`.
fn record(call: &Call<'_>, caller: &Caller, said: Said<'_>) {
    call.uma.audit(json!({
        "action": said.action, "actor": caller.client,
        "target": said.target, "protocol": PROTOCOL,
        "summary": said.summary,
        "detail": { "resourceServer": caller.resource_server,
                    "owner": caller.owner, "ownerKind": caller.owner_kind(),
                    "resource": said.target },
    }));
}

// `policyUriOf()`: where the owner says who may reach it.
fn policy_uri(base: &str, caller: &Caller, id: &str) -> String {
    let encoded = sts_oauth::js::encode_uri_component;
    if caller.is_application {
        format!("{base}/admin/uma?owner={}", encoded(&caller.owner))
    } else {
        format!("{base}/portal/shared?resource={}", encoded(id))
    }
}

fn described(call: &Call<'_>) -> Result<Map<String, Json>, Response> {
    let most = call.uma.stores.number("uma.maxResourceScopes");
    let body = body_of(call.sent);
    description::read(body.as_ref(), usize::try_from(most).unwrap_or(0))
        .map_err(refused)
}

/// `POST /uma/rreg`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn register(call: &Call<'_>) -> Response {
    done(try_register(call))
}

fn done(out: Result<Response, Response>) -> Response {
    out.unwrap_or_else(|no| no)
}

fn try_register(call: &Call<'_>) -> Result<Response, Response> {
    let caller = admit(call)?;
    let mut row = described(call)?;
    let uma = call.uma;
    let _mine = turn::of(&uma.shared, call.rt, &caller.owner).map_err(busy)?;
    let most = uma.stores.number("uma.maxResourcesPerOwner");
    let held = uma.stores.resources_of(&caller.owner).len();
    if i64::try_from(held).map_or(true, |held| held >= most) {
        return Err(refused(Refusal::new(
            400,
            codes::STS_UMA_0116,
            "invalid_request",
            format!(
                "This resource owner already has {most} resources \
                 registered, the most this realm takes \
                 (uma.maxResourcesPerOwner)."
            ),
        )));
    }
    row.insert("resourceServer".into(), json!(caller.resource_server));
    row.insert("owner".into(), json!(caller.owner));
    row.insert("ownerKind".into(), json!(caller.owner_kind()));
    row.insert("clientId".into(), json!(caller.client));
    let row = uma.stores.save_resource(row);
    let id = js::member(&row, "_id");
    record(
        call,
        &caller,
        Said {
            action: "uma.resource.register",
            target: &id,
            summary: format!(
                "Resource server \"{}\" registered the resource {id} with \
                 {} scope(s).",
                caller.resource_server,
                scopes_of(&row).len()
            ),
        },
    );
    let base = &call.sent.base;
    let mut out = answer(
        201,
        &json!({ "_id": id,
                 "user_access_policy_uri": policy_uri(base, &caller, &id) }),
    );
    let at = format!("{base}{RREG_PATH}/{id}");
    put(&mut out, header::LOCATION, &at);
    Ok(out)
}

/// `GET /uma/rreg`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn list(call: &Call<'_>) -> Response {
    let caller = match admit(call) {
        Ok(caller) => caller,
        Err(no) => return no,
    };
    let held = call.uma.stores.resources_of(&caller.owner);
    let ids: Vec<Json> = held
        .iter()
        .filter(|row| is_of(row, &caller))
        .map(|row| row["_id"].clone())
        .collect();
    answer(200, &json!(ids))
}

// `located()`: the resource the path names, of this caller's.
fn located(call: &Call<'_>) -> Result<(Caller, Json), Response> {
    let caller = admit(call)?;
    let last = call.sent.path.rsplit('/').next().unwrap_or("");
    let id = sts_http::cors::percent_decode_strict(last).unwrap_or_default();
    let row = call.uma.stores.resource(&id);
    match row.filter(|row| is_of(row, &caller)) {
        Some(row) => Ok((caller, row)),
        None => Err(refused(Refusal::new(
            404,
            codes::STS_UMA_0114,
            "not_found",
            "There is no resource of that _id registered by this resource \
             server for this resource owner.",
        ))),
    }
}

/// `GET /uma/rreg/{id}`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn read(call: &Call<'_>) -> Response {
    match located(call) {
        Ok((_, row)) => answer(200, &description::describe(&row)),
        Err(no) => no,
    }
}

/// `PUT /uma/rreg/{id}`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn update(call: &Call<'_>) -> Response {
    done(try_update(call))
}

fn try_update(call: &Call<'_>) -> Result<Response, Response> {
    let (caller, was) = located(call)?;
    let mut row = described(call)?;
    for name in [
        "_id",
        "createdAt",
        "resourceServer",
        "owner",
        "ownerKind",
        "clientId",
    ] {
        row.insert(name.into(), was[name].clone());
    }
    let row = call.uma.stores.save_resource(row);
    let id = js::member(&row, "_id");
    let now = scopes_of(&row);
    let mut withdrawn = scopes_of(&was);
    withdrawn.retain(|scope| !now.contains(scope));
    let told = if withdrawn.is_empty() {
        String::new()
    } else {
        let via = "a UMA resource update";
        let revoked = call.uma.revoke_for(&id, Some(&withdrawn), via);
        format!(
            "; {} scope(s) withdrawn, {revoked} RPT(s) revoked",
            withdrawn.len()
        )
    };
    record(
        call,
        &caller,
        Said {
            action: "uma.resource.update",
            target: &id,
            summary: format!(
                "Resource server \"{}\" updated the resource {id}{told}.",
                caller.resource_server
            ),
        },
    );
    Ok(answer(200, &json!({ "_id": id })))
}

/// `DELETE /uma/rreg/{id}`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn delete(call: &Call<'_>) -> Response {
    let (caller, row) = match located(call) {
        Ok(found) => found,
        Err(no) => return no,
    };
    let id = js::member(&row, "_id");
    call.uma.stores.delete_resource(&id);
    let revoked = call.uma.revoke_for(&id, None, "a UMA resource deletion");
    record(
        call,
        &caller,
        Said {
            action: "uma.resource.delete",
            target: &id,
            summary: format!(
                "Resource server \"{}\" deleted the resource {id}; \
                 {revoked} RPT(s) revoked.",
                caller.resource_server
            ),
        },
    );
    let mut out = Response::default();
    *out.status_mut() = StatusCode::NO_CONTENT;
    out.headers_mut().insert(header::CACHE_CONTROL, NO_STORE);
    out
}

/// `POST /uma/perm`: the ticket a resource server hands to whoever it
/// turned away.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn permission(call: &Call<'_>) -> Response {
    let caller = match admit(call) {
        Ok(caller) => caller,
        Err(no) => return no,
    };
    let stores = &call.uma.stores;
    let body = body_of(call.sent);
    let read = permissions::read(body.as_ref(), |id| {
        let row = stores.resource(id).filter(|row| is_of(row, &caller))?;
        Some(scopes_of(&row))
    });
    let asked = match read {
        Ok(asked) => asked,
        Err(no) => return refused(no),
    };
    let permissions: Vec<Json> =
        asked.iter().map(Permission::to_json).collect();
    let made = stores.issue_ticket(
        json!({ "resourceServer": caller.resource_server,
                "owner": caller.owner, "ownerKind": caller.owner_kind(),
                "permissions": permissions, "client": "", "claims": {} }),
        stores.number("uma.ticketLifetimeS"),
    );
    let ids: Vec<&str> =
        asked.iter().map(|one| one.resource.as_str()).collect();
    record(
        call,
        &caller,
        Said {
            action: "uma.permission.ticket",
            target: &ids.join(" "),
            summary: format!(
                "Resource server \"{}\" was issued a permission ticket for \
                 {} resource(s).",
                caller.resource_server,
                asked.len()
            ),
        },
    );
    answer(201, &json!({ "ticket": made }))
}

/// A path of this API's asked with a verb it does not take.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn unsupported(call: &Call<'_>) -> Response {
    if let Some(off) = off(call.uma) {
        return off;
    }
    let path = &call.sent.path;
    let named = match path.strip_prefix(RREG_PATH) {
        Some(rest) if rest.len() > 1 => "/uma/rreg/:id",
        Some(_) => RREG_PATH,
        None => PERM_PATH,
    };
    refused(Refusal::new(
        405,
        codes::STS_UMA_0115,
        "unsupported_method_type",
        format!("{named} does not take this method."),
    ))
}

/// `metadata()`: the authorization server's document, and what UMA adds.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn metadata(uma: &Uma, base: &str) -> Json {
    let mut out = uma.shared.deps.oauth.document_at(base, true);
    if let Some(held) = out.as_object_mut() {
        held.shift_remove("signed_metadata");
    }
    let at = |path: &str| json!(format!("{base}{path}"));
    out["permission_endpoint"] = at(PERM_PATH);
    out["resource_registration_endpoint"] = at(RREG_PATH);
    out["uma_profiles_supported"] = json!([]);
    out["claims_interaction_endpoint"] = at(CLAIMS_PATH);
    let mut grants = js::list(out.get("grant_types_supported"));
    grants.retain(|one| one != GRANT_TYPE);
    grants.push(GRANT_TYPE.to_string());
    out["grant_types_supported"] = json!(grants);
    out
}

/// `GET /.well-known/uma2-configuration`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn discovery(call: &Call<'_>) -> Response {
    discovery_at(call.uma, &call.sent.base)
}

fn discovery_at(uma: &Uma, base: &str) -> Response {
    if let Some(off) = off(uma) {
        return off;
    }
    let text = serde_json::to_string_pretty(&metadata(uma, base));
    said(200, text.unwrap_or_default())
}

/// The same with `/realm/<id>` after it, for a client that puts the issuer's
/// path behind the well-known one.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn discovery_of_realm(call: &Call<'_>) -> Response {
    let sent = call.sent;
    let rest = sent.path.strip_prefix(METADATA_PATH).unwrap_or("");
    let mut segments = rest.split('/').filter(|one| !one.is_empty());
    let named = (segments.next(), segments.next(), segments.next());
    let registry = &call.uma.shared.deps.registry;
    let one = match named {
        (Some("realm"), Some(id), None)
            if realm::current().is_default() && id != realm::DEFAULT_ID =>
        {
            registry.get(id)
        }
        _ => None,
    };
    let Some(one) = one else {
        let method = sent.method.parse().unwrap_or_default();
        let uri = sent.path.parse().unwrap_or_default();
        let nowhere = sts_http::not_found(method, uri, None);
        let out = turn::wait(call.rt, nowhere);
        return sts_http::mark(out, codes::STS_UMA_0120);
    };
    realm::run_sync(one, || {
        let base = sent.base_in(call.uma, &registry.current_prefix());
        discovery_at(call.uma, &base)
    })
}

/// `description()`.
fn overview(uma: &Uma, base: &str) -> Json {
    let at = |path: &str| format!("{base}{path}");
    let apps = &uma.shared.registers.apps;
    json!({
        "enabled": uma.enabled(),
        "apiObject": uma.has_api_object(),
        "endpoints": {
            "resourceRegistration": at(RREG_PATH),
            "permission": at(PERM_PATH),
            "discovery": at(METADATA_PATH),
            "claimsInteraction": at(CLAIMS_PATH),
        },
        "grantPerformed": true,
        "resourceServers": apps.applications_declared_for("uma"),
        "scope": SCOPE,
    })
}

/// `GET /uma`: the description page, or the document it draws.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn describe(call: &Call<'_>) -> Response {
    let sent = call.sent;
    let info = overview(call.uma, &sent.base);
    let accept = sent.header("accept");
    let format = super::query_of(&sent.query, "format");
    if format.eq_ignore_ascii_case("json")
        || crate::family::prefers_json(&accept)
    {
        return answer(200, &info);
    }
    let view = json!({ "kind": "uma", "document": info });
    let shells = call.uma.shared.deps.surfaces.shells();
    let title = "User-Managed Access 2.0";
    let shell = shells.description(&sent.headers, "", BASE_PATH, title, &view);
    let options = sts_http::shell::ServeOptions {
        csp: vec![("style-src".into(), Some("'self'".into()))],
        ..Default::default()
    };
    sts_http::shell::serve(&sent.headers, shell, &options)
}

impl Uma {
    /// `revokeFor()`: the tokens over a resource, or over these scopes of
    /// it; how many.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn revoke_for(
        &self,
        id: &str,
        scopes: Option<&[String]>,
        via: &str,
    ) -> usize {
        let mut rows = self.stores.rpts_by(By::Resource(id));
        rows.retain(|row| {
            Permission::of(row.get("permissions")).iter().any(|one| {
                one.resource == id
                    && scopes.is_none_or(|withdrawn| {
                        one.scopes.iter().any(|s| withdrawn.contains(s))
                    })
            })
        });
        self.stores.revoke_rpts(&rows, via)
    }
}

/// The request broke where nothing foresaw it.
#[tracing::instrument(level = "debug", skip(why))]
pub fn broken(code: ErrorCode, why: &str) -> Response {
    tracing::error!("{}uma: a request failed: {why}", sts_core::log::tag(code));
    let said = "The request could not be processed.";
    refused(Refusal::new(500, code, "server_error", said))
}

/// Taken by the router before the realm's work begins.
pub(super) type Work = fn(&Call<'_>) -> Response;
