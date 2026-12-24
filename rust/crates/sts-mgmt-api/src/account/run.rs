// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ROUTE WRAPPER of `/account-api` (`AccountApi.run()`), in Node's
//! order: the gate; a recent sign-in, where the operation asks for one; the
//! person's write budget; what the request names; its query; its media type;
//! a field the operation does not take; its body; the transaction it
//! redeems; and the handler, with who is writing stated to the directory.
//!
//! It is three steps. [`AccountApi::admit`] and [`AccountApi::act`] are
//! synchronous and may wait, so they are for a thread that may: the runtime
//! runs them on the blocking pool, where the token's signature, a password's
//! hash and a directory write are all in place. Between them is
//! [`AccountApi::transactions`], which asks the registry and belongs to the
//! request's own task: its layer settles what the request redeemed.

use axum::http::request::Parts;
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::transactions::declared;
use sts_http::method_refusal;
use sts_transactions::{Ask, Caller, Refusal};

use super::{
    body_schema, operation_of, refuse, send, send_as, text, AccountApi,
    AccountCaller, Out, BASE, DOCUMENT, READ_SCOPE, SCOPE, SHARED,
};
use crate::request::{check_declared, check_headers, parse_query};

/// `AccountApi.API_VERSION`: the document's version where the build may not
/// be shown.
const API_VERSION: &str = "1";

/// `document(req)`: the account API's OpenAPI document as a base serves it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn document(mode: &Mode, version: &str, base: &str) -> Json {
    let mut document = DOCUMENT.clone();
    let version = if mode.publishes_build_detail() {
        version
    } else {
        API_VERSION
    };
    document["info"]["version"] = json!(version);
    document["servers"] = json!([{ "url": base }]);
    document
}

/// This document's name in the table of marked operations.
const DOC: &str = "account";
/// `ssh_user_ca.ts`'s narrower scope for its three operations.
const SSH_SCOPE: &str = "ssh:certificate";

/// The operations that ask for a recent sign-in (`recentAuth`, #1515), by
/// `operationId`. Every self-service operation does as well (#1395).
const RECENT: &[&str] = &[
    "enrolKey",
    "removeKey",
    "changeMfa",
    "actOnOpenPgp",
    "changeAppPasswords",
    "actOnTokens",
    "changeCertificates",
    "changeSigningKeys",
    "removeSelfIssued",
    "actOnPublishedDid",
    "createCredentialOffer",
    "issueSshCertificate",
    "revokeSshCertificate",
    "postEmail",
];

/// A request, as the runtime hands it over.
pub struct Arrived {
    pub parts: Parts,
    pub body: Vec<u8>,
    /// The caller's address.
    pub address: String,
}

/// A request that nothing refused before the transaction it redeems.
pub struct Admitted {
    path: String,
    id: String,
    caller: Option<AccountCaller>,
    query: Map<String, Json>,
    body: Map<String, Json>,
    base: String,
}

/// What an operation's handler is given: the person, and the query and the
/// body as their schemas keep them.
pub struct Asked<'a> {
    /// Its `operationId`.
    pub id: &'a str,
    /// The signed-in person; `None` for an operation that takes no token.
    pub caller: Option<&'a AccountCaller>,
    pub query: Map<String, Json>,
    pub body: Map<String, Json>,
    pub headers: &'a HeaderMap,
    /// The address the request reached this realm at.
    pub base: &'a str,
    pub address: &'a str,
}

impl Asked<'_> {
    // A hot path, a member's reading: no span.
    /// A member of the body as text, or ''.
    pub fn said(&self, name: &str) -> String {
        text(self.body.get(name))
    }

    // A hot path, a member's reading: no span.
    /// A member of the query as text, or ''.
    pub fn asked(&self, name: &str) -> String {
        text(self.query.get(name))
    }

    // A hot path, a member's reading: no span.
    /// The person's name, or '' where nobody is signed in.
    pub fn who(&self) -> &str {
        self.caller.map_or("", |c| c.username.as_str())
    }
}

fn entry_text(entry: &Json, name: &str) -> String {
    text(entry.get(name))
}

fn parameters_of(entry: &Json) -> Vec<Json> {
    entry
        .get("parameters")
        .and_then(Json::as_array)
        .cloned()
        .unwrap_or_default()
}

/// What a query's schema would be, from the parameters it is declared by.
fn query_schema(parameters: &[Json]) -> Json {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for one in parameters.iter().filter(|p| p["in"] == json!("query")) {
        let name = text(one.get("name"));
        if one["required"] == json!(true) {
            required.push(json!(name));
        }
        let schema = one.get("schema").cloned().unwrap_or(json!({}));
        properties.insert(name, schema);
    }
    json!({ "type": "object", "properties": properties,
            "required": required })
}

/// Every operation, in the document's order: its path, its verb, its entry.
fn operations(
) -> impl Iterator<Item = (&'static str, &'static str, &'static Json)> {
    let paths = DOCUMENT.get("paths").and_then(Json::as_object);
    paths.into_iter().flatten().flat_map(|(path, verbs)| {
        let verbs = verbs.as_object().into_iter().flatten();
        verbs.map(move |(verb, entry)| (path.as_str(), verb.as_str(), entry))
    })
}

/// `getIndex`.
fn index() -> Json {
    let mut rows = Vec::new();
    for (path, verb, entry) in operations() {
        let Some(id) = entry.get("operationId") else {
            continue;
        };
        let mut row = json!({
            "method": verb.to_uppercase(), "path": path,
            "operationId": id,
            "tag": entry.pointer("/tags/0"),
            "access": entry.get("x-access"),
            "mirrors": entry.get("x-mirrors"),
            "summary": entry.get("summary"),
            "transaction": id.as_str().and_then(|id| declared(DOC, id))
                .map(|kind| json!({ "type": kind })),
        });
        if verb == "get" {
            let names: Vec<Json> = parameters_of(entry)
                .into_iter()
                .filter(|p| p["in"] == json!("query"))
                .map(|p| p["name"].clone())
                .collect();
            row["query"] = json!(names);
        }
        rows.push(row);
    }
    json!({ "api": "IYA STS Account API",
            "document": format!("{BASE}/openapi.json"),
            "operations": rows })
}

/// Express's answer to a path or an operation there is none of.
fn unrouted(method: &Method, path: &str) -> Response {
    let mut response = sts_http::html(sts_http::express::error_document(
        &format!("Cannot {method} {}", sts_http::express::escape_html(path)),
    ));
    *response.status_mut() = StatusCode::NOT_FOUND;
    response
}

impl AccountApi {
    /// Everything that may refuse a request before it redeems anything; an
    /// `Err` is the answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn admit(&self, arrived: &Arrived) -> Result<Admitted, Box<Response>> {
        let parts = &arrived.parts;
        let path = parts.uri.path().to_string();
        let trimmed = match path.trim_end_matches('/') {
            "" => path.as_str(),
            some => some,
        };
        // `MethodRefusal.methodsFor()`, for a method the path does not have
        // and for a preflight, which wants the methods alone.
        let listed = || -> Vec<&'static str> {
            let has = |verb: &&str| operation_of(verb, trimmed).is_some();
            method_refusal::ORDER.into_iter().filter(has).collect()
        };
        let asked = parts.extensions.get::<method_refusal::MethodsAsked>();
        if asked.is_some() {
            return Err(Box::new(method_refusal::refused(&listed())));
        }
        let Some((id, entry)) = operation_of(parts.method.as_str(), trimmed)
        else {
            return Err(Box::new(match listed() {
                none if none.is_empty() => unrouted(&parts.method, &path),
                some => method_refusal::refused(&some),
            }));
        };
        self.operation(arrived, trimmed, id, entry)
            .map_err(|out| Box::new(send(&parts.method, trimmed, out)))
    }

    /// The registry's part (`redeemIfProtected()` and
    /// `account_transactions.ts`, #2447): `None` and the operation may run,
    /// or the answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn transactions(
        &self,
        arrived: &Arrived,
        admitted: &Admitted,
    ) -> Option<Response> {
        let registry = &self.services.transactions;
        let method = &arrived.parts.method;
        let id = admitted.id.as_str();
        // A person's token is never a program's: the gate refuses one that
        // names nobody.
        let caller = admitted.caller.as_ref().map(|c| Caller {
            sub: c.sub.clone(),
            realm: c.realm.clone(),
            client_id: c.client_id.clone(),
            scopes: c.scopes.clone(),
            jti: c.jti.clone(),
            sid: String::new(),
            program: false,
        });
        let caller = caller.as_ref();
        let body = || Json::Object(admitted.body.clone());
        let answered = match id {
            "postTransactions" => {
                let named = admitted.body.get("operation");
                let known = named.is_some_and(|name| {
                    operations().any(|(_, _, entry)| {
                        entry.get("operationId") == Some(name)
                    })
                });
                let scopes: &[&str] = if known { &[SCOPE] } else { &[] };
                registry.create(DOC, caller, &body(), scopes).await
            }
            "postTransactionsStatus" => registry.status(caller, &body()).await,
            "postTransactionsRevoke" => registry.revoke(caller, &body()).await,
            _ => {
                declared(DOC, id)?;
                let ask = Ask {
                    document: DOC,
                    operation: id,
                    method: method.as_str(),
                    headers: &arrived.parts.headers,
                    caller,
                };
                let refusal = registry.enforce(&ask).await.err()?;
                let out = refused(&refusal);
                return Some(send_as(method, &admitted.path, out, true));
            }
        };
        let out = match answered {
            Ok(body) => Out::ok(body),
            Err(refusal) => refused(&refusal),
        };
        Some(send(method, &admitted.path, out))
    }

    /// The operation of a request that nothing refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act(&self, arrived: &Arrived, admitted: Admitted) -> Response {
        let parts = &arrived.parts;
        let Admitted {
            path,
            id,
            caller,
            query,
            body,
            base,
        } = admitted;
        let who = caller.as_ref().map_or("", |c| c.username.as_str());
        // WHO IS WRITING (#2971): the person, for the directory's
        // protected-field question at every write the operation makes.
        let _writing = sts_directory::ProtectedFields::enter(
            sts_directory::WritePrincipal {
                who: who.to_string(),
                admin_write: parts.method == Method::POST
                    && !who.is_empty()
                    && self.ports.holds_admin_write(who),
                ..Default::default()
            },
        );
        let asked = Asked {
            id: &id,
            caller: caller.as_ref(),
            query,
            body,
            headers: &parts.headers,
            base: &base,
            address: &arrived.address,
        };
        tracing::debug!("account-api: {} {path} is {id}.", parts.method);
        match self.own(&asked).or_else(|| self.ports.answer(&asked)) {
            Some(out) => send(&parts.method, &path, out),
            None => {
                tracing::info!(
                    "account-api: {} {path} ({id}) is not ported to this \
                     runtime yet.",
                    parts.method
                );
                unrouted(&parts.method, parts.uri.path())
            }
        }
    }

    /// What was done where the handler could not be run to its end
    /// (`run()`'s catch).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn failed(why: &str) -> Response {
        tracing::error!(
            "{}account-api: an operation failed: {why}",
            sts_core::log::tag(codes::STS_ACCOUNT_0019)
        );
        let out = refuse(
            500,
            codes::STS_ACCOUNT_0019,
            "That could not be done: the service failed.".into(),
            json!({}),
        );
        send(&Method::GET, "", out)
    }

    fn operation(
        &self,
        arrived: &Arrived,
        path: &str,
        id: String,
        entry: &Json,
    ) -> Result<Admitted, Out> {
        let parts = &arrived.parts;
        let over_tls = parts
            .extensions
            .get::<sts_http::cookie_wire::OverTls>()
            .is_some();
        let base = self.base(&parts.headers, over_tls);
        let writes = parts.method == Method::POST;
        let caller = if entry_text(entry, "x-access") == "person" {
            Some(self.person(parts, &base, &id, writes)?)
        } else {
            None
        };
        if let Some(caller) = &caller {
            if self.sign_in_is_stale(&id, caller) {
                return Err(Out::ok(self.step_up_answer()));
            }
            // A status asked for changes nothing (`readsOnly`, #2447).
            if writes && id != "postTransactionsStatus" {
                self.within_write_budget(caller)?;
            }
        }
        let mut parameters = parameters_of(entry);
        let raw = parse_query(parts.uri.query().unwrap_or(""));
        let schema = query_schema(&parameters);
        parameters.extend(SHARED.iter().cloned());
        if let Some((code, why)) = check_declared(&parameters, &raw) {
            let code = if code == codes::STS_API_0143 {
                codes::STS_ACCOUNT_0021
            } else {
                codes::STS_ACCOUNT_0020
            };
            return Err(refuse(400, code, why, json!({})));
        }
        let named = parts.headers.keys().map(|k| k.as_str());
        if let Some(why) = check_headers(&parameters, named) {
            let code = codes::STS_ACCOUNT_0022;
            return Err(refuse(400, code, why, json!({})));
        }
        let raw = Json::Object(raw.into_iter().collect());
        let query =
            self.ports.checked(&raw, "query", &schema).map_err(|why| {
                refuse(400, codes::STS_ACCOUNT_0016, why, json!({}))
            })?;
        let body = if writes {
            self.body_of(arrived, entry)?
        } else {
            Map::new()
        };
        Ok(Admitted {
            path: path.to_string(),
            id,
            caller,
            query,
            body,
            base,
        })
    }

    /// The gate, with the scopes this operation takes.
    fn person(
        &self,
        parts: &Parts,
        base: &str,
        id: &str,
        writes: bool,
    ) -> Result<AccountCaller, Out> {
        // A create is a read at this gate only (`acceptsReadScope`, #2447).
        let reading = !writes || id == "postTransactions";
        let mut accepted = vec![SCOPE];
        if id.contains("SshCertificate") {
            accepted.push(SSH_SCOPE);
        }
        if reading {
            accepted.push(READ_SCOPE);
        }
        self.authenticate(
            &parts.method,
            &parts.headers,
            &format!("{base}{}", parts.uri.path()),
            base,
            &accepted,
            !writes,
            crate::router::certificate_of(&parts.extensions),
        )
    }

    /// The API's own operations.
    fn own(&self, asked: &Asked<'_>) -> Option<Out> {
        Some(Out::ok(match (asked.id, asked.caller) {
            ("getIndex", _) => index(),
            ("getOpenApi", _) => self.document(asked.base),
            ("getLocale", _) => json!({
                "locale": self.ports.locale(asked.headers, ""),
                "version": self.version_data(),
            }),
            ("getMe", Some(c)) => self.me(c, asked.headers),
            ("getOverview", Some(c)) => self.overview(c),
            // Neither says more than that its identifier was redeemed, and
            // one the model no longer marks redeems none and says so.
            (
                "postTransactionsProbe" | "postTransactionsProbeNavigation",
                _,
            ) => match declared(DOC, asked.id) {
                Some(_) => json!({ "ok": true }),
                None => return Some(unmarked()),
            },
            ("getAnnouncements", Some(_)) => {
                let since = asked.asked("since").trim().parse::<f64>();
                let since = since.unwrap_or(0.0);
                self.ports.announcements(since as i64)
            }
            _ => return None,
        }))
    }

    fn document(&self, base: &str) -> Json {
        let services = &self.services;
        document(&services.mode, &services.version.version, base)
    }

    fn recent_auth_s(&self) -> i64 {
        let settings = &self.services.settings;
        settings.value_of("account.recentAuthMinutes").as_int() * 60
    }

    /// `stepUpAnswer()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn step_up_answer(&self) -> Json {
        json!({ "ok": false, "stepUp": { "prompt": "login",
                                         "maxAge": self.recent_auth_s() } })
    }

    /// `recentAuth && !signedInRecently(caller)`.
    fn sign_in_is_stale(&self, id: &str, caller: &AccountCaller) -> bool {
        if !RECENT.contains(&id) && !id.contains("SelfService") {
            return false;
        }
        let limit = self.recent_auth_s();
        let at = self.ports.last_authenticated_at(caller.sign_on.as_ref());
        let now = chrono::Utc::now().timestamp();
        limit != 0 && !(at > 0 && now - at <= limit)
    }

    /// `overWriteBudget()` (#2167): the person's writes in the window, and
    /// in the shorter one beside it. Both are counted, and of two refusals
    /// the later is said.
    fn within_write_budget(&self, caller: &AccountCaller) -> Result<(), Out> {
        let number = |key: &str| self.services.settings.value_of(key).as_int();
        let most = number("account.writesPerSubject");
        if caller.sub.is_empty() || most <= 0 {
            return Ok(());
        }
        let who = format!("{}|{}", caller.realm, caller.sub);
        let window = number("account.writeWindowS").max(1);
        let long = self.ports.over_budget("account-write", &who, most, window);
        let burst_most = number("account.burstWritesPerSubject");
        let burst = if burst_most > 0 {
            let window = number("account.burstWindowS").max(1).min(window);
            self.ports.over_budget(
                "account-write-burst",
                &who,
                burst_most,
                window,
            )
        } else {
            None
        };
        match long.max(burst) {
            None => Ok(()),
            Some(wait) => Err(self.too_many_writes(wait.max(1))),
        }
    }

    fn too_many_writes(&self, wait: i64) -> Out {
        const SAID: &str = "refusals.limits.tooManyActs";
        let seconds = wait.to_string();
        let why = self.ports.text("", SAID, &[("seconds", &seconds)]);
        let mut out = refuse(
            429,
            codes::STS_ACCOUNT_0024,
            why,
            json!({ "messages": [
                { "key": SAID, "params": { "seconds": wait } },
            ] }),
        );
        out.headers.push(("retry-after", seconds));
        out
    }

    /// The body: its media type, its members and its schema.
    fn body_of(
        &self,
        arrived: &Arrived,
        entry: &Json,
    ) -> Result<Map<String, Json>, Out> {
        let kind = arrived
            .parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let essence = kind.split(';').next().unwrap_or("").trim();
        if (!kind.is_empty() || !arrived.body.is_empty())
            && !essence.eq_ignore_ascii_case("application/json")
        {
            return Err(refuse(
                415,
                codes::STS_ACCOUNT_0017,
                "This API takes a JSON request body (Content-Type: \
                 application/json)."
                    .into(),
                json!({}),
            ));
        }
        let parsed = serde_json::from_slice::<Json>(&arrived.body);
        let parsed = parsed.ok().filter(Json::is_object).unwrap_or(json!({}));
        let Some(schema) = body_schema(entry) else {
            return Ok(parsed.as_object().cloned().unwrap_or_default());
        };
        let refused =
            |why| refuse(400, codes::STS_ACCOUNT_0018, why, json!({}));
        if let Some(why) = unknown_fields(schema, &parsed) {
            return Err(refused(why));
        }
        self.ports.checked(&parsed, "body", schema).map_err(refused)
    }
}

/// A refusal of the registry's, with its headers.
fn refused(refusal: &Refusal) -> Out {
    Out {
        status: refusal.status,
        body: refusal.body(),
        code: Some(refusal.code),
        headers: refusal.headers(),
    }
}

fn unmarked() -> Out {
    refuse(
        503,
        codes::STS_TXN_0014,
        "The transaction registry could not be reached.".into(),
        json!({ "error": "transaction_unavailable" }),
    )
}

/// `unknownFields()`: A FIELD THE OPERATION DOES NOT TAKE IS REFUSED, NOT
/// DROPPED. A schema that is no closed object is left to itself, and one
/// that names members by a pattern is closed only where it says so.
fn unknown_fields(schema: &Json, body: &Json) -> Option<String> {
    let known = schema.get("properties")?.as_object()?;
    if schema.get("patternProperties").is_some() {
        return None;
    }
    if schema
        .get("additionalProperties")
        .is_some_and(|a| a != &Json::Bool(false))
    {
        return None;
    }
    let mut unknown: Vec<&String> = body
        .as_object()?
        .keys()
        .filter(|k| !known.contains_key(*k))
        .collect();
    unknown.sort();
    let named: Vec<String> =
        unknown.iter().map(|n| format!("\"{n}\"")).collect();
    let end = match unknown.len() {
        0 => return None,
        1 => "is not a field",
        _ => "are not fields",
    };
    Some(format!(
        "body: {} {end} this operation takes.",
        named.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    /// An operation that names members by a pattern leaves the rest to its
    /// schema; any other says which field it does not take.
    #[test]
    fn a_pattern_leaves_the_names_to_the_schema() {
        let body = json!({ "id": "a", "lim_t0r0_count": "1" });
        let mut schema = json!({ "properties": { "id": {} } });
        let why = unknown_fields(&schema, &body).unwrap();
        assert!(why.contains("\"lim_t0r0_count\" is not a field"), "{why}");
        schema["patternProperties"] = json!({ "^lim_": {} });
        assert_eq!(unknown_fields(&schema, &body), None);
    }
}
