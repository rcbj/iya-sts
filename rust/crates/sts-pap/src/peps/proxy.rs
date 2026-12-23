// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The document that configures a remote enforcement point's reverse proxy
//! (`validate()` of `xacml/xacml_pep_proxy.ts`): its upstream, its public
//! origin and its routes, each with ONE choice of the policy that decides it.
//!
//! A document has one normal form: every member present, in Node's order.
//! What is stored, sent and hashed is that form.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_pdp::js::{self, Object};
use sts_pdp::store::Refused;
use url::Url;

use super::listeners::is_id;
use super::settings::Permits;
use super::{control, parsed};

const DOCUMENT_MEMBERS: [&str; 6] = [
    "enabled",
    "upstream",
    "publicBaseUrl",
    "upstreamTimeoutMs",
    "maxBodyBytes",
    "routes",
];
const ROUTE_MEMBERS: [&str; 11] = [
    "id",
    "path",
    "match",
    "methods",
    "mechanisms",
    "application",
    "authorization",
    "identity",
    "forwardCredentials",
    "signals",
    "multipleAccounts",
];
const AUTHORIZATION_KINDS: [&str; 3] = ["policy", "simple", "public"];
const AUTHORIZATION_MEMBERS: [&str; 5] =
    ["kind", "policy", "resource", "actionModel", "roles"];
/// `ACTION_MODELS`: the actions of each.
pub const ACTION_MODELS: [(&str, &[&str]); 3] = [
    ("method", &[]),
    ("crud", &["create", "read", "update", "delete"]),
    ("read-write", &["read", "write"]),
];
/// `MAX_ROLES_PER_ACTION`.
pub const MAX_ROLES_PER_ACTION: usize = 8;
const IDENTITY_MODES: [&str; 3] = ["headers", "saml", "jwt"];
const IDENTITY_MEMBERS: [&str; 3] = ["mode", "headers", "separator"];
/// The claims a header may carry.
pub const IDENTITY_CLAIMS: [&str; 10] = [
    "sub",
    "username",
    "email",
    "name",
    "given_name",
    "family_name",
    "groups",
    "mechanism",
    "acr",
    "amr",
];
pub const MAX_IDENTITY_HEADERS: usize = 16;
/// `METHODS`.
pub const METHODS: [&str; 7] =
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
/// `MECHANISMS`.
pub const MECHANISMS: [&str; 4] = ["session", "oauth2", "saml2", "basic"];
const MAX_ROUTES: usize = 64;
/// The longest document read: 1 MiB.
const MAX_DOCUMENT: usize = 1_048_576;
const RESERVED_HEADERS: [&str; 15] = [
    "authorization",
    "cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
    "forwarded",
    "set-cookie",
];
const TEXT_MAX: usize = 1024;
const RESERVED_PREFIX: &str = "/.iya-pep";
/// `CALLBACK_PATH`.
pub const CALLBACK_PATH: &str = "/.iya-pep/callback";

fn refused(code: ErrorCode, why: impl Into<String>) -> Refused {
    Refused::new(code, why)
}

/// `actionOf()`: the action a method is, under a model.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn action_of<'a>(model: &str, method: &'a str) -> &'a str {
    let write = |crud: &'static str| match model {
        "crud" => Some(crud),
        "read-write" => Some("write"),
        _ => None,
    };
    let action = match method {
        "GET" | "HEAD" | "OPTIONS" if model != "method" => {
            write("read").map(|_| "read")
        }
        "POST" => write("create"),
        "PUT" | "PATCH" => write("update"),
        "DELETE" => write("delete"),
        _ => None,
    };
    action.unwrap_or(method)
}

/// The actions of a model, or none for what is not one.
/// A hot path, as [`action_of`].
pub fn actions_of(model: &str) -> Option<&'static [&'static str]> {
    ACTION_MODELS
        .iter()
        .find(|(name, _)| *name == model)
        .map(|(_, actions)| *actions)
}

/// `isPublic()`. A hot path, as [`action_of`].
pub fn is_public(route: &Json) -> bool {
    route["authorization"]["kind"] == "public"
}

/// Whether a route takes a mechanism. A hot path, as [`action_of`].
pub fn takes(route: &Json, mechanism: &str) -> bool {
    route["mechanisms"]
        .as_array()
        .is_some_and(|all| all.iter().any(|one| one == mechanism))
}

/// The routes of a document in its normal form. A hot path, as
/// [`action_of`].
pub fn routes(proxy: &Json) -> &[Json] {
    proxy["routes"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// `usesSession()`. A hot path, as [`action_of`].
pub fn uses_session(proxy: &Json) -> bool {
    routes(proxy).iter().any(|route| takes(route, "session"))
}

/// `generatedPolicyName()`: `owner` is a point's name, or `@` and a
/// cluster's.
#[tracing::instrument(level = "debug")]
pub fn generated_policy_name(owner: &str, route: &str) -> String {
    let clean = |text: &str| -> String {
        text.encode_utf16()
            .map(|unit| match u8::try_from(unit) {
                Ok(b) if b.is_ascii_alphanumeric() || b"._-".contains(&b) => {
                    char::from(b)
                }
                _ => '_',
            })
            .collect()
    };
    let (prefix, owner) = match owner.strip_prefix('@') {
        Some(cluster) => ("pepc-", cluster),
        None => ("pep-", owner),
    };
    let id: String = clean(route).chars().take(64).collect();
    let room = 128 - prefix.len() - 1 - id.len();
    let owner: String = clean(owner).chars().take(room).collect();
    format!("{prefix}{owner}-{id}")
}

fn is_policy_name(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

// `urlProblem()`, or the URL.
fn url_of(value: Option<&Json>, member: &str) -> Result<Url, String> {
    let text = value
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty() && js::length(s) <= TEXT_MAX)
        .ok_or_else(|| {
            format!(
                "`{member}` must be an absolute http or https URL of at most \
                 {TEXT_MAX} characters."
            )
        })?;
    let url = Url::parse(text).map_err(|_| {
        format!("`{member}` is not an absolute URL: \"{text}\".")
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "`{member}` must be http or https, not {}:.",
            url.scheme()
        ));
    }
    let userinfo = text.match_indices("//").any(|(at, _)| {
        let rest = &text[at + 2..];
        rest.split('/')
            .next()
            .is_some_and(|host| host.contains('@'))
    });
    if !url.username().is_empty()
        || url.password().is_some()
        || text.contains(['?', '#'])
        || userinfo
    {
        return Err(format!(
            "`{member}` may carry no user name, password, query or fragment: \
             the proxy forwards to a fixed address and takes nothing of it \
             from a request."
        ));
    }
    Ok(url)
}

fn path_problem(value: Option<&Json>) -> Option<String> {
    let path = value
        .and_then(Json::as_str)
        .filter(|p| p.starts_with('/') && js::length(p) <= TEXT_MAX);
    let Some(path) = path else {
        return Some(format!(
            "a route `path` starts with \"/\" and is at most {TEXT_MAX} \
             characters"
        ));
    };
    if path.contains("//")
        || path.contains(['%', '\\', '?', '#', ' '])
        || control(path)
    {
        return Some(
            "a route `path` may hold no \"//\", \"%\", \"\\\", \"?\", \"#\", \
             space or control character, because each lets the path a policy \
             is asked about differ from the path the application serves"
                .to_string(),
        );
    }
    path.split('/')
        .any(|segment| matches!(segment, "." | ".."))
        .then(|| {
            "a route `path` may hold no \".\" or \"..\" segment".to_string()
        })
}

fn header_problem(name: &str) -> Option<String> {
    let member = "identity.headers.name";
    let token = name.len() <= 128
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b)
        });
    if !token {
        return Some(format!(
            "`{member}` must be a header name (an RFC 9110 token of at most \
             128 characters), or empty for none"
        ));
    }
    let lower = name.to_ascii_lowercase();
    (RESERVED_HEADERS.contains(&lower.as_str())
        || lower.starts_with("x-forwarded-"))
    .then(|| {
        format!(
            "`{member}` may not be {name}, which the proxy itself writes or \
             strips on the forwarded request"
        )
    })
}

fn integer_of(
    value: Option<&Json>,
    default: i64,
    min: i64,
    max: i64,
) -> Option<i64> {
    match value {
        None => Some(default),
        some => super::safe_integer(some).filter(|n| (min..=max).contains(n)),
    }
}

// `textOf()`: none for what is not a plain text.
fn text_of(value: Option<&Json>) -> Option<String> {
    match value {
        None => Some(String::new()),
        some => some?
            .as_str()
            .filter(|s| js::length(s) <= TEXT_MAX && !control(s))
            .map(str::to_string),
    }
}

fn stray<'a>(node: &'a Object, allowed: &[&str]) -> Option<&'a String> {
    node.keys().find(|key| !allowed.contains(&key.as_str()))
}

// Distinct texts from a closed list, or none.
fn distinct(value: &Json, from: &[&str]) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for one in value.as_array()? {
        let one = one.as_str().filter(|one| from.contains(one))?;
        if out.iter().any(|held| held == one) {
            return None;
        }
        out.push(one.to_string());
    }
    Some(out)
}

fn identity_headers(at: &str, given: &Json) -> Result<Vec<Json>, Refused> {
    let shape = |why: String| refused(codes::STS_XACML_0225, why);
    let list = given
        .as_array()
        .filter(|list| list.len() <= MAX_IDENTITY_HEADERS)
        .ok_or_else(|| {
            shape(format!(
                "{at}: `identity.headers` is a list of at most \
                 {MAX_IDENTITY_HEADERS} {{ name, claim }}."
            ))
        })?;
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for one in list {
        let node = one
            .as_object()
            .filter(|node| stray(node, &["name", "claim"]).is_none())
            .ok_or_else(|| {
                shape(format!(
                    "{at}: each of `identity.headers` is {{ name, claim }} \
                     and nothing else."
                ))
            })?;
        let name = match node.get("name") {
            None => "",
            Some(Json::String(name)) => name,
            // What is not a text is no header's name.
            Some(_) => "\n",
        };
        if let Some(problem) = header_problem(name) {
            return Err(refused(
                codes::STS_XACML_0198,
                format!("{at}: {problem}."),
            ));
        }
        if name.is_empty() {
            return Err(shape(format!(
                "{at}: `identity.headers.name` is required."
            )));
        }
        let lower = name.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Err(shape(format!(
                "{at}: `identity.headers` names {name} twice (header names \
                 are compared without case)."
            )));
        }
        let claim = node
            .get("claim")
            .and_then(Json::as_str)
            .filter(|claim| IDENTITY_CLAIMS.contains(claim))
            .ok_or_else(|| {
                refused(
                    codes::STS_XACML_0226,
                    format!(
                        "{at}: the claim of {name} is one of {}.",
                        IDENTITY_CLAIMS.join(", ")
                    ),
                )
            })?;
        seen.push(lower);
        out.push(json!({ "name": name, "claim": claim }));
    }
    Ok(out)
}

fn identity_of(
    raw: Option<&Json>,
    public: bool,
    at: &str,
) -> Result<Json, Refused> {
    let Some(raw) = raw else {
        return Ok(json!({ "mode": "headers", "headers": [],
                          "separator": "," }));
    };
    let shape = |why: String| refused(codes::STS_XACML_0224, why);
    let node = raw.as_object().ok_or_else(|| {
        shape(format!(
            "{at}: `identity` is an object with {}.",
            IDENTITY_MEMBERS.join(", ")
        ))
    })?;
    if let Some(stray) = stray(node, &IDENTITY_MEMBERS) {
        return Err(refused(
            codes::STS_XACML_0185,
            format!(
                "{at}: `identity` carries \"{stray}\", which it does not have."
            ),
        ));
    }
    let mode = match node.get("mode") {
        None => Some("headers"),
        some => some
            .and_then(Json::as_str)
            .filter(|mode| IDENTITY_MODES.contains(mode)),
    };
    let mode = mode.ok_or_else(|| {
        shape(format!(
            "{at}: `identity.mode` is one of {}.",
            IDENTITY_MODES.join(", ")
        ))
    })?;
    let none = json!([]);
    let given = node.get("headers").unwrap_or(&none);
    if mode != "headers" && given.as_array().is_some_and(|l| !l.is_empty()) {
        return Err(shape(format!(
            "{at}: `identity.headers` belongs to mode headers alone."
        )));
    }
    let headers = identity_headers(at, given)?;
    let separator = match node.get("separator") {
        None => Some(","),
        some => some.and_then(Json::as_str).filter(|s| {
            s.len() == 1
                && s.bytes()
                    .all(|b| b.is_ascii_graphic() && !b.is_ascii_alphanumeric())
        }),
    };
    let separator = separator.ok_or_else(|| {
        refused(
            codes::STS_XACML_0227,
            format!(
                "{at}: `identity.separator` is one printable ASCII character \
                 that is not a letter or a digit."
            ),
        )
    })?;
    if public && (mode != "headers" || !headers.is_empty()) {
        return Err(shape(format!(
            "{at} is public and names an `identity`: a public route \
             establishes nobody to forward."
        )));
    }
    Ok(json!({ "mode": mode, "headers": headers, "separator": separator }))
}

/// Whether a text is a scheme, a colon and no space.
fn is_absolute_uri(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
        && !rest.is_empty()
        && !rest.contains(js::is_space)
}

fn is_web_url(text: &str) -> bool {
    ["http://", "https://"].iter().any(|scheme| {
        text.strip_prefix(scheme).is_some_and(|rest| {
            !rest.starts_with(|c: char| {
                js::is_space(c) || matches!(c, '/' | '?' | '#')
            }) && !rest.is_empty()
        })
    })
}

fn roles_of(
    given: Option<&Json>,
    model: &str,
    at: &str,
) -> Result<Object, Refused> {
    let shape = |why: String| refused(codes::STS_XACML_0264, why);
    let given = match given {
        None | Some(Json::Null) => return Ok(Object::new()),
        Some(given) => given.as_object().ok_or_else(|| {
            shape(format!(
                "{at}: `authorization.roles` is an object of action → role \
                 names."
            ))
        })?,
    };
    let actions = actions_of(model).unwrap_or_default();
    let mut out = Object::new();
    for (action, raw) in given {
        let list: &[Json] = match raw {
            Json::Array(list) => list,
            one => std::slice::from_ref(one),
        };
        let mut names: Vec<&str> = Vec::new();
        let good = actions.contains(&action.as_str())
            && (1..=MAX_ROLES_PER_ACTION).contains(&list.len())
            && list.iter().all(|one| {
                let name = one.as_str().map(js::trim).filter(|name| {
                    !name.is_empty()
                        && js::length(name) <= 128
                        && !control(name)
                        && !names.contains(name)
                });
                names.extend(name);
                name.is_some()
            });
        if !good {
            return Err(shape(format!(
                "{at}: `authorization.roles` names, for an action of the \
                 {model} model ({}), one to {MAX_ROLES_PER_ACTION} distinct \
                 role names; \"{action}\" is not that.",
                actions.join(", ")
            )));
        }
        out.insert(action.clone(), json!(names));
    }
    Ok(out)
}

fn authorization_of(
    raw: Option<&Json>,
    at: &str,
    id: &str,
    owner: &str,
) -> Result<Json, Refused> {
    let kinds = |why: String| refused(codes::STS_XACML_0263, why);
    let shape = |why: String| refused(codes::STS_XACML_0264, why);
    let raw = raw.filter(|raw| !raw.is_null()).ok_or_else(|| {
        kinds(format!(
            "{at} has no `authorization`: every route makes one choice — an \
             existing policy (kind policy), a simple generated policy (kind \
             simple) or Public (kind public) — and every request on it is \
             decided by that policy."
        ))
    })?;
    let node = raw.as_object().ok_or_else(|| {
        kinds(format!(
            "{at}: `authorization` is an object with {}.",
            AUTHORIZATION_MEMBERS.join(", ")
        ))
    })?;
    if let Some(stray) = stray(node, &AUTHORIZATION_MEMBERS) {
        return Err(kinds(format!(
            "{at}'s `authorization` carries \"{stray}\", which it does not \
             have. It has {}.",
            AUTHORIZATION_MEMBERS.join(", ")
        )));
    }
    let kind = node
        .get("kind")
        .and_then(Json::as_str)
        .filter(|kind| AUTHORIZATION_KINDS.contains(kind))
        .ok_or_else(|| {
            kinds(format!(
                "{at}: `authorization.kind` is one of {}.",
                AUTHORIZATION_KINDS.join(", ")
            ))
        })?;
    let named = match node.get("policy") {
        None => Some(""),
        some => some
            .and_then(Json::as_str)
            .filter(|name| name.is_empty() || is_policy_name(name)),
    };
    let named = named.ok_or_else(|| {
        shape(format!(
            "{at}: `authorization.policy` is the name of a policy in this \
             realm's repository, 1 to 128 letters, digits, dots, dashes or \
             underscores."
        ))
    })?;
    let policy = if kind != "policy" && !owner.is_empty() {
        generated_policy_name(owner, id)
    } else {
        named.to_string()
    };
    if kind == "policy" && policy.is_empty() {
        return Err(shape(format!(
            "{at} chooses an existing policy and names none: \
             `authorization.policy` is the policy's name."
        )));
    }
    let resource = text_of(node.get("resource"))
        .filter(|uri| uri.is_empty() || is_absolute_uri(uri))
        .ok_or_else(|| {
            shape(format!(
                "{at}: `authorization.resource` is an absolute URI of at \
                 most {TEXT_MAX} characters, or empty for the request's \
                 normalised path."
            ))
        })?;
    if kind != "policy" && !is_web_url(&resource) {
        return Err(shape(format!(
            "{at}'s generated policy decides one resource, so \
             `authorization.resource` is the absolute http or https URL \
             requests on it are sent as — by default the proxy's base URL \
             and the route's path."
        )));
    }
    let model = match node.get("actionModel") {
        None => None,
        Some(Json::String(s)) if s.is_empty() => None,
        some => Some(some.and_then(Json::as_str).unwrap_or("\n")),
    };
    let usual = if kind == "simple" {
        "read-write"
    } else {
        "method"
    };
    let model = model.unwrap_or(usual);
    if actions_of(model).is_none() {
        let all: Vec<&str> = ACTION_MODELS.iter().map(|(n, _)| *n).collect();
        return Err(shape(format!(
            "{at}: `authorization.actionModel` is one of {}.",
            all.join(", ")
        )));
    }
    let wrong = match kind {
        "simple" if model == "method" => {
            Some("crud or read-write, which its roles are given by")
        }
        "public" if model != "method" => {
            Some("method: its policy permits the route's methods to anyone")
        }
        _ => None,
    };
    if let Some(wrong) = wrong {
        return Err(shape(format!(
            "{at}: a {kind} route's action model is {wrong}."
        )));
    }
    let roles = roles_of(node.get("roles"), model, at)?;
    if kind != "simple" && !roles.is_empty() {
        return Err(shape(format!(
            "{at}: only a simple route names roles; a {kind} route's \
             `authorization.roles` is empty."
        )));
    }
    Ok(
        json!({ "kind": kind, "policy": policy, "resource": resource,
               "actionModel": model, "roles": roles }),
    )
}

fn mechanisms_of(
    raw: Option<&Json>,
    public: bool,
    at: &str,
) -> Result<Vec<String>, Refused> {
    let shape = |why: String| refused(codes::STS_XACML_0196, why);
    let all = MECHANISMS.join(", ");
    let named = match raw {
        None => Vec::new(),
        Some(raw) => distinct(raw, &MECHANISMS).ok_or_else(|| {
            shape(format!(
                "{at}: `mechanisms` is a list of distinct mechanisms from \
                 {all}."
            ))
        })?,
    };
    if public && !named.is_empty() {
        return Err(shape(format!(
            "{at} is public and names mechanisms: a public route takes no \
             credential — its policy decides an anonymous subject — so it \
             names none."
        )));
    }
    if !public && named.is_empty() {
        return Err(shape(format!(
            "{at} is not public and names no mechanism, so nobody could ever \
             be let through it. Name at least one of {all}, or make its \
             authorization Public."
        )));
    }
    Ok(named)
}

fn application_of(
    raw: Option<&Json>,
    public: bool,
    at: &str,
) -> Result<String, Refused> {
    let application = text_of(raw).ok_or_else(|| {
        refused(
            codes::STS_XACML_0199,
            format!(
                "{at}: `application` is a string of at most {TEXT_MAX} \
                 characters with no control character."
            ),
        )
    })?;
    let why = match (public, application.is_empty()) {
        (true, false) => {
            "is public and names an application: a public route checks no \
             credential, so there is nothing an application's entry could \
             say about it."
        }
        (false, true) => {
            "names no `application`: a token is accepted only for the \
             audience of the application the route fronts, an assertion only \
             for its entity ID, and a browser signs in as its client, so the \
             route names it by its identifier."
        }
        _ => return Ok(application),
    };
    Err(refused(codes::STS_XACML_0197, format!("{at} {why}")))
}

fn switch(
    route: &Object,
    name: &str,
    default: bool,
    at: &str,
) -> Result<bool, Refused> {
    match route.get(name) {
        None => Ok(default),
        Some(Json::Bool(on)) => Ok(*on),
        Some(_) => Err(refused(
            codes::STS_XACML_0199,
            format!("{at}: `{name}` is true or false."),
        )),
    }
}

fn route_of(
    raw: &Json,
    index: usize,
    seen: &[Json],
    owner: &str,
) -> Result<Json, Refused> {
    let place = format!("Route {}", index + 1);
    let route = raw.as_object().ok_or_else(|| {
        refused(codes::STS_XACML_0191, format!("{place} is not an object."))
    })?;
    if let Some(stray) = stray(route, &ROUTE_MEMBERS) {
        return Err(refused(
            codes::STS_XACML_0185,
            format!(
                "{place} carries \"{stray}\", which a route does not have. A \
                 route has {}.",
                ROUTE_MEMBERS.join(", ")
            ),
        ));
    }
    let id = route
        .get("id")
        .and_then(Json::as_str)
        .filter(|id| is_id(id))
        .ok_or_else(|| {
            refused(
                codes::STS_XACML_0192,
                format!(
                    "{place}'s `id` must be 1 to 64 letters, digits, dots, \
                     dashes or underscores."
                ),
            )
        })?;
    if seen.iter().any(|other| other["id"] == id) {
        return Err(refused(
            codes::STS_XACML_0192,
            format!("Two routes are called \"{id}\"; a route `id` is unique."),
        ));
    }
    let at = format!("{place} (\"{id}\")");
    if let Some(problem) = path_problem(route.get("path")) {
        return Err(refused(
            codes::STS_XACML_0193,
            format!("{at}: {problem}."),
        ));
    }
    let path = js::text(route.get("path"));
    let under = path.strip_prefix(RESERVED_PREFIX);
    if under.is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) {
        return Err(refused(
            codes::STS_XACML_0300,
            format!(
                "{at}: a route `path` may not be {RESERVED_PREFIX} or under \
                 {RESERVED_PREFIX}/, which the proxy keeps for its own \
                 callback and sign-out."
            ),
        ));
    }
    let matching = match route.get("match") {
        None => Some("prefix"),
        some => some
            .and_then(Json::as_str)
            .filter(|m| matches!(*m, "prefix" | "exact")),
    };
    let matching = matching.ok_or_else(|| {
        refused(
            codes::STS_XACML_0194,
            format!("{at}: `match` is \"prefix\" or \"exact\"."),
        )
    })?;
    let all = METHODS.join(", ");
    let methods = route.get("methods").ok_or_else(|| {
        refused(
            codes::STS_XACML_0262,
            format!(
                "{at} has no `methods`: list the methods it allows — every \
                 one of {all} for any, none for deny-all."
            ),
        )
    })?;
    let methods = distinct(methods, &METHODS).ok_or_else(|| {
        refused(
            codes::STS_XACML_0195,
            format!(
                "{at}: `methods` is a list of distinct methods from {all} — \
                 all of them for any, empty for deny-all."
            ),
        )
    })?;
    let authorization =
        authorization_of(route.get("authorization"), &at, id, owner)?;
    let public = authorization["kind"] == "public";
    let mechanisms = mechanisms_of(route.get("mechanisms"), public, &at)?;
    let application = application_of(route.get("application"), public, &at)?;
    let signals = switch(route, "signals", true, &at)?;
    let identity = identity_of(route.get("identity"), public, &at)?;
    let forward = switch(route, "forwardCredentials", false, &at)?;
    let multiple = switch(route, "multipleAccounts", false, &at)?;
    if multiple && !mechanisms.iter().any(|one| one == "session") {
        return Err(refused(
            codes::STS_XACML_0257,
            format!(
                "{at} sets `multipleAccounts` but takes no `session` \
                 mechanism: several accounts are several browser sign-ins, \
                 which only the session mechanism makes."
            ),
        ));
    }
    Ok(json!({
        "id": id, "path": path, "match": matching, "methods": methods,
        "mechanisms": mechanisms, "application": application,
        "authorization": authorization, "identity": identity,
        "forwardCredentials": forward, "signals": signals,
        "multipleAccounts": multiple,
    }))
}

// `publicBaseUrl` as the origin it is, or empty.
fn public_base_of(node: &Object, permits: Permits) -> Result<String, Refused> {
    let shape = |why: String| refused(codes::STS_XACML_0188, why);
    let given = match node.get("publicBaseUrl") {
        None => return Ok(String::new()),
        Some(Json::String(s)) if s.is_empty() => return Ok(String::new()),
        some => some,
    };
    let url = url_of(given, "publicBaseUrl").map_err(shape)?;
    if url.path() != "/" {
        return Err(shape(format!(
            "`publicBaseUrl` is the ORIGIN a browser reaches the proxy at — \
             scheme, host and port — with no path, because the session \
             mechanism's callback is {CALLBACK_PATH} at its root."
        )));
    }
    if url.scheme() != "https" && !permits.clear_origin {
        return Err(shape(
            "`publicBaseUrl` must be https in product mode: the proxy's \
             session cookie is Secure and the sign-in it completes carries \
             an authorization code."
                .to_string(),
        ));
    }
    Ok(url.origin().ascii_serialization())
}

/// `validate()`: `owner` is whose document it is, which names the policies
/// it generates; empty for a document nobody holds yet.
#[tracing::instrument(level = "debug", skip(input))]
pub fn validate(
    input: &Json,
    owner: &str,
    permits: Permits,
) -> Result<Json, Refused> {
    let read;
    let document = match input {
        Json::String(text) => {
            if js::length(text) > MAX_DOCUMENT {
                return Err(refused(
                    codes::STS_XACML_0355,
                    "The configuration is longer than 1 MiB.",
                ));
            }
            read = serde_json::from_str::<Json>(text).map_err(|e| {
                refused(
                    codes::STS_XACML_0184,
                    format!("The configuration is not JSON: {e}."),
                )
            })?;
            &read
        }
        other => other,
    };
    let node = document.as_object().ok_or_else(|| {
        refused(
            codes::STS_XACML_0184,
            format!(
                "The configuration is a JSON object with {}.",
                DOCUMENT_MEMBERS.join(", ")
            ),
        )
    })?;
    if let Some(stray) = stray(node, &DOCUMENT_MEMBERS) {
        return Err(refused(
            codes::STS_XACML_0185,
            format!(
                "The configuration carries \"{stray}\", which it does not \
                 have. It has {}.",
                DOCUMENT_MEMBERS.join(", ")
            ),
        ));
    }
    let enabled = match node.get("enabled") {
        None => true,
        Some(Json::Bool(on)) => *on,
        Some(_) => {
            return Err(refused(
                codes::STS_XACML_0186,
                "`enabled` is true or false.",
            ))
        }
    };
    url_of(node.get("upstream"), "upstream")
        .map_err(|why| refused(codes::STS_XACML_0187, why))?;
    let public_base = public_base_of(node, permits)?;
    let timeout = integer_of(node.get("upstreamTimeoutMs"), 10_000, 1, 120_000)
        .ok_or_else(|| {
            refused(
                codes::STS_XACML_0189,
                "`upstreamTimeoutMs` is an integer from 1 to 120000.",
            )
        })?;
    let most = integer_of(node.get("maxBodyBytes"), 1_048_576, 0, 104_857_600)
        .ok_or_else(|| {
            refused(
                codes::STS_XACML_0190,
                "`maxBodyBytes` is an integer from 0 to 104857600.",
            )
        })?;
    let none = json!([]);
    let given = node
        .get("routes")
        .unwrap_or(&none)
        .as_array()
        .filter(|routes| routes.len() <= MAX_ROUTES)
        .ok_or_else(|| {
            refused(
                codes::STS_XACML_0191,
                format!("`routes` is a list of at most {MAX_ROUTES} routes."),
            )
        })?;
    let mut routes: Vec<Json> = Vec::with_capacity(given.len());
    for (i, raw) in given.iter().enumerate() {
        let route = route_of(raw, i, &routes, owner)?;
        routes.push(route);
    }
    let session = routes.iter().any(|route| takes(route, "session"));
    if session && public_base.is_empty() {
        return Err(refused(
            codes::STS_XACML_0188,
            format!(
                "A route accepts the session mechanism and `publicBaseUrl` \
                 is empty: a browser is sent to sign in and back to \
                 {CALLBACK_PATH} at the origin it reaches the proxy at, so \
                 that origin is required."
            ),
        ));
    }
    if session && !public_base.starts_with("https:") {
        return Err(refused(
            codes::STS_XACML_0188,
            "A route accepts the session mechanism and `publicBaseUrl` is \
             not https: the relying party's callback is a redirect URI, \
             which may be plain http only on a loopback address, and its \
             session cookie is Secure.",
        ));
    }
    Ok(json!({
        "enabled": enabled, "upstream": node["upstream"],
        "publicBaseUrl": public_base, "upstreamTimeoutMs": timeout,
        "maxBodyBytes": most, "routes": routes,
    }))
}

/// A stored document, or why it cannot be used.
#[tracing::instrument(level = "debug", skip(text))]
pub fn stored(
    text: &str,
    owner: &str,
    permits: Permits,
) -> Result<Option<Json>, Refused> {
    if text.is_empty() {
        return Ok(None);
    }
    validate(&Json::String(text.to_string()), owner, permits).map(Some)
}

/// A stored document's own members, whatever they hold: for a form that is
/// about to change one and have the whole validated.
#[tracing::instrument(level = "debug", skip(text))]
pub fn raw(text: &str) -> Option<Json> {
    parsed(text).filter(Json::is_object)
}
