// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api`'s gate (`registerGate()`), whole, in Node's order and with
//! Node's codes and sentences.
//!
//! * **The scope the operation needs** is read off it: `device:compliance`
//!   for the MDM feed, `admin:console` for the console's own operations
//!   (#454), `admin:security` for a security change (#645), `admin:read`
//!   for a GET and `admin:write` for anything else.
//! * **The SERVICE credential is verified against the DEFAULT realm's key**,
//!   wherever the API is reached; **a realm's OWN token** (#32) is tried
//!   only under that realm's prefix, against that realm's key, with that
//!   realm's issuer and audience, and is confined by the realm
//!   administrator's rules (STS-API-0112).
//! * **RFC 9068 section 4's order**, then the sender constraints (RFC 8705,
//!   RFC 9449, #34, #446's public console, #1050's declared certificate).
//! * **Then the decision**: the client must still declare the scope
//!   (STS-API-0123), the subject must still hold a role authorizing it
//!   (0125, held ∩ carried, #303), a security change needs the Security
//!   Administrator (0138), a console operation the console's scope (0127),
//!   and the access-control policy has the last word (0005).
//! * **With `adminApi.authRequired` off** — development only: the value in
//!   force reads `true` in product (#446) — the request goes through with
//!   no caller, and the policy is not asked.
//!
//! The registers the decision reads (applications, roles, the token and
//! session registers, the directory's disabled accounts) and the policy are
//! PORTS ([`GatePorts`], [`AccessPolicy`]): other slices own them, and the
//! runtime fills them.
//!
//! NOT PORTED, each because what it rests on is not: opaque access tokens
//! (#501, off by default; a handle answers STS-API-0002 here), and the
//! registration gate on a person an administrator has not yet approved
//! (#1395). What a write is asked AFTER this gate is [`crate::acts`] and
//! [`crate::transactions`].

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::{keys, Settings, Source};
use sts_crypto::jws::ClaimChecks;
use sts_crypto::keys::KeyPolicy;
use sts_directory::{Grant, WritePrincipal};
use sts_oauth::dpop::ProofContext;
use sts_oauth::jwt_access_token::JwtAccessTokens;
use sts_oauth::presented::{AccessToken, Shown, Unproved};
use sts_oauth::sender_constraints::{
    access_token_dpop_required, access_token_refusal_with,
};
use sts_pdp::access;
use sts_pdp::answer::Answer;
use sts_pdp::builtin::{BuiltIn, BuiltInPolicies};
use sts_store::key_sets::KeySet;
use sts_xacml::pdp::EvaluationOptions;
use sts_xacml::policy::PolicyNode;

/// The API's path.
pub const BASE: &str = "/admin-api";

/// The default realm's id.
pub const DEFAULT_REALM: &str = "default";

/// What arrived.
#[derive(Clone, Copy, Debug, Default)]
pub struct Arrived<'a> {
    pub method: &'a str,
    /// The path under the API, `/config/set` (Express's `req.path` under
    /// `app.use(BASE)`).
    pub path: &'a str,
    /// What `req.originalUrl` names, for the sentences that quote it.
    pub original_url: &'a str,
    pub authorization: Option<&'a str>,
    pub dpop: Option<&'a str>,
    /// The URI a DPoP proof must name (`htuOf()`).
    pub htu: &'a str,
    /// The request's base URL as the DEFAULT realm sees it (`baseUrlOf()`).
    pub base: &'a str,
    /// The request's base URL as the AMBIENT realm sees it, its prefix
    /// included.
    pub realm_base: &'a str,
    /// The ambient realm.
    pub realm: &'a str,
    /// The body, parsed, for the security and realm confinement rules.
    pub body: Option<&'a Json>,
    /// The connection's client certificate, DER.
    pub certificate: Option<&'a [u8]>,
    pub mtls_available: bool,
    pub now: i64,
}

/// The console operation a request mirrors (`consoleOperationOf()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleOperation {
    pub path: String,
    pub action: String,
}

/// What the subject of a token holds now (`effectiveRoles()`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Effective {
    pub roles: Vec<String>,
    pub withdrawn: Vec<String>,
    pub why: String,
    /// `application` or `user`.
    pub subject_kind: String,
    pub subject_name: String,
}

/// The registers the gate reads, each in the realm that issued the token.
pub trait GatePorts: Send + Sync {
    /// The revoked-token register.
    fn revoked(&self, realm: &str, jti: &str) -> bool;
    /// Whether a person's account is disabled.
    fn disabled(&self, realm: &str, sub: &str) -> bool;
    /// Whether the sign-on session the token was issued on has ENDED
    /// (#446): false for no session, or one the register forgot.
    fn session_ended(&self, realm: &str, jti: &str) -> bool;
    /// A client's `token_endpoint_auth_method`.
    fn client_method(&self, realm: &str, client: &str) -> String;
    /// `mtls.certificateDeclaration()` of a client's entry (#1050): what
    /// it declares that holds its tokens to a certificate, or empty.
    fn certificate_declaration(&self, realm: &str, client: &str) -> String;
    /// `scopePolicy.declares()`: whether the client still declares it.
    fn declares(&self, realm: &str, client: &str, scope: &str) -> bool;
    /// `rolePermissions.effectiveRoles()`.
    fn effective_roles(
        &self,
        realm: &str,
        claims: &Json,
        scopes: &[String],
    ) -> Effective;
    /// `SecurityOperations.classify()`'s detail for a write, or `None`. The
    /// configuration page's rule is the gate's own ([`setting_change`]);
    /// this answers the pages whose rules read the directory.
    fn security_change(
        &self,
        realm: &str,
        operation: &ConsoleOperation,
        body: &Json,
    ) -> Option<String>;
    /// `admin_scope.refusalFor()` for a realm administrator: why a realm's
    /// own token may not do this, or `None`.
    fn realm_refusal(
        &self,
        realm: &str,
        operation: &ConsoleOperation,
        body: Option<&Json>,
    ) -> Option<String>;
    /// `callerIsProgram()` of a person's token: whether `name` is a service
    /// account in the realm that issued it (#2762, #2767). One that cannot
    /// be read is a person, the stricter reading.
    fn is_service_account(&self, _realm: &str, _name: &str) -> bool {
        false
    }
    /// `writePrincipalFor()`'s `mayChange` (#2971): the protected fields
    /// this caller may change in `realm` without ADMIN_WRITE — a Security
    /// Administrator's, on who holds SECURITY_ADMIN, and an owner's, on the
    /// members of the role or group the request names. Asked once, after
    /// the gate, for a write by a caller without ADMIN_WRITE
    /// (`sts_directory::protected` says why once is enough).
    fn write_grants(&self, _realm: &str, _caller: &Caller) -> Vec<Grant> {
        Vec::new()
    }
}

/// Who is writing, for the directory's protected-field question at every
/// write the request makes (`writePrincipalFor()`, #2971): a token carrying
/// `admin:write` whose subject holds ADMIN_WRITE. With the gate open —
/// development, `adminApi.authRequired` off — nobody is asking, so nobody
/// holds it, and a change to a protected field is refused.
#[tracing::instrument(level = "debug", skip_all)]
pub fn write_principal(
    ports: &dyn GatePorts,
    realm: &str,
    read: bool,
    caller: Option<&Caller>,
) -> WritePrincipal {
    let Some(caller) = caller else {
        return WritePrincipal::default();
    };
    let admin_write = caller.scopes.iter().any(|s| s == "admin:write")
        && caller.roles.iter().any(|r| r == "ADMIN_WRITE");
    WritePrincipal {
        who: caller.name.clone(),
        admin_write,
        grants: if admin_write || read {
            Vec::new()
        } else {
            ports.write_grants(realm, caller)
        },
    }
}

/// The access-control policy (`accessGate.check()`), asked as Node's gate
/// is: `{resource, action, subject, owner, ownedObject, …}`.
pub trait AccessPolicy: Send + Sync {
    fn check(
        &self,
        asked: &Json,
        held: &[String],
        required: &[String],
    ) -> Answer;
}

/// The built-in `access-control` document, for a process whose policy
/// register is not wired yet, and for tests.
pub struct BuiltInAccess {
    policy: Result<Arc<PolicyNode>, String>,
}

impl BuiltInAccess {
    /// The built-in policy.
    #[tracing::instrument(level = "debug")]
    pub fn new() -> BuiltInAccess {
        let kind = BuiltIn::Access;
        BuiltInAccess {
            policy: BuiltInPolicies::new().policy(kind, kind.template()),
        }
    }

    /// The decision, with a PIP where the caller has one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn decide(
        &self,
        asked: &Json,
        held: &[String],
        required: &[String],
        options: &EvaluationOptions<'_>,
    ) -> Answer {
        // The embedded PEP's `rolesOf()` for the subject first — the gate
        // names no kind, so the built-ins of an authenticated user — then
        // the roles the caller established, unioned in
        // (`xacml_access_pep.ts`). The register's configured roles of that
        // name are the policy register's, which a later slice wires.
        let mut all: Vec<String> = vec!["EVERYBODY".into()];
        if asked["subject"]["authenticated"] != false {
            all.push("ALL_AUTHENTICATED_USERS".into());
        }
        for one in held {
            if !all.contains(one) {
                all.push(one.clone());
            }
        }
        match &self.policy {
            Ok(policy) => {
                access::decide(policy, asked, &all, required, options)
            }
            Err(why) => Answer::refused(
                "Indeterminate",
                format!("the access policy could not be loaded: {why}"),
                Some(codes::STS_XACML_0049),
            ),
        }
    }
}

impl Default for BuiltInAccess {
    fn default() -> Self {
        BuiltInAccess::new()
    }
}

impl AccessPolicy for BuiltInAccess {
    fn check(
        &self,
        asked: &Json,
        held: &[String],
        required: &[String],
    ) -> Answer {
        self.decide(asked, held, required, &EvaluationOptions::default())
    }
}

/// What the gate reads besides the request.
pub struct Gate<'a> {
    pub settings: &'a Settings,
    pub mode: &'a Mode,
    /// The default realm's key set.
    pub keys: &'a KeySet,
    /// The ambient realm's key set, under a realm's prefix.
    pub realm_keys: Option<&'a KeySet>,
    pub tokens: &'a JwtAccessTokens,
    pub ports: &'a dyn GatePorts,
    pub access: &'a dyn AccessPolicy,
    pub dpop: &'a dyn ProofContext,
    pub eddsa_curve: &'a str,
}

/// A refusal, as the gate answers it.
#[derive(Clone, Debug, PartialEq)]
pub struct Refused {
    pub status: u16,
    pub error: &'static str,
    pub code: ErrorCode,
    pub www_authenticate: Option<String>,
    /// Answer with a fresh `DPoP-Nonce`.
    pub nonce_wanted: bool,
    pub message: String,
}

/// Who the gate let in (`res.locals.apiCaller`, #446): the audit actor.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Caller {
    /// `person` or `application`.
    pub kind: String,
    pub name: String,
    pub sub: String,
    pub auth_time: i64,
    pub client_id: String,
    /// The realm that issued the token.
    pub realm: String,
    pub scopes: Vec<String>,
    pub roles: Vec<String>,
    pub expires_at: Option<i64>,
    pub owner: bool,
    /// The request is a security change (`res.locals.securityChange`,
    /// #645), which needs a recent sign-in whatever page it is on.
    pub security_change: bool,
    /// The one object an owner's token reaches (`ownedOperationOf()`),
    /// whose answer is projected for it.
    pub owned: Option<OwnedOperation>,
    pub claims: Json,
}

/// `ownedOperationOf(req)`'s answer: the object an owner's request would
/// administer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct OwnedOperation {
    /// `role`, `group`, `service-account` or `application`.
    pub kind: String,
    pub id: String,
    /// `read`, or the action the path names.
    pub action: String,
    /// What an application action would write, by name.
    pub attributes: Vec<String>,
    /// The projection a read's answer is given (`role`, `group`,
    /// `application`, `uma`), or '' for none.
    pub project: String,
}

/// `OWNER_APPLICATION_FIELDS`: the fields an owner's read of an
/// application is shown.
pub const OWNER_APPLICATION_FIELDS: &[&str] = &[
    "appName",
    "appHomePageUrl",
    "appCorsOrigin",
    "oauthRedirectUri",
    "oauthPostLogoutRedirectUri",
    "oauthFrontchannelLogoutUri",
    "oauthBackchannelLogoutUri",
    "samlAssertionConsumerService",
    "samlSingleLogoutService",
    "oauthAllowedTokenResponseTypes",
];

// `/^\/<prefix>\/(<action>)$/` with `<action>` `[a-z][a-z-]*`, or the
// `owner-` actions of `/uma`.
fn action_under(path: &str, prefix: &str, owner_only: bool) -> Option<String> {
    let rest = path.strip_prefix(prefix)?.strip_prefix('/')?;
    let shaped = rest.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && rest.chars().all(|c| c.is_ascii_lowercase() || c == '-');
    if !shaped || (owner_only && !rest.starts_with("owner-")) {
        return None;
    }
    Some(rest.to_string())
}

/// `ownedOperationOf(req)` (`OWNER_OPERATIONS`): the object an owner's
/// request names, or `None` for an operation no owner may ask or one that
/// names nothing. `path` is under the API.
#[tracing::instrument(level = "debug", skip(query, body))]
pub fn owned_operation_of(
    method: &str,
    path: &str,
    query: &crate::request::Query,
    body: &Json,
) -> Option<OwnedOperation> {
    let path = path.trim_end_matches('/');
    let q = |k: &str| match query.get(k) {
        Some(Json::String(s)) => s.clone(),
        Some(Json::Array(a)) => a
            .iter()
            .filter_map(Json::as_str)
            .collect::<Vec<_>>()
            .join(","),
        Some(Json::Null) | None => String::new(),
        Some(other) => other.to_string(),
    };
    let b = |k: &str| match body.get(k) {
        Some(Json::String(s)) => s.clone(),
        Some(Json::Null) | None => String::new(),
        Some(other) => other.to_string(),
    };
    let (kind, action, id, project) = match method {
        "GET" => match path {
            "/roles" => ("role", "read".to_string(), q("role"), "role"),
            "/groups" => ("group", "read".to_string(), q("group"), "group"),
            "/applications" => (
                "application",
                "read".to_string(),
                q("application"),
                "application",
            ),
            "/service-accounts" => {
                ("service-account", "read".to_string(), q("account"), "")
            }
            "/uma" => ("application", "read".to_string(), q("owner"), "uma"),
            _ => return None,
        },
        "POST" => {
            if let Some(a) = action_under(path, "/roles", false) {
                ("role", a, b("role"), "")
            } else if let Some(a) = action_under(path, "/groups", false) {
                ("group", a, b("group"), "")
            } else if let Some(a) = action_under(path, "/applications", false) {
                ("application", a, b("application"), "")
            } else if let Some(a) = action_under(path, "/uma", true) {
                ("application", a, b("owner"), "")
            } else {
                let a = action_under(path, "/users", false)?;
                let user = b("user");
                (
                    "service-account",
                    a,
                    if user.is_empty() { b("username") } else { user },
                    "",
                )
            }
        }
        _ => return None,
    };
    let id = id.trim().to_string();
    if id.is_empty() {
        return None;
    }
    let mut attributes: Vec<String> = Vec::new();
    if kind == "application" {
        if ["set", "add", "remove"].contains(&action.as_str()) {
            let one = b("attribute");
            if !one.is_empty() {
                attributes.push(one);
            }
        } else if action == "update-fields" {
            attributes =
                sts_registers::applications::actions::fields_covered_by(body);
            let named = body.get("protocolsPresent").is_some_and(|v| {
                !matches!(v, Json::Null | Json::Bool(false))
                    && v.as_str() != Some("")
            }) || body.get("protocols").is_some()
                || body.get("protocol").is_some();
            if named && !attributes.iter().any(|a| a == "appAllowedProtocol") {
                attributes.push("appAllowedProtocol".into());
            }
        }
    }
    Some(OwnedOperation {
        kind: kind.into(),
        id,
        action,
        attributes,
        project: project.into(),
    })
}

/// The members named, as `of` has them: one it lacks is left out, as
/// `JSON.stringify` leaves out an `undefined`.
fn those_present(
    of: Option<&Json>,
    names: &[&str],
) -> serde_json::Map<String, Json> {
    let held = |name: &&str| {
        let one = of.and_then(|of| of.get(*name))?;
        Some((name.to_string(), one.clone()))
    };
    names.iter().filter_map(held).collect()
}

/// `row.project(answer)`: what an owner's read is shown of the answer.
#[tracing::instrument(level = "debug", skip(answer))]
pub fn owner_projection(project: &str, answer: &Json) -> Option<Json> {
    let found = answer.get("found").is_some_and(|f| f == &Json::Bool(true));
    let shown = match project {
        "role" => those_present(Some(answer), &["role"]),
        "group" => {
            let group = answer.get("group").filter(|g| !g.is_null());
            let group = group.map(|group| {
                those_present(
                    Some(group),
                    &[
                        "dn",
                        "cn",
                        "description",
                        "members",
                        "memberCount",
                        "owners",
                        "maxOwners",
                    ],
                )
            });
            let mut out = serde_json::Map::new();
            out.insert("found".into(), found.into());
            out.insert("group".into(), group.map_or(Json::Null, Json::Object));
            out.extend(those_present(Some(answer), &["membersPaging"]));
            out
        }
        "application" => {
            let page = answer.get("page");
            let mut out = serde_json::Map::new();
            out.insert("found".into(), found.into());
            out.extend(those_present(
                Some(answer),
                &["identifier", "name", "description", "kinds", "protocols"],
            ));
            let owners = page.and_then(|p| p.get("owners")).cloned();
            let fields =
                those_present(answer.get("fields"), OWNER_APPLICATION_FIELDS);
            out.insert("fields".into(), Json::Object(fields));
            out.insert(
                "owners".into(),
                owners.unwrap_or_else(|| Json::Array(Vec::new())),
            );
            out.extend(those_present(page, &["maxOwners"]));
            out
        }
        "uma" => {
            let owner = answer.get("owner").cloned();
            [("owner".to_string(), owner.unwrap_or(Json::Null))]
                .into_iter()
                .collect()
        }
        _ => return None,
    };
    Some(Json::Object(shown))
}

/// What the gate decided.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// `adminApi.authRequired` is off (development only): no caller.
    Open,
    Admitted(Box<Caller>),
    Refused(Box<Refused>),
}

/// `presentedTokenOf()`: `/^(Bearer|DPoP)\s+(\S+)\s*$/i`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn presented_token_of(authorization: Option<&str>) -> (String, String) {
    let said = authorization.unwrap_or("");
    let lower = said.to_ascii_lowercase();
    let scheme = if lower.starts_with("bearer") {
        "bearer"
    } else if lower.starts_with("dpop") {
        "dpop"
    } else {
        return (String::new(), String::new());
    };
    let rest = &said[scheme.len()..];
    if !rest.starts_with(char::is_whitespace) {
        return (String::new(), String::new());
    }
    let token = rest.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return (String::new(), String::new());
    }
    (token.to_string(), scheme.to_string())
}

/// `wantedAudiences()`: a pinned `adminApi.audience` alone; otherwise the
/// process's address of the API, and the request's.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn wanted_audiences(settings: &Settings, base: &str) -> Vec<String> {
    let pinned = settings
        .value(keys::ADMIN_API_AUDIENCE)
        .as_str()
        .trim()
        .to_string();
    if !pinned.is_empty()
        && settings.source_of(keys::ADMIN_API_AUDIENCE) != Source::Default
    {
        return vec![pinned];
    }
    let mut wanted = vec![if pinned.is_empty() {
        settings.management_api_base_url()
    } else {
        pinned
    }];
    let from_request = format!("{}{}", base, BASE);
    if !wanted.contains(&from_request) {
        wanted.push(from_request);
    }
    wanted
}

/// `consoleOperationOf()`: the `/admin` path and the action a request
/// under the API mirrors.
#[tracing::instrument(level = "debug")]
pub fn console_operation_of(path: &str) -> ConsoleOperation {
    let stripped = if path == "/console" {
        ""
    } else {
        path.strip_prefix("/console")
            .filter(|r| r.starts_with('/'))
            .unwrap_or(path)
    };
    let full = format!("{}{}", BASE, stripped);
    let mut resource = full.clone();
    let mut action = String::new();
    for route in &crate::tables::tables().routes {
        let Some(prefix) = route.route.strip_suffix(":action") else {
            continue;
        };
        if let Some(rest) = full.strip_prefix(prefix) {
            if !rest.is_empty() && !rest.contains('/') {
                action = rest.to_string();
                resource = prefix.trim_end_matches('/').to_string();
                break;
            }
        }
    }
    ConsoleOperation {
        path: format!("/admin{}", resource.get(BASE.len()..).unwrap_or("")),
        action,
    }
}

/// `SecurityOperations.settingChange()`: a write naming
/// `admin.securityGroup` grants the role.
#[tracing::instrument(level = "debug", skip_all)]
pub fn setting_change(body: &Json) -> Option<String> {
    const KEY: &str = "admin.securityGroup";
    let named = body.as_object().is_some_and(|b| b.contains_key(KEY))
        || body.get("key").and_then(Json::as_str).map(str::trim) == Some(KEY);
    named.then(|| format!("{} names the Security Administrator's group, so changing it grants the role", KEY))
}

fn invalid(code: ErrorCode, scope: &str, message: String) -> Box<Refused> {
    Box::new(Refused {
        status: 401,
        error: "invalid_token",
        code,
        www_authenticate: Some(format!(
            "Bearer error=\"invalid_token\", scope=\"{}\"",
            scope
        )),
        nonce_wanted: false,
        message,
    })
}

fn forbidden(code: ErrorCode, message: String) -> Box<Refused> {
    Box::new(Refused {
        status: 403,
        error: "forbidden",
        code,
        www_authenticate: None,
        nonce_wanted: false,
        message,
    })
}

fn iso_of(seconds: f64) -> String {
    chrono::DateTime::from_timestamp_millis((seconds * 1000.0) as i64)
        .map(sts_core::time::iso)
        .unwrap_or_else(|| seconds.to_string())
}

/// `JSON.stringify(x || null)`.
fn json_or_null(v: Option<&Json>) -> String {
    let falsy = match v {
        None | Some(Json::Null) => true,
        Some(Json::String(s)) => s.is_empty(),
        Some(Json::Bool(b)) => !b,
        Some(Json::Number(n)) => n.as_f64() == Some(0.0),
        _ => false,
    };
    if falsy {
        return "null".into();
    }
    serde_json::to_string(v.unwrap_or(&Json::Null)).unwrap_or_default()
}

/// `String(x || '')`.
fn text_or_empty(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => s.clone(),
        Some(Json::Bool(false)) => String::new(),
        Some(Json::Number(n)) if n.as_f64() == Some(0.0) => String::new(),
        Some(other) => other.to_string(),
    }
}

const ADMIN_SCOPES: &[&str] = &[
    "admin:read",
    "admin:write",
    "admin:security",
    "admin:console",
    "device:compliance",
    "owner:read",
    "owner:write",
    "xacml:pep-audit",
];

/// `isPepAuditFeed(req)` (#1827): a remote PEP pushing the records of what
/// it decided, the one operation `xacml:pep-audit` reaches.
fn is_pep_feed(arrived: &Arrived) -> bool {
    arrived.method == "POST"
        && arrived.path.trim_end_matches('/') == "/pep-audit"
}

/// `challengeMissingScope(res, scheme, missing)`: RFC 6750 section 3.1's
/// `insufficient_scope`, naming the scopes a refused request lacks, so a
/// client that signed in with read scopes knows which one to ask a second
/// authorization for (#2168). `None` where the token carries them all: a
/// second authorization mends no missing role.
fn missing_scope_challenge(
    authorization: Option<&str>,
    missing: &[&str],
) -> Option<String> {
    if missing.is_empty() {
        return None;
    }
    let dpop = presented_token_of(authorization).1 == "dpop";
    Some(format!(
        "{} error=\"insufficient_scope\", scope=\"{}\"",
        if dpop { "DPoP" } else { "Bearer" },
        missing.join(" ")
    ))
}

impl Gate<'_> {
    /// `tokenRequired()`: `adminApi.authRequired` as the mode lets it be.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn token_required(&self) -> bool {
        self.mode.value_in_force("adminApi.authRequired").as_bool()
    }

    fn issuer_accepted(&self, claims: &Json, base: &str) -> bool {
        let iss = text_or_empty(claims.get("iss"));
        let mut bases: Vec<String> = Vec::new();
        let mut add = |url: String| {
            if url.len() > BASE.len() && url.ends_with(BASE) {
                let b = url[..url.len() - BASE.len()].to_string();
                if !bases.contains(&b) {
                    bases.push(b);
                }
            }
        };
        for one in wanted_audiences(self.settings, base) {
            add(one);
        }
        add(format!("{}{}", base, BASE));
        add(self.settings.management_api_base_url());
        bases.iter().any(|b| self.tokens.is_hosted_issuer(&iss, b))
    }

    fn verify(
        &self,
        keys: &KeySet,
        token: &str,
        now: i64,
    ) -> Option<AccessToken> {
        // `verifyOwnJws()` checks the clock too, so an expired token is
        // refused here as not verifying (STS-API-0002), as in Node; the
        // gate's own expiry check (0003) stands behind it.
        let checks = ClaimChecks {
            now: Some(now),
            ..Default::default()
        };
        AccessToken::verified(token, |jws| {
            keys.verify_own_jws(
                jws,
                None,
                &checks,
                KeyPolicy::STRICT,
                self.eddsa_curve,
                now as f64 * 1000.0,
            )
            .ok()
        })
    }

    /// The whole gate.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check(&self, arrived: &Arrived) -> Outcome {
        if !self.token_required() {
            return Outcome::Open;
        }
        match self.decide(arrived) {
            Ok(caller) => Outcome::Admitted(Box::new(caller)),
            Err(refused) => Outcome::Refused(refused),
        }
    }

    fn decide(&self, arrived: &Arrived) -> Result<Caller, Box<Refused>> {
        let path = arrived.path.trim_end_matches('/');
        let mdm_feed = arrived.method == "POST" && path == "/device-compliance";
        let console_op = path == "/console" || path.starts_with("/console/");
        let operation = console_operation_of(arrived.path);
        let read = arrived.method == "GET" || arrived.method == "HEAD";
        let pep_feed = is_pep_feed(arrived);
        let security_change = if mdm_feed || pep_feed || console_op || read {
            None
        } else if operation.path == "/admin/config" {
            setting_change(arrived.body.unwrap_or(&Json::Null))
        } else {
            self.ports.security_change(
                arrived.realm,
                &operation,
                arrived.body.unwrap_or(&Json::Null),
            )
        };
        let scope = if mdm_feed {
            "device:compliance"
        } else if pep_feed {
            "xacml:pep-audit"
        } else if console_op {
            "admin:console"
        } else if security_change.is_some() {
            "admin:security"
        } else if arrived.method == "GET"
            || crate::acts::only_reads(arrived.method, arrived.path)
        {
            "admin:read"
        } else {
            "admin:write"
        };
        let (token, scheme) = presented_token_of(arrived.authorization);
        if token.is_empty() {
            let hint = if mdm_feed
                || pep_feed
                || console_op
                || security_change.is_some()
            {
                scope
            } else {
                "admin:read admin:write"
            };
            return Err(Box::new(Refused {
                status: 401,
                error: "unauthorized",
                code: codes::STS_API_0001,
                www_authenticate: Some(format!("Bearer realm=\"{}\", scope=\"{}\"", BASE, hint)),
                nonce_wanted: false,
                message: format!(
                    "This API requires an OAuth 2.0 access token. Ask /oauth2/token for one with \
                     `grant_type=client_credentials`, `scope={}` and `resource={}`, then send it as \
                     `Authorization: Bearer`. adminApi.authRequired turns this off.",
                    hint,
                    wanted_audiences(self.settings, arrived.base).last().cloned().unwrap_or_default()
                ),
            }));
        }
        let mut token_realm = DEFAULT_REALM.to_string();
        let mut held = self.verify(self.keys, &token, arrived.now);
        if held.is_none() && arrived.realm != DEFAULT_REALM {
            if let Some(realm_keys) = self.realm_keys {
                held = self.verify(realm_keys, &token, arrived.now);
                if held.is_some() {
                    token_realm = arrived.realm.to_string();
                }
            }
        }
        let Some(held) = held else {
            return Err(invalid(
                codes::STS_API_0002,
                scope,
                "That access token was not issued by this service, or its signature does not verify. Tokens are \
                 signed with the key at /oauth2/jwks and that key is regenerated on every start in development mode."
                    .into(),
            ));
        };
        if let Some(refused) = held.refused(|claims| {
            self.rules_of_the_token(
                arrived,
                &token,
                &token_realm,
                scope,
                claims,
            )
            .err()
        }) {
            return Err(refused);
        }
        let held = held
            .certificate(arrived.certificate)
            .map_err(|r| invalid(codes::STS_API_0110, scope, r.description))?;
        let client = held.client_id().to_string();
        if !held.is_on_a_certificate() && !client.is_empty() {
            let declaration =
                self.ports.certificate_declaration(&token_realm, &client);
            if !declaration.is_empty() {
                return Err(invalid(
                    codes::STS_API_0137,
                    scope,
                    format!(
                        "RFC 8705: client \"{}\" declares {}, so this API accepts its access tokens only bound to \
                         its TLS client certificate (cnf[\"x5t#S256\"]), and this one is not bound. Ask \
                         /oauth2/token for a new one over mutual TLS and present it on a connection made with the \
                         same certificate.",
                        client, declaration
                    ),
                ));
            }
        }
        let shown = Shown {
            scheme: &scheme,
            dpop: arrived.dpop,
            htm: arrived.method,
            htu: arrived.htu,
            now: arrived.now,
            unbound_proof_too: false,
        };
        let bound = held.proof(&shown, self.dpop).map_err(|why| match why {
            Unproved::Scheme => Box::new(Refused {
                    status: 401,
                    error: "invalid_token",
                    code: codes::STS_API_0120,
                    www_authenticate: Some(format!("DPoP error=\"invalid_token\", scope=\"{}\"", scope)),
                    nonce_wanted: false,
                    message: "That access token is DPoP-bound (it carries cnf.jkt), so it must be sent as \
                              \"Authorization: DPoP <token>\" with a DPoP proof — not as a Bearer token. \
                              Presenting it as a bearer token would throw the binding away."
                        .into(),
                }),
            Unproved::Proof(f) => Box::new(Refused {
                    status: 401,
                    error: "invalid_dpop_proof",
                    code: f.code,
                    www_authenticate: Some(if f.need_nonce {
                        "DPoP error=\"use_dpop_nonce\"".to_string()
                    } else {
                        format!(
                            "DPoP error=\"invalid_dpop_proof\", scope=\"{}\"",
                            scope
                        )
                    }),
                    nonce_wanted: f.need_nonce,
                    message: f.description,
                }),
        })?;
        let presented = bound.binding.constraints(
            "the management API",
            !bound.jkt.is_empty(),
            arrived.mtls_available,
            sts_oauth::sender_constraints::DPOP_BOUND_PUBLIC_CLIENTS
                .contains(&client.as_str())
                && sts_oauth::sender_constraints::dpop_bound_public_client(
                    &client,
                    &self.ports.client_method(&token_realm, &client),
                ),
        );
        // `oauth2.accessTokenRequireDpop` IS THE ISSUING REALM'S (Node's
        // #28, rcbj, 2026-11-15). A realm's switch is about the tokens that
        // realm's own clients hold; asked in the ambient realm it also
        // refused the service-wide API client's bearer token — the default
        // realm's `sts-api-client`, which operators and automation use at
        // every realm's `/admin-api`. The default realm's value is the
        // process's (it has no realm layer); a realm's own token meets the
        // realm's rule. The WWW-Authenticate scheme follows the same answer.
        let dpop_required = if token_realm == DEFAULT_REALM {
            self.settings
                .process_value(keys::OAUTH2_ACCESS_TOKEN_REQUIRE_DPOP)
                .as_bool()
        } else {
            access_token_dpop_required(self.settings)
        };
        if let Some(r) =
            access_token_refusal_with(self.settings, &presented, dpop_required)
        {
            return Err(Box::new(Refused {
                status: 401,
                error: r.error,
                code: r.code,
                www_authenticate: Some(format!(
                    "{} error=\"{}\", scope=\"{}\"",
                    if dpop_required { "DPoP" } else { "Bearer" },
                    r.error,
                    scope
                )),
                nonce_wanted: false,
                message: r.description,
            }));
        }
        self.decision(
            arrived,
            &operation,
            scope,
            mdm_feed,
            console_op,
            security_change,
            bound.claims,
            token_realm,
        )
    }

    // What this API asks of a token before what it is bound to.
    fn rules_of_the_token(
        &self,
        arrived: &Arrived,
        token: &str,
        token_realm: &str,
        scope: &str,
        claims: &Json,
    ) -> Result<(), Box<Refused>> {
        if let Some(exp) = claims.get("exp").and_then(Json::as_f64) {
            if exp != 0.0 && exp <= arrived.now as f64 {
                return Err(invalid(
                    codes::STS_API_0003,
                    scope,
                    format!("That access token expired at {}.", iso_of(exp)),
                ));
            }
        }
        let jti = text_or_empty(claims.get("jti"));
        let person = text_or_empty(claims.get("sub"));
        let client = text_or_empty(claims.get("client_id"));
        if (!jti.is_empty() && self.ports.revoked(token_realm, &jti))
            || (!person.is_empty()
                && person != client
                && self.ports.disabled(token_realm, &person))
        {
            return Err(invalid(
                codes::STS_API_0122,
                scope,
                "That access token has been revoked, or the account it was issued to is disabled.".into(),
            ));
        }
        if !jti.is_empty() && self.ports.session_ended(token_realm, &jti) {
            return Err(invalid(
                codes::STS_API_0126,
                scope,
                "That access token was issued on a sign-on session that has since ended, by a sign-out or by \
                 running out. Sign in again to be issued another."
                    .into(),
            ));
        }
        let typ = JwtAccessTokens::typ_of(token);
        if !JwtAccessTokens::is_access_token_type(&typ) {
            return Err(invalid(
                codes::STS_API_0082,
                scope,
                format!(
                    "RFC 9068 section 4: a JWT access token's typ header must be \"at+jwt\", and this token's is {}. \
                     An ID Token or a refresh token is not an access token, and a token minted before this service \
                     issued at+jwt is refused too; ask /oauth2/token for a new one.",
                    if typ.is_empty() { "absent".to_string() } else { format!("\"{}\"", typ) }
                ),
            ));
        }
        let default_token = token_realm == DEFAULT_REALM;
        let iss_ok = if default_token {
            self.issuer_accepted(claims, arrived.base)
        } else {
            self.tokens.is_hosted_issuer(
                &text_or_empty(claims.get("iss")),
                arrived.realm_base,
            )
        };
        if !iss_ok {
            return Err(invalid(
                codes::STS_API_0083,
                scope,
                format!(
                    "RFC 9068 section 4: the iss claim must exactly match an issuer this service publishes, and \
                     this token names {}. An issuer is an address, so a token minted under one host name is \
                     refused under another; mint it at the address you call this API at, or set \
                     global.publicBaseUrl.",
                    json_or_null(claims.get("iss"))
                ),
            ));
        }
        let held_aud: Vec<String> = match claims.get("aud") {
            Some(Json::Array(list)) => {
                list.iter().map(|v| text_or_empty(Some(v))).collect()
            }
            Some(Json::Null) | None => Vec::new(),
            Some(other) => vec![text_or_empty(Some(other))],
        };
        let wanted = wanted_audiences(self.settings, arrived.base);
        let aud_ok = if default_token {
            held_aud.iter().any(|a| wanted.contains(a))
        } else {
            held_aud.contains(&format!("{}{}", arrived.realm_base, BASE))
        };
        if !aud_ok {
            return Err(forbidden(
                codes::STS_API_0004,
                format!(
                    "That access token is for a different audience. It carries {} and this API answers to {}. A \
                     bearer token minted for another resource server must not be replayable here, which is what \
                     `aud` is for.",
                    json_or_null(claims.get("aud")),
                    wanted.iter().map(|a| format!("\"{}\"", a)).collect::<Vec<_>>().join(" or ")
                ),
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn decision(
        &self,
        arrived: &Arrived,
        operation: &ConsoleOperation,
        scope: &str,
        mdm_feed: bool,
        console_op: bool,
        security_change: Option<String>,
        claims: Json,
        token_realm: String,
    ) -> Result<Caller, Box<Refused>> {
        let path = arrived.path.trim_end_matches('/');
        let read = arrived.method == "GET";
        // A POST that only reads is asked for what a read is.
        let reads =
            read || crate::acts::only_reads(arrived.method, arrived.path);
        let person = text_or_empty(claims.get("sub"));
        let client = text_or_empty(claims.get("client_id"));
        let carried: Vec<String> = text_or_empty(claims.get("scope"))
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let who = if !client.is_empty() {
            client.clone()
        } else if !person.is_empty() {
            person.clone()
        } else {
            "(a client)".to_string()
        };
        let undeclared: Vec<String> = carried
            .iter()
            .filter(|s| {
                ADMIN_SCOPES.contains(&s.as_str())
                    && !self.ports.declares(&token_realm, &client, s)
            })
            .cloned()
            .collect();
        let scopes: Vec<String> = carried
            .iter()
            .filter(|s| !undeclared.contains(s))
            .cloned()
            .collect();
        let effective =
            self.ports.effective_roles(&token_realm, &claims, &scopes);
        let owner_scope = if read { "owner:read" } else { "owner:write" };
        let pep_feed = is_pep_feed(arrived);
        let owner_path = !mdm_feed
            && !pep_feed
            && !console_op
            && security_change.is_none()
            && !carried.iter().any(|s| s == scope)
            && carried.iter().any(|s| s == owner_scope);
        // `ownedOperationOf(req)`, in the realm that issued the token.
        let owned = if owner_path {
            let query = crate::request::parse_query(
                arrived.original_url.split_once('?').map_or("", |(_, q)| q),
            );
            let empty = Json::Object(Default::default());
            let body = if read {
                &empty
            } else {
                arrived.body.unwrap_or(&empty)
            };
            owned_operation_of(arrived.method, path, &query, body)
        } else {
            None
        };
        if owner_path && (owned.is_none() || token_realm != arrived.realm) {
            return Err(forbidden(
                codes::STS_API_0132,
                format!(
                    "This access token carries {} and not {}, so it is an OWNER's token, and an owner's token \
                     reaches only the operations on one role, group, service account or application it names — \
                     GET {}/roles?role=, /groups?group=, /applications?application= or /service-accounts?account=, \
                     and POST {}/roles/{{action}}, /groups/{{action}}, /applications/{{action}} or /users/{{action}} \
                     naming the object{}. A list is not one: what you own is /account-api/owned/{{kind}}. {} {} is \
                     {}",
                    owner_scope, scope, BASE, BASE,
                    if owned.is_some() { ", in the realm that issued the token" } else { "" },
                    arrived.method, arrived.original_url,
                    if owned.is_some() { "in another realm." } else { "not one of these." }
                ),
            ));
        }
        let needed = if owner_path { owner_scope } else { scope };
        if undeclared.iter().any(|s| s == needed) {
            return Err(forbidden(
                codes::STS_API_0123,
                format!(
                    "This access token carries \"{}\", and the client it was issued to, {}, does not declare it: a \
                     token is honoured here only while its client still holds the scope it uses. {}",
                    needed,
                    json_or_null(claims.get("client_id")),
                    if mdm_feed {
                        "Declare device:compliance on the MDM feed's application's oauthAllowedScope.".to_string()
                    } else {
                        format!(
                            "An admin or owner scope is held by a delegated permission grant on sts-management-api \
                             (#1141): give the client a delegated permission grant of urn:sts:admin-api:{} (POST \
                             /admin-api/permissions/grant-permission), or use sts-api-client, which holds delegated \
                             permission grants of admin:read and admin:write.",
                            needed
                        )
                    }
                ),
            ));
        }
        if effective.withdrawn.iter().any(|s| s == needed) {
            let grant = if effective.subject_kind != "application"
                && needed != "device:compliance"
            {
                "Grant the console role on /admin/rbac (or POST /admin-api/rbac/grant)".to_string()
            } else {
                format!(
                    "Add the {} to {} on /admin/roles (or POST /admin-api/roles/add-member)",
                    if effective.subject_kind == "application" { "application" } else { "person" },
                    match needed {
                        "device:compliance" => "DEVICE_COMPLIANCE",
                        "admin:read" => "ADMIN_READ",
                        "admin:security" => "SECURITY_ADMIN",
                        _ => "ADMIN_WRITE",
                    }
                )
            };
            return Err(forbidden(
                codes::STS_API_0125,
                format!(
                    "This access token carries \"{}\", and its subject no longer holds a role authorizing it: {}. A \
                     token is honoured here only while its subject's roles authorize the scope it uses. {} and ask \
                     for a new token.",
                    needed, effective.why, grant
                ),
            ));
        }
        if let Some(detail) = &security_change {
            if !scopes.iter().any(|s| s == "admin:security")
                || !effective.roles.iter().any(|r| r == "SECURITY_ADMIN")
            {
                tracing::info!(
                    "admin-api: refusing {} {} for {}: {}.",
                    arrived.method,
                    arrived.original_url,
                    who,
                    detail
                );
                let missing: &[&str] =
                    if scopes.iter().any(|s| s == "admin:security") {
                        &[]
                    } else {
                        &["admin:security"]
                    };
                let mut refused = forbidden(
                    codes::STS_API_0138,
                    format!(
                        "Only a Security Administrator may make this change: {}. It needs a token carrying \
                         admin:security whose subject holds SECURITY_ADMIN — Admin Write does not reach it. This \
                         token carries {}. A Security Administrator grants the role on /admin/rbac (POST {}/rbac/grant \
                         with role=security).",
                        detail,
                        if scopes.is_empty() { "(no scope)".to_string() } else { scopes.join(", ") },
                        BASE
                    ),
                );
                refused.www_authenticate =
                    missing_scope_challenge(arrived.authorization, missing);
                return Err(refused);
            }
        }
        // A REMOTE PEP'S PUSH, AND ONLY THAT (#1827), refused here as well
        // as by the policy: with `xacml.enforceAccess` off the policy allows
        // everything, and a PEP's token must never be an administrator's.
        let pep_push = scopes.iter().any(|s| s == "xacml:pep-audit")
            && effective.roles.iter().any(|r| r == "REMOTE_PEPS");
        let pep_elsewhere = !pep_feed
            && !owner_path
            && carried.iter().any(|s| s == "xacml:pep-audit")
            && !carried.iter().any(|s| s == scope);
        if (pep_feed && !pep_push) || pep_elsewhere {
            tracing::info!(
                "admin-api: refusing {} {} for {}: {}.",
                arrived.method,
                arrived.original_url,
                who,
                if pep_feed {
                    "a remote PEP's push without xacml:pep-audit and \
                     REMOTE_PEPS"
                } else {
                    "a remote PEP's token at another operation"
                }
            );
            return Err(forbidden(
                codes::STS_API_0147,
                if pep_feed {
                    format!(
                        "A remote PEP pushes its decision records here on a \
                         token carrying xacml:pep-audit whose subject — the \
                         PEP's own entry — is in the group \
                         roles.remotePepGroup names (REMOTE_PEPS). This \
                         token carries {}.",
                        if carried.is_empty() {
                            "(no scope)".to_string()
                        } else {
                            carried.join(", ")
                        }
                    )
                } else {
                    format!(
                        "xacml:pep-audit reaches POST {}/pep-audit and no \
                         other operation: it is a remote PEP's, and this \
                         token carries nothing else this operation takes \
                         ({}).",
                        BASE, scope
                    )
                },
            ));
        }
        if token_realm != DEFAULT_REALM {
            // `adminScope.refusalFor()`: the port's answer where it has one,
            // else this crate's port of the classifier ([`admin_scope`]),
            // over the body with its action and the request's query.
            let query = arrived.original_url.split_once('?').map(|(_, q)| {
                Json::Object(
                    crate::request::parse_query(q).into_iter().collect(),
                )
            });
            let mut asked = arrived.body.cloned();
            if let Some(Json::Object(o)) = asked.as_mut() {
                if !operation.action.is_empty() && !o.contains_key("action") {
                    o.insert(
                        "action".into(),
                        Json::from(operation.action.as_str()),
                    );
                }
            }
            let refusal = self
                .ports
                .realm_refusal(arrived.realm, operation, arrived.body)
                .or_else(|| {
                    crate::admin_scope::refusal_for(
                        arrived.realm,
                        &operation.path,
                        asked.as_ref(),
                        query.as_ref(),
                    )
                    .map(|r| r.detail)
                });
            if let Some(detail) = refusal {
                return Err(forbidden(
                    codes::STS_API_0112,
                    format!(
                        "{} A realm's token reaches that realm's operations only; a service administrator's token, \
                         from the default realm, reaches this one.",
                        detail
                    ),
                ));
            }
        }
        if console_op && !carried.iter().any(|s| s == "admin:console") {
            return Err(forbidden(
                codes::STS_API_0127,
                format!(
                    "This is one of the admin console's own operations, under {}/console: they draw the console and \
                     are not part of the management API a client relies on ({}/openapi.json describes that). They \
                     take admin:console, which is issued only to the console's client, sts-admin-console, and this \
                     token does not carry it. A console client entry seeded before #454 declares no admin:console: \
                     add it to the entry's oauthAllowedScope and oauthGlobalConsent (POST {}/applications/add) and \
                     sign in again.",
                    BASE, BASE, BASE
                ),
            ));
        }
        let held = effective.roles.clone();
        let frame_only = path == "/console"
            || path == "/console/operations"
            || path == "/console/language";
        let required: Vec<String> = if mdm_feed {
            vec!["DEVICE_COMPLIANCE".into()]
        } else if pep_feed {
            vec!["REMOTE_PEPS".into()]
        } else if console_op {
            vec!["ADMIN_CONSOLE".into()]
        } else if path == "/me" {
            vec!["ADMIN_READ".into(), "ADMIN_CONSOLE".into()]
        } else if security_change.is_some() {
            vec!["SECURITY_ADMIN".into()]
        } else if reads {
            vec!["ADMIN_READ".into()]
        } else {
            vec!["ADMIN_WRITE".into()]
        };
        let required_all: Vec<String> = if console_op && !frame_only {
            vec![if reads {
                "ADMIN_READ".into()
            } else {
                "ADMIN_WRITE".into()
            }]
        } else {
            Vec::new()
        };
        if self.settings.value_of("xacml.enforceAccess").as_bool() {
            let mut asked = json!({
                "resource": "management-api",
                "action": if reads { "read" } else { "write" },
                "subject": { "name": who, "authenticated": true },
                "requiredAllRoles": required_all,
            });
            if let Some(o) = &owned {
                asked["ownedObject"] = json!({
                    "kind": o.kind, "id": o.id, "action": o.action,
                    "requiredRole":
                        if read { "OWNER_READ" } else { "OWNER_WRITE" },
                    "attributes": o.attributes,
                    "person": effective.subject_name,
                });
            }
            let answer = self.access.check(&asked, &held, &required);
            if let (false, Some(o)) = (answer.allowed, &owned) {
                tracing::info!(
                    "admin-api: the access policy's owner rule refused {} {} \
                     for {}. {}",
                    arrived.method,
                    arrived.original_url,
                    effective.subject_name,
                    answer.why
                );
                return Err(forbidden(
                    codes::STS_API_0133,
                    format!(
                        "The access policy's owner rule refused this request. An owner may {} the {} \"{}\" only \
                         when it names them, or a group they are in, as an owner; when it is not closed to its \
                         owners (a native or protected role, a group or application this service grants through, \
                         or one an administrator closed); when \"{}\" is an action its kind allows an owner{}; and \
                         never to take its last owner off. {}",
                        if read { "read" } else { "change" },
                        o.kind,
                        o.id,
                        o.action,
                        if o.attributes.is_empty() {
                            String::new()
                        } else {
                            format!(
                                ", and every attribute it writes ({}) is one an owner may write",
                                o.attributes.join(", ")
                            )
                        },
                        answer.why
                    ),
                ));
            }
            if !answer.allowed {
                tracing::info!(
                    "admin-api: the access policy refused {} {} for {}. {}",
                    arrived.method,
                    arrived.original_url,
                    who,
                    answer.why
                );
                let needs = if mdm_feed {
                    "The device compliance feed needs device:compliance (DEVICE_COMPLIANCE), and only that".to_string()
                } else if pep_feed {
                    "A remote PEP's decision records need xacml:pep-audit (REMOTE_PEPS), and only that".to_string()
                } else if console_op {
                    format!(
                        "A console operation needs admin:console (ADMIN_CONSOLE){}",
                        if required_all.is_empty() {
                            ""
                        } else if read {
                            " and admin:read (ADMIN_READ)"
                        } else {
                            " and admin:write (ADMIN_WRITE)"
                        }
                    )
                } else if security_change.is_some() {
                    "This change needs admin:security (SECURITY_ADMIN)"
                        .to_string()
                } else if reads {
                    "A read needs admin:read (ADMIN_READ)".to_string()
                } else {
                    "A write needs admin:write (ADMIN_WRITE)".to_string()
                };
                // Which scope a second authorization would add: the one the
                // operation takes; `admin:write` too for a console form
                // helper; and an owner's `owner:write` beside it for a write
                // on an object the caller may own.
                let holds = |s: &str| scopes.iter().any(|one| one == s);
                let mut lacking: Vec<&str> = Vec::new();
                if !mdm_feed && !pep_feed && !owner_path {
                    if !holds(scope) {
                        lacking.push(scope);
                    }
                    if required_all.iter().any(|r| r == "ADMIN_WRITE")
                        && !holds("admin:write")
                    {
                        lacking.push("admin:write");
                    }
                    if !read
                        && !console_op
                        && security_change.is_none()
                        && carried.iter().any(|s| s == "owner:read")
                        && !carried.iter().any(|s| s == "owner:write")
                        && owned_operation_of(
                            arrived.method,
                            path,
                            &crate::request::parse_query(""),
                            arrived.body.unwrap_or(&Json::Null),
                        )
                        .is_some()
                    {
                        lacking.push("owner:write");
                    }
                }
                let mut refused = forbidden(
                    codes::STS_API_0005,
                    format!(
                        "The access policy refused this request. {} This token carries the scope(s) {}, which is the \
                         role(s) {}. {}. The document is on /admin/xacml and xacml.enforceAccess turns the layer off.",
                        answer.why,
                        if scopes.is_empty() { "(none)".to_string() } else { scopes.join(", ") },
                        if held.is_empty() { "(none)".to_string() } else { held.join(", ") },
                        needs
                    ),
                );
                refused.www_authenticate =
                    missing_scope_challenge(arrived.authorization, &lacking);
                return Err(refused);
            }
        }
        Ok(Caller {
            kind: if effective.subject_kind == "application" {
                "application".into()
            } else {
                "person".into()
            },
            name: effective.subject_name.clone(),
            sub: person,
            auth_time: claims
                .get("auth_time")
                .and_then(Json::as_f64)
                .map(|f| f as i64)
                .unwrap_or(0),
            client_id: client,
            realm: token_realm,
            scopes,
            roles: held,
            expires_at: claims
                .get("exp")
                .and_then(Json::as_f64)
                .map(|f| f as i64),
            owner: owned.is_some(),
            security_change: security_change.is_some(),
            owned,
            claims,
        })
    }
}
