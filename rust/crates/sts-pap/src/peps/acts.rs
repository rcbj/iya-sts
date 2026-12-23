// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACTS ON A REMOTE POINT (`pepAction()` of `xacml/xacml_admin.ts`) and
//! on its configuration, which a cluster's acts (`cluster_acts.rs`) share.
//!
//! **NOTHING IS WRITTEN BEFORE EVERYTHING IS CHECKED**: a save of a reverse
//! proxy writes several policies and one entry, and a refusal on the way
//! would leave some of them.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_pdp::js::{self, Object};
use sts_pdp::ports::{Asked, Journal};
use sts_pdp::store::{PolicyStore, Refused, Snapshot};

use super::certificates::Certificates;
use super::clusters::{self, Cluster, Clusters};
use super::ports::Nudge;
use super::registry::{some, PepRow, Registry};
use super::route_policies::{self, DefaultResource};
use super::settings::Permits;
use super::{listeners, parsed, proxy, resolve, settings, tuning};

/// An act that was refused, with the members its answer has besides `why`.
#[derive(Debug, Clone, PartialEq)]
pub struct Rejected {
    pub refused: Refused,
    pub more: Box<Object>,
}

impl Rejected {
    /// A hot path, so it carries no span (the logging rule's exemption).
    pub fn new(code: ErrorCode, why: impl Into<String>) -> Rejected {
        Rejected {
            refused: Refused::new(code, why),
            more: Box::default(),
        }
    }
}

/// What an act answers: Node's object.
pub type Acted = Result<Json, Rejected>;

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn no(code: ErrorCode, why: impl Into<String>) -> Asked<Acted> {
    Ok(Err(Rejected::new(code, why)))
}

/// `MEMBER_REFUSED`: what is a cluster's to change on its members.
const MEMBER_REFUSED: [&str; 13] = [
    "set-pep-proxy",
    "clear-pep-proxy",
    "set-pep-route-identity",
    "set-pep-settings",
    "clear-pep-settings",
    "set-pep-listener",
    "remove-pep-listener",
    "renew-pep-listener-certificate",
    "set-pep-route",
    "remove-pep-route",
    "set-pep-route-application",
    "set-pep-route-authorization",
    "generate-pep-route-policy",
];

/// `ROUTE_PARTS`: the members each tab of the route's page states.
const ROUTE_PARTS: [(&str, &[&str]); 4] = [
    ("settings", &["id", "path", "match", "application"]),
    (
        "authentication",
        &["mechanisms", "signals", "multipleAccounts"],
    ),
    ("authorization", &["methods", "authorization"]),
    ("identity", &["identity", "forwardCredentials"]),
];

/// `flagOf()`: true, false, or not given.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn flag_of(value: Option<&Json>) -> Option<bool> {
    match value {
        Some(Json::Bool(is)) => Some(*is),
        Some(Json::String(text)) => match text.as_str() {
            "true" | "on" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// `listOf()`: a list, or one text of several.
fn list_of(value: Option<&Json>) -> Vec<String> {
    let parts: Vec<String> = match value {
        None | Some(Json::Null) => Vec::new(),
        Some(Json::Array(list)) => {
            list.iter().map(|one| js::string(Some(one))).collect()
        }
        other => js::string(other)
            .split(|c: char| c == ',' || js::is_space(c))
            .map(str::to_string)
            .collect(),
    };
    parts
        .iter()
        .map(|one| js::trim(one).to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

fn stated<'a>(body: &'a Json, key: &str) -> Option<&'a Json> {
    body.get(key).filter(|v| !v.is_null() && **v != json!(""))
}

fn trimmed(value: Option<&Json>) -> String {
    js::trim(&js::text(value)).to_string()
}

// A member that is JSON in a text, read; anything else as it is.
fn unwrapped(value: Option<&Json>) -> Option<Json> {
    match value {
        Some(Json::String(text)) if js::trim(text).starts_with('{') => {
            Some(parsed(text).unwrap_or_else(|| json!(text)))
        }
        other => other.cloned(),
    }
}

// `identityFromForm()`.
fn identity_from_form(body: &Json) -> Json {
    let list = |value: Option<&Json>| -> Vec<String> {
        let trim = |one: &Json| js::trim(&js::string(Some(one))).to_string();
        match value {
            None | Some(Json::Null) => Vec::new(),
            Some(Json::Array(list)) => list.iter().map(trim).collect(),
            Some(one) => vec![trim(one)],
        }
    };
    let mode = js::text_or(body.get("mode"), "headers");
    if mode != "headers" {
        return json!({ "mode": mode });
    }
    let claims = list(body.get("headerClaim"));
    let headers: Vec<Json> = list(body.get("headerName"))
        .into_iter()
        .enumerate()
        .filter(|(_, name)| !name.is_empty())
        .map(|(i, name)| {
            json!({ "name": name,
                    "claim": claims.get(i).cloned().unwrap_or_default() })
        })
        .collect();
    let separator = match body.get("separator") {
        None => ",".to_string(),
        Some(one) if *one == json!("") => ",".to_string(),
        some => js::string(some),
    };
    json!({ "mode": mode, "headers": headers, "separator": separator })
}

// `authorizationFromForm()`.
fn authorization_from_form(body: &Json) -> Option<Json> {
    if let Some(given) = unwrapped(body.get("authorization")) {
        return Some(given);
    }
    let kind = body.get("authzKind").filter(|v| **v != json!(""))?;
    let kind = js::string(Some(kind));
    let mut out = json!({ "kind": kind,
                          "resource": trimmed(body.get("authzResource")) });
    if kind == "policy" {
        out["policy"] = json!(trimmed(body.get("authzPolicy")));
        out["actionModel"] =
            json!(js::text_or(body.get("authzPolicyActionModel"), "method"));
    }
    if kind == "simple" {
        let model = js::text_or(body.get("authzActionModel"), "read-write");
        let actions = proxy::actions_of(&model).unwrap_or_default();
        let roles: Object = list_of(body.get("authzActions"))
            .into_iter()
            .filter(|action| actions.contains(&action.as_str()))
            .map(|action| {
                let held = list_of(body.get(format!("authzRole.{action}")));
                (action, json!(held))
            })
            .collect();
        out["actionModel"] = json!(model);
        out["roles"] = Json::Object(roles);
    }
    Some(out)
}

// `withChoice()`: a public route has no sign-in and forwards nobody.
fn with_choice(mut route: Json, choice: Option<Json>) -> Json {
    let is_public = choice.as_ref().is_some_and(|one| one["kind"] == "public");
    if let Some(choice) = choice {
        route["authorization"] = choice;
    }
    if let Some(held) = route.as_object_mut().filter(|_| is_public) {
        held.insert("mechanisms".into(), json!([]));
        held.insert("application".into(), json!(""));
        held.insert("multipleAccounts".into(), json!(false));
        held.remove("identity");
    }
    route
}

/// Whose configuration an act is on.
#[derive(Debug, Clone, Copy)]
pub(super) enum Owner<'a> {
    Pep(&'a PepRow),
    Cluster(&'a Cluster),
}

/// The three documents of a configuration.
#[derive(Debug, Clone, Copy)]
pub(super) enum Part {
    Proxy,
    Settings,
    Listeners,
}

impl Owner<'_> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn name(&self) -> &str {
        match self {
            Owner::Pep(row) => &row.name,
            Owner::Cluster(row) => &row.name,
        }
    }
    // Who the generated policies are marked with.
    fn policy_owner(&self) -> String {
        match self {
            Owner::Pep(row) => row.name.clone(),
            Owner::Cluster(row) => clusters::owner_of(&row.name),
        }
    }
    fn noun(&self) -> &'static str {
        match self {
            Owner::Pep(_) => "remote PEP",
            Owner::Cluster(_) => "remote PEP cluster",
        }
    }
    fn act(&self, verb: &str) -> String {
        match self {
            Owner::Pep(_) => format!("xacml.pep.{verb}"),
            Owner::Cluster(_) => format!("xacml.pep.cluster.{verb}"),
        }
    }
    fn proxy(&self) -> &str {
        match self {
            Owner::Pep(row) => &row.proxy,
            Owner::Cluster(row) => &row.proxy,
        }
    }
    fn listeners(&self) -> &str {
        match self {
            Owner::Pep(row) => &row.listeners,
            Owner::Cluster(row) => &row.listeners,
        }
    }
    fn in_use(&self) -> Option<&Json> {
        match self {
            Owner::Pep(row) => some(&row.listeners_in_use),
            Owner::Cluster(_) => None,
        }
    }
    fn is_cluster(&self) -> bool {
        matches!(self, Owner::Cluster(_))
    }
}

/// The acts of the remote points and their clusters.
pub struct PepAdmin {
    pub registry: Arc<Registry>,
    pub clusters: Arc<Clusters>,
    pub certificates: Certificates,
    pub nudge: Arc<dyn Nudge>,
    pub store: Arc<PolicyStore>,
    pub journal: Arc<dyn Journal>,
}

impl PepAdmin {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn audit(&self, realm: &str, action: &str, detail: String) {
        let row = json!({ "action": action, "actor": "",
                          "protocol": "XACML", "detail": detail });
        self.journal
            .audit(realm, row.as_object().cloned().unwrap_or_default());
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn permits(&self, realm: &str) -> Permits {
        self.registry.registers.permits(realm)
    }

    /// `pepAction()`.
    #[tracing::instrument(level = "debug", skip(self, given))]
    pub fn act(&self, realm: &str, action: &str, given: &Json) -> Asked<Acted> {
        let named = js::text(given.get("name"));
        let aliased = js::text(given.get("pep"));
        if !named.is_empty() && !aliased.is_empty() && named != aliased {
            return no(
                codes::STS_XACML_0038,
                format!(
                    "`pep` and `name` name two different PEPs (\"{aliased}\" \
                     and \"{named}\"). Send one of them."
                ),
            );
        }
        let mut body = given.clone();
        if named.is_empty() && !aliased.is_empty() {
            body["name"] = json!(aliased);
        }
        let body = &body;
        let name = js::text(body.get("name"));
        let bound = |done: Result<Json, Refused>| done.map_err(Into::into);
        let binding = &self.certificates.binding;
        match action {
            "issue-pep-certificate" => {
                return self.certificates.issue(realm, body)
            }
            "issue-pep-credential" => {
                return self.certificates.issue_credential(realm, body)
            }
            "set-pep-application" => {
                let application = trimmed(body.get("application"));
                return binding
                    .set(realm, js::trim(&name), &application)
                    .map(bound);
            }
            "clear-pep-application" => {
                return binding.clear(realm, js::trim(&name)).map(bound)
            }
            _ => {}
        }
        if name.is_empty() {
            return no(
                codes::STS_XACML_0038,
                "Which registered PEP? Send `name` (or `pep`).",
            );
        }
        let Some(row) = self.registry.read(realm, &name)? else {
            return no(
                codes::STS_XACML_0038,
                format!(
                    "No Policy Enforcement Point is registered as \
                     \"{name}\". The register is ou=peps in the embedded \
                     directory and GET /admin-api/xacml/peps lists it."
                ),
            );
        };
        if MEMBER_REFUSED.contains(&action) {
            if let Some(of) = self.clusters.cluster_of(realm, &name)? {
                return no(
                    codes::STS_XACML_0276,
                    format!(
                        "\"{name}\" is a member of cluster \"{}\", whose \
                         configuration it pulls: {action} is refused on a \
                         member. Edit the cluster (set-pep-cluster-*), or \
                         set this member's own addresses with \
                         set-pep-cluster-member.",
                        of.name
                    ),
                );
            }
        }
        let owner = Owner::Pep(&row);
        match action {
            "set-pep-settings" | "clear-pep-settings" => {
                self.settings_act(realm, action, owner, body)
            }
            "set-pep-listener"
            | "remove-pep-listener"
            | "renew-pep-listener-certificate"
            | "set-pep-environment-tuning" => {
                self.listener_act(realm, action, owner, body)
            }
            "sync-pep" => self.sync(realm, row),
            "forget-pep" => self.forget(realm, &name),
            "enable-pep" => self.switch(realm, &name, true),
            "disable-pep" => self.switch(realm, &name, false),
            _ => self.proxy_act(realm, action, owner, body),
        }
    }

    fn forget(&self, realm: &str, name: &str) -> Asked<Acted> {
        let gone = self.registry.remove(realm, name)?;
        self.audit(
            realm,
            "xacml.pep.forget",
            format!("Removed the register row for remote PEP \"{name}\"."),
        );
        if !gone {
            return no(
                codes::STS_XACML_0027,
                "The directory would not remove it.",
            );
        }
        Ok(Ok(json!({ "ok": true, "what": format!(
            "\"{name}\" is no longer in the register. IT MAY STILL BE \
             ENFORCING — this removed a row, not a process, and a PEP that \
             pulls again simply registers again. What has changed is that \
             this service will not nudge it in the meantime."
        ) })))
    }

    fn switch(&self, realm: &str, name: &str, on: bool) -> Asked<Acted> {
        if !self.registry.change(realm, name, |row| row.enabled = on)? {
            return no(
                codes::STS_XACML_0027,
                "The directory refused the change.",
            );
        }
        let (act, is) = if on {
            ("xacml.pep.enable", "nudged again.")
        } else {
            ("xacml.pep.disable", "no longer nudged.")
        };
        self.audit(realm, act, format!("Remote PEP \"{name}\" is {is}"));
        let what = if on {
            format!("\"{name}\" is nudged again when the repository changes.")
        } else {
            format!(
                "\"{name}\" is no longer nudged. IT HAS NOT STOPPED \
                 ENFORCING: it holds its own copy of the engine and of the \
                 policy, and it will go on pulling and deciding. What this \
                 changed is that this service no longer dials it, so it now \
                 converges only on its own polling interval."
            )
        };
        Ok(Ok(json!({ "ok": true, "what": what })))
    }

    // `syncPep()`.
    fn sync(&self, realm: &str, row: PepRow) -> Asked<Acted> {
        const POLL: &str = " It converges on its own polling interval \
                            without one.";
        let row = self.clusters.effective(realm, row)?;
        let name = row.name.as_str();
        let is_off = |key: &str| self.registry.value(realm, key);
        let off = if is_off("xacml.remotePeps") == json!(false) {
            "remote PEPs are off in this realm (xacml.remotePeps)."
        } else if !js::truthy(Some(&is_off("xacml.pepNotify"))) {
            "nudging is off (xacml.pepNotify)."
        } else {
            ""
        };
        if !off.is_empty() {
            return no(
                codes::STS_XACML_0282,
                format!("Nothing was sent to \"{name}\": {off}{POLL}"),
            );
        }
        let permits = self.permits(realm);
        let url =
            settings::notify_url_of(&row.settings, &row.notify_url, permits);
        let member = row.cluster.as_ref();
        if url.is_empty() {
            let or = member.map_or_else(String::new, |cluster| {
                format!(" or on its membership of cluster \"{cluster}\"")
            });
            return no(
                codes::STS_XACML_0284,
                format!(
                    "\"{name}\" has no notify URL, so there is nowhere to \
                     send a nudge. Set one on the PEP's Settings \
                     tab{or}.{POLL}"
                ),
            );
        }
        if let Some(problem) = self.nudge.url_problem(realm, &url) {
            return no(
                codes::STS_XACML_0284,
                format!(
                    "The notify URL of \"{name}\" cannot be dialled: \
                     {problem}{POLL}"
                ),
            );
        }
        let sent = self.nudge.now(realm, name, &url, true);
        self.registry.record_notify(realm, name, &sent.why)?;
        let of = member.map_or_else(String::new, |cluster| {
            format!(" (cluster \"{cluster}\")")
        });
        self.audit(
            realm,
            "xacml.pep.sync",
            format!(
                "Asked remote PEP \"{name}\"{of} to pull everything now: {}",
                if sent.ok { "delivered." } else { &sent.why }
            ),
        );
        if !sent.ok {
            return no(
                codes::STS_XACML_0285,
                format!(
                    "The nudge to \"{name}\" was not delivered: {}",
                    sent.why
                ),
            );
        }
        let whose = member.map_or_else(String::new, |cluster| {
            format!(", which are cluster \"{cluster}\"'s")
        });
        Ok(Ok(json!({
            "ok": true, "pep": name, "cluster": member, "delivered": true,
            "status": sent.status,
            "what": format!(
                "\"{name}\" was told to pull everything again now: its \
                 policies, settings, listeners, AuthZEN catalogue and \
                 callers and reverse proxy{whose}, each sent whole. A PEP \
                 asked twice within its poll interval pulls as usual the \
                 second time. The Notify column records this nudge."
            ),
        })))
    }

    // Writes one of an owner's documents; an empty one removes it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn save(
        &self,
        realm: &str,
        owner: Owner<'_>,
        part: Part,
        text: String,
    ) -> Asked<bool> {
        match owner {
            Owner::Pep(row) => {
                self.registry.change(realm, &row.name, |row| match part {
                    Part::Proxy => row.proxy = text,
                    Part::Settings => row.settings = text,
                    Part::Listeners => row.listeners = text,
                })
            }
            Owner::Cluster(cluster) => {
                let held = self.clusters.read(realm, &cluster.name)?;
                let mut next = held.unwrap_or_else(|| cluster.clone());
                match part {
                    Part::Proxy => next.proxy = text,
                    Part::Settings => next.settings = text,
                    Part::Listeners => next.listeners = text,
                }
                self.clusters.write(realm, &next)
            }
        }
    }

    // `nudgeMembers()`: a point is told of its own change by its next pull,
    // and a cluster's members are told now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn tell(
        &self,
        realm: &str,
        cluster: &str,
        members: &[clusters::Member],
        what: &str,
    ) {
        let names: Vec<String> =
            members.iter().map(|member| member.pep.clone()).collect();
        if !names.is_empty() {
            let why = format!("remote PEP cluster \"{cluster}\": {what}");
            self.nudge.later(realm, &names, &why);
        }
    }

    fn changed(&self, realm: &str, owner: Owner<'_>, what: &str) {
        if let Owner::Cluster(cluster) = owner {
            self.tell(realm, &cluster.name, &cluster.members, what);
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn settings_act(
        &self,
        realm: &str,
        action: &str,
        owner: Owner<'_>,
        body: &Json,
    ) -> Asked<Acted> {
        let name = owner.name();
        let mut held = Object::new();
        if action == "set-pep-settings" {
            let mut given = body.clone();
            if let Some(given) = given.as_object_mut() {
                for key in ["action", "name", "cluster"] {
                    given.remove(key);
                }
            }
            if owner.is_cluster() {
                let source = given.get("settings").unwrap_or(&given);
                let read = match source {
                    Json::String(text) => parsed(text).unwrap_or(Json::Null),
                    other => other.clone(),
                };
                let url = read.get("notifyUrl");
                if url.is_some_and(|url| *url != json!("")) {
                    return no(
                        codes::STS_XACML_0278,
                        "The notify URL is a member's address, not the \
                         cluster's: each member is nudged at its own. Set \
                         it on the member (set-pep-cluster-member, \
                         `notifyUrl`).",
                    );
                }
            }
            held = match settings::validate(&given, self.permits(realm)) {
                Ok(held) => held,
                Err(refused) => return Ok(Err(refused.into())),
            };
        }
        let keys: Vec<String> = held.keys().cloned().collect();
        let text = if keys.is_empty() {
            String::new()
        } else {
            json!(held).to_string()
        };
        if !self.save(realm, owner, Part::Settings, text)? {
            return no(
                codes::STS_XACML_0241,
                "The directory refused the change.",
            );
        }
        let noun = owner.noun();
        let (verb, detail, what) = if keys.is_empty() {
            (
                "settings.clear",
                format!("Cleared the managed settings of {noun} \"{name}\"."),
                format!(
                    "\"{name}\" has no managed settings; from its next pull \
                     every setting is its environment's or the default."
                ),
            )
        } else {
            let n = keys.len();
            (
                "settings.set",
                format!(
                    "Set {n} setting(s) of {noun} \"{name}\": {}.",
                    keys.join(", ")
                ),
                format!(
                    "\"{name}\"'s settings are saved ({n} set); the PEP \
                     applies them on its next pull, and uses its \
                     environment for every other setting."
                ),
            )
        };
        self.audit(realm, &owner.act(verb), detail);
        self.changed(realm, owner, "its managed settings were saved");
        let held = (!held.is_empty()).then_some(held);
        Ok(Ok(json!({ "ok": true, "settings": held, "what": what })))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn listener_act(
        &self,
        realm: &str,
        action: &str,
        owner: Owner<'_>,
        body: &Json,
    ) -> Asked<Acted> {
        let name = owner.name();
        let permits = self.permits(realm);
        let current = match listeners::stored(owner.listeners(), permits) {
            Ok(current) => current,
            Err(why) => {
                return no(
                    codes::STS_XACML_0252,
                    format!(
                        "The listeners stored for \"{name}\" do not \
                         validate ({why}); correct the attribute \
                         xacmlPepListeners first."
                    ),
                )
            }
        };
        let mut id = js::text(
            body.get("listener")
                .filter(|v| js::truthy(Some(v)))
                .or(body.get("id")),
        );
        if action == "set-pep-environment-tuning" {
            return self.environment_act(realm, owner, body, &id, current);
        }
        let checked = if action == "set-pep-listener" {
            let given = listener_from(body);
            id = js::text(given.get("id"));
            listeners::with_listener(
                &current.listeners,
                &given,
                owner.in_use(),
                !owner.is_cluster(),
                permits,
            )
        } else {
            let renew = action == "renew-pep-listener-certificate";
            listeners::without(&current.listeners, &id, renew)
        };
        let list = match checked {
            Ok(list) => list,
            Err(refused) => return Ok(Err(refused.into())),
        };
        if let Owner::Cluster(cluster) = owner {
            let mut next = cluster.clone();
            next.listeners = if list.is_empty() {
                String::new()
            } else {
                json!(list).to_string()
            };
            let clash = self.clusters.member_problem(realm, &next, None)?;
            if let Some(refused) = clash {
                return Ok(Err(refused.into()));
            }
        }
        let text = tuning::document_text(&list, &current.environment);
        let text = text.unwrap_or_default();
        if !self.save(realm, owner, Part::Listeners, text)? {
            return no(
                codes::STS_XACML_0251,
                "The directory refused the change.",
            );
        }
        let (verb, did) = match action {
            "set-pep-listener" => ("listener.set", "Defined"),
            "remove-pep-listener" => ("listener.remove", "Removed"),
            _ => ("listener.renew", "Asked for a new certificate for"),
        };
        let n = list.len();
        self.audit(
            realm,
            &owner.act(verb),
            format!(
                "{did} listener \"{id}\" of {} \"{name}\"; {n} defined.",
                owner.noun()
            ),
        );
        self.changed(realm, owner, "its listeners were saved");
        let what = if verb == "listener.renew" {
            format!(
                "\"{name}\" generates a new key for listener \"{id}\" and \
                 asks for a new certificate on its next pull; the old one \
                 is superseded when the new one is issued."
            )
        } else {
            format!(
                "\"{name}\"'s listeners are saved ({n} defined); the PEP \
                 binds and unbinds them on its next pull, with no restart, \
                 and reports each one on its next heartbeat."
            )
        };
        Ok(Ok(json!({ "ok": true, "listeners": list, "what": what })))
    }

    // The tuning of one of the environment's own listeners.
    fn environment_act(
        &self,
        realm: &str,
        owner: Owner<'_>,
        body: &Json,
        id: &str,
        current: listeners::Stored,
    ) -> Asked<Acted> {
        let name = owner.name();
        let known = listeners::bootstrap().iter().find(|one| one["id"] == id);
        let Some(meta) = known else {
            return no(
                codes::STS_XACML_0244,
                format!(
                    "\"{id}\" is not one of the environment's listeners. A \
                     listener defined here is set-pep-listener."
                ),
            );
        };
        let posted = tuning::from_body(body)
            .or_else(|| body.get("tuning").cloned())
            .unwrap_or(Json::Null);
        let tuned = tuning::parse(
            &posted,
            &format!("Listener \"{id}\""),
            &js::text(meta.get("purpose")),
            meta["protocol"] == "https",
        );
        let tuned = match tuned {
            Ok(tuned) => tuned,
            Err(refused) => return Ok(Err(refused.into())),
        };
        let mut environment = current.environment;
        environment.insert(id.to_string(), Json::Object(tuned));
        let text = tuning::document_text(&current.listeners, &environment);
        let text = text.unwrap_or_default();
        if !self.save(realm, owner, Part::Listeners, text)? {
            return no(
                codes::STS_XACML_0251,
                "The directory refused the change.",
            );
        }
        self.audit(
            realm,
            &owner.act("listener.environment"),
            format!(
                "Set the tuning of environment listener \"{id}\" of {} \
                 \"{name}\".",
                owner.noun()
            ),
        );
        self.changed(realm, owner, "its listeners were saved");
        Ok(Ok(json!({
            "ok": true, "listeners": current.listeners,
            "what": format!(
                "\"{name}\" applies the tuning of \"{id}\" on its next pull. \
                 The address, port and protocol stay the environment's."
            ),
        })))
    }

    // `proxyToEdit()`.
    fn proxy_to_edit(
        &self,
        realm: &str,
        owner: Owner<'_>,
    ) -> Result<Json, Rejected> {
        proxy::stored(owner.proxy(), &owner.policy_owner(), self.permits(realm))
            .ok()
            .flatten()
            .ok_or_else(|| {
                Rejected::new(
                    codes::STS_XACML_0201,
                    format!(
                        "\"{}\" holds no valid reverse-proxy configuration to \
                     edit a route of; save one with set-pep-proxy first.",
                        owner.name()
                    ),
                )
            })
    }

    // `withRoute()` and `withRouteIdentity()`: the document with one route
    // changed.
    fn with_route(
        &self,
        realm: &str,
        action: &str,
        owner: Owner<'_>,
        body: &Json,
    ) -> Asked<Acted> {
        let mut document = match self.proxy_to_edit(realm, owner) {
            Ok(document) => document,
            Err(rejected) => return Ok(Err(rejected)),
        };
        let name = owner.name();
        let mut routes = proxy::routes(&document).to_vec();
        if action == "set-pep-route" {
            match route_set(name, &mut routes, body) {
                Ok(()) => {}
                Err(rejected) => return Ok(Err(rejected)),
            }
            document["routes"] = json!(routes);
            return Ok(Ok(document));
        }
        let id = js::text(body.get("route"));
        let at = routes.iter().position(|one| one["id"] == *id);
        let Some(at) = at else {
            return no(
                codes::STS_XACML_0230,
                format!("\"{name}\" has no route \"{id}\"."),
            );
        };
        match action {
            "remove-pep-route" => {
                let now = self.store.snapshot(realm)?;
                let owner = owner.policy_owner();
                let generated =
                    route_policies::generated_for(&now, &owner, &id);
                let confirmed = flag_of(body.get("removePolicy")) == Some(true);
                if let Some(held) = generated.filter(|_| !confirmed) {
                    return no(
                        codes::STS_XACML_0268,
                        format!(
                            "Route \"{id}\" has a policy generated for it, \
                             \"{}\", which is removed with the route. \
                             Confirm with `removePolicy: true`, or choose \
                             an existing policy for the route first to keep \
                             it.",
                            held.name
                        ),
                    );
                }
                routes.remove(at);
            }
            "set-pep-route-authorization" => {
                let Some(choice) = authorization_from_form(body) else {
                    return no(
                        codes::STS_XACML_0263,
                        "set-pep-route-authorization names the route and \
                         `authorization`: { kind: policy | simple | public, \
                         policy, resource, actionModel, roles }.",
                    );
                };
                routes[at] = with_choice(routes[at].clone(), Some(choice));
            }
            "set-pep-route-identity" => {
                routes[at]["identity"] = identity_from_form(body);
            }
            _ => {
                let application = trimmed(body.get("application"));
                if application.is_empty() {
                    return no(
                        codes::STS_XACML_0256,
                        "set-pep-route-application names the route and \
                         `application`, the identifier of an application in \
                         this realm's registry.",
                    );
                }
                routes[at]["application"] = json!(application);
            }
        }
        document["routes"] = json!(routes);
        Ok(Ok(document))
    }

    // `withDefaultResources()`.
    fn with_default_resources(owner: Owner<'_>, given: Json) -> Json {
        let mut doc = match given {
            Json::String(text) => match parsed(&text) {
                Some(doc) => doc,
                None => return Json::String(text),
            },
            other => other,
        };
        let base = doc["publicBaseUrl"].as_str().unwrap_or("").to_string();
        let of_cluster = PepRow {
            name: owner.name().to_string(),
            ..PepRow::default()
        };
        let row = match owner {
            Owner::Pep(row) => row,
            Owner::Cluster(_) if base.is_empty() => return doc,
            Owner::Cluster(_) => &of_cluster,
        };
        let routes = doc.get_mut("routes").and_then(Json::as_array_mut);
        for route in routes.into_iter().flatten() {
            let Some(path) = route["path"].as_str().map(str::to_string) else {
                continue;
            };
            let choice = route.get_mut("authorization");
            let Some(choice) = choice.and_then(Json::as_object_mut) else {
                continue;
            };
            let kind = choice.get("kind");
            let is_generated = kind == Some(&json!("simple"))
                || kind == Some(&json!("public"));
            let resource = choice.get("resource");
            if is_generated && resource.is_none_or(|r| *r == json!("")) {
                let DefaultResource { resource, .. } =
                    route_policies::default_resource(row, &base, &path);
                choice.insert("resource".into(), json!(resource));
            }
        }
        doc
    }

    fn generate(
        &self,
        realm: &str,
        owner: Owner<'_>,
        body: &Json,
    ) -> Asked<Acted> {
        let document = match self.proxy_to_edit(realm, owner) {
            Ok(document) => document,
            Err(rejected) => return Ok(Err(rejected)),
        };
        let name = owner.name();
        let id = js::text(body.get("route"));
        let route = proxy::routes(&document).iter().find(|r| r["id"] == *id);
        let Some(route) = route else {
            return no(
                codes::STS_XACML_0230,
                format!("\"{name}\" has no route \"{id}\"."),
            );
        };
        let policy = js::text(route["authorization"].get("policy"));
        if route["authorization"]["kind"] == "policy" {
            return no(
                codes::STS_XACML_0264,
                format!(
                    "Route \"{id}\" chooses an existing policy \
                     (\"{policy}\"), so nothing is generated for it. Make \
                     its choice simple or public to generate one."
                ),
            );
        }
        let alone = json!({ "routes": [route] });
        let written = match self.write_policies(realm, owner, &alone)? {
            Ok(written) => written,
            Err(refused) => return Ok(Err(refused.into())),
        };
        self.audit(
            realm,
            "xacml.policy.write",
            format!(
                "Generated \"{policy}\" for route \"{id}\" of {} \"{name}\".",
                owner.noun()
            ),
        );
        let is_new = !written.is_empty();
        let what = if is_new {
            format!("The policy \"{policy}\" was written for route \"{id}\".")
        } else {
            format!(
                "The policy \"{policy}\" already says what route \"{id}\" \
                 chooses; nothing was written."
            )
        };
        Ok(Ok(json!({ "ok": true, "policy": policy, "written": is_new,
                      "what": what })))
    }

    /// The policies of a document's routes, written together or not at all.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn write_policies(
        &self,
        realm: &str,
        owner: Owner<'_>,
        document: &Json,
    ) -> Asked<Result<Vec<String>, Refused>> {
        self.write_policies_as(realm, &owner.policy_owner(), document)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn write_policies_as(
        &self,
        realm: &str,
        owner: &str,
        document: &Json,
    ) -> Asked<Result<Vec<String>, Refused>> {
        let withheld = self.registry.withheld(realm);
        let registers = self.registry.registers.as_ref();
        let generated = match route_policies::generated(owner, document) {
            Ok(generated) => generated,
            Err(refused) => return Ok(Err(refused)),
        };
        self.store.change(realm, |now| {
            let rows = now.rows()?;
            let problem = route_policies::problem(
                registers, realm, &rows, &withheld, document, owner,
            )?;
            match problem {
                Some(refused) => Ok(Err(refused)),
                None => route_policies::write(now, owner, &generated),
            }
        })
    }

    /// `routePolicies.remove()` of several routes: the names of those that
    /// had one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn remove_policies(
        &self,
        realm: &str,
        owner: &str,
        routes: &[String],
    ) -> Asked<Vec<String>> {
        if routes.is_empty() {
            return Ok(Vec::new());
        }
        self.store.change(realm, |now| {
            let rows = now.rows()?;
            let mut removed = Vec::new();
            for route in routes {
                let held = route_policies::generated_for(&rows, owner, route);
                if let Some(held) = held {
                    if now.remove(&held.name)? {
                        removed.push(held.name.clone());
                    }
                }
            }
            Ok(removed)
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn proxy_act(
        &self,
        realm: &str,
        action: &str,
        owner: Owner<'_>,
        body: &Json,
    ) -> Asked<Acted> {
        let (name, noun) = (owner.name(), owner.noun());
        if action == "clear-pep-proxy" {
            return self.clear_proxy(realm, owner);
        }
        if action == "generate-pep-route-policy" {
            return self.generate(realm, owner, body);
        }
        let given = if action == "set-pep-proxy" {
            body.get("proxy").cloned().unwrap_or(Json::Null)
        } else {
            match self.with_route(realm, action, owner, body)? {
                Ok(document) => document,
                Err(rejected) => return Ok(Err(rejected)),
            }
        };
        if given.is_null() || given == json!("") {
            return no(
                codes::STS_XACML_0201,
                "set-pep-proxy takes `proxy`, the configuration document: \
                 upstream, publicBaseUrl, the timeouts and the ordered \
                 routes. clear-pep-proxy removes one.",
            );
        }
        let filled = Self::with_default_resources(owner, given);
        if owner.is_cluster() {
            if let Some(refused) = clusters::resource_problem(&filled) {
                return Ok(Err(refused.into()));
            }
        }
        let policy_owner = owner.policy_owner();
        let permits = self.permits(realm);
        let document = match proxy::validate(&filled, &policy_owner, permits) {
            Ok(document) => document,
            Err(refused) => return Ok(Err(refused.into())),
        };
        let registers = self.registry.registers.as_ref();
        let unusable = match owner {
            Owner::Cluster(held) if !held.members.is_empty() => {
                let mut next = held.clone();
                next.proxy = document.to_string();
                self.clusters.member_problem(realm, &next, None)?
            }
            _ => resolve::problem(registers, realm, &document)?,
        };
        if let Some(refused) = unusable {
            return Ok(Err(refused.into()));
        }
        let generated = match self.write_policies(realm, owner, &document)? {
            Ok(generated) => generated,
            Err(refused) => return Ok(Err(refused.into())),
        };
        let text = document.to_string();
        if !self.save(realm, owner, Part::Proxy, text)? {
            return no(
                codes::STS_XACML_0202,
                "The directory refused the change.",
            );
        }
        let n = proxy::routes(&document).len();
        let enabled = js::truthy(document.get("enabled"));
        self.audit(
            realm,
            &owner.act("proxy.set"),
            format!(
                "Set the reverse-proxy configuration of {noun} \"{name}\": \
                 {n} route(s), {}.",
                if enabled { "enabled" } else { "disabled" }
            ),
        );
        let before = self.proxy_to_edit(realm, owner).unwrap_or(Json::Null);
        let (removed, unreferenced) = self.after_route_save(
            realm,
            action,
            &policy_owner,
            body,
            &before,
            &document,
        )?;
        if !generated.is_empty() || !removed.is_empty() {
            self.audit(
                realm,
                "xacml.policy.write",
                format!(
                    "Reverse-proxy routes of {noun} \"{name}\": generated \
                     {}; removed {}.",
                    or_none(&generated),
                    or_none(&removed)
                ),
            );
        }
        self.changed(realm, owner, "its reverse-proxy configuration was saved");
        let said = |what: &str, list: &[String]| {
            if list.is_empty() {
                String::new()
            } else {
                format!(" {what}: {}.", list.join(", "))
            }
        };
        let left = if unreferenced.is_empty() {
            String::new()
        } else {
            format!(
                " No route references {} any more; it is left in the \
                 repository.",
                unreferenced.join(", ")
            )
        };
        let what = format!(
            "\"{name}\"'s reverse-proxy configuration is saved ({n} \
             route(s)); the proxy picks it up on its next pull.{}{}{left}",
            said("Generated", &generated),
            said("Removed", &removed),
        );
        Ok(Ok(json!({
            "ok": true, "proxy": document, "what": what,
            "policies": { "generated": generated, "removed": removed,
                          "unreferenced": unreferenced },
        })))
    }

    fn clear_proxy(&self, realm: &str, owner: Owner<'_>) -> Asked<Acted> {
        let name = owner.name();
        if !self.save(realm, owner, Part::Proxy, String::new())? {
            return no(
                codes::STS_XACML_0202,
                "The directory refused the change.",
            );
        }
        self.audit(
            realm,
            &owner.act("proxy.clear"),
            format!(
                "Removed the reverse-proxy configuration of {} \"{name}\".",
                owner.noun()
            ),
        );
        self.changed(
            realm,
            owner,
            "its reverse-proxy configuration was cleared",
        );
        Ok(Ok(json!({ "ok": true, "what": format!(
            "\"{name}\" holds no reverse-proxy configuration; its proxy \
             answers 404 to everything from its next pull. The applications \
             its routes named are unchanged."
        ) })))
    }

    // `afterRouteSave()`: a route that is gone takes its generated policy
    // with it, and one that chooses another leaves it.
    fn after_route_save(
        &self,
        realm: &str,
        action: &str,
        owner: &str,
        body: &Json,
        before: &Json,
        after: &Json,
    ) -> Asked<(Vec<String>, Vec<String>)> {
        let id_of = |route: &Json| js::text(route.get("id"));
        let generated_now: Vec<String> = proxy::routes(after)
            .iter()
            .filter(|one| one["authorization"]["kind"] != "policy")
            .map(id_of)
            .collect();
        let from = stated(body, "from").map(|v| js::string(Some(v)));
        let named = match js::text(body.get("id")) {
            id if id.is_empty() => {
                js::text(body.get("route").and_then(|r| r.get("id")))
            }
            id => id,
        };
        let now: Arc<Snapshot> = self.store.snapshot(realm)?;
        let (mut gone, mut unreferenced) = (Vec::new(), Vec::new());
        for old in proxy::routes(before).iter().map(id_of) {
            if generated_now.contains(&old) {
                continue;
            }
            let held = route_policies::generated_for(&now, owner, &old);
            let Some(held) = held else {
                continue;
            };
            let goes = (action == "remove-pep-route"
                && js::text(body.get("route")) == old)
                || (action == "set-pep-route"
                    && from.as_ref() == Some(&old)
                    && named != old
                    && generated_now.contains(&named));
            if goes {
                gone.push(old);
            } else {
                unreferenced.push(held.name.clone());
            }
        }
        let removed = self.remove_policies(realm, owner, &gone)?;
        Ok((removed, unreferenced))
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn or_none(list: &[String]) -> String {
    if list.is_empty() {
        "none".to_string()
    } else {
        list.join(", ")
    }
}

// The listener a request states: an object, its JSON, or a form's members.
fn listener_from(body: &Json) -> Json {
    match body.get("listener") {
        Some(Json::String(text)) => parsed(text).unwrap_or(Json::Null),
        Some(given) => given.clone(),
        None => {
            let mut out = Object::new();
            for key in [
                "id",
                "protocol",
                "purpose",
                "address",
                "port",
                "dnsNames",
                "ipAddresses",
                "keyAlg",
            ] {
                let value = body.get(key).filter(|v| **v != json!(""));
                if let Some(value) = value {
                    out.insert(key.into(), value.clone());
                }
            }
            if out.get("protocol") == Some(&json!("http")) {
                for key in ["dnsNames", "ipAddresses", "keyAlg"] {
                    out.remove(key);
                }
            }
            if let Some(tuned) = tuning::from_body(body) {
                out.insert("tuning".into(), tuned);
            }
            Json::Object(out)
        }
    }
}

// The route a form's members state.
fn route_from_form(body: &Json) -> Json {
    let mut out = json!({
        "id": trimmed(body.get("id")),
        "path": js::text(body.get("path")),
        "match": body.get("match").filter(|v| js::truthy(Some(v)))
            .cloned().unwrap_or(json!("prefix")),
        "mechanisms": list_of(body.get("mechanisms")),
        "application": trimmed(body.get("application")),
    });
    if body.get("methods").is_some()
        || flag_of(body.get("methodsGiven")) == Some(true)
    {
        out["methods"] = json!(list_of(body.get("methods")));
    }
    if let Some(choice) = authorization_from_form(body) {
        out["authorization"] = choice;
    }
    for key in ["multipleAccounts", "forwardCredentials", "signals"] {
        if let Some(is) = flag_of(body.get(key)) {
            out[key] = json!(is);
        }
    }
    if body.get("mode").is_some_and(|mode| *mode != json!("")) {
        out["identity"] = identity_from_form(body);
    }
    out
}

// `withRoute()`'s own act: a route added, or one replaced where it is.
fn route_set(
    name: &str,
    routes: &mut Vec<Json>,
    body: &Json,
) -> Result<(), Rejected> {
    let wrong = |why: String| Err(Rejected::new(codes::STS_XACML_0256, why));
    let missing = |why: String| Err(Rejected::new(codes::STS_XACML_0230, why));
    let sent = body.get("route");
    let is_json = |text: &String| js::trim(text).starts_with('{');
    let (from_form, given) = match sent {
        None => (true, route_from_form(body)),
        Some(Json::String(text)) if is_json(text) => {
            (false, parsed(text).unwrap_or(Json::Null))
        }
        Some(Json::String(_)) => (true, route_from_form(body)),
        Some(other) => (false, other.clone()),
    };
    if !given.is_object() {
        return wrong(
            "set-pep-route takes `route`, one route object (id, path, \
             match, methods, mechanisms, application, authorization, \
             identity, forwardCredentials, signals, multipleAccounts), or \
             the console form's members."
                .into(),
        );
    }
    let mut given = given;
    let position_of = |id: &Json| routes.iter().position(|r| r["id"] == *id);
    let from = stated(body, "from").map(|v| json!(js::string(Some(v))));
    if let Some(from) = from.as_ref().filter(|f| position_of(f).is_none()) {
        return missing(format!(
            "\"{name}\" has no route \"{}\" to edit.",
            js::string(Some(from))
        ));
    }
    let edited = from.unwrap_or_else(|| given["id"].clone());
    let at = position_of(&edited);
    let part = stated(body, "part").filter(|_| from_form);
    if let Some(part) = part {
        let part = js::string(Some(part));
        let known = ROUTE_PARTS.iter().find(|(name, _)| *name == part);
        let Some((_, members)) = known else {
            return wrong(
                "`part` is one of settings, authentication, authorization \
                 or identity: the route page's tab whose members the form \
                 states."
                    .into(),
            );
        };
        let Some(at) = at else {
            return missing(format!(
                "`part` edits one part of an existing route: name it in \
                 `from`. \"{name}\" has no route \"{}\".",
                js::string(Some(&edited))
            ));
        };
        let mut merged = routes[at].clone();
        for member in *members {
            if let Some(value) = given.get(member) {
                merged[*member] = value.clone();
            }
        }
        given = merged;
    }
    if let Some(at) = at {
        // An edit that does not state them keeps the route's own.
        for key in ["identity", "authorization"] {
            let held = routes[at].get(key).filter(|_| given.get(key).is_none());
            if let Some(held) = held.cloned() {
                given[key] = held;
            }
        }
    }
    let choice = given.get("authorization").cloned();
    let given = with_choice(given, choice);
    let position = match body.get("position").filter(|v| **v != json!("")) {
        None => None,
        some => {
            let n = js::whole(some)
                .filter(|n| (0.0..=routes.len() as f64).contains(n));
            let Some(n) = n else {
                return wrong(format!(
                    "`position` is where the route goes in the list, from 0 \
                     to {}; the first route that matches wins.",
                    routes.len()
                ));
            };
            Some(n as usize)
        }
    };
    if let Some(at) = at {
        routes.remove(at);
    }
    let end = routes.len();
    routes.insert(position.or(at).unwrap_or(end).min(end), given);
    Ok(())
}
