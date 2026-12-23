// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACTS ON A CLUSTER of remote points (`clusterAction()` of
//! `xacml/xacml_admin.ts`). What a cluster shares with one point's
//! configuration is `acts.rs`'s.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js::{self, Object};
use sts_pdp::ports::Asked;
use sts_pdp::store::Refused;

use super::acts::{flag_of, no, or_none, Acted, Owner, PepAdmin, Rejected};
use super::clusters::{
    self, documents_for, member_of, name_ok, owner_of, Cluster, Member,
};
use super::registry::PepRow;
use super::{listeners, parsed, proxy, route_policies, settings, tuning};

const DESCRIPTION_MAX: usize = 1024;

fn holds_own(row: &PepRow) -> bool {
    ![&row.proxy, &row.settings, &row.listeners]
        .into_iter()
        .all(String::is_empty)
}

/// `overridesOf()`: a member's listeners as an object, its JSON, or a line
/// for each: an id, an address and port, and names.
fn overrides_of(value: Option<&Json>) -> Json {
    let text = match value {
        None | Some(Json::Null) => return json!({}),
        Some(Json::String(text)) if text.is_empty() => return json!({}),
        Some(Json::String(text)) => js::trim(text),
        Some(other) => return other.clone(),
    };
    if text.starts_with('{') {
        return parsed(text).unwrap_or_else(|| json!(text));
    }
    let mut out = Object::new();
    for line in text.lines() {
        let words = js::words(line);
        let Some(id) = words.first() else {
            continue;
        };
        let mut one = Object::new();
        if let Some(at) = words.get(1) {
            let digits = |p: &&str| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
            };
            let split = at.rsplit_once(':').filter(|(_, port)| digits(port));
            match split {
                Some((address, port)) => {
                    let bare = address.strip_prefix('[').unwrap_or(address);
                    let bare = bare.strip_suffix(']').unwrap_or(bare);
                    if !address.is_empty() {
                        one.insert("address".into(), json!(bare));
                    }
                    one.insert("port".into(), json!(port));
                }
                None => {
                    one.insert("address".into(), json!(at));
                }
            }
        }
        if words.len() > 2 {
            one.insert("names".into(), json!(words[2..]));
        }
        out.insert(id.clone(), Json::Object(one));
    }
    Json::Object(out)
}

fn already_in(pep: &str, cluster: &str, also: &str) -> Rejected {
    Rejected::new(
        codes::STS_XACML_0271,
        format!("\"{pep}\" is already a member of cluster \"{cluster}\"{also}"),
    )
}

fn unwritten() -> Asked<Acted> {
    no(codes::STS_XACML_0279, "The directory refused the change.")
}

impl PepAdmin {
    /// `clusterAction()`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn cluster_act(
        &self,
        realm: &str,
        action: &str,
        body: &Json,
    ) -> Asked<Acted> {
        let name = js::text(body.get("cluster"));
        if action == "create-pep-cluster" {
            return self.create(realm, &name, body);
        }
        let held = if name.is_empty() {
            None
        } else {
            self.clusters.read(realm, &name)?
        };
        let Some(held) = held else {
            let why = if name.is_empty() {
                "Which cluster? Send `cluster`, its name.".to_string()
            } else {
                format!(
                    "No remote PEP cluster is called \"{name}\" in this \
                     realm. GET /admin-api/xacml/pep-clusters lists them."
                )
            };
            return no(codes::STS_XACML_0269, why);
        };
        let owner = Owner::Cluster(&held);
        match action {
            "set-pep-cluster-proxy" => {
                self.proxy_act(realm, "set-pep-proxy", owner, body)
            }
            "set-pep-cluster-route" => {
                self.proxy_act(realm, "set-pep-route", owner, body)
            }
            "remove-pep-cluster-route" => {
                self.proxy_act(realm, "remove-pep-route", owner, body)
            }
            "generate-pep-cluster-route-policy" => {
                self.proxy_act(realm, "generate-pep-route-policy", owner, body)
            }
            "set-pep-cluster-settings" => {
                self.settings_act(realm, "set-pep-settings", owner, body)
            }
            "set-pep-cluster-listener" => {
                self.listener_act(realm, "set-pep-listener", owner, body)
            }
            "remove-pep-cluster-listener" => {
                self.listener_act(realm, "remove-pep-listener", owner, body)
            }
            "delete-pep-cluster" => self.delete(realm, &held, body),
            "add-pep-cluster-member" => self.add_member(realm, &held, body),
            _ => self.member_act(realm, action, &held, body),
        }
    }

    // `keepCopy()`, checked and not yet written: the proxy's document as the
    // member's own. None where the cluster has no proxy.
    fn copy_of(
        &self,
        realm: &str,
        cluster: &Cluster,
        member: &Member,
    ) -> Asked<Result<Option<Json>, Refused>> {
        let docs = documents_for(cluster, member);
        let permits = self.permits(realm);
        let document = match proxy::stored(&docs.proxy, &member.pep, permits) {
            Ok(Some(document)) => document,
            other => return Ok(other),
        };
        let now = self.store.snapshot(realm)?;
        let problem = route_policies::problem(
            self.registry.registers.as_ref(),
            realm,
            &now,
            &self.registry.withheld(realm),
            &document,
            &member.pep,
        )?;
        Ok(match problem {
            Some(refused) => Err(refused),
            None => Ok(Some(document)),
        })
    }

    // `keepCopy()`: the names of the policies that were generated.
    fn keep_copy(
        &self,
        realm: &str,
        cluster: &Cluster,
        member: &Member,
        document: Option<Json>,
    ) -> Asked<Result<Vec<String>, Refused>> {
        let docs = documents_for(cluster, member);
        let mut generated = Vec::new();
        if let Some(document) = &document {
            let written =
                self.write_policies_as(realm, &member.pep, document)?;
            generated = match written {
                Ok(written) => written,
                Err(refused) => return Ok(Err(refused)),
            };
        }
        let written = self.registry.change(realm, &member.pep, |row| {
            if let Some(document) = document {
                row.proxy = document.to_string();
            }
            if !docs.settings.is_empty() {
                row.settings = docs.settings;
            }
            if !docs.listeners.is_empty() {
                let environment = tuning::environment_from(&row.listeners);
                row.listeners = tuning::with_environment_text(
                    &docs.listeners,
                    &environment,
                );
            }
        })?;
        Ok(if written {
            Ok(generated)
        } else {
            Err(Refused::new(
                codes::STS_XACML_0279,
                "The directory refused the change.",
            ))
        })
    }

    fn delete(&self, realm: &str, held: &Cluster, body: &Json) -> Asked<Acted> {
        let name = &held.name;
        let release = js::text(body.get("release"));
        let peps: Vec<&str> =
            held.members.iter().map(|m| m.pep.as_str()).collect();
        if !peps.is_empty() && release != "keep" && release != "empty" {
            return no(
                codes::STS_XACML_0273,
                format!(
                    "Cluster \"{name}\" has {} member(s) ({}). Send \
                     `release`: keep, and each member keeps a copy of the \
                     cluster's configuration as its own, or empty, and each \
                     is left with none.",
                    peps.len(),
                    peps.join(", ")
                ),
            );
        }
        let not_kept = |pep: &str, refused: Refused| {
            no(
                refused.code,
                format!(
                    "Member \"{pep}\" could not keep a copy: {}",
                    refused.why
                ),
            )
        };
        let mut copies = Vec::new();
        for member in &held.members {
            let is_kept = release == "keep"
                && self.registry.read(realm, &member.pep)?.is_some();
            if is_kept {
                match self.copy_of(realm, held, member)? {
                    Ok(copy) => copies.push((member, copy)),
                    Err(refused) => return not_kept(&member.pep, refused),
                }
            }
        }
        let mut kept: Vec<&str> = Vec::new();
        for (member, copy) in copies {
            let done = self.keep_copy(realm, held, member, copy)?;
            if let Err(refused) = done {
                return not_kept(&member.pep, refused);
            }
            kept.push(&member.pep);
        }
        let owner = owner_of(name);
        let document = proxy::stored(&held.proxy, &owner, self.permits(realm));
        let routes: Vec<String> = document
            .ok()
            .flatten()
            .iter()
            .flat_map(proxy::routes)
            .map(|route| js::text(route.get("id")))
            .collect();
        let removed = self.remove_policies(realm, &owner, &routes)?;
        if !self.clusters.remove(realm, name)? {
            return no(
                codes::STS_XACML_0279,
                format!("The directory would not remove cluster \"{name}\"."),
            );
        }
        self.audit(
            realm,
            "xacml.pep.cluster.delete",
            format!(
                "Deleted remote PEP cluster \"{name}\" ({} member(s), \
                 release {}); removed {}.",
                peps.len(),
                if release.is_empty() { "none" } else { &release },
                if removed.is_empty() {
                    "no policy".to_string()
                } else {
                    removed.join(", ")
                }
            ),
        );
        self.tell(realm, name, &held.members, "it was deleted");
        let left = if !kept.is_empty() {
            format!("{} kept a copy of its configuration.", kept.join(", "))
        } else if !peps.is_empty() {
            "Its members hold no configuration now.".to_string()
        } else {
            String::new()
        };
        Ok(Ok(json!({
            "ok": true, "cluster": name, "released": kept,
            "policies": { "generated": [], "removed": removed,
                          "unreferenced": [] },
            "what": format!("Cluster \"{name}\" is deleted. {left}"),
        })))
    }

    // `ownDocuments()`: what joining a cluster discards.
    fn own_documents(&self, realm: &str, row: &PepRow) -> Json {
        let permits = self.permits(realm);
        let list = listeners::stored(&row.listeners, permits)
            .map(|held| held.listeners)
            .unwrap_or_default();
        json!({
            "proxy": proxy::stored(&row.proxy, &row.name, permits)
                .ok().flatten(),
            "settings": settings::stored(&row.settings, permits)
                .ok().flatten(),
            "listeners": (!list.is_empty()).then_some(list),
        })
    }

    // `clearOwn()`.
    fn clear_own(&self, realm: &str, row: &PepRow) -> Asked<bool> {
        if !holds_own(row) {
            return Ok(true);
        }
        self.registry.change(realm, &row.name, |row| {
            row.proxy.clear();
            row.settings.clear();
            row.listeners.clear();
        })
    }

    fn add_member(
        &self,
        realm: &str,
        held: &Cluster,
        body: &Json,
    ) -> Asked<Acted> {
        let name = &held.name;
        let mut raw = json!({ "pep": js::text(body.get("pep")),
                              "listeners": overrides_of(body.get("listeners")) });
        for key in ["publicBaseUrl", "notifyUrl"] {
            if let Some(value) = body.get(key) {
                raw[key] = value.clone();
            }
        }
        let member = match member_of(&raw, "The member") {
            Ok(member) => member,
            Err(refused) => return Ok(Err(refused.into())),
        };
        let pep = member.pep.clone();
        if let Some(elsewhere) = self.clusters.cluster_of(realm, &pep)? {
            return Ok(Err(already_in(
                &pep,
                &elsewhere.name,
                "; a PEP is a member of one cluster at most. Remove it \
                 there first.",
            )));
        }
        let row = self.registry.read(realm, &pep)?;
        let own = row.as_ref().filter(|row| holds_own(row));
        if own.is_some() && flag_of(body.get("discard")) != Some(true) {
            return no(
                codes::STS_XACML_0272,
                format!(
                    "\"{pep}\" holds a configuration of its own (reverse \
                     proxy, settings or listeners), which joining replaces \
                     with the cluster's. Confirm with `discard: true`; the \
                     answer carries what was discarded."
                ),
            );
        }
        let mut next = held.clone();
        next.members.push(member.clone());
        let problem = self.clusters.member_problem(realm, &next, Some(&pep))?;
        if let Some(refused) = problem {
            return Ok(Err(refused.into()));
        }
        let discarded = own.map(|row| self.own_documents(realm, row));
        if !self.clusters.write(realm, &next)? {
            return unwritten();
        }
        if let Some(own) = own {
            self.clear_own(realm, own)?;
        }
        let registered = row.is_some();
        self.audit(
            realm,
            "xacml.pep.cluster.member.add",
            format!(
                "Added \"{pep}\" to remote PEP cluster \"{name}\"{}{}",
                if registered {
                    ""
                } else {
                    " (not yet registered)"
                },
                if discarded.is_some() {
                    "; its own configuration was discarded."
                } else {
                    "."
                }
            ),
        );
        self.tell(realm, name, &[member], "a member joined");
        let when = if registered {
            "; it pulls the cluster's configuration from its next poll."
        } else {
            ". It is not registered yet: it pulls the cluster's \
             configuration once it registers."
        };
        Ok(Ok(json!({
            "ok": true, "cluster": name, "pep": pep,
            "registered": registered, "discarded": discarded,
            "what":
                format!("\"{pep}\" is a member of cluster \"{name}\"{when}"),
        })))
    }

    fn member_act(
        &self,
        realm: &str,
        action: &str,
        held: &Cluster,
        body: &Json,
    ) -> Asked<Acted> {
        let name = &held.name;
        let pep = js::text(body.get("pep"));
        let at = held.members.iter().position(|member| member.pep == pep);
        let Some(at) = at else {
            let why = if pep.is_empty() {
                "Which member? Send `pep`, its name.".to_string()
            } else {
                format!("\"{pep}\" is not a member of cluster \"{name}\".")
            };
            return no(codes::STS_XACML_0269, why);
        };
        match action {
            "set-pep-cluster-member" => self.set_member(realm, held, at, body),
            "remove-pep-cluster-member" => {
                self.remove_member(realm, held, at, body)
            }
            _ => no(
                codes::STS_XACML_0032,
                format!("Unknown cluster action \"{action}\"."),
            ),
        }
    }

    fn set_member(
        &self,
        realm: &str,
        held: &Cluster,
        at: usize,
        body: &Json,
    ) -> Asked<Acted> {
        let name = &held.name;
        let mut merged = held.members[at].view();
        for key in ["publicBaseUrl", "notifyUrl"] {
            if let Some(value) = body.get(key) {
                merged[key] = value.clone();
            }
        }
        if let Some(value) = body.get("listeners") {
            merged["listeners"] = overrides_of(Some(value));
        }
        let member = match member_of(&merged, "The member") {
            Ok(member) => member,
            Err(refused) => return Ok(Err(refused.into())),
        };
        let pep = member.pep.clone();
        let mut next = held.clone();
        next.members[at] = member.clone();
        let problem = self.clusters.member_problem(realm, &next, Some(&pep))?;
        if let Some(refused) = problem {
            return Ok(Err(refused.into()));
        }
        if !self.clusters.write(realm, &next)? {
            return unwritten();
        }
        self.audit(
            realm,
            "xacml.pep.cluster.member.set",
            format!(
                "Set the addresses of \"{pep}\" in remote PEP cluster \
                 \"{name}\"."
            ),
        );
        let view = member.view();
        self.tell(realm, name, &[member], "a member's addresses changed");
        Ok(Ok(json!({
            "ok": true, "cluster": name, "pep": pep, "member": view,
            "what": format!(
                "\"{pep}\"'s addresses in cluster \"{name}\" are saved; it \
                 pulls them on its next poll."
            ),
        })))
    }

    fn remove_member(
        &self,
        realm: &str,
        held: &Cluster,
        at: usize,
        body: &Json,
    ) -> Asked<Acted> {
        let name = &held.name;
        let member = held.members[at].clone();
        let pep = member.pep.clone();
        let wants_copy = flag_of(body.get("keep")) != Some(false)
            && js::text(body.get("keep")) != "empty";
        let kept = wants_copy && self.registry.read(realm, &pep)?.is_some();
        let mut generated = Vec::new();
        if kept {
            let done = match self.copy_of(realm, held, &member)? {
                Ok(copy) => self.keep_copy(realm, held, &member, copy)?,
                Err(refused) => Err(refused),
            };
            generated = match done {
                Ok(generated) => generated,
                Err(refused) => {
                    return no(
                        refused.code,
                        format!(
                            "\"{pep}\" could not keep a copy: {}",
                            refused.why
                        ),
                    )
                }
            };
        }
        let mut next = held.clone();
        next.members.remove(at);
        if !self.clusters.write(realm, &next)? {
            return unwritten();
        }
        self.audit(
            realm,
            "xacml.pep.cluster.member.remove",
            format!(
                "Removed \"{pep}\" from remote PEP cluster \"{name}\"; {}",
                if kept {
                    "it kept a copy of the configuration."
                } else {
                    "it holds no configuration."
                }
            ),
        );
        self.tell(realm, name, &[member], "a member left");
        let left = if kept {
            "It keeps a copy of the configuration as its own, and goes on \
             enforcing it."
        } else {
            "It holds no configuration: its proxy answers 404 from its next \
             pull."
        };
        Ok(Ok(json!({
            "ok": true, "cluster": name, "pep": pep, "kept": kept,
            "policies": { "generated": generated, "removed": [],
                          "unreferenced": [] },
            "what": format!(
                "\"{pep}\" is no longer a member of cluster \"{name}\". {left}"
            ),
        })))
    }

    fn create(&self, realm: &str, name: &str, body: &Json) -> Asked<Acted> {
        if !name_ok(name) {
            return no(
                codes::STS_XACML_0270,
                "A cluster's name (`cluster`) is 1 to 64 letters, digits, \
                 dots, dashes or underscores.",
            );
        }
        if self.clusters.read(realm, name)?.is_some() {
            return no(
                codes::STS_XACML_0270,
                format!(
                    "A remote PEP cluster called \"{name}\" already exists \
                     in this realm."
                ),
            );
        }
        let description: String = js::text(body.get("description"))
            .chars()
            .take(DESCRIPTION_MAX)
            .collect();
        let mut cluster = Cluster {
            name: name.to_string(),
            description,
            ..Cluster::default()
        };
        let from = js::text(body.get("from"));
        let mut generated = Vec::new();
        let mut unreferenced = Vec::new();
        let mut first = None;
        if !from.is_empty() {
            let Some(row) = self.registry.read(realm, &from)? else {
                return no(
                    codes::STS_XACML_0038,
                    format!(
                        "No Policy Enforcement Point is registered as \
                         \"{from}\"; a cluster is created from a registered \
                         PEP, or empty."
                    ),
                );
            };
            if let Some(other) = self.clusters.cluster_of(realm, &from)? {
                return Ok(Err(already_in(&from, &other.name, ".")));
            }
            match self.taken_from(realm, &row, &mut cluster)? {
                Ok((written, left)) => {
                    generated = written;
                    unreferenced = left;
                }
                Err(rejected) => return Ok(Err(rejected)),
            }
            first = Some(row);
        }
        if !self.clusters.write(realm, &cluster)? {
            return no(
                codes::STS_XACML_0279,
                "The directory refused the cluster.",
            );
        }
        if let Some(row) = &first {
            self.clear_own(realm, row)?;
        }
        let (audited, told) = if first.is_none() {
            (
                ", empty.".to_string(),
                ", with no member and no configuration.".to_string(),
            )
        } else {
            let left = if unreferenced.is_empty() {
                String::new()
            } else {
                format!(
                    " No route references {} any more; it is left in the \
                     repository.",
                    unreferenced.join(", ")
                )
            };
            (
                format!(
                    " from remote PEP \"{from}\"; generated {}.",
                    or_none(&generated)
                ),
                format!(
                    " from \"{from}\", its first member, which now pulls \
                     the cluster's configuration.{left}"
                ),
            )
        };
        self.audit(
            realm,
            "xacml.pep.cluster.create",
            format!("Created remote PEP cluster \"{name}\"{audited}"),
        );
        self.tell(realm, name, &cluster.members, "it was created");
        Ok(Ok(json!({
            "ok": true, "cluster": name,
            "from": first.map(|row| row.name),
            "policies": { "generated": generated, "removed": [],
                          "unreferenced": unreferenced },
            "what": format!("Cluster \"{name}\" is created{told}"),
        })))
    }

    // The configuration of a point made its new cluster's: what was
    // generated for the cluster, and what no route refers to any more.
    #[allow(clippy::type_complexity)]
    fn taken_from(
        &self,
        realm: &str,
        row: &PepRow,
        cluster: &mut Cluster,
    ) -> Asked<Result<(Vec<String>, Vec<String>), Rejected>> {
        let permits = self.permits(realm);
        let from = &row.name;
        let mut member = Member {
            pep: from.clone(),
            ..Member::default()
        };
        let (mut generated, mut unreferenced) = (Vec::new(), Vec::new());
        let mine = match proxy::stored(&row.proxy, from, permits) {
            Ok(mine) => mine,
            Err(refused) => {
                return Ok(Err(Rejected::new(
                    refused.code,
                    format!(
                        "\"{from}\"'s own proxy configuration does not \
                         validate ({}); correct it first.",
                        refused.why
                    ),
                )))
            }
        };
        if let Some(mine) = mine {
            let owner = clusters::owner_of(&cluster.name);
            let ours = match proxy::validate(&mine, &owner, permits) {
                Ok(ours) => ours,
                Err(refused) => return Ok(Err(refused.into())),
            };
            generated = match self.write_policies_as(realm, &owner, &ours)? {
                Ok(written) => written,
                Err(refused) => return Ok(Err(refused.into())),
            };
            let now = self.store.snapshot(realm)?;
            unreferenced = proxy::routes(&mine)
                .iter()
                .filter_map(|route| {
                    let id = js::text(route.get("id"));
                    route_policies::generated_for(&now, from, &id)
                })
                .map(|row| row.name.clone())
                .collect();
            member.public_base_url = js::text(ours.get("publicBaseUrl"));
            cluster.proxy = ours.to_string();
        }
        let shared = settings::stored(&row.settings, permits).ok().flatten();
        if let Some(mut shared) = shared {
            if let Some(Json::String(url)) = shared.remove("notifyUrl") {
                member.notify_url = url;
            }
            if !shared.is_empty() {
                cluster.settings = Json::Object(shared).to_string();
            }
        }
        if let Ok(held) = listeners::stored(&row.listeners, permits) {
            if !held.listeners.is_empty() {
                cluster.listeners = json!(held.listeners).to_string();
            }
        }
        cluster.members = vec![member];
        Ok(Ok((generated, unreferenced)))
    }
}
