// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! EVERYTHING DONE IN ONE PERSON'S NAME (`common/user_graph.ts`): the
//! tokens issued about them with the grant each came by, their sign-ins,
//! and the delegation acts naming them, as one picture.
//!
//! The delegation half is `register::graph()`'s. What it has drawn already
//! — a token an exchange produced — is not drawn a second time here.
//!
//! NOT DRAWN: the artifacts (assertions, tickets, SVIDs) of an ordinary
//! grant, whose register this runtime does not have yet.

use std::collections::HashSet;

use indexmap::IndexMap;
use serde_json::{json, Map, Value as Json};
use sts_oauth::delegation_acts::table;
use sts_registers::app_permissions::permissions_of;
use sts_registers::applications::ApplicationRegistry;

use super::register::{
    self as acts, bump, number, once, seen_at, text, Names, Realm,
};
use crate::admin_api::user_rows::UserRows;

/// The identifiers a line names of one kind of credential.
const MAX_IDENTIFIERS: usize = 6;

/// `flowRow(id)`: the grant a token was issued by, as the console names it.
// A hot path (each token of a person): no span.
pub(super) fn flow_row(id: &str) -> Json {
    if id.is_empty() {
        return table("flowNotStated").clone();
    }
    let mut known = table("flows").as_array().into_iter().flatten();
    known
        .find(|row| row["flow"] == id)
        .cloned()
        .unwrap_or_else(|| {
            tracing::warn!(
                "delegation: \"{id}\" is no grant the console knows"
            );
            json!({ "flow": id, "protocol": "", "label": id, "oidc": "",
                    "spec": "", "browser": false, "unknown": true })
        })
}

/// `credentialsFor()`: what a person holds as rows, and how many of their
/// tokens a delegation line shows already.
fn credentials(
    tokens: &[Json],
    others: &[Json],
    drawn: &HashSet<String>,
) -> (Vec<Json>, usize) {
    let mut skipped = 0;
    let mut out = Vec::new();
    for one in tokens {
        if drawn.contains(text(one, "jti")) {
            skipped += 1;
            continue;
        }
        let flow = flow_row(text(one, "grant"));
        let scope = text(one, "scope");
        let mut detail = Vec::new();
        if !scope.is_empty() {
            detail.push(format!("scope: {scope}"));
        }
        if !text(one, "jkt").is_empty() {
            detail.push("DPoP-bound".to_string());
        }
        let yes = |key: &str| one[key] == true;
        out.push(json!({
            "at": number(one, "issuedAt"), "family": "token",
            "kind": text(one, "kind"), "identifier": text(one, "jti"),
            "flow": flow["flow"], "flowLabel": flow["label"],
            "flowProtocol": flow["protocol"], "flowSpec": flow["spec"],
            "flowOidc": flow["oidc"],
            "flowStated": !text(one, "grant").is_empty(),
            "holder": text(one, "client_id"),
            "audience": text(one, "audience"), "scope": scope,
            "issuer": text(one, "iss"), "state": one["state"],
            "sessionId": text(one, "sessionId"),
            "revocable": yes("revocable"),
            "revoked": yes("revoked") || one["state"] == "revoked",
            "detail": detail.join(", "),
            "expiresAtMs": number(one, "exp") * 1000,
        }));
    }
    out.extend(others.iter().map(artifact));
    // Newest first, whatever their kinds.
    out.sort_by_key(|one| std::cmp::Reverse(number(one, "at")));
    (out, skipped)
}

/// `artifactFlowRow(kind)`: the mechanism the specification of what is no
/// token names, for it has no grant.
// A hot path (each credential of a page): no span.
pub(super) fn mechanism_of(kind: &str) -> Json {
    let all = table("artifactFlows").as_array().into_iter().flatten();
    let known = all
        .into_iter()
        .find(|row| kind.starts_with(text(row, "match")))
        .cloned();
    known.unwrap_or_else(|| {
        let label = if kind.is_empty() { "An artifact" } else { kind };
        json!({ "protocol": "", "label": label, "spec": "" })
    })
}

/// An assertion or a ticket as a row of the same list. It is addressed to
/// whom it was made for, so it has no audience beside its holder.
fn artifact(one: &Json) -> Json {
    let kind = text(one, "kind");
    let (flow, ticket) = (mechanism_of(kind), kind.starts_with("Kerberos"));
    let family = if ticket { "ticket" } else { "assertion" };
    let mut detail = Vec::new();
    if !text(one, "etype").is_empty() {
        detail.push(format!("enc-type: {}", text(one, "etype")));
    }
    if one["signed"] == false {
        detail.push("UNSIGNED".to_string());
    }
    json!({
        "at": number(one, "issuedAt"), "family": family, "kind": kind,
        "identifier": text(one, "id"),
        "flow": "", "flowLabel": flow["label"],
        "flowProtocol": flow["protocol"], "flowSpec": flow["spec"],
        "flowOidc": "", "flowStated": false,
        "holder": text(one, if ticket { "service" } else { "audience" }),
        "audience": "", "scope": "", "issuer": "", "state": one["state"],
        "sessionId": "", "revocable": false, "revoked": false,
        "detail": detail.join(", "),
        "expiresAtMs": number(one, "expiresAt"),
    })
}

/// `rowFromStats()`: an identity the register knows, as the chooser and the
/// page read it.
fn listed(row: &Json) -> Json {
    let each = |list: &str, member: &str| -> Vec<Json> {
        let all = row[list].as_array().into_iter().flatten();
        all.map(|one| one[member].clone()).collect()
    };
    let forms = each("forms", "form");
    json!({
        "key": row["key"], "name": row["name"],
        "presented": forms.first().unwrap_or(&row["key"]),
        "authenticated": row["authenticated"], "isClient": row["isClient"],
        "authentications": row["authentications"],
        "protocols": each("protocols", "protocol"),
        "tokens": row["tokens"], "artifacts": row["artifacts"],
        "lastAt": row["lastActivityAt"], "delegated": false,
        "acts": 0, "issued": 0, "refused": 0, "chains": 0,
        "roles": { "initial": 0, "intermediary": 0, "target": 0 },
        "forms": forms,
    })
}

/// `userList()`: every identity either register knows, the latest active
/// first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn catalogue(rows: &UserRows<'_>, identities: &[Json]) -> Vec<Json> {
    let mut by_key: IndexMap<String, Json> = IndexMap::new();
    for row in rows.all() {
        by_key.insert(text(&row, "key").to_string(), listed(&row));
    }
    fold(&mut by_key, identities.iter());
    let mut out: Vec<Json> = by_key.into_values().collect();
    out.sort_by(acts::by_activity);
    out
}

/// `userEntry(key)`: that list's row of one identity.
fn entry(row: Option<&Json>, identities: &[Json], key: &str) -> Option<Json> {
    let mut one = IndexMap::new();
    if let Some(row) = row {
        one.insert(key.to_string(), listed(row));
    }
    fold(&mut one, identities.iter().filter(|e| e["key"] == key));
    one.shift_remove(key)
}

// `foldDelegation()`.
fn fold<'a>(
    by_key: &mut IndexMap<String, Json>,
    identities: impl Iterator<Item = &'a Json>,
) {
    for of in identities {
        let key = text(of, "key");
        let row = by_key.entry(key.to_string()).or_insert_with(|| {
            json!({
                "key": key, "name": key, "presented": of["presented"],
                "forms": of["spellings"], "authenticated": false,
                "isClient": false, "authentications": 0, "protocols": [],
                "tokens": { "issued": 0, "valid": 0, "expired": 0,
                            "revoked": 0, "other": 0 },
                "artifacts": 0, "lastAt": 0,
            })
        });
        row["delegated"] = json!(true);
        for member in ["acts", "issued", "refused", "chains", "roles"] {
            row[member] = of[member].clone();
        }
        for name in of["protocols"].as_array().into_iter().flatten() {
            once(&mut row["protocols"], name.as_str().unwrap_or(""));
        }
        if number(of, "lastAt") > number(row, "lastAt") {
            row["lastAt"] = of["lastAt"].clone();
        }
    }
}

/// A party a token is addressed to (`audienceParties()`).
pub(super) struct Addressed {
    pub identifier: String,
    pub audience: String,
    pub registered: bool,
}

/// `audienceParties()`: whom an audience names, but this service itself.
// A hot path (each credential of a page): no span.
pub(super) fn addressed(
    apps: &ApplicationRegistry,
    audience: &str,
    issuer: &str,
) -> Vec<Addressed> {
    let mut seen = HashSet::new();
    audience
        .split_whitespace()
        .filter(|one| seen.insert(*one))
        .filter_map(|one| {
            let found =
                apps.for_audience(one).or_else(|| apps.for_client_id(one));
            if found.is_none() && same_origin(one, issuer) {
                return None;
            }
            Some(Addressed {
                identifier: match &found {
                    Some(app) => text(app, "identifier").to_string(),
                    None => one.to_string(),
                },
                audience: one.to_string(),
                registered: found.is_some(),
            })
        })
        .collect()
}

/// `permissionsAddressedTo()`: which of a token's scopes are permissions the
/// resource defines.
// A hot path (each credential of a page): no span.
pub(super) fn permissions(
    apps: &ApplicationRegistry,
    scope: &str,
    audience: &str,
) -> Vec<String> {
    let resource = apps
        .for_audience(audience)
        .or_else(|| apps.for_client_id(audience))
        .or_else(|| apps.for_permission_base(audience));
    let defined: HashSet<String> = resource
        .iter()
        .flat_map(permissions_of)
        .map(|one| text(&one, "name").to_string())
        .collect();
    scope
        .split_whitespace()
        .filter(|one| defined.contains(*one))
        .map(String::from)
        .collect()
}

/// The picture while the grants are added to it.
struct Drawing<'a> {
    names: &'a Names<'a>,
    apps: &'a ApplicationRegistry,
    person: &'a str,
    nodes: IndexMap<String, Json>,
    edges: IndexMap<String, Json>,
}

/// The members of a box the grants count, where it has none yet.
fn counted(mut node: Json) -> Json {
    if let Some(node) = node.as_object_mut() {
        for (member, none) in [
            ("credentials", json!(0)),
            ("flows", json!([])),
            ("authentications", json!(0)),
            ("isSubject", json!(false)),
            ("isClient", json!(false)),
            ("kinds", json!([])),
        ] {
            node.entry(member).or_insert(none);
        }
    }
    node
}

/// `own` with the members of `of` over it.
// A hot path (each line of a picture): no span.
pub(super) fn joined(mut own: Json, of: Json) -> Json {
    if let (Some(own), Json::Object(of)) = (own.as_object_mut(), of) {
        own.extend(of);
    }
    own
}

impl Drawing<'_> {
    /// `nodeFor()`: a box, by its id.
    fn node(&mut self, id: &str, role: &str) -> &mut Json {
        let node = self.nodes.entry(id.to_string()).or_insert_with(|| {
            counted(json!({
                "id": id, "kind": "party", "key": "", "presented": "",
                "application": "", "aliases": [], "what": "",
                "roles": { "initial": 0, "intermediary": 0, "target": 0 },
                "protocols": [], "acts": 0, "issued": 0, "refused": 0,
                "firstAt": 0, "lastAt": 0, "selfTarget": false,
                "chiefRole": "",
            }))
        });
        if text(node, "chiefRole").is_empty() {
            node["chiefRole"] = json!(role);
        }
        node
    }

    /// The box of an application a token names.
    fn application(&mut self, id: &str, name: &str) -> &mut Json {
        let node = self.node(id, "target");
        if text(node, "application").is_empty() {
            node["application"] = json!(name);
        }
        node
    }

    /// `edgeFor()`: a line, by its id.
    fn edge(&mut self, id: String, own: Json) -> &mut Json {
        self.edges.entry(id.clone()).or_insert_with(|| {
            let edge = json!({
                "id": id, "acts": 0, "issued": 0, "refused": 0,
                "credentials": 0, "firstAt": 0, "lastAt": 0,
                "authorizedBy": "", "reason": "", "consumed": [],
                "produced": [], "skipped": [], "chainKey": "",
                "protocols": [], "protocol": "", "type": "",
                "typeLabel": "", "mode": "", "spec": "", "policed": false,
                "subject": "", "actor": "",
            });
            joined(edge, own)
        })
    }

    /// How the person signed in: one line to this service.
    fn signed_in(&mut self, row: &Json) {
        use sts_registers::js::locale_compare as compare;
        let mut ways = Vec::new();
        let (mut all, mut latest) = (0, Vec::new());
        for family in row["protocols"].as_array().into_iter().flatten() {
            all += number(family, "count");
            latest.push((text(family, "protocol"), number(family, "lastAt")));
            for one in family["methods"].as_array().into_iter().flatten() {
                ways.push(json!({
                    "protocol": family["protocol"],
                    "method": one["method"], "count": one["count"],
                    "at": number(family, "firstAt"),
                    "lastAt": number(family, "lastAt"),
                }));
            }
        }
        if latest.is_empty() {
            return;
        }
        ways.sort_by(|a, b| {
            (number(a, "at").cmp(&number(b, "at")))
                .then(number(a, "lastAt").cmp(&number(b, "lastAt")))
                .then_with(|| compare(text(a, "protocol"), text(b, "protocol")))
                .then(number(b, "count").cmp(&number(a, "count")))
                .then_with(|| compare(text(a, "method"), text(b, "method")))
        });
        let said: Vec<String> = ways
            .iter()
            .map(|one| {
                format!(
                    "{} — {} ×{}",
                    text(one, "protocol"),
                    text(one, "method"),
                    number(one, "count")
                )
            })
            .collect();
        let person = self.person;
        let edge = self.edge(
            "signed-in".to_string(),
            json!({
                "from": person, "to": acts::STS, "fromRole": "subject",
                "toRole": "issuer", "relation": "signed-in",
                "typeLabel": said.join("; "), "authentications": ways,
                "subject": person, "actor": person,
            }),
        );
        for member in ["acts", "issued"] {
            edge[member] = json!(number(edge, member) + all);
        }
        for (protocol, at) in &latest {
            seen_at(edge, *at);
            once(&mut edge["protocols"], protocol);
        }
        let node = self.node(person, "initial");
        node["authentications"] = json!(all);
        for (protocol, _) in latest {
            once(&mut node["protocols"], protocol);
        }
    }

    /// One token: its line to who holds it, or from this service where that
    /// is the person; the lines to whom it is addressed; and this service's
    /// to who asked.
    fn credential(&mut self, one: &Json) {
        let person = self.person;
        let at = number(one, "at");
        let over = text(one, "flowProtocol");
        let flow = [text(one, "flow"), text(one, "flowLabel"), "(unstated)"]
            .into_iter()
            .find(|name| !name.is_empty())
            .unwrap_or_default();
        let holder = match text(one, "holder") {
            "" => String::new(),
            name => self.names.key_of(name),
        };
        let held = !holder.is_empty() && holder != person;
        if held {
            let node = self.application(&holder, text(one, "holder"));
            seen_at(node, at);
            if !over.is_empty() {
                once(&mut node["protocols"], over);
            }
        }
        let boxes = [person, holder.as_str()];
        for id in boxes.into_iter().take(1 + usize::from(held)) {
            let role = if id == person { "initial" } else { "target" };
            let node = self.node(id, role);
            bump(node, "credentials");
            once(&mut node["kinds"], text(one, "kind"));
            once(&mut node["flows"], flow);
        }
        let grant = |of: Json| {
            let own = json!({
                "type": one["flow"], "typeLabel": one["flowLabel"],
                "protocol": over, "spec": one["flowSpec"],
                "subject": person,
            });
            joined(own, of)
        };
        let mut lines = Vec::new();
        let from = if held { holder.as_str() } else { person };
        if held {
            lines.push((
                format!("grant | {flow} | {person} > {holder}"),
                grant(json!({
                    "from": person, "to": holder, "fromRole": "subject",
                    "toRole": "holder", "relation": "issued-for",
                    "actor": holder,
                })),
            ));
        }
        let mut reached = Vec::new();
        let parties =
            addressed(self.apps, text(one, "audience"), text(one, "issuer"));
        for to in parties {
            let id = self.names.key_of(&to.identifier);
            if id.is_empty() || id == from || id == person {
                continue;
            }
            let node = self.application(&id, &to.identifier);
            seen_at(node, at);
            if !over.is_empty() {
                once(&mut node["protocols"], over);
            }
            let line = format!("addressed | {flow} | {from} > {id}");
            reached.push((line.clone(), to.audience.clone()));
            lines.push((
                line,
                grant(json!({
                    "from": from, "to": id, "fromRole": "holder",
                    "toRole": "target", "relation": "reaches",
                    "actor": from, "audience": to.audience,
                    "audienceRegistered": to.registered,
                    "permissions": [], "scopes": [],
                })),
            ));
        }
        lines.push(match held {
            true => (
                format!(" sts > {holder}"),
                json!({
                    "from": acts::STS, "to": holder, "fromRole": "issuer",
                    "toRole": "asker", "relation": "issued",
                    "actor": holder,
                }),
            ),
            false => (
                format!("grant | {flow} |  sts > {person}"),
                grant(json!({
                    "from": acts::STS, "to": person, "fromRole": "issuer",
                    "toRole": "holder", "relation": "issued-for",
                    "actor": person,
                })),
            ),
        });
        for (id, own) in lines {
            let edge = self.edge(id, own);
            bump(edge, "credentials");
            seen_at(edge, at);
            produced(edge, one);
            if !over.is_empty() {
                once(&mut edge["protocols"], over);
            }
        }
        let scope = text(one, "scope");
        for (id, audience) in reached {
            let permissions = permissions(self.apps, scope, &audience);
            let Some(edge) = self.edges.get_mut(&id) else {
                continue;
            };
            // A delegation's own line to there has neither.
            for member in ["permissions", "scopes"] {
                if !edge[member].is_array() {
                    edge[member] = json!([]);
                }
            }
            for name in &permissions {
                once(&mut edge["permissions"], name);
            }
            for name in scope.split_whitespace() {
                once(&mut edge["scopes"], name);
            }
        }
        if let Some(sts) = self.nodes.get_mut(acts::STS) {
            bump(sts, "credentials");
        }
    }
}

/// `foldOnto()`: a credential among those a line shows.
// A hot path (each credential of a line): no span.
pub(super) fn produced(edge: &mut Json, credential: &Json) {
    let Some(all) = edge["produced"].as_array_mut() else {
        return;
    };
    let kind = &credential["kind"];
    let at = match all.iter().position(|one| one["kind"] == *kind) {
        Some(at) => at,
        None => {
            all.push(json!({ "kind": kind, "count": 0, "identifiers": [],
                             "moreIdentifiers": 0, "notes": [] }));
            all.len() - 1
        }
    };
    let held = &mut all[at];
    bump(held, "count");
    let id = text(credential, "identifier");
    let named = held["identifiers"].as_array().map_or(0, Vec::len);
    let known = held["identifiers"]
        .as_array()
        .is_some_and(|l| l.iter().any(|v| v == id));
    if id.is_empty() || known {
        return;
    }
    if named < MAX_IDENTIFIERS {
        once(&mut held["identifiers"], id);
    } else {
        bump(held, "moreIdentifiers");
    }
}

fn same_origin(one: &str, other: &str) -> bool {
    let origin = |of: &str| {
        let url = url::Url::parse(of).ok()?;
        url.origin().is_tuple().then(|| url.origin())
    };
    origin(one).is_some_and(|a| origin(other) == Some(a))
}

/// What a box of a person's picture says beside its look: whose page it
/// is, that it is a client, and what was issued.
#[tracing::instrument(level = "debug", skip_all)]
pub fn also(node: &Json, look: &mut Json) {
    if !look.is_object() {
        return;
    }
    let is = |key: &str| node[key] == json!(true);
    let listed = |key: &str| {
        let all = node[key].as_array().into_iter().flatten();
        all.filter_map(Json::as_str).collect::<Vec<_>>().join(", ")
    };
    if is("isClient") && look["dashed"] == json!(true) {
        look["shape"] = json!("application");
        look["sublabel"] = json!("a client, not a person");
    }
    let mut extra = Vec::new();
    if is("isSubject") {
        extra.push("THIS IS THE PERSON THIS PAGE IS ABOUT.".to_string());
    }
    if is("isClient") {
        extra.push(
            "It is a CLIENT rather than a person: something authenticated \
             under this name and said the client is the identity, which the \
             client_credentials grant is the usual way of doing."
                .to_string(),
        );
    }
    let issued = acts::number(node, "credentials");
    if issued != 0 {
        let to = if is("isSubject") {
            "naming them"
        } else {
            "to it"
        };
        let kinds = match listed("kinds") {
            all if all.is_empty() => all,
            all => format!(": {all}"),
        };
        extra.push(format!("{issued} credential(s) issued {to}{kinds}."));
    }
    let flows = listed("flows");
    if !flows.is_empty() {
        extra.push(format!("By: {flows}."));
    }
    let here = acts::number(node, "authentications");
    if here != 0 {
        extra.push(format!("{here} authentication(s) here."));
    }
    if !extra.is_empty() {
        let title = text(look, "title");
        look["title"] = json!(format!("{title}\n{}", extra.join("\n")));
    }
}

/// A list's rows by their id, in its order.
// A hot path (both lists of a picture): no span.
pub(super) fn by_id(list: &mut Json) -> IndexMap<String, Json> {
    let all = list.as_array_mut().map(std::mem::take);
    all.unwrap_or_default()
        .into_iter()
        .map(|one| (text(&one, "id").to_string(), one))
        .collect()
}

/// Everything done in one person's name.
pub struct Activity {
    pub entry: Json,
    pub graph: Json,
    pub acts: Vec<Json>,
    pub credentials: Vec<Json>,
    /// Those of their tokens a delegation line shows.
    pub on_lines: usize,
    pub flows: Vec<Json>,
    pub counts: Json,
}

/// What [`activity`] is worked out from.
pub struct Asking<'a> {
    pub names: &'a Names<'a>,
    pub apps: &'a ApplicationRegistry,
    pub rows: &'a UserRows<'a>,
    pub realm: &'a Realm,
    /// The register's acts, and who they name.
    pub acts: &'a [Json],
    pub identities: &'a [Json],
}

/// `activityFor(key)`; `None` where neither register names them.
#[tracing::instrument(level = "debug", skip(of))]
pub fn activity(of: &Asking<'_>, key: &str) -> Option<Activity> {
    let row = of.rows.one(key);
    let entry = entry(row.as_ref(), of.identities, key)?;
    let theirs = acts::acts_for_identity(of.names, of.acts, key);
    let mut graph = acts::graph(of.names, of.realm, &theirs, &[]);
    let nodes = by_id(&mut graph["nodes"]);
    let mut edges = by_id(&mut graph["edges"]);
    for edge in edges.values_mut().filter_map(Json::as_object_mut) {
        edge.entry("credentials").or_insert(json!(0));
        edge.entry("protocols").or_insert(json!([]));
    }
    let drawn: HashSet<String> = graph["tokens"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|one| text(one, "identifier").to_string())
        .filter(|id| !id.is_empty())
        .collect();
    let mut drawing = Drawing {
        names: of.names,
        apps: of.apps,
        person: key,
        nodes: nodes.into_iter().map(|(k, n)| (k, counted(n))).collect(),
        edges,
    };
    let is_client = row.as_ref().is_some_and(|r| r["isClient"] == true);
    let person = drawing.node(key, "initial");
    person["isSubject"] = json!(true);
    person["isClient"] = json!(is_client);
    for (member, value) in [
        ("key", json!(key)),
        ("presented", entry["presented"].clone()),
    ] {
        if text(person, member).is_empty() {
            person[member] = value;
        }
    }
    let mut held = (Vec::new(), 0);
    if let Some(row) = &row {
        drawing.signed_in(row);
        held = credentials(
            &of.rows.tokens_of(key),
            &of.rows.artifacts_of(key),
            &drawn,
        );
        held.0.iter().for_each(|one| drawing.credential(one));
    }
    let (credentials, on_lines) = held;
    let used: HashSet<&str> =
        credentials.iter().map(|one| text(one, "flow")).collect();
    let flows = table("flows").as_array().into_iter().flatten();
    let flows: Vec<Json> = flows
        .filter(|row| used.contains(text(row, "flow")))
        .cloned()
        .collect();
    let others = drawing.nodes.values();
    let others = others
        .filter(|n| n["kind"] == "party" && n["id"] != key)
        .count();
    let counts = json!({
        "credentials": credentials.len(), "acts": theirs.len(),
        "chains": graph["chains"],
        "authentications": entry["authentications"],
        "applications": others,
    });
    let every = |all: IndexMap<String, Json>| -> Json {
        all.into_values().collect::<Vec<_>>().into()
    };
    let more: Map<String, Json> = [
        ("nodes", every(drawing.nodes)),
        ("edges", every(drawing.edges)),
        ("credentials", json!(credentials)),
        ("credentialsOnDelegationLines", json!(on_lines)),
        ("subject", json!(key)),
    ]
    .into_iter()
    .map(|(member, value)| (member.to_string(), value))
    .collect();
    Some(Activity {
        graph: joined(graph, Json::Object(more)),
        entry,
        acts: theirs,
        credentials,
        on_lines,
        flows,
        counts,
    })
}
