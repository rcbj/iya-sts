// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DELEGATION VIEWS (`admin-core/admin_views.ts`): the register of
//! delegated issuance (rule 3l), its pictures, the permissions between
//! applications, and who may act for whom. They are one family because one
//! register, one naming of the parties and one drawing are behind them all.
//!
//! | Operation | Node |
//! |---|---|
//! | `getDelegation` | `delegationPageModel()` |
//! | `getDelegationMap` | `delegationMapModel()` |
//! | `getDelegationChain` | `delegationChainModel()` |
//! | `getDelegationApplication` and its console twin | `delegationApplicationModel()` |
//! | `getDelegationUser` and its console twin | `delegationUserModel()` |
//! | `getDelegationPolicy` | `delegationPolicyView()` |
//! | `getDelegationSettings` | `delegationSettingsModel()` |
//! | `getDelegationAllowed` | `delegationAllowedModel()` |
//! | `getDelegationCluster` | `delegationClusterModel()` |
//!
//! They read and write nothing. The three acts on who may act for a person
//! are [`delegates`].

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_oauth::delegation_acts::{table, DelegationActs};
use sts_oauth::delegation_policy::DelegationPolicy;
use sts_registers::app_permissions::AppPermissions;

use crate::admin_api::user_rows::UserRows;
use crate::admin_api::views::IdentityRegister;
use crate::family::{Family, Shared};
use crate::family_kerberos::KerberosFamily;

mod choosers;
pub(crate) mod delegates;
mod drawing;
mod lineage;
mod looks;
mod permissions;
mod policy;
mod register;
mod user;

use self::choosers::{list_view, query_one, Catalogue};
use self::looks::Looking;
pub use self::policy::Kdc;
use self::register::{text, Acts, Names, Realm};

/// `DELEGATION_PER_PAGE`.
const PER_PAGE: i64 = 10;

/// The family.
pub struct Delegation {
    shared: Arc<Shared>,
    kerberos: Arc<KerberosFamily>,
    identities: IdentityRegister,
    permissions: AppPermissions,
    acts: Arc<DelegationActs>,
    policy: Arc<DelegationPolicy>,
}

impl Delegation {
    /// The family, over the register the token endpoint writes. An `Err`
    /// stops the start: a page of a register nobody writes would say that
    /// nothing was ever delegated.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(
        shared: Arc<Shared>,
        kerberos: Arc<KerberosFamily>,
    ) -> Result<Arc<dyn Family>, String> {
        let deps = &shared.deps;
        let tokens = &deps.oauth.tokens;
        let (Some(acts), Some(policy)) =
            (tokens.acts.clone(), tokens.delegation.clone())
        else {
            return Err("the token endpoint has no delegation register or \
                        no delegation policy"
                .into());
        };
        let identities = IdentityRegister::over(
            deps.identities.clone(),
            deps.persistence.clone(),
            tokens.register.clone(),
            shared.registers.dir.clone(),
        );
        let apps = shared.registers.apps.clone();
        Ok(Arc::new(Delegation {
            permissions: AppPermissions::new(apps),
            identities,
            kerberos,
            acts,
            policy,
            shared,
        }))
    }

    fn realm(&self, base: &str) -> Realm {
        let id = realm::current_id();
        let registry = &self.shared.deps.registry;
        let name = registry.get(&id).map(|r| r.name.clone());
        Realm {
            name: name.unwrap_or_else(|| id.clone()),
            is_default: id == realm::DEFAULT_ID,
            issuer: crate::saml::issuer_of(&self.shared.deps.settings, base),
            id,
        }
    }
}

impl Family for Delegation {
    fn name(&self) -> &'static str {
        "delegation"
    }

    fn admin(&self, asked: &Asked<'_>) -> Option<Answered> {
        let delegates = delegates::Delegates::of(&self.shared);
        if let Some(done) = delegates.administer(asked) {
            return Some(done);
        }
        let rows = UserRows {
            register: &self.identities,
            settings: &self.shared.deps.settings,
            artifacts: &self.shared.deps.artifacts,
        };
        let everybody = rows.all();
        let known: BTreeSet<String> = everybody
            .iter()
            .map(|row| text(row, "key").to_string())
            .collect();
        let apps = &self.shared.registers.apps;
        let kerberos_realm = policy::Kdc::realm(&*self.kerberos);
        let page = Page {
            me: self,
            q: asked.query,
            links: query_one(asked.query, "format") != "svg",
            names: Names::new(apps, &*self.acts.identity_key, kerberos_realm),
            realm: self.realm(asked.base),
            acts: Acts::read(&self.acts, &self.shared.deps.persistence),
            looking: Looking {
                door: &self.shared.door,
                apps,
                known,
            },
            rows,
        };
        let body = match asked.operation_id {
            "getDelegation" => page.acts_page(),
            "getDelegationMap" => page.map(),
            "getDelegationChain" => page.chain(),
            "getDelegationApplication" | "getConsoleDelegationApplication" => {
                page.application()
            }
            "getDelegationUser" | "getConsoleDelegationUser" => page.user(),
            "getCredentialLineage" => page.lineage(),
            "getDelegationPolicy" => page.policy_view().json,
            "getDelegationSettings" => page.settings(asked),
            "getDelegationAllowed" => page.allowed(),
            "getDelegationCluster" => page.cluster(),
            _ => return None,
        };
        Some(Answered::ok(body))
    }
}

/// One list of a page: the rows shown, and its paging.
struct Shown {
    rows: Vec<Json>,
    paging: Paging,
}

impl Shown {
    fn json(&self) -> Json {
        json!({ "shown": self.rows, "paging": self.paging.to_json() })
    }
}

/// `delegationView()`: the acts the query asks for.
struct View {
    json: Map<String, Json>,
    /// How many match, of all the realm's.
    matched: usize,
    paging: Paging,
    summary: Json,
    chains: Vec<Json>,
    graph: Json,
    policy: Json,
    applications: Vec<Json>,
}

/// `delegationPolicyView()`.
struct PolicyView {
    register: Json,
    pairs: Shown,
    intermediaries: Shown,
    people: Shown,
    json: Json,
}

/// `permissionsView()`.
struct Permissions {
    register: Json,
    graph: Json,
    clusters: Json,
}

/// One request's reading of the registers.
struct Page<'a> {
    me: &'a Delegation,
    q: &'a Query,
    /// Whether a box is a link, and the answer has what only the page
    /// reads; not for the drawing asked for alone.
    links: bool,
    names: Names<'a>,
    realm: Realm,
    acts: Acts,
    looking: Looking<'a>,
    rows: UserRows<'a>,
}

fn put(model: &mut Map<String, Json>, members: Json) {
    if let Json::Object(members) = members {
        model.extend(members);
    }
}

fn rows_of<'a>(of: &'a Json, key: &str) -> &'a [Json] {
    of[key].as_array().map_or(&[], Vec::as_slice)
}

/// A filter's text, `null` where it is empty.
fn or_null(value: &str) -> Json {
    match value.is_empty() {
        true => Json::Null,
        false => json!(value),
    }
}

/// `clusterSummary(group)`.
fn summary_of(group: &Json) -> Json {
    json!({ "key": group["key"], "members": group["members"],
            "counts": group["counts"] })
}

/// Whether an act is one the text filter finds.
fn says(act: &Json, needle: &str) -> bool {
    let parts = ["initial", "intermediary", "target"];
    let names = parts.iter().flat_map(|part| {
        ["key", "presented", "application"].map(|name| text(&act[*part], name))
    });
    let words = ["authorizedBy", "reason", "note"].map(|name| text(act, name));
    let hay: Vec<&str> = names.chain(words).collect();
    hay.join(" ").to_lowercase().contains(needle)
}

impl Page<'_> {
    fn asked(&self, key: &str) -> String {
        query_one(self.q, key)
    }

    fn paged(
        &self,
        rows: &[Json],
        name: &str,
        noun: &str,
        default_per: Option<i64>,
    ) -> Shown {
        let options = Options {
            name,
            noun,
            default_per,
            max_per: None,
        };
        let paging = Paging::of(self.q, rows.len(), options);
        Shown {
            rows: paging.slice(rows),
            paging,
        }
    }

    fn tens(&self, rows: &[Json], name: &str, noun: &str) -> Shown {
        self.paged(rows, name, noun, Some(PER_PAGE))
    }

    fn graph(&self, acts: &[Json], configured: &[Json]) -> Json {
        register::graph(&self.names, &self.realm, acts, configured)
    }

    /// The members every picture's answer has.
    fn picture(&self, graph: &Json, looks: Json, label: &str) -> Json {
        let verifies = self.me.shared.deps.mode.verifies_credentials();
        let options = drawing::Options {
            label,
            links: self.links,
            verifies_credentials: verifies,
        };
        let drawn = drawing::draw(graph, &looks, &options);
        json!({
            "drawing": { "width": drawn.width, "height": drawn.height,
                         "failed": null, "verifiesCredentials": verifies },
            "looks": looks, "label": label, "svg": drawn.svg,
        })
    }

    /// What the page adds to a picture: who and what its names are, and
    /// the key.
    fn drawn_page(&self, model: &mut Map<String, Json>, key: &str) {
        if !key.is_empty() {
            model.insert("mapKey".into(), table("mapKey")[key].clone());
        }
        let whole = Json::Object(std::mem::take(model));
        let facts = self.looking.facts(&[&whole]);
        if let Json::Object(whole) = whole {
            *model = whole;
        }
        model.insert("facts".into(), facts);
    }

    fn view(&self) -> View {
        let [kind, mode, outcome, protocol, wanted] =
            ["type", "mode", "outcome", "protocol", "q"].map(|k| self.asked(k));
        let needle = wanted.to_lowercase();
        let is = |row: &Json, key: &str, value: &str| {
            value.is_empty() || row[key] == value
        };
        let filtered: Vec<Json> = self
            .acts
            .rows
            .iter()
            .filter(|row| {
                is(row, "type", &kind)
                    && is(row, "mode", &mode)
                    && is(row, "outcome", &outcome)
                    && is(row, "protocol", &protocol)
                    && (needle.is_empty() || says(row, &needle))
            })
            .cloned()
            .collect();
        let Shown {
            rows: shown,
            paging,
        } = self.tens(&filtered, "", "acts");
        let summary = self.acts.summary(&self.me.acts);
        let chains = register::chain_list(&filtered);
        // What is ALLOWED is drawn beside what happened, unless the filter
        // is one that only an act can answer.
        let mut configured = Vec::new();
        if outcome.is_empty() && kind.is_empty() && wanted.is_empty() {
            let allowed = policy::exchange(&self.me.policy);
            for pair in rows_of(&allowed, "pairs") {
                let to = match text(pair, "targetApplication") {
                    "" => text(pair, "target"),
                    known => known,
                };
                configured.push(json!({
                    "from": pair["intermediary"], "to": to,
                    "attribute": pair["attribute"],
                    "mechanism": pair["mechanism"], "setOn": pair["setOn"],
                }));
            }
        }
        let graph = self.graph(&filtered, &configured);
        let applications = register::application_list(&self.names, &filtered);
        let registered = self.me.shared.registers.apps.list();
        let policy = policy::kerberos(&*self.me.kerberos, &registered);
        let mut json = Map::new();
        for member in [
            "held",
            "heldHere",
            "processes",
            "recorded",
            "dropped",
            "maxRecords",
            "oldestSeq",
            "newestSeq",
            "byType",
            "byMode",
            "byOutcome",
            "byProtocol",
        ] {
            json.insert(member.into(), summary[member].clone());
        }
        put(
            &mut json,
            json!({
                "matched": filtered.len(), "shown": shown.len(),
                "filter": { "type": or_null(&kind), "mode": or_null(&mode),
                            "outcome": or_null(&outcome),
                            "protocol": or_null(&protocol),
                            "q": or_null(&wanted) },
                "page": paging.page, "pages": paging.pages,
                "perPage": paging.per_page, "firstRow": paging.first_row,
                "lastRow": paging.last_row,
                "types": table("types"), "modes": table("modes"),
                "outcomes": table("outcomes"), "roles": table("roles"),
                "acts": shown, "chains": chains,
                "applications": applications, "graph": graph,
                "policy": policy,
            }),
        );
        View {
            json,
            matched: filtered.len(),
            paging,
            summary,
            chains,
            graph,
            policy,
            applications,
        }
    }

    fn application_chooser(&self, listed: &[Json]) -> Json {
        let listed = Catalogue::Applications(listed);
        listed.chooser(self.q, &list_view(self.q))
    }

    fn catalogue(&self) -> Vec<Json> {
        let parties = register::identity_list(&self.names, &self.acts.rows);
        user::catalogue(&self.rows, &parties)
    }

    fn user_chooser(&self, people: &[Json]) -> Json {
        Catalogue::People(people).chooser(self.q, &list_view(self.q))
    }

    /// `delegationMapModel()`.
    fn map(&self) -> Json {
        let view = self.view();
        let looks = self.looking.at(&view.graph);
        let label = "Delegation relationships in this service, as a diagram";
        let picture = self.picture(&view.graph, looks, label);
        let mut model = view.graph.as_object().cloned().unwrap_or_default();
        put(
            &mut model,
            json!({ "filter": view.json["filter"], "matched": view.matched,
                    "held": view.summary["held"], "summary": view.summary }),
        );
        put(&mut model, picture);
        if self.links {
            put(
                &mut model,
                json!({
                    "all": self.acts.rows.len(), "types": table("types"),
                    "modes": table("modes"), "outcomes": table("outcomes"),
                    "applicationChooser":
                        self.application_chooser(&view.applications),
                    "userChooser": self.user_chooser(&self.catalogue()),
                    "directoryLoaded": true,
                }),
            );
            self.drawn_page(&mut model, "plain");
        }
        Json::Object(model)
    }

    /// `delegationChainModel()`.
    fn chain(&self) -> Json {
        let wanted = self.asked("chain");
        let acts = register::acts_of_chain(&self.acts.rows, &wanted);
        let chain = register::chain_list(&acts).into_iter().next();
        let graph = self.graph(&acts, &[]);
        let label = match &chain {
            Some(one) => format!(
                "One delegation relationship: {}",
                text(one, "typeLabel")
            ),
            None => "A delegation relationship that is no longer held".into(),
        };
        let looks = self.looking.at(&graph);
        let picture = self.picture(&graph, looks, &label);
        let summary = self.acts.summary(&self.me.acts);
        let mut model = Map::new();
        put(
            &mut model,
            json!({ "found": chain.is_some(), "chain": chain,
                    "chainKey": wanted, "acts": acts, "graph": graph,
                    "held": summary["held"],
                    "maxRecords": summary["maxRecords"] }),
        );
        put(&mut model, picture);
        if self.links {
            self.drawn_page(&mut model, "plain");
        }
        Json::Object(model)
    }

    /// `delegationApplicationModel()`.
    fn application(&self) -> Json {
        let asked = self.asked("application").trim().to_string();
        let key = self.names.application_key(&asked);
        let catalogue =
            register::application_list(&self.names, &self.acts.rows);
        let entry = catalogue.iter().find(|one| one["key"] == key.as_str());
        let acts = match entry {
            Some(_) => register::acts_for_application(
                &self.names,
                &self.acts.rows,
                &key,
            ),
            None => Vec::new(),
        };
        let graph = self.graph(&acts, &[]);
        let label = match entry {
            Some(one) => format!(
                "Everything delegated through or to {}",
                text(one, "identifier")
            ),
            None => "Applications with delegated access".into(),
        };
        let looks = self.looking.at(&graph);
        let picture = self.picture(&graph, looks, &label);
        let roles: Map<String, Json> = acts
            .iter()
            .map(|row| {
                let played =
                    register::application_roles_in(&self.names, row, &key);
                (row["seq"].to_string(), json!(played))
            })
            .collect();
        let spellings = entry.map_or(&[][..], |one| rows_of(one, "spellings"));
        let registered = spellings
            .iter()
            .filter_map(Json::as_str)
            .find_map(|name| self.looking.apps.get(name));
        let name =
            registered
                .as_ref()
                .map_or("", |app| match text(app, "name") {
                    "" => text(app, "dnLabel"),
                    name => name,
                });
        let summary = self.acts.summary(&self.me.acts);
        let mut model = Map::new();
        put(
            &mut model,
            json!({
                "application": entry, "asked": or_null(&asked), "key": key,
                "registered": registered.is_some(), "registeredName": name,
                "acts": acts, "graph": graph, "rolesBySeq": roles,
                "applications": catalogue, "held": summary["held"],
                "maxRecords": summary["maxRecords"], "roles": table("roles"),
            }),
        );
        put(&mut model, picture);
        if self.links {
            let chooser = self.application_chooser(&catalogue);
            model.insert("chooser".into(), chooser);
            self.drawn_page(&mut model, "plain");
        }
        Json::Object(model)
    }

    /// `delegationUserModel()`.
    fn user(&self) -> Json {
        let asked = self.asked("user").trim().to_string();
        let key = (self.me.acts.identity_key)(&asked);
        let parties = register::identity_list(&self.names, &self.acts.rows);
        let people = user::catalogue(&self.rows, &parties);
        let of = user::Asking {
            names: &self.names,
            apps: self.looking.apps,
            rows: &self.rows,
            realm: &self.realm,
            acts: &self.acts.rows,
            identities: &parties,
        };
        let found = match key.is_empty() {
            true => None,
            false => user::activity(&of, &key),
        };
        let graph = match &found {
            Some(one) => one.graph.clone(),
            None => self.graph(&[], &[]),
        };
        let mut looks = self.looking.at(&graph);
        for node in rows_of(&graph, "nodes") {
            if node["kind"] != "sts" {
                user::also(node, &mut looks[text(node, "id")]);
            }
        }
        let label = match &found {
            Some(one) => format!(
                "Everything issued in the name of {}",
                text(&one.entry, "key")
            ),
            None => "People and the credentials issued in their name".into(),
        };
        let picture = self.picture(&graph, looks, &label);
        let mut model = Map::new();
        put(
            &mut model,
            json!({ "asked": or_null(&asked), "key": key, "graph": graph,
                    "users": people, "usersComplete": true }),
        );
        put(
            &mut model,
            match found {
                Some(one) => json!({
                    "user": one.entry, "credentials": one.credentials,
                    "flows": one.flows, "onDelegationLines": one.on_lines,
                    "acts": one.acts, "counts": one.counts,
                }),
                None => json!({
                    "user": null, "credentials": [], "flows": [],
                    "onDelegationLines": 0, "acts": [], "counts": null,
                }),
            },
        );
        put(&mut model, picture);
        if self.links {
            model.insert("chooser".into(), self.user_chooser(&people));
            self.drawn_page(&mut model, "issuance");
        }
        Json::Object(model)
    }

    /// `credentialLineageModel()`.
    fn lineage(&self) -> Json {
        let wanted = self.asked("id").trim().to_string();
        let found = (!wanted.is_empty()).then(|| {
            lineage::Asking {
                names: &self.names,
                apps: self.looking.apps,
                rows: &self.rows,
                realm: &self.realm,
                acts: &self.acts.rows,
            }
            .lineage(&wanted)
        });
        let graph = match &found {
            Some(one) => one.graph.clone(),
            None => self.graph(&[], &[]),
        };
        let mut looks = self.looking.at(&graph);
        let mut label =
            "One credential, and every generation behind it".to_string();
        if let Some(one) = &found {
            let kind = |none: &str| match text(&one.credential, "kind") {
                "" => none.to_string(),
                kind => kind.to_string(),
            };
            let what = kind("this credential");
            label = format!("How {what} {wanted} came to exist");
            if looks[&one.holder].is_object() {
                let title = text(&looks[&one.holder], "title");
                looks[&one.holder]["title"] = json!(format!(
                    "{title}\nTHIS IS WHERE THE CREDENTIAL THIS PAGE IS ABOUT \
                     ENDED UP: {} {wanted}.",
                    kind("a credential")
                ));
            }
        }
        let picture = self.picture(&graph, looks, &label);
        let mut model = Map::new();
        put(
            &mut model,
            match found {
                Some(one) => one.model,
                None => json!({
                    "identifier": null, "held": null, "credential": null,
                    "counts": null, "generations": [], "origins": [],
                    "issuances": [], "walls": [], "truncated": false,
                    "acts": [], "subjectKey": "",
                }),
            },
        );
        put(
            &mut model,
            json!({ "graph": graph,
                    "maxGenerations": lineage::MAX_GENERATIONS }),
        );
        put(&mut model, picture);
        if self.links {
            self.drawn_page(&mut model, "");
        }
        Json::Object(model)
    }

    /// `permissionsView()`.
    fn permissions(&self) -> Permissions {
        let register = self.me.permissions.register();
        Permissions {
            graph: permissions::graph(rows_of(&register, "grants")),
            clusters: permissions::clusters(&register),
            register,
        }
    }

    /// `permissionsListStateOf()`, and the `allowed` block over it.
    fn lists(&self, of: &Permissions) -> (Json, Json) {
        let [permission, grant] =
            ["permq", "grantq"].map(|k| self.asked(k).trim().to_string());
        let found = |list: &str, names: &[&str], wanted: &str| -> Vec<Json> {
            let all = rows_of(&of.register, list).iter();
            let is = |row: &&Json| {
                choosers::matches(names.iter().map(|n| text(row, n)), wanted)
            };
            all.filter(is).cloned().collect()
        };
        let permissions = self.tens(
            &found("permissions", &["resourceName", "resource"], &permission),
            "permissions",
            "permissions",
        );
        let grants = self.tens(
            &found(
                "grants",
                &["clientName", "client", "resourceName", "resource"],
                &grant,
            ),
            "grants",
            "grants",
        );
        let allowed = json!({
            "resources": of.register["resources"],
            "permissions": of.register["permissions"],
            "grants": of.register["grants"],
            "counts": of.register["counts"],
            "filter": { "permissions": or_null(&permission),
                        "grants": or_null(&grant) },
            "paging": { "permissions": permissions.paging.to_json(),
                        "grants": grants.paging.to_json() },
        });
        let state = json!({
            "permWanted": permission, "grantWanted": grant,
            "permPage": permissions.json(), "grantPage": grants.json(),
        });
        (state, allowed)
    }

    fn every_application(&self) -> Vec<Json> {
        let apps = self.me.shared.registers.apps.list();
        apps.iter()
            .map(|row| {
                json!({ "identifier": row["identifier"],
                        "name": text(row, "name") })
            })
            .collect()
    }

    /// `delegationSettingsModel()`.
    fn settings(&self, asked: &Asked<'_>) -> Json {
        let permissions = self.permissions();
        let (state, allowed) = self.lists(&permissions);
        let settings = asked
            .setup
            .map(|s| s.page_settings("/admin/delegation-settings"));
        json!({ "allowed": allowed, "settings": settings,
                "register": permissions.register, "listState": state,
                "allApplications": self.every_application() })
    }

    /// `delegationAllowedModel()`.
    fn allowed(&self) -> Json {
        let Permissions {
            register,
            graph,
            clusters,
        } = self.permissions();
        let label = "Delegated permissions between applications, as a diagram";
        let looks = self.looking.at(&graph);
        let picture = self.picture(&graph, looks, label);
        let groups = self.paged(
            rows_of(&clusters, "clusters"),
            "groups",
            "groups",
            None,
        );
        let summaries: Vec<Json> = groups.rows.iter().map(summary_of).collect();
        let mut model = Map::new();
        put(
            &mut model,
            json!({ "graph": graph, "counts": register["counts"],
                    "grants": register["grants"], "groups": summaries,
                    "groupCounts": clusters["counts"],
                    "groupsPaging": groups.paging.to_json() }),
        );
        put(&mut model, picture);
        if self.links {
            put(
                &mut model,
                json!({ "register": register, "clusters": clusters,
                        "shownGroups": groups.rows }),
            );
            self.drawn_page(&mut model, "");
            let apps = model["facts"]["apps"].clone();
            model.insert("apps".into(), apps);
        }
        Json::Object(model)
    }

    /// `permissionGroupsView()`.
    fn groups(&self, of: &Permissions, group: Option<&Json>) -> Json {
        let asked = self.asked("application").trim().to_string();
        let counts = &of.clusters["counts"];
        if asked.is_empty() {
            let all = rows_of(&of.clusters, "clusters");
            let page = self.paged(all, "groups", "groups", None);
            let groups: Vec<Json> = page.rows.iter().map(summary_of).collect();
            return json!({ "application": null, "groups": groups,
                           "counts": counts,
                           "paging": page.paging.to_json() });
        }
        let list = |key: &str| group.map_or(&[][..], |g| rows_of(g, key));
        let grants = self.paged(list("grants"), "groupGrants", "grants", None);
        let permissions = self.paged(
            list("permissions"),
            "groupPermissions",
            "permissions",
            None,
        );
        json!({
            "application": asked, "group": group.map(summary_of),
            "grants": grants.rows, "grantsPaging": grants.paging.to_json(),
            "permissions": permissions.rows,
            "permissionsPaging": permissions.paging.to_json(),
            "graph": permissions::graph(list("grants")), "counts": counts,
        })
    }

    /// `delegationClusterModel()`.
    fn cluster(&self) -> Json {
        let asked = self.asked("application").trim().to_string();
        let of = self.permissions();
        let group = match asked.is_empty() {
            true => None,
            false => permissions::cluster_for(&of.clusters, &asked),
        };
        let list = |key: &str| group.map_or(&[][..], |g| rows_of(g, key));
        let graph = permissions::graph(list("grants"));
        let label = match group {
            Some(one) => format!(
                "Delegated permissions across the {} application(s) joined \
                 to {asked}",
                one["counts"]["applications"]
            ),
            None => "Applications joined by delegated permissions".into(),
        };
        let looks = self.looking.at(&graph);
        let picture = self.picture(&graph, looks, &label);
        let mut model = Map::new();
        put(&mut model, self.groups(&of, group));
        put(&mut model, json!({ "asked": asked, "graph": graph }));
        put(&mut model, picture);
        if self.links {
            let paged = |rows: &[Json], name: &str, noun: &str| {
                self.paged(rows, name, noun, None).json()
            };
            let pages = match group {
                Some(_) => json!({
                    "grantPage":
                        paged(list("grants"), "groupGrants", "grants"),
                    "permissionPage": paged(
                        list("permissions"), "groupPermissions",
                        "permissions"),
                }),
                None => json!({
                    "groupPage": paged(rows_of(&of.clusters, "clusters"),
                                       "groups", "groups"),
                }),
            };
            put(
                &mut model,
                json!({ "cluster": group, "register": of.register,
                        "clusters": of.clusters }),
            );
            put(&mut model, pages);
            self.drawn_page(&mut model, "");
            let apps = model["facts"]["apps"].clone();
            model.insert("apps".into(), apps);
        }
        Json::Object(model)
    }

    fn policy_view(&self) -> PolicyView {
        let mut register = policy::exchange(&self.me.policy);
        let people = self.me.shared.door.read(policy::people);
        register["people"] = json!(people.unwrap_or_default());
        let pairs =
            self.tens(rows_of(&register, "pairs"), "policyPairs", "pairs");
        let intermediaries = self.tens(
            rows_of(&register, "intermediaries"),
            "intermediaries",
            "intermediaries",
        );
        let people =
            self.tens(rows_of(&register, "people"), "people", "people");
        let json = json!({
            "enforced": register["enforced"],
            "attributes": register["attributes"],
            "protectedGroups": register["protectedGroups"],
            "pairs": pairs.rows, "pairsPaging": pairs.paging.to_json(),
            "intermediaries": intermediaries.rows,
            "intermediariesPaging": intermediaries.paging.to_json(),
            "people": people.rows, "peoplePaging": people.paging.to_json(),
        });
        PolicyView {
            register,
            pairs,
            intermediaries,
            people,
            json,
        }
    }

    /// `delegationPageModel()`.
    fn acts_page(&self) -> Json {
        let view = self.view();
        let permissions = self.permissions();
        let (state, mut allowed) = self.lists(&permissions);
        allowed["graph"] = permissions.graph;
        let policy = self.policy_view();
        let tens =
            |rows: &[Json], name: &str, noun: &str| self.tens(rows, name, noun);
        let chains = tens(&view.chains, "chains", "chains");
        let mechanisms = rows_of_table("types");
        let acts = view.json["acts"].clone();
        let mut model = view.json;
        put(
            &mut model,
            json!({
                "allowed": allowed, "delegationPolicy": policy.json,
                "all": self.acts.rows.len(), "paging": view.paging.to_json(),
                "delegationPerPage": PER_PAGE, "chainPage": chains.json(),
                "pairPage": tens(
                    rows_of(&view.policy, "pairs"), "pairs", "pairs").json(),
                "flagPage": tens(rows_of(&view.policy, "accounts"), "flags",
                                 "accounts").json(),
                "mechanismPage":
                    tens(mechanisms, "mechanisms", "mechanisms").json(),
                "applicationChooser":
                    self.application_chooser(&view.applications),
                "userChooser": self.user_chooser(&self.catalogue()),
                "permissionsView": {
                    "register": permissions.register, "listState": state,
                    "allApplications": self.every_application() },
                "exchangePolicyView": {
                    "register": policy.register,
                    "pairs": policy.pairs.json(),
                    "intermediaries": policy.intermediaries.json(),
                    "people": policy.people.json() },
            }),
        );
        let facts = self.looking.facts(&[&acts, &json!(chains.rows)]);
        model.insert("facts".into(), facts);
        Json::Object(model)
    }
}

fn rows_of_table(name: &str) -> &'static [Json] {
    table(name).as_array().map_or(&[], Vec::as_slice)
}
