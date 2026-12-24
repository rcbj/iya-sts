// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT PEOPLE READ AND WHAT ADMINISTRATORS DO: `GET /spiffe`
//! (`spiffe_server.ts`'s `description()`) and `/admin-api/spiffe`, whose
//! views are `admin-core/admin_views.ts`'s `spiffe*Json()` and whose acts
//! `admin-core/admin_actions.ts`'s `spiffe*Action()`.
//!
//! **AN ACT IS ONE UNIT OF WORK AND RUNS WHOLE ON A CRYPTO THREAD**
//! (`sts-mgmt-api`'s `computes()`), one act at a time. It takes the
//! registry's turn there, which whoever holds it gives back without needing
//! such a thread.

use std::sync::Arc;

use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::unit::Ended;
use sts_directory::model::DirectoryModel;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::request::Query;
use sts_mgmt_api::setup::Answered;
use sts_spiffe::attest::join_token::TokenAsk;
use sts_spiffe::authority::bundle::BundleAsk;
use sts_spiffe::brokers::{self, Broker};
use sts_spiffe::form::Form;
use sts_spiffe::registry::{Refused, Registration, Selector};
use sts_spiffe::surface::{self, Authentication, Counts, Facts, Listeners};

use crate::admin_families::finish;
use crate::family::{prefers_json, HeldCertificate};

use super::caller::Surface;
use super::listeners::Binding;
use super::ports::ambient;
use super::{document, pretty, Spiffe};

/// `spiffeJson()`'s own list of the settings that shape the page.
const SETTINGS: [&str; 33] = [
    "spiffe.enabled",
    "spiffe.trustDomain",
    "spiffe.x509KeyType",
    "spiffe.jwtKeyType",
    "spiffe.caTtl",
    "spiffe.svidTtl",
    "spiffe.jwtSvidTtl",
    "spiffe.refreshHint",
    "spiffe.svidSubject",
    "spiffe.autoCreateEntries",
    "spiffe.requireSecurityHeader",
    "spiffe.trustLocalSocket",
    "spiffe.adminIds",
    "spiffe.clockSkew",
    "spiffe.attestWorkloads",
    "spiffe.acceptAssertedSelectors",
    "spiffe.maxEntries",
    "spiffe.maxAgents",
    "spiffe.maxFederatedBundles",
    "spiffe.bundlePath",
    "spiffe.workloadSocketEnabled",
    "spiffe.workloadSocket",
    "spiffe.workloadPort",
    "spiffe.serverPort",
    "spiffe.serverSocketEnabled",
    "spiffe.serverSocket",
    "spiffe.grpcHost",
    "spiffe.workloadAttestors",
    "spiffe.workloadProcRoot",
    "spiffe.brokerPort",
    "spiffe.brokers",
    "spiffe.dockerSigstoreEnabled",
    "spiffe.dockerUseRootlessPodman",
];

const ACTIONS: [&str; 3] = ["rotate", "federation-set", "federation-remove"];
const ENTRY_ACTIONS: [&str; 3] = ["create", "update", "delete"];
const BROKER_ACTIONS: [&str; 2] = ["set", "remove"];
const AGENT_ACTIONS: [&str; 4] = ["ban", "unban", "delete", "join-token"];

/// Why an act did nothing.
enum Not {
    /// The caller's mistake: its code is recorded, its sentences are sent.
    Refused(ErrorCode, Vec<String>),
    /// The service's.
    Failed(String),
}

impl From<String> for Not {
    fn from(why: String) -> Not {
        Not::Failed(why)
    }
}

type Done = Result<Json, Not>;

fn no<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, Not> {
    Err(Not::Refused(code, vec![why.into()]))
}

/// `refusedBy(code, result)`: the registry's own code where it gave one.
fn by(code: ErrorCode) -> impl Fn(Refused) -> Not {
    move |refused| Not::Refused(refused.code.unwrap_or(code), refused.errors)
}

/// `spiffeUnknownAction(action, known)`.
fn unknown(action: &str, known: &[&str]) -> Done {
    no(
        codes::STS_ADMIN_0500,
        format!(
            "Unknown action \"{action}\". The actions here are: {}.",
            known.join(", ")
        ),
    )
}

/// `entryObject()`: a record with its attributes spelt as the directory
/// publishes them, and its DN among them.
fn drawn(mut row: Json) -> Json {
    let model = DirectoryModel::get();
    let mut held: Vec<(String, Json)> = match row["attributes"].take() {
        Json::Object(held) => held.into_iter().collect(),
        _ => Vec::new(),
    };
    held.sort_by(|a, b| a.0.cmp(&b.0));
    held.push(("entrydn".into(), json!([row["dn"]])));
    row["attributes"] = held
        .into_iter()
        .map(|(name, values)| (model.canonical_name(&name), values))
        .collect::<Map<String, Json>>()
        .into();
    row
}

fn by_surface(all: &[Binding]) -> Listeners {
    let of = |surface: Surface| -> Vec<Json> {
        all.iter()
            .filter(|b| b.surface == surface)
            .map(Binding::to_json)
            .collect()
    };
    Listeners {
        workload: of(Surface::Workload),
        server: of(Surface::Server),
        broker: of(Surface::Broker),
    }
}

/// `String(req.query[name] || '').trim()`.
fn asked_for(query: &Query, name: &str) -> String {
    let sent = query.get(name).and_then(Json::as_str);
    sent.unwrap_or("").trim().to_string()
}

fn texts(selectors: &[Selector]) -> Vec<String> {
    selectors.iter().map(Selector::text).collect()
}

/// `req.query.q` found in what a row says of itself.
fn found(q: &str, says: &[&str], selectors: &[Selector]) -> bool {
    let all = format!("{} {}", says.join(" "), texts(selectors).join(" "));
    all.to_lowercase().contains(q)
}

fn with_texts(mut row: Json, selectors: &[Selector]) -> Json {
    row["selectorTexts"] = json!(texts(selectors));
    row
}

/// Some members of each row.
fn only(rows: &Json, members: &[&str]) -> Json {
    let pick = |row: &Json| -> Json {
        let one = |name: &&str| ((*name).to_string(), row[*name].clone());
        Json::Object(members.iter().map(one).collect())
    };
    rows.as_array().into_iter().flatten().map(pick).collect()
}

impl Spiffe {
    fn answered(&self, done: Done) -> Answered {
        let (status, body, code) = match done {
            Ok(body) => (200, body, None),
            Err(Not::Refused(code, errors)) => {
                (400, json!({ "ok": false, "errors": errors }), Some(code))
            }
            Err(Not::Failed(why)) => {
                let code = codes::STS_API_0022;
                tracing::error!(
                    "{}The SPIFFE management API failed: {why}",
                    tag(code)
                );
                let said = if self.mode.hides_failure_detail() {
                    "The request could not be completed.".to_string()
                } else {
                    why
                };
                (500, json!({ "ok": false, "errors": [said] }), Some(code))
            }
        };
        Answered { status, body, code }
    }

    /// `spiffeAuth.state()`'s readings.
    fn authentication(&self) -> Authentication {
        let in_force = |key: &str| self.mode.value_in_force(key).as_bool();
        let ids = self.text("spiffe.adminIds");
        Authentication {
            enforced: self.mode.gates_spire_server_api(),
            trust_local_socket: self.on("spiffe.trustLocalSocket"),
            admin_ids: ids
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|id| !id.is_empty())
                .map(str::to_string)
                .collect(),
            attest_workloads: in_force("spiffe.attestWorkloads"),
            accept_asserted_selectors: in_force(
                "spiffe.acceptAssertedSelectors",
            ),
        }
    }

    /// `bindingsNow()`, by surface.
    fn listeners_now(&self) -> Listeners {
        by_surface(&self.sockets.bindings())
    }

    /// One realm's.
    fn listeners_of(&self, realm: &str) -> Listeners {
        let mut all = self.sockets.bindings();
        all.retain(|binding| binding.realm == realm);
        by_surface(&all)
    }

    /// `workloadAttestationState()`.
    fn workload_attestation_state(&self) -> Result<Json, String> {
        let posture = self.workload_tcp_posture();
        let realm = ambient();
        let listening = self.sockets.bindings().iter().any(|b| {
            b.surface == Surface::Workload
                && b.realm == realm
                && !b.socket
                && b.listening
        });
        let table = self.workload_attestors()?;
        Ok(json!({
            "tcp": {
                "port": self.number("spiffe.workloadPort"),
                "host": self.text("spiffe.grpcHost"),
                "declared":
                    self.on("spiffe.workloadTcpSourceAuthenticated"),
                "served": posture.refusal.is_none(),
                "state": posture.state,
                "why": posture.why,
                "listening": listening,
                "attested": false,
            },
            // The kernel is asked directly here; Node needs a module of its
            // own to.
            "nativeModule": true,
            "problem": "",
            "unattestedSocketServed": false,
            "attestors": table["attestors"],
            "unknownConfigured": table["unknownConfigured"],
            "connections": self.sockets.connections(),
        }))
    }

    /// `spiffeCa.state()`.
    fn authority_state(&self) -> Result<Json, String> {
        let mut state = self.authority()?.state(&ambient())?;
        // Node's name for the default realm, which has none among the
        // authorities' own rows.
        state["realm"] = json!(sts_core::realm::current_id());
        state["ready"] = json!(true);
        state["error"] = json!("");
        Ok(state)
    }

    /// The realm's authorities and what they are verified against. One that
    /// cannot be read leaves the others' certificates listed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn held_certificates(&self) -> Vec<HeldCertificate> {
        let state = match self.authority_state() {
            Ok(state) => state,
            Err(why) => {
                tracing::debug!("spiffe: no authority to list: {why}");
                return Vec::new();
            }
        };
        let row = |one: &Json, label: &str| HeldCertificate {
            pem: one["certificatePem"].as_str().unwrap_or("").to_string(),
            label: label.to_string(),
            at: "spiffe",
        };
        let all = |name: &str| state[name].as_array().cloned();
        let mut out = Vec::new();
        for one in all("x509Authorities").unwrap_or_default() {
            let retired = one["active"] != json!(true);
            out.push(row(
                &one,
                if retired {
                    "SPIFFE X.509 authority (retired)"
                } else {
                    "SPIFFE X.509 authority"
                },
            ));
        }
        for one in all("trustAnchors").unwrap_or_default() {
            out.push(row(&one, "SPIFFE trust anchor"));
        }
        out.push(row(&state["root"], "SPIFFE bundle root"));
        out
    }

    /// `description(req)`.
    fn description(&self, base: &str) -> Result<Json, String> {
        let registry = self.registry();
        let facts = Facts {
            state: self.authority_state()?,
            enabled: self.enabled(),
            bundle_path: self.bundle_path.clone(),
            https: self.on("global.https"),
            listeners: self.listeners_now(),
            header_required: self
                .mode
                .value_in_force("spiffe.requireSecurityHeader")
                .as_bool(),
            brokers: self.brokers(),
            counts: Counts {
                entries: registry.store.count_entries()?,
                agents: registry.store.count_agents()?,
                max_entries: self.number("spiffe.maxEntries"),
                max_agents: self.number("spiffe.maxAgents"),
            },
            authentication: self.authentication(),
            node_attestation: self.node_attestation()?.state(&*self.service),
            workload_attestation: self.workload_attestation_state()?,
        };
        Ok(surface::describe(base, &facts))
    }

    /// `GET /spiffe`: the description page, or the document it draws.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn serve_description(
        self: &Arc<Self>,
        request: axum::extract::Request,
    ) -> Response {
        let deps = &self.shared.deps;
        let headers = request.headers().clone();
        let base = sts_authn_api::router::base_of(
            &deps.settings,
            &headers,
            request
                .extensions()
                .get::<sts_http::cookie_wire::OverTls>()
                .is_some(),
            &deps.http.registry().current_prefix(),
        );
        let said = self.book(move |me| Ok(me.description(&base)?)).await;
        let info = match said {
            Ok(info) => info,
            Err(why) => {
                tracing::debug!("spiffe: no description: {}", why.message);
                let why = json!({
                    "error": "The description could not be read."
                });
                return sts_http::mark(
                    document(StatusCode::SERVICE_UNAVAILABLE, why.to_string()),
                    codes::STS_SPIFFE_0069,
                );
            }
        };
        let format =
            sts_oauth::js::form_decode(request.uri().query().unwrap_or(""))
                .into_iter()
                .find(|(name, value)| name == "format" && !value.is_empty());
        let accept = headers
            .get(axum::http::header::ACCEPT)
            .map_or("", |v: &HeaderValue| v.to_str().unwrap_or(""));
        let as_json = match format {
            Some((_, format)) => format == "json",
            None => prefers_json(accept),
        };
        if as_json {
            return document(StatusCode::OK, pretty(&info));
        }
        let view = json!({
            "kind": "spiffe", "document": info,
            "authority": { "ready": info["ready"], "error": info["error"] },
            "https": self.on("global.https"),
        });
        let shell = deps
            .surfaces
            .shells()
            .description(&headers, "", "/spiffe", "SPIFFE", &view);
        let options = sts_http::shell::ServeOptions {
            csp: vec![("style-src".into(), Some("'self'".into()))],
            ..Default::default()
        };
        sts_http::shell::serve(&headers, shell, &options)
    }

    /// `brokers()`.
    fn brokers(&self) -> Vec<Broker> {
        brokers::parse(&self.text("spiffe.brokers"))
    }

    // -----------------------------------------------------------------
    // The views.
    // -----------------------------------------------------------------

    /// `spiffeJson()`.
    fn domain_view(&self, asked: &Asked<'_>) -> Done {
        let state = self.authority_state()?;
        let registry = self.registry();
        let on = self.listeners_now();
        let auth = self.authentication();
        let settings: Vec<Json> = SETTINGS
            .iter()
            .map(|key| {
                json!({ "key": key, "value": self.settings.text_named(key) })
            })
            .collect();
        Ok(json!({
            "enabled": state["enabled"],
            "ready": state["ready"],
            "error": state["error"],
            "trustDomain": state["trustDomain"],
            "trustDomainId": state["trustDomainId"],
            "serverId": state["serverId"],
            "bundle": {
                "path": self.bundle_path,
                "sequence": state["sequence"],
                "refreshHint": state["refreshHint"],
            },
            "authorities": {
                "source": state["authoritySource"],
                "realm": state["realm"],
                "x509": state["x509Authorities"],
                "jwt": state["jwtAuthorities"],
                "trustAnchors": state["trustAnchors"],
                "chainSubjects": state["chainSubjects"],
                "root": state["root"],
                "maxRetained": surface::MAX_RETAINED_AUTHORITIES,
            },
            "listeners": {
                "workloadApi": on.workload,
                "serverApi": on.server,
                "brokerApi": on.broker,
            },
            "workloadAttestation": self.workload_attestation_state()?,
            "federated": state["federated"],
            "counts": {
                "entries": registry.store.count_entries()?,
                "agents": registry.store.count_agents()?,
                "maxEntries": self.number("spiffe.maxEntries"),
                "maxAgents": self.number("spiffe.maxAgents"),
                "maxFederatedBundles":
                    self.number("spiffe.maxFederatedBundles"),
            },
            "keyTypes": state["keyTypes"],
            "authentication": surface::authentication(&auth),
            "settings": settings,
            "authorityState": {
                "x509Authorities": only(&state["x509Authorities"], &[
                    "id", "active", "notAfter", "subject", "createdAt",
                    "keyType",
                ]),
                // A JWT authority has no `notAfter`, and JSON leaves out
                // what is undefined.
                "jwtAuthorities": only(&state["jwtAuthorities"], &[
                    "id", "active", "alg", "createdAt",
                ]),
                "federated": only(&state["federated"], &[
                    "trustDomain", "trustDomainId", "x509Keys", "jwtKeys",
                    "sequence", "bundleEndpointProfile", "bundleEndpointUrl",
                ]),
            },
            "serverApiAuthenticated": auth.enforced,
            "settingsForms": asked.setup.map_or(Json::Null, |setup| {
                setup.page_settings_only("/admin/cert-issuance", &["SPIFFE"])
            }),
        }))
    }

    /// `spiffeEntriesJson()`.
    fn entries_view(&self, query: &Query) -> Done {
        let q = asked_for(query, "q").to_lowercase();
        let origin = asked_for(query, "origin");
        let all = self.registry().all_entries()?;
        let kept: Vec<&Registration> = all
            .iter()
            .filter(|e| origin.is_empty() || e.origin == origin)
            .filter(|e| {
                let says = [&*e.spiffe_id, &*e.parent_id, &*e.id, &*e.hint];
                found(&q, &says, &e.selectors)
            })
            .collect();
        let page = Paging::of(query, kept.len(), Options::default());
        let mut origins: Vec<&str> =
            all.iter().map(|e| e.origin.as_str()).collect();
        origins.sort_unstable();
        origins.dedup();
        let rows: Vec<Json> = page
            .slice(&kept)
            .iter()
            .map(|e| with_texts(drawn(e.to_json()), &e.selectors))
            .collect();
        Ok(json!({
            "total": all.len(), "matched": kept.len(),
            "filter": { "q": q, "origin": origin },
            "origins": origins,
            "paging": page.to_json(),
            "max": self.number("spiffe.maxEntries"),
            "container": "ou=entries,ou=spiffe",
            "serverApiAuthenticated": self.mode.gates_spire_server_api(),
            "trustDomain": self.domain()?.0,
            "entries": rows,
        }))
    }

    /// `spiffeEntryJson(id)`.
    fn entry_view(&self, id: &str) -> Done {
        let enforced = self.mode.gates_spire_server_api();
        let Some(entry) = self.registry().entry(id)? else {
            return Ok(json!({
                "found": false, "id": id,
                "error": format!("No registration entry has the id {id}"),
                "serverApiAuthenticated": enforced,
            }));
        };
        let default = |key: &str| self.settings.text_named(key);
        Ok(json!({
            "found": true,
            "entry": with_texts(drawn(entry.to_json()), &entry.selectors),
            "editable": surface::editable(),
            "serverApiAuthenticated": enforced,
            "defaults": {
                "x509SvidTtl": default("spiffe.svidTtl"),
                "jwtSvidTtl": default("spiffe.jwtSvidTtl"),
            },
        }))
    }

    /// `spiffeBrokersJson()`: an entry that does not parse is listed with
    /// its problem.
    fn brokers_view(&self, query: &Query) -> Done {
        let q = asked_for(query, "q").to_lowercase();
        let all = self.brokers();
        let kept: Vec<&Broker> = all
            .iter()
            .filter(|b| {
                found(&q, &[&b.id, &b.types.join(" "), &b.problem], &[])
            })
            .collect();
        let page = Paging::of(query, kept.len(), Options::default());
        let rows: Vec<Json> = page
            .slice(&kept)
            .iter()
            .map(|b| {
                json!({ "id": b.id, "referenceTypes": b.types,
                        "problem": b.problem })
            })
            .collect();
        Ok(json!({
            "total": all.len(), "matched": kept.len(),
            "filter": { "q": q },
            "paging": page.to_json(),
            "trustDomain": self.domain()?.0,
            "setting": "spiffe.brokers",
            "port": self.settings.text_named("spiffe.brokerPort"),
            "referenceTypes": brokers::REFERENCE_TYPES,
            "listeners": self.listeners_now().broker,
            "brokers": rows,
        }))
    }

    /// `spiffeAgentsJson()`.
    fn agents_view(&self, query: &Query) -> Done {
        let q = asked_for(query, "q").to_lowercase();
        let all = self.registry().all_agents()?;
        let kept: Vec<_> = all
            .iter()
            .filter(|a| found(&q, &[&a.id, &a.attestation_type], &a.selectors))
            .collect();
        let page = Paging::of(query, kept.len(), Options::default());
        let rows: Vec<Json> = page
            .slice(&kept)
            .iter()
            .map(|a| drawn(a.to_json()))
            .collect();
        Ok(json!({
            "total": all.len(), "matched": kept.len(),
            "filter": { "q": q },
            "max": self.number("spiffe.maxAgents"),
            "container": "ou=agents,ou=spiffe",
            "paging": page.to_json(),
            "serverApiAuthenticated": self.mode.gates_spire_server_api(),
            "agents": rows,
        }))
    }

    /// `spiffeAgentJson(id)`.
    fn agent_view(&self, id: &str) -> Done {
        let enforced = self.mode.gates_spire_server_api();
        Ok(match self.registry().agent(id)? {
            None => json!({
                "found": false, "id": id,
                "error": format!("No agent has attested here as {id}"),
                "serverApiAuthenticated": enforced,
            }),
            Some(agent) => json!({
                "found": true,
                "agent": with_texts(drawn(agent.to_json()), &agent.selectors),
                "serverApiAuthenticated": enforced,
            }),
        })
    }

    // -----------------------------------------------------------------
    // The acts.
    // -----------------------------------------------------------------

    /// [`Spiffe::change`] for an act: the registry's turn, to the end of
    /// the request.
    fn alter<T>(&self, work: impl FnOnce() -> T) -> T {
        let turn = finish(self.directory.turn.clone().lock_owned());
        let done = {
            let _one = self.directory.alone();
            work()
        };
        sts_core::unit::hold(turn);
        done
    }

    fn audit_console(&self, target: &str, summary: String, detail: &Json) {
        self.audit.audit(&json!({
            "action": "spiffe.bundle.change", "actor": "",
            "protocol": "SPIFFE", "channel": "internal", "target": target,
            "summary": summary, "detail": detail,
        }));
    }

    /// `spiffeAction()`.
    fn domain_act(&self, action: &str, body: &Json) -> Done {
        match action {
            "rotate" => self.rotate(body),
            "federation-set" => self.set_foreign(body),
            "federation-remove" => self.remove_foreign(body),
            _ => unknown(action, &ACTIONS),
        }
    }

    /// `ca.ready()` for an act: the first authorities are nobody's to undo,
    /// so they are made in no unit of work, as in [`Spiffe::ready`].
    ///
    /// ON A BLOCKING THREAD, because an act is on a crypto thread already:
    /// one that waited for another could be the last there is. Nor through
    /// `unit::outside()`, which commits what the act has written so far and
    /// for that waits for the work on that same thread, which is the act.
    async fn made_for_all(&self, realm: &str) -> Result<(), String> {
        let authority = self.authority()?.clone();
        let runtime = tokio::runtime::Handle::current();
        let (ambient, id) = (realm::current(), realm.to_string());
        let made = self.threads.blocking.run(move || {
            let ready = async move { authority.ready(&id).await.map(|_| ()) };
            runtime.block_on(realm::run(ambient, ready))
        });
        made.await.map_err(|e| e.to_string())?
    }

    fn rotate(&self, body: &Json) -> Done {
        let which = match Form(body).text("which") {
            none if none.is_empty() => "x509".to_string(),
            which => which,
        };
        let authority = self.authority()?;
        let realm = ambient();
        let work = async {
            self.made_for_all(&realm).await?;
            let rotate = async {
                let mut done = Vec::new();
                if which == "x509" || which == "both" {
                    let made = authority.rotate_x509(&realm, false).await?;
                    done.push(format!("a new X.509 authority ({})", made.id));
                }
                if which == "jwt" || which == "both" {
                    let made = authority.rotate_jwt(&realm, false).await?;
                    done.push(format!("a new JWT authority (kid {})", made.id));
                }
                Ok::<_, String>(done)
            };
            // Nothing is signed with an authority the store does not hold.
            let name = "a rotation of the SPIFFE authorities";
            let units = &self.shared.deps.units;
            match units.run_stored(name, rotate, Result::is_ok).await {
                Ended::Committed(done) | Ended::RolledBack(done) => done,
                Ended::Refused(_, why) => Err(why.to_string()),
            }
        };
        let done = match finish(work) {
            Ok(done) => done,
            Err(why) => {
                let why = format!("The authority could not be rotated: {why}");
                return no(codes::STS_ADMIN_0577, why);
            }
        };
        if done.is_empty() {
            return no(
                codes::STS_ADMIN_0578,
                "Rotate what? `which` is x509, jwt or both.",
            );
        }
        let state = authority.state(&realm)?;
        let sequence = &state["sequence"];
        self.audit_console(
            state["trustDomainId"].as_str().unwrap_or(""),
            "An authority was rotated from the console".into(),
            &json!({ "which": which, "sequence": sequence }),
        );
        Ok(json!({ "ok": true, "message": format!(
            "Rotated: {}. The previous authority is still published in the \
             bundle, so SVIDs already issued go on verifying; the bundle \
             sequence is now {sequence}.",
            done.join(" and ")) }))
    }

    fn set_foreign(&self, body: &Json) -> Done {
        let form = Form(body);
        let name = form.text("trustDomain").to_lowercase();
        if name.is_empty() {
            return no(
                codes::STS_ADMIN_0579,
                "Which trust domain? Send `trustDomain` with its name — \
                 other.example, not spiffe://other.example.",
            );
        }
        let ask = BundleAsk {
            document: body["document"].clone(),
            endpoint_url: form.text("bundleEndpointUrl"),
            endpoint_profile: match form.text("bundleEndpointProfile") {
                none if none.is_empty() => "https_web".into(),
                named => named,
            },
            endpoint_spiffe_id: form.text("endpointSpiffeId"),
        };
        let authority = self.authority()?;
        let set = self
            .alter(|| authority.set_federated_bundle(&ambient(), &name, &ask));
        let (_, created) = set.map_err(|refused| {
            let code = refused.code.unwrap_or(codes::STS_ADMIN_0580);
            Not::Refused(code, vec![refused.reason])
        })?;
        self.audit_console(
            &name,
            format!("A federated bundle for {name} was set from the console"),
            &json!({ "created": created }),
        );
        Ok(json!({ "ok": true, "message": format!(
            "The bundle for {name} was {}. Any registration entry that \
             federates with it will now hand it to its workloads. The \
             endpoint URL is recorded and will not be fetched — see the note \
             on this page.",
            if created { "added" } else { "replaced" }) }))
    }

    fn remove_foreign(&self, body: &Json) -> Done {
        let name = Form(body).text("trustDomain").to_lowercase();
        let authority = self.authority()?;
        let removed = self
            .alter(|| authority.delete_federated_bundle(&ambient(), &name))?;
        if !removed {
            return no(
                codes::STS_ADMIN_0581,
                format!(
                    "This service holds no bundle for the trust domain {name}."
                ),
            );
        }
        self.audit_console(
            &name,
            format!(
                "A federated bundle for {name} was removed from the console"
            ),
            &json!({}),
        );
        Ok(json!({ "ok": true, "message": format!(
            "The bundle for {name} is gone. Any entry that federates with it \
             keeps the name and simply contributes no bundle, which is the \
             same state as a relationship configured before its bundle \
             arrives.") }))
    }

    /// `spiffeEntriesAction()`.
    fn entries_act(&self, action: &str, body: &Json) -> Done {
        let form = Form(body);
        let refused = by(codes::STS_ADMIN_0570);
        let domain = self.domain()?.0;
        if action == "create" {
            let record = form.registration(&domain)?;
            let made = self
                .alter(|| {
                    let registry = self.registry();
                    registry.create_entry(&record, "console", &domain, "")
                })
                .map_err(refused)?;
            return Ok(json!({
                "ok": true, "id": made.id, "entry": drawn(made.to_json()),
                "message": format!(
                    "The entry is in the registry as {}. The next \
                     FetchX509SVID will include an SVID for {} — this \
                     service hands every caller every identity, so the \
                     selectors do not narrow that.", made.id, made.spiffe_id),
            }));
        }
        if !ENTRY_ACTIONS.contains(&action) {
            return unknown(action, &ENTRY_ACTIONS);
        }
        let id = form.text("entry");
        if id.is_empty() {
            return no(
                codes::STS_ADMIN_0571,
                "Which entry? Send `entry` with its id.",
            );
        }
        if action == "delete" {
            self.alter(|| self.registry().delete_entry(&id, ""))
                .map_err(refused)?;
            return Ok(json!({
                "ok": true, "id": id,
                "message": "The entry is gone. Anything holding an SVID \
                            minted from it keeps that SVID until it expires \
                            — SPIFFE has no revocation.",
            }));
        }
        let field = form.text("field");
        let Some(change) = form.change() else {
            return no(
                codes::STS_ADMIN_0572,
                format!(
                    "\"{field}\" is not a field this page may change. The \
                     editable ones are what the entry may DO: spiffeId, \
                     parentId, selectors, dnsNames, federatesWith, \
                     x509SvidTtl, jwtSvidTtl, hint, expiresAt, admin, \
                     downstream, storeSvid. The rest is what HAPPENED, and \
                     only ldapmodify reaches it."
                ),
            );
        };
        let now = self
            .alter(|| self.registry().update_entry(&id, &change, &domain, ""))
            .map_err(refused)?;
        Ok(json!({
            "ok": true, "id": id, "entry": drawn(now.to_json()),
            "message": format!(
                "{field} is set. The entry is now at revision {}, and the \
                 change applies to the NEXT SVID issued from it — nothing \
                 caches this and nothing already issued changes.",
                now.revision_number),
        }))
    }

    /// `spiffeAgentsAction()`.
    fn agents_act(&self, action: &str, body: &Json, actor: &str) -> Done {
        if action == "join-token" {
            return self.join_token(body, actor);
        }
        if !AGENT_ACTIONS.contains(&action) {
            return unknown(action, &AGENT_ACTIONS);
        }
        let id = Form(body).text("agent");
        if id.is_empty() {
            return no(
                codes::STS_ADMIN_0573,
                "Which agent? Send `agent` with its SPIFFE ID, which is \
                 under /spire/agent/.",
            );
        }
        let refused = by(codes::STS_ADMIN_0574);
        if action == "delete" {
            self.alter(|| self.registry().delete_agent(&id, actor))
                .map_err(refused)?;
            return Ok(json!({
                "ok": true, "id": id,
                "message": "That agent is forgotten. It reappears the moment \
                            it attests again, because attestation is not \
                            checked — deleting is forgetting, not revoking. \
                            Ban it instead if that is what you meant.",
            }));
        }
        let ban = action == "ban";
        let agent = self
            .alter(|| self.registry().set_agent_banned(&id, ban, actor))
            .map_err(refused)?;
        Ok(json!({
            "ok": true, "id": id, "agent": drawn(agent.to_json()),
            "message": if ban {
                "That agent is banned: AttestAgent now refuses it with \
                 PermissionDenied. Whatever SVID it already holds keeps \
                 working until it expires."
            } else {
                "That agent may attest again."
            },
        }))
    }

    /// A join token, which the answer tells once and nothing records.
    fn join_token(&self, body: &Json, actor: &str) -> Done {
        let form = Form(body);
        let now = chrono::Utc::now().timestamp_millis();
        let Some(ttl) = form.token_ttl(now) else {
            return no(
                codes::STS_ADMIN_0858,
                "ttl must be a whole positive number of seconds within the \
                 representable range. Omit it to use spiffe.joinTokenTtl.",
            );
        };
        let ask = TokenAsk {
            ttl,
            token: String::new(),
            agent_id: form.text("agentId"),
            actor: actor.to_string(),
            channel: "api",
        };
        let domain = self.domain()?.0;
        let made = self
            .alter(|| self.join_tokens().issue(&domain, &ask))
            .map_err(|r| Not::Refused(r.code, vec![r.message]))?;
        let when = sts_pki::foreign::iso_ms(made.expires_at * 1000);
        Ok(json!({
            "ok": true, "token": made.token, "expiresAt": made.expires_at,
            "agentSpiffeId": made.agent_spiffe_id,
            "message": format!(
                "Join token {}. It is shown once and is not recorded. It \
                 expires at {when}. The agent it attests will be {}. Parent \
                 that agent's workload entries on it.",
                made.token, made.agent_spiffe_id),
        }))
    }

    /// `spiffeBrokersAction()`: the setting, in the current realm.
    fn brokers_act(&self, action: &str, body: &Json) -> Done {
        if !BROKER_ACTIONS.contains(&action) {
            return unknown(action, &BROKER_ACTIONS);
        }
        let id = Form(body).text("id");
        let mut listed = self.brokers();
        let before = listed.len();
        listed.retain(|one| one.id != id);
        let write = |listed: &[Broker]| {
            let value = json!(brokers::serialize(listed));
            let set = self.settings.set_override("spiffe.brokers", value);
            set.map_err(|r| Not::Refused(r.code, vec![r.problem]))
        };
        if action == "remove" {
            write(&listed)?;
            let message = if listed.len() < before {
                format!(
                    "{id} is no longer a broker here: its next call to the \
                     SPIFFE Broker API is refused PERMISSION_DENIED."
                )
            } else {
                format!("{id} was not listed; nothing changed.")
            };
            return Ok(json!({ "ok": true, "id": id, "message": message }));
        }
        let types = Form(body).list("referenceTypes").join(",").to_lowercase();
        let parsed = brokers::parse(&format!("{id}={types}"));
        let one = match parsed.into_iter().next() {
            Some(one) if !id.is_empty() && one.problem.is_empty() => one,
            other => {
                let problem = other.map(|b| b.problem).unwrap_or_default();
                return no(
                    codes::STS_SPIFFE_0141,
                    format!(
                        "{} cannot be a broker: {}.",
                        if id.is_empty() { "The broker" } else { &id },
                        if problem.is_empty() {
                            "send `id`, a SPIFFE ID"
                        } else {
                            &problem
                        }
                    ),
                );
            }
        };
        listed.push(one.clone());
        write(&listed)?;
        Ok(json!({
            "ok": true, "id": one.id, "referenceTypes": one.types,
            "message": format!(
                "{} may call the SPIFFE Broker API with {} references, from \
                 its next call.", one.id, one.types.join(", ")),
        }))
    }

    /// `/admin-api/spiffe`, its views and its acts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn admin_answer(&self, asked: &Asked<'_>) -> Option<Answered> {
        let named = |name: &str| asked_for(asked.query, name);
        let actor = asked.caller.map_or("", |caller| caller.name.as_str());
        let (action, body) = (asked.action, asked.body);
        // An action nobody defined has no operation; its path names the
        // resource, whose act says what there is.
        let nobody = asked.operation_id.is_empty();
        let resource = asked.path.strip_prefix("/admin-api/spiffe/");
        let resource = resource.and_then(|under| under.split_once('/'));
        let reads = action.is_empty();
        let done = match asked.operation_id {
            _ if nobody => match resource.map(|(resource, _)| resource) {
                Some("entries") => self.entries_act(action, body),
                Some("brokers") => self.brokers_act(action, body),
                Some("agents") => self.agents_act(action, body, actor),
                _ => self.domain_act(action, body),
            },
            "getSpiffe" => self.domain_view(asked),
            "getSpiffeEntries" => match named("entry") {
                all if all.is_empty() => self.entries_view(asked.query),
                id => self.entry_view(&id),
            },
            "getSpiffeBrokers" => self.brokers_view(asked.query),
            "getSpiffeAgents" => match named("agent") {
                all if all.is_empty() => self.agents_view(asked.query),
                id => self.agent_view(&id),
            },
            "rotateSpiffeAuthority"
            | "setSpiffeFederatedBundle"
            | "removeSpiffeFederatedBundle" => self.domain_act(action, body),
            "createSpiffeEntry" | "updateSpiffeEntry" | "deleteSpiffeEntry" => {
                self.entries_act(action, body)
            }
            "setSpiffeBroker" | "removeSpiffeBroker" => {
                self.brokers_act(action, body)
            }
            "banSpiffeAgent"
            | "unbanSpiffeAgent"
            | "deleteSpiffeAgent"
            | "createSpiffeJoinToken" => self.agents_act(action, body, actor),
            _ => return None,
        };
        let done = done.map(|mut body| {
            if reads {
                let here = self.listeners_of(&ambient());
                body["protocolEndpoints"] =
                    surface::protocol_endpoints(asked.base, &here);
            }
            body
        });
        Some(self.answered(done))
    }
}
