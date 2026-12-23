// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE CONSOLE IS SHOWN of the remote points and their clusters
//! (`pepsJson()`, `clustersJson()` of `xacml/xacml_admin.ts`). No client's
//! secret and no key is in either.

use std::collections::HashMap;

use serde_json::{json, Value as Json};
use sts_pdp::js;
use sts_pdp::ports::Asked;
use sts_pdp::store::Snapshot;

use super::acts::PepAdmin;
use super::certificates::USE_CASE;
use super::clusters::{self, Cluster, Clusters};
use super::registry::{some, PepRow};
use super::route_policies::{self, DefaultResource};
use super::{listeners, proxy, pull, resolve, settings};

/// `TLS_SERVER_KEY_ALGS`, the first of them the default.
pub const LISTENER_KEY_ALGS: [&str; 6] = [
    "ec-p256", "ec-p384", "ec-p521", "rsa-2048", "rsa-3072", "rsa-4096",
];

/// The routes and applications each client signs in for.
type ServedBy = HashMap<String, (Vec<String>, Vec<String>)>;

impl PepAdmin {
    // `proxyRoutes`: each route, whether it can be used and by what policy
    // it is decided.
    fn routes_view(
        &self,
        realm: &str,
        now: &Snapshot,
        withheld: &[String],
        owner: &str,
        document: &Json,
        served: &mut ServedBy,
    ) -> Asked<Vec<Json>> {
        let registers = self.registry.registers.as_ref();
        let mut out = Vec::new();
        for route in proxy::routes(document) {
            let found = resolve::route(registers, realm, route, document)?;
            let id = js::text(route.get("id"));
            let application = js::text(route.get("application"));
            let client = found.as_ref().ok().and_then(|r| r.client_id.clone());
            if let Some(client) = client {
                let (routes, applications) = served.entry(client).or_default();
                routes.push(id.clone());
                if !applications.contains(&application) {
                    applications.push(application.clone());
                }
            }
            let policy = route_policies::state_of(now, withheld, owner, route);
            let choice = &route["authorization"];
            out.push(json!({
                "route": id, "application": application,
                "usable": found.is_ok(),
                "why": found.err().map(|refused| refused.why),
                "authorization": choice["kind"], "policy": choice["policy"],
                "policyProblem": policy["problem"],
            }));
        }
        Ok(out)
    }

    fn certificate(
        &self,
        realm: &str,
        slot: &str,
        members: &[&str],
    ) -> Asked<Json> {
        let authority = &self.certificates.authority;
        let held = authority.listener_certificate(realm, slot)?;
        Ok(held.map_or(Json::Null, |held| {
            let member = |key: &&str| {
                let value = match *key {
                    "issuedAt" => json!(js::integer(held.get("createdAt"))
                        .map_or_else(String::new, |at| super::iso(at as i64))),
                    key => held[key].clone(),
                };
                (key.to_string(), value)
            };
            Json::Object(members.iter().map(member).collect())
        }))
    }

    fn row_view(
        &self,
        realm: &str,
        now: &Snapshot,
        withheld: &[String],
        clusters: &[Cluster],
        raw: PepRow,
    ) -> Asked<Json> {
        let permits = self.permits(realm);
        let of = clusters
            .iter()
            .find(|one| one.members.iter().any(|m| m.pep == raw.name));
        let row = Clusters::effective_in(of, raw);
        let name = row.name.as_str();
        let owner = row
            .cluster
            .as_ref()
            .map_or_else(|| name.to_string(), |of| clusters::owner_of(of));
        let mut view = Json::Object(row.view());
        let member =
            of.and_then(|of| of.members.iter().find(|m| m.pep == name));
        if let Some(member) = member {
            let mut member = member.view();
            if let Some(member) = member.as_object_mut() {
                member.remove("pep");
            }
            view["clusterMember"] = member;
        }
        let binding = &self.certificates.binding;
        view["identityAccount"] = if row.identity.is_empty() {
            Json::Null
        } else {
            binding.accounts.identity_of(realm, &row.identity)?
        };
        view["application"] = json!(binding.of(realm, name)?);
        let held = settings::stored(&row.settings, permits);
        view["settingsProblem"] =
            json!(held.as_ref().err().map(|refused| refused.why.clone()));
        view["settings"] = json!(held.ok().flatten());
        let token = row.settings_in_use.get("token");
        view["settingsCurrent"] = json!(token.is_some_and(|token| {
            *token == pull::settings(Some(&row), name, permits).0
        }));
        let mut served = ServedBy::new();
        let document = proxy::stored(&row.proxy, &owner, permits);
        let base = document
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map(|doc| js::text(doc.get("publicBaseUrl")))
            .unwrap_or_default();
        view["proxyResourceBase"] =
            route_policies::default_resource(&row, &base, "/").view();
        view["proxyProblem"] = Json::Null;
        view["proxyRoutes"] = json!([]);
        view["proxy"] = Json::Null;
        match document {
            Ok(None) => {}
            Ok(Some(document)) => {
                view["proxyRoutes"] = json!(self.routes_view(
                    realm,
                    now,
                    withheld,
                    &owner,
                    &document,
                    &mut served
                )?);
                view["proxy"] = document;
            }
            Err(refused) => view["proxyProblem"] = json!(refused.why),
        }
        let url =
            settings::notify_url_of(&row.settings, &row.notify_url, permits);
        view["notifyProblem"] = json!(self.nudge.url_problem(realm, &url));
        view["effectiveNotifyUrl"] = json!(url);
        view["listenerCertificate"] = self.certificate(
            realm,
            name,
            &[
                "subject",
                "serialHex",
                "notBefore",
                "notAfter",
                "expired",
                "thumbprint",
                "keyAlg",
                "signatureAlg",
                "dnsNames",
                "ipAddresses",
                "issuedAt",
                "certificatePem",
            ],
        )?;
        let streams = view["signals"]
            .get_mut("streams")
            .and_then(Json::as_array_mut);
        for stream in streams.into_iter().flatten() {
            // A client no route of this point signs in as is not named.
            let client = js::text(stream.get("clientId"));
            let known = served.get(&client);
            let (routes, applications) = known.cloned().unwrap_or_default();
            stream["clientId"] =
                json!(if known.is_some() { client.as_str() } else { "" });
            stream["routes"] = json!(routes);
            stream["applications"] = json!(applications);
        }
        self.listeners_view(realm, &row, &mut view)?;
        Ok(view)
    }

    fn listeners_view(
        &self,
        realm: &str,
        row: &PepRow,
        view: &mut Json,
    ) -> Asked<()> {
        let held = listeners::stored(&row.listeners, self.permits(realm));
        view["listenersProblem"] = json!(held.as_ref().err());
        view["listeners"] = json!(held.as_ref().ok().map(|h| &h.listeners));
        let held = held.unwrap_or_default();
        let in_use = some(&row.listeners_in_use);
        let mut rows =
            listeners::rows(&held.listeners, in_use, &held.environment);
        for one in &mut rows {
            one["issued"] =
                if one["source"] == "service" && one["protocol"] == "https" {
                    let id = js::text(one.get("id"));
                    self.certificate(
                        realm,
                        &listeners::slot_of(&row.name, &id),
                        &[
                            "subject",
                            "serialHex",
                            "notBefore",
                            "notAfter",
                            "expired",
                            "thumbprint",
                            "dnsNames",
                            "ipAddresses",
                        ],
                    )?
                } else {
                    Json::Null
                };
        }
        view["listenerRows"] = json!(rows);
        Ok(())
    }

    /// The rows the monitor totals: what each point last said it decided.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn all(&self, realm: &str) -> Asked<Vec<PepRow>> {
        self.registry.all(realm)
    }

    /// The points as the monitor counts them.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn monitored(&self, realm: &str) -> Asked<Vec<Json>> {
        let of = |row: PepRow| {
            json!({
                "name": row.name, "notifyUrl": row.notify_url,
                "resource": row.resource, "bias": row.bias,
                "decisions": row.decisions, "allowed": row.allowed,
                "refused": row.refused,
                "undischargeable": row.undischargeable,
                "authenticated": row.authenticated,
                "certificateSubject": row.certificate_subject,
                "current": row.current, "stale": row.stale,
                "enabled": row.enabled, "registeredAt": row.registered_at,
                "lastSeen": row.last_seen, "syncToken": row.sync_token,
                "policyCount": row.policy_count, "version": row.version,
                "lastNotify": row.last_notify,
            })
        };
        Ok(self.registry.all(realm)?.into_iter().map(of).collect())
    }

    /// `pepsJson()`: every point, or the one named with a route of its.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn peps(&self, realm: &str, pep: &str, route: &str) -> Asked<Json> {
        let now = self.store.snapshot(realm)?;
        let withheld = self.registry.withheld(realm);
        let clusters = self.clusters.all(realm)?;
        let mut rows = Vec::new();
        for raw in self.registry.all(realm)? {
            if pep.is_empty() || raw.name == pep {
                rows.push(
                    self.row_view(realm, &now, &withheld, &clusters, raw)?,
                );
            }
        }
        let value = |key: &str| self.registry.value(realm, key);
        let how = js::text(Some(&value("xacml.pepAuthentication")));
        let known = ["certificate", "token", "either"].contains(&how.as_str());
        let counted =
            |key: &str| rows.iter().filter(|row| row[key] == true).count();
        let mut out = json!({
            "enabled": value("xacml.remotePeps") != json!(false),
            "syncToken": self.registry.sync_token(realm)?,
            "revision": self.registry.registers.revision(realm),
            "staleAfterS": self.registry.stale_after_s(realm),
            "requiresCertificate":
                value("xacml.pepRequireCertificate") != json!(false),
            "pepAuthentication": if known { how.as_str() } else { "token" },
            "notify": self.nudge.described(realm),
            "elsewhere": self.registry.elsewhere(realm),
            "listenerCertificates": {
                "useCase": USE_CASE, "keyAlgorithms": LISTENER_KEY_ALGS,
                "defaultKeyAlg": LISTENER_KEY_ALGS[0],
            },
            "current": counted("current"), "stale": counted("stale"),
            "settingsCatalogue": settings::catalogue(self.permits(realm)),
            "listenersCatalogue": listeners::catalogue(self.permits(realm)),
        });
        if !pep.is_empty() {
            out["pep"] = json!(pep);
            self.one_view(
                realm, &now, &withheld, &rows, route, false, &mut out,
            )?;
        }
        out["peps"] = json!(rows);
        Ok(out)
    }

    // What an answer about one point or one cluster has besides.
    #[allow(clippy::too_many_arguments)]
    fn one_view(
        &self,
        realm: &str,
        now: &Snapshot,
        withheld: &[String],
        rows: &[Json],
        route: &str,
        is_cluster: bool,
        out: &mut Json,
    ) -> Asked<()> {
        let choices = self.registry.registers.application_choices(realm)?;
        out["found"] = json!(!rows.is_empty());
        if !route.is_empty() {
            out["route"] = json!(route);
            out["routeDetail"] = self.route_detail(
                realm,
                now,
                withheld,
                rows.first().unwrap_or(&Json::Null),
                route,
                &choices,
                is_cluster,
            )?;
        }
        out["applicationChoices"] = choices;
        Ok(())
    }

    // `routeDetailOf()`.
    #[allow(clippy::too_many_arguments)]
    fn route_detail(
        &self,
        realm: &str,
        now: &Snapshot,
        withheld: &[String],
        row: &Json,
        id: &str,
        choices: &Json,
        is_cluster: bool,
    ) -> Asked<Json> {
        let routes = proxy::routes(&row["proxy"]);
        let Some(at) = routes.iter().position(|one| one["id"] == id) else {
            return Ok(json!({
                "found": false, "route": null, "position": 0,
                "count": routes.len(), "usable": null, "why": null,
                "application": null, "servedBy": [], "authorization": null,
            }));
        };
        let route = &routes[at];
        let state = row["proxyRoutes"]
            .as_array()
            .and_then(|all| all.iter().find(|one| one["route"] == id));
        let is_public = proxy::is_public(route);
        let application = js::text(route.get("application"));
        let chosen = choices.as_array().and_then(|c| {
            c.iter().find(|one| one["identifier"] == *application)
        });
        let served_by: Vec<Json> = row["listenerRows"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|one| one["purpose"] == "proxy")
            .map(|one| {
                let said = &one["reported"];
                let port = if js::truthy(said.get("port")) {
                    &said["port"]
                } else if one["definition"].is_object() {
                    &one["definition"]["port"]
                } else {
                    &one["defaultPort"]
                };
                json!({ "id": one["id"], "source": one["source"],
                        "protocol": one["protocol"], "port": port,
                        "state": said["state"], "reason": said["reason"] })
            })
            .collect();
        let base = js::text(row["proxy"].get("publicBaseUrl"));
        let path = js::text(route.get("path"));
        let fallback = if is_cluster && base.is_empty() {
            DefaultResource::none()
        } else {
            let of = PepRow {
                name: js::text(row.get("name")),
                hostname: js::text(row.get("hostname")),
                listeners_in_use: row["listenersInUse"].clone(),
                ..PepRow::default()
            };
            route_policies::default_resource(&of, &base, &path)
        };
        let owner = match row["cluster"].as_str() {
            Some(cluster) => clusters::owner_of(cluster),
            None => js::text(row.get("name")),
        };
        let resource = js::text_or(
            route["authorization"].get("resource"),
            &fallback.resource,
        );
        let usable = state.map_or(Json::Null, |one| one["usable"].clone());
        let asked = if is_public { "" } else { &application };
        Ok(json!({
            "found": true, "route": route, "position": at,
            "count": routes.len(),
            "usable": if is_public { json!(true) } else { usable },
            "why": state.map_or(Json::Null, |one| one["why"].clone()),
            "application": (!is_public).then(|| json!({
                "identifier": application,
                "name": chosen.map_or(json!(""), |one| one["name"].clone()),
                "found": chosen.is_some(),
            })),
            "servedBy": served_by,
            "authorization": {
                "policy":
                    route_policies::state_of(now, withheld, &owner, route),
                "defaultResource": fallback.resource,
                "defaultSource": fallback.source,
                "applicationUrl": route_policies::application_url(
                    self.registry.registers.as_ref(),
                    realm, asked, &path, &resource)?,
            },
        }))
    }

    fn cluster_view(
        &self,
        realm: &str,
        now: &Snapshot,
        withheld: &[String],
        registered: &[PepRow],
        row: &Cluster,
    ) -> Asked<Json> {
        let permits = self.permits(realm);
        let owner = clusters::owner_of(&row.name);
        let mut view = json!({
            "name": row.name, "cluster": row.name,
            "description": row.description, "proxy": null,
            "proxyProblem": null, "proxyRoutes": [],
            "proxyResourceBase": DefaultResource::none().view(),
            "membersProblem": row.members_problem,
        });
        let mut base = String::new();
        match proxy::stored(&row.proxy, &owner, permits) {
            Ok(None) => {}
            Ok(Some(document)) => {
                base = js::text(document.get("publicBaseUrl"));
                if !base.is_empty() {
                    let of = PepRow::default();
                    view["proxyResourceBase"] =
                        route_policies::default_resource(&of, &base, "/")
                            .view();
                }
                let mut served = ServedBy::new();
                view["proxyRoutes"] = json!(self.routes_view(
                    realm,
                    now,
                    withheld,
                    &owner,
                    &document,
                    &mut served
                )?);
                view["proxy"] = document;
            }
            Err(refused) => view["proxyProblem"] = json!(refused.why),
        }
        let held = settings::stored(&row.settings, permits);
        view["settingsProblem"] =
            json!(held.as_ref().err().map(|refused| refused.why.clone()));
        view["settings"] = json!(held.ok().flatten());
        let held = listeners::stored(&row.listeners, permits);
        view["listenersProblem"] = json!(held.as_ref().err());
        view["listeners"] = json!(held.as_ref().ok().map(|h| &h.listeners));
        let mut rows = listeners::rows(
            &held.unwrap_or_default().listeners,
            None,
            &js::Object::new(),
        );
        rows.retain(|one| one["source"] == "service");
        for one in &mut rows {
            one["issued"] = Json::Null;
        }
        view["listenerRows"] = json!(rows);
        let mut members = Vec::new();
        for member in &row.members {
            let problem = self.clusters.member_problem(
                realm,
                row,
                Some(member.pep.as_str()),
            )?;
            let held = registered.iter().find(|one| one.name == member.pep);
            let own = &member.public_base_url;
            let mut one = member.view();
            one["registered"] = json!(held.is_some());
            one["effectivePublicBaseUrl"] =
                json!(if own.is_empty() { &base } else { own });
            one["hostname"] = json!(held.map_or("", |r| &r.hostname));
            one["lastSeen"] = json!(held.map_or("", |r| &r.last_seen));
            one["stale"] = json!(held.is_none_or(|r| r.stale));
            one["enabled"] = json!(held.is_some_and(|r| r.enabled));
            one["code"] = json!(problem.as_ref().map(|p| p.code.as_str()));
            one["why"] = json!(problem.map(|p| p.why));
            members.push(one);
        }
        view["members"] = json!(members);
        Ok(view)
    }

    /// `clustersJson()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn clusters_view(
        &self,
        realm: &str,
        cluster: &str,
        route: &str,
    ) -> Asked<Json> {
        let now = self.store.snapshot(realm)?;
        let withheld = self.registry.withheld(realm);
        let registered = self.registry.all(realm)?;
        let clusters = self.clusters.all(realm)?;
        let mut rows = Vec::new();
        for row in &clusters {
            if cluster.is_empty() || row.name == cluster {
                rows.push(self.cluster_view(
                    realm,
                    &now,
                    &withheld,
                    &registered,
                    row,
                )?);
            }
        }
        let peps: Vec<Json> = registered
            .iter()
            .map(|row| {
                let of = clusters
                    .iter()
                    .find(|c| c.members.iter().any(|m| m.pep == row.name));
                let own = [&row.proxy, &row.settings, &row.listeners];
                json!({ "name": row.name, "cluster": of.map(|c| &c.name),
                        "ownConfiguration": own.iter().any(|t| !t.is_empty()) })
            })
            .collect();
        let enabled =
            self.registry.value(realm, "xacml.remotePeps") != json!(false);
        let mut out = json!({
            "enabled": enabled, "peps": peps,
            "settingsCatalogue": settings::catalogue(self.permits(realm)),
            "listenersCatalogue": listeners::catalogue(self.permits(realm)),
        });
        if !cluster.is_empty() {
            out["cluster"] = json!(cluster);
            self.one_view(
                realm, &now, &withheld, &rows, route, true, &mut out,
            )?;
        }
        out["clusters"] = json!(rows);
        Ok(out)
    }
}
