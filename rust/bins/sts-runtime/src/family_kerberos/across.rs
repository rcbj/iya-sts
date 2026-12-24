// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT AN APPLICATION'S DELEGATION MEANS ACROSS THIS REALM'S TRUSTS
//! (`krb5_trusts.ts`' `applicationAcross()`): each front end, target and
//! S4U2Self realm of another Kerberos realm, with the trust a ticket would
//! cross and what stands in its way. It is worked out from the records the
//! KDC reads, so the page and the KDC cannot tell two stories; it decides
//! nothing.

use serde_json::{json, Map, Value as Json};
use sts_core::realm as ambient;
use sts_kdc::trusts::{Trust, Trusts};
use sts_registers::applications::record::values_of;
use sts_registers::applications::write::declared_families_of;

use super::basics::{KdcConfig, KdcRules, StoredTrusts};
use super::KerberosFamily;

const CLASSIC: &str = "krb5.crossRealmClassicDelegation";

/// The way a ticket goes over a trust.
#[derive(Clone, Copy, PartialEq)]
enum Way {
    /// One of the partner's arrives.
    Incoming,
    /// One of ours is referred on.
    Outgoing,
}

fn realm_of(name: &str) -> &str {
    match name.rfind('@') {
        Some(at) if at > 0 => &name[at + 1..],
        _ => "",
    }
}

/// `trustState()`: the trust a ticket of (or a referral to) a realm
/// crosses, and its problems.
fn state(trusts: &Trusts<'_>, realm: &str, way: Way) -> Map<String, Json> {
    let hop = || match way {
        Way::Incoming => None,
        Way::Outgoing => trusts.next_hop(realm).and_then(|hop| trusts.of(&hop)),
    };
    let routed = |t: &&Trust| !t.has("non-transitive") && t.in_namespace(realm);
    let via = trusts
        .of(realm)
        .or_else(hop)
        .or_else(|| trusts.all().iter().find(routed));
    let mut problems = Vec::new();
    let mut found = |kind: &str, params: Json, text: String| {
        problems.push(json!({ "kind": kind, "params": params, "text": text }));
    };
    match via {
        None => found(
            "missing",
            json!({ "realm": realm }),
            format!("this realm holds no trust reaching {realm}"),
        ),
        Some(trust) => {
            let partner = &trust.partner_realm;
            let named = json!({ "partner": partner });
            if !trust.enabled {
                found(
                    "disabled",
                    named.clone(),
                    format!("the trust with {partner} is disabled"),
                );
            }
            let (held, kind, key) = match way {
                Way::Incoming => {
                    (trust.incoming.is_some(), "notAccepting", "incoming")
                }
                Way::Outgoing => {
                    (trust.outgoing.is_some(), "notReferring", "outgoing")
                }
            };
            if !held {
                found(
                    kind,
                    named.clone(),
                    format!("the trust with {partner} holds no {key} key"),
                );
            }
            if !trusts.honoured(trust) {
                found(
                    "unfilteredProduct",
                    named,
                    format!(
                        "the trust with {partner} is not quarantined, and \
                         product mode does not use it while \
                         krb5.requireSidFilteringInProduct is on"
                    ),
                );
            }
        }
    }
    let partner = via.map_or("", |t| t.partner_realm.as_str());
    let path = match partner {
        "" => Vec::new(),
        one if one == realm => vec![realm],
        one => vec![one, realm],
    };
    let mut out = Map::new();
    out.insert("realm".into(), json!(realm));
    out.insert("via".into(), json!(partner));
    out.insert("path".into(), json!(path));
    out.insert("ok".into(), json!(problems.is_empty()));
    out.insert("problems".into(), json!(problems));
    out
}

impl KerberosFamily {
    fn classic_in(&self, id: &str) -> Option<bool> {
        let realm = self.shared.deps.registry.get(id)?;
        Some(ambient::run_sync(realm, || {
            self.shared.deps.settings.value_of(CLASSIC).as_bool()
        }))
    }

    // Whether the realm at the other end delegates the classic way; `None`
    // for one this service does not run.
    fn classic_there(&self, trusts: &Trusts<'_>, realm: &str) -> Option<bool> {
        let trust = trusts.of(realm)?;
        if trust.r#type != "trust-realm" {
            return None;
        }
        let contexts = &self.principals.contexts;
        self.classic_in(&contexts.trust_realm_for(&trust.partner_realm)?)
    }

    /// `page.krb5Across` of an application of the ambient realm; `None` for
    /// one that is not declared for Kerberos.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn application_across(&self, row: &Json) -> Option<Json> {
        let fields = row["fields"].as_object()?;
        if !declared_families_of(fields).iter().any(|one| one == "krb5") {
            return None;
        }
        let deps = &self.shared.deps;
        let id = ambient::current_id();
        let base = deps.registry.get(&id).map(|r| deps.registry.base_dn_of(&r));
        let settings = KdcConfig(deps.settings.clone());
        let mode = KdcRules(deps.mode.clone());
        let stored = StoredTrusts {
            directory: deps.live.clone(),
            persistence: deps.persistence.clone(),
            realm: id.clone(),
            base: base?,
        };
        let trusts = Trusts::read(&id, &stored, &settings, &mode);
        let ours = self.principals.contexts.name_of(&id);
        let values = |name: &str| values_of(fields.get(name));
        let abroad = |name: &str| -> Vec<String> {
            let mut all = values(name);
            all.retain(|one| !["", ours.as_str()].contains(&realm_of(one)));
            all
        };

        let front_ends = abroad("appAllowedToActOnBehalfOf").into_iter();
        let front_ends = front_ends.map(|one| {
            let mut said = state(&trusts, realm_of(&one), Way::Incoming);
            said.insert("actor".into(), json!(one));
            Json::Object(said)
        });
        let here = self.classic_in(&id) == Some(true);
        let targets = abroad("appAllowedToDelegateTo").into_iter();
        let targets = targets.map(|one| {
            let realm = realm_of(&one);
            let mut refused = Vec::new();
            if !here {
                refused.push(json!({
                    "kind": "classicOffHere",
                    "text": "classic delegation across realms is off in \
                             this realm (krb5.crossRealmClassicDelegation)",
                }));
            }
            if self.classic_there(&trusts, realm) == Some(false) {
                refused.push(json!({
                    "kind": "classicOffThere", "params": { "realm": realm },
                    "text": format!(
                        "classic delegation across realms is off in {realm}"
                    ),
                }));
            }
            let mut said = state(&trusts, realm, Way::Outgoing);
            said.insert("target".into(), json!(one));
            said.insert("classicRefused".into(), json!(!refused.is_empty()));
            said.insert("classicProblems".into(), json!(refused));
            Json::Object(said)
        });
        let own = values("krb5S4uSelfRealm").into_iter().map(|one| {
            let mut said = state(&trusts, &one, Way::Incoming);
            said.insert("accepted".into(), json!(trusts.accepts_realm(&one)));
            Json::Object(said)
        });

        let unconstrained = values("krb5TrustedForDelegation")
            .iter()
            .any(|one| one == "true" || one == "TRUE");
        let foreign = values("krb5ForeignTgtDelegation").into_iter().next();
        let foreign = foreign.unwrap_or_else(|| "inherit".to_string());
        let mut all: Vec<&Trust> = trusts.all().iter().collect();
        all.sort_by(|a, b| a.partner_realm.cmp(&b.partner_realm));
        let delivery = all.iter().map(|trust| {
            let allowed = trusts.tgt_delegation_allowed(&trust.partner_realm);
            json!({
                "partner": trust.partner_realm, "allowed": allowed,
                "attributes": trust.attributes,
                "delivered": unconstrained && allowed && foreign != "deny",
            })
        });
        let arriving = all.iter().filter(|trust| trust.incoming.is_some());
        Some(json!({
            "realm": ours,
            "frontEnds": front_ends.collect::<Vec<_>>(),
            "targets": targets.collect::<Vec<_>>(),
            "selfRealms": own.collect::<Vec<_>>(),
            "tgtDelegation": {
                "unconstrained": unconstrained,
                "foreignTgtDelegation": foreign,
                "trusts": delivery.collect::<Vec<_>>(),
            },
            "choices": {
                "krb5S4uSelfRealm": arriving
                    .map(|trust| trust.partner_realm.as_str())
                    .collect::<Vec<_>>(),
                "krb5ForeignTgtDelegation": ["inherit", "deny"],
            },
        }))
    }
}
