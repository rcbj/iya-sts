// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DELEGATION REGISTER's write half (`common/delegation.js`'s
//! `record()`, rule 3l): one row per act of delegation or impersonation,
//! in Node's store and Node's shape, so `/admin/delegation` and
//! `GET /admin-api/delegation` — Node's, on the same store — list an
//! exchange this runtime performed beside one Node did.
//!
//! The store is `delegation.acts`, a per-realm array declared `merge:
//! 'own'`: each process writes only its own acts, and the readers merge
//! every origin's on the way out. A row is `{ seq, origin, at, protocol,
//! type, typeLabel, mode, spec, policed, outcome, initial, intermediary,
//! target, authorizedBy, reason, consumed, produced, sessionId, note,
//! chainKey }`, each party `{ key, presented, application, what }` with
//! `key` the identity funnel's (`identityKeyOf()`).
//!
//! WHAT REPLACED WHAT. Node numbers a row from a block of `seq` leased from
//! the store (`seq_allocator.ts`); here the caller hands the next number in
//! ([`DelegationActs::seq`]), and the runtime's is this process's own
//! counter — unique within the process, rising, and told apart from
//! another process's by `origin`, which is what Node's `merged()` breaks a
//! tie on. Recording never fails the protocol: nothing here can throw,
//! which is the guarantee Node's `STS-REG-0033` catch gives.
//!
//! WHAT AN ACT IS is an [`Act`] and not a word: a row whose mechanism the
//! table does not know would be stored with no mode, no specification and
//! no label, and a filter by mode would then miss it. The table is Node's
//! (`tables/delegation.json`, written by
//! `tests/tools/export-rust-tables.js`).
//!
//! WHEN A ROW IS WRITTEN. A refusal is written at once: the request it is
//! about ends without keeping anything, and the refusal was made all the
//! same. A credential issued is written once the operation that issued it
//! is kept, so one that was undone, or tried again, is not listed for the
//! times it was not.

use std::sync::{Arc, LazyLock};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    Merge, RealmObj, RealmVec, Reason, StoreHandles, StoreSpec,
};
use sts_core::settings::Settings;
use sts_core::unit;

/// The handle the acts are written under.
pub const HANDLE: &str = "delegation.acts";

/// The register's vocabulary, as `common/delegation.js` holds it.
static TABLE: LazyLock<Json> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../tables/delegation.json"))
        .unwrap_or_else(|e| {
            tracing::error!("delegation: the table is not read: {e}");
            Json::Null
        })
});

/// `TYPES`, `MODES`, `OUTCOMES` and `ROLES`, by those names.
#[tracing::instrument(level = "debug")]
pub fn table(name: &str) -> &'static Json {
    &TABLE[name]
}

/// A mechanism of delegation or impersonation: a row of `TYPES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Krb5S4u2self,
    Krb5S4u2proxyClassic,
    Krb5S4u2proxyRbcd,
    Krb5Forwarded,
    WstrustOnbehalfof,
    WstrustActas,
    OauthImpersonation,
    OauthDelegation,
    OauthAssertionGrant,
    OauthSamlAssertionGrant,
    GnapImpersonation,
    GnapDerivation,
}

impl Act {
    /// Every one, in the table's order.
    pub const ALL: [Act; 12] = [
        Act::Krb5S4u2self,
        Act::Krb5S4u2proxyClassic,
        Act::Krb5S4u2proxyRbcd,
        Act::Krb5Forwarded,
        Act::WstrustOnbehalfof,
        Act::WstrustActas,
        Act::OauthImpersonation,
        Act::OauthDelegation,
        Act::OauthAssertionGrant,
        Act::OauthSamlAssertionGrant,
        Act::GnapImpersonation,
        Act::GnapDerivation,
    ];

    /// Its name in the store.
    // A hot path: a constant; no span.
    pub fn id(self) -> &'static str {
        match self {
            Act::Krb5S4u2self => "krb5-s4u2self",
            Act::Krb5S4u2proxyClassic => "krb5-s4u2proxy-classic",
            Act::Krb5S4u2proxyRbcd => "krb5-s4u2proxy-rbcd",
            Act::Krb5Forwarded => "krb5-forwarded",
            Act::WstrustOnbehalfof => "wstrust-onbehalfof",
            Act::WstrustActas => "wstrust-actas",
            Act::OauthImpersonation => "oauth-impersonation",
            Act::OauthDelegation => "oauth-delegation",
            Act::OauthAssertionGrant => "oauth-assertion-grant",
            Act::OauthSamlAssertionGrant => "oauth-saml-assertion-grant",
            Act::GnapImpersonation => "gnap-impersonation",
            Act::GnapDerivation => "gnap-derivation",
        }
    }

    /// Its row of the table.
    // A hot path: a lookup among twelve; no span.
    pub fn row(self) -> &'static Json {
        table("types")
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["type"] == self.id()))
            .unwrap_or(&Json::Null)
    }
}

/// How many acts this process wrote and let go of, in one realm.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct Tally {
    pub recorded: u64,
    pub dropped: u64,
}

/// The register.
pub struct DelegationActs {
    pub settings: Arc<Settings>,
    pub acts: RealmVec<Json>,
    /// What this process wrote and dropped, per realm.
    pub tally: RealmObj<Tally>,
    /// The next `seq`.
    pub seq: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// `processOrigin()`: this process's stable origin in the store.
    pub origin: Arc<dyn Fn() -> String + Send + Sync>,
    /// `identityKeyOf(presented)`.
    pub identity_key: Arc<dyn Fn(&str) -> String + Send + Sync>,
    pub now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

fn text(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) => String::new(),
        other => crate::js::string_of(other).trim().to_string(),
    }
}

impl DelegationActs {
    /// Declares the store as Node declares it (`realms.arr({ persist:
    /// 'delegation.acts', merge: 'own' })`), before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> RealmVec<Json> {
        let spec = StoreSpec {
            merge: Merge::Own,
            independent: Some(Reason::new(
                "a delegation recorded was made, whatever became of the \
                 request",
            )),
            ..StoreSpec::persisted(HANDLE)
        };
        RealmVec::new(lifecycle, handles, spec, 0)
    }

    /// The tallies: this process's own, and forgotten with it, as Node's
    /// are.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare_tally(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
    ) -> RealmObj<Tally> {
        RealmObj::new(
            lifecycle,
            handles,
            StoreSpec::memory(),
            Arc::new(|_: &str| Tally::default()),
        )
    }

    /// `party(detail)`.
    fn party(&self, detail: Option<&Json>) -> Json {
        let empty = json!({});
        let info = detail.unwrap_or(&empty);
        let presented = text(info.get("presented"));
        json!({
            "key": if presented.is_empty() { String::new() }
                   else { (self.identity_key)(&presented) },
            "presented": presented,
            "application": text(info.get("application")),
            "what": text(info.get("what")),
        })
    }

    /// `credentials(list)`: each `{ kind, identifier, note }`, the empty
    /// ones left out.
    fn credentials(list: Option<&Json>) -> Json {
        let items: Vec<Json> = match list {
            Some(Json::Array(a)) => a.clone(),
            None | Some(Json::Null) => Vec::new(),
            Some(one) => vec![one.clone()],
        };
        Json::Array(
            items
                .iter()
                .filter(|one| crate::js::truthy(Some(one)))
                .map(|one| {
                    json!({
                        "kind": text(one.get("kind")),
                        "identifier": text(one.get("identifier")),
                        "note": text(one.get("note")),
                    })
                })
                .filter(|c| {
                    c["kind"] != "" || c["identifier"] != "" || c["note"] != ""
                })
                .collect(),
        )
    }

    /// `maxRecords()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn max_records(&self) -> usize {
        let n = crate::grants::setting_number(
            &self.settings,
            "delegation.maxRecords",
        );
        if n.is_finite() && n >= 1.0 {
            n as usize
        } else {
            1
        }
    }

    /// `record(detail)`: the row of an act, as it is stored.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record(&self, act: Act, info: &Json) -> Json {
        let kind = act.id().to_string();
        let known = act.row();
        let outcome = match text(info.get("outcome")).as_str() {
            "refused" => "refused",
            _ => "issued",
        };
        let protocol = {
            let p = text(info.get("protocol"));
            if p.is_empty() {
                text(known.get("protocol"))
            } else {
                p
            }
        };
        let mut row = Map::new();
        row.insert("seq".into(), json!((self.seq)()));
        row.insert("origin".into(), json!((self.origin)()));
        row.insert("at".into(), json!((self.now_ms)()));
        row.insert("protocol".into(), json!(protocol));
        row.insert("type".into(), json!(kind));
        for (member, of) in [
            ("typeLabel", "label"),
            ("mode", "mode"),
            ("spec", "spec"),
            ("policed", "policed"),
        ] {
            row.insert(member.into(), known[of].clone());
        }
        row.insert("outcome".into(), json!(outcome));
        row.insert("initial".into(), self.party(info.get("initial")));
        row.insert("intermediary".into(), self.party(info.get("intermediary")));
        row.insert("target".into(), self.party(info.get("target")));
        row.insert(
            "authorizedBy".into(),
            json!(text(info.get("authorizedBy"))),
        );
        row.insert("reason".into(), json!(text(info.get("reason"))));
        row.insert("consumed".into(), Self::credentials(info.get("consumed")));
        row.insert("produced".into(), Self::credentials(info.get("produced")));
        row.insert("sessionId".into(), json!(text(info.get("sessionId"))));
        row.insert("note".into(), json!(text(info.get("note"))));
        let at = |p: &Json| {
            ["key", "presented", "application"]
                .iter()
                .map(|k| p[*k].as_str().unwrap_or(""))
                .find(|v| !v.is_empty())
                .unwrap_or("(none)")
                .to_string()
        };
        let chain = [
            kind.clone(),
            at(&row["initial"]),
            at(&row["intermediary"]),
            at(&row["target"]),
        ]
        .join(" | ");
        row.insert("chainKey".into(), json!(chain));
        let row = Json::Object(row);
        self.write(outcome, row.clone());
        let intermediary = &row["intermediary"];
        let target = &row["target"];
        let named = |p: &Json, keys: &[&str]| {
            keys.iter()
                .map(|k| p[*k].as_str().unwrap_or(""))
                .find(|v| !v.is_empty())
                .unwrap_or("")
                .to_string()
        };
        let reached = named(target, &["application", "presented"]);
        tracing::info!(
            "delegation: {} {} — {} {}{}{}{}",
            protocol,
            row["typeLabel"].as_str().unwrap_or(""),
            {
                let n = named(intermediary, &["presented", "application"]);
                if n.is_empty() {
                    "something".to_string()
                } else {
                    n
                }
            },
            if outcome == "issued" {
                "acted for "
            } else {
                "was REFUSED acting for "
            },
            {
                let p = row["initial"]["presented"].as_str().unwrap_or("");
                if p.is_empty() {
                    "(nobody named)".to_string()
                } else {
                    p.to_string()
                }
            },
            if reached.is_empty() {
                String::new()
            } else {
                format!(" at {}", reached)
            },
            {
                let r = row["reason"].as_str().unwrap_or("");
                if r.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", r)
                }
            }
        );
        row
    }

    /// Appends a row, now or when the operation is kept, and lets go of the
    /// oldest above the cap; the tally counts what that did.
    fn write(&self, outcome: &str, row: Json) {
        let (acts, tally) = (self.acts.clone(), self.tally.clone());
        let cap = self.max_records();
        let append = move || {
            let dropped = acts.with_mut(|rows| {
                rows.push_back(row);
                let over = rows.len().saturating_sub(cap);
                rows.drain(..over);
                over as u64
            });
            tally.update(|t| {
                t.recorded += 1;
                t.dropped += dropped;
            });
        };
        if outcome == "issued" {
            unit::after_commit(append);
        } else {
            append();
        }
    }
}
