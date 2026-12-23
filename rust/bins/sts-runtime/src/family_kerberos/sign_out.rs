// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SIGNING A PRINCIPAL OUT (`krb5_principals.js`' `signOut()`,
//! `signedOutAt()` and `clearSignOut()`): an instant on the principal, and
//! every ticket-granting ticket authenticated before it is refused at the
//! KDC until none of them can still be valid.
//!
//! It is a statement about TICKETS and not about the account, it creates
//! nothing, and it is taken on the KDC's own clock, the one an `authtime` is
//! from. Two nodes' instants merge to the later one, so nothing takes one
//! back but a later instant that clears it, which development alone has.

use std::sync::Weak;

use serde_json::{json, Value as Json};
use sts_core::realm as ambient;
use sts_kdc::ports::kdc_now_ms;
use sts_kdc::principals::{sign_out_horizon, Principal};
use sts_logout::ports::Krb5Port;

use super::basics::{KdcConfig, KdcRules, WallClock};
use super::person_keys::iso;
use super::principals::RealmPrincipals;
use super::KerberosFamily;

/// The KDC as a sign-out asks it. Held weakly: the family holds the
/// sign-out.
pub(super) struct Tickets(pub Weak<KerberosFamily>);

impl Tickets {
    fn ask<R>(
        &self,
        question: impl FnOnce(&KerberosFamily, RealmPrincipals) -> R,
    ) -> Option<R> {
        let family = self.0.upgrade()?;
        let of_realm = family.principals_here();
        Some(question(&family, of_realm))
    }
}

impl KerberosFamily {
    // The ambient realm's principals.
    fn principals_here(&self) -> RealmPrincipals {
        let ctx = self.principals.realm(&ambient::current_id());
        let mode = KdcRules(self.shared.deps.mode.clone());
        self.accounts(&ctx, &mode)
    }

    // `kdcNowMs()`.
    fn kdc_now(&self) -> i64 {
        kdc_now_ms(&WallClock, &KdcRules(self.shared.deps.mode.clone()))
    }

    /// `signOut()`: `None` for a name this KDC has no principal of.
    #[tracing::instrument(level = "debug", skip(self, of_realm))]
    fn stamp(
        &self,
        of_realm: &RealmPrincipals,
        names: &[String],
        realm: &str,
    ) -> Option<Principal> {
        let settings = KdcConfig(self.shared.deps.settings.clone());
        let at = self.kdc_now();
        let horizon = sign_out_horizon(at, &settings);
        let signed_out = of_realm.change_sign_out(names, realm, |held| {
            held.signed_out_at = Some(at);
            // Lifetimes lowered since an earlier sign-out do not shorten
            // the time its tickets are refused.
            held.horizon = held.horizon.max(Some(horizon));
        })?;
        tracing::info!(
            "krb5: {} signed out at {}. A TGS-REQ presenting a ticket \
             authenticated before that is now refused KDC_ERR_TGT_REVOKED \
             (20), whatever AS exchanges follow, until {}, when no such \
             ticket can still be valid. A service ticket already in a cache \
             still works against the service that accepts it — nothing \
             contacts this KDC on that exchange.",
            signed_out.key(),
            iso(at),
            iso(signed_out.sign_out.horizon.unwrap_or(horizon))
        );
        Some(signed_out)
    }

    // `clearSignOut()`: the instant that was in force. An instant and no
    // null, which would lose to another node's copy of the stamp.
    fn clear(
        &self,
        of_realm: &RealmPrincipals,
        names: &[String],
        realm: &str,
    ) -> Option<i64> {
        let now = self.kdc_now();
        let mut was = None;
        of_realm.change_sign_out(names, realm, |held| {
            was = held.effective(now);
            if let Some(at) = was {
                held.cleared_at = Some(now.max(at));
            }
        })?;
        if let Some(at) = was {
            tracing::info!(
                "krb5: the sign-out instant on {}@{realm} ({}) is cleared; \
                 tickets issued before it are accepted again.",
                names.join("/"),
                iso(at)
            );
        }
        was
    }
}

impl Krb5Port for Tickets {
    fn realm(&self) -> String {
        self.ask(|_, here| here.ctx.kerberos.realm.clone())
            .unwrap_or_default()
    }

    fn kerberos_realm_of(&self) -> Json {
        self.ask(|family, here| super::admin::realm_state(family, &here.ctx))
            .unwrap_or_else(|| json!({ "enabled": false }))
    }

    fn signed_out_at(&self, names: &[String], realm: &str) -> Json {
        self.ask(|family, here| {
            here.find(names, realm)?
                .sign_out
                .effective(family.kdc_now())
        })
        .flatten()
        .map_or(Json::Null, |at| json!(iso(at)))
    }

    fn find(&self, names: &[String], realm: &str) -> Json {
        self.ask(|_, here| here.find(names, realm))
            .flatten()
            .map_or(Json::Null, |p| json!({ "name": p.name, "realm": p.realm }))
    }

    fn sign_out(&self, names: &[String], realm: &str) -> Json {
        self.ask(|family, here| family.stamp(&here, names, realm))
            .flatten()
            .map_or(Json::Null, |p| {
                json!({ "name": p.name, "realm": p.realm,
                        "signedOutAt": p.sign_out.signed_out_at.map(iso) })
            })
    }

    fn clear_sign_out(&self, names: &[String], realm: &str) -> Json {
        self.ask(|family, here| family.clear(&here, names, realm))
            .flatten()
            .map_or(Json::Null, |at| json!(iso(at)))
    }
}
