// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE INSTANT A SIGN-OUT LEAVES ON A PRINCIPAL (`krb5_principals.js`'s
//! `signOut()` and `signedOutAt()`): the KDC refuses every ticket-granting
//! ticket authenticated before it. It is written into the stored row, which
//! is what another node's KDC reads.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::realm as ambient;
use sts_kdc::ports::kdc_now_ms;
use sts_kdc::principals::{sign_out_horizon, Principal};
use sts_logout::ports::Krb5Port;

use super::basics::{KdcConfig, KdcRules, WallClock};
use super::principals::iso;
use super::KerberosFamily;

impl KerberosFamily {
    // `find()`, in the ambient realm's database.
    fn principal(
        self: &Arc<Self>,
        name: &[String],
        realm: &str,
    ) -> Option<Principal> {
        let ctx = self.principals.realm(&ambient::current_id());
        let mode = KdcRules(self.shared.deps.mode.clone());
        self.database(&ctx, &mode).realm.find(name, realm)
    }

    fn settings(&self) -> KdcConfig {
        KdcConfig(self.shared.deps.settings.clone())
    }

    // `kdcNowMs()`: the clock `authtime` is taken on.
    fn kdc_now(&self) -> i64 {
        kdc_now_ms(&WallClock, &KdcRules(self.shared.deps.mode.clone()))
    }
}

/// The sign-out's way into this family.
pub(super) struct SignedOut(pub(super) std::sync::Weak<KerberosFamily>);

impl Krb5Port for SignedOut {
    fn realm(&self) -> String {
        self.0
            .upgrade()
            .map(|f| f.principals.contexts.name_of(&ambient::current_id()))
            .unwrap_or_default()
    }

    fn kerberos_realm_of(&self) -> Json {
        let active = self.0.upgrade().is_some_and(|f| {
            f.principals
                .contexts
                .of(&ambient::current_id())
                .kerberos
                .active
        });
        json!({ "enabled": active })
    }

    fn signed_out_at(&self, names: &[String], realm: &str) -> Json {
        let Some(family) = self.0.upgrade() else {
            return Json::Null;
        };
        let held = family.principal(names, realm);
        iso(held.and_then(|p| p.sign_out.effective(family.kdc_now())))
    }

    fn find(&self, names: &[String], realm: &str) -> Json {
        self.0
            .upgrade()
            .and_then(|family| family.principal(names, realm))
            .map_or(Json::Null, |p| json!({ "name": p.name, "realm": p.realm }))
    }

    fn sign_out(&self, names: &[String], realm: &str) -> Json {
        let Some(family) = self.0.upgrade() else {
            return Json::Null;
        };
        let Some(mut held) = family.principal(names, realm) else {
            return Json::Null;
        };
        let at = family.kdc_now();
        // The later of the horizon it holds and today's: a second sign-out
        // must not shorten the first one's refusal because the lifetimes
        // were lowered between them.
        let horizon = sign_out_horizon(at, &family.settings());
        held.sign_out.signed_out_at = Some(at);
        held.sign_out.horizon = held.sign_out.horizon.max(Some(horizon));
        if !family.principals.stamp(&held) {
            return Json::Null;
        }
        tracing::info!(
            "krb5: {}@{} signed out. A TGS-REQ presenting a ticket \
             authenticated before that is refused KDC_ERR_TGT_REVOKED (20) \
             until no such ticket can still be valid. A service ticket \
             already in a cache still works against the service that accepts \
             it: nothing contacts this KDC on that exchange.",
            held.name.join("/"),
            held.realm
        );
        json!({ "name": held.name, "realm": held.realm,
                "signedOutAt": iso(Some(at)) })
    }

    fn clear_sign_out(&self, names: &[String], realm: &str) -> Json {
        let Some(family) = self.0.upgrade() else {
            return Json::Null;
        };
        let Some(mut held) = family.principal(names, realm) else {
            return Json::Null;
        };
        let now = family.kdc_now();
        let Some(was) = held.sign_out.effective(now) else {
            return Json::Null;
        };
        // A third instant and never a null: every one of them merges by the
        // later, so another node's older row cannot bring the stamp back.
        // Never earlier than the stamp it clears, whatever the clock did.
        held.sign_out.cleared_at = Some(now.max(was));
        if !family.principals.stamp(&held) {
            return Json::Null;
        }
        iso(Some(was))
    }
}
