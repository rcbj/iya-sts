// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REVOKED-TOKEN REGISTER (`admin_stats.js`'s `revokedJtis`): the one
//! set every door that revokes an OAuth token writes, and every resource
//! server asks.
//!
//! * **Per realm, and persisted as `admin_stats.revokedJtis`** — Node's
//!   handle and Node's value, `{ exp }`, so a row either runtime writes is
//!   the other's. A value from before #345 (`true`) is a revocation with no
//!   stated expiry.
//! * **A revocation carries its token's `exp`** (#345), the latest any door
//!   stated: once that has passed (plus `oauth2.clockSkewS`) no verifier
//!   accepts the token, and the purge drops it. An undated one is kept.
//! * **The size cap, `oauth2.maxRevokedJtis`, is asked AT INSERT**, because
//!   a bound cannot wait for a timer, and it FORGETS NO UNEXPIRED
//!   REVOCATION (#2321, ASVS 5.0.0 8.3.2): a forgotten one makes a revoked
//!   token good again, and a mass revocation would do it silently. At the
//!   cap the revocations of expired tokens are dropped, which costs
//!   nothing; if that leaves no room the register grows past the cap and
//!   says so under STS-OAUTH-1024, at most once a minute. Each goes at its
//!   token's expiry through the purge. The walk reads the whole register,
//!   so it is made at most once a minute per realm.
//!
//! The token REGISTER (what `/admin/tokens` draws, and the `exp` a door
//! that knows only the jti is dated from) is a separate store and comes with
//! the token endpoint; a door here states the `exp` itself.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{RealmMap, Reason, StoreHandles, StoreSpec};
use sts_core::settings::{keys, Settings};

/// The store's name, Node's.
pub const HANDLE: &str = "admin_stats.revokedJtis";

/// `RECLAIM_EVERY_MS`: how often the cap may walk one realm's register.
const RECLAIM_EVERY_MS: i64 = 60_000;

/// Told of every NEWLY revoked jti, with the door that revoked it. It is
/// called for its side effect and cannot fail a revocation.
pub type Observer = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// `revokedExpOf()`: the expiry a revocation carries, in epoch seconds, or 0
/// when none was stated.
pub fn revoked_exp_of(value: &Json) -> i64 {
    let exp = value.get("exp").and_then(Json::as_f64).unwrap_or(0.0);
    if exp.is_finite() && exp > 0.0 {
        exp as i64
    } else {
        0
    }
}

/// Told of each token that is revoked, and of one that is restored: the
/// access-token status list writes its bit.
pub(crate) type Marker = Box<dyn Fn(&str, bool) + Send + Sync>;

pub struct RevokedTokens {
    lifecycle: Arc<RealmLifecycle>,
    settings: Arc<Settings>,
    set: RealmMap<Json>,
    /// `reclaimedAt`: when each realm's register was last walked for
    /// expired revocations.
    // realm: forgotten with it.
    reclaimed: Mutex<HashMap<String, i64>>,
    /// `revocationsOverCapLoggedAt`.
    over_cap_logged: Mutex<i64>,
    observer: Mutex<Option<Observer>>,
    marker: OnceLock<Marker>,
}

impl RevokedTokens {
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        settings: Arc<Settings>,
    ) -> Arc<RevokedTokens> {
        let made = Arc::new(RevokedTokens {
            lifecycle: lifecycle.clone(),
            settings,
            set: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    independent: Some(Reason::new(
                        "a revoked token stays revoked",
                    )),
                    ..StoreSpec::persisted(HANDLE)
                },
            ),
            reclaimed: Mutex::new(HashMap::new()),
            over_cap_logged: Mutex::new(0),
            observer: Mutex::new(None),
            marker: OnceLock::new(),
        });
        lifecycle.forgotten_by(&made);
        made
    }

    /// `setStatusMarker()`, once, at start.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_marker(&self, marker: Marker) {
        if self.marker.set(marker).is_err() {
            tracing::warn!("oauth2: the revoked bits have a writer already");
        }
    }

    fn mark(&self, jti: &str, is_revoked: bool) {
        if let Some(tell) = self.marker.get() {
            tell(jti, is_revoked);
        }
    }

    /// `setRevocationObserver()`.
    pub fn set_observer(&self, observer: Option<Observer>) {
        *self.observer.lock().unwrap_or_else(PoisonError::into_inner) =
            observer;
    }

    fn skew_ms(&self) -> i64 {
        self.settings.value(keys::OAUTH2_CLOCK_SKEW_S).as_int() * 1000
    }

    /// Whether the jti is revoked in the ambient realm.
    pub fn is_revoked(&self, jti: &str) -> bool {
        !jti.is_empty() && self.set.has(jti)
    }

    /// An operation let in by the token is refused at its end where the
    /// token has been revoked by then ([`sts_core::unit::provided`]).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act_while_not_revoked(&self, jti: &str) {
        let here = self.set.in_realm(&sts_core::realm::current_id());
        here.provided(jti, |row| row.is_none());
    }

    /// How many the ambient realm holds.
    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// The expiry the ambient realm's revocation of `jti` carries.
    pub fn exp_of(&self, jti: &str) -> Option<i64> {
        self.set.get(jti).map(|v| revoked_exp_of(&v))
    }

    /// `revoke()`: in the ambient realm, dated with the latest `exp` anybody
    /// stated. True when newly revoked.
    pub fn revoke(&self, jti: &str, via: &str, exp: i64, now_ms: i64) -> bool {
        if jti.is_empty() {
            return false;
        }
        let first = !self.set.has(jti);
        if first {
            self.make_room(now_ms);
        }
        let exp = exp
            .max(0)
            .max(self.set.get(jti).map(|v| revoked_exp_of(&v)).unwrap_or(0));
        // Why it was revoked stays once it is said (#1590): only this tells a
        // restore elsewhere that the token's grant was revoked.
        let row = if self.by_grant(jti) {
            json!({ "exp": exp, "byGrant": true })
        } else {
            json!({ "exp": exp })
        };
        self.set.set(jti, row);
        self.mark(jti, true);
        tracing::info!(
            "admin: the token with jti {} is revoked ({}). {} revoked in total.",
            jti,
            if via.is_empty() { "unstated" } else { via },
            self.set.len()
        );
        if first {
            let observer = self
                .observer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(tell) = observer {
                tell(jti, if via.is_empty() { "unstated" } else { via });
            }
        }
        first
    }

    /// `revokedByGrant()`: whether the token was revoked with its OAuth
    /// grant.
    // Hot path: asked of each token presented.
    pub fn by_grant(&self, jti: &str) -> bool {
        self.set.get(jti).is_some_and(|row| row["byGrant"] == true)
    }

    /// `restore()`: the non-standard un-revoke, offered for experimenting. A
    /// token of a revoked grant stays revoked.
    pub fn restore(&self, jti: &str) -> bool {
        let was = !self.by_grant(jti) && self.set.delete(jti);
        if was {
            self.mark(jti, false);
        }
        was
    }

    /// `makeRoomForRevocation()`: the expired revocations dropped at the
    /// cap, and nothing else. Answers how many.
    fn make_room(&self, now_ms: i64) -> usize {
        let cap = self.settings.value(keys::OAUTH2_MAX_REVOKED_JTIS).as_int();
        if cap <= 0 || (self.set.len() as i64) < cap {
            return 0;
        }
        let realm_id = realm::current_id();
        let walk = {
            let mut at = self
                .reclaimed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let due = at
                .get(&realm_id)
                .is_none_or(|last| now_ms - last >= RECLAIM_EVERY_MS);
            if due {
                at.insert(realm_id.clone(), now_ms);
            }
            due
        };
        let mut dropped = 0;
        if walk {
            let skew = self.skew_ms();
            for (jti, value) in self.set.entries() {
                let exp = revoked_exp_of(&value);
                if exp > 0 && exp * 1000 + skew <= now_ms {
                    self.set.delete(&jti);
                    dropped += 1;
                }
            }
        }
        if self.set.len() as i64 >= cap {
            let mut logged = self
                .over_cap_logged
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if now_ms - *logged >= 60_000 {
                *logged = now_ms;
                tracing::warn!(
                    "{}admin: the revoked-token register of realm \"{}\" \
                     holds {} revocations, over oauth2.maxRevokedJtis ({}), \
                     with no expired one to drop. Nothing is forgotten: each \
                     goes when its token expires. Raise the setting.",
                    tag(codes::STS_OAUTH_1024),
                    realm_id,
                    self.set.len(),
                    cap
                );
            }
        }
        dropped
    }

    /// The revocation half of `purgeExpiredTokens()`: in every realm, the
    /// revocations whose tokens have expired. Answers how many went.
    pub fn purge_expired(&self, now_ms: i64) -> u64 {
        let mut gone = 0;
        for one in self.lifecycle.registry().list() {
            let id = one.id.clone();
            gone += realm::run_sync(one, || {
                let skew = self.skew_ms();
                self.set.in_realm(&id).retain(|_, value| {
                    let exp = revoked_exp_of(value);
                    exp == 0 || exp * 1000 + skew > now_ms
                })
            }) as u64;
        }
        gone
    }
}

impl sts_core::realm_lifecycle::ForgetsRealm for RevokedTokens {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        self.reclaimed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }
}
