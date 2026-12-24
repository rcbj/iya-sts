// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ACCESS-TOKEN STATUS LIST (`access_token_status.ts`, #432): one list a
//! realm, naming every JWT access token of OAuth and of GNAP by an index, so
//! that a resource server that verifies a token on its own still learns of
//! its revocation (draft-ietf-oauth-status-list).
//!
//! **An index names one live token.** Indexes are random (section 13.2) and
//! handed out from a block a process leases with one claim, so two nodes
//! never hand out the same one. A block is handed out from for five minutes,
//! and its lease outlives every token given an index of it: when the lease
//! ends the indexes are free. An index whose row is live is passed over
//! whatever the lease says, and with units of work the row's own commit
//! refuses a second token on it.
//!
//! Node also releases the blocks of a process that is gone
//! (`oauth2.access-token-block-reap`). Here they lapse, which a list of
//! 16,384 blocks has the room for.
//!
//! **What a bit says is written when the token is revoked**, in a store of
//! the revoked ones, so a list is built from those and not from every live
//! token. An expired index reads VALID: the token is refused by its own
//! `exp`, and the index may be given again.
//!
//! The compressed list is kept until a bit moves or the first of them
//! expires, and its signature until half the `ttl`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::body::Bytes;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_lifecycle::{ForgetsRealm, RealmLifecycle};
use sts_core::realm_store::{
    expiry_field, RealmMap, Reason, Reconcile, StoreHandles, StoreSpec,
};
use sts_core::settings::Settings;
use sts_crypto::random::random_int;
use sts_oauth::js::{string_of, to_number};
use sts_oauth::token_endpoint::{
    Awaited, Signer, StatusEntry, StatusList, StatusRefused,
};
use sts_oid4vc::cose_sign1::{self, Unsigned};
use sts_oid4vc::status_codec::{self as codec, StatusListToken, JWT_TYPE};

/// `/status-lists/access-tokens`, neither protocol's own.
pub const LIST_PATH: &str = "/status-lists/access-tokens";
/// The aggregation of section 9.
pub const AGGREGATION_PATH: &str = "/status-lists";
/// The two stores.
pub const ENTRIES: &str = "access_token_status.entries";
const INVALID: &str = "access_token_status.invalid";

const LIST_SIZE: u64 = 1 << 24;
const BITS: u8 = 1;
const BLOCK_SIZE: u64 = 1024;
const BLOCK_USE_MS: i64 = 300_000;
const BLOCK_ATTEMPTS: usize = 32;
const BLOCK_SCOPE: &str = "oauth2.access-token-status-block";
const CLAIM_SKEW_MS: i64 = 60_000;
/// How many realms' signatures are kept.
const MAX_SIGNED: usize = 1024;

fn locked<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

fn now_ms() -> i64 {
    sts_core::time::now_ms_f64() as i64
}

fn expiry_of(row: &Json) -> i64 {
    row.get("expiresAt").map_or(0.0, to_number) as i64
}

/// Which index a token has, over the rows this process holds.
#[derive(Default)]
struct ByToken(Mutex<HashMap<String, Listed>>);

#[derive(Default)]
struct Listed {
    by: HashMap<String, u64>,
    until: BTreeMap<(i64, String), ()>,
}

impl ByToken {
    // A hot path (every access token): no span.
    fn file(&self, realm: &str, index: &str, row: &Json) {
        let jti = string_of(row.get("jti"));
        let (Ok(index), until) = (index.parse(), expiry_of(row)) else {
            return;
        };
        let now = now_ms();
        if jti.is_empty() || until <= now {
            return;
        }
        let mut all = locked(&self.0);
        let listed = all.entry(realm.to_string()).or_default();
        listed.by.insert(jti.clone(), index);
        listed.until.insert((until, jti), ());
        while let Some(first) = listed.until.first_entry() {
            if first.key().0 > now {
                break;
            }
            let ((_, gone), ()) = first.remove_entry();
            listed.by.remove(&gone);
        }
    }

    fn of(&self, realm: &str, jti: &str) -> Option<u64> {
        locked(&self.0).get(realm)?.by.get(jti).copied()
    }
}

/// A token another node issued is known as its row arrives.
impl Reconcile<Json> for ByToken {
    fn restore(
        &self,
        key: &str,
        incoming: Json,
        _held: Option<&Json>,
        realm: &str,
    ) -> Result<Option<Json>, String> {
        self.file(realm, key, &incoming);
        Ok(Some(incoming))
    }
}

/// How often each realm's bits have moved, here or on another node.
#[derive(Default)]
struct Moved(Mutex<HashMap<String, u64>>);

impl Moved {
    fn note(&self, realm: &str) {
        *locked(&self.0).entry(realm.to_string()).or_default() += 1;
    }

    fn at(&self, realm: &str) -> u64 {
        locked(&self.0).get(realm).copied().unwrap_or(0)
    }
}

impl Reconcile<Json> for Moved {
    fn restore(
        &self,
        _key: &str,
        incoming: Json,
        _held: Option<&Json>,
        realm: &str,
    ) -> Result<Option<Json>, String> {
        self.note(realm);
        Ok(Some(incoming))
    }

    fn remove(
        &self,
        _key: &str,
        _held: Option<&Json>,
        realm: &str,
    ) -> Result<bool, String> {
        self.note(realm);
        Ok(true)
    }
}

/// A block of indexes this process hands out.
struct Lease {
    block: u64,
    until: i64,
    use_until: i64,
    cursor: u64,
    taken: HashSet<u64>,
}

impl Lease {
    fn serves(&self, expires_at: i64) -> bool {
        now_ms() < self.use_until && expires_at + CLAIM_SKEW_MS <= self.until
    }
}

/// A list as it is published, before its signature.
#[derive(Clone)]
struct Packed {
    generation: u64,
    /// The first of its bits to expire.
    until: Option<i64>,
    compressed: Arc<Vec<u8>>,
}

struct Signed {
    of: Arc<Vec<u8>>,
    at: i64,
    token: Bytes,
}

type Leases = HashMap<String, Arc<tokio::sync::Mutex<Option<Lease>>>>;

/// The list of every realm.
pub struct AccessTokenStatus {
    settings: Arc<Settings>,
    registry: Arc<RealmRegistry>,
    claims: Arc<dyn Claims>,
    signer: Arc<dyn Signer>,
    entries: RealmMap<Json>,
    invalid: RealmMap<Json>,
    index: Arc<ByToken>,
    moved: Arc<Moved>,
    leases: Mutex<Leases>,
    // realm: forgotten with it, or one made again under the id would
    // publish the bits of the one before.
    packed: Mutex<HashMap<String, Packed>>,
    // realm: forgotten with it.
    signed: Mutex<HashMap<String, Signed>>,
}

impl ForgetsRealm for AccessTokenStatus {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        locked(&self.index.0).remove(id);
        locked(&self.moved.0).remove(id);
        locked(&self.packed).remove(id);
        let its = format!("{id}|");
        locked(&self.signed).retain(|key, _| !key.starts_with(&its));
    }
}

impl AccessTokenStatus {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        settings: Arc<Settings>,
        registry: Arc<RealmRegistry>,
        claims: Arc<dyn Claims>,
        signer: Arc<dyn Signer>,
    ) -> Arc<AccessTokenStatus> {
        let (index, moved) =
            (Arc::<ByToken>::default(), Arc::<Moved>::default());
        let spec = |handle: &str| StoreSpec {
            expires_at: Some(expiry_field(Some("expiresAt"), 1.0)),
            ..StoreSpec::persisted(handle)
        };
        let status = Arc::new(AccessTokenStatus {
            settings,
            registry,
            claims,
            signer,
            entries: RealmMap::with_reconcile(
                lifecycle,
                handles,
                spec(ENTRIES),
                Some(index.clone()),
            ),
            invalid: RealmMap::with_reconcile(
                lifecycle,
                handles,
                StoreSpec {
                    independent: Some(Reason::new(
                        "a revoked access token stays revoked",
                    )),
                    ..spec(INVALID)
                },
                Some(moved.clone()),
            ),
            index,
            moved,
            leases: Mutex::default(),
            packed: Mutex::default(),
            signed: Mutex::default(),
        });
        lifecycle.forgotten_by(&status);
        status
    }

    fn seconds(&self, key: &str, otherwise: i64) -> i64 {
        let held = self.settings.value_of(key).as_int();
        if held > 0 {
            held
        } else {
            otherwise
        }
    }

    /// `ttlSeconds()`: how long a revocation may take to reach a resource
    /// server that checks on its own.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ttl_s(&self) -> i64 {
        self.seconds("oauth2.accessTokenStatusListTtlS", 60)
    }

    /// `realmBaseOf()`: the realm's base from any base under it, a named
    /// authorization server's included, which publishes the realm's list.
    fn realm_base(&self, any: &str) -> String {
        let pinned = self.settings.value_of("global.publicBaseUrl");
        let origin = match pinned.as_str().trim_end_matches('/') {
            "" => {
                let after = any.find("://").map_or(0, |at| at + 3);
                let end = any[after..].find('/').map(|at| after + at);
                &any[..end.unwrap_or(any.len())]
            }
            pinned => pinned,
        };
        format!("{origin}{}", self.registry.current_prefix())
    }

    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list_uri(&self, base: &str) -> String {
        format!("{}{LIST_PATH}", self.realm_base(base))
    }

    /// `markRevoked()`: the bit of a token that was revoked, or of one that
    /// was restored. Asked of every token that is revoked, and most have no
    /// index.
    // A hot path: no span.
    pub fn mark(&self, jti: &str, is_revoked: bool) {
        let here = realm::current_id();
        let Some(index) = self.index.of(&here, jti) else {
            return;
        };
        let key = index.to_string();
        let row = self.entries.in_realm(&here).get(&key);
        let Some(row) = row.filter(|row| string_of(row.get("jti")) == jti)
        else {
            return;
        };
        let bits = self.invalid.in_realm(&here);
        if is_revoked {
            let until = row["expiresAt"].clone();
            bits.set(&key, json!({ "jti": jti, "expiresAt": until }));
        } else {
            bits.delete(&key);
        }
        self.moved.note(&here);
    }

    /// `packed()`: the realm's list, built where a bit moved since. Work for
    /// a blocking thread: it compresses two megabytes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pack(&self) -> Result<Arc<Vec<u8>>, String> {
        let here = realm::current_id();
        // Before the bits are read: one that moves meanwhile is built again.
        let generation = self.moved.at(&here);
        let now = now_ms();
        let held = locked(&self.packed).get(&here).cloned();
        let fresh = held.filter(|one| {
            one.generation == generation
                && one.until.is_none_or(|until| now < until)
        });
        if let Some(held) = fresh {
            return Ok(held.compressed);
        }
        let mut until = None;
        let mut values = Vec::new();
        for (index, row) in self.invalid.in_realm(&here).entries() {
            let expires = expiry_of(&row);
            let Ok(index) = index.parse::<u64>() else {
                continue;
            };
            if expires <= now || index >= LIST_SIZE {
                continue;
            }
            values.push((index, 1));
            until = Some(until.map_or(expires, |u: i64| u.min(expires)));
        }
        let made = codec::pack_tsl(&values, BITS, LIST_SIZE)
            .and_then(|bytes| codec::compress(&bytes))
            .map_err(|e| e.message)?;
        let made = Packed {
            generation,
            until,
            compressed: Arc::new(made),
        };
        locked(&self.packed).insert(here, made.clone());
        Ok(made.compressed)
    }

    /// The Status List Token over a packed list, as a JWT (section 5.1) or
    /// a CWT (5.2), signed with the realm's key for the configured algorithm.
    #[tracing::instrument(level = "debug", skip_all, fields(cwt))]
    pub async fn token(
        &self,
        base: &str,
        packed: Arc<Vec<u8>>,
        cwt: bool,
    ) -> Result<Bytes, String> {
        let named = self
            .settings
            .value_of("oauth2.accessTokenStatusListSigningAlg");
        let named = Some(named.as_str()).filter(|alg| !alg.is_empty());
        let alg = sts_oauth::token_algorithms::usable_in_realm(
            &self.settings,
            named.unwrap_or("RS256").to_string(),
        );
        // The algorithm is part of it: the setting may have moved.
        let key = format!("{}|{cwt}|{alg}", realm::current_id());
        let (now, ttl) = (now_ms(), self.ttl_s());
        let held = locked(&self.signed).get(&key).and_then(|one| {
            let is_fresh = now - one.at < ttl * 1000 / 2;
            (Arc::ptr_eq(&one.of, &packed) && is_fresh)
                .then(|| one.token.clone())
        });
        if let Some(token) = held {
            return Ok(token);
        }
        let more = format!("{}{AGGREGATION_PATH}", self.realm_base(base));
        let (sub, iat) = (self.list_uri(base), now / 1000);
        let life = self.seconds("oauth2.accessTokenStatusListLifetimeS", 3600);
        let token = StatusListToken {
            sub: &sub,
            iat,
            exp: Some(iat + life),
            ttl: Some(ttl),
            list: codec::StatusList {
                bits: BITS,
                bytes: &[],
                compressed: Some(&packed),
                aggregation_uri: Some(&more),
            },
        };
        let made = if cwt {
            let unsigned = |kid: &str| -> Result<Unsigned, String> {
                token.cwt(&alg, None, kid).map_err(|e| e.message)
            };
            let octets = |kid: &str| Ok(unsigned(kid)?.to_be_signed());
            let (kid, signature) =
                self.signer.sign_octets(&alg, &octets).await?;
            let whole = unsigned(&kid)?.with_signature(signature);
            Bytes::from(cose_sign1::tagged(whole).map_err(|e| e.message)?)
        } else {
            let claims = token.jwt_payload().map_err(|e| e.message)?;
            let claims = claims.as_object().cloned().unwrap_or_default();
            Bytes::from(self.signer.sign(&claims, JWT_TYPE, &alg).await?)
        };
        let mut all = locked(&self.signed);
        if all.len() >= MAX_SIGNED {
            all.retain(|_, one| now - one.at < ttl * 1000 / 2);
        }
        if all.len() < MAX_SIGNED {
            all.insert(
                key,
                Signed {
                    of: packed,
                    at: now,
                    token: made.clone(),
                },
            );
        }
        Ok(made)
    }

    fn is_free(&self, realm: &str, index: u64) -> bool {
        let row = self.entries.in_realm(realm).get(&index.to_string());
        row.is_none_or(|row| expiry_of(&row) <= now_ms())
    }

    fn pick(&self, realm: &str, lease: &mut Lease) -> Option<u64> {
        let first = lease.block * BLOCK_SIZE;
        for step in 0..BLOCK_SIZE {
            let offset = (lease.cursor + step) % BLOCK_SIZE;
            let index = first + offset;
            if !lease.taken.contains(&index) && self.is_free(realm, index) {
                lease.cursor = (offset + 1) % BLOCK_SIZE;
                lease.taken.insert(index);
                return Some(index);
            }
        }
        None
    }

    /// `leaseBlockNow()`: long enough for this token, and for one of the
    /// longest lifetime that is configured.
    async fn lease(
        &self,
        realm: &str,
        expires_at: i64,
    ) -> Result<Lease, StatusRefused> {
        let not_asked = |why: String| {
            tracing::error!(
                "{}access_token_status: the claim store could not be asked \
                 for a block of indexes ({why}), so the access token is not \
                 minted.",
                tag(codes::STS_OAUTH_0816)
            );
            StatusRefused {
                code: codes::STS_OAUTH_0816,
                why: "no access-token status index could be allocated: the \
                      claim store could not be asked"
                    .to_string(),
            }
        };
        let random = |most: u64| {
            random_int(0, most).map_err(|e| not_asked(e.to_string()))
        };
        let now = now_ms();
        let life = ["oauth2.accessTokenTtlS", "gnap.accessTokenLifetimeS"]
            .iter()
            .map(|key| self.settings.value_of(key).as_int() * 1000)
            .fold(expires_at - now, i64::max);
        let ttl = BLOCK_USE_MS + life + CLAIM_SKEW_MS;
        for _ in 0..BLOCK_ATTEMPTS {
            let block = random(LIST_SIZE / BLOCK_SIZE)?;
            let name = block.to_string();
            let claimed =
                self.claims.claim(BLOCK_SCOPE, &name, realm, ttl as f64);
            match claimed.await {
                Ok(_) => {
                    return Ok(Lease {
                        block,
                        until: now + ttl,
                        use_until: now + BLOCK_USE_MS,
                        cursor: random(BLOCK_SIZE)?,
                        taken: HashSet::new(),
                    })
                }
                Err(ClaimRefused::Held) => {}
                Err(ClaimRefused::Store(why)) => return Err(not_asked(why)),
            }
        }
        Err(AccessTokenStatus::full())
    }

    fn full() -> StatusRefused {
        tracing::error!(
            "{}access_token_status: no free index was found, so the access \
             token is not minted; the list of {LIST_SIZE} is nearly full.",
            tag(codes::STS_OAUTH_0817)
        );
        StatusRefused {
            code: codes::STS_OAUTH_0817,
            why: "no access-token status index could be allocated: the list \
                  is full"
                .to_string(),
        }
    }

    async fn allocated(
        &self,
        wanted: &StatusEntry<'_>,
    ) -> Result<(u64, String), StatusRefused> {
        let here = realm::current_id();
        let now = now_ms();
        let expires = if wanted.expires_at_ms > now {
            wanted.expires_at_ms
        } else {
            now + 3_600_000
        };
        let held = locked(&self.leases)
            .entry(here.clone())
            .or_default()
            .clone();
        // Held while a block is leased: who comes meanwhile takes from it.
        let mut held = held.lock().await;
        for _ in 0..2 {
            if !held.as_ref().is_some_and(|lease| lease.serves(expires)) {
                *held = Some(self.lease(&here, expires).await?);
            }
            let lease = held.as_mut();
            let Some(index) = lease.and_then(|l| self.pick(&here, l)) else {
                *held = None;
                continue;
            };
            let row = json!({ "jti": wanted.jti, "kind": wanted.kind,
                "expiresAt": expires, "allocatedAt": now });
            let key = index.to_string();
            self.index.file(&here, &key, &row);
            self.entries.in_realm(&here).set(&key, row);
            return Ok((index, self.list_uri(wanted.base)));
        }
        Err(AccessTokenStatus::full())
    }
}

impl StatusList for AccessTokenStatus {
    fn allocate<'a>(
        &'a self,
        wanted: StatusEntry<'a>,
    ) -> Awaited<'a, Result<(u64, String), StatusRefused>> {
        Box::pin(async move { self.allocated(&wanted).await })
    }
}
