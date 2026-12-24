// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The register of every JWT this service mints (`common/admin_stats.js`'s
//! `recordJwt()` and `revokeWhere()`), in Node's store and Node's shape:
//! `admin_stats.tokens`, one row per `jti`, each row the record
//! `recordJwt()` writes member for member, so a 1.x install's register is
//! read here and Node reads this one's.
//!
//! What a revocation writes is [`RevokedTokens`]'s (`revokedJtis`), and the
//! row is marked `revoked` beside it unless the revocation only supersedes
//! the token (`how.superseded`), as Node marks it.
//!
//! [`SessionTokens`] is the session core's `Records::revoke_session_tokens`
//! (`authn.ts`'s `dropSession()` predicate): a session's access tokens where
//! sign-out revokes them (`mode.revokesAccessTokensAtSignOut()`), and its
//! refresh tokens unless granted with `offline_access` to a client that is
//! not one of the hosted surfaces — and only where
//! `oauth2.revokeRefreshOnLogout` holds for the client.
//!
//! Node files the register by person, session, client and bound key
//! (`indexBy`) and holds it on demand; a store of this runtime's size scans
//! it, which finds the same rows.

use std::sync::{Arc, OnceLock};

use serde_json::{json, Value as Json};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    expiry_field, OnConflict, RealmMap, Reason, Retain, StoreHandles, StoreSpec,
};
use sts_core::settings::Settings;
use sts_core::unit;
use sts_crypto::{b64, jws_alg::Hash};

use crate::grant_signals::{ended_by, Act, GrantObserver};
use crate::revocation::RevokedTokens;
use crate::token_index::{detail_types, TokenIndex, CARRIED_MAX};

/// The store's handle.
pub const HANDLE: &str = "admin_stats.tokens";

/// The sessions a sign-out ended together with their access tokens:
/// `{ exp, at }`, by session. This service's own store, with no counterpart
/// in the Node service.
pub const SIGNED_OUT: &str = "oauth2.signedOutSessions";

/// How long the longest access token issued in a realm lives: one row,
/// `{ s, until }`. The lifetime is each client's own setting, and no sign-out
/// could ask every client.
pub const LONGEST: &str = "oauth2.longestAccessToken";
const LONGEST_KEY: &str = "issued";

/// `HOSTED_SURFACE_CLIENT_IDS` (`common/applications.js`).
pub const HOSTED_SURFACE_CLIENT_IDS: [&str; 4] = [
    "sts-admin-console",
    "sts-user-portal",
    "sts-report",
    "sts-debugger-ui",
];

/// `REVOCABLE_KINDS`.
const REVOCABLE_KINDS: [&str; 4] = [
    "access_token",
    "id_token",
    "refresh_token",
    "gnap_access_token",
];

/// `kindOfTyp()`.
fn kind_of_typ(typ: &str) -> String {
    match typ {
        "Bearer" => "access_token".into(),
        "Refresh" => "refresh_token".into(),
        "UserInfo" => "userinfo_response".into(),
        "oauth-authz-req+jwt" => "request_object".into(),
        "GNAP" => "gnap_access_token".into(),
        other => format!(
            "other (typ={})",
            if other.is_empty() { "none" } else { other }
        ),
    }
}

fn token_kinds() -> [&'static str; 6] {
    [
        "id_token",
        "access_token",
        "refresh_token",
        "userinfo_response",
        "request_object",
        "gnap_access_token",
    ]
}

/// `claimText()`.
fn claim_text(v: Option<&Json>) -> String {
    match v {
        Some(Json::String(s)) => s.clone(),
        Some(Json::Number(n)) => n.to_string(),
        Some(Json::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn or_text(v: Option<&Json>) -> String {
    match v {
        None | Some(Json::Null) | Some(Json::Bool(false)) => String::new(),
        Some(Json::String(s)) => s.clone(),
        other => crate::js::string_of(other),
    }
}

fn or_zero(v: Option<&Json>) -> Json {
    match v {
        Some(Json::Number(n)) if n.as_f64() != Some(0.0) => {
            Json::Number(n.clone())
        }
        _ => json!(0),
    }
}

/// The largest `authorization_details` a record keeps (`common/properties.ts`,
/// as the next two).
const DETAILS_MAX_BYTES: usize = 2048;
const SIGNED_HEADER_MAX: usize = 4096;
const SIGNED_KID_MAX: usize = 256;

fn some(list: &Vec<Json>) -> bool {
    !list.is_empty()
}

/// `claimNames()`: the names of a claim, as many as are kept.
fn names(claim: Option<&Json>) -> Vec<String> {
    let fits =
        |one: &&str| !one.is_empty() && one.encode_utf16().count() <= 512;
    let kept = |all: Vec<&str>| {
        let all = all.into_iter().filter(fits).take(CARRIED_MAX);
        all.map(str::to_string).collect()
    };
    match claim {
        Some(Json::Array(list)) => {
            kept(list.iter().filter_map(Json::as_str).collect())
        }
        Some(Json::String(text)) => kept(text.split_whitespace().collect()),
        _ => Vec::new(),
    }
}

/// `claimOverflows()`: more names than are kept, or a claim that was moved
/// out of the token.
fn over(payload: &Json, name: &str) -> bool {
    match payload.get(name) {
        Some(Json::Array(list)) => list.len() > CARRIED_MAX,
        Some(Json::String(text)) => {
            text.split_whitespace().count() > CARRIED_MAX
        }
        _ => payload["_claim_names"].get(name).is_some(),
    }
}

/// `signingKidOf()`: the key id in a JWS's own protected header, `""` where
/// it states none or nothing reads.
fn signing_kid(signed: &str) -> String {
    let head = signed.split_once('.').map_or("", |(head, _)| head);
    if head.is_empty() || head.len() > SIGNED_HEADER_MAX {
        return String::new();
    }
    let header = match crate::js::node_segment_json(head) {
        Ok(header) => header,
        Err(why) => {
            tracing::debug!("the token states no key id: {why}");
            return String::new();
        }
    };
    if crate::js::truthy(header.get("enc")) {
        return String::new();
    }
    let kid = header.get("kid").and_then(Json::as_str).unwrap_or("");
    kid.chars().take(SIGNED_KID_MAX).collect()
}

/// The row of the longer lifetime, and of the later of two alike.
fn longer(one: &Json, other: &Json) -> Json {
    let of = |row: &Json| {
        ["s", "until"]
            .map(|name| row.get(name).map_or(0.0, crate::js::to_number))
    };
    if of(one) >= of(other) {
        one.clone()
    } else {
        other.clone()
    }
}

/// The session an access token was issued on; empty for any other token.
fn session_of(record: &Json) -> String {
    if or_text(record.get("typ")) != "Bearer" {
        return String::new();
    }
    or_text(record.get("sessionId"))
}

/// Whether the note of a sign-out ends the token. What an `offline_access`
/// grant is refreshed to afterwards names the session too, and outlives it
/// by design; and an administrator may have restored the token.
fn ends(note: Option<&Json>, record: &Json) -> bool {
    let Some(note) = note else {
        return false;
    };
    let number =
        |of: &Json, name: &str| of.get(name).map_or(0.0, crate::js::to_number);
    let refreshed_since = or_text(record.get("grant")) == "refresh_token"
        && number(record, "issuedAt") > number(note, "at");
    !refreshed_since && record.get("restored") != Some(&Json::Bool(true))
}

/// What a token was issued under (`recordJwt()`'s `context`).
#[derive(Debug, Clone, Default)]
pub struct IssuedUnder {
    pub kind: String,
    pub grant: String,
    pub session_id: String,
    pub session_authenticated: bool,
    pub set_id: String,
    pub grant_id: String,
    pub grant_refresh: bool,
    pub cert_spki: String,
    /// The grant a refreshed chain descends from; empty for any other.
    pub origin_grant: String,
}

/// `admin_stats.tokens`.
pub struct TokenRegister {
    tokens: RealmMap<Json>,
    revoked: Arc<RevokedTokens>,
    index: Arc<TokenIndex>,
    signed_out: RealmMap<Json>,
    longest: RealmMap<Json>,
    settings: Arc<Settings>,
    grants: OnceLock<GrantObserver>,
}

impl TokenRegister {
    /// Names who writes the bit of a revoked token in the access-token
    /// status list, once, at start.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mark_revoked_with(
        &self,
        marker: Box<dyn Fn(&str, bool) + Send + Sync>,
    ) {
        self.revoked.set_marker(marker);
    }

    /// Names who is told of a grant that ended, once, at start.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn tell_of_grants(&self, observer: GrantObserver) {
        if self.grants.set(observer).is_err() {
            tracing::warn!("the register of tokens has its observer already");
        }
    }

    /// Declares the store.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        lifecycle: &Arc<RealmLifecycle>,
        handles: &Arc<StoreHandles>,
        settings: Arc<Settings>,
        revoked: Arc<RevokedTokens>,
    ) -> Arc<TokenRegister> {
        let keep = settings.clone();
        let spec = StoreSpec {
            retain: Retain::Keep,
            // Two replays of one code revoke the same tokens at once.
            on_conflict: OnConflict::LaterStands(Reason::new(
                "the one change made to a record is the note that its token \
                 is revoked, and the revocation itself is in \
                 admin_stats.revokedJtis",
            )),
            expires_at: Some(Arc::new(move |record: &Json, _key: &str| {
                let exp = record.get("exp").map_or(0.0, crate::js::to_number);
                let skew = keep.value_of("oauth2.clockSkewS").as_int().max(0);
                let hold = keep
                    .value_of("oauth2.expiredTokenRetentionS")
                    .as_int()
                    .max(0);
                (exp > 0.0).then(|| (exp + (skew + hold) as f64) * 1000.0)
            })),
            ..StoreSpec::persisted(HANDLE)
        };
        let index = Arc::new(TokenIndex::default());
        Arc::new(TokenRegister {
            tokens: RealmMap::with_reconcile(
                lifecycle,
                handles,
                spec,
                Some(index.clone()),
            ),
            index,
            revoked,
            // A row of the sign-out's own unit: a session that a refused
            // sign-out left live keeps its tokens.
            signed_out: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    expires_at: Some(expiry_field(Some("exp"), 1000.0)),
                    ..StoreSpec::persisted(SIGNED_OUT)
                },
            ),
            longest: RealmMap::new(
                lifecycle,
                handles,
                StoreSpec {
                    expires_at: Some(expiry_field(Some("until"), 1000.0)),
                    merge_row: Some(Arc::new(longer)),
                    ..StoreSpec::persisted(LONGEST)
                },
            ),
            settings,
            grants: OnceLock::new(),
        })
    }

    /// `recordJwt(payload, signed, context)`: the record, filed under its
    /// `jti`. `now_ms` is `issuedAt`.
    /// `tokens.size` and `revokedJtis.size` (`admin_stats.js`'s snapshot):
    /// the tokens the register holds in a realm, and the jtis on the
    /// AMBIENT realm's revoked list — the realm the dashboard is asked in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn held_in(&self, realm: &str) -> (usize, usize) {
        (self.tokens.in_realm(realm).len(), self.revoked.len())
    }

    /// Every record the register holds in a realm (`tokens.forEach()`), for
    /// the console's views (#444, phase 5, the `apis3` slice).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn records_in(&self, realm: &str) -> Vec<Json> {
        self.tokens
            .in_realm(realm)
            .entries()
            .into_iter()
            .map(|(_, v)| v)
            .collect()
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record_jwt(
        &self,
        realm: &str,
        payload: &Json,
        signed: &str,
        under: &IssuedUnder,
        now_ms: i64,
    ) -> Json {
        let typ = or_text(payload.get("typ"));
        let kind = if token_kinds().contains(&under.kind.as_str()) {
            under.kind.clone()
        } else {
            kind_of_typ(&typ)
        };
        let jti = or_text(payload.get("jti"));
        let aud = payload.get("aud");
        let first_aud = match aud {
            Some(Json::Array(list)) => or_text(list.first()),
            other => or_text(other),
        };
        let client = {
            let c = or_text(payload.get("client_id"));
            if !c.is_empty() {
                c
            } else {
                let azp = or_text(payload.get("azp"));
                if azp.is_empty() {
                    first_aud
                } else {
                    azp
                }
            }
        };
        let username = {
            let u = or_text(payload.get("username"));
            let p = or_text(payload.get("preferred_username"));
            if !u.is_empty() {
                u
            } else if !p.is_empty() {
                p
            } else if under.grant == "client_credentials" {
                or_text(payload.get("client_id"))
            } else {
                String::new()
            }
        };
        let cnf = payload.get("cnf");
        let x5t = or_text(cnf.and_then(|c| c.get("x5t#S256")));
        let mut record = json!({
            "key": jti,
            "jti": jti,
            "kind": kind,
            "typ": typ,
            "revocable": !jti.is_empty()
                && REVOCABLE_KINDS.contains(&kind.as_str()),
            "sub": claim_text(payload.get("sub")),
            "iss": or_text(payload.get("iss")),
            "username": username,
            "client_id": client,
            "audience": match aud {
                Some(Json::Array(list)) => list.iter()
                    .map(|a| crate::js::string_of(Some(a)))
                    .collect::<Vec<_>>().join(" "),
                other => or_text(other),
            },
            "scope": or_text(payload.get("scope")),
            "jkt": or_text(cnf.and_then(|c| c.get("jkt"))),
            "x5t": x5t,
            "x5tSpki": if x5t.is_empty() { "" } else { under.cert_spki.as_str() },
            "iat": or_zero(payload.get("iat")),
            "nbf": or_zero(payload.get("nbf")),
            "exp": or_zero(payload.get("exp")),
            "sessionId": under.session_id,
            "sessionAuthenticated": under.session_authenticated,
            "setId": under.set_id,
            "grant": under.grant,
            "grantId": under.grant_id,
            "grantRefresh": under.grant_refresh,
            "issuedAt": now_ms,
            "revoked": false,
            "revokedAt": 0,
            "revokedVia": "",
            "length": signed.encode_utf16().count(),
        });
        self.carries(&mut record, payload, signed, now_ms);
        // Only on a refresh, so every other row is the shape it always was.
        if !under.origin_grant.is_empty() {
            record["originGrant"] = json!(under.origin_grant);
        }
        if !jti.is_empty() {
            self.note_lifetime(realm, &record);
            self.index.file(realm, &jti, &record, now_ms);
            self.tokens.in_realm(realm).set(&jti, record.clone());
        }
        record
    }

    /// `stats.isRevoked(jti)`: in the ambient realm's revoked-token
    /// register, or issued on a session that was signed out. Every door asks
    /// here, and both answers are look-ups in rows this process holds.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn is_revoked(&self, jti: &str) -> bool {
        self.revoked.is_revoked(jti) || self.ended_with_its_session(jti)
    }

    /// [`crate::revocation::RevokedTokens::act_while_not_revoked`], and the
    /// session it was issued on not signed out by then.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act_while_not_revoked(&self, jti: &str) {
        self.revoked.act_while_not_revoked(jti);
        let realm = sts_core::realm::current_id();
        let record = self.tokens.in_realm(&realm).get(jti);
        if let Some(record) = record.filter(|r| !session_of(r).is_empty()) {
            let sid = session_of(&record);
            self.signed_out
                .in_realm(&realm)
                .provided(&sid, move |note| !ends(note, &record));
        }
    }

    // THE SIGN-OUT IS THE REVOCATION. A token bought on another node just
    // before it may reach the register after the sign-out looked there, and
    // the process that would look again may be gone.
    fn ended_with_its_session(&self, jti: &str) -> bool {
        let realm = sts_core::realm::current_id();
        let Some(record) = self.tokens.in_realm(&realm).get(jti) else {
            return false;
        };
        let sid = session_of(&record);
        !sid.is_empty()
            && ends(
                self.signed_out.in_realm(&realm).get(&sid).as_ref(),
                &record,
            )
    }

    // What an authorization taken away is matched against, what a policy is
    // asked about again, and the key that signed it, all off the token's own
    // claims. A token with more names than are kept says it carries unknown
    // ones: it is revoked with any of them rather than kept on a guess.
    fn carries(
        &self,
        record: &mut Json,
        payload: &Json,
        signed: &str,
        now_ms: i64,
    ) {
        let claim = |key: &str, default: &str| {
            let named = self.settings.value_of(key).as_str().to_string();
            if named.is_empty() {
                default.to_string()
            } else {
                named
            }
        };
        let of = |name: &str| (names(payload.get(name)), over(payload, name));
        let (roles, roles_unknown) = of(&claim("roles.claimName", "roles"));
        let (groups, groups_unknown) = of(&claim("groups.claimName", "groups"));
        record["roles"] = json!(roles);
        record["groups"] = json!(groups);
        record["rolesUnknown"] = json!(roles_unknown);
        record["groupsUnknown"] = json!(groups_unknown);
        // When the claims were read, not when the token was recorded: to the
        // second, which errs early.
        let iat = payload.get("iat").map_or(0.0, crate::js::to_number) as i64;
        let read = if iat > 0 { iat * 1000 } else { now_ms };
        record["claimsAt"] = json!(read.min(now_ms));
        let details = payload.get("authorization_details");
        let details = details.filter(|d| d.as_array().is_some_and(some));
        let written = details.map(Json::to_string).unwrap_or_default();
        let length = written.encode_utf16().count();
        let kept = details.filter(|_| length <= DETAILS_MAX_BYTES);
        record["authorizationDetails"] = json!(kept);
        record["detailTypes"] = json!(detail_types(payload));
        record["detailsDigest"] = json!(if written.is_empty() {
            String::new()
        } else {
            b64::encode(&Hash::Sha256.digest(written.as_bytes()))
        });
        record["detailsUnknown"] = json!(details.is_some() && kept.is_none());
        let acr = payload.get("acr").and_then(Json::as_str).unwrap_or("");
        record["acr"] = json!(acr.chars().take(512).collect::<String>());
        record["amr"] = json!(names(payload.get("amr")));
        record["kid"] = json!(signing_kid(signed));
    }

    fn longest_issued(&self, realm: &str, now: i64) -> i64 {
        let held = self.longest.in_realm(realm).get(LONGEST_KEY);
        let number = |of: &Json, name: &str| {
            of.get(name).map_or(0.0, crate::js::to_number) as i64
        };
        held.filter(|row| number(row, "until") > now)
            .map_or(0, |row| number(&row, "s"))
    }

    // Written when a longer one is issued, and once in a lifetime of the
    // longest while it is still being issued: a realm that shortens its
    // tokens forgets the old length with the last of the old ones.
    fn note_lifetime(&self, realm: &str, record: &Json) {
        let number =
            |name: &str| record.get(name).map_or(0.0, crate::js::to_number);
        let (iat, exp) = (number("iat") as i64, number("exp") as i64);
        let life = exp - iat;
        if session_of(record).is_empty() || iat <= 0 || life <= 0 {
            return;
        }
        let view = self.longest.in_realm(realm);
        let until = view
            .get(LONGEST_KEY)
            .and_then(|row| row.get("until").map(crate::js::to_number))
            .unwrap_or(0.0) as i64;
        let held = self.longest_issued(realm, iat);
        if life > held || (life == held && exp > until) {
            view.set(LONGEST_KEY, json!({ "s": life, "until": exp + life }));
        }
    }

    /// Notes that a sign-out ended a session with its access tokens, in the
    /// sign-out's own unit.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn session_signed_out(&self, realm: &str, sid: &str, now_ms: i64) {
        if sid.is_empty() {
            return;
        }
        let now = now_ms / 1000;
        let asked = |key: &str| self.settings.value_of(key).as_int().max(0);
        let life = self
            .longest_issued(realm, now)
            .max(asked("oauth2.accessTokenTtlS"));
        let exp = now + life + asked("oauth2.clockSkewS");
        self.signed_out
            .in_realm(realm)
            .set(sid, json!({ "exp": exp, "at": now_ms }));
    }

    /// One record.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn get(&self, realm: &str, jti: &str) -> Option<Json> {
        self.tokens.in_realm(realm).get(jti)
    }

    /// `revoke(jti, via, how)`: into the revoked-token register, and the
    /// record marked unless superseded. True the first time.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn revoke(
        &self,
        realm: &str,
        jti: &str,
        via: &str,
        act: Act<'_>,
        now_ms: i64,
    ) -> bool {
        if jti.is_empty() {
            return false;
        }
        let view = self.tokens.in_realm(realm);
        let held = view.get(jti);
        let exp = held
            .as_ref()
            .and_then(|r| r.get("exp"))
            .map_or(0.0, crate::js::to_number) as i64;
        // The revoked-token register is the AMBIENT realm's, as every
        // caller here runs in the realm it names.
        let first = self.revoked.revoke(jti, via, exp, now_ms);
        if let (true, Some(record), Some(tell)) =
            (first, &held, self.grants.get())
        {
            if let Some(ended) = ended_by(record, via, act) {
                tell(ended);
            }
        }
        if let (Some(mut record), false) = (held, act.superseded) {
            if record.get("revokedAt").map_or(0.0, crate::js::to_number) == 0.0
            {
                record["revokedAt"] = json!(now_ms);
            }
            if or_text(record.get("revokedVia")).is_empty() {
                record["revokedVia"] =
                    json!(if via.is_empty() { "unstated" } else { via });
            }
            record["revoked"] = json!(true);
            view.set(jti, record);
        }
        first
    }

    /// `revokedByGrant()`: whether the token was revoked with its grant.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn revoked_by_grant(&self, jti: &str) -> bool {
        self.revoked.by_grant(jti)
    }

    /// `restore()`: whether the token had been revoked. No authorization
    /// server can undo a revocation; this one is for experimenting.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn restore(&self, realm: &str, jti: &str) -> bool {
        if self.revoked.by_grant(jti) {
            return false;
        }
        let was = self.revoked.restore(jti);
        let view = self.tokens.in_realm(realm);
        if let Some(mut record) = view.get(jti) {
            record["restored"] = json!(true);
            record["revoked"] = json!(false);
            record["revokedAt"] = json!(0);
            record["revokedVia"] = json!("");
            view.set(jti, record);
        }
        was
    }

    /// `revokeWhere(predicate, via)`: every revocable, unrevoked record the
    /// predicate holds of, revoked; the count.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn revoke_where(
        &self,
        realm: &str,
        predicate: &dyn Fn(&Json) -> bool,
        via: &str,
        act: Act<'_>,
        now_ms: i64,
    ) -> usize {
        let found = self.tokens.in_realm(realm).entries();
        self.revoke_those(realm, found, predicate, via, act, now_ms)
    }

    /// `revokeFiledUnder()`: the same of the records filed under index keys
    /// ([`crate::token_index`]), and of no other, that a verifier would
    /// still accept by their dates. The cost is what is filed there.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn revoke_filed_under(
        &self,
        realm: &str,
        keys: &[String],
        predicate: &dyn Fn(&Json) -> bool,
        via: &str,
        act: Act<'_>,
        now_ms: i64,
    ) -> usize {
        let rows = self.tokens.in_realm(realm);
        let skew = self.settings.value_of("oauth2.clockSkewS").as_int();
        let found = self
            .index
            .under(realm, keys)
            .into_iter()
            .filter_map(|jti| rows.get(&jti).map(|record| (jti, record)))
            .filter(|(_, record)| {
                let exp =
                    record.get("exp").map_or(0.0, crate::js::to_number) as i64;
                exp <= 0 || (exp + skew) * 1000 > now_ms
            })
            .collect();
        self.revoke_those(realm, found, predicate, via, act, now_ms)
    }

    /// `tokensPage()`: a page of a realm's records after a cursor, and the
    /// next cursor, '' after the last.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn page(
        &self,
        realm: &str,
        after: &str,
        most: usize,
    ) -> (Vec<Json>, String) {
        let (page, next) = self.index.page(realm, after, most);
        let rows = self.tokens.in_realm(realm);
        (page.iter().filter_map(|jti| rows.get(jti)).collect(), next)
    }

    fn revoke_those(
        &self,
        realm: &str,
        found: Vec<(String, Json)>,
        predicate: &dyn Fn(&Json) -> bool,
        via: &str,
        act: Act<'_>,
        now_ms: i64,
    ) -> usize {
        let of_them = found.into_iter().filter(|(_, r)| {
            r.get("revocable") == Some(&Json::Bool(true))
                && r.get("revoked") != Some(&Json::Bool(true))
                && predicate(r)
        });
        of_them
            .map(|(key, r)| match or_text(r.get("jti")) {
                jti if jti.is_empty() => key,
                jti => jti,
            })
            .filter(|jti| self.revoke(realm, jti, via, act, now_ms))
            .count()
    }
}

/// The session core's revocation at sign-out, over the register; the
/// identity register's other door, `recordAuthentication()`, is
/// `inner`'s (`admin_stats.js`'s, another slice's).
pub struct SessionTokens {
    pub inner: Option<Arc<dyn sts_authn::ports::Records>>,
    pub register: Arc<TokenRegister>,
    /// `oauth2.revokeRefreshOnLogout` for a client
    /// (`applications.settingFor()`).
    pub revoke_refresh_on_logout: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    pub now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl SessionTokens {
    /// `dropSession()`'s `revokeWhere()`.
    #[tracing::instrument(level = "debug", skip(self, opts, _tags))]
    pub fn revoke_session_tokens(
        &self,
        sid: &str,
        revokes_access: bool,
        reason: &str,
        opts: &Json,
        _tags: &[String],
    ) -> usize {
        let realm = sts_core::realm::current_id();
        let refresh_on_logout = self.revoke_refresh_on_logout.clone();
        let predicate = move |record: &Json| -> bool {
            if or_text(record.get("sessionId")) != sid {
                return false;
            }
            let typ = or_text(record.get("typ"));
            if typ == "Bearer" {
                return revokes_access;
            }
            let client = or_text(record.get("client_id"));
            typ == "Refresh"
                && (!or_text(record.get("scope"))
                    .split_whitespace()
                    .any(|s| s == "offline_access")
                    || HOSTED_SURFACE_CLIENT_IDS.contains(&client.as_str()))
                && refresh_on_logout(&client)
        };
        // The sign-out says who signed out.
        let entity = or_text(opts.get("initiatingEntity"));
        let act = Act::by(&entity);
        if revokes_access {
            self.register
                .session_signed_out(&realm, sid, (self.now_ms)());
            if unit::inside() {
                self.revoke_again_once_ended(&realm, sid, reason, &entity);
            }
        }
        self.register.revoke_filed_under(
            &realm,
            &[format!("sid:{sid}")],
            &predicate,
            reason,
            act,
            (self.now_ms)(),
        )
    }

    // A CODE REDEEMED WHILE THE SIGN-OUT RAN. A redemption that commits
    // after the sign-out is refused, because its session has gone. One that
    // committed before it was not here to be found, and is once the
    // sign-out is stored: its tokens are looked for again then. They are
    // refused without that ([`TokenRegister::session_signed_out`]); this
    // puts them among the revoked, for the lists and the receivers. The
    // person's sign-out is never refused for what an application did.
    fn revoke_again_once_ended(
        &self,
        realm: &str,
        sid: &str,
        reason: &str,
        entity: &str,
    ) {
        let (register, now) = (self.register.clone(), self.now_ms.clone());
        let [realm, sid, reason, entity] =
            [realm, sid, reason, entity].map(str::to_string);
        unit::after_commit(move || {
            let of_it = |row: &Json| {
                or_text(row.get("typ")) == "Bearer"
                    && or_text(row.get("sessionId")) == sid
            };
            let act = Act::by(&entity);
            let late = register.revoke_filed_under(
                &realm,
                &[format!("sid:{sid}")],
                &of_it,
                &reason,
                act,
                now(),
            );
            if late > 0 {
                tracing::info!(
                    "oauth2: {late} token(s) issued on session {sid} while \
                     it was being ended were revoked with it."
                );
            }
        });
    }
}

impl sts_authn::ports::Records for SessionTokens {
    fn record_authentication(
        &self,
        record: &Json,
        request: Option<&sts_authn::ports::Request>,
    ) {
        if let Some(inner) = &self.inner {
            inner.record_authentication(record, request);
        }
    }

    /// `admin_stats.recordAccountChoice()` (#561), forwarded as
    /// `record_authentication` is: the token register only owns
    /// revocation, and the counts belong to whatever it wraps.
    fn note_key_enrolled(&self, username: &str) {
        if let Some(inner) = &self.inner {
            inner.note_key_enrolled(username);
        }
    }

    fn note_activity(&self, username: &str, subject: &str) {
        if let Some(inner) = &self.inner {
            inner.note_activity(username, subject);
        }
    }

    fn record_account_choice(&self, kind: &str, n: Option<u64>) {
        if let Some(inner) = &self.inner {
            inner.record_account_choice(kind, n);
        }
    }

    fn revoke_session_tokens(
        &self,
        sid: &str,
        revokes_access: bool,
        reason: &str,
        opts: &Json,
        tags: &[String],
    ) -> usize {
        SessionTokens::revoke_session_tokens(
            self,
            sid,
            revokes_access,
            reason,
            opts,
            tags,
        )
    }
}
