// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oidfed/federation_keys.ts`: a realm's Federation Entity Keys (OpenID
//! Federation 1.1, 3.1.1, 8.7, 11) — a table of its own, apart from the
//! protocol signing keys, rotated with overlap, and every retired key kept
//! for the Historical Keys endpoint.
//!
//! The rows are pure here: what each step makes of a table. Making a key is
//! work for a crypto thread, and reading, sealing and writing the rows is
//! the runtime's.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_credentials::js::{self, Object};
use sts_crypto::b64;
use sts_crypto::error::{CryptoError, CryptoResult};
use sts_crypto::jws::generate_key;
use sts_crypto::jws_alg::{Family, Hash, JwsAlg};
use sts_crypto::keys::{JwsKey, Material};

use crate::refused::Denied;
use crate::text::{as_object, count, field, iso};

/// The label a private key is sealed under.
pub const SEAL_LABEL: &str = "oidfed-key";
/// The scheduler job that rotates on schedule, in product mode.
pub const ROTATE_JOB: &str = "oidfed.key-rotate";
/// The scheduler job that rotates by hand, in every mode.
pub const ROTATE_NOW_JOB: &str = "oidfed.key-rotate-now";
/// The used-once value that lets one node of a cluster mint.
pub const MINT_SCOPE: &str = "oidfed.key-mint";
/// The revocation reasons of 8.7.3.
pub const REASONS: [&str; 3] = ["unspecified", "compromised", "superseded"];

const ROW_VERSION: f64 = 1.0;
const FALLBACK: &str = "ES256";
const DAY_MS: f64 = 86_400_000.0;

/// Whether a Federation Entity Key is made for an algorithm: the curves,
/// ML-DSA and the composites, never RSA.
#[tracing::instrument(level = "debug")]
pub fn is_offered(alg: &str) -> bool {
    JwsAlg::by_name(alg).is_some_and(|row| match row.family {
        Family::Ec { .. } => alg != "ES256K",
        Family::EdDsa | Family::MlDsa { .. } | Family::Composite(_) => true,
        _ => false,
    })
}

/// The algorithm a new key is made for, of the one the settings come to.
// A hot path, a comparison; no span.
pub fn algorithm(usable: &str) -> &str {
    if is_offered(usable) {
        usable
    } else {
        FALLBACK
    }
}

/// A key that was made, its private half as the row holds it before it is
/// sealed.
pub struct Made {
    pub alg: String,
    pub public_jwk: Json,
    pub private_text: String,
}

fn thumbprint(jwk: &Json) -> CryptoResult<String> {
    let names: &[&str] = match jwk.get("kty").and_then(Json::as_str) {
        Some("AKP") => &["alg", "kty", "pub"],
        Some("EC") => &["crv", "kty", "x", "y"],
        Some("OKP") => &["crv", "kty", "x"],
        _ => {
            return Err(CryptoError::new(
                "a Federation Entity Key of this type has no RFC 7638 \
                 thumbprint",
            ))
        }
    };
    let members: Vec<String> = names
        .iter()
        .map(|name| {
            let value = jwk.get(*name).cloned().unwrap_or(Json::Null);
            format!("\"{name}\":{value}")
        })
        .collect();
    let canonical = format!("{{{}}}", members.join(","));
    Ok(b64::encode(&Hash::Sha256.digest(canonical.as_bytes())))
}

/// `helpers.makeFederationKey()`: a key whose `kid` is its RFC 7638
/// thumbprint. For a crypto thread.
#[tracing::instrument(level = "debug")]
pub fn make(alg: &str) -> CryptoResult<Made> {
    if !is_offered(alg) {
        return Err(CryptoError::new(format!(
            "\"{alg}\" is not an algorithm a Federation Entity Key is made \
             for."
        )));
    }
    let key = generate_key(alg)?;
    let held = match &key.material {
        Material::Akp {
            private: Some(raw), ..
        } => json!({ "b64": STANDARD.encode(raw) }),
        Material::Private(private) => {
            let pem = private.private_key_to_pem_pkcs8()?;
            json!({ "pem": String::from_utf8_lossy(&pem) })
        }
        _ => return Err(CryptoError::new("a key with no private half")),
    };
    let mut jwk = as_object(key.public_jwk()?.unwrap_or(Json::Null));
    jwk.insert("use".to_string(), json!("sig"));
    jwk.insert("alg".to_string(), json!(alg));
    let kid = thumbprint(&Json::Object(jwk.clone()))?;
    jwk.insert("kid".to_string(), json!(kid));
    Ok(Made {
        alg: alg.to_string(),
        public_jwk: Json::Object(jwk),
        private_text: held.to_string(),
    })
}

/// The private key a row holds, its text opened. For a crypto thread.
#[tracing::instrument(level = "debug", skip_all)]
pub fn opened(row: &Json, text: &str) -> CryptoResult<JwsKey> {
    let held: Json = serde_json::from_str(text)
        .map_err(|e| CryptoError::new(e.to_string()))?;
    let raw = field(&held, "b64");
    if raw.is_empty() {
        return JwsKey::from_pem(&field(&held, "pem"));
    }
    let private = STANDARD
        .decode(raw)
        .map_err(|e| CryptoError::new(e.to_string()))?;
    let mut jwk = as_object(row.get("publicJwk").cloned().unwrap_or_default());
    for name in ["use", "key_ops"] {
        jwk.remove(name);
    }
    jwk.insert("priv".to_string(), json!(b64::encode(&private)));
    JwsKey::from_jwk(&Json::Object(jwk))
}

/// Where a key is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Current,
    Next,
    Retired,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Current => "current",
            State::Next => "next",
            State::Retired => "retired",
        }
    }
}

/// The row of a new key.
#[tracing::instrument(level = "debug", skip(made, private))]
pub fn row_of(
    made: &Made,
    private: &str,
    sealed: bool,
    state: State,
    at: f64,
) -> Json {
    let activated = if state == State::Current { at } else { 0.0 };
    json!({
        "v": 1, "kid": made.public_jwk["kid"], "alg": made.alg,
        "publicJwk": made.public_jwk, "privateKey": private,
        "sealed": sealed, "state": state.name(), "createdAt": js::num(at),
        "activatedAt": js::num(activated), "retiredAt": 0,
        "publishedUntil": 0, "revokedAt": 0, "revokedReason": "",
    })
}

/// A rotation, as it left the table.
#[derive(Clone, Debug, PartialEq)]
pub struct Rotated {
    pub from: String,
    pub to: String,
    pub next: String,
    /// The next key an emergency revoked.
    pub revoked_next: String,
}

/// What the schedule asks for now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    Nothing,
    MintNext,
    Rotate,
}

/// The key table of one realm.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    rows: Vec<Json>,
}

impl Table {
    /// The rows this version reads, out of those stored.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(stored: &[Json]) -> Table {
        let rows = stored
            .iter()
            .filter(|row| {
                js::number_opt(row.get("v")) == ROW_VERSION
                    && row.get("kid").is_some_and(Json::is_string)
            })
            .cloned()
            .collect();
        Table { rows }
    }

    // A hot path, a field; no span.
    pub fn rows(&self) -> &[Json] {
        &self.rows
    }

    fn at(&self, state: State) -> Option<usize> {
        self.rows
            .iter()
            .position(|row| field(row, "state") == state.name())
    }

    fn kid_at(&self, at: Option<usize>) -> String {
        at.map(|at| field(&self.rows[at], "kid"))
            .unwrap_or_default()
    }

    /// The key that signs.
    // A hot path, a search of a short list; no span.
    pub fn current(&self) -> Option<&Json> {
        self.at(State::Current).map(|at| &self.rows[at])
    }

    // A hot path, a push; no span.
    pub fn add(&mut self, row: Json) {
        self.rows.push(row);
    }

    /// The keys the Entity Configuration publishes: the current one, the
    /// next one, and each retired one inside its overlap; never a revoked
    /// one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn jwks(&self, now_ms: f64) -> Json {
        let published = |row: &&Json| {
            count(row, "revokedAt") == 0.0
                && match field(row, "state").as_str() {
                    "current" | "next" => true,
                    "retired" => count(row, "publishedUntil") > now_ms,
                    _ => false,
                }
        };
        let keys: Vec<&Json> = self
            .rows
            .iter()
            .filter(published)
            .filter_map(|row| row.get("publicJwk"))
            .collect();
        json!({ "keys": keys })
    }

    /// The historical keys (8.7.2), the newest first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn historical(&self) -> Vec<Json> {
        let secs = |ms: f64| js::num((ms / 1000.0).floor());
        let mut out: Vec<(f64, Json)> = Vec::new();
        for row in &self.rows {
            let revoked = count(row, "revokedAt");
            if field(row, "state") != "retired" && revoked == 0.0 {
                continue;
            }
            let created = (count(row, "createdAt") / 1000.0).floor();
            let mut published = count(row, "publishedUntil");
            if published == 0.0 {
                published = count(row, "retiredAt");
            }
            if published == 0.0 {
                published = revoked;
            }
            let ended = if revoked > 0.0 {
                revoked.min(published)
            } else {
                published
            };
            let mut jwk =
                as_object(row.get("publicJwk").cloned().unwrap_or_default());
            jwk.insert("iat".to_string(), js::num(created));
            jwk.insert("exp".to_string(), secs(ended));
            if revoked > 0.0 {
                let mut told = Object::new();
                told.insert("revoked_at".to_string(), secs(revoked));
                let reason = field(row, "revokedReason");
                if !reason.is_empty() && reason != "unspecified" {
                    told.insert("reason".to_string(), json!(reason));
                }
                jwk.insert("revoked".to_string(), Json::Object(told));
            }
            out.push((created, Json::Object(jwk)));
        }
        out.sort_by(|a, b| b.0.total_cmp(&a.0));
        out.into_iter().map(|(_, jwk)| jwk).collect()
    }

    fn retire(&mut self, at: usize, now_ms: f64, until_ms: f64) {
        let row = &mut self.rows[at];
        row["state"] = json!(State::Retired.name());
        row["privateKey"] = json!("");
        row["sealed"] = json!(false);
        row["retiredAt"] = js::num(now_ms);
        row["publishedUntil"] = js::num(until_ms);
    }

    fn compromise(&mut self, at: usize, now_ms: f64) {
        self.retire(at, now_ms, now_ms);
        self.rows[at]["revokedAt"] = js::num(now_ms);
        self.rows[at]["revokedReason"] = json!("compromised");
    }

    /// How many new keys a rotation of this table needs.
    // A hot path, two searches of a short list; no span.
    pub fn needs(&self, emergency: bool) -> usize {
        if emergency || self.at(State::Next).is_none() {
            2
        } else {
            1
        }
    }

    /// A rotation (11.2): the next key becomes current, the current one is
    /// retired and published through the overlap, and a fresh next key
    /// joins. An emergency revokes the current and next keys as compromised
    /// and publishes neither again. `made` are rows of new next keys, as
    /// many as [`Table::needs`]; `None` where they are too few.
    #[tracing::instrument(level = "debug", skip(self, made))]
    pub fn rotate(
        &mut self,
        emergency: bool,
        overlap_ms: f64,
        now_ms: f64,
        made: &[Json],
    ) -> Option<Rotated> {
        if made.len() < self.needs(emergency) {
            return None;
        }
        let mut made = made.iter().cloned();
        let current = self.at(State::Current);
        let mut next = self.at(State::Next);
        let from = self.kid_at(current);
        let mut revoked_next = String::new();
        if let Some(at) = next.filter(|_| emergency) {
            revoked_next = self.kid_at(next);
            self.compromise(at, now_ms);
            next = None;
        }
        let promoted = match next {
            Some(at) => at,
            None => {
                self.rows.push(made.next()?);
                self.rows.len() - 1
            }
        };
        self.rows[promoted]["state"] = json!(State::Current.name());
        self.rows[promoted]["activatedAt"] = js::num(now_ms);
        match current {
            Some(at) if emergency => self.compromise(at, now_ms),
            Some(at) => self.retire(at, now_ms, now_ms + overlap_ms),
            None => {}
        }
        self.rows.push(made.next()?);
        Some(Rotated {
            from,
            to: self.kid_at(Some(promoted)),
            next: self.kid_at(Some(self.rows.len() - 1)),
            revoked_next,
        })
    }

    /// Revokes one retired key by hand (8.7.3), and answers the reason it
    /// was recorded with.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn revoke(
        &mut self,
        kid: &str,
        reason: &str,
        now_ms: f64,
    ) -> Result<&'static str, Denied> {
        let reason = REASONS
            .into_iter()
            .find(|one| *one == reason)
            .unwrap_or(REASONS[0]);
        let Some(row) =
            self.rows.iter_mut().find(|row| field(row, "kid") == kid)
        else {
            return Err(Denied::new(
                codes::STS_OIDFED_0041,
                format!("this realm holds no Federation Entity Key \"{kid}\"."),
                "not_found",
                404,
            ));
        };
        let state = field(row, "state");
        if state != State::Retired.name() {
            return Err(Denied::new(
                codes::STS_OIDFED_0042,
                format!(
                    "the {state} key is revoked by an EMERGENCY rotation, \
                     which replaces it at once; a retired key is revoked \
                     here."
                ),
                "invalid_request",
                409,
            ));
        }
        if count(row, "revokedAt") == 0.0 {
            row["revokedAt"] = js::num(now_ms);
        }
        row["revokedReason"] = json!(reason);
        let until = count(row, "publishedUntil");
        let until = if until == 0.0 {
            now_ms
        } else {
            until.min(now_ms)
        };
        row["publishedUntil"] = js::num(until);
        Ok(reason)
    }

    /// What the schedule asks for: a next key where there is none, and a
    /// rotation once the current key is old enough and the next one was
    /// published for the whole overlap.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn due(&self, days: f64, overlap_ms: f64, now_ms: f64) -> Due {
        let Some(next) = self.at(State::Next).map(|at| &self.rows[at]) else {
            return Due::MintNext;
        };
        let Some(current) = self.current() else {
            return Due::Nothing;
        };
        let mut since = count(current, "activatedAt");
        if since == 0.0 {
            since = count(current, "createdAt");
        }
        let old = now_ms - since >= days.max(1.0) * DAY_MS;
        if old && now_ms - count(next, "createdAt") >= overlap_ms {
            Due::Rotate
        } else {
            Due::Nothing
        }
    }

    /// The table as the page and the API show it, never a private key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self) -> Vec<Json> {
        self.rows
            .iter()
            .map(|row| {
                let when = |name: &str| {
                    let ms = count(row, name);
                    if ms > 0.0 {
                        json!(iso(ms))
                    } else {
                        Json::Null
                    }
                };
                let reason = field(row, "revokedReason");
                let mut shown = json!({
                    "kid": row["kid"],
                    "state": row["state"],
                    "sealed": js::truthy_opt(row.get("sealed")),
                    "createdAt": when("createdAt"),
                    "activatedAt": when("activatedAt"),
                    "retiredAt": when("retiredAt"),
                    "publishedUntil": when("publishedUntil"),
                    "revokedAt": when("revokedAt"),
                    "revokedReason": Some(reason).filter(|r| !r.is_empty()),
                    "publicJwk": row["publicJwk"],
                });
                if let Some(alg) = row.get("alg") {
                    shown["alg"] = alg.clone();
                }
                shown
            })
            .collect()
    }
}

/// `oidfed.keyOverlapDays`, in milliseconds.
// A hot path, arithmetic; no span.
pub fn overlap_ms(days: f64) -> f64 {
    days.max(0.0) * DAY_MS
}

/// A change of a realm's keys, as it is told: the audit row's action and
/// target, what it says, the subordinate event's description where the
/// realm's superior records one, and what the realm's receivers are told.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyChange {
    pub action: &'static str,
    pub target: String,
    pub detail: Json,
    pub event: Option<String>,
    /// From one key to another, or to `revoked`.
    pub rotated: Vec<(String, String)>,
    /// `scheduled`, `requested` or `emergency`.
    pub reason: &'static str,
}

impl KeyChange {
    /// A realm's first key.
    // A hot path, a constructor; no span.
    pub fn minted(row: &Json) -> KeyChange {
        let kid = field(row, "kid");
        KeyChange {
            action: "oidfed.key-minted",
            detail: json!({ "kid": kid, "alg": row["alg"] }),
            target: kid,
            event: None,
            rotated: Vec::new(),
            reason: "",
        }
    }

    /// A rotation, for the reason it was asked for.
    #[tracing::instrument(level = "debug", skip(done))]
    pub fn rotated(done: &Rotated, emergency: bool, why: &str) -> KeyChange {
        let (action, began) = if emergency {
            (
                "oidfed.key-revoked",
                "An emergency rotation revoked the current and next keys; ",
            )
        } else {
            ("oidfed.key-rotated", "The Federation Entity Key rotated; ")
        };
        let from = match done.from.as_str() {
            "" => "none",
            from => from,
        };
        let mut rotated = vec![(from.to_string(), done.to.clone())];
        if !done.revoked_next.is_empty() {
            rotated.push((done.revoked_next.clone(), "revoked".to_string()));
        }
        KeyChange {
            action,
            target: done.to.clone(),
            detail: json!({ "from": done.from, "to": done.to,
                            "next": done.next, "reason": why }),
            event: Some(format!(
                "{began}{} signs, {} is next.",
                done.to, done.next
            )),
            rotated,
            reason: match why {
                _ if emergency => "emergency",
                "scheduled" => "scheduled",
                _ => "requested",
            },
        }
    }

    /// A retired key revoked by hand.
    #[tracing::instrument(level = "debug")]
    pub fn revoked(kid: &str, reason: &str) -> KeyChange {
        KeyChange {
            action: "oidfed.key-revoked",
            target: kid.to_string(),
            detail: json!({ "kid": kid, "reason": reason }),
            event: Some(format!(
                "The retired key {kid} was revoked ({reason})."
            )),
            rotated: vec![(kid.to_string(), "revoked".to_string())],
            reason: if reason == "compromised" {
                "emergency"
            } else {
                "requested"
            },
        }
    }

    /// The audit row's summary.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn summary(&self, realm: &str) -> String {
        format!(
            "Federation Entity Key {} in the \"{realm}\" realm: {}",
            self.action.trim_start_matches("oidfed.key-"),
            self.detail
        )
    }
}
