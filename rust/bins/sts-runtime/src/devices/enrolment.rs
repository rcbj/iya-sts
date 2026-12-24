// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON REGISTERING THEIR OWN DEVICE BY PROVING ONE OF ITS KEYS
//! (`common/device_enrolment.ts`): a challenge bound to their sign-on
//! session, and what answers it — a JWK proof, an App Attest statement, or
//! an assertion by a platform passkey they hold.
//!
//! **A CHALLENGE IS ANSWERED ONCE, WHICHEVER NODE IS ASKED**: it is claimed
//! before the proof is read, and the claim is given back only where the
//! act around it was not kept.
//!
//! None of it runs on a thread that serves requests: a claim is waited for
//! and a signature is checked.

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::ClaimRefused;
use sts_core::errors::{codes, ErrorCode};
use sts_core::{realm, unit};
use sts_credentials::credentials::Credentials;
use sts_credentials::js::{string_or, trim, truthy};
use sts_credentials::webauthn::ceremony::{verify_assertion, AssertionInput};
use sts_credentials::webauthn::enrolment::cloned_key_verdict;
use sts_credentials::webauthn::policy::clear_selection;
use sts_crypto::{b64, random};
use sts_devices::attestation::{
    app_attest, jwk_proof, Anchored, Authorities, Listed, Vendor,
};
use sts_devices::model::{iso, Device, MAX_LABEL};
use sts_devices::register::{cut, By, Done, Refused, World as _};
use sts_trust::android::{serials_of, AndroidStatus, AndroidVerdict};
use sts_trust::checks::Ask;
use sts_trust::material::Cert;
use sts_trust::shipped::{self, Kind};

use super::Register;
use crate::admin_families::finish;
use crate::family::Shared;

const CLAIM_SCOPE: &str = "devices.challenge";
const PURPOSE: &str = "device-attestation";

/// The sign-on session a challenge is bound to, and whose it is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Holder<'a> {
    pub session: &'a str,
    pub username: &'a str,
}

/// A challenge, as whoever holds it is told.
#[derive(Clone, Debug)]
pub(crate) struct Pending {
    pub challenge: String,
    pub expires_at: i64,
    pub detail: Json,
}

/// What a person sends to register a key: `label`, `platform`, `model` and
/// `os` of a new device, or the `device` the key is added to.
#[derive(Clone, Debug, Default)]
pub(crate) struct Described {
    pub fields: Json,
    pub device: String,
    pub key_label: String,
}

impl Described {
    /// `described()`: what of it is said, cut to what a device keeps.
    // A hot path, four members: no span.
    fn said(&self) -> Json {
        let mut out = json!({});
        for name in ["label", "platform", "model", "os"] {
            let said = string_or(self.fields.get(name), "");
            if !trim(&said).is_empty() {
                out[name] = json!(cut(trim(&said), MAX_LABEL));
            }
        }
        out
    }
}

/// What answers a `key` challenge.
#[derive(Clone, Debug)]
pub(crate) enum Proof {
    Jws(String),
    AppAttest { key_id: String, attestation: String },
}

/// A refusal of an enrolment, and its HTTP status.
#[derive(Clone, Debug)]
pub(crate) struct No {
    pub code: ErrorCode,
    pub why: String,
    pub status: u16,
}

impl From<Refused> for No {
    fn from(of: Refused) -> No {
        No {
            code: of.code,
            why: of.why,
            status: 400,
        }
    }
}

fn no<T>(code: ErrorCode, why: impl Into<String>) -> Result<T, No> {
    let why = why.into();
    Err(Refused { code, why }.into())
}

/// The trust stores and the status list, for one verification.
struct Trusted<'a> {
    shared: &'a Shared,
}

impl Trusted<'_> {
    // `deviceAttestationAnchors()`: the configured ones replace the shipped.
    fn anchors(&self, vendor: Vendor) -> (Vec<Cert>, &'static str) {
        let (case, kind) = match vendor {
            Vendor::Android => (
                "device-attestation-android",
                Some(Kind::AndroidKeyAttestation),
            ),
            Vendor::Apple => {
                ("device-attestation-apple", Some(Kind::AppleAppAttest))
            }
            // Each maker has its own, and none is shipped.
            Vendor::Tpm => ("device-attestation-tpm", None),
        };
        let stores = &self.shared.deps.trust.truststores;
        let pems = stores.configured_pems(case, None).unwrap_or_else(|e| {
            tracing::warn!("devices: no anchor for {case} is read: {}", e.why);
            Vec::new()
        });
        let own = sts_pki::foreign::certificate_bundle(&pems.join("\n")).0;
        if !own.is_empty() {
            let own = own.iter().map(|one| Cert::from(one.der.as_slice()));
            return (own.collect(), "configured");
        }
        let held = kind.map(shipped::certificates).unwrap_or_default();
        let from = if held.is_empty() { "none" } else { "shipped" };
        let held = held.iter().map(|der| Cert::from(der.as_slice()));
        (held.collect(), from)
    }
}

fn subject_line(der: &[u8]) -> String {
    match sts_pki::x509::Certificate::from_der(der) {
        Ok(cert) => {
            sts_pki::path::entry::name_lines(&cert.subject_der).join(", ")
        }
        Err(e) => {
            tracing::debug!("devices: an anchor has no name: {}", e.0);
            String::new()
        }
    }
}

impl Authorities for Trusted<'_> {
    fn uses_broken_algorithms(&self) -> bool {
        self.shared.deps.mode.uses_broken_algorithms()
    }
    fn path(
        &self,
        vendor: Vendor,
        leaf: &[u8],
        rest: &[Vec<u8>],
    ) -> Result<Anchored, String> {
        let door = &self.shared.deps.trust.door;
        let (anchors, source) = self.anchors(vendor);
        let ask = Ask {
            variant: match vendor {
                Vendor::Android => "android",
                Vendor::Apple => "apple",
                Vendor::Tpm => "tpm",
            }
            .into(),
            ..Ask::default()
        };
        if !door
            .anchors_available(PURPOSE, &anchors, &ask)
            .map_err(|e| e.why)?
        {
            return Err("no trust anchor is configured for it".into());
        }
        let rest: Vec<Cert> =
            rest.iter().map(|der| Cert::from(der.as_slice())).collect();
        let leaf = Cert::from(leaf);
        let asked = door.path(PURPOSE, &leaf, &rest, &anchors, &ask);
        let found = finish(asked).map_err(|e| e.why)?;
        if !found.ok {
            return Err(found.reason);
        }
        let top = found.chain.last().map_or("", |_| source);
        let name = found.chain.last().map(|der| subject_line(der));
        Ok(Anchored {
            anchor: format!("{} ({top})", name.unwrap_or_default()),
            chain: found.chain,
        })
    }

    // The datasets Google's list is one of are not in this runtime, so
    // every chain is unchecked, which the mode decides on.
    fn listed(&self, chain: &[Vec<u8>]) -> Listed {
        let held: Vec<Cert> =
            chain.iter().map(|der| Cert::from(der.as_slice())).collect();
        let serials = serials_of(&held);
        let now = chrono::Utc::now().timestamp_millis();
        let verdict = AndroidVerdict {
            status: AndroidStatus::Unchecked,
            reason: String::new(),
            serial: String::new(),
            list_version: String::new(),
            checked_at: iso(now),
            chain_serials: serials.clone(),
            why: "the Android status list is not kept by this service yet"
                .into(),
        };
        let mode = &self.shared.deps.mode;
        Listed {
            untrusted: mode.refuses_unchecked_attestation_revocation(),
            unchecked: true,
            said: verdict.describe(),
            serials,
            record: serde_json::to_value(&verdict).unwrap_or_default(),
        }
    }
}

/// `Credentials.keyKind(key)`: whether it is one device's, and its name.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn key_kind(key: &Json) -> (bool, String) {
    let att = &key["attestation"];
    let label = string_or(key.get("label"), "security key");
    let name = if truthy(&att["model"]) && truthy(&att["trusted"]) {
        format!("{label} ({})", string_or(att.get("model"), ""))
    } else {
        label
    };
    (key["attachment"] != "cross-platform", name)
}

fn id_of(key: &Json) -> String {
    string_or(key.get("credentialId"), "")
}

/// The passkey profile chosen for a link, forgotten with it: a pool's
/// thread serves somebody else next.
struct Chosen;

impl Drop for Chosen {
    fn drop(&mut self) {
        clear_selection();
    }
}

impl Register {
    fn challenge_ttl_ms(&self) -> i64 {
        let seconds = self.settings.value_of("devices.challengeTtlSeconds");
        seconds.as_int().max(30) * 1000
    }

    /// `issueChallenge()`: one for a session and a purpose, the last one
    /// going with it.
    #[tracing::instrument(level = "debug", skip_all, fields(purpose))]
    pub fn issue_challenge(
        &self,
        of: Holder<'_>,
        purpose: &str,
        detail: Json,
    ) -> Result<Pending, No> {
        let rows = self.challenges.get();
        let Some(rows) =
            rows.filter(|_| !of.session.is_empty() && !of.username.is_empty())
        else {
            return no(
                codes::STS_DEVICE_0016,
                "A challenge is issued to a signed-in session (or an \
                 authenticated EST client's cookie), for a key proof, a \
                 WebAuthn link or a key attestation's freshness.",
            );
        };
        for (key, row) in rows.entries() {
            if row["sessionId"] == of.session && row["purpose"] == purpose {
                rows.delete(&key);
            }
        }
        let now = self.now_ms();
        let expires_at = now + self.challenge_ttl_ms();
        let challenge = b64::encode(&random::or_stop(random::random_bytes(32)));
        rows.set(
            &challenge,
            json!({
                "sessionId": of.session, "username": of.username,
                "purpose": purpose, "issuedAt": now,
                "expiresAt": expires_at, "detail": detail,
            }),
        );
        self.room_for_challenges();
        Ok(Pending {
            challenge,
            expires_at,
            detail,
        })
    }

    // The oldest go, once the new one is kept: as [`Register::make_room`].
    fn room_for_challenges(&self) {
        let Some(rows) = self.challenges.get().cloned() else {
            return;
        };
        let most = self.settings.value_of("devices.maxChallenges").as_int();
        let most = usize::try_from(most).unwrap_or(1).max(1);
        let counters = self.counters.get().cloned();
        unit::after_commit(move || {
            let rows = rows.in_realm(&realm::current_id());
            if rows.len() <= most {
                return;
            }
            let mut all = rows.entries();
            all.sort_by_key(|(_, row)| row["issuedAt"].as_i64().unwrap_or(0));
            let over = all.len() - most;
            for (key, _) in all.iter().take(over) {
                rows.delete(key);
            }
            if let Some(counters) = counters {
                counters.challenges.evicted(over);
            }
        });
    }

    /// `pendingFor()`.
    #[tracing::instrument(level = "debug", skip_all, fields(purpose))]
    pub fn pending_for(&self, session: &str, purpose: &str) -> Option<Pending> {
        if session.is_empty() {
            return None;
        }
        let now = self.now_ms();
        self.challenges
            .get()?
            .entries()
            .into_iter()
            .filter(|(_, row)| {
                row["sessionId"] == session && row["purpose"] == purpose
            })
            .map(|(challenge, row)| Pending {
                challenge,
                expires_at: row["expiresAt"].as_i64().unwrap_or(0),
                detail: row["detail"].clone(),
            })
            .rfind(|one| one.expires_at > now)
    }

    /// `abandon()`.
    #[tracing::instrument(level = "debug", skip_all, fields(purpose))]
    pub fn abandon(&self, session: &str, purpose: &str) {
        if let Some(held) = self.pending_for(session, purpose) {
            self.forget_challenge(&held.challenge);
        }
    }

    fn forget_challenge(&self, challenge: &str) {
        if let Some(rows) = self.challenges.get() {
            rows.delete(challenge);
        }
    }

    // `checkChallenge()`: it spends nothing.
    fn checked_challenge(
        &self,
        challenge: &str,
        of: Holder<'_>,
        purpose: &str,
    ) -> Result<Json, No> {
        let row = self.challenges.get().and_then(|rows| rows.get(challenge));
        let Some(row) = row.filter(|_| !challenge.is_empty()) else {
            return no(
                codes::STS_DEVICE_0016,
                "There is no such challenge \u{2014} it was never issued, \
                 was already answered, or was replaced by a newer one.",
            );
        };
        let why = if row["expiresAt"].as_i64().unwrap_or(0) <= self.now_ms() {
            "That challenge has expired (devices.challengeTtlSeconds). Ask \
             for a new one."
        } else if row["sessionId"] != of.session
            || row["username"] != of.username
        {
            "That challenge was issued to another session."
        } else if row["purpose"] != purpose {
            "That challenge was issued for something else."
        } else {
            return Ok(row);
        };
        no(codes::STS_DEVICE_0016, why)
    }

    // `spendKeyChallenge()`.
    #[tracing::instrument(level = "debug", skip_all, fields(purpose))]
    pub(super) fn spend_challenge(
        &self,
        challenge: &str,
        of: Holder<'_>,
        purpose: &str,
    ) -> Result<(), No> {
        self.checked_challenge(challenge, of, purpose)?;
        let shared = self.joined()?;
        let claims = shared.deps.claims.clone();
        let ttl = (self.challenge_ttl_ms() + 60_000) as f64;
        let id = realm::current_id();
        let held = finish(claims.claim(CLAIM_SCOPE, challenge, &id, ttl));
        // Whoever holds the claim takes the row away: two operations that
        // both did would be one too many, and either might be undone.
        if !matches!(held, Err(ClaimRefused::Held)) {
            self.forget_challenge(challenge);
        }
        match held {
            Ok(held) => {
                unit::compensate(move || async move {
                    claims.release(&held.handle).await;
                    Ok(())
                });
                Ok(())
            }
            Err(ClaimRefused::Held) => no(
                codes::STS_DEVICE_0016,
                "That challenge has already been answered.",
            ),
            Err(ClaimRefused::Store(e)) => {
                tracing::warn!("devices: a challenge was not claimed: {e}");
                Err(No {
                    code: codes::STS_DEVICE_0028,
                    why: "The challenge could not be proved unanswered just \
                          now. Try again."
                        .into(),
                    status: 503,
                })
            }
        }
    }

    // `register()`: a new device of theirs, or a key more on one.
    fn enrol(
        &self,
        username: &str,
        key: &Json,
        described: &Described,
        via: &str,
    ) -> Result<Done, No> {
        let att = &key["attestation"];
        let format = string_or(att.get("format"), "none");
        let level = string_or(att.get("level"), "self-asserted");
        let here = realm::current_id();
        if level != "attested" && !self.mode.accepts_unattested_device_keys() {
            self.activity.refused(&here, "unattested");
            let kind = string_or(key.get("kind"), "");
            self.audited(&json!({
                "category": "authentication",
                "action": "device.enrol.refused",
                "errorCode": codes::STS_DEVICE_0024.as_str(),
                "actor": username, "target": username, "outcome": "failure",
                "summary": format!(
                    "a {kind} device key with no verified attestation was \
                     refused (product mode)"),
                "detail": { "via": via, "format": format },
            }));
            let had = if format == "none" {
                "carried none".to_string()
            } else {
                let said = string_or(att.get("summary"), "");
                format!("did not chain to one: {said}")
            };
            return no(
                codes::STS_DEVICE_0024,
                format!(
                    "This realm registers a device key only with an \
                     attestation that verified and chained to a trusted \
                     root, and this one {had}."
                ),
            );
        }
        let by = By {
            entity: "user",
            ..By::default()
        };
        let mut spec = described.said();
        spec["owner"] = json!(username);
        spec["ownerKind"] = json!("person");
        spec["method"] = json!("portal");
        spec["keys"] = json!([key]);
        let id = described.device.as_str();
        let done = self.act(false, |register| {
            if id.is_empty() {
                return register.create(&spec, username, &by);
            }
            let theirs = |one: &Device| one.id == id;
            if !register.read().list_for(username).iter().any(theirs) {
                return Err(Refused {
                    code: codes::STS_DEVICE_0007,
                    why: format!("No device \"{}\" is yours.", cut(id, 64)),
                });
            }
            register.add_key(id, key, username, &by)
        })?;
        self.follow(&done.steps);
        self.activity.enrolled(&here, "portal", &level, &format);
        Ok(done)
    }

    fn joined(&self) -> Result<std::sync::Arc<Shared>, No> {
        self.shared().ok_or_else(|| No {
            code: codes::STS_DEVICE_0028,
            why: "The register of devices has not started.".into(),
            status: 503,
        })
    }

    /// Work with the trust stores an attestation is held against.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn with_trust<T>(
        &self,
        work: impl FnOnce(&dyn Authorities) -> T,
    ) -> Result<T, No> {
        let shared = self.joined()?;
        Ok(work(&Trusted { shared: &shared }))
    }

    /// `proveKey()`: a proof answering a `key` challenge, its key
    /// registered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn prove_key(
        &self,
        of: Holder<'_>,
        challenge: &str,
        audience: &str,
        proof: Option<&Proof>,
        described: &Described,
    ) -> Result<Done, No> {
        let shared = self.joined()?;
        self.spend_challenge(challenge, of, "key")?;
        let trust = Trusted { shared: &shared };
        let (proven, format) = match proof {
            Some(Proof::AppAttest {
                key_id,
                attestation,
            }) => (
                app_attest(self, &trust, key_id, attestation, challenge),
                "apple-app-attest",
            ),
            Some(Proof::Jws(token)) => (
                jwk_proof(self, &trust, token, challenge, audience),
                "jwk-proof",
            ),
            None => (
                Err(Refused {
                    code: codes::STS_DEVICE_0017,
                    why: "Send a key proof (a JWS over the challenge) or an \
                          App Attest statement."
                        .into(),
                }),
                "jwk-proof",
            ),
        };
        let proven = proven.inspect_err(|_| {
            self.activity.refused(&realm::current_id(), format);
        })?;
        let label = cut(&described.key_label, MAX_LABEL);
        let label = if !label.is_empty() {
            label
        } else if format == "apple-app-attest" {
            "App Attest key".to_string()
        } else {
            format!("{} key", proven.alg)
        };
        let key = json!({
            "kind": "jwk", "jwk": proven.jwk, "proof": "jwk-proof",
            "label": label, "attestation": proven.attestation,
        });
        self.enrol(of.username, &key, described, "jwk-proof")
    }

    fn key_held(&self, shared: &Shared, who: &str, id: &str) -> Option<Json> {
        let keys = shared.deps.credentials.keys_of(who);
        keys.into_iter().find(|key| id_of(key) == id)
    }

    // `postQuantumProblem()`: a key the person's passkey profile would not
    // let sign them in links no device either.
    fn unlinkable(&self, shared: &Shared, key: &Json) -> Result<(), No> {
        let algorithm = Credentials::key_algorithm(key);
        let policy = &shared.deps.signin.webauthn;
        let Some(refusal) = policy.post_quantum_refusal(&algorithm, "sign-in")
        else {
            return Ok(());
        };
        let why = match &refusal["why"] {
            Json::String(why) => why.clone(),
            sentence => string_or(sentence.get("text"), ""),
        };
        let code = refusal["code"].as_str().and_then(sts_core::errors::known);
        no(code.unwrap_or(codes::STS_DEVICE_0022), why)
    }

    /// `beginLink()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn begin_link(
        &self,
        of: Holder<'_>,
        credential: &str,
        described: &Described,
    ) -> Result<Pending, No> {
        let shared = self.joined()?;
        let Some(key) = self.key_held(&shared, of.username, credential) else {
            return no(
                codes::STS_DEVICE_0022,
                "That is not a security key you enrolled.",
            );
        };
        let (linkable, name) = key_kind(&key);
        if !linkable {
            return no(
                codes::STS_DEVICE_0022,
                format!(
                    "\"{name}\" is a roaming authenticator (cross-platform): \
                     it is carried between devices and identifies none of \
                     them. Link a key built into this device (a platform \
                     authenticator)."
                ),
            );
        }
        shared.deps.signin.webauthn.select(of.username, "");
        let _chosen = Chosen;
        // Before the ceremony, so nobody touches a key that cannot link.
        self.unlinkable(&shared, &key)?;
        let mut detail = described.said();
        detail["credentialId"] = json!(credential);
        detail["deviceId"] = json!(described.device);
        self.issue_challenge(of, "webauthn", detail)
    }

    /// `finishLink()`: the assertion checked, its key linked, and the
    /// ceremony's row written however it ended.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn finish_link(
        &self,
        of: Holder<'_>,
        challenge: &str,
        credential: &Json,
        base: &str,
    ) -> Result<Done, No> {
        let shared = self.joined()?;
        let row = self
            .challenges
            .get()
            .and_then(|rows| rows.get(challenge))
            .filter(|row| {
                row["purpose"] == "webauthn" && row["username"] == of.username
            });
        let named = row
            .as_ref()
            .map(|row| string_or(row["detail"].get("credentialId"), ""));
        let key = named
            .and_then(|id| self.key_held(&shared, of.username, &id))
            .unwrap_or(Json::Null);
        shared.deps.signin.webauthn.select(of.username, "");
        let _chosen = Chosen;
        let done = self.checked_link(&shared, of, challenge, credential, base);
        let algorithm = if key.is_null() {
            Json::Null
        } else {
            Credentials::key_algorithm(&key)
        };
        let name = string_or(algorithm.get("name"), "");
        let code = done.as_ref().err().map_or("", |no| no.code.as_str());
        shared.deps.signin.ceremonies.record(
            &json!({
                "ceremony": "assertion", "door": "device-link",
                "username": of.username, "role": "",
                "lane": string_or(algorithm.get("lane"), ""),
                "outcome": if done.is_ok() { "success" } else { "refused" },
                "errorCode": code,
                "offered": if name.is_empty() { json!([]) }
                           else { json!([name]) },
                "algorithm": if done.is_ok() { name.as_str() } else { "" },
                "posted": credential, "application": "",
                "issuedAt": row.map_or(json!(0), |r| r["issuedAt"].clone()),
                "userAgent": sts_http::call_log::user_agent(),
            }),
            self.now_ms() as f64,
        );
        done
    }

    // `checkLink()`.
    fn checked_link(
        &self,
        shared: &Shared,
        of: Holder<'_>,
        challenge: &str,
        credential: &Json,
        base: &str,
    ) -> Result<Done, No> {
        let row = self.checked_challenge(challenge, of, "webauthn")?;
        // Whatever comes of it, it was answered.
        self.forget_challenge(challenge);
        let detail = &row["detail"];
        let wanted = string_or(detail.get("credentialId"), "");
        let named = string_or(
            credential.get("rawId").filter(|one| truthy(one)),
            &string_or(credential.get("id"), ""),
        );
        let answered = credential["response"].is_object();
        let key = self.key_held(shared, of.username, &wanted);
        let Some(key) = key.filter(|_| answered && named == wanted) else {
            let did = if answered {
                "a different security key from the one you chose"
            } else {
                "no assertion \u{2014} it ran no ceremony"
            };
            return no(
                codes::STS_DEVICE_0022,
                format!("The browser answered with {did}."),
            );
        };
        let flags =
            self.verified(shared, of, challenge, credential, base, &key)?;
        let spent = shared.deps.signin.keys.spend_assertion(&json!({
            "username": of.username, "credentialId": wanted,
            "signCount": flags["signCount"], "flags": flags["flags"],
            "challenge": challenge, "ttlMs": self.challenge_ttl_ms(),
        }));
        if !spent.ok() {
            let of_store = spent.value["reason"] == "store";
            let why = string_or(
                spent.value.get("detail"),
                &string_or(spent.value.get("reason"), ""),
            );
            return no(
                if of_store {
                    codes::STS_DEVICE_0028
                } else {
                    codes::STS_DEVICE_0016
                },
                format!("The assertion could not be accepted: {why}."),
            );
        }
        // And at the finish, for a profile changed since the challenge.
        self.unlinkable(shared, &key)?;
        let described = Described {
            fields: detail.clone(),
            device: string_or(detail.get("deviceId"), ""),
            key_label: String::new(),
        };
        let key = self.linked_key(&key, detail);
        self.enrol(of.username, &key, &described, "webauthn")
    }

    fn verified(
        &self,
        shared: &Shared,
        of: Holder<'_>,
        challenge: &str,
        credential: &Json,
        base: &str,
        key: &Json,
    ) -> Result<Json, No> {
        let signin = &shared.deps.signin;
        let response = &credential["response"];
        let said = |name: &str| string_or(response.get(name), "");
        let handled = signin.keys.user_handle_refusal(
            of.username,
            key,
            &said("userHandle"),
            false,
        );
        if !handled.ok() {
            let why = string_or(handled.value.get("why"), "");
            return no(
                codes::STS_DEVICE_0022,
                format!(
                    "The security key's assertion does not belong to this \
                     account: {why}."
                ),
            );
        }
        let checked = verify_assertion(&AssertionInput {
            authenticator_data: said("authenticatorData"),
            client_data_json: said("clientDataJSON"),
            signature: said("signature"),
            expected_challenge: json!(challenge),
            expected_origin: json!(signin.expected_origin_for(base, credential)),
            expected_rp_id: signin.rp_id_of(base),
            require_user_verification: signin
                .webauthn
                .require_user_verification(),
            previous_sign_count: key["signCount"].as_f64(),
            public_key_jwk: key["publicKeyJwk"].clone(),
            allow_insecure: signin.webauthn.insecure_algorithms_allowed(),
            // As at the sign-in: a key imported under an AppID is held to
            // the RP ID.
            ..AssertionInput::default()
        });
        let verdict = checked.unwrap_or_else(|e| {
            tracing::debug!("devices: an assertion was not read: {e}");
            json!({ "ok": false, "failed": [e] })
        });
        if cloned_key_verdict(&verdict) {
            signin.keys.note_key_cloned(
                of.username,
                &id_of(key),
                &format!(
                    "signature counter {}, last recorded {}",
                    verdict["signCount"], key["signCount"]
                ),
            );
        }
        if verdict["ok"] == true {
            return Ok(verdict);
        }
        let failed: Vec<String> = verdict["failed"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|one| match one.as_str() {
                Some(name) => name.to_string(),
                None => string_or(one.get("name"), ""),
            })
            .collect();
        let failed = match failed.join("; ") {
            none if none.is_empty() => "unknown".to_string(),
            some => some,
        };
        no(
            codes::STS_DEVICE_0022,
            format!("The security key's assertion does not verify: {failed}."),
        )
    }

    // The key as a device holds it: its level is what its attestation was
    // found to be when it was registered.
    fn linked_key(&self, key: &Json, detail: &Json) -> Json {
        let att = &key["attestation"];
        let is = |name: &str| truthy(&att[name]);
        let said = |name: &str, or: &str| string_or(att.get(name), or);
        let trusted = is("verified") && is("trusted");
        let summary = if trusted {
            let model = match said("model", "") {
                none if none.is_empty() => none,
                model => format!(", {model}"),
            };
            format!(
                "WebAuthn attestation ({}, {}) verified at registration and \
                 trusted through {}{model}.",
                said("format", ""),
                said("type", ""),
                said("anchor", "")
            )
        } else {
            let found = if is("verified") {
                "verified and not trusted"
            } else {
                "not verified"
            };
            format!(
                "WebAuthn credential whose registration attestation was \
                 {found} (format {}).",
                said("format", "unrecorded")
            )
        };
        let at = att["checkedAt"].as_f64().filter(|at| *at > 0.0);
        let at = at.map_or_else(|| self.now_ms(), |at| at as i64);
        let mut attestation = json!({
            "level": if trusted { "attested" } else { "self-asserted" },
            "format": said("format", "none"), "summary": summary,
            "verifiedAt": if trusted { iso(at) } else { String::new() },
        });
        // The serials Google's list is asked about again.
        let listed = &att["androidRevocation"];
        if listed["chainSerials"].is_array() {
            attestation["chainSerials"] = listed["chainSerials"].clone();
            attestation["revocation"] = listed.clone();
        }
        let label = string_or(
            detail.get("label"),
            &string_or(key.get("label"), "security key"),
        );
        json!({
            "kind": "webauthn", "credentialId": id_of(key),
            "proof": "webauthn", "label": label, "attestation": attestation,
        })
    }

    /// `describeChallenges()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn describe_challenges(&self) -> Json {
        let now = self.now_ms();
        let is_live = |(_, row): &(String, Json)| {
            row["expiresAt"].as_i64().is_some_and(|at| at > now)
        };
        let live = self.challenges.get().map_or(0, |rows| {
            rows.entries().iter().filter(|one| is_live(one)).count()
        });
        json!({
            "store": "devices.challenges", "perRealm": true,
            "persisted": true, "live": live,
            "ttlSeconds": self.setting("devices.challengeTtlSeconds"),
            "max": self.setting("devices.maxChallenges"),
            "purposes": ["key", "webauthn", "csr-attestation"],
        })
    }
}
