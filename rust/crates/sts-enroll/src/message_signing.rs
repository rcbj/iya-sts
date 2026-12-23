// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CERTIFICATES A WS-TRUST REQUESTER SIGNS ITS MESSAGES WITH (#521):
//! `common/tls_client_certificates.js` with `purpose: 'message-signing'`.
//! An administrator issues one to a person or to an application, under the
//! realm's `message-signing` Issuing CA; it signs and does nothing else (no
//! extended key usage), and its `urn:sts:` name is what a signature maps
//! back to the holder.
//!
//! **THE PRIVATE KEY IS HANDED OVER ONCE, IN FILES UNDER A PASSWORD THE
//! CALLER CHOSE, AND NOT STORED.** Neither it nor the password is logged.
//!
//! What a holder holds is read from the authority's register at each
//! question. Node keeps an index of it beside the register; the register is
//! one row read whole here either way.
//!
//! NOT PORTED: the TLS client certificates of the same Node module, which
//! are an identity at a handshake. And the marker of an issuance whose
//! process stopped after it certified: with `persistence.atomicUnits` the
//! certificate is one commit, and without it one that was made and never
//! handed over stays on the register, where it is listed and can be revoked.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_core::settings::Settings;
use sts_crypto::key_files;
use sts_pki::authority::catalog::{self, KeyAlg};
use sts_pki::authority::hierarchy::{ms_of, CertifySpec, Refusal};
use sts_pki::authority::merge::normal_serial;
use sts_pki::authority::Authority;

use crate::assertion_keys::REVOCATION_REASONS;
use crate::holder_lock::{Held, Holder, HolderLock, LockRefused};
use crate::ports::{Entries, Signals};

const USE_CASE: &str = "message-signing";
const NOUN: &str = "message-signing certificate";
const LABEL: &str = "Message-signing certificate";
const SETTING: &str = "pki.messageSigningCertificateMax";
/// `PKCS12_PASSWORD_MIN`.
pub const PASSWORD_MIN: usize = 8;
/// How the register's note of a replaced certificate begins: it left the
/// holder's count in the act that issued the next.
const REPLACED: &str = "replaced in the act that issued serial ";

/// `MESSAGE_SIGNING_KEY_ALGS`.
const KEY_ALGS: [&str; 9] = [
    "rsa-2048",
    "rsa-3072",
    "ec-p256",
    "ec-p384",
    "ml-dsa-44",
    "ml-dsa-65",
    "ml-dsa-87",
    "mldsa65-ecdsa-p384-sha512",
    "mldsa87-ecdsa-p384-sha512",
];

/// Who a certificate is issued to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Person,
    Application,
}

impl Kind {
    // A hot path: asked of every row of the register; no span.
    pub fn id(self) -> &'static str {
        match self {
            Kind::Person => "person",
            Kind::Application => "application",
        }
    }
}

/// Why an act was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub errors: Vec<String>,
}

impl Refused {
    fn new(code: ErrorCode, why: impl Into<String>) -> Refused {
        Refused {
            code,
            errors: vec![why.into()],
        }
    }
}

impl From<LockRefused> for Refused {
    fn from(refused: LockRefused) -> Refused {
        Refused::new(refused.code, refused.why)
    }
}

impl From<Refusal> for Refused {
    fn from(refused: Refusal) -> Refused {
        Refused {
            code: refused.code,
            errors: refused.errors,
        }
    }
}

/// A certificate asked for.
#[derive(Debug, Clone, Default)]
pub struct Asked {
    /// The smallest RSA key the realm admits where it is `None`.
    pub key_alg: Option<String>,
    pub label: String,
    /// `pki.leafLifetimeDays` where it is not above zero.
    pub days: i64,
    /// Serials of this holder's, revoked in the act that issues this one.
    pub replaces: Vec<String>,
}

/// A certificate issued, the private key in the caller's hands alone.
#[derive(Clone)]
pub struct Issued {
    /// The register's record.
    pub record: Json,
    /// `urn:sts:…`, the name the certificate carries.
    pub implicit_name: String,
    pub replaced: Vec<String>,
    /// One that should have been revoked with this and is still valid.
    pub not_replaced: Vec<String>,
    holder: String,
    private_key_pem: String,
}

impl std::fmt::Debug for Issued {
    // The private key is in no log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("serial_hex", &self.record["serialHex"])
            .finish_non_exhaustive()
    }
}

/// A certificate revoked.
#[derive(Debug, Clone)]
pub struct Revoked {
    /// The row [`MessageSigning::list`] answered.
    pub certificate: Json,
    pub reason: String,
    pub entry: Json,
    pub already: bool,
}

pub struct MessageSigning {
    pub entries: Arc<dyn Entries>,
    pub authority: Arc<Authority>,
    pub settings: Arc<Settings>,
    pub signals: Arc<dyn Signals>,
    pub lock: HolderLock,
}

fn text(one: &Json, name: &str) -> String {
    one[name].as_str().unwrap_or_default().to_string()
}

/// `slotHolder()`: whose a slot is. The name may hold a colon, so the six
/// random octets are cut from the end.
fn slot_holder(slot: &str) -> Option<(&str, &str)> {
    let (kind, rest) = slot.split_once(':')?;
    let (holder, drawn) = rest.rsplit_once(':')?;
    let drawn = drawn.len() == 12
        && drawn.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'));
    (drawn && !holder.is_empty()).then_some((kind, holder))
}

/// `labelProblem()`.
fn label_problem(label: &str) -> Option<&'static str> {
    let plain = |c: char| c.is_ascii_alphanumeric() || " ._()-".contains(c);
    (label.len() > 40 || !label.chars().all(plain)).then_some(
        "A name for the certificate is at most 40 letters, digits, spaces, \
         dots, dashes, underscores and brackets.",
    )
}

/// `pkcs12PasswordProblem()`: the password and, where the caller sent one,
/// its confirmation.
#[tracing::instrument(level = "debug", skip_all)]
pub fn password_problem(
    password: &str,
    confirm: Option<&str>,
) -> Option<String> {
    let length = password.encode_utf16().count();
    if !(PASSWORD_MIN..=256).contains(&length) {
        return Some(format!(
            "The file password is between {PASSWORD_MIN} and 256 \
             characters. It protects the private key while the file is on \
             your disk, and a browser asks for it once, when you import the \
             file."
        ));
    }
    confirm
        .is_some_and(|c| c != password)
        .then(|| "The two file passwords you typed are not the same.".into())
}

/// `fileStem()`.
fn file_stem(holder: &str, label: &str) -> String {
    let named = if label.is_empty() || label == LABEL {
        holder.to_string()
    } else {
        format!("{holder}-{label}")
    };
    let mut out = String::new();
    for c in named.chars() {
        if c.is_ascii_alphanumeric() || "._-".contains(c) {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let out = out.trim_matches('-');
    let out = if out.is_empty() { "client" } else { out };
    format!("{out}-{USE_CASE}")
}

impl MessageSigning {
    /// `rsaFloorFor()`: the strictest floor an RSA key signing XML meets
    /// here, and the setting it is.
    fn rsa_floor(&self) -> (&'static str, i64) {
        let bits = |name: &str| self.settings.value_of(name).as_int();
        let peer = bits("keys.peerRsaMinBits").max(2048);
        let xml = bits("saml.xmlSignatureMinRsaBits");
        if xml > peer {
            ("saml.xmlSignatureMinRsaBits", xml)
        } else {
            ("keys.peerRsaMinBits", peer)
        }
    }

    /// `keyAlgorithmsFor()`: what this realm admits.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn key_algorithms(&self) -> Vec<&'static str> {
        let (_, floor) = self.rsa_floor();
        let admits = |id: &&str| {
            catalog::key_alg(id)
                .is_none_or(|k| k.kind != "rsa" || i64::from(k.bits) >= floor)
        };
        KEY_ALGS.into_iter().filter(admits).collect()
    }

    /// `defaultKeyAlgFor()`: the smallest RSA key admitted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn default_key_alg(&self) -> &'static str {
        let admitted = self.key_algorithms();
        admitted
            .iter()
            .find(|id| id.starts_with("rsa-"))
            .or(admitted.first())
            .copied()
            .unwrap_or("rsa-2048")
    }

    /// `maxPerHolder()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn max(&self) -> usize {
        let most = self.settings.value_of(SETTING).as_int();
        usize::try_from(most).unwrap_or(0)
    }

    /// `holderUrn()`: the name a certificate issued NOW would carry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn implicit_name(&self, kind: Kind, holder: &str) -> String {
        let service_account = || {
            self.entries.read("person", holder).is_some_and(|entry| {
                entry
                    .first("stsServiceAccount")
                    .eq_ignore_ascii_case("TRUE")
            })
        };
        let kind = match kind {
            Kind::Application => "application",
            Kind::Person if service_account() => "sa",
            Kind::Person => "person",
        };
        format!("urn:sts:{kind}:{holder}")
    }

    /// `listFor()`: the holder's certificates, newest first, each with its
    /// state. A person's are the ENTRY's and not the name's: a namesake
    /// made after a delete is shown none of the deleted person's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list(&self, kind: Kind, holder: &str) -> Vec<Json> {
        let scope = realm::current_id();
        let subject = match kind {
            Kind::Person => self.entries.subject_for_name(holder),
            Kind::Application => String::new(),
        };
        let now = chrono::Utc::now().timestamp_millis();
        let theirs = |one: &Json| {
            let slot = text(one, "slot");
            let Some((of, name)) = slot_holder(&slot) else {
                return false;
            };
            let recorded = text(one, "holderSubject");
            of == kind.id()
                && if subject.is_empty() || recorded.is_empty() {
                    name == holder
                } else {
                    recorded == subject
                }
        };
        self.authority
            .certificates_for(&scope, USE_CASE)
            .iter()
            .filter(|one| theirs(one))
            .map(|one| {
                let listed = self.authority.is_revoked(
                    &scope,
                    USE_CASE,
                    &text(one, "serialHex"),
                );
                let expired = ms_of(&text(one, "notAfter"))
                    .is_some_and(|ends| ends < now);
                let state = match &listed {
                    Some(e) if e["reason"] == "superseded" => "superseded",
                    Some(_) => "revoked",
                    None if expired => "expired",
                    None => "valid",
                };
                let listed = listed.unwrap_or(Json::Null);
                json!({
                    "serialHex": one["serialHex"],
                    "label": one["label"],
                    "subject": one["subject"],
                    "keyAlg": one["keyAlg"],
                    "notBefore": one["notBefore"],
                    "notAfter": one["notAfter"],
                    "thumbprint": one["thumbprint"],
                    "state": state,
                    "reason": listed["reason"],
                    "revokedAt": listed["revokedAt"],
                    "certificatePem": one["certificatePem"],
                })
            })
            .collect()
    }

    /// `signingCertificatesOf()`: the list with what an issue form needs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn standing(&self, kind: Kind, holder: &str) -> Json {
        let held = self.list(kind, holder);
        let active = held.iter().filter(|c| c["state"] == "valid").count();
        json!({
            "ok": true,
            "kind": kind.id(),
            "holder": holder,
            "implicitName": self.implicit_name(kind, holder),
            "certificates": held,
            "active": active,
            "max": self.max(),
            "keyAlgorithms": self.key_algorithms(),
            "defaultKeyAlg": self.default_key_alg(),
            "revocationReasons": REVOCATION_REASONS,
            "passwordMin": PASSWORD_MIN,
        })
    }

    /// The certificates that count towards the cap: every one that has not
    /// expired, a revoked one too, except one replaced in the act that
    /// issued its successor. By serial, normalised.
    fn counting(&self, held: &[Json]) -> Vec<String> {
        let scope = realm::current_id();
        let now = chrono::Utc::now().timestamp_millis();
        held.iter()
            .filter(|one| {
                ms_of(&text(one, "notAfter")).is_none_or(|ends| ends > now)
            })
            .map(|one| normal_serial(&text(one, "serialHex")))
            .filter(|serial| {
                self.authority
                    .is_revoked(&scope, USE_CASE, serial)
                    .is_none_or(|e| !text(&e, "note").starts_with(REPLACED))
            })
            .collect()
    }

    /// The key algorithm asked for, or why it is not issued.
    fn key_alg_of(&self, asked: &Asked) -> Result<KeyAlg, Refused> {
        let id = asked
            .key_alg
            .as_deref()
            .unwrap_or_else(|| self.default_key_alg());
        let known = catalog::key_alg(id).filter(|_| KEY_ALGS.contains(&id));
        let Some(key) = known else {
            return Err(Refused::new(
                codes::STS_PKI_0169,
                format!(
                    "\"{id}\" is not a key algorithm a {NOUN} is issued \
                     with here. It may be {}.",
                    KEY_ALGS.join(", ")
                ),
            ));
        };
        let (name, bits) = self.rsa_floor();
        if key.kind == "rsa" && i64::from(key.bits) < bits {
            return Err(Refused::new(
                codes::STS_PKI_0329,
                format!(
                    "A {id} {NOUN} is not issued: this realm refuses an RSA \
                     key under {bits} bits ({name}) wherever such a \
                     certificate is used, so every use of it would be \
                     refused. Choose {}, or lower {name} for this realm.",
                    self.key_algorithms().join(", ")
                ),
            ));
        }
        Ok(key)
    }

    /// `issue()`: one more certificate, under the holder's lock, so that
    /// two issued at once cannot both be the last the cap admits.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn issue(
        &self,
        kind: Kind,
        holder: &str,
        asked: &Asked,
        via: &str,
    ) -> Result<Issued, Refused> {
        let printable = !holder.chars().any(|c| (c as u32) < 0x20);
        if holder.is_empty() || holder.len() > 256 || !printable {
            return Err(Refused::new(
                codes::STS_PKI_0168,
                "The holder is named by a printable identifier of at most \
                 256 characters.",
            ));
        }
        let key = self.key_alg_of(asked)?;
        if let Some(why) = label_problem(&asked.label) {
            return Err(Refused::new(codes::STS_PKI_0169, why));
        }
        let of = Holder {
            kind: "tls",
            purpose: USE_CASE,
            holder_kind: kind.id(),
            name: holder,
            noun: NOUN,
        };
        self.lock
            .with(of, |lock| async move {
                self.issue_held(kind, holder, asked, &key, via, &lock)
            })
            .await?
    }

    /// The serials to replace, each of which must be a live one of theirs.
    fn replacing(
        kind: Kind,
        asked: &Asked,
        held: &[Json],
    ) -> Result<Vec<String>, Refused> {
        let mut out = Vec::new();
        for serial in &asked.replaces {
            let normal = normal_serial(serial);
            let live = held.iter().any(|one| {
                normal_serial(&text(one, "serialHex")) == normal
                    && one["revokedAt"].is_null()
            });
            if !live {
                return Err(Refused::new(
                    codes::STS_PKI_0320,
                    format!(
                        "\"{}\" is not a valid {NOUN} of this {}'s, so it \
                         cannot be replaced. Nothing was issued.",
                        serial.chars().take(80).collect::<String>(),
                        kind.id()
                    ),
                ));
            }
            if !out.contains(&normal) {
                out.push(normal);
            }
        }
        Ok(out)
    }

    fn issue_held(
        &self,
        kind: Kind,
        holder: &str,
        asked: &Asked,
        key: &KeyAlg,
        via: &str,
        lock: &Held,
    ) -> Result<Issued, Refused> {
        let held = self.list(kind, holder);
        let replaces = Self::replacing(kind, asked, &held)?;
        let mut counted = self.counting(&held);
        counted.retain(|serial| !replaces.contains(serial));
        if counted.len() >= self.max() {
            return Err(Refused::new(
                codes::STS_PKI_0220,
                format!(
                    "The {} \"{holder}\" already holds {} {NOUN}(s) that \
                     have not expired, which is {SETTING}. A revoked \
                     certificate counts until it expires.",
                    kind.id(),
                    counted.len()
                ),
            ));
        }
        let scope = realm::current_id();
        self.authority.ensure_scope(&scope)?;
        let implicit_name = self.implicit_name(kind, holder);
        let (private_pem, public_pem) = key.generate().map_err(|e| {
            Refused::new(
                codes::STS_PKI_0024,
                format!("That certificate could not be issued: {e}"),
            )
        })?;
        let drawn =
            sts_crypto::random::or_stop(sts_crypto::random::random_bytes(6));
        let drawn: String =
            drawn.iter().map(|byte| format!("{byte:02x}")).collect();
        let subject = match kind {
            Kind::Person => Some(self.entries.subject_for_name(holder)),
            Kind::Application => None,
        };
        let label = if asked.label.is_empty() {
            LABEL
        } else {
            &asked.label
        };
        let record = self.authority.certify(
            &scope,
            USE_CASE,
            &CertifySpec {
                slot: format!("{}:{holder}:{drawn}", kind.id()),
                label: Some(label.to_string()),
                common_name: Some(holder.to_string()),
                public_key_pem: public_pem,
                key_alg: key.id.clone(),
                days: Some(asked.days),
                profile: Some("digital-signature".into()),
                key_usage: Some(vec!["digitalSignature".into()]),
                extensions: Some(json!({ "subjectAltName": {
                    "present": true, "critical": false,
                    "names": [{ "kind": "uri", "value": implicit_name }] } })),
                holder_subject: subject.filter(|s| !s.is_empty()),
                ..CertifySpec::default()
            },
        )?;
        let serial = text(&record, "serialHex");
        if let Err(lapsed) = lock.still_held() {
            // Somebody else may hold the lock by now, and counted without
            // this one.
            let note =
                format!("issued to {holder} after the holder's lock ran out");
            self.take_back(&scope, &serial, &note);
            return Err(lapsed.into());
        }
        let (mut replaced, mut not_replaced) = (Vec::new(), Vec::new());
        for old in replaces {
            let note = format!("{REPLACED}{serial}");
            if !self.take_back(&scope, &old, &note) {
                not_replaced.push(old);
                continue;
            }
            let was = held
                .iter()
                .find(|o| normal_serial(&text(o, "serialHex")) == old);
            if let Some(was) = was {
                self.tell_revoked(kind, holder, was, "cessationOfOperation");
            }
            replaced.push(old);
        }
        tracing::info!(
            "{USE_CASE}: a {} {NOUN} was issued to the {} {holder} in \
             \"{scope}\", serial {serial}, expires {}. The private key was \
             handed to the caller and is not kept.",
            key.label,
            kind.id(),
            text(&record, "notAfter")
        );
        self.tell_issued(kind, holder, &record, label, via);
        Ok(Issued {
            record,
            implicit_name,
            replaced,
            not_replaced,
            holder: holder.to_string(),
            private_key_pem: private_pem,
        })
    }

    fn tell_issued(
        &self,
        kind: Kind,
        holder: &str,
        record: &Json,
        label: &str,
        via: &str,
    ) {
        let (to, user) = match kind {
            Kind::Application => (
                format!("the application {holder}"),
                format!("A {NOUN} was issued to this application."),
            ),
            Kind::Person => {
                (holder.to_string(), format!("You were issued a {NOUN}."))
            }
        };
        self.signals.certificate_changed(&json!({
            kind_member(kind): holder,
            "initiatingEntity": "admin",
            "via": via,
            "pem": record["certificatePem"],
            "changeType": "create",
            "friendlyName": label,
            "reasonAdmin": format!("A {NOUN} was issued to {to}."),
            "reasonUser": user,
        }));
    }

    /// A revocation the holder did not ask for. One that cannot be made is
    /// said with its code: that certificate is still valid.
    fn take_back(&self, scope: &str, serial: &str, note: &str) -> bool {
        let done = self.authority.revoke(
            scope,
            USE_CASE,
            serial,
            Some("cessationOfOperation"),
            "",
            note,
        );
        if let Err(e) = &done {
            tracing::error!(
                "{}{USE_CASE}: the revocation of the {NOUN} serial {serial} \
                 ({note}) could not be made: {}. It is still valid: revoke \
                 it.",
                tag(codes::STS_PKI_0325),
                e.sentence()
            );
        }
        done.is_ok()
    }

    /// `revoke()`: one of THIS holder's, by its serial.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn revoke(
        &self,
        kind: Kind,
        holder: &str,
        serial: &str,
        reason: &str,
    ) -> Result<Revoked, Refused> {
        let wanted = normal_serial(serial);
        let mine = self
            .list(kind, holder)
            .into_iter()
            .find(|one| normal_serial(&text(one, "serialHex")) == wanted);
        let Some(mine) = mine else {
            return Err(Refused::new(
                codes::STS_PKI_0221,
                format!(
                    "The {} \"{holder}\" holds no {NOUN} with that serial \
                     number.",
                    kind.id()
                ),
            ));
        };
        let reason = REVOCATION_REASONS
            .into_iter()
            .find(|known| *known == reason)
            .unwrap_or("cessationOfOperation");
        let whose = match kind {
            Kind::Application => format!("the application {holder}"),
            Kind::Person => holder.to_string(),
        };
        let done = self.authority.revoke(
            &realm::current_id(),
            USE_CASE,
            &text(&mine, "serialHex"),
            Some(reason),
            &text(&mine, "subject"),
            &format!("revoked for {whose} by an administrator"),
        )?;
        self.tell_revoked(kind, holder, &mine, reason);
        Ok(Revoked {
            certificate: mine,
            reason: reason.to_string(),
            entry: done.entry,
            already: done.already,
        })
    }

    /// `revokeRecord()`'s signals: the holder's credential changed, and was
    /// compromised where that is why.
    fn tell_revoked(&self, kind: Kind, holder: &str, one: &Json, why: &str) {
        let (whose, of, via) = match kind {
            Kind::Application => (
                format!("the application {holder}"),
                "this application",
                "/admin/applications",
            ),
            Kind::Person => (holder.to_string(), "yours", "/admin/users"),
        };
        self.signals.certificate_changed(&json!({
            kind_member(kind): holder,
            "initiatingEntity": "admin",
            "via": via,
            "pem": one["certificatePem"],
            "x509Serial": one["serialHex"],
            "changeType": "revoke",
            "friendlyName": one["label"],
            "reasonAdmin": format!("A {NOUN} of {whose} was revoked ({why})."),
            "reasonUser": format!("A {NOUN} of {of} was revoked."),
        }));
        if why == "keyCompromise" {
            self.signals.credential_compromised(&json!({
                kind_member(kind): holder,
                "initiatingEntity": "admin",
                "via": via,
                "credentialType": "x509",
                "reasonAdmin": format!(
                    "A {NOUN} of {whose} (serial {}) was revoked because its \
                     key was compromised.",
                    text(one, "serialHex")
                ),
                "reasonUser": format!(
                    "A {NOUN} of {of} was revoked because somebody else may \
                     have its key."
                ),
            }));
        }
    }

    /// `bundle()`: the PKCS#12, the encrypted key and the chain. SLOW ON
    /// PURPOSE, a derivation in each file: call it on a crypto thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn files(issued: &Issued, password: &str) -> Result<Json, Refused> {
        let label = text(&issued.record, "label");
        let stem = file_stem(&issued.holder, &label);
        let friendly = format!("{} ({label})", issued.holder);
        let mut certificates = vec![text(&issued.record, "certificatePem")];
        certificates.extend(
            issued.record["chainPem"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Json::as_str)
                .map(str::to_string),
        );
        let chain: String = certificates
            .iter()
            .map(|one| format!("{}\n", one.trim()))
            .collect();
        let made = || -> Result<(String, String), String> {
            let der = |pem: &String| {
                sts_pki::x509::keys::pem_to_der(pem).map_err(|e| e.to_string())
            };
            let key = der(&issued.private_key_pem)?;
            let certificates = certificates
                .iter()
                .map(der)
                .collect::<Result<Vec<_>, _>>()?;
            let bag = key_files::pkcs12_base64(
                &key,
                &certificates,
                &friendly,
                password,
            )
            .map_err(|e| e.to_string())?;
            let pem = key_files::encrypted_pkcs8_pem(&key, password)
                .map_err(|e| e.to_string())?;
            Ok((bag, pem))
        };
        let (bag, pem) = made().map_err(|why| {
            Refused::new(
                codes::STS_PKI_0024,
                format!("The certificate's files could not be made: {why}"),
            )
        })?;
        Ok(json!({
            "pkcs12": { "name": format!("{stem}.p12"),
                        "mime": "application/x-pkcs12", "base64": bag },
            "key": { "name": format!("{stem}-key.pem"),
                     "mime": "application/x-pem-file", "text": pem },
            "chain": { "name": format!("{stem}-chain.pem"),
                       "mime": "application/x-pem-file", "text": chain },
        }))
    }

    /// A certificate whose files could not be made is no use to anybody:
    /// its key was never handed over.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn abandon(&self, issued: &Issued) {
        let scope = realm::current_id();
        let serial = text(&issued.record, "serialHex");
        let note = format!("its files were never made for {}", issued.holder);
        self.take_back(&scope, &serial, &note);
    }
}

fn kind_member(kind: Kind) -> &'static str {
    match kind {
        Kind::Person => "username",
        Kind::Application => "application",
    }
}
