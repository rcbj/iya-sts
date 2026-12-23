// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CERTIFICATES A PERSON OR AN APPLICATION HOLDS
//! (`common/tls_client_certificates.js`), each for one [`Purpose`]:
//!
//! * `message-signing` (#521), what a WS-Trust requester signs with: it
//!   signs and does nothing else, so it has no extended key usage;
//! * `tls-client`, who somebody is at a handshake.
//!
//! Each comes from its own Issuing CA of the realm, and a leaf of one is
//! nobody at the other's doors. Its `urn:sts:` name is what maps it back to
//! the holder.
//!
//! **THE PRIVATE KEY IS HANDED OVER ONCE AND NOT STORED**: in files under a
//! password the caller chose, or, to the person who asked for it on the
//! portal, as it is (#671). Neither it nor the password is logged.
//!
//! What a holder holds is read from the authority's register at each
//! question. Node keeps an index of it beside the register; the register is
//! one row read whole here either way.
//!
//! NOT PORTED: a certificate named after its holder's directory entry
//! (`directorySubject`), and the expiry reminder's note of one. And the
//! marker of an issuance whose process stopped after it certified: with
//! `persistence.atomicUnits` the certificate is one commit, and without it
//! one that was made and never handed over stays on the register, where it
//! is listed and can be revoked.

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

use crate::assertion_keys::{By, REVOCATION_REASONS};
use crate::holder_lock::{Held, Holder, HolderLock, LockRefused};
use crate::ports::{Entries, Signals};

/// `PKCS12_PASSWORD_MIN`.
pub const PASSWORD_MIN: usize = 8;
/// How the register's note of a replaced certificate begins: it left the
/// holder's count in the act that issued the next.
const REPLACED: &str = "replaced in the act that issued serial ";

/// `KEY_ALGS`: what a browser and every TLS stack present.
const TLS_KEY_ALGS: [&str; 4] = ["rsa-2048", "rsa-3072", "ec-p256", "ec-p384"];

/// `MESSAGE_SIGNING_KEY_ALGS`: no browser's, so the post-quantum signatures
/// XML Signature names are among them.
const MESSAGE_SIGNING_KEY_ALGS: [&str; 9] = [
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

/// `PURPOSES`: what a certificate is for.
#[derive(Debug)]
pub struct Purpose {
    /// Its Issuing CA, and the end of its files' names.
    pub use_case: &'static str,
    pub noun: &'static str,
    label: &'static str,
    profile: &'static str,
    client_auth: bool,
    key_algs: &'static [&'static str],
    /// A person's cap and an application's, in every pair here.
    most: [&'static str; 2],
    cap: [ErrorCode; 2],
    not_held: [ErrorCode; 2],
}

pub static MESSAGE_SIGNING: Purpose = Purpose {
    use_case: "message-signing",
    noun: "message-signing certificate",
    label: "Message-signing certificate",
    profile: "digital-signature",
    client_auth: false,
    key_algs: &MESSAGE_SIGNING_KEY_ALGS,
    most: ["pki.messageSigningCertificateMax"; 2],
    cap: [codes::STS_PKI_0220; 2],
    not_held: [codes::STS_PKI_0221; 2],
};

pub static TLS_CLIENT: Purpose = Purpose {
    use_case: "tls-client",
    noun: "TLS client certificate",
    label: "TLS client certificate",
    profile: "tls-client",
    client_auth: true,
    key_algs: &TLS_KEY_ALGS,
    most: [
        "pki.personTlsClientCertificateMax",
        "pki.applicationTlsClientCertificateMax",
    ],
    cap: [codes::STS_PKI_0170, codes::STS_PKI_0180],
    not_held: [codes::STS_PKI_0171, codes::STS_PKI_0181],
};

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

    fn of<T: Copy>(self, pair: &[T; 2]) -> T {
        match self {
            Kind::Person => pair[0],
            Kind::Application => pair[1],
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
    /// A person's own address, which a certificate picker shows.
    pub email: String,
    /// `{ name, value }` of the subject after its common name: where the
    /// holder's entry is.
    pub names: Vec<Json>,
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
    purpose: &'static Purpose,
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

impl Issued {
    /// The leaf, then its issuers.
    fn certificates(&self) -> Vec<String> {
        let mut out = vec![text(&self.record, "certificatePem")];
        let above = self.record["chainPem"].as_array().into_iter().flatten();
        out.extend(above.filter_map(Json::as_str).map(str::to_string));
        out
    }
}

/// The two files the portal hands a person.
pub struct PemFiles {
    pub key_name: String,
    pub key: String,
    pub chain_name: String,
    pub chain: String,
}

fn pem_chain(certificates: &[String]) -> String {
    certificates
        .iter()
        .map(|one| format!("{}\n", one.trim()))
        .collect()
}

/// `/^[^\s@]+@[^\s@]+$/`.
fn is_address(text: &str) -> bool {
    let text = text.trim();
    text.split_once('@').is_some_and(|(name, host)| {
        !name.is_empty()
            && !host.is_empty()
            && !host.contains('@')
            && !text.contains(char::is_whitespace)
    })
}

/// A certificate revoked.
#[derive(Debug, Clone)]
pub struct Revoked {
    /// The row [`HolderCertificates::list`] answered.
    pub certificate: Json,
    pub reason: String,
    pub entry: Json,
    pub already: bool,
}

pub struct HolderCertificates {
    pub purpose: &'static Purpose,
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
fn file_stem(purpose: &Purpose, holder: &str, label: &str) -> String {
    let named = if label.is_empty() || label == purpose.label {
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
    format!("{out}-{}", purpose.use_case)
}

impl HolderCertificates {
    /// `rsaFloorFor()`: the strictest floor an RSA key meets here where it
    /// is used, and the setting it is. What signs a message signs XML.
    fn rsa_floor(&self) -> (&'static str, i64) {
        let bits = |name: &str| self.settings.value_of(name).as_int();
        let peer = bits("keys.peerRsaMinBits").max(2048);
        let xml = bits("saml.xmlSignatureMinRsaBits");
        if !self.purpose.client_auth && xml > peer {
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
        self.purpose
            .key_algs
            .iter()
            .copied()
            .filter(admits)
            .collect()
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
    pub fn max(&self, kind: Kind) -> usize {
        let most = kind.of(&self.purpose.most);
        let most = self.settings.value_of(most).as_int();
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
            .certificates_for(&scope, self.purpose.use_case)
            .iter()
            .filter(|one| theirs(one))
            .map(|one| {
                let listed = self.authority.is_revoked(
                    &scope,
                    self.purpose.use_case,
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
            "max": self.max(kind),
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
                    .is_revoked(&scope, self.purpose.use_case, serial)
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
        let known = catalog::key_alg(id)
            .filter(|_| self.purpose.key_algs.contains(&id));
        let Some(key) = known else {
            return Err(Refused::new(
                codes::STS_PKI_0169,
                format!(
                    "\"{id}\" is not a key algorithm a {} is issued with \
                     here. It may be {}.",
                    self.purpose.noun,
                    self.purpose.key_algs.join(", ")
                ),
            ));
        };
        let (name, bits) = self.rsa_floor();
        if key.kind == "rsa" && i64::from(key.bits) < bits {
            return Err(Refused::new(
                codes::STS_PKI_0329,
                format!(
                    "A {id} {} is not issued: this realm refuses an RSA \
                     key under {bits} bits ({name}) wherever such a \
                     certificate is used, so every use of it would be \
                     refused. Choose {}, or lower {name} for this realm.",
                    self.purpose.noun,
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
        by: By<'_>,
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
            purpose: self.purpose.use_case,
            holder_kind: kind.id(),
            name: holder,
            noun: self.purpose.noun,
        };
        self.lock
            .with(of, |lock| async move {
                self.issue_held(kind, holder, asked, &key, by, &lock)
            })
            .await?
    }

    /// The serials to replace, each of which must be a live one of theirs.
    fn replacing(
        &self,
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
                        "\"{}\" is not a valid {} of this {}'s, so it \
                         cannot be replaced. Nothing was issued.",
                        serial.chars().take(80).collect::<String>(),
                        self.purpose.noun,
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
        by: By<'_>,
        lock: &Held,
    ) -> Result<Issued, Refused> {
        let held = self.list(kind, holder);
        let replaces = self.replacing(kind, asked, &held)?;
        let mut counted = self.counting(&held);
        counted.retain(|serial| !replaces.contains(serial));
        if counted.len() >= self.max(kind) {
            let (purpose, count) = (self.purpose, counted.len());
            // A person issues their own of these, on the portal.
            let theirs = kind == Kind::Person && purpose.client_auth;
            let mut why = if theirs {
                format!(
                    "You already hold {count} TLS client certificate(s) that \
                     have not expired, which is the most this service issues \
                     to one person."
                )
            } else {
                format!(
                    "The {} \"{holder}\" already holds {count} {}(s) that \
                     have not expired, which is {}.",
                    kind.id(),
                    purpose.noun,
                    kind.of(&purpose.most)
                )
            };
            why.push_str(" A revoked certificate counts until it expires.");
            return Err(Refused::new(kind.of(&purpose.cap), why));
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
            self.purpose.label
        } else {
            &asked.label
        };
        let mut names = vec![json!({ "kind": "uri", "value": implicit_name })];
        if kind == Kind::Person && is_address(&asked.email) {
            let email = asked.email.trim();
            names.push(json!({ "kind": "email", "value": email }));
        }
        let mut extensions = json!({ "subjectAltName": {
            "present": true, "critical": false, "names": names } });
        // One that the key can do and no other: a strict peer refuses a
        // usage its key cannot perform.
        let mut usage = vec!["digitalSignature".to_string()];
        if self.purpose.client_auth {
            extensions["extKeyUsage"] = json!({
                "present": true, "critical": false,
                "usages": ["clientAuth"] });
            if key.kind == "rsa" {
                usage.push("keyEncipherment".into());
            }
        }
        let record = self.authority.certify(
            &scope,
            self.purpose.use_case,
            &CertifySpec {
                slot: format!("{}:{holder}:{drawn}", kind.id()),
                label: Some(label.to_string()),
                common_name: Some(holder.to_string()),
                public_key_pem: public_pem,
                key_alg: key.id.clone(),
                days: Some(asked.days),
                profile: Some(self.purpose.profile.into()),
                key_usage: Some(usage),
                extensions: Some(extensions),
                names: asked.names.clone(),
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
                self.tell_revoked(
                    kind,
                    holder,
                    was,
                    "cessationOfOperation",
                    by,
                );
            }
            replaced.push(old);
        }
        tracing::info!(
            "{}: a {} {} was issued to the {} {holder} in \
             \"{scope}\", serial {serial}, expires {}. The private key was \
             handed to the caller and is not kept.",
            self.purpose.use_case,
            key.label,
            self.purpose.noun,
            kind.id(),
            text(&record, "notAfter")
        );
        self.tell_issued(kind, holder, &record, label, by);
        Ok(Issued {
            record,
            implicit_name,
            replaced,
            not_replaced,
            purpose: self.purpose,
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
        by: By<'_>,
    ) {
        let noun = self.purpose.noun;
        let (to, user) = match kind {
            Kind::Application => (
                format!("the application {holder}"),
                format!("A {noun} was issued to this application."),
            ),
            Kind::Person => {
                (holder.to_string(), format!("You were issued a {noun}."))
            }
        };
        self.signals.certificate_changed(&json!({
            kind_member(kind): holder,
            "initiatingEntity": by.initiating,
            "via": by.via,
            "pem": record["certificatePem"],
            "changeType": "create",
            "friendlyName": label,
            "reasonAdmin": format!("A {noun} was issued to {to}."),
            "reasonUser": user,
        }));
    }

    /// A revocation the holder did not ask for. One that cannot be made is
    /// said with its code: that certificate is still valid.
    fn take_back(&self, scope: &str, serial: &str, note: &str) -> bool {
        let done = self.authority.revoke(
            scope,
            self.purpose.use_case,
            serial,
            Some("cessationOfOperation"),
            "",
            note,
        );
        if let Err(e) = &done {
            let (what, noun) = (self.purpose.use_case, self.purpose.noun);
            tracing::error!(
                "{}{what}: the revocation of the {noun} serial {serial} \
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
        by: By<'_>,
    ) -> Result<Revoked, Refused> {
        let wanted = normal_serial(serial);
        let mine = self
            .list(kind, holder)
            .into_iter()
            .find(|one| normal_serial(&text(one, "serialHex")) == wanted);
        let Some(mine) = mine else {
            let theirs = kind == Kind::Person && self.purpose.client_auth;
            let why = if theirs {
                "You hold no TLS client certificate with that serial number."
                    .to_string()
            } else {
                format!(
                    "The {} \"{holder}\" holds no {} with that serial \
                     number.",
                    kind.id(),
                    self.purpose.noun
                )
            };
            return Err(Refused::new(kind.of(&self.purpose.not_held), why));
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
            self.purpose.use_case,
            &text(&mine, "serialHex"),
            Some(reason),
            &text(&mine, "subject"),
            &if by.initiating == "user" {
                format!("revoked by {holder} on the user portal")
            } else {
                format!("revoked for {whose} by an administrator")
            },
        )?;
        self.tell_revoked(kind, holder, &mine, reason, by);
        Ok(Revoked {
            certificate: mine,
            reason: reason.to_string(),
            entry: done.entry,
            already: done.already,
        })
    }

    /// `revokeRecord()`'s signals: the holder's credential changed, and was
    /// compromised where that is why.
    fn tell_revoked(
        &self,
        kind: Kind,
        holder: &str,
        one: &Json,
        why: &str,
        by: By<'_>,
    ) {
        let noun = self.purpose.noun;
        let whose = match kind {
            Kind::Application => format!("the application {holder}"),
            Kind::Person => holder.to_string(),
        };
        let user = match kind {
            Kind::Person if by.initiating == "user" => {
                format!("You revoked a {noun}")
            }
            Kind::Person => format!("A {noun} of yours was revoked"),
            Kind::Application => {
                format!("A {noun} of this application was revoked")
            }
        };
        self.signals.certificate_changed(&json!({
            kind_member(kind): holder,
            "initiatingEntity": by.initiating,
            "via": by.via,
            "pem": one["certificatePem"],
            "x509Serial": one["serialHex"],
            "changeType": "revoke",
            "friendlyName": one["label"],
            "reasonAdmin": format!("A {noun} of {whose} was revoked ({why})."),
            "reasonUser": format!("{user}."),
        }));
        if why == "keyCompromise" {
            self.signals.credential_compromised(&json!({
                kind_member(kind): holder,
                "initiatingEntity": by.initiating,
                "via": by.via,
                "credentialType": "x509",
                "reasonAdmin": format!(
                    "A {noun} of {whose} (serial {}) was revoked because its \
                     key was compromised.",
                    text(one, "serialHex")
                ),
                "reasonUser": format!(
                    "{user} because somebody else may have its key."
                ),
            }));
        }
    }

    /// `bundle()`: the PKCS#12, the encrypted key and the chain. SLOW ON
    /// PURPOSE, a derivation in each file: call it on a crypto thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn files(issued: &Issued, password: &str) -> Result<Json, Refused> {
        let label = text(&issued.record, "label");
        let stem = file_stem(issued.purpose, &issued.holder, &label);
        let friendly = format!("{} ({label})", issued.holder);
        let certificates = issued.certificates();
        let chain = pem_chain(&certificates);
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

    /// `pemFiles()`: the key as it is and the chain, for the person who
    /// asked for it on the portal (#671).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pem_files(issued: &Issued) -> PemFiles {
        let label = text(&issued.record, "label");
        let stem = file_stem(issued.purpose, &issued.holder, &label);
        PemFiles {
            key_name: format!("{stem}-key.pem"),
            key: format!("{}\n", issued.private_key_pem.trim()),
            chain_name: format!("{stem}-chain.pem"),
            chain: pem_chain(&issued.certificates()),
        }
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
