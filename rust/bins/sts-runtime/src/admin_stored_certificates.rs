// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CERTIFICATES STORED ON AN ENTRY (`admin_actions.ts`'s
//! `storedCertificateAction()`, #1061 and #1227): what an outside authority
//! issued to a person or an application, kept in `userCertificate`. Such a
//! certificate is somebody only while it is stored here, byte for byte, and
//! on no other entry of the realm. Its names are not read for that.
//!
//! An RSA key every use of which this realm would refuse is not stored
//! (#2602), and one that is stored already is not judged again.
//!
//! The registers' lock is held around an act, so what is compared is what is
//! written over. Two nodes that store one certificate on two entries at once
//! both succeed, and it signs in neither: the count is asked at the sign-in.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{SettingValue, Settings};
use sts_crypto::content_hash::sha256_hex;
use sts_directory::entries::Field;
use sts_directory::LiveIndex;
use sts_enroll::ports::EntryRead;
use sts_mgmt_api::setup::Answered;
use sts_pki::fields::{certificate_facts, CertificateFacts};
use sts_pki::path::entry::name_lines;
use sts_pki::x509::read::Certificate;
use sts_registers::applications::ApplicationRegistry;
use sts_store::codec::{certificate_der_of, CERTIFICATE_ATTRIBUTES};

use super::{ok, refused, text};

/// What a new certificate is written under (RFC 4523 section 2.1).
const WRITTEN: &str = "userCertificate;binary";

pub(super) struct StoredCertificates<'a> {
    pub apps: &'a ApplicationRegistry,
    pub enroll: &'a sts_enroll::wiring::Families,
    pub index: &'a LiveIndex,
    pub audit: &'a sts_audit::AuditLog,
    pub settings: &'a Settings,
}

/// Whose entry it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Whose {
    Person,
    Application,
}

impl Whose {
    fn noun(self) -> &'static str {
        match self {
            Whose::Person => "person",
            Whose::Application => "application",
        }
    }

    /// The member an answer and an event name the holder in.
    fn member(self) -> &'static str {
        match self {
            Whose::Person => "user",
            Whose::Application => "application",
        }
    }

    fn no_entry(self) -> ErrorCode {
        match self {
            Whose::Person => codes::STS_ADMIN_0898,
            Whose::Application => codes::STS_ADMIN_0906,
        }
    }
}

/// `(sha256, der)` of every certificate stored on an entry.
fn held_by(entry: &EntryRead) -> Vec<(String, Vec<u8>)> {
    CERTIFICATE_ATTRIBUTES
        .iter()
        .flat_map(|name| entry.values(name))
        .filter_map(|value| certificate_der_of(&value))
        .map(|der| (sha256_hex(&der), der))
        .collect()
}

/// `describeStoredCertificate()`.
fn described(der: Option<&[u8]>) -> Json {
    let read = der.and_then(|der| {
        let facts = certificate_facts(der).ok()?;
        Some((Certificate::from_der(der).ok()?, facts))
    });
    let sha256 = der.map(sha256_hex).unwrap_or_default();
    let Some((cert, facts)) = read else {
        return json!({ "sha256": sha256, "subject": "", "issuer": "",
                       "serialNumber": "", "notBefore": "", "notAfter": "",
                       "expired": false, "readable": false });
    };
    json!({
        "sha256": sha256,
        "subject": name_lines(&cert.subject_der).join(", "),
        "issuer": name_lines(&cert.issuer_der).join(", "),
        "serialNumber": facts.serial_hex.to_uppercase(),
        "notBefore": facts.valid_from, "notAfter": facts.valid_to,
        "expired": cert.not_after < chrono::Utc::now(),
        "readable": true,
    })
}

/// `describeSshCertificates()`: the realm's own records of the SSH user
/// certificates it issued, a value that is none of them left out.
fn ssh_certificates(values: &[String]) -> Vec<Json> {
    values
        .iter()
        .filter_map(|value| serde_json::from_str::<Json>(value).ok())
        .filter(|one| !text(one, "serialHex").is_empty())
        .map(|one| {
            let authority = match text(&one, "authority") {
                none if none.is_empty() => "classical".to_string(),
                named => named,
            };
            let principals = one["principals"].as_array().cloned();
            json!({
                "serialHex": text(&one, "serialHex").to_lowercase(),
                "keyType": text(&one, "keyType"),
                "keyFingerprint": text(&one, "keyFingerprint"),
                "principals": principals.unwrap_or_default(),
                "issuedAt": text(&one, "issuedAt"),
                "notAfter": text(&one, "notAfter"),
                "authority": authority,
                "certificate": text(&one, "certificate"),
            })
        })
        .collect()
}

/// `certificateDerFrom()`: one certificate, as PEM or as base64 DER.
fn one_certificate(given: &str) -> Option<(Vec<u8>, CertificateFacts)> {
    let given = given.trim();
    if given.matches("-----BEGIN CERTIFICATE-----").count() > 1 {
        return None;
    }
    let der = certificate_der_of(given)?;
    let facts = certificate_facts(&der).ok()?;
    Some((der, facts))
}

fn pem_of(der: &[u8]) -> String {
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for (i, c) in STANDARD.encode(der).chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            out.push('\n');
        }
        out.push(c);
    }
    out.push_str("\n-----END CERTIFICATE-----\n");
    out
}

impl StoredCertificates<'_> {
    /// One of the acts, on the entry its path is about.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act(
        &self,
        action: &str,
        application: bool,
        body: &Json,
    ) -> Answered {
        let whose = if application {
            Whose::Application
        } else {
            Whose::Person
        };
        let named = match whose {
            Whose::Application => text(body, "application"),
            Whose::Person => match text(body, "user") {
                none if none.is_empty() => text(body, "username"),
                user => user,
            },
        };
        let (who, entry) = match self.entry_of(
            whose,
            &named,
            ", and storing a certificate creates nobody",
        ) {
            Ok(found) => found,
            Err(no) => return no,
        };
        if action == "add-certificate" {
            self.add(whose, &who, &entry, body)
        } else {
            self.remove(whose, &who, &entry, body)
        }
    }

    /// `GET /admin-api/users/certificates`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn of_person(&self, named: &str) -> Answered {
        match self.entry_of(Whose::Person, named, "") {
            Ok((who, entry)) => ok(self.view(Whose::Person, &who, &entry)),
            Err(no) => no,
        }
    }

    /// The `stored` member of an application's credentials.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn of_application(&self, identifier: &str) -> Option<Json> {
        let entry = self.read(Whose::Application, identifier)?;
        Some(self.view(Whose::Application, identifier, &entry))
    }

    fn read(&self, whose: Whose, who: &str) -> Option<EntryRead> {
        self.enroll.tls_client.entries.read(whose.noun(), who)
    }

    fn entry_of(
        &self,
        whose: Whose,
        named: &str,
        and: &str,
    ) -> Result<(String, EntryRead), Answered> {
        if named.is_empty() {
            return Err(match whose {
                Whose::Application => refused(
                    codes::STS_ADMIN_0529,
                    vec!["Name the application in `application`.".into()],
                ),
                Whose::Person => refused(
                    codes::STS_ADMIN_0518,
                    vec!["Name the person in `user`.".into()],
                ),
            });
        }
        let who = match whose {
            Whose::Person => named.to_string(),
            // By any of its names, as the register holds it.
            Whose::Application => self
                .apps
                .get(named)
                .map(|entry| text(&entry, "identifier"))
                .unwrap_or_default(),
        };
        let entry = (!who.is_empty()).then(|| self.read(whose, &who)).flatten();
        entry.map(|entry| (who, entry)).ok_or_else(|| {
            refused(
                whose.no_entry(),
                vec![format!(
                    "There is no {} called \"{named}\" here{and}.",
                    whose.noun()
                )],
            )
        })
    }

    /// `storedCertificatesFor()`.
    fn view(&self, whose: Whose, who: &str, entry: &EntryRead) -> Json {
        let rows = held_by(entry);
        let certificates: Vec<Json> =
            rows.iter().map(|(_, der)| described(Some(der))).collect();
        let what = match whose {
            Whose::Person => "signs this person in",
            Whose::Application => "authenticates this application",
        };
        let mut out = json!({
            "ok": true, whose.member(): who, "dn": entry.dn,
            "certificates": certificates,
            "rule": format!(
                "A certificate from an outside certificate authority {what} \
                 only while it is stored here, byte for byte, and on no \
                 other entry of the realm. A renewed certificate is stored \
                 again."
            ),
        });
        if whose == Whose::Person {
            let mail = ["userSMIMECertificate;binary", "userSMIMECertificate"]
                .iter()
                .flat_map(|name| entry.values(name))
                .map(|value| described(certificate_der_of(&value).as_deref()))
                .collect::<Vec<_>>();
            out["smimeCertificates"] = json!(mail);
            let ssh = entry.values("stsSshUserCertificate");
            out["sshCertificates"] = json!(ssh_certificates(&ssh));
        }
        out
    }

    /// `storedCertificateFloorProblem()`.
    fn floor_problem(&self, facts: &CertificateFacts) -> Option<String> {
        let checked = self.settings.value_of("keys.storedCertificateRsaFloor");
        if matches!(checked, SettingValue::Bool(false))
            || !matches!(facts.key_alg.as_str(), "rsa" | "rsa-pss")
        {
            return None;
        }
        let bits = |name: &str| self.settings.value_of(name).as_int();
        let mut floor =
            ("keys.peerRsaMinBits", bits("keys.peerRsaMinBits").max(2048));
        let xml = bits("saml.xmlSignatureMinRsaBits");
        if xml > floor.1 {
            floor = ("saml.xmlSignatureMinRsaBits", xml);
        }
        if i64::from(facts.key_bits) >= floor.1 {
            return None;
        }
        Some(format!(
            "The certificate's key is a {}-bit RSA key, and this realm \
             refuses an RSA key under {} bits ({}) at a certificate sign-in \
             or on a signed WS-Trust request, so it was not stored. Store a \
             certificate for a larger key, or turn \
             keys.storedCertificateRsaFloor off for this realm.",
            facts.key_bits, floor.1, floor.0
        ))
    }

    fn add(
        &self,
        whose: Whose,
        who: &str,
        entry: &EntryRead,
        body: &Json,
    ) -> Answered {
        let Some((der, facts)) = one_certificate(&text(body, "certificate"))
        else {
            return refused(
                codes::STS_ADMIN_0897,
                vec!["`certificate` is one X.509 certificate, as a PEM block \
                      (-----BEGIN CERTIFICATE-----) or base64 DER. Only the \
                      leaf: the authority that issued it goes in the Client \
                      Truststores."
                    .into()],
            );
        };
        let sha256 = sha256_hex(&der);
        let held = held_by(entry);
        let already = held.iter().any(|(one, _)| *one == sha256);
        if !already {
            if let Some(why) = self.floor_problem(&facts) {
                return refused(codes::STS_ADMIN_1102, vec![why]);
            }
        }
        let realm = sts_core::realm::current_id();
        let elsewhere: Vec<String> = self
            .index
            .holding(&realm, Field::CertificateDigest, &sha256)
            .into_iter()
            .map(|(_, one)| one.dn)
            .filter(|dn| !dn.eq_ignore_ascii_case(&entry.dn))
            .collect();
        if !elsewhere.is_empty() {
            return refused(
                codes::STS_ADMIN_0899,
                vec![format!(
                    "That certificate is already stored on {}. Stored on two \
                     entries it signs nobody in; take it off there first.",
                    elsewhere.join(", ")
                )],
            );
        }
        if !already {
            let cap = self.settings.value_of("ldap.maxCertificatesPerEntry");
            let cap = usize::try_from(cap.as_int()).unwrap_or(0);
            let stored: usize = CERTIFICATE_ATTRIBUTES
                .iter()
                .map(|name| entry.values(name).len())
                .sum();
            if stored >= cap {
                return refused(
                    codes::STS_LDAP_0228,
                    vec![format!(
                        "The entry already holds {cap} certificates, which \
                         is ldap.maxCertificatesPerEntry. The entry is \
                         unchanged."
                    )],
                );
            }
            let mut values = entry.values(WRITTEN);
            values.push(STANDARD.encode(&der));
            if !self.write(whose, who, WRITTEN, &values) {
                return self.gone(whose, who);
            }
        }
        self.done(whose, who, &der, true, !already)
    }

    fn remove(
        &self,
        whose: Whose,
        who: &str,
        entry: &EntryRead,
        body: &Json,
    ) -> Answered {
        let sha256 = match text(body, "sha256") {
            none if none.is_empty() => text(body, "fingerprint"),
            given => given,
        };
        let sha256 = sha256.replace(':', "").trim().to_lowercase();
        let held = held_by(entry);
        let Some((_, der)) = held.iter().find(|(one, _)| *one == sha256) else {
            let lists = match whose {
                Whose::Application => {
                    "GET /admin-api/applications?application= lists what it \
                     stores, under credentials.stored."
                }
                Whose::Person => {
                    "GET /admin-api/users/certificates lists what it stores."
                }
            };
            return refused(
                codes::STS_ADMIN_0900,
                vec![format!(
                    "The entry of \"{who}\" stores no certificate with the \
                     SHA-256 \"{sha256}\". {lists}"
                )],
            );
        };
        for name in CERTIFICATE_ATTRIBUTES {
            let values = entry.values(name);
            let mut kept = values.clone();
            kept.retain(|value| {
                certificate_der_of(value)
                    .is_none_or(|der| sha256_hex(&der) != sha256)
            });
            if kept.len() != values.len()
                && !self.write(whose, who, name, &kept)
            {
                return self.gone(whose, who);
            }
        }
        self.done(whose, who, der, false, true)
    }

    fn write(
        &self,
        whose: Whose,
        who: &str,
        name: &str,
        values: &[String],
    ) -> bool {
        let entries = &self.enroll.tls_client.entries;
        entries.write(whose.noun(), who, name, values)
    }

    fn gone(&self, whose: Whose, who: &str) -> Answered {
        refused(
            whose.no_entry(),
            vec![format!(
                "There is no {} called \"{who}\" here.",
                whose.noun()
            )],
        )
    }

    /// The row, the event and the answer.
    fn done(
        &self,
        whose: Whose,
        who: &str,
        der: &[u8],
        added: bool,
        changed: bool,
    ) -> Answered {
        let sha256 = sha256_hex(der);
        let entry = self.read(whose, who).unwrap_or_default();
        let (verb, on) = if added {
            ("stored", "on")
        } else {
            ("removed", "from")
        };
        let (label, member) = match whose {
            Whose::Application => {
                (format!("the application {who}"), "application")
            }
            Whose::Person => (who.to_string(), "username"),
        };
        self.audit.audit(&json!({
            "category": "authentication",
            "action": if added { "certificate.stored" }
                      else { "certificate.unstored" },
            "actor": "admin-api", "target": who, "outcome": "success",
            "summary": format!(
                "a certificate (SHA-256 {sha256}) was {verb} {on} the entry \
                 of {label}"
            ),
            "detail": { member: who, "dn": entry.dn, "sha256": sha256,
                        "via": "api", "changed": changed },
        }));
        if changed {
            let user = match (whose, added) {
                (Whose::Application, true) => {
                    "A certificate was stored on this application; it \
                     authenticates the application."
                }
                (Whose::Application, false) => {
                    "A certificate stored on this application was removed."
                }
                (Whose::Person, true) => {
                    "A certificate was stored on your account; it signs you \
                     in."
                }
                (Whose::Person, false) => {
                    "A certificate stored on your account was removed."
                }
            };
            self.enroll.tls_client.signals.certificate_changed(&json!({
                member: who, "initiatingEntity": "admin", "via": "api",
                "pem": pem_of(der),
                "changeType": if added { "create" } else { "delete" },
                "friendlyName": "stored certificate",
                "reasonAdmin":
                    format!("A certificate was {verb} for {label}."),
                "reasonUser": user,
            }));
        }
        let message = match (changed, added) {
            (true, _) => {
                format!("The certificate (SHA-256 {sha256}) was {verb}.")
            }
            (false, true) => {
                "That certificate was already stored on this entry.".into()
            }
            (false, false) => {
                "That certificate was not stored on this entry.".to_string()
            }
        };
        let mut answer = self.view(whose, who, &entry);
        answer["changed"] = json!(changed);
        answer["sha256"] = json!(sha256);
        answer["message"] = json!(message);
        ok(answer)
    }
}
