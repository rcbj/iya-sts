// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PIV SLOT PROFILES' OWN RULES (`common/piv_attestation.ts`'s
//! `evidenceForRequest()` and `verify()`, and the escrowed keys of
//! `cert_enrollment.ts`).
//!
//! **AN ATTESTATION THAT DOES NOT VERIFY IS REFUSED**, never issued
//! without evidence: who sent one meant it. A PIV profile asked without one
//! is issued with none, unless the realm requires one. What a verified one
//! says is kept on the certificate's record, and its YubiKey in the register
//! of hardware tokens.
//!
//! **AN ESCROWED KEY IS SEALED WHATEVER THE MODE**, as a class of its own,
//! and nothing is issued where there is no key to seal it under.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::keys::spki_of_public_pem;
use sts_crypto::webauthn::csr_attestation_bundle;
use sts_pki::foreign::{attestation_certificate_facts, certificate_bundle};
use sts_pki::x509::read::Certificate;
use sts_pki::yubico::{piv_facts, PivFacts, PIV_STATEMENT};

use super::issue::IssueSpec;
use super::{iso, Core, Entry, Outcome, Refusal};
use super::{normal_serial, now_ms, parse_json_values, str_of};

/// The class an escrowed key is sealed as; one sealed as another does not
/// open as this.
pub(super) const ESCROW_KEY: &str = "piv-escrow-key";
/// The most certificates read of an attestation.
const MAX_CERTS: usize = 8;
/// The profiles a certificate signs in with.
const SIGN_IN: [&str; 4] = [
    "tls-client",
    "tls-server-client",
    "smartcard-logon",
    "piv-auth",
];
/// The Card Authentication key's, which needs no PIN.
const CARD_AUTH: &str = "9e";

/// The slot a PIV profile is for; `None` for every other profile.
// Hot path: asked at every issuance; no span.
pub fn slot_of(profile: &str) -> Option<&'static str> {
    match profile {
        "piv-auth" => Some("9a"),
        "piv-sign" => Some("9c"),
        "piv-key-management" => Some("9d"),
        "piv-card-auth" => Some(CARD_AUTH),
        _ => None,
    }
}

/// An escrowed key, opened.
pub struct Escrowed {
    pub private_key_pem: String,
    pub record: Json,
}

struct Statement {
    slot: Vec<u8>,
    certs: Vec<Vec<u8>>,
}

fn refused(code: ErrorCode, why: impl Into<String>) -> Refusal {
    Refusal::new(code, 400, why)
}

// The slot that "YubiKey PIV Attestation 9a" names.
fn slot_named(common_name: &str) -> String {
    const SAYS: &str = "yubikey piv attestation";
    let name = common_name.to_ascii_lowercase();
    let Some((_, rest)) = name.split_once(SAYS) else {
        return String::new();
    };
    let slot = rest.trim_start();
    let word = slot
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    let spaced = slot.len() < rest.len();
    let hex = word.len() == 2 && word.chars().all(|c| c.is_ascii_hexdigit());
    if spaced && hex {
        word.to_string()
    } else {
        String::new()
    }
}

// One encoding of a key, so that two of one key compare equal: a card may
// write an RSA modulus as a negative INTEGER. A key that nothing here reads
// into a JWK stays as it came.
fn canonical(spki: Vec<u8>) -> Vec<u8> {
    sts_crypto::keys::jwk_of_spki(&spki)
        .and_then(|jwk| sts_crypto::keys::spki_of_jwk(&jwk))
        .unwrap_or(spki)
}

fn from_bundles(bundles: &[Vec<u8>]) -> Outcome<Option<Statement>> {
    for one in bundles {
        let bundle = csr_attestation_bundle(one).map_err(|why| {
            refused(
                codes::STS_PIV_0004,
                format!(
                    "The request's attestation attribute cannot be read: {}.",
                    why.trim_end_matches('.')
                ),
            )
        })?;
        let found = bundle
            .attestations
            .into_iter()
            .find(|one| one.statement_type == PIV_STATEMENT);
        if let Some(found) = found {
            let certs = bundle.certs.into_iter().take(MAX_CERTS).collect();
            return Ok(Some(Statement {
                slot: found.stmt,
                certs,
            }));
        }
    }
    Ok(None)
}

fn from_form(slot: &str, above: &str) -> Outcome<Option<Statement>> {
    if slot.trim().is_empty() && above.trim().is_empty() {
        return Ok(None);
    }
    let read = |pem: &str| -> Vec<Vec<u8>> {
        certificate_bundle(pem)
            .0
            .into_iter()
            .map(|e| e.der)
            .collect()
    };
    let (mut slots, mut certs) = (read(slot), read(above));
    match slots
        .pop()
        .filter(|_| slots.is_empty() && !certs.is_empty())
    {
        Some(slot) => {
            certs.truncate(MAX_CERTS);
            Ok(Some(Statement { slot, certs }))
        }
        None => {
            let read = read(slot).len();
            let more = if read == 1 {
                "The second field holds none.".to_string()
            } else {
                format!("The first field holds {read} readable certificate(s).")
            };
            Err(refused(
                codes::STS_PIV_0004,
                format!(
                    "A PIV attestation is two PEM certificates: the slot's \
                     attestation certificate (ykman piv keys attest) and the \
                     f9 attestation certificate (ykman piv certificates \
                     export f9). {more}"
                ),
            ))
        }
    }
}

impl Core {
    fn words(&self, setting: &str) -> String {
        self.d.settings.value_of(setting).as_str().to_string()
    }

    /// `evidenceForRequest()`: what a verified attestation says, `None`
    /// where the request carries none and may.
    #[tracing::instrument(level = "debug", skip(self, asked))]
    pub(super) async fn piv_evidence(
        &self,
        profile: &str,
        asked: &IssueSpec,
    ) -> Outcome<Option<Json>> {
        let statement = match &asked.piv_form {
            Some((slot, above)) => from_form(slot, above)?,
            None => from_bundles(&asked.attestations)?,
        };
        let served = asked.key_source == "server";
        let Some(statement) = statement else {
            // A key made here is this service's: there is nothing to attest.
            let wanted = slot_of(profile).is_some()
                && !served
                && self.d.settings.value_of("piv.requireAttestation").as_bool();
            if !wanted {
                return Ok(None);
            }
            return Err(refused(
                codes::STS_PIV_0010,
                format!(
                    "This realm issues a {profile} certificate only with a \
                     YubiKey PIV attestation of the key \
                     (piv.requireAttestation), and the request carries none. \
                     Send the output of ykman piv keys attest with the \
                     request."
                ),
            ));
        };
        if served {
            return Err(refused(
                codes::STS_PIV_0004,
                "A key this service generates (EST /serverkeygen) cannot \
                 carry a PIV attestation: an attested key was generated on \
                 the card.",
            ));
        }
        self.piv_verified(profile, &asked.public_key_pem, statement)
            .await
            .map(Some)
    }

    // `verify()`.
    async fn piv_verified(
        &self,
        profile: &str,
        public_key_pem: &str,
        statement: Statement,
    ) -> Outcome<Json> {
        let slot = &statement.slot;
        let read = Certificate::from_der(slot).ok();
        let said = attestation_certificate_facts(slot).zip(piv_facts(slot));
        let Some((read, (said, facts))) = read.zip(said) else {
            return Err(refused(
                codes::STS_PIV_0004,
                "The PIV attestation's slot certificate is not a certificate.",
            ));
        };
        let asked = spki_of_public_pem(public_key_pem).map(canonical);
        if asked != Some(canonical(read.spki)) {
            return Err(refused(
                codes::STS_PIV_0005,
                "The PIV attestation certifies a different public key from \
                 the one in the request, so it says nothing about where the \
                 request's key lives.",
            ));
        }
        let path = self.d.piv.path(slot, &statement.certs).await;
        let path = path.map_err(|why| refused(codes::STS_PIV_0006, why))?;
        if facts.serial.is_empty() {
            return Err(refused(
                codes::STS_PIV_0007,
                "The PIV attestation names no serial number (Yubico \
                 extension 1.3.6.1.4.1.41482.3.7), so no hardware token can \
                 be recorded from it.",
            ));
        }
        let name = said["subject"]["CN"].as_str().unwrap_or("");
        let slot = slot_named(name);
        slot_refusal(profile, &slot)?;
        self.piv_policy(&facts)?;
        // The f9 certificate says FIPS or CSPN for the whole key. It is the
        // one that SIGNED the slot's: the caller may send others beside it.
        let above = path.chain.get(1).and_then(|der| piv_facts(der));
        let above = above.unwrap_or_default();
        let top = path.chain.last();
        let top = top.and_then(|der| attestation_certificate_facts(der));
        let top = top
            .as_ref()
            .and_then(|top| top["subjectText"].as_str())
            .unwrap_or("")
            .replace('\n', ", ");
        Ok(json!({
            "source": "piv-attestation", "vendor": "yubico",
            "serial": facts.serial, "firmware": facts.firmware,
            "slot": slot, "pinPolicy": facts.pin_policy,
            "touchPolicy": facts.touch_policy,
            "formFactor": facts.form_factor, "shape": facts.shape,
            "fips": facts.fips || above.fips,
            "cspn": facts.cspn || above.cspn,
            "anchor": format!("{top} ({})", path.source),
            "verifiedAt": iso(now_ms()),
        }))
    }

    // `policyRefusal()`: a policy the card does not state meets nothing.
    fn piv_policy(&self, facts: &PivFacts) -> Outcome<()> {
        let rank = |policy: &str| match policy {
            "never" => 0,
            "once" | "match-once" | "cached" => 1,
            "always" | "match-always" => 2,
            _ => -1,
        };
        let short = |setting: &str, held: &str| {
            let wanted = self.words(setting);
            let needs = match wanted.as_str() {
                "once" | "cached" => 1,
                "always" => 2,
                _ => return None,
            };
            (rank(held) < needs).then_some(wanted)
        };
        let shown = |held: &'static str| {
            if held.is_empty() {
                "not stated"
            } else {
                held
            }
        };
        if let Some(wanted) = short("piv.pinPolicy", facts.pin_policy) {
            return Err(refused(
                codes::STS_PIV_0011,
                format!(
                    "The attested key's PIN policy is {}, and this realm \
                     requires at least \"{wanted}\" (piv.pinPolicy). \
                     Generate the key again with ykman piv keys generate \
                     --pin-policy {wanted}.",
                    shown(facts.pin_policy)
                ),
            ));
        }
        if let Some(wanted) = short("piv.touchPolicy", facts.touch_policy) {
            return Err(refused(
                codes::STS_PIV_0012,
                format!(
                    "The attested key's touch policy is {}, and this realm \
                     requires at least \"{wanted}\" (piv.touchPolicy). \
                     Generate the key again with ykman piv keys generate \
                     --touch-policy {wanted}.",
                    shown(facts.touch_policy)
                ),
            ));
        }
        Ok(())
    }

    /// `recordToken()`: the YubiKey and the certificate on it. A token that
    /// could not be recorded refuses the issuance: a certificate nobody could
    /// retire with its lost card is not given out.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn piv_token(
        &self,
        entry: &Entry,
        record: &Json,
        facts: &Json,
        actor: &str,
    ) -> Outcome<()> {
        let text = |from: &Json, name: &str| str_of(from, name).to_string();
        let model = match (str_of(facts, "formFactor"), &facts["fips"]) {
            ("", fips) if *fips == true => "YubiKey FIPS".to_string(),
            ("", _) => "YubiKey".to_string(),
            (shape, fips) if *fips == true => format!("YubiKey ({shape}) FIPS"),
            (shape, _) => format!("YubiKey ({shape})"),
        };
        let (serial, slot) = (text(record, "serialHex"), text(facts, "slot"));
        let or = |name: &str| match str_of(facts, name) {
            "" => "?".to_string(),
            held => held.to_string(),
        };
        // BY ITS THUMBPRINT, its serial beside it: a serial names a
        // certificate only together with its issuer.
        let thumbprint = text(record, "thumbprint");
        let reference = if thumbprint.is_empty() {
            serial.clone()
        } else {
            format!("sha256:{thumbprint}")
        };
        let profile = str_of(record, "profile");
        let label = if slot.is_empty() {
            profile.to_string()
        } else {
            format!("{profile} (slot {slot})")
        };
        let kept = self.d.piv.record_token(&json!({
            "username": entry.id, "vendor": "yubico",
            "serial": facts["serial"], "model": model,
            "firmware": facts["firmware"], "formFactor": facts["shape"],
            "fips": facts["fips"],
            "credential": {
                "kind": "x509", "ref": reference, "serial": serial,
                "thumbprint": thumbprint, "family": record["family"],
                "label": label,
            },
            "evidence": {
                "source": "piv-attestation", "smartCard": true,
                "format": "yubico-piv", "pinPolicy": facts["pinPolicy"],
                "touchPolicy": facts["touchPolicy"], "slot": slot,
                "detail": format!("slot {}, PIN {}, touch {}", or("slot"),
                                  or("pinPolicy"), or("touchPolicy")),
            },
            "actor": if actor.is_empty() { &entry.id } else { actor },
            "via": record["via"],
        }));
        kept.map_err(|why| {
            tracing::error!(
                "{}piv: the token of certificate {serial}, asked for with a \
                 verified PIV attestation, could not be recorded ({why}); the \
                 request is refused.",
                sts_core::log::tag(codes::STS_PIV_0014.as_str())
            );
            Refusal::new(
                codes::STS_ENROLL_0041,
                503,
                "The hardware token the attestation names could not be \
                 recorded, so the certificate was taken back; try again.",
            )
        })
    }

    /// Whether the key of an issuance is one this realm escrows; a refusal
    /// where it does not, or could not keep it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn piv_escrows(
        &self,
        profile: &str,
        asked: &IssueSpec,
    ) -> Outcome<bool> {
        if profile != "piv-key-management" || asked.key_source != "server" {
            return Ok(false);
        }
        if !self.d.settings.value_of("piv.keyEscrow").as_bool() {
            return Err(Refusal::new(
                codes::STS_PIV_0021,
                501,
                "A piv-key-management key generated by this service is an \
                 escrowed key, and this realm does not escrow them \
                 (piv.keyEscrow). Generate the key on the card and send its \
                 request instead.",
            ));
        }
        if !self.d.keystore.persists() {
            return Err(Refusal::new(
                codes::STS_PIV_0020,
                503,
                "An escrowed key is kept sealed under the key-encryption \
                 key, and none is held here, so no key was generated for \
                 escrow.",
            ));
        }
        Ok(true)
    }

    fn escrow_records(&self, username: &str) -> Vec<Json> {
        self.resolve_entry("person", username)
            .map(|resolved| parse_json_values(&resolved.held("certificate")))
            .unwrap_or_default()
            .into_iter()
            .filter(|one| one["escrowed"] == true)
            .collect()
    }

    /// `escrowedOf()`: which certificates of a person have a key here, the
    /// newest first; never a key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn escrowed_of(&self, username: &str) -> Vec<Json> {
        let mut out: Vec<Json> = self
            .escrow_records(username)
            .iter()
            .map(|one| {
                let text = |name: &str| str_of(one, name).to_string();
                let revoked = !matches!(
                    one.get("revoked"),
                    None | Some(Json::Null | Json::Bool(false))
                );
                json!({
                    "serialHex": text("serialHex"),
                    "profile": text("profile"), "subject": text("subject"),
                    "notAfter": text("notAfter"),
                    "issuedAt": text("issuedAt"), "revoked": revoked,
                })
            })
            .collect();
        out.sort_by(|a, b| str_of(b, "issuedAt").cmp(str_of(a, "issuedAt")));
        out
    }

    /// `escrowedKeyOf()`: one of them opened, a revoked certificate's too:
    /// reading old mail once the card is lost is what escrow is for. Who may
    /// ask is the caller's to have decided.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn escrowed_key_of(
        &self,
        username: &str,
        serial: &str,
    ) -> Outcome<Escrowed> {
        let clip =
            |text: &str, n: usize| text.chars().take(n).collect::<String>();
        let wanted = normal_serial(serial);
        let mut held = self.escrow_records(username).into_iter();
        let record =
            held.find(|one| normal_serial(str_of(one, "serialHex")) == wanted);
        let Some(record) = record else {
            return Err(Refusal::new(
                codes::STS_PIV_0022,
                404,
                format!(
                    "No escrowed piv-key-management key is held for \
                     certificate {} of {}.",
                    clip(serial, 64),
                    clip(username, 128)
                ),
            ));
        };
        let prefix = format!("{wanted}:");
        let entry = Entry::new("person", username);
        let kept = self.read_attribute(&entry, "privateKey");
        let kept = kept.unwrap_or_default();
        let kept = kept.iter().find_map(|one| one.strip_prefix(&prefix));
        // One in plain is damage: an escrowed key never is.
        let opened = kept
            .filter(|kept| sts_crypto::secrets::is_encrypted_with_kek(kept))
            .and_then(|kept| self.d.keystore.open(kept, ESCROW_KEY));
        match opened {
            Some(private_key_pem) => Ok(Escrowed {
                private_key_pem,
                record,
            }),
            None => {
                tracing::error!(
                    "{}piv: the escrowed key of certificate {wanted} could \
                     not be opened.",
                    sts_core::log::tag(codes::STS_PIV_0024.as_str())
                );
                Err(Refusal::new(
                    codes::STS_PIV_0024,
                    503,
                    format!(
                        "The escrowed key of certificate {wanted} could not \
                         be opened."
                    ),
                ))
            }
        }
    }
}

// The slot is what an attestation is asked for: a 9e key works without a
// PIN, so it buys nothing that signs in, and a slot that cannot be read is
// not a slot that fits.
fn slot_refusal(profile: &str, slot: &str) -> Outcome<()> {
    let wanted = slot_of(profile);
    if slot.is_empty() && (wanted.is_some() || SIGN_IN.contains(&profile)) {
        return Err(refused(
            codes::STS_PIV_0036,
            format!(
                "The PIV attestation's subject names no slot (\"YubiKey PIV \
                 Attestation <slot>\"), and a {profile} certificate is issued \
                 only for an attestation of a known slot."
            ),
        ));
    }
    if slot == CARD_AUTH && wanted != Some(CARD_AUTH) {
        return Err(refused(
            codes::STS_PIV_0037,
            format!(
                "The PIV attestation is of slot 9e, the Card Authentication \
                 key, which works without a PIN; it is certified only under \
                 piv-card-auth, never under {profile}."
            ),
        ));
    }
    match wanted {
        Some(wanted) if wanted != slot => Err(refused(
            codes::STS_PIV_0008,
            format!(
                "The PIV attestation is of slot {slot}, and a {profile} \
                 certificate is for slot {wanted}."
            ),
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slot_is_read_only_from_its_own_words() {
        assert_eq!(slot_named("YubiKey PIV Attestation 9a"), "9a");
        assert_eq!(slot_named("YubiKey PIV Attestation 9E"), "9e");
        assert_eq!(slot_named("YubiKey PIV Attestation 9abc"), "");
        assert_eq!(slot_named("YubiKey PIV Attestation9a"), "");
        assert_eq!(slot_named("Another card 9a"), "");
    }

    #[test]
    fn a_card_authentication_key_signs_nobody_in() {
        let code =
            |profile, slot| slot_refusal(profile, slot).err().map(|no| no.code);
        assert_eq!(code("piv-auth", "9a"), None);
        assert_eq!(code("piv-card-auth", "9e"), None);
        assert_eq!(code("tls-client", "9a"), None);
        assert_eq!(code("smartcard-logon", "9e"), Some(codes::STS_PIV_0037));
        assert_eq!(code("piv-sign", "9a"), Some(codes::STS_PIV_0008));
        assert_eq!(code("tls-client", ""), Some(codes::STS_PIV_0036));
        assert_eq!(code("email", ""), None);
    }
}
