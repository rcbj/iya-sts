// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE WORKBENCH'S ACTS (`common/pki_authoring.ts`'s `generateKeys()`,
//! `issue()` and `useStoredKey()`, and `pkiAction()`'s arms over them):
//! each takes the whole form and answers the form as it should now be.
//!
//! A certificate made here is exactly what the form says, so nothing is
//! filled in for a line that does not read: it is refused, with the line.

use chrono::{DateTime, Datelike, Utc};
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::errors::ErrorCode;
use sts_core::log::tag;
use sts_core::settings::SettingValue;
use sts_crypto::keys as crypto_keys;
use sts_pki::authority::catalog::{self, KeyAlg};
use sts_pki::authority::hierarchy::thumbprint_of;
use sts_pki::authority::objects::no_object;
use sts_pki::x509::{algorithms, extensions, issue, time};

use super::draft::{extensions_of, subject_of};
use super::{
    approach, draft_from, key_algorithms, key_label, rows,
    signature_algorithms, table, text_of, word, Draft, Workbench,
};

/// What an act did: the next draft, and the sentence that says so.
pub struct Done {
    pub draft: Draft,
    pub why: String,
    /// `generate-keys`' algorithm, `issue-certificate`'s object: the
    /// members of its own the answer carries.
    pub also: Map<String, Json>,
}

/// An act refused.
#[derive(Debug)]
pub struct Refused {
    pub code: ErrorCode,
    pub errors: Vec<String>,
}

impl From<sts_pki::authority::hierarchy::Refusal> for Refused {
    fn from(r: sts_pki::authority::hierarchy::Refusal) -> Refused {
        Refused {
            code: r.code,
            errors: r.errors,
        }
    }
}

impl From<super::draft::Unread> for Refused {
    fn from(r: super::draft::Unread) -> Refused {
        no(r.code, r.sentence)
    }
}

// A hot path of every act: no span.
pub(super) fn no(code: ErrorCode, sentence: impl Into<String>) -> Refused {
    Refused {
        code,
        errors: vec![sentence.into()],
    }
}

/// A key pair, both halves PEM.
struct Pair {
    private: String,
    public: String,
}

// A hot path of every act: no span.
pub(super) fn flag(draft: &Draft, name: &str) -> bool {
    draft.get(name) == Some(&json!(true))
}

fn set(draft: &mut Draft, name: &str, value: impl Into<Json>) {
    draft.insert(name.to_string(), value.into());
}

fn is_jwk(text: &str) -> bool {
    text.trim_start().starts_with('{')
}

/// `asPrivatePem()` / `asPublicPem()`: a JWK in a box, as PEM.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn as_pem(text: &str, private: bool) -> Result<String, String> {
    if !is_jwk(text) {
        return Ok(format!("{}\n", text.trim()));
    }
    let jwk: Json = serde_json::from_str(text).map_err(|e| e.to_string())?;
    if let Some(pem) = sts_pki::key_export::akp_pem(&jwk, private)? {
        return Ok(pem);
    }
    if private {
        crypto_keys::private_pem_of_jwk(&jwk)
    } else {
        crypto_keys::public_pem_of_jwk(&jwk)
    }
    .map_err(|e| e.to_string())
}

/// `asShown()`: the pair as the boxes show it — JWK where the form asks,
/// PEM otherwise and for a post-quantum key.
fn as_shown(draft: &Draft, pair: &Pair, desc: &KeyAlg) -> (String, String) {
    let pem = || (pair.private.clone(), pair.public.clone());
    if !flag(draft, "pki_key_jwk") || desc.kind == "pqc" {
        return pem();
    }
    let shown = crypto_keys::private_jwk_of_pem(&pair.private)
        .map_err(|e| e.to_string())
        .and_then(|private| {
            let key = crypto_keys::JwsKey::from_pem(&pair.public)
                .and_then(|key| key.public_jwk())
                .map_err(|e| e.to_string())?;
            let text = |jwk: &Json| {
                serde_json::to_string_pretty(jwk).map_err(|e| e.to_string())
            };
            Ok((text(&private)?, text(&key.unwrap_or(Json::Null))?))
        });
    shown.unwrap_or_else(|e| {
        tracing::warn!(
            "{}pki_authoring: the key pair could not be rendered as JWK \
             ({e}), so it is shown as PEM.",
            tag(codes::STS_PKI_0076)
        );
        pem()
    })
}

fn generated(desc: &KeyAlg) -> Result<Pair, Refused> {
    match desc.generate() {
        Ok((private, public)) => Ok(Pair { private, public }),
        Err(e) => {
            tracing::error!(
                "{}pki_authoring: a {} key pair could not be generated: {e}",
                tag(codes::STS_PKI_0075),
                desc.id
            );
            Err(no(
                codes::STS_PKI_0075,
                format!(
                    "A {} key pair could not be generated: {e}",
                    desc.label
                ),
            ))
        }
    }
}

/// The signature algorithm's label, or its id.
fn signature_label(id: &str) -> String {
    algorithms::sig_alg(id).map_or_else(|| id.to_string(), |one| one.label)
}

fn labels(rows: &[Json]) -> String {
    let all: Vec<String> =
        rows.iter().map(|one| word(one.get("label"))).collect();
    all.join(", ")
}

/// What signs, and what its certificate says.
struct Signer {
    /// The authority, or `None` for a self-signed certificate.
    issuer: Option<Json>,
    desc: Option<KeyAlg>,
}

/// The key a hybrid certificate also certifies.
struct Alternative {
    alg: String,
    pair: Pair,
}

impl Workbench<'_> {
    fn setting(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().to_string()
    }

    /// `maxObjects()`: `pki.maxStoredObjects`, or the constant.
    fn max_objects(&self) -> usize {
        match self.settings.value_of("pki.maxStoredObjects") {
            SettingValue::Int(n) if n > 0 => n as usize,
            _ => table()["maxObjects"].as_u64().unwrap_or(200) as usize,
        }
    }

    /// `generate-keys` and `generate-alt-keys`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn generate(
        &self,
        body: &Map<String, Json>,
        alternative: bool,
    ) -> Result<Done, Refused> {
        let mut draft = draft_from(body);
        let (alg_field, private, public) = if alternative {
            (
                "pki_alt_key_alg",
                "pki_alt_private_key",
                "pki_alt_public_key",
            )
        } else {
            ("pki_key_alg", "pki_private_key", "pki_public_key")
        };
        let mut id = text_of(&draft, alg_field);
        if id.is_empty() {
            id = if alternative {
                first_alternative()
            } else {
                self.setting("pki.keyAlgorithm")
            };
        }
        let desc = known(&id)?;
        let pair = generated(&desc)?;
        let shown = as_shown(&draft, &pair, &desc);
        set(&mut draft, alg_field, id);
        set(&mut draft, private, shown.0);
        set(&mut draft, public, shown.1);
        let why = format!(
            "A {} key pair was generated. It is in the two boxes below and \
             nothing has been issued for it yet — tick \"reuse the key pair \
             below\" and issue, or issue without it and a fresh pair is made.",
            desc.label
        );
        let mut also = Map::new();
        also.insert("algorithm".into(), json!(desc.label));
        Ok(Done { draft, why, also })
    }

    /// `use-key`: a stored pair back in the key boxes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn use_key(
        &self,
        body: &Map<String, Json>,
        id: &str,
    ) -> Result<Done, Refused> {
        let mut draft = draft_from(body);
        let object = self
            .authority
            .object_for(&self.realm, id)
            .ok_or_else(|| no_object(id))?;
        let of = |name: &str| word(object.get(name));
        let pair = Pair {
            private: of("privateKeyPem"),
            public: of("publicKeyPem"),
        };
        if pair.private.is_empty() {
            return Err(no(
                codes::STS_PKI_0096,
                format!(
                    "\"{}\" has no private key here, so there is no pair to \
                     reuse.",
                    of("subject")
                ),
            ));
        }
        let desc = catalog::key_alg(&of("keyAlg"));
        let shown = match &desc {
            Some(desc) => as_shown(&draft, &pair, desc),
            None => (pair.private, pair.public),
        };
        set(&mut draft, "pki_key_alg", object["keyAlg"].clone());
        set(&mut draft, "pki_reuse_key", true);
        set(&mut draft, "pki_private_key", shown.0);
        set(&mut draft, "pki_public_key", shown.1);
        set(&mut draft, "pki_selected", object["id"].clone());
        if !of("altPrivateKeyPem").is_empty() {
            set(&mut draft, "pki_alt_key_alg", of("altKeyAlg"));
            set(&mut draft, "pki_alt_private_key", of("altPrivateKeyPem"));
            set(&mut draft, "pki_alt_public_key", of("altPublicKeyPem"));
            set(&mut draft, "pki_alt_reuse_key", true);
        }
        let why = format!(
            "The {} key pair of \"{}\" is in the key boxes and \"reuse the \
             key pair below\" is ticked, so the next issue CERTIFIES THIS \
             KEY rather than generating a new one.",
            desc.map_or_else(|| of("keyAlg"), |one| one.label),
            of("subject")
        );
        Ok(Done {
            draft,
            why,
            also: Map::new(),
        })
    }

    /// The pair to certify: the boxes' where the form reuses them, a fresh
    /// one otherwise.
    fn pair_for(&self, draft: &Draft, desc: &KeyAlg) -> Result<Pair, Refused> {
        if !flag(draft, "pki_reuse_key") {
            return generated(desc);
        }
        let (private, public) = (
            text_of(draft, "pki_private_key"),
            text_of(draft, "pki_public_key"),
        );
        if private.is_empty() || public.is_empty() {
            return Err(no(
                codes::STS_PKI_0086,
                "\"reuse the key pair below\" is ticked and the two key \
                 boxes are not both filled in. Clear the box and the button \
                 generates a pair: the certificate certifies the public key, \
                 and a CA needs the private half to go on signing with \
                 afterwards.",
            ));
        }
        as_pem(&private, true)
            .and_then(|private| {
                as_pem(&public, false).map(|public| Pair { private, public })
            })
            .map_err(|e| {
                no(
                    codes::STS_PKI_0087,
                    format!(
                        "The key pair in the boxes could not be read as {}: \
                         {e} Check that the Key Algorithm above matches what \
                         is actually in them.",
                        desc.label
                    ),
                )
            })
    }

    /// `alternativePairFor(draft)`.
    fn alternative_for(&self, draft: &Draft) -> Result<Alternative, Refused> {
        let mut alg = text_of(draft, "pki_alt_key_alg");
        if alg.is_empty() {
            alg = first_alternative();
        }
        let desc = catalog::key_alg(&alg).ok_or_else(|| {
            no(
                codes::STS_PKI_0002,
                format!(
                    "\"{alg}\" is not an algorithm this service can use for \
                     the alternative key."
                ),
            )
        })?;
        let private = text_of(draft, "pki_alt_private_key");
        let public = text_of(draft, "pki_alt_public_key");
        let filled = !private.is_empty() && !public.is_empty();
        let pair = if filled {
            Pair { private, public }
        } else if flag(draft, "pki_alt_reuse_key") {
            return Err(no(
                codes::STS_PKI_0095,
                "The alternative key pair is half filled in. Both boxes, or \
                 neither and one is generated.",
            ));
        } else {
            generated(&desc)?
        };
        Ok(Alternative { alg, pair })
    }

    /// The signature a certificate gets: the form's, or the signing key's
    /// default the approach allows; refused where the key cannot make it
    /// or the approach does not allow it.
    fn signature_for(
        &self,
        draft: &Draft,
        mode: &str,
        signer: &Signer,
    ) -> Result<String, Refused> {
        let desc = signer.desc.as_ref();
        let id = desc.map(|one| one.id.as_str());
        let fits = signature_algorithms(id, mode);
        let fit = |sig: &str| fits.iter().any(|one| one["id"] == sig);
        let label = desc.map_or("of another kind", |one| one.label.as_str());
        let mut wanted = text_of(draft, "pki_sig_alg");
        if wanted.is_empty() {
            wanted = desc
                .map(KeyAlg::default_signature_algorithm)
                .unwrap_or_default();
            if let (false, Some(first)) = (fit(&wanted), fits.first()) {
                wanted = word(first.get("id"));
            }
        }
        let known = rows("everySignatureAlgorithm")
            .iter()
            .any(|one| one["id"] == wanted.as_str());
        if !known {
            return Err(no(
                codes::STS_PKI_0003,
                format!(
                    "\"{wanted}\" is not a signature algorithm this service \
                     can produce."
                ),
            ));
        }
        let shown = signature_label(&wanted);
        let can = desc.map(KeyAlg::signature_algorithms).unwrap_or_default();
        if !can.contains(&wanted) {
            return Err(no(
                codes::STS_PKI_0004,
                format!(
                    "The signing key is {label}, which cannot produce a \
                     {shown} signature. It can produce: {}.",
                    can.join(", ")
                ),
            ));
        }
        if fit(&wanted) {
            return Ok(wanted);
        }
        let mode = word(approach(mode).get("label"));
        let otherwise = if fits.is_empty() {
            let (who, choose) = match &signer.issuer {
                Some(issuer) => (
                    format!("\"{}\"", word(issuer.get("subject"))),
                    "Choose an issuer whose key can, or a self-signed \
                     profile.",
                ),
                None => (
                    "this key pair".to_string(),
                    "Choose a key algorithm that can.",
                ),
            };
            format!(
                "The signing key — {who}, {label} — cannot make any \
                 signature it allows. {choose}"
            )
        } else {
            format!(
                "The signing key can make one it allows: {}.",
                labels(&fits)
            )
        };
        Err(no(
            codes::STS_PKI_0335,
            format!(
                "The {mode} approach does not allow {shown} signatures. \
                 {otherwise}"
            ),
        ))
    }

    /// The authority the form names, with its private key.
    fn issuer_for(&self, draft: &Draft) -> Result<Json, Refused> {
        let id = text_of(draft, "pki_issuer");
        let chain = self.authority.raw_chain_for(&self.realm);
        let held = match id.strip_prefix("tier:") {
            Some(tier) => chain
                .iter()
                .flatten()
                .find(|one| word(one.get("tier")) == tier)
                .cloned(),
            None => self
                .authority
                .object_for(&self.realm, &id)
                .filter(|one| one["ca"] == json!(true)),
        };
        held.ok_or_else(|| {
            no(
                codes::STS_PKI_0088,
                "Choose the certificate authority that signs this \
                 certificate. Build this realm's hierarchy above, or issue a \
                 self-signed Root CA from this pane first — a certificate \
                 signed by nothing is not something this page can make \
                 except under a self-signed profile.",
            )
        })
    }

    /// `issue-certificate` (`issue()`): the certificate the form says, and
    /// its object in this realm's store.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issue(&self, body: &Map<String, Json>) -> Result<Done, Refused> {
        let mut draft = draft_from(body);
        let mut profile_id = text_of(&draft, "pki_profile");
        if profile_id.is_empty() {
            profile_id = extensions::PROFILES[0].id.to_string();
        }
        let profile = extensions::profile(&profile_id).ok_or_else(|| {
            no(
                codes::STS_PKI_0077,
                format!(
                    "\"{profile_id}\" is not a certificate profile this \
                     service knows. They are {}.",
                    extensions::profile_ids().join(", ")
                ),
            )
        })?;
        let subject = subject_of(&draft)?;
        let wanted = extensions_of(&draft)?;
        if subject.is_empty() {
            return Err(no(
                codes::STS_PKI_0085,
                "A certificate needs a subject — at least a Common Name.",
            ));
        }
        let max = self.max_objects();
        if !self.authority.room_for_object(&self.realm, max) {
            return Err(no(
                codes::STS_PKI_0027,
                format!(
                    "This realm's certificate store is full \
                     (pki.maxStoredObjects is {max}). Nothing was generated \
                     and nothing already stored was discarded. Delete \
                     objects that are no longer wanted, or raise \
                     pki.maxStoredObjects."
                ),
            ));
        }
        let mut key_id = text_of(&draft, "pki_key_alg");
        if key_id.is_empty() {
            key_id = self.setting("pki.keyAlgorithm");
        }
        let desc = known(&key_id)?;
        let mode = self.approach_of(&draft);
        let offered = key_algorithms(&mode);
        if !offered.iter().any(|one| one["id"] == desc.id.as_str()) {
            return Err(no(
                codes::STS_PKI_0334,
                format!(
                    "The {} approach does not offer {} keys. It offers: {}. \
                     Choose one of them, or another approach.",
                    word(approach(&mode).get("label")),
                    desc.label,
                    labels(&offered)
                ),
            ));
        }
        // Everything the form can be refused for is asked before a key is
        // made, which may take seconds.
        let signer = if profile.self_signed {
            Signer {
                issuer: None,
                desc: Some(desc.clone()),
            }
        } else {
            let issuer = self.issuer_for(&draft)?;
            if word(issuer.get("privateKeyPem")).is_empty() {
                return Err(no(
                    codes::STS_PKI_0089,
                    format!(
                        "\"{}\" has no private key in this service, so it \
                         cannot sign.",
                        word(issuer.get("subject"))
                    ),
                ));
            }
            Signer {
                desc: catalog::key_alg(&word(issuer.get("keyAlg"))),
                issuer: Some(issuer),
            }
        };
        let signature = self.signature_for(&draft, &mode, &signer)?;
        let (starts, ends) = validity(&draft, profile.years.max(1))?;
        let pair = self.pair_for(&draft, &desc)?;
        let alternative = if mode == "hybrid" {
            Some(self.alternative_for(&draft)?)
        } else {
            None
        };
        let issuer = signer.issuer.as_ref();
        let mut serial = text_of(&draft, "pki_serial");
        if serial.is_empty() {
            serial = random_serial()?;
        }
        let mut spec = json!({
            "profile": profile_id,
            "subject": subject,
            "subjectPublicKey": pair.public,
            "issuer": issuer.map(|one| json!({
                "certificatePem": one["certificatePem"],
                "privateKeyPem": one["privateKeyPem"],
                "keyAlg": one["keyAlg"],
            })),
            "issuerPrivateKey": issuer.is_none().then_some(&pair.private),
            "signatureAlg": signature,
            "serial": serial,
            "notBefore": time::iso(&starts),
            "notAfter": time::iso(&ends),
            "extensions": wanted,
        });
        let mut notes = String::new();
        if let Some(alt) = &alternative {
            spec["subjectAltPublicKey"] = json!(alt.pair.public);
            let (key, alg) = match issuer {
                Some(one) => (
                    word(one.get("altPrivateKeyPem")),
                    word(one.get("altKeyAlg")),
                ),
                None => (alt.pair.private.clone(), alt.alg.clone()),
            };
            let own = key_label(&alt.alg);
            if key.is_empty() || alg.is_empty() {
                notes = format!(
                    " It carries an alternative {own} key and NO alternative \
                     signature, because the issuer has no alternative key of \
                     its own."
                );
            } else {
                notes = format!(
                    " It also carries an alternative {own} key and a SECOND \
                     signature by {}.",
                    key_label(&alg)
                );
                spec["altSignature"] = json!({
                    "signatureAlg": alg, "privateKeyPem": key, "keyAlg": alg
                });
            }
        }
        let made = issue::issue_certificate(&spec).map_err(|e| {
            tracing::error!(
                "{}pki_authoring: a certificate for \"{}\" could not be \
                 issued: {e}",
                tag(codes::STS_PKI_0092),
                text_of(&draft, "pki_dn_cn")
            );
            no(
                codes::STS_PKI_0092,
                format!("The certificate could not be issued: {e}"),
            )
        })?;
        let mut csr = String::new();
        if flag(&draft, "pki_gen_csr") {
            match request_for(&spec, &pair) {
                Ok(pem) => csr = pem,
                Err(e) => {
                    tracing::warn!(
                        "{}pki_authoring: the certificate was issued and \
                         the CSR could not be built: {e}",
                        tag(codes::STS_PKI_0093)
                    );
                    notes.push_str(&format!(
                        " The certification request could NOT be built \
                         ({e}), which has no effect on the certificate."
                    ));
                }
            }
        }
        let keep = flag(&draft, "pki_save_keys");
        let id = format!(
            "{}-{}",
            if profile.ca { "ca" } else { "leaf" },
            random_hex(8)?
        );
        let alt = alternative.as_ref();
        let signed_by = signature_label(&signature);
        let object = json!({
            "id": id,
            "ca": profile.ca,
            "profile": profile_id,
            "profileLabel": profile.label,
            "subject": made.subject,
            "issuerId": issuer.map(|_| text_of(&draft, "pki_issuer")),
            "issuerSubject": made.issuer,
            "selfSigned": issuer.is_none(),
            "serialHex": made.serial_hex,
            "keyAlg": desc.id,
            "keyAlgLabel": desc.label,
            "signatureAlg": made.signature_alg,
            "signatureAlgLabel": signed_by,
            "pqMode": mode,
            "certificatePem": made.pem,
            "privateKeyPem": if keep { pair.private.as_str() } else { "" },
            "publicKeyPem": pair.public,
            "csrPem": csr,
            "altKeyAlg": alt.map(|one| &one.alg),
            "altPrivateKeyPem": alt.map(|one| &one.pair.private),
            "altPublicKeyPem": alt.map(|one| &one.pair.public),
            "altSigned": spec["altSignature"].is_object(),
            "notBefore": made.not_before,
            "notAfter": made.not_after,
            "thumbprint": thumbprint_of(&made.pem),
            "createdAt": Utc::now().timestamp_millis(),
        });
        self.authority.put_object(&self.realm, &object, max)?;
        let by = issuer.map_or_else(
            || "itself".to_string(),
            |one| format!("\"{}\"", word(one.get("subject"))),
        );
        tracing::info!(
            "pki_authoring: a {} certificate was issued in the \"{}\" realm \
             for {}, serial {}, signed {signed_by} by {by}.",
            profile.label,
            self.realm,
            made.subject,
            made.serial_hex
        );
        let shown = as_shown(&draft, &pair, &desc);
        set(&mut draft, "pki_serial", random_serial()?);
        set(&mut draft, "pki_csr", csr);
        set(&mut draft, "pki_selected", id);
        set(&mut draft, "pki_private_key", shown.0);
        set(&mut draft, "pki_public_key", shown.1);
        if let Some(alt) = alternative {
            set(&mut draft, "pki_alt_private_key", alt.pair.private);
            set(&mut draft, "pki_alt_public_key", alt.pair.public);
        }
        let short: String = made.serial_hex.chars().take(16).collect();
        let why = format!(
            "Issued \"{}\", serial {short}…, signed with {signed_by} by \
             {by}.{notes}",
            made.subject
        );
        Ok(answered(object, draft, why, keep))
    }
}

/// What is said where the key was kept.
const KEPT: &str =
    " Its private key is kept in this service and is not in this answer: \
     \"use-key\" puts it back in the key boxes, and \"export-keys\" writes it \
     out.";

/// `issuedAnswer()`: no private key of the object is in the answer. One
/// that was kept is taken out of the boxes too, and one that was not is
/// left in them: it is the only copy there is.
fn answered(
    mut object: Json,
    mut draft: Draft,
    why: String,
    kept: bool,
) -> Done {
    if let Some(members) = object.as_object_mut() {
        members.remove("privateKeyPem");
        members.remove("altPrivateKeyPem");
        members.insert("hasPrivateKey".into(), json!(kept));
    }
    let why = if kept {
        set(&mut draft, "pki_private_key", "");
        set(&mut draft, "pki_alt_private_key", "");
        format!("{why}{KEPT}")
    } else {
        format!(
            "{why} ITS PRIVATE KEY WAS NOT KEPT — \"keep the private key in \
             this service\" is cleared — so the stored object cannot sign, \
             cannot be exported and cannot be used as an issuer. It is still \
             in the key boxes on the form, which is the only copy there is."
        )
    };
    let mut also = Map::new();
    also.insert("object".into(), object);
    also.insert("dropped".into(), json!(0));
    Done { draft, why, also }
}

fn first_alternative() -> String {
    rows("alternativeKeyAlgorithms")
        .first()
        .map_or(String::new(), |one| word(one.get("id")))
}

fn known(id: &str) -> Result<KeyAlg, Refused> {
    catalog::key_alg(id).ok_or_else(|| {
        no(
            codes::STS_PKI_0002,
            format!(
                "\"{id}\" is not a key algorithm this service can generate."
            ),
        )
    })
}

fn random_serial() -> Result<String, Refused> {
    issue::random_serial_hex(16).map_err(|e| {
        no(
            codes::STS_PKI_0092,
            format!("The certificate could not be issued: {e}"),
        )
    })
}

/// `newObjectId()`'s random half.
fn random_hex(bytes: usize) -> Result<String, Refused> {
    sts_crypto::random::random_bytes(bytes)
        .map(|raw| raw.iter().map(|b| format!("{b:02x}")).collect())
        .map_err(|e| {
            no(
                codes::STS_PKI_0092,
                format!("The certificate could not be issued: {e}"),
            )
        })
}

/// When the certificate is valid: the form's dates, or its years from now.
fn validity(
    draft: &Draft,
    years: i32,
) -> Result<(DateTime<Utc>, DateTime<Utc>), Refused> {
    let read = |name: &str, label: &str| {
        let text = text_of(draft, name);
        if text.is_empty() {
            return Ok(None);
        }
        time::js_date(&json!(text)).map(Some).map_err(|_| {
            no(
                codes::STS_PKI_0090,
                format!(
                    "{label} is not a date this service can read: \"{text}\"."
                ),
            )
        })
    };
    let starts = read("pki_not_before", "Not Before")?.unwrap_or_else(Utc::now);
    let ends = match read("pki_not_after", "Not After")? {
        Some(ends) => ends,
        None => {
            let asked: i32 = text_of(draft, "pki_validity_years")
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .unwrap_or(0);
            let years = if asked > 0 { asked } else { years };
            years_after(starts, years).ok_or_else(|| {
                no(
                    codes::STS_PKI_0090,
                    "Not After is not a date this service can read: the \
                     validity asked for is longer than a date can hold.",
                )
            })?
        }
    };
    if ends <= starts {
        return Err(no(
            codes::STS_PKI_0091,
            "Not After is not later than Not Before, so this certificate \
             would be expired the moment it was signed.",
        ));
    }
    Ok((starts, ends))
}

/// `setUTCFullYear(year + n)`: 29 February in a common year is 1 March.
fn years_after(from: DateTime<Utc>, years: i32) -> Option<DateTime<Utc>> {
    let year = from.year().checked_add(years)?;
    from.with_year(year)
        .or_else(|| from.with_day(1)?.with_month(3)?.with_year(year))
}

/// The PKCS#10 request for the same subject, key and extensions.
fn request_for(spec: &Json, pair: &Pair) -> Result<String, String> {
    let ext = &spec["extensions"];
    let listed = |of: &str, member: &str| {
        if ext[of]["present"] == json!(true) {
            ext[of][member].clone()
        } else {
            json!([])
        }
    };
    let basic = &ext["basicConstraints"];
    let request = json!({
        "subject": spec["subject"],
        "publicKeyPem": pair.public,
        "privateKeyPem": pair.private,
        "signatureAlg": spec["signatureAlg"],
        "keyUsage": listed("keyUsage", "usages"),
        "extKeyUsage": listed("extKeyUsage", "usages"),
        "basicConstraints": (basic["present"] == json!(true)).then_some(basic),
        "subjectAltName": listed("subjectAltName", "names"),
    });
    issue::certification_request(&request)
        .map(|made| made.pem)
        .map_err(|e| e.to_string())
}
