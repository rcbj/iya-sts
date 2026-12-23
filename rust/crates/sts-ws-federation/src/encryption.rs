// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TOKEN, ENCRYPTED TO THE RELYING PARTY (#2981; `tokenRecipientFor()`
//! and `encryptToken()`).
//!
//! * **Whose key**: `samlEncryptionCertificate` on the application entry
//!   the `wtrealm` names, and nothing else: a relying party signs nothing in
//!   this profile, and a key it never published for encryption is not one it
//!   asked to be encrypted to. Registering it is the request, in both
//!   modes; with none the token goes as it is, which is the profile.
//! * **What is sealed**: the SIGNED assertion, so what a relying party
//!   verifies is what it decrypted. A SAML 2.0 one becomes a
//!   `saml:EncryptedAssertion` (SAML core section 2.3.4); a SAML 1.1 one,
//!   which has no such element, a bare `xenc:EncryptedData`.
//! * **The algorithms are fixed**: AES-256-GCM, its key wrapped with
//!   RSA-OAEP (SHA-256, MGF1-SHA-256), agreed by ECDH-ES or encapsulated
//!   with ML-KEM, as the certificate's key decides (`sts-crypto`). No
//!   setting reaches AES-CBC or RSA 1.5 here.
//! * **What fails**: a certificate the realm's trust checks refuse is a
//!   refusal in both modes (STS-WSFED-0033). One that cannot be encrypted to
//!   is a refusal in product (STS-WSFED-0034), and in development the signed
//!   assertion goes in clear, with an error under that code every time.
//!
//! **THE RECIPIENT IS WORKED OUT ONCE.** [`TokenRecipient`] is resolved
//! before anything is built and carried to the sealing, with the mode it was
//! resolved under. A certificate or a mode changed by somebody else while a
//! token is being signed cannot turn a token that was to be encrypted into
//! one that is not.

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::secrets::node_base64;
use sts_credentials::js;
use sts_crypto::xml_composites::XmlComposites;
use sts_crypto::xmlenc::{
    encrypt_element, recipient_public_key, EncryptOptions,
};
use sts_pki::path::entry::Entry;
use sts_saml::sp_signature::PinnedDoor;

/// AES-GCM (XML Encryption 1.1 section 5.2.4), never AES-CBC.
const TOKEN_CIPHER: &str = "aes256-gcm";
/// XML Encryption 1.1's RSA-OAEP, SHA-256 throughout (section 5.5.2).
const TOKEN_KEY_TRANSPORT: &str = "rsa-oaep";
/// The use case the trust checks hold the certificate to.
const PURPOSE: &str = "encryption-recipient";

/// What decides a relying party's encryption, read by the caller in one go.
pub struct Encryption<'a> {
    /// `samlEncryptionCertificate` on the entry that answers to the
    /// `wtrealm`, whether by its identifier or by a `wsfedRealm` value, as
    /// it is held; empty where none is registered or there is no entry.
    pub certificates: &'a [String],
    /// `certificateTrust.pinnedSync()`, which paranoid PKI mode decides.
    pub door: &'a dyn PinnedDoor,
    /// `mode.sendsWeakerThanAsked()`.
    pub sends_weaker_than_asked: bool,
    /// The composite ML-KEMs `wsfed.xmlComposites` lists.
    pub composites: XmlComposites,
}

#[derive(Clone)]
enum Kind {
    /// No certificate is registered.
    Clear,
    Certificate(String),
    /// Registered and not to be encrypted to: development only.
    Unusable(String),
}

/// Who a token is encrypted to. It holds no key but a public one.
#[derive(Clone)]
pub struct TokenRecipient {
    realm: String,
    kind: Kind,
    sends_weaker_than_asked: bool,
    composites: XmlComposites,
}

/// The one certificate a value holds, as PEM: the first of a PEM text, whose
/// line breaks may be gone, or base64 DER.
///
/// It is READ AND WRITTEN AGAIN rather than reshaped: `sts-crypto` copies
/// the PEM it is given into the message to name the recipient, and that name
/// is one certificate and nothing else.
fn one_certificate(value: &str) -> Option<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = js::trim(value);
    let body = match text.split_once(BEGIN) {
        Some((_, rest)) => rest.split_once(END)?.0,
        // Another kind of PEM is not a certificate.
        None if text.contains("-----") => return None,
        None => text,
    };
    Entry::from_der(&node_base64(body)).map(|e| e.pem)
}

/// The certificate a value holds, or what is wrong with it as a recipient.
pub(crate) enum Recipient {
    Usable(String),
    /// Why it cannot be read.
    Unreadable(String),
    /// Its key's type, one XML Encryption has nothing for here.
    Key(String),
}

/// RSA is wrapped to, EC agreed with and ML-KEM (a composite included)
/// encapsulated to; nothing else is reached. Asked both at a sign-in and
/// where a certificate is registered from metadata, so a key let in is one a
/// token can be encrypted to.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn recipient_of(value: &str) -> Recipient {
    let Some(pem) = one_certificate(value) else {
        return Recipient::Unreadable("it holds no X.509 certificate".into());
    };
    match recipient_public_key(&pem) {
        Err(e) => Recipient::Unreadable(e.to_string()),
        Ok(key) => match key.key_type() {
            t if t == "rsa" || t == "ec" || t.starts_with("ml-kem") => {
                Recipient::Usable(pem)
            }
            other => Recipient::Key(other),
        },
    }
}

impl TokenRecipient {
    /// `tokenRecipientFor(realm)`, asked before anything is built: `Err` is
    /// why no token goes to this relying party.
    #[tracing::instrument(level = "debug", skip(encryption))]
    pub fn resolve(
        realm: &str,
        encryption: &Encryption<'_>,
    ) -> Result<TokenRecipient, ErrorCode> {
        let registered = encryption
            .certificates
            .iter()
            .find(|value| !js::trim(value).is_empty());
        let kind = match registered.map(|value| recipient_of(value)) {
            None => Kind::Clear,
            Some(Recipient::Unreadable(why)) => Kind::Unusable(format!(
                "samlEncryptionCertificate is not a certificate this service \
                 can read ({why})"
            )),
            Some(Recipient::Key(key_type)) => Kind::Unusable(format!(
                "samlEncryptionCertificate holds a {} key, and XML \
                 Encryption here wraps to RSA, agrees with EC or \
                 encapsulates to ML-KEM",
                if key_type.is_empty() {
                    "unknown"
                } else {
                    &key_type
                }
            )),
            Some(Recipient::Usable(pem)) => {
                if let Err((code, why)) = encryption.door.pinned(PURPOSE, &pem)
                {
                    tracing::warn!(
                        "{}wsfed: the encryption certificate of \"{realm}\" \
                         is not encrypted to: {why}",
                        tag(code)
                    );
                    return Err(codes::STS_WSFED_0033);
                }
                Kind::Certificate(pem)
            }
        };
        if let Kind::Unusable(why) = &kind {
            if !encryption.sends_weaker_than_asked {
                tracing::error!(
                    "{}wsfed: {why}, for \"{realm}\"; the sign-in is refused.",
                    tag(codes::STS_WSFED_0034)
                );
                return Err(codes::STS_WSFED_0034);
            }
        }
        Ok(TokenRecipient {
            realm: realm.to_string(),
            kind,
            sends_weaker_than_asked: encryption.sends_weaker_than_asked,
            composites: encryption.composites.clone(),
        })
    }

    /// `encryptToken()`: a signed assertion as it is posted. `saml2` says
    /// which assertion it is, and so the element it is sealed in.
    ///
    /// CPU WORK (D22): a public-key operation, for the crypto threads.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn seal(
        &self,
        saml2: bool,
        assertion: String,
    ) -> Result<String, ErrorCode> {
        let why = match &self.kind {
            Kind::Clear => return Ok(assertion),
            Kind::Unusable(why) => why.clone(),
            Kind::Certificate(pem) => {
                let options = EncryptOptions {
                    wrapper: saml2.then_some("saml:EncryptedAssertion"),
                    bare: !saml2,
                    algorithm: Some(TOKEN_CIPHER),
                    key_transport: Some(TOKEN_KEY_TRANSPORT),
                    composites: self.composites.clone(),
                    ..EncryptOptions::default()
                };
                match encrypt_element(&assertion, pem, &options) {
                    Ok(sealed) => {
                        tracing::info!(
                            "wsfed: the {} token for \"{}\" is encrypted \
                             ({TOKEN_CIPHER}, to the certificate on \
                             samlEncryptionCertificate).",
                            if saml2 { "SAML 2.0" } else { "SAML 1.1" },
                            self.realm
                        );
                        return Ok(sealed);
                    }
                    Err(e) => format!(
                        "the token could not be encrypted to \
                         samlEncryptionCertificate ({e})"
                    ),
                }
            }
        };
        let code = tag(codes::STS_WSFED_0034);
        if !self.sends_weaker_than_asked {
            tracing::error!(
                "{code}wsfed: {why} for \"{}\"; the sign-in is refused.",
                self.realm
            );
            return Err(codes::STS_WSFED_0034);
        }
        tracing::error!(
            "{code}wsfed: the token for \"{}\" is going out IN CLEAR because \
             {why}. Product mode refuses the sign-in.",
            self.realm
        );
        Ok(assertion)
    }
}
