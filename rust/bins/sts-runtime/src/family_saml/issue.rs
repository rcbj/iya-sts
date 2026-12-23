// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A SERVICE PROVIDER IS SENT: the assertion about a session, the
//! Response around it, and either on the binding it goes on.
//!
//! **NOTHING GOES OUT WEAKER THAN WAS CONFIGURED** without saying so: what
//! cannot be signed is not sent (#1865), and what cannot be encrypted is
//! refused in product and sent in clear, with a warning, in development.

use std::cell::RefCell;

use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_credentials::js;
use sts_credentials::phishing::PhishingResistance;
use sts_crypto::jws_alg::Hash;
use sts_crypto::xmlenc::{self, EncryptOptions, BLOCK_CIPHERS, KEY_TRANSPORTS};
use sts_http::i18n::Translator;
use sts_http::{error_page, scripts};
use sts_saml::artifact::{self, StoredArtifact};
use sts_saml::assertion::{
    self, AssertionOptions, AttributeRow, Instants, SubjectConfirmation,
    XmlSigner,
};
use sts_saml::authn_context::{self, AuthnReading, SessionFacts};
use sts_saml::binding::{self as wire, PostNote, QuerySigner};
use sts_saml::response::{self, ResponseOptions};
use sts_saml::signing_failure::SigningFailure;
use sts_saml::sp_metadata::values_of;
use sts_saml::sp_signature::PinnedDoor;

use super::parties::declared_name_id_formats;
use super::{
    binding, first, name_id_format, number_of, status, text, Fields, Said,
    Saml, PROTOCOL,
};
use crate::browser_sso::Visit;
use crate::family_oid4vc::{answer, now_ms};
use crate::saml_claims::{About, SamlClaims};

const CLAIM_NS: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims";

/// Where an answer goes, and what it answers.
#[derive(Clone, Default)]
pub(crate) struct To {
    pub sp: String,
    pub idp: String,
    pub acs: String,
    pub binding: String,
    pub relay_state: String,
    pub in_response_to: String,
}

/// The words over a POST binding's form.
pub(crate) enum Note<'a> {
    /// The title, and a sentence: neither is markup.
    Said(&'a str, String),
    /// `handoff.saml2.<key>.title` and `.sub`, with the parameters.
    Key(&'a str, &'a [(&'a str, &'a str)]),
}

/// A message, and the way it goes.
pub(crate) struct Message<'a> {
    pub to: &'a To,
    pub field: &'a str,
    pub xml: String,
    pub note: Note<'a>,
}

/// A status other than success.
pub(crate) struct Status<'a> {
    pub code: &'a str,
    pub sub: &'a str,
    pub message: String,
}

/// What the assertion for a session is asked to say.
#[derive(Default)]
pub(crate) struct Asked {
    pub name_id_format: String,
    pub contexts: Vec<String>,
}

/// An element, sealed to a service provider or not.
pub(crate) struct Sealed {
    pub xml: String,
    pub encrypted: bool,
    /// Refused by the door every pinned certificate goes through.
    pub refused: bool,
    pub why: String,
}

/// The realm's key over a query string, keeping what went wrong: the wire
/// builders have no way to say it, and what is not signed is not sent.
struct QueryKey {
    signer: XmlSigner,
    failed: RefCell<Option<String>>,
}

impl QuerySigner for QueryKey {
    fn sig_alg(&self) -> String {
        self.signer.sig_alg.clone()
    }
    fn sign(&self, octets: &str, sig_alg: &str) -> Result<String, String> {
        let made = sts_crypto::keys::private_key_from_pem(
            &self.signer.private_key_pem,
        )
        .map_err(|e| e.to_string())
        .and_then(|key| {
            sts_crypto::xmldsig::sign_query_string(
                octets,
                &key,
                Some(sig_alg),
                &self.signer.policy,
            )
            .map_err(|e| e.to_string())
        });
        if let Err(e) = &made {
            *self.failed.borrow_mut() = Some(e.clone());
        }
        made
    }
}

/// `authnContext.forSession()` over a session record.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn reading_of(session: &Json) -> AuthnReading {
    authn_context::for_session(Some(&SessionFacts {
        authenticated: session["authenticated"] != json!(false),
        amr: values_of(session.get("amr")),
        acr: text(&session["acr"]),
        via: text(&session["via"]),
    }))
}

fn uri_row(name: String, friendly: &str, value: &str) -> AttributeRow {
    AttributeRow {
        name,
        name_format: sts_saml::model::term("saml2.attrNameFormat", "uri")
            .to_string(),
        friendly_name: friendly.to_string(),
        values: vec![value.to_string()],
    }
}

fn basic_row(name: &str, value: &str) -> AttributeRow {
    AttributeRow {
        name: name.to_string(),
        name_format: sts_saml::model::term("saml2.attrNameFormat", "basic")
            .to_string(),
        friendly_name: String::new(),
        values: vec![value.to_string()],
    }
}

fn username(session: &Json) -> String {
    text(&session["user"]["username"])
}

impl Saml {
    /// `personAttributes.personFor()`: a realm that invents no persona adds
    /// what the person's entry holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn person_for(&self, user: &Json) -> Json {
        let mut out = user.clone();
        let name = text(&user["username"]);
        if self.deps().mode.invents_claim_values() || name.is_empty() {
            return out;
        }
        for (field, attribute) in [
            ("given_name", "givenname"),
            ("family_name", "sn"),
            ("email", "mail"),
            ("name", "cn"),
        ] {
            if !text(&out[field]).is_empty() {
                continue;
            }
            let held =
                self.people.attribute(&name, attribute).into_iter().next();
            if let Some(value) = held.filter(|v| !v.is_empty()) {
                out[field] = json!(value);
            }
        }
        out
    }

    /// `nameIdFormatFor()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn name_id_format_for(&self, asked: &str, sp: &str) -> String {
        if !asked.is_empty() {
            return asked.to_string();
        }
        let configured =
            text(&self.apps().setting_for(sp, "saml2.nameIdFormat"));
        let configured = if configured.is_empty() {
            name_id_format("unspecified").to_string()
        } else {
            configured
        };
        let declared = declared_name_id_formats(&self.fields_of(sp));
        if declared.is_empty() || declared.contains(&configured) {
            return configured;
        }
        let published =
            sts_saml::model::terms("saml2.nameIdFormat", Some("advertised"));
        declared
            .iter()
            .find(|one| published.contains(&one.as_str()))
            .unwrap_or(&declared[0])
            .clone()
    }

    /// `nameIdValueFor()`.
    #[tracing::instrument(level = "debug", skip(self, session))]
    pub(crate) fn name_id_value_for(
        &self,
        format: &str,
        session: &Json,
    ) -> String {
        let name = username(session);
        if format == name_id_format("transient") {
            let said = format!("{}|{name}", text(&session["id"]));
            let digest = Hash::Sha256.digest(said.as_bytes());
            let hex: String =
                digest.iter().map(|b| format!("{b:02x}")).collect();
            return format!("_{}", &hex[..32]);
        }
        if format == name_id_format("emailAddress") {
            let email = text(&self.person_for(&session["user"])["email"]);
            if !email.is_empty() {
                return email;
            }
        }
        name
    }

    /// `attributesFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn attributes_for(&self, user: &Json) -> Vec<AttributeRow> {
        let user = self.person_for(user);
        let of = |name: &str| text(&user[name]);
        let claim = |name: &str, from: &str| {
            uri_row(format!("{CLAIM_NS}/{name}"), "", &of(from))
        };
        let oid = |id: &str, friendly: &str, from: &str| {
            uri_row(format!("urn:oid:{id}"), friendly, &of(from))
        };
        let mut rows = vec![
            claim("name", "username"),
            claim("givenname", "given_name"),
            claim("surname", "family_name"),
            claim("emailaddress", "email"),
            claim("nameidentifier", "sub"),
            basic_row("uid", &of("username")),
            basic_row("mail", &of("email")),
            basic_row("givenName", &of("given_name")),
            basic_row("sn", &of("family_name")),
            basic_row("displayName", &of("name")),
            oid("0.9.2342.19200300.100.1.1", "uid", "username"),
            oid("0.9.2342.19200300.100.1.3", "mail", "email"),
            oid("2.5.4.42", "givenName", "given_name"),
            oid("2.5.4.4", "sn", "family_name"),
            oid("2.16.840.1.113730.3.1.241", "displayName", "name"),
        ];
        rows.retain(|row| row.values.iter().any(|v| !v.is_empty()));
        rows
    }

    // `encryptionCertificateFor()`: the certificate as PEM and where it is
    // from. An `Err` is the door's refusal; none is `Ok(None)`.
    fn encryption_certificate(
        &self,
        fields: &Fields,
    ) -> Result<Option<(String, &'static str)>, String> {
        let pinned = |value: &str, source: &'static str| {
            let pem = sts_saml::sp_signature::pem_of(
                &sts_saml::assertion::strip_pem(value),
            );
            match self.deps().trust.pinned("encryption-recipient", &pem) {
                Ok(()) => Ok(Some((pem, source))),
                Err((code, why)) => {
                    tracing::warn!(
                        "{}saml2: {source} is not encrypted to: {why}",
                        tag(code)
                    );
                    Err(why)
                }
            }
        };
        let configured = first(fields, "samlEncryptionCertificate");
        if !configured.is_empty() {
            return pinned(&configured, "samlEncryptionCertificate");
        }
        let rsa = |name: &str| {
            values_of(fields.get(name)).into_iter().find(|one| {
                !one.is_empty()
                    && sts_saml::sp_metadata::certificate_problem(one).is_none()
            })
        };
        if let Some(signing) = rsa("samlSigningCertificate") {
            return pinned(&signing, "samlSigningCertificate");
        }
        let open = self.deps().mode.encrypts_to_observed_certificates()
            && !self.paranoid("encryption-recipient");
        match rsa("samlObservedSigningCertificate") {
            Some(seen) if open => Ok(Some((
                sts_saml::sp_signature::pem_of(
                    &sts_saml::assertion::strip_pem(&seen),
                ),
                "samlObservedSigningCertificate (observed, not confirmed — \
                 development mode only)",
            ))),
            Some(_) => {
                tracing::warn!(
                    "saml2: a signed request's certificate is on the entry \
                     as OBSERVED and this realm does not encrypt to it until \
                     it is confirmed on the SAML 2.0 page."
                );
                Ok(None)
            }
            None => Ok(None),
        }
    }

    /// `encryptFor()`: an element for one service provider, or itself with
    /// why it is still in clear.
    #[tracing::instrument(level = "debug", skip(self, xml))]
    pub(crate) fn encrypt_for(
        &self,
        sp: &str,
        xml: String,
        wrapper: &'static str,
        what: &str,
    ) -> Sealed {
        let clear = |xml, refused, why: String| Sealed {
            xml,
            encrypted: false,
            refused,
            why,
        };
        let (pem, source) =
            match self.encryption_certificate(&self.fields_of(sp)) {
                Err(why) => return clear(xml, true, why),
                Ok(None) => {
                    tracing::warn!(
                        "saml2: {sp} is configured to have its {what} \
                         ENCRYPTED and this service holds no certificate to \
                         encrypt to. Set samlSpMetadataUrl and refresh the \
                         metadata, upload its metadata, or set \
                         samlEncryptionCertificate by hand."
                    );
                    return clear(xml, false, "no certificate".to_string());
                }
                Ok(Some(found)) => found,
            };
        let named = |key: &str| text(&self.apps().setting_for(sp, key));
        let algorithm = named("saml2.encryptionAlgorithm");
        let algorithm = BLOCK_CIPHERS
            .iter()
            .find(|c| c.name == algorithm)
            .map_or("aes256-gcm", |c| c.name);
        let transport = named("saml2.keyTransportAlgorithm");
        let transport = KEY_TRANSPORTS
            .iter()
            .find(|t| t.name == transport)
            .map_or("rsa-oaep-mgf1p", |t| t.name);
        let composites = self.xml_composites();
        let legacy = self.deps().mode.allows_legacy_hashes();
        let (plain, to) = (xml.clone(), pem);
        let made = self.wait(self.deps().threads.crypto.run(move || {
            xmlenc::encrypt_element(
                &plain,
                &to,
                &EncryptOptions {
                    wrapper: Some(wrapper),
                    algorithm: Some(algorithm),
                    key_transport: Some(transport),
                    allows_legacy_hashes: legacy,
                    composites,
                    ..EncryptOptions::default()
                },
            )
            .map_err(|e| e.to_string())
        }));
        match made.map_err(|e| e.to_string()).and_then(|made| made) {
            Ok(sealed) => {
                tracing::info!(
                    "saml2: the {what} for {sp} is encrypted ({algorithm}, \
                     key wrapped with {transport}, to the certificate on \
                     {source})."
                );
                Sealed {
                    xml: sealed,
                    encrypted: true,
                    refused: false,
                    why: String::new(),
                }
            }
            Err(why) => {
                tracing::error!(
                    "{}saml2: the {what} for {sp} could not be encrypted \
                     ({why}). The certificate on {source} is readable but \
                     cannot be encrypted to — an EC key is the usual cause, \
                     since key transport here wraps to RSA.",
                    tag(codes::STS_SAML_0012)
                );
                clear(xml, false, why)
            }
        }
    }

    /// The assertion for a service provider that has it encrypted, or an
    /// `Err` saying why it is not to be sent.
    #[tracing::instrument(level = "debug", skip(self, xml))]
    pub(crate) fn seal_assertion(
        &self,
        sp: &str,
        xml: String,
    ) -> Result<String, String> {
        let wanted = self.on(sp, "saml2.encryptAssertion")
            || first(&self.fields_of(sp), "samlSpWantAssertionsEncrypted")
                == "TRUE";
        if !wanted {
            return Ok(xml);
        }
        let sealed =
            self.encrypt_for(sp, xml, "saml:EncryptedAssertion", "assertion");
        if !sealed.encrypted
            && (sealed.refused || !self.deps().mode.sends_weaker_than_asked())
        {
            return Err(sealed.why);
        }
        Ok(sealed.xml)
    }

    /// `signsAssertionFor()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn signs_assertion(&self, sp: &str) -> bool {
        if self.on(sp, "saml2.signAssertion") {
            return true;
        }
        let wanted = first(&self.fields_of(sp), "samlSpWantAssertionsSigned");
        if wanted != "TRUE" {
            return false;
        }
        let signs = !self.deps().mode.sends_weaker_than_asked();
        tracing::warn!(
            "saml2: saml2.signAssertion is off for \"{sp}\", whose metadata \
             says WantAssertionsSigned=\"true\"; it is {}.",
            if signs {
                "signed, because this realm is in PRODUCT mode"
            } else {
                "sent UNSIGNED as configured, which product would not do"
            }
        );
        signs
    }

    /// The realm's XML key for a surface, or the refusal of what it was to sign.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn key(
        &self,
        surface: &str,
        code: ErrorCode,
        what: &str,
    ) -> Result<XmlSigner, SigningFailure> {
        self.stack
            .signer(surface)
            .map(|(key, _)| key)
            .ok_or_else(|| {
                SigningFailure::refuse(
                    code,
                    what,
                    "this realm has no XML signing key",
                )
            })
    }

    /// `buildSamlAssertion()`, with what the realm's claim sets and the
    /// service provider's own add.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn assertion(
        &self,
        subject: &str,
        sp: &str,
        mut options: AssertionOptions,
    ) -> Result<String, SigningFailure> {
        let claims = SamlClaims(&self.deps().oauth.tokens.custom);
        options.custom = claims.saml2(About {
            subject,
            audience: sp,
            session_id: &options.session_index,
            application: "",
        });
        let lifetime = js::number(
            &self.apps().setting_for(sp, "saml2.assertionLifetimeMin"),
        );
        let at = Instants::at(
            now_ms(),
            lifetime,
            self.number("saml.clockSkewS"),
            assertion::gen_id(),
        );
        const WHAT: &str = "SAML 2.0 assertion";
        let key = match self.signs_assertion(sp) {
            true => Some(self.key("saml2", codes::STS_SAML_0023, WHAT)?),
            false => None,
        };
        let row = json!({
            "id": at.id, "subject": subject, "audience": sp,
            "expiresAt": now_ms() as f64 + lifetime * 60_000.0,
            "signed": key.is_some(),
        });
        let (subject, sp) = (subject.to_string(), sp.to_string());
        let built = self.sign(codes::STS_SAML_0023, WHAT, move || {
            assertion::build(&subject, &sp, &at, &options, key.as_ref())
        })?;
        self.note_assertion("2.0", row);
        Ok(built.xml)
    }

    /// `recordAssertion()`: every assertion this realm issues, whichever
    /// protocol carries it. `expiresAt` is a whole number of milliseconds.
    #[tracing::instrument(level = "debug", skip(self, row))]
    pub(crate) fn note_assertion(&self, version: &str, mut row: Json) {
        row["expiresAt"] = json!(number_of(row.get("expiresAt")) as i64);
        let kind = format!("SAML {version}");
        let key = self.deps().artifacts.record(&kind, row);
        tracing::debug!("saml: {kind} assertion recorded as {key}.");
    }

    // `assertionAskFor()`.
    fn assertion_for(
        &self,
        session: &Json,
        asked: &Asked,
        to: &To,
    ) -> Result<String, SigningFailure> {
        let class =
            PhishingResistance::assertion_uri(session, &json!(asked.contexts));
        let class = if class.is_empty() {
            reading_of(session).saml2
        } else {
            class
        };
        let format = self.name_id_format_for(&asked.name_id_format, &to.sp);
        let authenticated =
            (number_of(session.get("authTime")) * 1000.0) as i64;
        self.assertion(
            &username(session),
            &to.sp,
            AssertionOptions {
                issuer: to.idp.clone(),
                authn_context_class_ref: class,
                name_id_value: Some(self.name_id_value_for(&format, session)),
                name_id_format: format,
                subject_confirmation: Some(SubjectConfirmation {
                    recipient: to.acs.clone(),
                    in_response_to: to.in_response_to.clone(),
                    not_on_or_after: String::new(),
                }),
                session_index: text(&session["id"]),
                authn_instant: sts_saml::sp_metadata::iso(authenticated),
                attributes: self.attributes_for(&session["user"]),
                ..AssertionOptions::default()
            },
        )
    }

    /// `buildResponse()`: signed where the service provider's setting says.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn response(
        &self,
        to: &To,
        said: &Status<'_>,
        assertion: String,
    ) -> Result<String, SigningFailure> {
        const WHAT: &str = "SAML 2.0 Response";
        let options = ResponseOptions {
            id: assertion::gen_id(),
            issue_instant: assertion::iso_at(now_ms(), 0.0),
            destination: to.acs.clone(),
            in_response_to: to.in_response_to.clone(),
            issuer: to.idp.clone(),
            status: said.code.to_string(),
            sub_status: said.sub.to_string(),
            status_message: said.message.clone(),
            assertion,
        };
        let key = self.response_key(&to.sp, WHAT)?;
        self.sign(codes::STS_SAML_0013, WHAT, move || {
            response::build_response(&options, key.as_ref())
        })
        .map(|built| built.xml)
    }

    /// The key a protocol message for a service provider is signed with:
    /// `None` where `saml2.signResponse` is off for it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn response_key(
        &self,
        sp: &str,
        what: &str,
    ) -> Result<Option<XmlSigner>, SigningFailure> {
        match self.on(sp, "saml2.signResponse") {
            true => self.key("saml2", codes::STS_SAML_0013, what).map(Some),
            false => Ok(None),
        }
    }

    /// A Response with a status and no assertion, delivered, its code
    /// recorded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn tell(
        &self,
        visit: &Visit,
        to: &To,
        code: ErrorCode,
        said: Status<'_>,
        note: (&str, String),
    ) -> Response {
        let made = self.response(to, &said, String::new()).and_then(|xml| {
            self.deliver(
                visit,
                Message {
                    to,
                    field: "SAMLResponse",
                    xml,
                    note: Note::Said(note.0, note.1),
                },
            )
        });
        match made {
            Ok(out) => sts_http::mark(out, code),
            Err(failure) => self.unsigned(visit, &failure, self.said_of(to)),
        }
    }

    // A hot path, a page's fields: no span.
    pub(crate) fn said_of<'a>(&self, to: &'a To) -> Said<'a> {
        Said {
            sp: &to.sp,
            acs: &to.acs,
            binding: &to.binding,
            relay_state: Some(&to.relay_state),
            ..Said::default()
        }
    }

    /// `issueSignInResponse()`: the answer to a person who may sign in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn issue(
        &self,
        visit: &Visit,
        session: &Json,
        asked: &Asked,
        to: &To,
    ) -> Response {
        match self.issued(visit, session, asked, to) {
            Ok(out) => out,
            // The service provider is told, if the refusal can be signed.
            Err(failure) => {
                let refusal = self.response(
                    to,
                    &Status {
                        code: status("Responder"),
                        sub: "",
                        message: format!(
                            "The identity provider could not sign the {}, so \
                             none was sent.",
                            failure.what
                        ),
                    },
                    String::new(),
                );
                let sent = refusal.and_then(|xml| {
                    self.deliver(
                        visit,
                        Message {
                            to,
                            field: "SAMLResponse",
                            xml,
                            note: Note::Said(
                                "Refused — SAML 2.0",
                                format!(
                                    "A <samlp:Response> carrying Responder \
                                     and no assertion: the {} could not be \
                                     signed.",
                                    failure.what
                                ),
                            ),
                        },
                    )
                });
                match sent {
                    Ok(out) => sts_http::mark(out, failure.code),
                    Err(_) => self.unsigned(visit, &failure, self.said_of(to)),
                }
            }
        }
    }

    /// `pepProxyResponseAsync()`: a Response a remote enforcement point's
    /// proxy posts for a person it signed in, and when its assertion ends.
    /// Whether one may be issued is the caller's to ask first. An `Err` says
    /// why there is none.
    #[tracing::instrument(level = "debug", skip(self, session))]
    pub(crate) fn proxied_response(
        &self,
        base: &str,
        session: &Json,
        sp: &str,
        acs: &str,
    ) -> Result<(String, String), String> {
        let to = To {
            sp: sp.to_string(),
            idp: crate::saml::issuer_of(&self.deps().settings, base),
            acs: acs.to_string(),
            binding: String::new(),
            relay_state: String::new(),
            in_response_to: String::new(),
        };
        let unsigned = |failure: SigningFailure| {
            format!(
                "the {} could not be signed, so none was built",
                failure.what
            )
        };
        let built = self
            .assertion_for(session, &Asked::default(), &to)
            .map_err(unsigned)?;
        let ends = built
            .split_once("NotOnOrAfter=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(at, _)| at.to_string())
            .unwrap_or_default();
        let sealed = self.seal_assertion(sp, built).map_err(|why| {
            format!(
                "the assertion for \"{sp}\" is configured to be encrypted \
                 and could not be ({why})"
            )
        })?;
        let done = Status {
            code: status("Success"),
            sub: "",
            message: String::new(),
        };
        let xml = self.response(&to, &done, sealed).map_err(unsigned)?;
        Ok((xml, ends))
    }

    fn issued(
        &self,
        visit: &Visit,
        session: &Json,
        asked: &Asked,
        to: &To,
    ) -> Result<Response, SigningFailure> {
        let built = self.assertion_for(session, asked, to)?;
        let sealed = match self.seal_assertion(&to.sp, built) {
            Ok(sealed) => sealed,
            Err(why) => {
                tracing::warn!(
                    "saml2: refused to send an assertion for {} in clear: it \
                     is to be encrypted and was not ({why}).",
                    to.sp
                );
                return Ok(self.tell(
                    visit,
                    to,
                    codes::STS_SAML_0011,
                    Status {
                        code: status("Responder"),
                        sub: "",
                        message: format!(
                            "The assertion for this service provider is \
                             configured to be ENCRYPTED and could not be \
                             ({why}), so none was sent. Register an \
                             encryption certificate for it \
                             (samlEncryptionCertificate, or its metadata)."
                        ),
                    },
                    (
                        "Refused — SAML 2.0",
                        "A <samlp:Response> carrying Responder and no \
                         assertion: encryption was required and could not be \
                         performed."
                            .to_string(),
                    ),
                ));
            }
        };
        let done = Status {
            code: status("Success"),
            sub: "",
            message: String::new(),
        };
        let xml = self.response(to, &done, sealed)?;
        let sid = text(&session["id"]);
        self.record(json!({
            "identifier": to.sp,
            "kind": "saml2-service-provider",
            "protocol": PROTOCOL,
            "sessionId": sid,
            "user": username(session),
            "note": "was issued a Web Browser SSO assertion",
            "fields": {
                "samlEntityId": to.sp,
                "samlAssertionConsumerService": to.acs,
                "samlResponseBinding": to.binding,
            },
        }));
        // What a sign-out sends it, and what a LogoutRequest is held to.
        let format = self.name_id_format_for(&asked.name_id_format, &to.sp);
        let given = json!({
            "acs": to.acs,
            "idpEntityId": to.idp,
            "at": now_ms(),
            "nameId": self.name_id_value_for(&format, session),
            "nameIdFormat": format,
        });
        let noted = self.deps().sessions.note_session_changed(&sid, |held| {
            let there = held
                .entry("saml2ServiceProviders")
                .or_insert_with(|| json!({}));
            if !there.is_object() {
                *there = json!({});
            }
            there[to.sp.as_str()] = given;
        });
        if !noted {
            // Ended while this was being answered: an assertion on it would
            // be one no sign-out reaches.
            return Ok(self.tell(
                visit,
                to,
                codes::STS_SAML_0055,
                Status {
                    code: status("Responder"),
                    sub: status("AuthnFailed"),
                    message: "The session ended while this request was being \
                              answered."
                        .to_string(),
                },
                (
                    "Refused — SAML 2.0",
                    "A <samlp:Response> carrying AuthnFailed.".to_string(),
                ),
            ));
        }
        self.deliver(
            visit,
            Message {
                to,
                field: "SAMLResponse",
                xml,
                note: Note::Key("signingIn", &[]),
            },
        )
    }

    // The value on the wire of a binding that signs what is around the
    // message, made on a crypto thread.
    fn query_signed<T: Send + 'static>(
        &self,
        sp: &str,
        make: impl FnOnce(Option<&dyn QuerySigner>) -> T + Send + 'static,
    ) -> Result<T, SigningFailure> {
        const WHAT: &str = "SAML 2.0 message";
        let key = self.response_key(sp, WHAT)?;
        self.sign(codes::STS_SAML_0013, WHAT, move || {
            let Some(signer) = key else {
                return Ok(make(None));
            };
            let signer = QueryKey {
                signer,
                failed: RefCell::new(None),
            };
            let made = make(Some(&signer));
            match signer.failed.into_inner() {
                None => Ok(made),
                Some(why) => Err(SigningFailure::refuse(
                    codes::STS_SAML_0013,
                    WHAT,
                    &why,
                )),
            }
        })
    }

    /// `redirectUrlFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn redirect_url(
        &self,
        sp: &str,
        destination: &str,
        field: &str,
        xml: String,
        relay_state: &str,
    ) -> Result<String, SigningFailure> {
        let (to, field, relay) = (
            destination.to_string(),
            field.to_string(),
            relay_state.to_string(),
        );
        self.query_signed(sp, move |signer| {
            wire::redirect_url_for(&to, &field, &xml, &relay, signer)
        })
    }

    /// `stashArtifact()`: false where the realm holds as many as it may.
    #[tracing::instrument(level = "debug", skip_all)]
    fn stash(&self, artifact: &str, m: &Message<'_>) -> bool {
        let ttl = js::number(
            &self.apps().setting_for(&m.to.sp, "saml2.artifactTtlS"),
        );
        let now = now_ms();
        let held = &self.stack.artifacts;
        held.in_realm(&sts_core::realm::current_id())
            .retain(|_, one| number_of(one.get("expires")) >= now as f64);
        if held.len() as f64 >= self.number("saml2.maxArtifacts") {
            return false;
        }
        let one = StoredArtifact {
            expires: now + (artifact::usable_ttl_s(ttl) * 1000.0) as i64,
            xml: m.xml.clone(),
            sp_entity_id: m.to.sp.clone(),
            issuer: m.to.idp.clone(),
            in_response_to: m.to.in_response_to.clone(),
            created_at: now,
        };
        held.set(&artifact::row_key(artifact), one.to_json());
        true
    }

    /// `deliver()`: a message to a service provider, through the browser.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn deliver(
        &self,
        visit: &Visit,
        m: Message<'_>,
    ) -> Result<Response, SigningFailure> {
        let to = m.to;
        if to.binding == binding("artifact") {
            let artifact = artifact::mint(&to.idp, 0);
            if !self.stash(&artifact, &m) {
                return Ok(self.store_full(visit, to));
            }
            let mut url = format!(
                "{}{}SAMLart={}",
                to.acs,
                if to.acs.contains('?') { '&' } else { '?' },
                wire::encode_uri_component(&artifact)
            );
            if !to.relay_state.is_empty() {
                url.push_str(&format!(
                    "&RelayState={}",
                    wire::encode_uri_component(&to.relay_state)
                ));
            }
            tracing::info!(
                "saml2: artifact {}… stands for a {} for {}; it is \
                 resolvable once.",
                &artifact[..12],
                m.field,
                to.sp
            );
            return Ok(no_store(self.browser.redirect(visit, 303, &url)));
        }
        if to.binding == binding("redirect") {
            let url = self.redirect_url(
                &to.sp,
                &to.acs,
                m.field,
                m.xml,
                &to.relay_state,
            )?;
            let limit = self.number("saml2.redirectWarnLength");
            if url.len() as f64 > limit {
                tracing::warn!(
                    "saml2: this redirect-binding response is {} characters, \
                     which is past saml2.redirectWarnLength ({limit}) and \
                     past what several browsers and most CDNs carry. Section \
                     4.1.2 says the Redirect binding MUST NOT be used for a \
                     response for exactly this reason. It is being sent \
                     anyway; ask for ProtocolBinding=HTTP-POST or \
                     HTTP-Artifact instead.",
                    url.len()
                );
            }
            return Ok(no_store(self.browser.redirect(visit, 303, &url)));
        }
        let (message, extra) = if to.binding == binding("simpleSign") {
            let (field, xml) = (m.field.to_string(), m.xml.clone());
            let relay = to.relay_state.clone();
            self.query_signed(&to.sp, move |signer| {
                wire::simple_sign_fields(&field, &xml, &relay, signer)
            })?
        } else {
            (wire::encode_post(&m.xml), Vec::new())
        };
        Ok(self.browser.translated(visit, |t| {
            self.post_page(visit, t, &m, &message, &extra)
        }))
    }

    // `sendPostBinding()`: a form that posts itself, or one the person
    // posts where the leaving notice holds it.
    fn post_page(
        &self,
        visit: &Visit,
        t: &Translator<'_>,
        m: &Message<'_>,
        message: &str,
        extra: &[(String, String)],
    ) -> Response {
        let to = m.to;
        let say = |key: &str, with: &[(&str, &str)]| {
            error_page::html(t, &format!("handoff.{key}"), with)
        };
        let (title, sub) = match &m.note {
            Note::Said(title, sub) => {
                (title.to_string(), sts_saml::model::escape(sub))
            }
            Note::Key(key, with) => (
                error_page::text(t, &format!("handoff.saml2.{key}.title"), &[]),
                say(&format!("saml2.{key}.sub"), with),
            ),
        };
        let held = self.browser.held_form(visit, t, &to.acs, "saml2-form");
        let length = message.len().to_string();
        let mut inner = wire::post_binding_page(
            &to.acs,
            m.field,
            message,
            &to.relay_state,
            &PostNote {
                title: title.clone(),
                sub,
                continue_label: say("saml2.continueToSp", &[]),
                posting_to: say(
                    "common.postingTo",
                    &[("destination", &to.acs)],
                ),
                field_line: say(
                    "common.field",
                    &[("field", m.field), ("length", &length)],
                ),
                relay_line: if to.relay_state.is_empty() {
                    say("saml2.relayStateNone", &[])
                } else {
                    say(
                        "saml2.relayStateEchoed",
                        &[("relayState", &to.relay_state)],
                    )
                },
                autopost_line: match held {
                    Some(_) => say("common.leaving.held", &[]),
                    None => say(
                        "common.autopost",
                        &[("script", wire::AUTOPOST_PATH)],
                    ),
                },
            },
            extra,
        );
        let mut set = scripts::ScriptSet::new();
        match held {
            // Every value in the page is escaped, so this is the form's own
            // end and nobody else's.
            Some(controls) => {
                inner =
                    inner.replacen("</form>", &format!("</form>{controls}"), 1);
            }
            None => inner.push_str(&set.tag(
                wire::AUTOPOST_PATH,
                &scripts::integrity_of(wire::AUTOPOST_SCRIPT.as_bytes()),
                false,
            )),
        }
        let policy = sts_http::csp::content_security_policy(&[(
            "script-src",
            Some(&set.sources()),
        )]);
        answer(
            200,
            "text/html",
            &[
                ("cache-control", "no-store"),
                ("content-security-policy", &policy),
            ],
            wire::page(&title, &inner, &error_page::html_attributes(t)),
            true,
        )
    }

    // `refuseFullArtifactStore()`.
    fn store_full(&self, visit: &Visit, to: &To) -> Response {
        tracing::warn!(
            "{}saml2: no artifact could be issued for \"{}\": the realm \
             already holds saml2.maxArtifacts unresolved artifacts, and a \
             full store refuses rather than forget one.",
            tag(codes::STS_SAML_0110),
            to.sp
        );
        self.error(
            visit,
            &Said {
                status: 503,
                code: Some(codes::STS_SAML_0110),
                title: "Busy — SAML 2.0",
                detail: "This service is holding as many unresolved SAML \
                         artifacts as it is configured to \
                         (saml2.maxArtifacts), so it cannot issue another \
                         one until some are resolved or expire. Nothing was \
                         sent to the service provider. Try again shortly."
                    .to_string(),
                sp: &to.sp,
                ..Said::default()
            },
        )
    }
}

/// An answer no cache keeps.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn no_store(mut out: Response) -> Response {
    out.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    out
}
