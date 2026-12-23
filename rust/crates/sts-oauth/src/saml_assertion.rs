// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SAML 2.0 ASSERTION AT THE TOKEN ENDPOINT (RFC 7522,
//! `saml_assertion_grant.js`): as an authorization grant (section 2.1) and
//! as a client's credential (section 2.2, `saml2_bearer`).
//!
//! **ONLY A CERTIFICATE REGISTERED FOR THIS PROFILE VERIFIES ONE.** The one
//! in `ds:KeyInfo` chooses among them and is never itself the proof, a
//! chain to this realm's authority included: the application's RFC 7523 key
//! pair would otherwise sign a SAML assertion.
//!
//! The document's root is the assertion, and the signature checked is the
//! root's own, so what is read here is what was signed.

use std::collections::BTreeMap;

use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::jws_alg::Hash;
use sts_crypto::xmldsig::{verify_xml_signature, VerifyOptions};
use sts_xml::dom::{Document, NodeId, NodeKind};

use crate::assertion_grant::{
    carried, refused, refused_as, scope_of, Asserted, GrantAsk, Party, Profile,
    SAML_GRANT,
};
use crate::client_auth::{
    Accepted, AssertionClaim, AuthRefusal, ClientAuth, Presented, Verdict,
};
use crate::token_endpoint::exchange::{SAML1_TYPE, SAML2_TYPE};

const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// SAML 1.1's, for an assertion exchanged.
const BEARER_11: &str = "urn:oasis:names:tc:SAML:1.0:cm:bearer";
const KNOWN_CONDITIONS: [&str; 3] =
    ["AudienceRestriction", "OneTimeUse", "ProxyRestriction"];
/// SAML 1.1's two (saml-core-1.1 section 2.3.2.1).
const KNOWN_CONDITIONS_11: [&str; 2] =
    ["AudienceRestrictionCondition", "DoNotCacheCondition"];

/// One `<SubjectConfirmation>`.
#[derive(Debug, Default, Clone, PartialEq)]
struct Confirmation {
    method: String,
    has_data: bool,
    recipient: String,
    not_on_or_after: String,
    address: String,
}

/// What an assertion says (`read()`).
#[derive(Debug, Default, Clone, PartialEq)]
struct Read {
    id: String,
    version: String,
    issue_instant: String,
    issuer: String,
    has_subject: bool,
    subject: String,
    subject_unreadable: bool,
    confirmations: Vec<Confirmation>,
    has_conditions: bool,
    not_before: String,
    not_on_or_after: String,
    audiences: Vec<String>,
    unknown_conditions: Vec<String>,
    attributes: BTreeMap<String, Vec<String>>,
    authenticated: bool,
    signed: bool,
    key_info: Option<Vec<u8>>,
}

fn local(doc: &Document, id: NodeId) -> &str {
    doc.element(id).map_or("", |e| e.local.as_str())
}

fn children<'a>(
    doc: &'a Document,
    parent: NodeId,
    name: &'a str,
) -> impl Iterator<Item = NodeId> + 'a {
    doc.child_elements(parent)
        .into_iter()
        .filter(move |id| local(doc, *id) == name)
}

fn child(doc: &Document, parent: NodeId, name: &str) -> Option<NodeId> {
    children(doc, parent, name).next()
}

fn attr(doc: &Document, id: Option<NodeId>, name: &str) -> String {
    id.and_then(|id| doc.element(id))
        .and_then(|e| e.attr(name))
        .unwrap_or_default()
        .to_string()
}

fn text_of(doc: &Document, id: Option<NodeId>) -> String {
    id.map(|id| doc.text(id).trim().to_string())
        .unwrap_or_default()
}

/// The certificates in a register's text: each block's DER and its PEM.
/// An `Err` is a block that is not a certificate.
fn blocks(text: &str) -> Vec<Result<(Vec<u8>, String), ()>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let Some(end) = rest[start..].find(END) else {
            break;
        };
        let pem = &rest[start..start + end + END.len()];
        let body = &pem[BEGIN.len()..pem.len() - END.len()];
        out.push(der_of(body).map(|der| (der, format!("{pem}\n"))).ok_or(()));
        rest = &rest[start + end + END.len()..];
    }
    out
}

fn der_of(base64: &str) -> Option<Vec<u8>> {
    let packed: String =
        base64.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(packed)
        .ok()
        .filter(|der| !der.is_empty())
}

/// A certificate registered for this profile, with what may stand above it.
struct Registered {
    der: Vec<u8>,
    pem: String,
    chain: Vec<String>,
}

/// `certificatesForParty()`: the certificates an application registered or
/// was issued, or a person was, and what could not be read.
fn certificates_of(fields: &Json) -> (Vec<Registered>, Vec<String>) {
    let text = |name: &str| match &fields[name] {
        Json::Array(all) => all
            .iter()
            .map(|one| crate::js::string_of(Some(one)))
            .collect::<Vec<_>>()
            .join("\n"),
        one => crate::js::string_of(Some(one)),
    };
    let mut found = Vec::new();
    let mut problems = Vec::new();
    for (name, above) in [
        ("oauthSamlAssertionSigningCertificate", None),
        (
            "oauthSamlAssertionCertificate",
            Some("oauthSamlAssertionCertificateChain"),
        ),
    ] {
        let held = text(name);
        if held.trim().is_empty() {
            continue;
        }
        let read = blocks(&held);
        if read.is_empty() {
            problems.push(format!("{name}: it holds no PEM certificate block"));
        }
        let pems: Vec<String> =
            read.iter().flatten().map(|(_, pem)| pem.clone()).collect();
        for one in read {
            let Ok((der, pem)) = one else {
                problems.push(format!(
                    "{name}: a certificate in it could not be read"
                ));
                continue;
            };
            let chain = match above {
                Some(above) => pems_of(&text(above)),
                // What was registered beside it may be its issuers.
                None => pems
                    .iter()
                    .filter(|other| **other != pem)
                    .cloned()
                    .collect(),
            };
            found.push(Registered { der, pem, chain });
        }
    }
    (found, problems)
}

fn pems_of(text: &str) -> Vec<String> {
    blocks(text)
        .into_iter()
        .flatten()
        .map(|(_, pem)| pem)
        .collect()
}

fn certificates_of_person(held: &[(String, String)]) -> Vec<Registered> {
    held.iter()
        .filter_map(|(pem, chain)| {
            let (der, pem) = blocks(pem).into_iter().next()?.ok()?;
            Some(Registered {
                der,
                pem,
                chain: pems_of(chain),
            })
        })
        .collect()
}

/// An `xsd:dateTime`, in ms; `Err` for text that is not one, `None` for
/// none. One without an offset is UTC, as SAML 2.0 core section 1.3.3 has
/// it.
fn instant(text: &str) -> Result<Option<i64>, ()> {
    if text.is_empty() {
        return Ok(None);
    }
    chrono::DateTime::parse_from_rfc3339(text)
        .map(|at| at.timestamp_millis())
        .or_else(|_| {
            chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f")
                .map(|at| at.and_utc().timestamp_millis())
        })
        .map(Some)
        .map_err(|_| ())
}

fn iso(ms: i64) -> String {
    crate::js::iso_instant(ms)
}

/// Whose assertion it is asked as.
enum As<'a> {
    Grant,
    Client(&'a str),
}

impl ClientAuth {
    /// RFC 7522 section 2.1: `samlAssertionGrant.verify()` for a grant.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify_saml_grant(
        &self,
        ask: &GrantAsk,
    ) -> Result<Asserted, AuthRefusal> {
        if ask.exchange.is_none() && self.is_off("oauth2.saml2BearerGrant") {
            return Err(refused_as(
                "unsupported_grant_type",
                codes::STS_OAUTH_0056,
                "This authorization server does not perform the SAML 2.0 \
                 bearer grant (RFC 7522 section 2.1). oauth2.saml2BearerGrant \
                 is off.",
            ));
        }
        self.verify_saml(ask, &As::Grant).await
    }

    /// RFC 7522 section 2.2: `saml2_bearer`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn verify_saml_client(
        &self,
        ask: &Presented,
        registered: &Json,
    ) -> Verdict {
        let fields = json!({
            "oauthSamlAssertionSigningCertificate":
                registered["saml_signing_certificate"],
            "oauthSamlAssertionCertificate":
                registered["saml_assertion_certificate"],
            "oauthSamlAssertionCertificateChain":
                registered["saml_assertion_certificate_chain"],
        });
        let asked = GrantAsk {
            assertion: ask.assertion.clone(),
            audiences: ask.audiences.clone(),
            client_id: ask.client_id.clone(),
            registered: fields,
            ..GrantAsk::default()
        };
        let held = self
            .verify_saml(&asked, &As::Client(&ask.client_id))
            .await
            .map_err(|refusal| AuthRefusal {
                error: String::new(),
                status: 0,
                ..refusal
            })?;
        Ok(Accepted {
            method: ask.method.clone(),
            alg: held.alg,
            jti: held.identifier,
            ..Accepted::default()
        })
    }

    async fn verify_saml(
        &self,
        ask: &GrantAsk,
        role: &As<'_>,
    ) -> Result<Asserted, AuthRefusal> {
        let (xml, encryption) = self.opened_assertion(ask, role).await?;
        let read = self.read_assertion(&xml).await?;
        if let Some(exchange) = &ask.exchange {
            if read.version != exchange.version {
                return Err(refused(
                    codes::STS_OAUTH_0797,
                    format!(
                        "this assertion says it is SAML {} and the token \
                         exchange declared {} (RFC 8693 section 3: the type \
                         says what the token IS).",
                        if read.version.is_empty() {
                            "of no version"
                        } else {
                            &read.version
                        },
                        if exchange.version == "1.1" {
                            SAML1_TYPE
                        } else {
                            SAML2_TYPE
                        }
                    ),
                ));
            }
        } else if !read.version.is_empty() && read.version != "2.0" {
            return Err(refused(
                codes::STS_OAUTH_0060,
                format!(
                    "this assertion says Version=\"{}\". RFC 7522 is the SAML \
                     2.0 profile of RFC 7521 and this authorization server \
                     reads Version=\"2.0\" here. A SAML 1.1 assertion has no \
                     profile of RFC 7521 at all.",
                    read.version
                ),
            ));
        }
        if read.issuer.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0061,
                "RFC 7522 section 3 item 1: an assertion must carry an \
                 <Issuer> naming the entity that issued it.",
            ));
        }
        let (party, certificates) = self.certificates_for(ask, role, &read)?;
        let who = match role {
            As::Client(client) => *client,
            As::Grant => &read.issuer,
        };
        let alg = self
            .verified_by(&xml, &read, certificates, who, &encryption)
            .await?;
        let (audience, relying_party) = self.addressed_here(ask, &read)?;
        self.about_whom(&read, party.as_ref(), role)?;
        let expires = self.window(&read, ask)?;
        let format = if read.version == "1.1" {
            "saml11"
        } else {
            "saml"
        };
        if read.id.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0081,
                "this assertion carries no ID attribute. SAML 2.0 core \
                 section 2.3.3 makes it REQUIRED, and an assertion with no ID \
                 cannot be remembered, so accepting one means accepting a \
                 bearer credential this service has no way to spend.",
            ));
        }
        self.spend_grant(
            &AssertionClaim {
                format,
                used_as: match role {
                    As::Grant => ask.used_as(),
                    As::Client(_) => "client-authentication",
                },
                issuer: read.issuer.clone(),
                identifier: read.id.clone(),
                client_id: ask.client_id.clone(),
                subject: read.subject.clone(),
                expires_at: expires + self.skew() * 1000,
            },
            codes::STS_OAUTH_0082,
            codes::STS_OAUTH_0083,
        )
        .await?;
        let asserted_scope = read
            .attributes
            .get("scope")
            .map(|values| values.join(" "))
            .unwrap_or_default();
        let (application, person, declared) = match &party {
            Some(Party::Application {
                identifier,
                declared,
                ..
            }) => (identifier.clone(), String::new(), *declared),
            Some(Party::Person { person, declared }) => {
                (String::new(), person.username.clone(), *declared)
            }
            None => (String::new(), String::new(), false),
        };
        Ok(Asserted {
            scope: scope_of(&read.issuer, &asserted_scope, &ask.scope),
            claims: carried(claims_of(&read.attributes), !person.is_empty()),
            issuer: read.issuer,
            subject: read.subject,
            application,
            person,
            declared,
            alg,
            identifier: read.id,
            encryption,
            by_chain: false,
            directly_authenticated: read.authenticated,
            format,
            audience,
            relying_party,
            said: Json::Null,
        })
    }

    /// `decode()` and `decryptIfNeeded()`: the assertion's XML, and what it
    /// was encrypted with.
    async fn opened_assertion(
        &self,
        ask: &GrantAsk,
        role: &As<'_>,
    ) -> Result<(String, String), AuthRefusal> {
        let sent = ask.assertion.trim();
        let bytes = crate::js::node_base64url(sent);
        let xml = String::from_utf8_lossy(&bytes).to_string();
        if sent.is_empty() || !xml.contains('<') {
            return Err(refused_as(
                match role {
                    As::Client(_) => "invalid_client",
                    As::Grant => "invalid_request",
                },
                codes::STS_OAUTH_0057,
                format!(
                    "grant_type=\"{SAML_GRANT}\" takes a base64url SAML 2.0 \
                     Assertion (RFC 7522 section 2.1): {}",
                    if sent.is_empty() {
                        "no assertion was presented."
                    } else {
                        "the `assertion` parameter decoded to something that \
                         is not XML. RFC 7522 section 2.1 says the SAML \
                         Assertion is carried base64url-encoded; XML sent \
                         as-is arrives here as nonsense because base64 will \
                         decode almost anything."
                    }
                ),
            ));
        }
        let unreadable = |why: String| refused(codes::STS_OAUTH_0058, why);
        let root = root_name(&xml).map_err(unreadable)?;
        if root != "EncryptedAssertion" {
            return Ok((xml, String::new()));
        }
        let opened = self.keys.open_xml(&xml).await.map_err(|why| {
            unreadable(format!(
                "this assertion arrived as a <saml:EncryptedAssertion> (RFC \
                 7522 section 3 item 10) and could not be decrypted: {why}. \
                 It must be encrypted to the certificate this authorization \
                 server publishes."
            ))
        })?;
        Ok((opened.xml, opened.algorithm))
    }

    /// `read()`, with an `<EncryptedID>` opened.
    async fn read_assertion(&self, xml: &str) -> Result<Read, AuthRefusal> {
        let (mut read, encrypted_id) =
            read(xml).map_err(|why| refused(codes::STS_OAUTH_0059, why))?;
        let Some(element) = encrypted_id else {
            return Ok(read);
        };
        match self.keys.open_xml(&element).await {
            Ok(opened) => {
                read.subject = Document::parse(&opened.xml)
                    .map(|doc| text_of(&doc, doc.document_element()))
                    .unwrap_or_default();
            }
            Err(why) => tracing::warn!(
                "saml_assertion_grant: an assertion carried an <EncryptedID> \
                 that would not decrypt ({why}). The subject is read as \
                 absent."
            ),
        }
        read.subject_unreadable = read.subject.is_empty();
        Ok(read)
    }

    fn certificates_for(
        &self,
        ask: &GrantAsk,
        role: &As<'_>,
        read: &Read,
    ) -> Result<(Option<Party>, Vec<Registered>), AuthRefusal> {
        let iss = &read.issuer;
        let party = match role {
            As::Client(_) => None,
            As::Grant => self.issuers.issuer(Profile::Saml, iss)?,
        };
        let (certificates, problems) = match (&party, role) {
            (Some(Party::Application { fields, .. }), _) => {
                certificates_of(fields)
            }
            (Some(Party::Person { person, .. }), _) => {
                (certificates_of_person(&person.certificates), Vec::new())
            }
            (None, As::Client(_)) => certificates_of(&ask.registered),
            (None, As::Grant) => (Vec::new(), Vec::new()),
        };
        if party.is_none()
            && matches!(role, As::Grant)
            && !self.is_off("oauth2.saml2BearerRequireRegisteredIssuer")
        {
            tracing::warn!(
                "saml_assertion_grant: a SAML 2.0 bearer grant was presented \
                 for Issuer=\"{iss}\", which nothing in this realm has \
                 declared. Refused."
            );
            return Err(refused(
                codes::STS_OAUTH_0062,
                format!(
                    "no application in this realm is registered to issue SAML \
                     2.0 assertions as \"{iss}\", and nobody holding an RFC \
                     7522 key pair of their own answers to that name. This \
                     grant cannot be permissive: an assertion IS the whole \
                     authorization — there is no browser, no password and no \
                     consent step in it — so accepting one from anybody \
                     would mean anybody who can reach this port getting an \
                     access token as anybody. Declare the issuer \
                     on an application entry as `oauthSamlAssertionIssuer`, \
                     and give it a certificate on \
                     `oauthSamlAssertionSigningCertificate` or a key pair \
                     issued for RFC 7522 from /admin/pki. \
                     `oauth2.saml2BearerRequireRegisteredIssuer` turns this \
                     refusal off, and reading what it says before doing so \
                     is the point of it having a description."
                ),
            ));
        }
        if !certificates.is_empty() {
            return Ok((party, certificates));
        }
        if !problems.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0063,
                format!("{}.", problems.join("; ")),
            ));
        }
        Err(refused(
            codes::STS_OAUTH_0064,
            format!(
                "there is no certificate registered against \"{}\" to verify \
                 this SAML assertion with. Put one on the application entry \
                 as `oauthSamlAssertionSigningCertificate`, or issue it an \
                 RFC 7522 signing key pair from /admin/pki. **The RFC 7523 \
                 key pair is not read here**: the two profiles hold separate \
                 key pairs on purpose, so an application with only a JWT one \
                 has nothing registered for this.",
                match role {
                    As::Client(client) => client,
                    As::Grant => iss.as_str(),
                }
            ),
        ))
    }

    /// The signature, by a certificate registered for this profile whose
    /// chain and revocation hold; the signature's algorithm.
    async fn verified_by(
        &self,
        xml: &str,
        read: &Read,
        mut certificates: Vec<Registered>,
        who: &str,
        encryption: &str,
    ) -> Result<String, AuthRefusal> {
        if !read.signed {
            return Err(refused(
                codes::STS_OAUTH_0065,
                format!(
                    "RFC 7522 section 3 item 9: the assertion MUST be \
                     digitally signed or have a MAC applied by the issuer, \
                     and this one carries no <ds:Signature> of its own.{}",
                    if encryption.is_empty() {
                        ""
                    } else {
                        " It WAS encrypted, and encryption does not stand in \
                         for a signature: an encrypted document says nothing \
                         about who wrote it."
                    }
                ),
            ));
        }
        if let Some(named) = &read.key_info {
            let thumb = |der: &[u8]| Hash::Sha256.digest(der);
            let wanted = thumb(named);
            certificates.retain(|one| thumb(&one.der) == wanted);
            if certificates.is_empty() {
                return Err(refused(
                    codes::STS_OAUTH_0066,
                    format!(
                        "this assertion carries a certificate in its \
                         <ds:KeyInfo> that is not registered against \
                         \"{who}\" for RFC 7522. A certificate that arrives \
                         WITH a signature proves nothing on its own, and this \
                         profile does not accept one merely because it chains \
                         to this realm's certificate authority. Register it \
                         on `oauthSamlAssertionSigningCertificate`."
                    ),
                ));
            }
        }
        let mut why = String::new();
        for one in &certificates {
            let verdict = verify_xml_signature(
                xml,
                &VerifyOptions {
                    element: "Assertion",
                    cert_pem: Some(&one.pem),
                    public_key_pem: None,
                    nested: false,
                    rfc_rsa_floor: false,
                    policy: self.keys.xml_policy(),
                },
            );
            if !verdict.ok {
                why = verdict.why;
                continue;
            }
            self.keys
                .registered_certificate(&one.pem, &one.chain, who)
                .await
                .map_err(|refusal| {
                    refused(refusal.code, refusal.description)
                })?;
            return Ok(verdict.signature_method);
        }
        Err(refused(
            codes::STS_OAUTH_0067,
            format!(
                "the signature on this assertion did not verify against {} \
                 registered against \"{who}\" for RFC 7522: {why}.",
                if certificates.len() == 1 {
                    "the certificate".to_string()
                } else {
                    format!("any of the {} certificates", certificates.len())
                }
            ),
        ))
    }

    /// The `<Conditions>`: understood, in their time, and naming this
    /// server, or what an exchange takes.
    fn addressed_here(
        &self,
        ask: &GrantAsk,
        read: &Read,
    ) -> Result<(String, String), AuthRefusal> {
        if !read.unknown_conditions.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0068,
                format!(
                    "this assertion carries a <Condition> this authorization \
                     server does not understand ({}). SAML 2.0 core section \
                     2.5.1 makes an assertion Invalid when a condition cannot \
                     be evaluated.",
                    read.unknown_conditions.join(", ")
                ),
            ));
        }
        let now = self.now_s() * 1000;
        let skew = self.skew() * 1000;
        let from = self.instant("<Conditions> NotBefore", &read.not_before)?;
        if let Some(from) = from.filter(|from| now + skew < *from) {
            return Err(refused(
                codes::STS_OAUTH_0070,
                format!(
                    "this assertion is not valid until {} and it is now {}. \
                     This authorization server allows {} seconds of clock \
                     difference (oauth2.clientAssertionSkewS).",
                    iso(from),
                    iso(now),
                    self.skew()
                ),
            ));
        }
        let until =
            self.instant("<Conditions> NotOnOrAfter", &read.not_on_or_after)?;
        if let Some(until) = until.filter(|until| now - skew >= *until) {
            return Err(refused(
                codes::STS_OAUTH_0071,
                format!(
                    "this assertion expired at {} (its <Conditions> \
                     NotOnOrAfter). RFC 7522 section 3 item 6: the \
                     authorization server MUST reject the entire assertion \
                     once that instant has passed.",
                    iso(until)
                ),
            ));
        }
        let ours = ask.audiences.join(" or ");
        if read.audiences.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0072,
                format!(
                    "RFC 7522 section 3 item 2: an assertion must carry a \
                     <Conditions> with an <AudienceRestriction> naming this \
                     authorization server. This one names {}. Acceptable \
                     values here are {ours}.",
                    if read.has_conditions {
                        "no audience at all"
                    } else {
                        "no <Conditions> at all"
                    }
                ),
            ));
        }
        let taken = self.audience_for(ask, &read.audiences)?;
        if taken.0.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0073,
                format!(
                    "RFC 7522 section 3 item 2: this assertion is addressed \
                     to {} and this authorization server is {ours}. The \
                     comparison is Simple String Comparison (RFC 3986 section \
                     6.2.1), so a trailing slash or a different host spelling \
                     is a different audience.",
                    read.audiences.join(", ")
                ),
            ));
        }
        Ok(taken)
    }

    /// The `<Subject>`: there, a person's own where a person signed, and
    /// the client's where a client authenticates.
    fn about_whom(
        &self,
        read: &Read,
        party: Option<&Party>,
        role: &As<'_>,
    ) -> Result<(), AuthRefusal> {
        let (iss, subject) = (&read.issuer, &read.subject);
        if subject.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0074,
                format!(
                    "RFC 7522 section 3 item 3: an assertion must contain a \
                     <Subject> identifying the principal{}.",
                    if read.subject_unreadable {
                        ". Its <EncryptedID> would not decrypt with this \
                         authorization server's key"
                    } else if read.has_subject {
                        ". This one has a <Subject> with no <NameID> in it"
                    } else {
                        ""
                    }
                ),
            ));
        }
        if let Some(Party::Person { person, .. }) = party {
            if !self.issuers.is_self(person, subject) {
                return Err(refused(
                    codes::STS_OAUTH_0242,
                    format!(
                        "\"{iss}\" is a PERSON in this realm, and a person's \
                         assertion may only be about themselves — this one \
                         names \"{subject}\" as its <Subject>. A party that \
                         may assert about other people is an APPLICATION with \
                         the issuer declared on it as \
                         `oauthSamlAssertionIssuer`."
                    ),
                ));
            }
        }
        match role {
            As::Client(client) if subject != client => Err(refused(
                codes::STS_OAUTH_0075,
                format!(
                    "RFC 7522 section 3 item 3B: for client authentication \
                     the <Subject> MUST be the client_id of the OAuth client. \
                     This assertion names \"{subject}\" and the request is \
                     for \"{client}\"."
                ),
            )),
            _ => Ok(()),
        }
    }

    /// A usable bearer `<SubjectConfirmation>`, and the instant the
    /// assertion is good until, in ms.
    fn window(&self, read: &Read, ask: &GrantAsk) -> Result<i64, AuthRefusal> {
        let ours = &ask.audiences;
        let mut recipients = ours.clone();
        if ask.exchange.as_ref().is_some_and(|one| one.forwarding) {
            recipients.extend(self.issuers.consumer_services(&ask.client_id));
        }
        let method = if read.version == "1.1" {
            BEARER_11
        } else {
            BEARER
        };
        let now = self.now_s() * 1000;
        let skew = self.skew() * 1000;
        let bearer: Vec<&Confirmation> = read
            .confirmations
            .iter()
            .filter(|one| one.method == method)
            .collect();
        if bearer.is_empty() {
            let named: Vec<String> = read
                .confirmations
                .iter()
                .map(|one| format!("\"{}\"", one.method))
                .collect();
            return Err(refused(
                codes::STS_OAUTH_0076,
                format!(
                    "RFC 7522 section 3 item 5: the <Subject> must contain at \
                     least one <SubjectConfirmation> whose Method is \
                     \"{method}\". This assertion carries {}.",
                    if named.is_empty() {
                        "none".to_string()
                    } else {
                        named.join(", ")
                    }
                ),
            ));
        }
        let mut usable: Option<(&Confirmation, Option<i64>)> = None;
        let mut discarded = Vec::new();
        for one in &bearer {
            let until = self.instant(
                "<SubjectConfirmationData> NotOnOrAfter",
                &one.not_on_or_after,
            )?;
            if until.is_some_and(|until| now - skew >= until) {
                discarded
                    .push(format!("it expired at {}", one.not_on_or_after));
            } else if one.has_data && one.recipient.is_empty() {
                discarded.push("no Recipient".to_string());
            } else if one.has_data && !recipients.contains(&one.recipient) {
                discarded.push(format!(
                    "Recipient \"{}\" is not this token endpoint",
                    one.recipient
                ));
            } else if usable.is_none() {
                usable = Some((one, until));
            }
        }
        let Some((used, confirmed_until)) = usable else {
            return Err(refused(
                codes::STS_OAUTH_0077,
                format!(
                    "RFC 7522 section 3 items 5 and 6: this assertion carries \
                     {} bearer <SubjectConfirmation>(s) and none of them can \
                     be used — {}. A Recipient must be the token endpoint \
                     this assertion was delivered to, which is {}.",
                    bearer.len(),
                    discarded.join("; "),
                    ours.join(" or ")
                ),
            ));
        };
        if !used.address.is_empty() {
            tracing::warn!(
                "saml_assertion_grant: the assertion from \"{}\" carries a \
                 <SubjectConfirmationData> Address, which is not enforced \
                 (RFC 7522 section 3 item 5).",
                read.issuer
            );
        }
        let until = self
            .instant("<Conditions> NotOnOrAfter", &read.not_on_or_after)?
            .or(confirmed_until);
        let Some(until) = until else {
            return Err(refused(
                codes::STS_OAUTH_0078,
                "RFC 7522 section 3 item 4: an assertion must have an expiry \
                 that limits the time window during which it can be used — \
                 either a NotOnOrAfter on its <Conditions> or one on a \
                 <SubjectConfirmationData>. This one has neither, which makes \
                 it a credential anybody who captures it can use for ever.",
            ));
        };
        let issued = self.instant("IssueInstant", &read.issue_instant)?;
        if let Some(issued) = issued.filter(|issued| *issued > now + skew) {
            return Err(refused(
                codes::STS_OAUTH_0079,
                format!(
                    "this assertion says it was issued at {}, which is in the \
                     future. One of the two clocks involved is wrong, and \
                     this service allows {} seconds of difference \
                     (oauth2.clientAssertionSkewS).",
                    iso(issued),
                    self.skew()
                ),
            ));
        }
        let cap = self.seconds("oauth2.saml2BearerMaxLifetimeS");
        let lifetime = until - issued.unwrap_or(now);
        if cap > 0 && lifetime > cap * 1000 {
            return Err(refused(
                codes::STS_OAUTH_0080,
                format!(
                    "this assertion is valid for {} seconds and this \
                     authorization server accepts at most {cap} \
                     (oauth2.saml2BearerMaxLifetimeS).",
                    (lifetime + 500) / 1000
                ),
            ));
        }
        Ok(until)
    }

    fn instant(
        &self,
        what: &str,
        text: &str,
    ) -> Result<Option<i64>, AuthRefusal> {
        instant(text).map_err(|()| {
            refused(
                codes::STS_OAUTH_0069,
                format!(
                    "this assertion's {what} is \"{text}\", which is not an \
                     xsd:dateTime."
                ),
            )
        })
    }
}

/// `extraClaimsFrom()`: one value as itself, several as a list, and the
/// scope, which was read, not at all.
fn claims_of(attributes: &BTreeMap<String, Vec<String>>) -> Map<String, Json> {
    attributes
        .iter()
        .map(|(name, values)| {
            let value = match values.as_slice() {
                [one] => json!(one),
                all => json!(all),
            };
            (name.clone(), value)
        })
        .collect()
}

/// The `<Subject>` of a client assertion as it was sent (item 3B: it is the
/// client_id), read UNVERIFIED and for one purpose: to choose the registered
/// client it is then checked against, whose certificate has to verify it. An
/// encrypted one names nobody here, as in Node's `clientFrom()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn unverified_subject(assertion: &str) -> String {
    let bytes = crate::js::node_base64url(assertion.trim());
    match read(&String::from_utf8_lossy(&bytes)) {
        Ok((read, _)) => read.subject,
        Err(why) => {
            tracing::debug!(
                "The SAML client_assertion could not be read for its \
                 subject: {why}"
            );
            String::new()
        }
    }
}

fn root_name(xml: &str) -> Result<String, String> {
    let doc = Document::parse(xml)
        .map_err(|e| format!("the assertion is not well-formed XML: {e}"))?;
    doc.document_element()
        .map(|id| local(&doc, id).to_string())
        .ok_or_else(|| {
            "the assertion decoded to XML with no root element.".to_string()
        })
}

/// `read()`: what the assertion says, and its `<EncryptedID>` as it stood,
/// where it names nobody in the clear.
fn read(xml: &str) -> Result<(Read, Option<String>), String> {
    let doc = Document::parse(xml)
        .map_err(|e| format!("the assertion is not well-formed XML: {e}"))?;
    let root = doc
        .document_element()
        .filter(|id| local(&doc, *id) == "Assertion")
        .ok_or_else(|| {
            let name = doc
                .document_element()
                .map_or("nothing", |id| local(&doc, id));
            format!(
                "RFC 7522 section 2.1: the `assertion` parameter carries a \
                 single SAML 2.0 <Assertion>. This document's root element is \
                 <{name}>{}.",
                if name == "Response" {
                    " — a <Response> is the browser profile's envelope and \
                     this profile takes the assertion out of it"
                } else {
                    ""
                }
            )
        })?;
    let whole = Some(root);
    if !attr(&doc, whole, "MajorVersion").is_empty() {
        return Ok((read_saml11(&doc, root), None));
    }
    let subject = child(&doc, root, "Subject");
    let name_id = subject.and_then(|s| child(&doc, s, "NameID"));
    let encrypted_id = subject
        .filter(|_| name_id.is_none())
        .and_then(|s| child(&doc, s, "EncryptedID"))
        .map(|id| standing_alone(&doc, id));
    let conditions = child(&doc, root, "Conditions");
    let mut out = Read {
        id: attr(&doc, whole, "ID").trim().to_string(),
        version: attr(&doc, whole, "Version"),
        issue_instant: attr(&doc, whole, "IssueInstant"),
        issuer: text_of(&doc, child(&doc, root, "Issuer")),
        has_subject: subject.is_some(),
        subject: text_of(&doc, name_id),
        has_conditions: conditions.is_some(),
        not_before: attr(&doc, conditions, "NotBefore"),
        not_on_or_after: attr(&doc, conditions, "NotOnOrAfter"),
        authenticated: child(&doc, root, "AuthnStatement").is_some(),
        ..Read::default()
    };
    if let Some(subject) = subject {
        out.confirmations = children(&doc, subject, "SubjectConfirmation")
            .map(|one| {
                let data = child(&doc, one, "SubjectConfirmationData");
                Confirmation {
                    method: attr(&doc, Some(one), "Method"),
                    has_data: data.is_some(),
                    recipient: attr(&doc, data, "Recipient"),
                    not_on_or_after: attr(&doc, data, "NotOnOrAfter"),
                    address: attr(&doc, data, "Address"),
                }
            })
            .collect();
    }
    for one in conditions
        .map(|c| doc.child_elements(c))
        .unwrap_or_default()
    {
        let name = local(&doc, one);
        if name == "AudienceRestriction" {
            out.audiences.extend(
                children(&doc, one, "Audience")
                    .map(|id| text_of(&doc, Some(id)))
                    .filter(|text| !text.is_empty()),
            );
        } else if !KNOWN_CONDITIONS.contains(&name) {
            out.unknown_conditions.push(name.to_string());
        }
    }
    for statement in children(&doc, root, "AttributeStatement") {
        for one in children(&doc, statement, "Attribute") {
            let name = attr(&doc, Some(one), "Name");
            if name.is_empty() {
                continue;
            }
            let mut values: Vec<String> = children(&doc, one, "AttributeValue")
                .map(|id| text_of(&doc, Some(id)))
                .collect();
            if values.is_empty() {
                values.push(String::new());
            }
            out.attributes.entry(name).or_default().extend(values);
        }
    }
    read_signature(&doc, root, &mut out);
    Ok((out, encrypted_id))
}

/// Whether it is signed, and the certificate its signature names.
fn read_signature(doc: &Document, root: NodeId, out: &mut Read) {
    let Some(signature) = child(doc, root, "Signature") else {
        return;
    };
    out.signed = true;
    let named = child(doc, signature, "KeyInfo")
        .and_then(|id| child(doc, id, "X509Data"))
        .and_then(|id| child(doc, id, "X509Certificate"))
        .map(|id| text_of(doc, Some(id)))
        .filter(|text| !text.is_empty());
    // One that cannot be read names no registered certificate.
    out.key_info = named.map(|text| der_of(&text).unwrap_or_default());
}

/// `readSaml11()`: a SAML 1.1 assertion in the same shape. Its identifier,
/// issuer and instant are attributes of the root, and its subject is in each
/// statement; a confirmation has no Recipient and no end of its own.
fn read_saml11(doc: &Document, root: NodeId) -> Read {
    let whole = Some(root);
    let conditions = child(doc, root, "Conditions");
    let subjects: Vec<NodeId> = doc
        .child_elements(root)
        .into_iter()
        .filter(|id| local(doc, *id).ends_with("Statement"))
        .filter_map(|id| child(doc, id, "Subject"))
        .collect();
    // The same in every statement, or nobody: two statements naming two
    // people are a document saying two things.
    let names: Vec<String> = subjects
        .iter()
        .map(|id| text_of(doc, child(doc, *id, "NameIdentifier")))
        .collect();
    let subject = match names.split_first() {
        Some((first, rest)) if rest.iter().all(|one| one == first) => {
            first.clone()
        }
        _ => String::new(),
    };
    let mut out = Read {
        id: attr(doc, whole, "AssertionID").trim().to_string(),
        version: format!(
            "{}.{}",
            attr(doc, whole, "MajorVersion"),
            attr(doc, whole, "MinorVersion")
        ),
        issue_instant: attr(doc, whole, "IssueInstant"),
        issuer: attr(doc, whole, "Issuer"),
        has_subject: !subjects.is_empty(),
        subject,
        has_conditions: conditions.is_some(),
        not_before: attr(doc, conditions, "NotBefore"),
        not_on_or_after: attr(doc, conditions, "NotOnOrAfter"),
        authenticated: child(doc, root, "AuthenticationStatement").is_some(),
        ..Read::default()
    };
    for one in subjects {
        for confirmation in children(doc, one, "SubjectConfirmation") {
            out.confirmations.extend(
                children(doc, confirmation, "ConfirmationMethod").map(|id| {
                    Confirmation {
                        method: text_of(doc, Some(id)),
                        ..Confirmation::default()
                    }
                }),
            );
        }
    }
    let held = conditions.map(|c| doc.child_elements(c));
    for one in held.unwrap_or_default() {
        let name = local(doc, one);
        if name == "AudienceRestrictionCondition" {
            out.audiences.extend(
                children(doc, one, "Audience")
                    .map(|id| text_of(doc, Some(id)))
                    .filter(|text| !text.is_empty()),
            );
        } else if !KNOWN_CONDITIONS_11.contains(&name) {
            out.unknown_conditions.push(name.to_string());
        }
    }
    read_signature(doc, root, &mut out);
    out
}

/// An element as a document of its own: with the namespaces it stood in.
fn standing_alone(doc: &Document, id: NodeId) -> String {
    let mut copy = doc.clone();
    for (prefix, uri) in doc.in_scope(id) {
        let name = if prefix.is_empty() {
            "xmlns".to_string()
        } else {
            format!("xmlns:{prefix}")
        };
        if matches!(copy.kind(id), NodeKind::Element(_)) {
            copy.set_attr(id, &name, &uri);
        }
    }
    copy.serialize_node(id)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const HEAD: &str = "<saml:Assertion \
        xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a\" \
        Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">";

    #[test]
    fn an_assertion_is_read() {
        let xml = format!(
            "{HEAD}<saml:Issuer>https://a.example.test</saml:Issuer>\
             <saml:Subject><saml:NameID>onceone</saml:NameID>\
             <saml:SubjectConfirmation Method=\"{BEARER}\">\
             <saml:SubjectConfirmationData Recipient=\"r\" \
             NotOnOrAfter=\"2026-01-01T00:05:00Z\"/>\
             </saml:SubjectConfirmation></saml:Subject><saml:Conditions>\
             <saml:AudienceRestriction><saml:Audience>us</saml:Audience>\
             </saml:AudienceRestriction><saml:Odd/></saml:Conditions>\
             <saml:AttributeStatement><saml:Attribute Name=\"department\">\
             <saml:AttributeValue>seven</saml:AttributeValue>\
             </saml:Attribute></saml:AttributeStatement></saml:Assertion>"
        );
        let (read, encrypted) = read(&xml).unwrap();
        assert_eq!(encrypted, None);
        assert_eq!(read.issuer, "https://a.example.test");
        assert_eq!(read.subject, "onceone");
        assert_eq!(read.audiences, ["us"]);
        assert_eq!(read.unknown_conditions, ["Odd"]);
        assert_eq!(read.confirmations[0].recipient, "r");
        assert!(!read.signed);
        assert_eq!(claims_of(&read.attributes)["department"], "seven");
    }

    #[test]
    fn a_saml_1_1_assertion_is_read_into_the_same_shape() {
        let of = |second: &str| {
            let subject = |name: &str| {
                format!(
                    "<s:Subject><s:NameIdentifier>{name}</s:NameIdentifier>\
                     <s:SubjectConfirmation><s:ConfirmationMethod>{BEARER_11}\
                     </s:ConfirmationMethod></s:SubjectConfirmation>\
                     </s:Subject>"
                )
            };
            format!(
                "<s:Assertion xmlns:s=\"urn:oasis:names:tc:SAML:1.0:assertion\" \
                 MajorVersion=\"1\" MinorVersion=\"1\" AssertionID=\"_a\" \
                 Issuer=\"an-issuer\" IssueInstant=\"2026-01-01T00:00:00Z\">\
                 <s:Conditions NotOnOrAfter=\"2026-01-01T00:05:00Z\">\
                 <s:AudienceRestrictionCondition><s:Audience>here\
                 </s:Audience></s:AudienceRestrictionCondition>\
                 <s:DoNotCacheCondition/></s:Conditions>\
                 <s:AuthenticationStatement>{}</s:AuthenticationStatement>\
                 <s:AttributeStatement>{}</s:AttributeStatement>\
                 </s:Assertion>",
                subject("alicew"),
                subject(second)
            )
        };
        let (one, encrypted) = read(&of("alicew")).unwrap();
        assert!(encrypted.is_none() && !one.signed && one.authenticated);
        assert_eq!((&*one.id, &*one.version), ("_a", "1.1"));
        assert_eq!((&*one.issuer, &*one.subject), ("an-issuer", "alicew"));
        assert_eq!(one.audiences, ["here"]);
        assert!(one.unknown_conditions.is_empty());
        assert_eq!(one.confirmations[0].method, BEARER_11);
        // Two people are nobody.
        let (two, _) = read(&of("bobw")).unwrap();
        assert!(two.has_subject && two.subject.is_empty());
    }

    #[test]
    fn a_client_assertion_names_its_client() {
        let xml = "<Assertion Version=\"2.0\"><Subject><NameID>an-app\
                   </NameID></Subject></Assertion>";
        let sent = sts_crypto::b64::encode(xml.as_bytes());
        assert_eq!(unverified_subject(&sent), "an-app");
        assert_eq!(unverified_subject("not one"), "");
    }

    #[test]
    fn an_envelope_is_not_an_assertion() {
        assert!(read("<Response/>").unwrap_err().contains("<Response>"));
        let old = "<Assertion MajorVersion=\"1\" MinorVersion=\"1\"/>";
        assert_eq!(read(old).unwrap().0.version, "1.1");
    }

    #[test]
    fn an_instant_that_is_not_one_is_told_from_none() {
        assert_eq!(instant(""), Ok(None));
        assert_eq!(instant("1970-01-01T00:00:01Z"), Ok(Some(1000)));
        assert_eq!(instant("1970-01-01T00:00:01.5"), Ok(Some(1500)));
        assert_eq!(instant("soon"), Err(()));
    }
}
