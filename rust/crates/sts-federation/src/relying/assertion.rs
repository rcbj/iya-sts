// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PARTNER'S SAML ASSERTION, in a SAML response
//! (`consumeSamlResponse()`) or in WS-Federation's `wresult`
//! (`consumeWsFedResponse()`): found, decrypted, verified, and read.
//!
//! **What is read is what was signed.** The assertion is one element, and
//! everything that is said of the person comes from below it. What a
//! `<Response>` says counts where the Response is signed.

use std::fmt::Write as _;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::xmldsig::{self, VerifyOptions, XmlPolicy, XmlVerdict};
use sts_xml::dom::{Document, Element, NodeId};

use super::encryption::{decrypt_xml, Legacy};
use super::flow::Flow;
use super::id_token::{stale, too_long_ago};
use super::oauth;
use super::sign_in::{federated_amr, SignIn, Signer};
use super::{Refused, Row};
use crate::record::Record;
use crate::rules::{self, Facts};
use crate::secrets::{pem_of, Vault};

const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// SAML 2.0's assertion namespace.
const SAML2: &str = "urn:oasis:names:tc:SAML:2.0:assertion";

/// What an answer is held to.
pub struct Held<'a> {
    pub facts: &'a dyn Facts,
    pub vault: &'a dyn Vault,
    pub record: &'a Record,
    /// Where the partner was told to send it, and what it calls us.
    pub acs: String,
    pub entity_id: String,
    pub policy: XmlPolicy,
    pub legacy: Legacy,
    /// The clock, and how far two may differ, in milliseconds.
    pub now_ms: i64,
    pub skew_ms: i64,
    /// `federation.maxPartnerAuthAgeS`.
    pub max_auth_age: i64,
}

/// An assertion that verified, before the request it answers is looked for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Verified {
    /// `2.0` or `1.1`.
    pub version: &'static str,
    /// Its ID, which is good for one sign-in.
    pub id: String,
    /// When it ends, in milliseconds.
    pub until: i64,
    /// Every request it says it answers.
    pub answers: Vec<String>,
    pub result: SignIn,
}

type Step<T> = Result<T, Box<Refused>>;

fn no<T>(
    status: u16,
    code: ErrorCode,
    what: &str,
    why: impl Into<String>,
) -> Step<T> {
    Err(Refused::new(status, code, what, why.into()))
}

fn attr<'d>(doc: &'d Document, at: NodeId, name: &str) -> &'d str {
    doc.element(at).and_then(|e| e.attr(name)).unwrap_or("")
}

/// The elements below one with this name. What an assertion quotes of
/// another (`<Advice>`) is not of it.
fn below(doc: &Document, at: NodeId, wanted: &str) -> Vec<NodeId> {
    let (mut out, mut left) = (Vec::new(), vec![at]);
    while let Some(one) = left.pop() {
        let Some(e) = doc.element(one) else {
            continue;
        };
        if one != at && matches!(e.local.as_str(), "Advice" | "Assertion") {
            continue;
        }
        if one != at && e.local == wanted {
            out.push(one);
        }
        left.extend(doc.children(one).iter().rev());
    }
    out
}

fn first(doc: &Document, at: NodeId, wanted: &str) -> Option<NodeId> {
    below(doc, at, wanted).into_iter().next()
}

fn text(doc: &Document, at: NodeId) -> String {
    doc.text(at).trim().to_string()
}

/// An `xs:dateTime` in milliseconds. One without a zone is in UTC, which is
/// what SAML's are.
#[tracing::instrument(level = "debug")]
pub fn instant(text: &str) -> Option<i64> {
    let text = text.trim();
    if let Ok(at) = chrono::DateTime::parse_from_rfc3339(text) {
        return Some(at.timestamp_millis());
    }
    let form = "%Y-%m-%dT%H:%M:%S%.f";
    let at = chrono::NaiveDateTime::parse_from_str(text, form).ok()?;
    Some(at.and_utc().timestamp_millis())
}

fn is_a(e: &Element, name: &str) -> bool {
    e.local == name
}

impl Held<'_> {
    fn verify(&self, doc: &Document, at: NodeId) -> XmlVerdict {
        let pem =
            pem_of("CERTIFICATE", self.record.text("fedSigningCertificate"));
        if self.record.trimmed("fedSigningCertificate").is_empty() {
            return XmlVerdict {
                why: "this relationship holds no signing certificate".into(),
                ..XmlVerdict::default()
            };
        }
        let options = VerifyOptions {
            cert_pem: Some(&pem),
            policy: self.policy.clone(),
            ..VerifyOptions::default()
        };
        xmldsig::verify_xml_element_signature(doc, at, &options)
    }

    // The code of a signature that is not one.
    fn unsigned(&self, all: &[&XmlVerdict]) -> ErrorCode {
        let floor = codes::STS_KEYS_0255;
        if self.record.trimmed("fedSigningCertificate").is_empty() {
            codes::STS_FED_0014
        } else if all.iter().all(|one| !one.present) {
            codes::STS_FED_0012
        } else if all.iter().any(|one| one.code == Some(floor)) {
            floor
        } else {
            codes::STS_FED_0013
        }
    }

    /// `openToken()`: the one assertion under `container`, decrypted where
    /// it is encrypted, in the document it is the element of.
    fn open(
        &self,
        doc: Document,
        container: NodeId,
        what: &str,
    ) -> Step<(Document, NodeId)> {
        let none = "There is no assertion in it";
        let (mut plain, mut sealed) = (Vec::new(), Vec::new());
        for one in doc.child_elements(container) {
            let Some(e) = doc.element(one) else {
                continue;
            };
            match e.local.as_str() {
                "Assertion" => plain.push(one),
                "EncryptedAssertion" | "EncryptedData" => sealed.push(one),
                _ => {}
            }
        }
        let count = plain.len() + sealed.len();
        let Some(&first_sealed) = sealed.first() else {
            let Some(&assertion) = plain.first() else {
                return no(
                    400,
                    codes::STS_FED_0011,
                    none,
                    format!(
                        "The {what} carried no <Assertion> and no \
                         <EncryptedAssertion>. That is a partner answering \
                         success with nothing in it."
                    ),
                );
            };
            if rules::encryption_required(self.facts, self.record) {
                return no(
                    401,
                    codes::STS_FED_0140,
                    "The assertion is not encrypted",
                    "This relationship requires the partner to ENCRYPT the \
                     assertion to its key, and this one arrived in clear — \
                     so the person's identifier and attributes crossed \
                     their browser readable. Configure the partner with the \
                     encryption certificate in this relationship's \
                     metadata. (Product mode requires encryption; \
                     fedAllowUnencrypted on the relationship accepts \
                     plaintext, and its warning says what that costs.)",
                );
            }
            return Ok((doc, assertion));
        };
        if count > 1 {
            return no(
                400,
                codes::STS_FED_0147,
                "It carries more than one assertion",
                format!(
                    "The {what} carries {count} assertions, at least one of \
                     them encrypted. Which one a signature covered and \
                     which one was read must not be a choice, so a response \
                     carrying an encrypted assertion must carry exactly one."
                ),
            );
        }
        if !self.record.encrypts() {
            return no(
                400,
                codes::STS_FED_0011,
                none,
                format!(
                    "The {what} carries an encrypted assertion, and a SAML \
                     1.1 relationship has no encryption construct to \
                     decrypt one with — SAML 1.1 defines none."
                ),
            );
        }
        let inside =
            self.decrypted(&doc, first_sealed).map_err(|(code, why)| {
                let (status, what) = match code {
                    codes::STS_FED_0139 => (
                        401,
                        "It is encrypted with an algorithm this \
                         relationship refuses",
                    ),
                    codes::STS_FED_0137 => {
                        (500, "There is no key to decrypt it with")
                    }
                    _ => (401, "The assertion could not be decrypted"),
                };
                Refused::new(status, code, what, why)
            })?;
        let opened = Document::parse(&inside).ok().and_then(|doc| {
            let root = doc.document_element()?;
            doc.element(root).filter(|e| is_a(e, "Assertion"))?;
            Some((doc, root))
        });
        match opened {
            Some(opened) => Ok(opened),
            None => no(
                400,
                codes::STS_FED_0011,
                none,
                "The encrypted element decrypted, and what was inside it is \
                 not a self-contained <Assertion>.",
            ),
        }
    }

    fn decrypted(
        &self,
        doc: &Document,
        at: NodeId,
    ) -> Result<String, (ErrorCode, String)> {
        let xml = xmldsig::serialize_in_scope(doc, at);
        let now = self.now_ms as f64;
        decrypt_xml(self.vault, self.record, &xml, self.legacy, now)
    }

    /// `openEncryptedParts()`: an identifier or an attribute encrypted by
    /// itself, put where it stood.
    fn open_parts(&self, doc: &mut Document, assertion: NodeId) -> Step<()> {
        for name in ["EncryptedID", "EncryptedAttribute"] {
            let (wanted, called): (&[&str], _) = if name == "EncryptedID" {
                (&["NameID", "BaseID"], "identifier")
            } else {
                (&["Attribute"], "attribute")
            };
            for at in below(doc, assertion, name) {
                let what = format!("An encrypted {called} could not be read");
                let refused = |code, why: String| {
                    let own = code == codes::STS_FED_0137;
                    let status = if own { 500 } else { 401 };
                    Refused::new(status, code, what.clone(), why)
                };
                let xml = self
                    .decrypted(doc, at)
                    .map_err(|(code, why)| refused(code, why))?;
                let scope = doc.in_scope(at);
                let inner = doc
                    .parse_fragment(&xml, &scope)
                    .ok()
                    .and_then(|all| {
                        all.into_iter().find(|n| doc.element(*n).is_some())
                    })
                    .filter(|n| {
                        doc.element(*n)
                            .is_some_and(|e| wanted.contains(&e.local.as_str()))
                    });
                let Some(inner) = inner else {
                    return Err(refused(
                        codes::STS_FED_0138,
                        format!(
                            "It decrypted to something that is not a {}.",
                            wanted.join(" or ")
                        ),
                    ));
                };
                doc.replace(at, inner);
            }
        }
        Ok(())
    }

    fn issuer(&self, named: &str) -> Step<()> {
        let what = "It was issued by somebody else";
        let peer = self.record.trimmed("fedPeer");
        let shown = if named.is_empty() {
            "(no issuer)"
        } else {
            named
        };
        if peer.is_empty() {
            return no(
                401,
                codes::STS_FED_0016,
                what,
                format!(
                    "This relationship has no fedPeer, so there is no \
                     issuer to check the assertion's ({shown}) against, and \
                     nothing is accepted until there is. Set fedPeer to the \
                     partner's own identifier."
                ),
            );
        }
        if named == peer {
            return Ok(());
        }
        no(
            401,
            codes::STS_FED_0015,
            what,
            format!(
                "The assertion names {shown} as its issuer and this \
                 relationship expects {peer}. The signature verified, which \
                 means the key configured here signed an assertion claiming \
                 to be from a different party."
            ),
        )
    }

    /// `conditionsCheck()`: the window, and the end of it.
    fn window(&self, doc: &Document, at: Option<NodeId>) -> Step<i64> {
        let what = "The assertion is not valid now";
        let Some(at) = at else {
            return Ok(0);
        };
        let skew = self.skew_ms / 1000;
        let read = |name: &str| {
            let said = attr(doc, at, name);
            (said.to_string(), instant(said))
        };
        for (said, when) in [read("NotBefore"), read("NotOnOrAfter")] {
            if !said.is_empty() && when.is_none() {
                return no(
                    401,
                    codes::STS_FED_0018,
                    what,
                    format!(
                        "the assertion's validity names \"{said}\", which is \
                         not an instant this service can read"
                    ),
                );
            }
        }
        let (said, from) = read("NotBefore");
        if from.is_some_and(|from| from - self.skew_ms > self.now_ms) {
            return no(
                401,
                codes::STS_FED_0017,
                what,
                format!(
                    "the assertion is not valid until {said}, which is in \
                     the future even allowing {skew}s of clock skew"
                ),
            );
        }
        let (said, until) = read("NotOnOrAfter");
        if until.is_some_and(|until| until + self.skew_ms <= self.now_ms) {
            return no(
                401,
                codes::STS_FED_0018,
                what,
                format!(
                    "the assertion expired at {said} (allowing {skew}s of \
                     clock skew). A partner and this service disagreeing \
                     about the time is the usual cause; the other is a \
                     replay"
                ),
            );
        }
        Ok(until.unwrap_or(0))
    }

    /// `audienceCheck()`: every restriction names this service.
    fn audience(
        &self,
        doc: &Document,
        conditions: Option<NodeId>,
        saml2_response: bool,
    ) -> Step<()> {
        let what = "It was issued for somebody else";
        let client = self.record.trimmed("fedClientId");
        let mut ours = vec![self.entity_id.as_str()];
        if !client.is_empty() {
            ours.push(client);
        }
        let mut restrictions = Vec::new();
        for name in ["AudienceRestriction", "AudienceRestrictionCondition"] {
            restrictions
                .extend(conditions.iter().flat_map(|c| below(doc, *c, name)));
        }
        if restrictions.is_empty() && saml2_response {
            return no(
                401,
                codes::STS_FED_0019,
                what,
                "the assertion carries no <AudienceRestriction>, so it is \
                 not addressed to any service provider in particular. The \
                 SAML 2.0 Web Browser SSO profile requires one \
                 (saml-profiles-2.0-os section 4.1.4.2), and an assertion \
                 any service provider may accept is one minted for somebody \
                 else as readily as for this service",
            );
        }
        if restrictions.is_empty() {
            if self.facts.mode("refusesAssertionWithoutAudience") {
                return no(
                    401,
                    codes::STS_FED_0241,
                    what,
                    "the assertion carries no audience restriction, so it \
                     is not addressed to this service. Turn on \
                     federation.allowAssertionWithoutAudience for a partner \
                     that cannot send one",
                );
            }
            tracing::warn!(
                "federation: the assertion from {} carries no audience \
                 restriction. It is ACCEPTED, because this profile makes \
                 one optional — but it is not addressed to this service in \
                 particular.",
                self.record.id()
            );
            return Ok(());
        }
        for one in restrictions {
            let all: Vec<String> = below(doc, one, "Audience")
                .into_iter()
                .map(|a| text(doc, a))
                .collect();
            if all.iter().any(|a| ours.contains(&a.as_str())) {
                continue;
            }
            let named = if all.is_empty() {
                "(an empty audience restriction)".to_string()
            } else {
                all.join(", ")
            };
            return no(
                401,
                codes::STS_FED_0020,
                what,
                format!(
                    "the assertion is addressed to {named} and this service \
                     calls itself {} to this partner. An assertion minted \
                     for a different service provider verifies against the \
                     same key, so it is refused rather than accepted. If \
                     the partner was configured with a different name for \
                     this service, set fedLocalEntityId on the relationship \
                     to that name",
                    ours.join(" or ")
                ),
            );
        }
        Ok(())
    }

    // An address an answer was made for, where it names one.
    fn sent_here(&self, name: &str, address: &str) -> Step<()> {
        if address.is_empty() || address == self.acs {
            return Ok(());
        }
        no(
            401,
            codes::STS_FED_0020,
            "It was issued for somebody else",
            format!(
                "its {name} is {address}, and this is {}, so it was made to \
                 be delivered somewhere else",
                self.acs
            ),
        )
    }

    /// The bearer confirmation of SAML 2.0 (saml-profiles-2.0-os section
    /// 4.1.4.3): one that is for this address, now. The end of it, and the
    /// request it answers.
    fn bearer(&self, doc: &Document, at: NodeId) -> Step<(i64, Vec<String>)> {
        let mut refused = None;
        for one in below(doc, at, "SubjectConfirmation") {
            let method = attr(doc, one, "Method");
            if method != BEARER {
                refused = refused.or_else(|| Some(not_bearer(method)));
                continue;
            }
            let Some(data) = doc.child_by_local(one, "SubjectConfirmationData")
            else {
                return Ok((0, Vec::new()));
            };
            let held = self
                .sent_here("Recipient", attr(doc, data, "Recipient"))
                .and_then(|()| self.window(doc, Some(data)));
            match held {
                Ok(until) => {
                    let to = attr(doc, data, "InResponseTo").to_string();
                    let to = (!to.is_empty()).then_some(to);
                    return Ok((until, to.into_iter().collect()));
                }
                Err(no) => refused = Some(no),
            }
        }
        refused.map_or(Ok((0, Vec::new())), Err)
    }

    /// Everything about the assertion itself, its signature known to be
    /// good: who issued it, for whom, until when, and what it says.
    fn accepted(
        &self,
        mut doc: Document,
        assertion: NodeId,
        saml2_response: bool,
    ) -> Step<Verified> {
        let saml2 = doc
            .element(assertion)
            .is_some_and(|e| e.ns.as_deref() == Some(SAML2));
        let named = match doc.child_by_local(assertion, "Issuer") {
            Some(issuer) => text(&doc, issuer),
            None => attr(&doc, assertion, "Issuer").to_string(),
        };
        self.issuer(&named)?;
        let conditions = doc.child_by_local(assertion, "Conditions");
        let mut until = self.window(&doc, conditions)?;
        self.audience(&doc, conditions, saml2_response)?;
        let mut answers = Vec::new();
        if saml2 {
            let (ends, to) = self.bearer(&doc, assertion)?;
            until = match (until, ends) {
                (0, one) | (one, 0) => one,
                (a, b) => a.min(b),
            };
            answers = to;
        }
        if until == 0 {
            return no(
                401,
                codes::STS_FED_0018,
                "The assertion is not valid now",
                "it does not say when it ends (NotOnOrAfter), so how long it \
                 has to be remembered as used is unknown",
            );
        }
        self.open_parts(&mut doc, assertion)?;
        let result = self.contents(&doc, assertion, named)?;
        let id = match attr(&doc, assertion, "ID") {
            "" => attr(&doc, assertion, "AssertionID"),
            id => id,
        };
        if id.is_empty() {
            return no(
                401,
                codes::STS_FED_0239,
                "The sign-in was refused",
                "This assertion has no ID, so whether it was used before \
                 cannot be told.",
            );
        }
        Ok(Verified {
            version: if saml2 { "2.0" } else { "1.1" },
            id: id.to_string(),
            until,
            answers,
            result,
        })
    }

    /// `assertionContents()`, and `sessionBoundOf()`.
    fn contents(
        &self,
        doc: &Document,
        at: NodeId,
        issuer: String,
    ) -> Step<SignIn> {
        let mut out = SignIn {
            issuer,
            amr: federated_amr(&[]),
            signer: Some(Signer::Certificate),
            bag: attributes(doc, at),
            ..SignIn::default()
        };
        let name = first(doc, at, "NameID")
            .or_else(|| first(doc, at, "NameIdentifier"));
        if let Some(name) = name {
            let said = |n: &str| attr(doc, name, n).to_string();
            out.subject = text(doc, name);
            out.name_format = said("Format");
            out.name_qualifier = said("NameQualifier");
            out.sp_name_qualifier = said("SPNameQualifier");
        }
        let statement = first(doc, at, "AuthnStatement")
            .or_else(|| first(doc, at, "AuthenticationStatement"));
        let Some(statement) = statement else {
            return Ok(out);
        };
        let either = |a: &str, b: &str| match attr(doc, statement, a) {
            "" => attr(doc, statement, b).to_string(),
            said => said.to_string(),
        };
        let at = either("AuthnInstant", "AuthenticationInstant");
        out.authenticated_at =
            instant(&at).map_or(0.0, |ms| ms as f64 / 1000.0);
        out.session_index = attr(doc, statement, "SessionIndex").to_string();
        out.acr = match first(doc, statement, "AuthnContextClassRef") {
            Some(class) => text(doc, class),
            None => attr(doc, statement, "AuthenticationMethod").to_string(),
        };
        let ends = attr(doc, statement, "SessionNotOnOrAfter");
        if !ends.is_empty() {
            out.session_not_on_or_after = self.session_end(ends)?;
        }
        Ok(out)
    }

    fn session_end(&self, said: &str) -> Step<f64> {
        let what = "The partner's session has already ended";
        let Some(at) = instant(said) else {
            return no(
                401,
                codes::STS_FED_0131,
                what,
                format!(
                    "The assertion's SessionNotOnOrAfter, \"{said}\", is not \
                     an instant this service can read, so how long the \
                     partner says the session may last is unknown."
                ),
            );
        };
        let at = at + self.skew_ms;
        if at > self.now_ms {
            return Ok(at as f64);
        }
        no(
            401,
            codes::STS_FED_0131,
            what,
            format!(
                "The assertion says the partner's session ended at {said} \
                 (SessionNotOnOrAfter, saml-core-2.0-os section 2.7.2), \
                 which has passed even allowing {}s of clock skew. A \
                 session here may not outlive the partner's, and one that \
                 is over before it starts is not started.",
                self.skew_ms / 1000
            ),
        )
    }

    /// `consumeSamlResponse()`, to where the request is looked for.
    /// `version` is the relationship's protocol's.
    #[tracing::instrument(level = "debug", skip_all, fields(version))]
    pub fn response(&self, xml: &str, version: &str) -> Step<Verified> {
        let not_xml = |why: String| {
            no(400, codes::STS_FED_0009, "The SAMLResponse is not XML", why)
        };
        let doc = match Document::parse(xml) {
            Ok(doc) => doc,
            Err(e) => return not_xml(e.to_string()),
        };
        let Some(root) = doc.document_element() else {
            return not_xml("It has no document element.".to_string());
        };
        succeeded(&doc, root, version)?;
        let by_response = self.verify(&doc, root);
        let mut answers = Vec::new();
        if by_response.ok {
            let named = doc.child_by_local(root, "Issuer");
            if let Some(named) = named {
                self.issuer(&text(&doc, named))?;
            }
            let to = attr(&doc, root, "InResponseTo");
            if !to.is_empty() {
                answers.push(to.to_string());
            }
        }
        // Where it says it was sent is held against it, signed or not.
        for name in ["Destination", "Recipient"] {
            self.sent_here(name, attr(&doc, root, name))?;
        }
        let (doc, assertion) = self.open(doc, root, "Response")?;
        let by_assertion = self.verify(&doc, assertion);
        if !by_assertion.ok && !by_response.ok {
            let mut refused = Refused::new(
                401,
                self.unsigned(&[&by_assertion, &by_response]),
                "The signature did not verify",
                not_signed(&by_assertion, &by_response),
            );
            refused.rows = self.certificate_rows();
            return Err(refused);
        }
        let mut out = self.accepted(doc, assertion, version == "2.0")?;
        out.answers.extend(answers);
        self.fresh(&out)?;
        Ok(out)
    }

    /// `consumeWsFedResponse()`, to where the request is looked for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn wresult(&self, xml: &str) -> Step<Verified> {
        let not_xml = |why: String| {
            no(400, codes::STS_FED_0009, "The wresult is not XML", why)
        };
        let doc = match Document::parse(xml) {
            Ok(doc) => doc,
            Err(e) => return not_xml(e.to_string()),
        };
        let Some(root) = doc.document_element() else {
            return not_xml("It has no document element.".to_string());
        };
        let within = doc.descendants(root).into_iter().find(|n| {
            doc.element(*n)
                .is_some_and(|e| is_a(e, "RequestedSecurityToken"))
        });
        let (doc, assertion) =
            self.open(doc, within.unwrap_or(root), "wresult")?;
        let signed = self.verify(&doc, assertion);
        if !signed.ok {
            let why = if signed.present {
                format!(
                    "{}. It is checked against fedSigningCertificate on this \
                     relationship and against nothing else.",
                    signed.why
                )
            } else {
                "The assertion carries no ds:Signature at all, which makes \
                 it an unauthenticated HTTP request with XML in it."
                    .to_string()
            };
            let code = self.unsigned(&[&signed]);
            return no(401, code, "The signature did not verify", why);
        }
        let out = self.accepted(doc, assertion, false)?;
        self.fresh(&out)?;
        Ok(out)
    }

    fn fresh(&self, out: &Verified) -> Step<()> {
        let at = out.result.authenticated_at;
        if stale(self.max_auth_age, self.now_ms / 1000, at) {
            return Err(too_long_ago());
        }
        Ok(())
    }

    fn certificate_rows(&self) -> Vec<Row> {
        let held = self.record.text("fedSigningCertificate");
        let shown: String = held.chars().take(60).collect();
        let shown = if held.is_empty() {
            shown
        } else {
            format!("{shown}…")
        };
        vec![
            Row::keyed("federationErrors.diag.signingCertificate", shown),
            Row::keyed(
                "federationErrors.diag.certificateLength",
                held.len().to_string(),
            ),
        ]
    }
}

fn not_bearer(method: &str) -> Box<Refused> {
    Refused::new(
        401,
        codes::STS_FED_0020,
        "It was issued for somebody else",
        format!(
            "its subject is confirmed by \"{method}\", which a sign-in \
             through a browser does not prove"
        ),
    )
}

fn not_signed(assertion: &XmlVerdict, response: &XmlVerdict) -> String {
    if !assertion.present && !response.present {
        return "Neither the <Response> nor the <Assertion> carries a \
                ds:Signature at all. An unsigned assertion is an \
                unauthenticated HTTP request with XML in it, and this is \
                the one endpoint in this service where that cannot be \
                accepted."
            .to_string();
    }
    let of = |one: &XmlVerdict| {
        if one.present {
            one.why.clone()
        } else {
            "unsigned".to_string()
        }
    };
    format!(
        "The Assertion: {}. The Response: {}. Both are checked against \
         fedSigningCertificate on this relationship, and against nothing \
         else — a certificate carried inside the document's own ds:KeyInfo \
         is deliberately ignored.",
        of(assertion),
        of(response)
    )
}

// What the partner answered.
fn succeeded(doc: &Document, root: NodeId, version: &str) -> Step<()> {
    let status = doc.child_by_local(root, "Status");
    let code = status.and_then(|s| doc.child_by_local(s, "StatusCode"));
    let value = code.map_or("", |c| attr(doc, c, "Value"));
    let good = if version == "2.0" {
        value == SUCCESS
    } else {
        value.ends_with("Success")
    };
    if good {
        return Ok(());
    }
    let message = status
        .and_then(|s| doc.child_by_local(s, "StatusMessage"))
        .map(|m| text(doc, m))
        .unwrap_or_default();
    let mut why = format!(
        "It answered {}",
        if value.is_empty() {
            "(no StatusCode)"
        } else {
            value
        }
    );
    if !message.is_empty() && write!(why, " — \"{message}\"").is_err() {
        tracing::debug!("federation: a status message was not kept");
    }
    why.push_str(
        ". That is the partner's answer, not this service's: nothing here \
         was asked to accept or refuse anything.",
    );
    let mut refused = Refused::new(
        400,
        codes::STS_FED_0010,
        "The partner refused to authenticate them",
        why,
    );
    refused.error = value.to_string();
    refused.rows =
        vec![Row::keyed("federationErrors.diag.statusMessage", message)];
    Err(refused)
}

// The attributes, by name; SAML 1.1's name is its namespace and its name.
fn attributes(doc: &Document, at: NodeId) -> Map<String, Json> {
    let mut out: Map<String, Json> = Map::new();
    for one in below(doc, at, "Attribute") {
        let local = match attr(doc, one, "Name") {
            "" => attr(doc, one, "AttributeName"),
            name => name,
        };
        if local.is_empty() {
            continue;
        }
        let name = match attr(doc, one, "AttributeNamespace") {
            "" => local.to_string(),
            space if space.ends_with('/') => format!("{space}{local}"),
            space => format!("{space}/{local}"),
        };
        let values = below(doc, one, "AttributeValue")
            .into_iter()
            .map(|v| text(doc, v))
            .filter(|v| !v.is_empty())
            .map(Json::from);
        let values: Vec<Json> = values.collect();
        if values.is_empty() {
            continue;
        }
        let held = out.entry(name).or_insert_with(|| json!([]));
        if let Some(held) = held.as_array_mut() {
            held.extend(values);
        }
    }
    out
}

/// What the answer carries of the request it is to.
pub struct Presented<'a> {
    /// `RelayState`, `wctx` or `TARGET`'s, '' for none.
    pub handle: &'a str,
    /// The flow it named, taken up.
    pub flow: Option<&'a Flow>,
    /// It came from the browser that started the flow.
    pub same_browser: bool,
    /// `federation.requestTtlMin`.
    pub ttl_minutes: i64,
}

/// Whether an answer is to a request this browser made of this partner. A
/// relationship may take one that comes back with no sign-in it belongs to;
/// one that comes back with a sign-in is held to it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn solicited(
    record: &Record,
    verified: &Verified,
    by: &Presented<'_>,
) -> Step<()> {
    let unsolicited = record.on("fedAllowUnsolicited", false);
    let asked = "This service did not ask for that assertion";
    let Some(flow) = by.flow else {
        if unsolicited {
            return Ok(());
        }
        return if by.handle.is_empty() {
            no(
                401,
                codes::STS_FED_0021,
                asked,
                "Nothing came back that names the sign-in this answers. Set \
                 fedAllowUnsolicited on the relationship to accept a \
                 response this service did not start — which is what \
                 identity-provider-initiated sign-on is, and it removes \
                 this check.",
            )
        } else {
            no(
                401,
                codes::STS_FED_0022,
                asked,
                format!(
                    "\"{}\" is not one this service minted, or the sign-in \
                     it belonged to expired (federation.requestTtlMin is {} \
                     minutes).",
                    by.handle, by.ttl_minutes
                ),
            )
        };
    };
    if !by.same_browser {
        return Err(oauth::other_browser());
    }
    oauth::belongs(record, flow)?;
    if record.protocol() != "saml2" {
        return Ok(());
    }
    let named = &verified.answers;
    if named.is_empty() && unsolicited {
        return Ok(());
    }
    if !named.is_empty() && named.iter().all(|id| *id == flow.request_id) {
        return Ok(());
    }
    no(
        401,
        codes::STS_FED_0023,
        "It answers a different request",
        format!(
            "The assertion says InResponseTo=\"{}\" and the sign-in this \
             RelayState belongs to sent \"{}\".",
            named.join(" "),
            flow.request_id
        ),
    )
}
