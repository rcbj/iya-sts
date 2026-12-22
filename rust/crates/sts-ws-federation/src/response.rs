// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SIGN-IN RESPONSE: the claims, the assertion and the RSTR around it
//! (`claimsFor()`, `issueSignInResponse()`'s second half, `buildRstr()`).
//!
//! THREE STEPS, each a call the endpoint makes:
//!
//! 1. [`prepare`] asks the sealer whether this relying party's token can go
//!    out at all, and works out the assertion and its instants. No key is
//!    touched.
//! 2. [`Prepared::sign`] signs. CPU WORK, for the crypto threads, and the
//!    one step a hardware module would be waited for in.
//! 3. [`finish`] seals the token and writes the `wresult`.
//!
//! A token that cannot be signed is a refusal (#1865): there is no value
//! here that holds an unsigned assertion a caller could post.
//!
//! What the endpoint does around them: `applications.seen()` before the
//! signature, and after it `session.wsfedRealms[realm] = wreply`, which is
//! what a sign-out reads.

use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js;
use sts_saml::assertion::{
    self, iso_at, AssertionOptions, AttributeRow, Instants,
    SubjectConfirmation, XmlSigner,
};
use sts_saml::saml11::{self, Attribute11, Options11};
use sts_saml::signing_failure::SigningFailure;
use sts_ws_trust::model::{self, escape};

use crate::refusal::Refusal;
use crate::request::saml2_token_type;
use crate::signin::{Issue, Session};

/// The person, with the facts the directory adds where the mode invents
/// none already filled (`personAttributes.personFor()`); '' is absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Person {
    pub sub: String,
    pub username: String,
    pub given_name: String,
    pub family_name: String,
    pub email: String,
}

/// One claim, by the namespace and name its URI splits into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub namespace: &'static str,
    pub name: &'static str,
    pub value: String,
}

/// `claimsFor()`: the claim set, the absent ones left out rather than
/// written empty.
#[tracing::instrument(level = "debug", skip_all)]
pub fn claims_for(
    person: &Person,
    authn_method: &str,
    authn_instant: &str,
) -> Vec<Claim> {
    [
        ("nameidentifier", person.sub.as_str()),
        ("name", &person.username),
        ("givenname", &person.given_name),
        ("surname", &person.family_name),
        ("emailaddress", &person.email),
        ("upn", &person.email),
        ("authenticationmethod", authn_method),
        ("authenticationinstant", authn_instant),
    ]
    .into_iter()
    .filter(|(_, value)| !value.is_empty())
    .map(|(term, value)| {
        let uri = model::term("wsfed.claim", term);
        let (namespace, name) = uri.rsplit_once('/').unwrap_or(("", uri));
        Claim {
            namespace,
            name,
            value: value.to_string(),
        }
    })
    .collect()
}

/// Token encryption (#2981), which is the runtime's to fill: the entry's
/// certificate, its trust check and `sts-crypto`'s cipher.
///
/// The rule an implementation keeps is Node's product rule: a relying party
/// that registered a certificate is never sent a token in clear.
pub trait TokenSealer {
    /// `tokenRecipientFor()`, asked before anything is built: `Err` is why
    /// this relying party's token cannot go out (STS-WSFED-0033 for a
    /// certificate the checks refuse, 0034 for one that cannot be used).
    fn ready(&self, realm: &str) -> Result<(), ErrorCode>;
    /// `encryptToken()`: the token as it is posted, the assertion itself
    /// where no certificate is registered.
    fn seal(
        &self,
        realm: &str,
        token_type: &str,
        assertion: String,
    ) -> Result<String, ErrorCode>;
}

/// The sealer until #2981 is ported: it encrypts nothing, so it REFUSES a
/// relying party that registered a certificate, in every mode, and lets
/// through the ones that registered none. The closure answers whether one is
/// registered.
pub struct RefusesRegistered<F: Fn(&str) -> bool>(pub F);

impl<F: Fn(&str) -> bool> TokenSealer for RefusesRegistered<F> {
    fn ready(&self, realm: &str) -> Result<(), ErrorCode> {
        if (self.0)(realm) {
            tracing::error!(
                "{}wsfed: \"{realm}\" registered an encryption certificate \
                 and this build encrypts no WS-Federation token; the sign-in \
                 is refused.",
                sts_core::log::tag(codes::STS_WSFED_0034)
            );
            return Err(codes::STS_WSFED_0034);
        }
        Ok(())
    }

    fn seal(
        &self,
        realm: &str,
        _token_type: &str,
        assertion: String,
    ) -> Result<String, ErrorCode> {
        self.ready(realm).map(|()| assertion)
    }
}

/// The configured custom attributes (`stats.samlAttributes()`), for the
/// profile the token is of.
#[derive(Clone, Debug, Default)]
pub struct CustomAttributes {
    pub saml2: Vec<AttributeRow>,
    pub saml11: Vec<Attribute11>,
}

/// What the assertion is built from, beyond the request.
#[derive(Clone, Debug)]
pub struct Facts<'a> {
    pub person: &'a Person,
    /// The realm's one issuer (#523).
    pub issuer: &'a str,
    /// `wsfed.assertionLifetimeMin` for this application, as set.
    pub lifetime_setting: &'a serde_json::Value,
    /// `saml.clockSkewS`.
    pub skew_s: f64,
    pub now_ms: i64,
    /// `genId()`, [`assertion::gen_id`].
    pub assertion_id: String,
    pub custom: &'a CustomAttributes,
}

/// `Number(setting) || 60`.
#[tracing::instrument(level = "debug")]
pub fn lifetime_minutes(setting: &serde_json::Value) -> f64 {
    let n = js::number(setting);
    if n.is_nan() || n == 0.0 {
        60.0
    } else {
        n
    }
}

/// `new Date(authTime * 1000).toISOString()`.
#[tracing::instrument(level = "debug")]
pub fn authn_instant_of(auth_time: f64) -> String {
    iso_at((auth_time * 1000.0) as i64, 0.0)
}

enum Token {
    Saml2(Box<AssertionOptions>),
    Saml11(Box<Options11>),
}

/// A token worked out and not signed: it has no way to be read or sent.
pub struct Prepared {
    token: Token,
    at: Instants,
    subject: String,
    audience: String,
    lifetime_min: f64,
    now_ms: i64,
}

/// A signed assertion, and what the RSTR says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub assertion: String,
    created: String,
    expires: String,
}

/// The first step: refused where the relying party's token could not be
/// encrypted, else the assertion worked out.
#[tracing::instrument(level = "debug", skip_all)]
pub fn prepare(
    issue: &Issue,
    session: &Session,
    facts: &Facts<'_>,
    sealer: &dyn TokenSealer,
) -> Result<Prepared, Refusal> {
    let realm = issue.realm.as_str();
    sealer
        .ready(realm)
        .map_err(|code| Refusal::unencrypted(code, realm))?;
    let saml2 = issue.token_type == saml2_token_type();
    let read = session.reading();
    // THE CLASS EARNED FOR THIS REQUEST'S `wauth`, where it asked for one;
    // otherwise the method the session has always been reported by.
    let method = match session.asked_class(issue.params.get("wauth")) {
        class if !class.is_empty() => class,
        _ if saml2 => read.saml2,
        _ => read.saml11,
    };
    let authn_instant = authn_instant_of(session.auth_time);
    let claims = claims_for(facts.person, &method, &authn_instant);
    let lifetime_min = lifetime_minutes(facts.lifetime_setting);
    let subject = facts.person.username.clone();
    let token = if saml2 {
        Token::Saml2(Box::new(AssertionOptions {
            authn_context_class_ref: method,
            issuer: facts.issuer.to_string(),
            session_index: session.id.clone(),
            authn_instant,
            subject_confirmation: Some(SubjectConfirmation {
                recipient: issue.wreply.clone(),
                ..SubjectConfirmation::default()
            }),
            // SAML 2.0 names an attribute by its whole URI.
            attributes: claims
                .into_iter()
                .map(|c| AttributeRow {
                    name: format!("{}/{}", c.namespace, c.name),
                    name_format: model::term("saml2.attrNameFormat", "uri")
                        .to_string(),
                    values: vec![c.value],
                    ..AttributeRow::default()
                })
                .collect(),
            custom: facts.custom.saml2.clone(),
            ..AssertionOptions::default()
        }))
    } else {
        Token::Saml11(Box::new(Options11 {
            subject: subject.clone(),
            audience: realm.to_string(),
            issuer: facts.issuer.to_string(),
            authn_instant,
            authn_method: method,
            attributes: claims
                .into_iter()
                .map(|c| Attribute11 {
                    name: c.name.to_string(),
                    namespace: c.namespace.to_string(),
                    values: vec![c.value],
                })
                .collect(),
            custom: facts.custom.saml11.clone(),
            ..Options11::default()
        }))
    };
    Ok(Prepared {
        token,
        at: Instants::at(
            facts.now_ms,
            lifetime_min,
            facts.skew_s,
            facts.assertion_id.clone(),
        ),
        subject,
        audience: realm.to_string(),
        lifetime_min,
        now_ms: facts.now_ms,
    })
}

impl Prepared {
    /// The second step, and the only one with a key in it: the assertion
    /// signed with the realm's XML key. CPU WORK: run it on the crypto
    /// threads. `Err` is what [`Refusal::not_signed`] answers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn sign(self, signer: &XmlSigner) -> Result<Signed, SigningFailure> {
        let assertion = match &self.token {
            Token::Saml2(o) => {
                assertion::build(
                    &self.subject,
                    &self.audience,
                    &self.at,
                    o,
                    Some(signer),
                )?
                .xml
            }
            Token::Saml11(o) => saml11::build(&self.at, o, Some(signer))?.0,
        };
        Ok(Signed {
            assertion,
            created: iso_at(self.now_ms, 0.0),
            expires: iso_at(self.now_ms, self.lifetime_min),
        })
    }
}

/// The third step: the `wresult`, its token sealed where the relying party
/// registered a certificate.
#[tracing::instrument(level = "debug", skip_all)]
pub fn finish(
    issue: &Issue,
    signed: Signed,
    sealer: &dyn TokenSealer,
) -> Result<String, Refusal> {
    let token = sealer
        .seal(&issue.realm, &issue.token_type, signed.assertion)
        .map_err(|code| Refusal::unencrypted(code, &issue.realm))?;
    Ok(rstr(
        &issue.token_type,
        &token,
        &issue.realm,
        &signed.created,
        &signed.expires,
        issue.params.get("trust"),
    ))
}

/// `buildRstr()`: the RSTR in AD FS's order, in the 2005/02 trust language
/// or, where `trust` asks for 1.3, in a ws-sx collection; held to its model.
#[tracing::instrument(level = "debug", skip(token))]
pub fn rstr(
    token_type: &str,
    token: &str,
    realm: &str,
    created: &str,
    expires: &str,
    trust: &str,
) -> String {
    const WHAT: &str = "WS-Federation sign-in response";
    let trust13 = model::param("wsfed.passive", "trust")
        .and_then(|p| p["accepts"].as_array())
        .is_some_and(|l| l.iter().any(|v| v.as_str() == Some(trust)));
    let trust_ns = model::term(
        "wst.namespace",
        if trust13 { "trust13" } else { "trust2005" },
    );
    let wsu = model::term("wsse.namespace", "utility");
    let key_type = if trust13 {
        model::relative("wst.keyType", "bearer", trust_ns)
    } else {
        model::term("wsfed.keyType", "noProofKey").to_string()
    };
    let address = format!("<wsa:Address>{}</wsa:Address>", escape(realm));
    let reference = format!(
        "<wsa:EndpointReference xmlns:wsa=\"{}\">{}</wsa:EndpointReference>",
        model::term("wsa.namespace", "addressing"),
        model::children("wsa.EndpointReference", &[("address", &address)])
    );
    let applies_to = if realm.is_empty() {
        String::new()
    } else {
        format!(
            "<wsp:AppliesTo xmlns:wsp=\"{}\">{}</wsp:AppliesTo>",
            model::term("wsp.namespace", "policy"),
            model::children(
                "wsp.AppliesTo",
                &[("endpointReference", &reference)]
            )
        )
    };
    let instant = |name: &str, value: &str| {
        format!("<wsu:{name} xmlns:wsu=\"{wsu}\">{value}</wsu:{name}>")
    };
    let lifetime = format!(
        "<t:Lifetime>{}</t:Lifetime>",
        model::children(
            "wst.Lifetime",
            &[
                ("created", &instant("Created", created)),
                ("expires", &instant("Expires", expires)),
            ]
        )
    );
    let inner = model::children(
        "wsfed.RequestSecurityTokenResponse",
        &[
            ("lifetime", &lifetime),
            ("appliesTo", &applies_to),
            (
                "requestedSecurityToken",
                &format!(
                    "<t:RequestedSecurityToken>{token}\
                     </t:RequestedSecurityToken>"
                ),
            ),
            (
                "tokenType",
                &format!("<t:TokenType>{token_type}</t:TokenType>"),
            ),
            (
                "requestType",
                &format!(
                    "<t:RequestType>{}</t:RequestType>",
                    model::relative("wst.request", "issue", trust_ns)
                ),
            ),
            ("keyType", &format!("<t:KeyType>{key_type}</t:KeyType>")),
        ],
    );
    let one = format!(
        "<t:RequestSecurityTokenResponse xmlns:t=\"{trust_ns}\">{inner}\
         </t:RequestSecurityTokenResponse>"
    );
    if !trust13 {
        return model::hold(
            "wsfed.RequestSecurityTokenResponse",
            one,
            WHAT,
            None,
        );
    }
    const COLLECTION: &str = "wsfed.RequestSecurityTokenResponseCollection";
    let all = format!(
        "<t:RequestSecurityTokenResponseCollection xmlns:t=\"{trust_ns}\">{}\
         </t:RequestSecurityTokenResponseCollection>",
        model::children(COLLECTION, &[("response", &one)])
    );
    model::hold(COLLECTION, all, WHAT, None)
}
