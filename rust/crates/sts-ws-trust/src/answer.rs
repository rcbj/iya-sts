// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ANSWERS OF `POST /sts` (`ws-trust/wstrust.ts`): one
//! RequestSecurityTokenResponse per operation, in the envelope and the
//! trust namespace of the request.
//!
//! EACH VERSION ANSWERS IN ITS OWN SCHEMA'S ELEMENTS (#188). 1.3 and 1.4
//! answer an Issue with a collection and a `Final` action; the pre-OASIS
//! versions with the response itself and the operation's own action; and
//! May 2004 spells the reference `RequestedTokenReference`.
//!
//! A token and what identifies it arrive built: nothing here mints, signs
//! or encrypts, and the answer still has to be sealed where the application
//! asks for it.

use crate::model::{
    attributes, children, escape, message_element, relative, term,
};
use crate::soap::{envelope, pre_oasis, SoapVersion};

/// The operations that have an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answered {
    Issue,
    Renew,
    Validate,
    Cancel,
}

/// `answerAction(op, trustNs)`: the `wsa:Action` of an answer, as the
/// request's version names it. The WSDL states the same.
#[tracing::instrument(level = "debug")]
pub fn answer_action(op: Answered, trust_ns: &str) -> String {
    let (own, last) = match op {
        Answered::Issue => ("issue", "issueFinal"),
        Answered::Renew => ("renew", "renewFinal"),
        Answered::Validate => ("validate", "validateFinal"),
        Answered::Cancel => ("cancel", "cancelFinal"),
    };
    let name = if pre_oasis(trust_ns) { own } else { last };
    relative("wst.action", name, trust_ns)
}

/// How an answer names the token it carries (WSS 1.0 section 7): by a
/// KeyIdentifier in a SecurityTokenReference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenReference<'a> {
    /// A SAML 2.0 assertion's ID.
    Saml2(&'a str),
    /// A SAML 1.1 assertion's AssertionID.
    Saml11(&'a str),
    /// A Kerberos token's key identifier (Kerberos Token Profile 1.1
    /// section 3.2), which is also referred to from outside the answer.
    Kerberos(&'a str),
}

const KERBEROS_KEY_IDENTIFIER: &str = "http://docs.oasis-open.org/wss/\
     oasis-wss-kerberos-token-profile-1.1#Kerberosv5APREQSHA1";
pub(crate) const BASE64: &str = "http://docs.oasis-open.org/wss/2004/01/\
     oasis-200401-wss-soap-message-security-1.0#Base64Binary";

impl TokenReference<'_> {
    /// `tokenReference(valueType, encodingType, keyIdentifier)`.
    #[tracing::instrument(level = "debug")]
    pub fn element(&self) -> String {
        let (value_type, encoding, id) = match self {
            TokenReference::Saml2(id) => {
                (term("wsse.valueType", "samlId"), "", id)
            }
            TokenReference::Saml11(id) => {
                (term("wsse.valueType", "samlAssertionId"), "", id)
            }
            TokenReference::Kerberos(id) => {
                (KERBEROS_KEY_IDENTIFIER, BASE64, id)
            }
        };
        let named = attributes(
            "wsse.KeyIdentifier",
            &[("valueType", value_type), ("encodingType", encoding)],
        );
        let identifier = format!(
            "<wsse:KeyIdentifier{named}>{}</wsse:KeyIdentifier>",
            escape(id)
        );
        format!(
            "<wsse:SecurityTokenReference xmlns:wsse=\"{}\">{}\
             </wsse:SecurityTokenReference>",
            term("wsse.namespace", "secext"),
            children(
                "wsse.SecurityTokenReference",
                &[("keyIdentifier", &identifier)]
            )
        )
    }

    /// `requestedReference('attached', …)`, spelled as the request's
    /// version spells it.
    #[tracing::instrument(level = "debug")]
    pub fn attached(&self, trust_ns: &str) -> String {
        let id = "wst.RequestedAttachedReference";
        let element = if trust_ns == term("wst.namespace", "trust2004") {
            "RequestedTokenReference"
        } else {
            message_element(id)
        };
        self.requested(id, element)
    }

    /// `requestedReference('unattached', …)`.
    #[tracing::instrument(level = "debug")]
    pub fn unattached(&self) -> String {
        let id = "wst.RequestedUnattachedReference";
        self.requested(id, message_element(id))
    }

    fn requested(&self, id: &str, element: &str) -> String {
        let reference = self.element();
        format!(
            "<wst:{element}>{}</wst:{element}>",
            children(id, &[("securityTokenReference", &reference)])
        )
    }
}

/// `jwtTokenFrom()`'s element: a JWT in a BinarySecurityToken, which is
/// also the only thing a JWT is read back from.
#[tracing::instrument(level = "debug", skip_all)]
pub fn jwt_element(token: &str) -> String {
    format!(
        "<wsse:BinarySecurityToken xmlns:wsse=\"{}\"{}>{token}\
         </wsse:BinarySecurityToken>",
        term("wsse.namespace", "secext"),
        attributes(
            "wsse.BinarySecurityToken",
            &[("valueType", term("wsse.valueType", "jwt"))]
        )
    )
}

/// A token already built, and what the answer says of it.
#[derive(Clone, Copy)]
pub struct IssuedToken<'a> {
    pub token_type: &'a str,
    /// The token's own element.
    pub xml: &'a str,
    /// `None` for a JWT, which carries no reference.
    pub reference: Option<TokenReference<'a>>,
    /// A `wst:RequestedProofToken` element, empty for a bearer token.
    pub proof: &'a str,
    pub created: &'a str,
    pub expires: &'a str,
}

/// A bearer token and a proof key are never printed.
impl std::fmt::Debug for IssuedToken<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token_type", &self.token_type)
            .finish_non_exhaustive()
    }
}

/// `response(trustNs, parts)`: one RSTR in the request's trust namespace.
fn response(trust_ns: &str, parts: &[(&str, &str)]) -> String {
    format!(
        "<wst:RequestSecurityTokenResponse xmlns:wst=\"{trust_ns}\">{}\
         </wst:RequestSecurityTokenResponse>",
        children("wst.RequestSecurityTokenResponse", parts)
    )
}

/// The `wsp:AppliesTo` of an answer; empty for no audience.
fn applies_to(audience: &str) -> String {
    if audience.is_empty() {
        return String::new();
    }
    let address = format!("<wsa:Address>{}</wsa:Address>", escape(audience));
    let endpoint = format!(
        "<wsa:EndpointReference>{}</wsa:EndpointReference>",
        children("wsa.EndpointReference", &[("address", &address)])
    );
    format!(
        "<wsp:AppliesTo xmlns:wsp=\"{}\" xmlns:wsa=\"{}\">{}\
         </wsp:AppliesTo>",
        term("wsp.namespace", "policy"),
        term("wsa.namespace", "addressing"),
        children("wsp.AppliesTo", &[("endpointReference", &endpoint)])
    )
}

/// The message `finishIssue()` builds: a token issued or renewed, before it
/// is sealed. `renewed` is a Renew; every other operation that issues is an
/// Issue.
#[tracing::instrument(level = "debug", skip(token))]
pub fn issued(
    version: SoapVersion,
    trust_ns: &str,
    renewed: bool,
    audience: &str,
    token: &IssuedToken<'_>,
) -> String {
    let created = format!("<wsu:Created>{}</wsu:Created>", token.created);
    let expires = format!("<wsu:Expires>{}</wsu:Expires>", token.expires);
    let lifetime = format!(
        "<wst:Lifetime xmlns:wsu=\"{}\">{}</wst:Lifetime>",
        term("wsse.namespace", "utility"),
        children(
            "wst.Lifetime",
            &[("created", &created), ("expires", &expires)]
        )
    );
    let token_type =
        format!("<wst:TokenType>{}</wst:TokenType>", token.token_type);
    let requested = format!(
        "<wst:RequestedSecurityToken>{}</wst:RequestedSecurityToken>",
        token.xml
    );
    let key_type = format!(
        "<wst:KeyType>{}</wst:KeyType>",
        relative("wst.keyType", "bearer", trust_ns)
    );
    let attached = token
        .reference
        .map_or(String::new(), |one| one.attached(trust_ns));
    let unattached = match token.reference {
        Some(one @ TokenReference::Kerberos(_)) => one.unattached(),
        _ => String::new(),
    };
    let audience = applies_to(audience);
    let parts: [(&str, &str); 8] = [
        ("tokenType", &token_type),
        ("requestedSecurityToken", &requested),
        ("requestedProofToken", token.proof),
        ("appliesTo", &audience),
        ("lifetime", &lifetime),
        ("keyType", &key_type),
        ("requestedAttachedReference", &attached),
        ("requestedUnattachedReference", &unattached),
    ];
    let body = if renewed || pre_oasis(trust_ns) {
        response(trust_ns, &parts)
    } else {
        // The collection declares the prefix, and its response does not.
        let one = format!(
            "<wst:RequestSecurityTokenResponse>{}\
             </wst:RequestSecurityTokenResponse>",
            children("wst.RequestSecurityTokenResponse", &parts)
        );
        format!(
            "<wst:RequestSecurityTokenResponseCollection \
             xmlns:wst=\"{trust_ns}\">{}\
             </wst:RequestSecurityTokenResponseCollection>",
            children(
                "wst.RequestSecurityTokenResponseCollection",
                &[("response", &one)]
            )
        )
    };
    let op = if renewed {
        Answered::Renew
    } else {
        Answered::Issue
    };
    envelope(version, &answer_action(op, trust_ns), &body)
}

/// The answer of a Validate: a `wst:Status`, whose refusal is a status of
/// invalid in a 200 and never a fault.
#[tracing::instrument(level = "debug")]
pub fn validated(
    version: SoapVersion,
    trust_ns: &str,
    valid: bool,
    reason: &str,
) -> String {
    let status = |name| relative("wst.status", name, trust_ns);
    let code = format!(
        "<wst:Code>{}</wst:Code>",
        status(if valid { "valid" } else { "invalid" })
    );
    let reason = format!("<wst:Reason>{}</wst:Reason>", escape(reason));
    let token_type =
        format!("<wst:TokenType>{}</wst:TokenType>", status("tokenType"));
    let status = format!(
        "<wst:Status>{}</wst:Status>",
        children("wst.Status", &[("code", &code), ("reason", &reason)])
    );
    let body =
        response(trust_ns, &[("tokenType", &token_type), ("status", &status)]);
    let action = answer_action(Answered::Validate, trust_ns);
    envelope(version, &action, &body)
}

/// The answer of a Cancel. May 2004 defines none, and is refused before
/// this ([`crate::request::Rst::refusal`]).
#[tracing::instrument(level = "debug")]
pub fn cancelled(version: SoapVersion, trust_ns: &str) -> String {
    let body = response(
        trust_ns,
        &[("requestedTokenCancelled", "<wst:RequestedTokenCancelled/>")],
    );
    let action = answer_action(Answered::Cancel, trust_ns);
    envelope(version, &action, &body)
}
