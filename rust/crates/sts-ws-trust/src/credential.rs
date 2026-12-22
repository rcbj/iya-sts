// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE A CREDENTIAL IS READ FROM, and nothing about whether it is good
//! (`ws-trust/wstrust.ts`).
//!
//! A WS-Trust request routinely carries several identities: the
//! requester's, in `wsse:Security`; the subject in `wst:OnBehalfOf` or
//! `wst:ActAs`; the token being renewed, validated or cancelled. All of
//! them are the same elements, so "the first in document order" is not "who
//! is asking". Two rules hold it:
//!
//! * a requester's credential is looked for in the first `Security` element,
//!   and in the whole document only when there is none
//!   ([`requester_claim`]);
//! * an element inside one that holds ANOTHER PARTY'S token (the model's
//!   `anotherPartys`) is never the requester's, wherever the search began.
//!
//! FOUND IS NOT VERIFIED. Everything a request says of who somebody is
//! comes out as an [`Unverified`], which has one way in and one way out,
//! [`Unverified::claimed`]: it is not a string, cannot be compared, printed
//! or converted, and nothing in this crate turns one into an accepted
//! identity. The slice that verifies must build its own type, from its own
//! check.
//!
//! ```compile_fail
//! use sts_ws_trust::credential::{requester_claim, RequesterClaim};
//! fn authenticated(_username: &str) {}
//! let doc = sts_xml::dom::Document::new();
//! if let Some(RequesterClaim::UsernameToken { username, .. }) =
//!     requester_claim(&doc)
//! {
//!     authenticated(&username);
//! }
//! ```
//!
//! ```compile_fail
//! let doc = sts_xml::dom::Document::new();
//! let seat = sts_ws_trust::credential::delegation_claim(&doc).unwrap();
//! println!("{}", seat.saml.named);
//! ```

use std::fmt;

use sts_xml::dom::{Document, NodeId};

use crate::capabilities::KERBEROS_TYPES;
use crate::model::{child_names, term};
use crate::request::{first_by_local, text_by_local, text_of, trimmed_text};
use crate::xml_format::{js_space, js_trim};

/// What a request CLAIMS and nobody has checked.
pub struct Unverified<T>(T);

impl<T> Unverified<T> {
    /// Marks something read off a request.
    fn new(value: T) -> Unverified<T> {
        Unverified(value)
    }

    /// The claim, for the code that verifies it. A caller that uses this as
    /// an identity has authenticated nobody.
    // A hot path of every verifier, and one field: no span.
    pub fn claimed(&self) -> &T {
        &self.0
    }
}

/// A claim may be a password or a bearer token: its value is never printed.
impl<T> fmt::Debug for Unverified<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Unverified(..)")
    }
}

/// A SAML assertion, of either version.
#[derive(Debug)]
pub struct AssertionClaim {
    /// The element, which is what a verifier is given: the document can
    /// hold several assertions.
    pub element: NodeId,
    /// The first NameID in it, else the first NameIdentifier; empty when it
    /// names nobody.
    pub named: Unverified<String>,
    /// `assertionIdOf()`: SAML 2.0's `ID`, else SAML 1.1's `AssertionID`.
    pub id: Unverified<String>,
    /// `delegatedAudiences()`: who it says it is for.
    pub audiences: Unverified<Vec<String>>,
}

/// A JWT in the `wsse:BinarySecurityToken` this service's own answer
/// carries one in.
#[derive(Debug)]
pub struct JwtClaim {
    pub element: NodeId,
    pub token: Unverified<String>,
}

/// An AP-REQ in a `wsse:BinarySecurityToken` of one of the Kerberos Token
/// Profile 1.1's six types.
#[derive(Debug)]
pub struct KerberosClaim {
    pub element: NodeId,
    /// The ValueType as it is written.
    pub value_type: String,
    /// `kerberosTextOf()`: the token without its white space, by which its
    /// verdict is kept.
    pub token: Unverified<String>,
    /// Whether it is in the seat of another party.
    pub another_partys: bool,
}

/// The requester's credential in the message, by the kind that is asked
/// first.
#[derive(Debug)]
pub enum RequesterClaim {
    UsernameToken {
        element: NodeId,
        username: Unverified<String>,
        /// VERBATIM (#1466, ASVS 5.0.0 6.2.8): what the person typed,
        /// spaces included.
        password: Unverified<String>,
    },
    /// A UsernameToken without a name or without a password, which is
    /// refused (`STS-WSTRUST-0002`) and never passed over for the next kind.
    IncompleteUsernameToken {
        element: NodeId,
        username: Unverified<String>,
    },
    Assertion(AssertionClaim),
    Jwt(JwtClaim),
    Kerberos(KerberosClaim),
}

/// Which element delegates. They are two mechanisms and not two spellings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelegationElement {
    /// WS-Trust 1.3 section 9.2: a token ABOUT somebody. Impersonation.
    OnBehalfOf,
    /// WS-Trust 1.4 section 9.3: the token also says who acts. Delegation.
    ActAs,
}

impl DelegationElement {
    /// The element's local name.
    // A hot path of every reader, and one constant: no span.
    pub fn name(self) -> &'static str {
        match self {
            DelegationElement::OnBehalfOf => "OnBehalfOf",
            DelegationElement::ActAs => "ActAs",
        }
    }
}

/// The token delegated with, by the kind that is asked first: an assertion
/// inside wins over any BinarySecurityToken beside it.
#[derive(Debug)]
pub enum DelegatedToken {
    Assertion(AssertionClaim),
    Kerberos(KerberosClaim),
    Jwt(JwtClaim),
    /// No token this service reads. Product refuses it
    /// (`STS-WSTRUST-0008`); development believes [`SamlSeat::named`].
    None,
}

/// One party an assertion says already acted, least to most recent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegate {
    pub name_id: String,
    pub format: String,
    pub instant: String,
}

/// What the seat holds in SAML's vocabulary, read from the whole of the
/// element.
#[derive(Debug)]
pub struct SamlSeat {
    /// The first NameID, else the first NameIdentifier; empty for none.
    pub named: Unverified<String>,
    /// `delegatedTokenId()`: the assertion's identifier, else the
    /// KeyIdentifier naming one; empty for neither.
    pub token_id: Unverified<String>,
    /// `delegatedAudiences()`.
    pub audiences: Unverified<Vec<String>>,
    /// `delegatedDelegates()`.
    pub delegates: Unverified<Vec<Delegate>>,
}

/// The subject a request delegates for.
#[derive(Debug)]
pub struct DelegationClaim {
    pub element: DelegationElement,
    pub node: NodeId,
    /// Whether the request carries both elements, which is refused in every
    /// mode (`STS-WSTRUST-0025`); `element` is then OnBehalfOf.
    pub both: bool,
    pub token: DelegatedToken,
    pub saml: SamlSeat,
}

/// A Kerberos token as a signature's KeyInfo names it.
#[derive(Clone, Copy, Debug)]
pub enum KerberosReference<'a> {
    /// By the BinarySecurityToken's text.
    Token(&'a str),
    /// By its `#Kerberosv5APREQSHA1` key identifier.
    KeyIdentifier(&'a str),
}

/// `insideAnotherPartysToken(node)`: whether an element above this one
/// holds another party's token.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn inside_another_partys_token(doc: &Document, node: NodeId) -> bool {
    let holders = holders();
    let mut above = doc.parent(node);
    while let Some(id) = above {
        if holds(doc, id, &holders) {
            return true;
        }
        above = doc.parent(id);
    }
    false
}

/// The elements of a request that hold somebody else's token.
fn holders() -> Vec<&'static str> {
    child_names("wst.RequestSecurityToken", "anotherPartys")
}

fn holds(doc: &Document, node: NodeId, holders: &[&str]) -> bool {
    doc.element(node)
        .is_some_and(|e| holders.contains(&e.local.as_str()))
}

/// Every element of this name under `root` that is the REQUESTER'S own, in
/// document order: one walk that does not go into another party's.
fn owned_by_requester(doc: &Document, root: NodeId, name: &str) -> Vec<NodeId> {
    let holders = holders();
    if holds(doc, root, &holders) || inside_another_partys_token(doc, root) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut stack: Vec<NodeId> =
        doc.children(root).iter().rev().copied().collect();
    while let Some(id) = stack.pop() {
        if doc.element(id).is_some_and(|e| e.local == name) {
            out.push(id);
        }
        if !holds(doc, id, &holders) {
            stack.extend(doc.children(id).iter().rev());
        }
    }
    out
}

/// `firstOwnedByRequester(root, name)`.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn first_owned_by_requester(
    doc: &Document,
    root: NodeId,
    name: &str,
) -> Option<NodeId> {
    owned_by_requester(doc, root, name).first().copied()
}

/// `credentialScope(doc)`: the FIRST `Security` element, and only that one;
/// the whole document when there is none, which is safe because what is
/// inside another party's token is skipped either way.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn credential_scope(doc: &Document) -> NodeId {
    first_by_local(doc, Document::ROOT, "Security").unwrap_or(Document::ROOT)
}

/// `NameID`, else `NameIdentifier`, under an element, trimmed.
fn named_in(doc: &Document, root: NodeId) -> String {
    first_by_local(doc, root, "NameID")
        .or_else(|| first_by_local(doc, root, "NameIdentifier"))
        .map(|n| trimmed_text(doc, n))
        .unwrap_or_default()
}

/// An attribute's value, empty for none.
fn attribute<'a>(doc: &'a Document, node: NodeId, name: &str) -> &'a str {
    doc.element(node).and_then(|e| e.attr(name)).unwrap_or("")
}

/// `assertionIdOf(assertion)`.
fn assertion_id(doc: &Document, assertion: NodeId) -> &str {
    match attribute(doc, assertion, "ID") {
        "" => attribute(doc, assertion, "AssertionID"),
        id => id,
    }
}

fn assertion_claim(doc: &Document, element: NodeId) -> AssertionClaim {
    AssertionClaim {
        element,
        named: Unverified::new(named_in(doc, element)),
        id: Unverified::new(assertion_id(doc, element).to_string()),
        audiences: Unverified::new(audiences_in(doc, element)),
    }
}

/// The elements of this name below a root, the root never one of them.
fn below<'a>(
    doc: &'a Document,
    root: NodeId,
    name: &'a str,
) -> impl Iterator<Item = NodeId> + 'a {
    doc.descendants(root).into_iter().filter(move |&n| {
        n != root && doc.element(n).is_some_and(|e| e.local == name)
    })
}

/// `delegatedAudiences()`: every Audience, trimmed, once each.
fn audiences_in(doc: &Document, root: NodeId) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    below(doc, root, "Audience")
        .map(|n| trimmed_text(doc, n))
        .filter(|one| !one.is_empty() && seen.insert(one.clone()))
        .collect()
}

/// `delegatedDelegates()`: SAML 2.0's Delegation Restriction, and where it
/// names nobody the SAML 1.1 attribute this service writes in its place,
/// which carries no instant (#522).
fn delegates_in(doc: &Document, root: NodeId) -> Vec<Delegate> {
    let restriction = term("saml2.condition", "delegationNamespace");
    let mut out = Vec::new();
    for one in below(doc, root, "Delegate") {
        let ns = doc.element(one).and_then(|e| e.ns.as_deref());
        if ns != Some(restriction) {
            continue;
        }
        let Some(name) = first_by_local(doc, one, "NameID") else {
            continue;
        };
        let name_id = trimmed_text(doc, name);
        if !name_id.is_empty() {
            out.push(Delegate {
                name_id,
                format: attribute(doc, name, "Format").to_string(),
                instant: attribute(doc, one, "DelegationInstant").to_string(),
            });
        }
    }
    if !out.is_empty() {
        return out;
    }
    let name = term("wst.delegates", "attributeName");
    let namespace = term("wst.delegates", "attributeNamespace");
    for one in below(doc, root, "Attribute") {
        if attribute(doc, one, "AttributeName") != name
            || attribute(doc, one, "AttributeNamespace") != namespace
        {
            continue;
        }
        out.extend(
            below(doc, one, "AttributeValue")
                .map(|value| trimmed_text(doc, value))
                .filter(|name_id| !name_id.is_empty())
                .map(|name_id| Delegate {
                    name_id,
                    format: String::new(),
                    instant: String::new(),
                }),
        );
    }
    out
}

/// `delegatedTokenId()`.
fn token_id_in(doc: &Document, root: NodeId) -> String {
    let id = first_by_local(doc, root, "Assertion")
        .map(|a| js_trim(assertion_id(doc, a)).to_string())
        .unwrap_or_default();
    if id.is_empty() {
        text_by_local(doc, root, "KeyIdentifier")
    } else {
        id
    }
}

/// A BinarySecurityToken of the JWT type, compared exactly.
fn is_jwt(doc: &Document, node: NodeId) -> bool {
    attribute(doc, node, "ValueType") == term("wst.tokenType", "jwt")
}

fn jwt_claim(doc: &Document, element: NodeId) -> JwtClaim {
    JwtClaim {
        element,
        token: Unverified::new(trimmed_text(doc, element)),
    }
}

/// `Krb5Tokens.isType()`: one of the profile's six, white space around it
/// allowed.
#[tracing::instrument(level = "debug")]
pub fn is_kerberos_type(uri: &str) -> bool {
    KERBEROS_TYPES.contains(&js_trim(uri))
}

fn kerberos_claim(
    doc: &Document,
    element: NodeId,
    another_partys: bool,
) -> KerberosClaim {
    let text: String = text_of(doc, element)
        .chars()
        .filter(|&c| !js_space(c))
        .collect();
    KerberosClaim {
        element,
        value_type: attribute(doc, element, "ValueType").to_string(),
        token: Unverified::new(text),
        another_partys,
    }
}

fn first_kerberos_in(doc: &Document, root: NodeId) -> Option<KerberosClaim> {
    below(doc, root, "BinarySecurityToken")
        .find(|&n| is_kerberos_type(attribute(doc, n, "ValueType")))
        .map(|n| kerberos_claim(doc, n, inside_another_partys_token(doc, n)))
}

/// The first Kerberos token below an element (`kerberosElementsIn()`), in
/// whichever seat that element is.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn kerberos_token_in(
    doc: &Document,
    root: NodeId,
) -> Option<KerberosClaim> {
    first_kerberos_in(doc, root)
}

/// EVERY Kerberos token of a request, in every seat: each is accepted
/// before anything of the request is decided, and accepting one spends it.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn kerberos_tokens(doc: &Document) -> Vec<KerberosClaim> {
    let own = owned_by_requester(doc, Document::ROOT, "BinarySecurityToken");
    let own: std::collections::HashSet<NodeId> = own.into_iter().collect();
    below(doc, Document::ROOT, "BinarySecurityToken")
        .filter(|&n| is_kerberos_type(attribute(doc, n, "ValueType")))
        .map(|n| kerberos_claim(doc, n, !own.contains(&n)))
        .collect()
}

/// The requester's own Kerberos tokens in the credential's scope.
fn requester_kerberos(
    doc: &Document,
) -> impl Iterator<Item = KerberosClaim> + '_ {
    owned_by_requester(doc, credential_scope(doc), "BinarySecurityToken")
        .into_iter()
        .filter(|&n| is_kerberos_type(attribute(doc, n, "ValueType")))
        .map(|n| kerberos_claim(doc, n, false))
}

/// The locating half of `messageCredential()`: the requester's credential
/// IN THE MESSAGE, or `None` when it presented none. A UsernameToken, an
/// assertion, a JWT, then a Kerberos token: one kind is asked, and a claim
/// that fails is never passed over for the next.
///
/// A WS-Security signature is asked before any of them and a TLS client
/// certificate after; neither is an element that names the requester.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn requester_claim(doc: &Document) -> Option<RequesterClaim> {
    let scope = credential_scope(doc);
    if let Some(element) = first_owned_by_requester(doc, scope, "UsernameToken")
    {
        let username = text_by_local(doc, element, "Username");
        let password = first_by_local(doc, element, "Password")
            .map(|p| text_of(doc, p))
            .unwrap_or_default();
        return Some(if username.is_empty() || password.is_empty() {
            RequesterClaim::IncompleteUsernameToken {
                element,
                username: Unverified::new(username),
            }
        } else {
            RequesterClaim::UsernameToken {
                element,
                username: Unverified::new(username),
                password: Unverified::new(password),
            }
        });
    }
    if let Some(element) = first_owned_by_requester(doc, scope, "Assertion") {
        return Some(RequesterClaim::Assertion(assertion_claim(doc, element)));
    }
    let jwt = owned_by_requester(doc, scope, "BinarySecurityToken")
        .into_iter()
        .find(|&n| is_jwt(doc, n));
    if let Some(element) = jwt {
        return Some(RequesterClaim::Jwt(jwt_claim(doc, element)));
    }
    requester_kerberos(doc).next().map(RequesterClaim::Kerberos)
}

/// The locating half of `delegatedSubject()`: whom the request delegates
/// for, or `None` when it delegates nothing. It says nothing about the
/// requester, and [`requester_claim`] nothing about this.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn delegation_claim(doc: &Document) -> Option<DelegationClaim> {
    let obo = first_by_local(doc, Document::ROOT, "OnBehalfOf");
    let act_as = first_by_local(doc, Document::ROOT, "ActAs");
    let (element, node) = match (obo, act_as) {
        (Some(node), _) => (DelegationElement::OnBehalfOf, node),
        (None, Some(node)) => (DelegationElement::ActAs, node),
        (None, None) => return None,
    };
    let token = if let Some(inner) = first_by_local(doc, node, "Assertion") {
        DelegatedToken::Assertion(assertion_claim(doc, inner))
    } else if let Some(ticket) = first_kerberos_in(doc, node) {
        DelegatedToken::Kerberos(ticket)
    } else if let Some(jwt) =
        below(doc, node, "BinarySecurityToken").find(|&n| is_jwt(doc, n))
    {
        DelegatedToken::Jwt(jwt_claim(doc, jwt))
    } else {
        DelegatedToken::None
    };
    Some(DelegationClaim {
        element,
        node,
        both: obo.is_some() && act_as.is_some(),
        token,
        saml: SamlSeat {
            named: Unverified::new(named_in(doc, node)),
            token_id: Unverified::new(token_id_in(doc, node)),
            audiences: Unverified::new(audiences_in(doc, node)),
            delegates: Unverified::new(delegates_in(doc, node)),
        },
    })
}

/// Whom the token in a `wst:RenewTarget` names, empty for nobody. THE TOKEN
/// SAID IT and nobody presented it: a Renew with no credential, which only
/// development answers, takes the SUBJECT of its answer from here, and it is
/// never an authentication.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn renew_target_name(doc: &Document) -> Unverified<String> {
    Unverified::new(
        first_by_local(doc, Document::ROOT, "RenewTarget")
            .map(|target| named_in(doc, target))
            .unwrap_or_default(),
    )
}

/// `signedBodyOf(doc)`: THE Body, the Envelope's own child, which is the
/// element a signature is held to by position. A Body anywhere else is not
/// it.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn signed_body_of(doc: &Document) -> Option<NodeId> {
    doc.child_by_local(doc.document_element()?, "Body")
}

/// `partsOutsideSignedBody(doc)`: the parts this service reads off the whole
/// document that are not inside [`signed_body_of`], by name, in the model's
/// order. A signed request with any is refused (`STS-WSTRUST-0046`): an
/// unsigned RequestSecurityToken in a header would be read first.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn parts_outside_signed_body(doc: &Document) -> Vec<&'static str> {
    let body = signed_body_of(doc);
    let mut outside = std::collections::HashSet::new();
    let mut stack = vec![Document::ROOT];
    while let Some(id) = stack.pop() {
        if Some(id) == body {
            continue;
        }
        if let Some(e) = doc.element(id) {
            outside.insert(e.local.as_str());
        }
        stack.extend(doc.children(id));
    }
    ["RequestSecurityToken"]
        .into_iter()
        .chain(child_names("wst.RequestSecurityToken", "inSignedBody"))
        .filter(|name| outside.contains(name))
        .collect()
}

/// The Kerberos token a signature's KeyInfo names, among the REQUESTER'S
/// own in the credential's scope; `None` is refused (`STS-WSTRUST-0069`).
/// `key_identifier_of` is `sts-crypto`'s, over a token's text.
#[tracing::instrument(level = "debug", skip_all)]
pub fn kerberos_token_named(
    doc: &Document,
    reference: KerberosReference<'_>,
    key_identifier_of: impl Fn(&str) -> String,
) -> Option<KerberosClaim> {
    let mut own = requester_kerberos(doc);
    own.find(|one| {
        let token = one.token.claimed().as_str();
        match reference {
            KerberosReference::Token(text) => token == text,
            KerberosReference::KeyIdentifier(id) => {
                key_identifier_of(token) == id
            }
        }
    })
}
