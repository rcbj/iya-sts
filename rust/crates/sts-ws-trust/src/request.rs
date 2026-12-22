// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A RequestSecurityToken ASKS FOR (`handleRst()` and its door in
//! `ws-trust/wstrust.ts`): the operation, the token, the AppliesTo, the
//! lifetime and the targets, each read by local name wherever it stands in
//! the document, as every version of WS-Trust spells them.
//!
//! A signed request is read only once every one of those elements is known
//! to be inside the signed Body
//! ([`crate::credential::parts_outside_signed_body`]). WHO asks, and for
//! whom, is [`crate::credential`]'s.
//!
//! `wst:KeyType` is not read: every token here is a bearer token, and the
//! answer states what was issued and not what was asked (#747).

use sts_core::errors::{codes, ErrorCode};
use sts_saml::request::parse_xml;
use sts_xml::dom::{Document, NodeId, NodeKind};

use crate::credential::{
    delegation_claim, kerberos_token_in, KerberosClaim, RequesterClaim,
};
use crate::model::{term, terms_of};
use crate::soap::{trust_ns_of, Refusal, TrustFault};
use crate::xml_format::js_trim;

/// `validation.parseXml(body, 'request')`: the request, or why it is not
/// one. The document has ONE root and no text beside it, as XML 1.0
/// section 2.1 has it and as Node's parser refuses: every reader here
/// searches the whole document, and a second root would be searched too.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse(body: &str) -> Result<Document, String> {
    let doc = parse_xml(body, "request")?;
    let top = doc.children(Document::ROOT).iter();
    let stray = top.clone().any(|&n| match doc.kind(n) {
        NodeKind::Text(t) => !js_trim(t).is_empty(),
        _ => false,
    });
    let roots = top.filter(|&&n| doc.element(n).is_some()).count();
    if stray || roots != 1 {
        return Err("the request is not well-formed XML: a document has one \
                    root element and no text outside it"
            .to_string());
    }
    Ok(doc)
}

/// `helpers.firstByLocal(root, name)`: the first DESCENDANT with this local
/// name, in any namespace; never the root itself.
// A hot path of every reader: no span.
pub fn first_by_local(
    doc: &Document,
    root: NodeId,
    name: &str,
) -> Option<NodeId> {
    let mut stack: Vec<NodeId> =
        doc.children(root).iter().rev().copied().collect();
    while let Some(id) = stack.pop() {
        if doc.element(id).is_some_and(|e| e.local == name) {
            return Some(id);
        }
        stack.extend(doc.children(id).iter().rev());
    }
    None
}

/// An element's `textContent`. It holds no call per level, so a document
/// nested as deep as its size allows costs a walk and not the stack.
// A hot path of every reader: no span.
pub(crate) fn text_of(doc: &Document, node: NodeId) -> String {
    let mut out = String::new();
    let mut stack = vec![node];
    while let Some(id) = stack.pop() {
        match doc.kind(id) {
            NodeKind::Text(t) | NodeKind::CData(t) => out.push_str(t),
            _ => stack.extend(doc.children(id).iter().rev()),
        }
    }
    out
}

/// An element's text without the white space around it.
// A hot path of every reader: no span.
pub(crate) fn trimmed_text(doc: &Document, node: NodeId) -> String {
    js_trim(&text_of(doc, node)).to_string()
}

/// `helpers.textByLocal(root, name)`: '' for no such element.
// A hot path of every reader: no span.
pub fn text_by_local(doc: &Document, root: NodeId, name: &str) -> String {
    first_by_local(doc, root, name)
        .map(|n| trimmed_text(doc, n))
        .unwrap_or_default()
}

/// The operation, from the LAST path segment of the RequestType, so any
/// version's namespace works.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Issue,
    Renew,
    Validate,
    Cancel,
    /// Any other, by its segment in lower case; empty for no RequestType.
    /// It is answered as an Issue.
    Other(String),
}

impl Operation {
    /// The operation a RequestType names.
    #[tracing::instrument(level = "debug")]
    pub fn of(request_type: &str) -> Operation {
        let last = request_type.rsplit('/').next().unwrap_or("");
        match last.to_lowercase().as_str() {
            "issue" => Operation::Issue,
            "renew" => Operation::Renew,
            "validate" => Operation::Validate,
            "cancel" => Operation::Cancel,
            other => Operation::Other(other.to_string()),
        }
    }

    /// The segment, as a log line or a sign-in names it.
    #[tracing::instrument(level = "debug")]
    pub fn name(&self) -> &str {
        match self {
            Operation::Issue => "issue",
            Operation::Renew => "renew",
            Operation::Validate => "validate",
            Operation::Cancel => "cancel",
            Operation::Other(name) => name,
        }
    }

    /// Whether it ends in a token: everything but Validate and Cancel.
    #[tracing::instrument(level = "debug")]
    pub fn issues(&self) -> bool {
        !matches!(self, Operation::Validate | Operation::Cancel)
    }
}

/// The lifetime a token is issued for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetime {
    pub minutes: i64,
    /// What was asked, where the ceiling shortened it.
    pub shortened_from: Option<i64>,
}

/// What a Validate was handed.
#[derive(Debug)]
pub enum ValidateTarget {
    /// No target, or one with nothing in it: an invalid Status
    /// (`STS-WSTRUST-0014`).
    Empty,
    /// Valid when the acceptor accepted it, else `STS-WSTRUST-0068`.
    Kerberos(KerberosClaim),
    /// An assertion, a BinarySecurityToken or any text.
    Present,
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rst {
    /// The namespace the answer echoes.
    pub trust_ns: String,
    pub operation: Operation,
    /// The TokenType as it was asked, empty for none.
    pub token_type_asked: String,
    /// The AppliesTo's address, else its whole text: `None` with no
    /// AppliesTo, and empty for one that names nothing.
    pub applies_to: Option<String>,
    /// The Created and Expires of a Lifetime that has both.
    pub lifetime: Option<(String, String)>,
    /// `wst:Forwardable`, true unless it says otherwise.
    pub forwardable: bool,
    /// `wst:Delegatable`, false unless it says otherwise.
    pub delegatable: bool,
}

impl Rst {
    /// Reads a request whose encrypted elements are open.
    #[tracing::instrument(level = "debug", skip(doc))]
    pub fn read(doc: &Document) -> Rst {
        let text = |name| text_by_local(doc, Document::ROOT, name);
        let applies_to =
            first_by_local(doc, Document::ROOT, "AppliesTo").map(|el| {
                match text_by_local(doc, el, "Address") {
                    address if address.is_empty() => trimmed_text(doc, el),
                    address => address,
                }
            });
        let lifetime = first_by_local(doc, Document::ROOT, "Lifetime")
            .map(|el| {
                (
                    text_by_local(doc, el, "Created"),
                    text_by_local(doc, el, "Expires"),
                )
            })
            .filter(|(from, to)| !from.is_empty() && !to.is_empty());
        let forwardable = text("Forwardable").to_lowercase();
        let delegatable = text("Delegatable").to_lowercase();
        Rst {
            trust_ns: trust_ns_of(Some(doc)),
            operation: Operation::of(&text("RequestType")),
            token_type_asked: text("TokenType"),
            applies_to,
            lifetime,
            forwardable: forwardable != "false" && forwardable != "0",
            delegatable: delegatable == "true" || delegatable == "1",
        }
    }

    /// The audience, empty when the request names none.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn audience(&self) -> &str {
        self.applies_to.as_deref().unwrap_or("")
    }

    /// THE LIFETIME ISSUED. The requestor's is a REQUEST (WS-Trust 1.4
    /// section 4.1), honoured up to `max_minutes` in every mode; with none,
    /// or one that ends before it starts, `default_minutes` under the same
    /// ceiling.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn lifetime(&self, default_minutes: i64, max_minutes: i64) -> Lifetime {
        let asked = self
            .lifetime
            .as_ref()
            .and_then(|(from, to)| Some(date_ms(to)? - date_ms(from)?))
            .filter(|ms| *ms > 0)
            // Math.round(), and never less than a minute.
            .map(|ms| ((ms + 30_000) / 60_000).max(1));
        match asked {
            Some(asked) if asked > max_minutes => {
                tracing::info!(
                    "wstrust: the request asked for a {asked}-minute token; \
                     it is issued for wstrust.maxTokenLifetimeMin, \
                     {max_minutes} minutes."
                );
                Lifetime {
                    minutes: max_minutes,
                    shortened_from: Some(asked),
                }
            }
            Some(minutes) => Lifetime {
                minutes,
                shortened_from: None,
            },
            None => Lifetime {
                minutes: default_minutes.min(max_minutes),
                shortened_from: None,
            },
        }
    }

    /// The refusals the message alone decides, once the requester is known
    /// and in the order they are asked: a Renew or a Cancel of a Kerberos
    /// token (#658), a Cancel in the version that defines none (#188), and
    /// both delegation elements in a request that issues (#186).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn refusal(&self, doc: &Document) -> Option<Refusal> {
        let (target, done) = match self.operation {
            Operation::Renew => ("RenewTarget", "renewed"),
            Operation::Cancel => ("CancelTarget", "cancelled"),
            _ => ("", ""),
        };
        let ticket = first_by_local(doc, Document::ROOT, target)
            .and_then(|el| kerberos_token_in(doc, el));
        let (code, reason) = if ticket.is_some() {
            (
                codes::STS_WSTRUST_0067,
                format!(
                    "A Kerberos token is not {done} by WS-Trust: its ticket \
                     is renewed at the KDC, and the AP-REQ around it was \
                     good once."
                ),
            )
        } else if self.operation == Operation::Cancel
            && self.trust_ns == term("wst.namespace", "trust2004")
        {
            (
                codes::STS_WSTRUST_0021,
                "WS-Trust 2004/04 defines no Cancel binding (no CancelTarget \
                 and no RequestedTokenCancelled); it was added in the \
                 2005/02 version."
                    .to_string(),
            )
        } else if self.operation.issues()
            && delegation_claim(doc).is_some_and(|d| d.both)
        {
            (
                codes::STS_WSTRUST_0025,
                "The request carries both <wst:OnBehalfOf> (impersonation) \
                 and <wst14:ActAs> (delegation); send one."
                    .to_string(),
            )
        } else {
            return None;
        };
        Some(Refusal {
            status: 500,
            code,
            fault: TrustFault::InvalidRequest,
            reason,
        })
    }
}

/// A UsernameToken without its name or its password.
#[tracing::instrument(level = "debug", skip_all)]
pub fn incomplete_credential(claim: &RequesterClaim) -> Option<Refusal> {
    matches!(claim, RequesterClaim::IncompleteUsernameToken { .. }).then(|| {
        Refusal {
            status: 500,
            code: codes::STS_WSTRUST_0002,
            fault: TrustFault::FailedAuthentication,
            reason: "UsernameToken requires a username and password."
                .to_string(),
        }
    })
}

/// `tokenTypeAsked(asked)`: the token issued for the one asked for. A JWT;
/// SAML 1.1 by either of its names; and anything else, an unknown URI
/// included, SAML 2.0. The Kerberos types are asked first, by
/// [`crate::credential::is_kerberos_type`].
#[tracing::instrument(level = "debug")]
pub fn token_type_issued(asked: &str) -> &'static str {
    let name = terms_of("wst.tokenType")
        .iter()
        .find(|t| t["value"].as_str() == Some(asked))
        .and_then(|t| t["aliasOf"].as_str().or(t["name"].as_str()));
    match name {
        Some("jwt") => term("wst.tokenType", "jwt"),
        Some("saml11") => term("wst.tokenType", "saml11"),
        _ => term("wst.tokenType", "saml2"),
    }
}

/// What a Validate is asked about.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn validate_target(doc: &Document) -> ValidateTarget {
    let Some(target) = first_by_local(doc, Document::ROOT, "ValidateTarget")
    else {
        return ValidateTarget::Empty;
    };
    if let Some(ticket) = kerberos_token_in(doc, target) {
        return ValidateTarget::Kerberos(ticket);
    }
    let present = first_by_local(doc, target, "Assertion").is_some()
        || first_by_local(doc, target, "BinarySecurityToken").is_some()
        || !trimmed_text(doc, target).is_empty();
    if present {
        ValidateTarget::Present
    } else {
        ValidateTarget::Empty
    }
}

/// What a Validate answers in its `wst:Status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validity {
    pub valid: bool,
    pub reason: String,
    /// The code of a status of invalid, which is delivered in a 200.
    pub code: Option<ErrorCode>,
}

impl ValidateTarget {
    /// The answer for this target. `ticket` is the acceptor's verdict on a
    /// Kerberos token, its refusal's sentence in the error, and `None` when
    /// it was not asked (`wstrust.acceptKerberos` is off).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn validity(&self, ticket: Option<Result<(), &str>>) -> Validity {
        let (code, reason) = match (self, ticket) {
            (ValidateTarget::Present, _) => (None, "The token is valid."),
            (ValidateTarget::Empty, _) => {
                (Some(codes::STS_WSTRUST_0014), "No token to validate.")
            }
            (ValidateTarget::Kerberos(_), Some(Ok(()))) => (
                None,
                "The Kerberos token is valid: its ticket was accepted under \
                 this service's key.",
            ),
            (ValidateTarget::Kerberos(_), Some(Err(why))) => {
                (Some(codes::STS_WSTRUST_0068), why)
            }
            (ValidateTarget::Kerberos(_), None) => (
                Some(codes::STS_WSTRUST_0068),
                "The Kerberos token was not checked: wstrust.acceptKerberos \
                 is off.",
            ),
        };
        Validity {
            valid: code.is_none(),
            reason: reason.to_string(),
            code,
        }
    }
}

/// `Date.parse()` of ECMAScript's own date format, which holds every
/// `xsd:dateTime` WS-Trust allows here: milliseconds, or `None` where it
/// answers NaN. A time with no zone is UTC. Node's also reads forms of V8's
/// own (`Tue, 01 Jan 2030`), which no version of WS-Trust allows: here such
/// a Lifetime is not one, and the setting's is issued. A hot path: no span.
pub(crate) fn date_ms(text: &str) -> Option<i64> {
    let (sign, rest) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..]),
        b'-' => (-1, &text[1..]),
        _ => (0, text),
    };
    let (date, time) = match rest.split_once('T') {
        Some((date, time)) => (date, Some(time)),
        None => (rest, None),
    };
    let mut parts = date.split('-');
    let year = digits(parts.next()?, if sign == 0 { 4 } else { 6 })?;
    if sign == -1 && year == 0 {
        return None;
    }
    let month = parts.next().map_or(Some(1), |p| digits(p, 2))?;
    let day = parts.next().map_or(Some(1), |p| digits(p, 2))?;
    let whole = parts.next().is_none()
        && (1..=12).contains(&month)
        && (1..=31).contains(&day);
    if !whole {
        return None;
    }
    let clock = time.map_or(Some(0), clock_ms)?;
    let year = if sign == -1 { -year } else { year };
    // Days from the civil date (Howard Hinnant's algorithm), March first.
    let (y, m) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y.div_euclid(400);
    let of_era = y - era * 400;
    let of_year = (153 * m + 2) / 5 + day - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100
        + of_year
        - 719_468;
    let ms = days * 86_400_000 + clock;
    // ECMAScript's time value ends a hundred million days either side.
    (ms.abs() <= 8_640_000_000_000_000).then_some(ms)
}

/// Exactly this many decimal digits.
fn digits(text: &str, count: usize) -> Option<i64> {
    (text.len() == count && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// `HH:mm[:ss[.sss]]` and its zone, less the zone's offset.
fn clock_ms(text: &str) -> Option<i64> {
    let (clock, offset) = if let Some(clock) = text.strip_suffix('Z') {
        (clock, 0)
    } else if let Some(at) = text.rfind(['+', '-']) {
        let (hour, minute) = text[at + 1..].split_once(':')?;
        let (hour, minute) = (digits(hour, 2)?, digits(minute, 2)?);
        if hour > 23 || minute > 59 {
            return None;
        }
        let minutes = hour * 60 + minute;
        let west = text.as_bytes()[at] == b'-';
        (&text[..at], if west { -minutes } else { minutes })
    } else {
        (text, 0)
    };
    let mut parts = clock.split(':');
    let hour = digits(parts.next()?, 2)?;
    let minute = digits(parts.next()?, 2)?;
    let (second, fraction) = match parts.next() {
        None => (0, ""),
        Some(s) => match s.split_once('.') {
            Some((_, "")) => return None,
            Some((whole, fraction)) => (digits(whole, 2)?, fraction),
            None => (digits(s, 2)?, ""),
        },
    };
    let read = parts.next().is_none()
        && fraction.bytes().all(|b| b.is_ascii_digit())
        && minute < 60
        && second < 60;
    let milli: i64 = if read {
        let three: String =
            fraction.chars().chain("000".chars()).take(3).collect();
        three.parse().ok()?
    } else {
        return None;
    };
    let ms = ((hour * 60 + minute) * 60 + second) * 1000 + milli;
    (ms <= 86_400_000).then_some(ms - offset * 60_000)
}
