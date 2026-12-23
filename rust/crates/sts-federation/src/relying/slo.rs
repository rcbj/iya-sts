// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SIGN-OUT THAT A BROWSER CARRIES, as it is read and as it is written
//! (`federation_slo.ts`): SAML 2.0's messages, whose sessions they name,
//! and what tells a partner that a session here has ended.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_registers::js;
use sts_registers::people::encode_uri_component;
use sts_saml::request::parse_xml;
use sts_xml::dom::{escape_attr, Document, NodeId};

use super::asks;
use super::assertion::instant;
use super::signout::Fresh;
use crate::record::Record;

const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const UNSPECIFIED: &str =
    "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";

/// The status codes a sign-out is answered with.
pub mod status {
    pub const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
    pub const REQUESTER: &str = "urn:oasis:names:tc:SAML:2.0:status:Requester";
    pub const RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";
    pub const UNKNOWN_PRINCIPAL: &str =
        "urn:oasis:names:tc:SAML:2.0:status:UnknownPrincipal";
    pub const REQUEST_DENIED: &str =
        "urn:oasis:names:tc:SAML:2.0:status:RequestDenied";
    pub const PARTIAL_LOGOUT: &str =
        "urn:oasis:names:tc:SAML:2.0:status:PartialLogout";
}

/// A `<NameID>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Name {
    pub value: String,
    pub format: String,
    pub qualifier: String,
    pub sp_qualifier: String,
}

/// Whom a `<LogoutRequest>` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    Clear(Name),
    /// The element, to be decrypted.
    Encrypted(String),
    Nobody,
}

/// A logout message, read. What is read is the message's own: a child of
/// its root, not anything that is nested deeper.
pub struct Message {
    doc: Document,
    root: NodeId,
}

fn attr(doc: &Document, at: NodeId, name: &str) -> String {
    let e = doc.element(at);
    e.and_then(|e| e.attr(name)).unwrap_or("").to_string()
}

fn children(doc: &Document, at: NodeId, ns: &str, local: &str) -> Vec<NodeId> {
    let mut all = doc.child_elements(at);
    all.retain(|one| {
        doc.element(*one)
            .is_some_and(|e| e.local == local && e.ns.as_deref() == Some(ns))
    });
    all
}

fn child(doc: &Document, at: NodeId, ns: &str, local: &str) -> Option<NodeId> {
    children(doc, at, ns, local).into_iter().next()
}

fn name_of(doc: &Document, at: NodeId) -> Name {
    Name {
        value: doc.text(at).trim().to_string(),
        format: attr(doc, at, "Format"),
        qualifier: attr(doc, at, "NameQualifier"),
        sp_qualifier: attr(doc, at, "SPNameQualifier"),
    }
}

impl Message {
    /// The message in a parameter of this name, or why it is none.
    #[tracing::instrument(level = "debug", skip(xml))]
    pub fn read(
        xml: &str,
        field: &str,
        local: &str,
    ) -> Result<Message, String> {
        let doc = parse_xml(xml, local)
            .map_err(|why| format!("The {field} could not be read: {why}"))?;
        let root = doc.document_element();
        let found = root.and_then(|root| doc.element(root).map(|e| (root, e)));
        if let Some((root, e)) = found {
            if e.local == local && e.ns.as_deref() == Some(SAMLP) {
                return Ok(Message { root, doc });
            }
        }
        let shown = found.map_or("nothing", |(_, e)| e.local.as_str());
        Err(format!(
            "The {field} decoded to <{shown}> where a samlp:{local} was \
             expected (saml-core-2.0-os section 3.7)."
        ))
    }

    /// An attribute of the message, or ''.
    // A hot path: no span.
    pub fn attr(&self, name: &str) -> String {
        attr(&self.doc, self.root, name)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issuer(&self) -> String {
        let at = child(&self.doc, self.root, SAML, "Issuer");
        at.map_or_else(String::new, |at| self.doc.text(at).trim().to_string())
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn subject(&self) -> Subject {
        let of = |local| child(&self.doc, self.root, SAML, local);
        if let Some(at) = of("NameID") {
            return Subject::Clear(name_of(&self.doc, at));
        }
        of("EncryptedID").map_or(Subject::Nobody, |at| {
            let xml = sts_crypto::xmldsig::serialize_in_scope(&self.doc, at);
            Subject::Encrypted(xml)
        })
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn indexes(&self) -> Vec<String> {
        children(&self.doc, self.root, SAMLP, "SessionIndex")
            .into_iter()
            .map(|at| self.doc.text(at).trim().to_string())
            .collect()
    }

    /// The status an answer has, and what it says of it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn status(&self) -> (String, String) {
        let doc = &self.doc;
        let of = |local| {
            child(doc, child(doc, self.root, SAMLP, "Status")?, SAMLP, local)
        };
        let code = of("StatusCode").map(|at| attr(doc, at, "Value"));
        let said = of("StatusMessage").map(|at| doc.text(at));
        let said = said.unwrap_or_default().trim().to_string();
        (code.unwrap_or_default(), said)
    }

    /// Until when a `<LogoutRequest>` has to be remembered, or why it is not
    /// one of now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn expires(&self, fresh: &Fresh) -> Result<f64, String> {
        let id = self.attr("ID");
        if id.is_empty() {
            return Err("The LogoutRequest carries no ID, so nothing could \
                        stop it being replayed."
                .to_string());
        }
        let late = |why: String| {
            Err(format!("The LogoutRequest {id} is refused: {why}."))
        };
        let (issued, until) =
            (self.attr("IssueInstant"), self.attr("NotOnOrAfter"));
        let at = instant(&issued).map(|ms| ms as f64);
        let Some(at) = at.filter(|at| at - fresh.skew_ms <= fresh.now_ms)
        else {
            return late(format!(
                "its IssueInstant, \"{issued}\", is missing, unreadable or \
                 in the future"
            ));
        };
        if at + fresh.lives_ms + fresh.skew_ms < fresh.now_ms {
            return late(format!(
                "it was issued at {issued}, longer ago than a federation \
                 message lives (federation.requestTtlMin)"
            ));
        }
        let mut last = at + fresh.lives_ms;
        if !until.is_empty() {
            let ends = instant(&until).map(|ms| ms as f64);
            let Some(ends) =
                ends.filter(|ends| ends + fresh.skew_ms > fresh.now_ms)
            else {
                return late(format!(
                    "it expired at {until} (its NotOnOrAfter, \
                     saml-core-2.0-os section 3.7.1)"
                ));
            };
            last = last.max(ends);
        }
        Ok(last + fresh.skew_ms)
    }
}

/// `nameIdOf(xml)`: the `<NameID>` that was encrypted, which may count on
/// the prefix of what it stood in.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decrypted_name(xml: &str) -> Option<Name> {
    let mut doc = Document::new();
    let scope = [("saml".to_string(), SAML.to_string())];
    let all = doc.parse_fragment(xml, &scope).ok()?;
    let at = all.into_iter().find(|one| doc.element(*one).is_some())?;
    let e = doc.element(at)?;
    (e.local == "NameID" && e.ns.as_deref() == Some(SAML))
        .then(|| name_of(&doc, at))
}

/// `matcherOf()`, of SAML: whether a session's own account of its partner
/// is one of this relationship that a `<LogoutRequest>` names. With no
/// index it is every session of the principal's.
// A hot path: asked of every session, so no span.
pub fn names(
    relationship: &str,
    name: &Name,
    indexes: &[String],
    held: &Json,
) -> bool {
    let of = |field: &str| js::or_empty(held.get(field));
    let format = |one: &str| match one {
        "" => UNSPECIFIED.to_string(),
        one => one.to_string(),
    };
    let alike = |a: &str, b: &str| a.is_empty() || b.is_empty() || a == b;
    !name.value.is_empty()
        && held["relationship"] == relationship
        && matches!(held["protocol"].as_str(), Some("saml2" | "wsfed"))
        && of("nameId") == name.value
        && format(&of("nameIdFormat")) == format(&name.format)
        && alike(&of("nameQualifier"), &name.qualifier)
        && alike(&of("spNameQualifier"), &name.sp_qualifier)
        && (indexes.is_empty() || indexes.contains(&of("sessionIndex")))
}

/// `partnerOrigins(record)`: who may put the front channel in a frame.
#[tracing::instrument(level = "debug", skip_all)]
pub fn origins(record: &Record) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for field in ["fedPeer", "fedSsoUrl", "fedEndSessionUrl"] {
        let Ok(url) = url::Url::parse(record.text(field)) else {
            continue;
        };
        let origin = url.origin().ascii_serialization();
        if matches!(url.scheme(), "https" | "http") && !out.contains(&origin) {
            out.push(origin);
        }
    }
    out
}

/// `PROTOCOL_WORDS`.
// A hot path: no span.
pub fn protocol_words(protocol: &str) -> &'static str {
    match protocol {
        "saml2" => "SAML 2.0 Single Logout",
        "wsfed" => "WS-Federation sign-out",
        "oidc" => "OpenID Connect logout",
        "saml11" => "SAML 1.1",
        "oauth2" => "OAuth 2.0",
        _ => "",
    }
}

/// `nothingHereWhy()`: why what arrived is no sign-out. `any` is whether
/// anything did.
#[tracing::instrument(level = "debug", skip(record))]
pub fn not_a_sign_out(record: &Record, any: bool) -> String {
    let protocol = record.protocol();
    let words = protocol_words(protocol);
    if matches!(protocol, "saml11" | "oauth2") {
        return format!(
            "{words} defines no sign-out, so a partner of this relationship \
             has nothing to send here. SAML 1.1 has no logout protocol at \
             all, and OAuth 2.0 authorizes a client rather than signing \
             anybody in."
        );
    }
    let expected = match protocol {
        "saml2" => {
            "a SAMLRequest (a <LogoutRequest>) or a SAMLResponse (a \
             <LogoutResponse>), on the Redirect or POST binding"
        }
        "wsfed" => "wa=wsignoutcleanup1.0 or wa=wsignout1.0",
        "oidc" => {
            "the browser returning from the partner's end_session_endpoint \
             with the state this service sent (the Logout Token goes to \
             /federation/backchannel-logout, the front-channel request to \
             /federation/frontchannel-logout)"
        }
        _ => "nothing — this protocol defines no sign-out",
    };
    if !any {
        return format!(
            "Nothing arrived. This is where the partner of \"{}\" sends a \
             sign-out: {expected}.",
            record.id()
        );
    }
    format!(
        "This is the single logout endpoint of a {words} relationship, and \
         what arrived is not {expected}."
    )
}

/// `canTellPartner()`, of a relationship that is in use: why its partner
/// cannot be told of a sign-out, or ''.
#[tracing::instrument(level = "debug", skip_all)]
pub fn untold(record: &Record) -> String {
    match record.protocol() {
        "saml11" | "oauth2" => format!(
            "{} defines no sign-out to send",
            protocol_words(record.protocol())
        ),
        "saml2" if record.trimmed("fedSloUrl").is_empty() => {
            "the relationship has no fedSloUrl, the partner's \
             SingleLogoutService"
                .to_string()
        }
        "oidc" if record.trimmed("fedEndSessionUrl").is_empty() => {
            "the relationship has no fedEndSessionUrl, the partner's \
             end_session_endpoint"
                .to_string()
        }
        _ => String::new(),
    }
}

/// A `<LogoutRequest>` for a session a partner started, unsigned. `until`
/// is how long it is good for.
#[tracing::instrument(level = "debug", skip_all)]
pub fn logout_request(
    base: &str,
    record: &Record,
    held: &Json,
    id: &str,
    now: &str,
    until: &str,
) -> String {
    let of = |field: &str| js::or_empty(held.get(field));
    let mut about = String::new();
    for (name, field) in [
        ("Format", "nameIdFormat"),
        ("NameQualifier", "nameQualifier"),
        ("SPNameQualifier", "spNameQualifier"),
    ] {
        let value = of(field);
        if !value.is_empty() {
            about.push_str(&format!(" {name}=\"{}\"", escape_attr(&value)));
        }
    }
    let index = match of("sessionIndex").as_str() {
        "" => String::new(),
        index => format!(
            "<samlp:SessionIndex>{}</samlp:SessionIndex>",
            escape_attr(index)
        ),
    };
    format!(
        "<samlp:LogoutRequest xmlns:samlp=\"{SAMLP}\" xmlns:saml=\"{SAML}\" \
         ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{now}\" \
         Destination=\"{}\" NotOnOrAfter=\"{until}\"><saml:Issuer>{}\
         </saml:Issuer><saml:NameID{about}>{}</saml:NameID>{index}\
         </samlp:LogoutRequest>",
        escape_attr(record.trimmed("fedSloUrl")),
        escape_attr(&asks::our_entity_id(base, record)),
        escape_attr(&of("nameId")),
    )
}

/// Where a browser goes, or what it posts, to sign out at a partner: a row
/// of the sign-out page's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Link(String),
    Form {
        action: String,
        fields: Vec<(String, String)>,
    },
}

impl Target {
    /// Where that is.
    // A hot path: no span.
    pub fn address(&self) -> &str {
        match self {
            Target::Link(url) => url,
            Target::Form { action, .. } => action,
        }
    }

    /// `continueControl()`: the link or the form, whose id is `form`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn control(&self, label: &str, form: &str) -> String {
        let label = escape_attr(label);
        let (action, fields) = match self {
            Target::Link(url) => {
                let url = escape_attr(url);
                return format!("<p><a href=\"{url}\">{label}</a></p>");
            }
            Target::Form { action, fields } => (escape_attr(action), fields),
        };
        let id = match form {
            "" => String::new(),
            form => format!(" id=\"{}\"", escape_attr(form)),
        };
        let inputs: String = fields
            .iter()
            .map(|(name, value)| {
                format!(
                    "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                    escape_attr(name),
                    escape_attr(value)
                )
            })
            .collect();
        format!(
            "<form method=\"post\" action=\"{action}\"{id}>{inputs}<button \
             type=\"submit\">{label}</button></form>"
        )
    }

    /// The row, as the sign-out page's result carries it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn row(&self, record: &Record, protocol: &str, what: String) -> Json {
        let (kind, url, action, fields) = match self {
            Target::Link(url) => ("link", url.as_str(), "", &[][..]),
            Target::Form { action, fields } => {
                ("form", "", action.as_str(), &fields[..])
            }
        };
        let fields: serde_json::Map<String, Json> =
            fields.iter().map(|(n, v)| (n.clone(), json!(v))).collect();
        json!({
            "relationship": record.id(), "label": record.label(),
            "protocol": protocol, "what": what, "kind": kind, "url": url,
            "action": action, "fields": fields,
        })
    }

    /// The target a row describes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of_row(row: &Json) -> Target {
        if row["kind"] == "link" {
            return Target::Link(js::or_empty(row.get("url")));
        }
        let fields = row["fields"].as_object().into_iter().flatten();
        Target::Form {
            action: js::or_empty(row.get("action")),
            fields: fields
                .map(|(n, v)| (n.clone(), js::or_empty(Some(v))))
                .collect(),
        }
    }
}

/// RP-Initiated Logout at an OpenID Provider.
#[tracing::instrument(level = "debug", skip_all)]
pub fn end_session(
    base: &str,
    record: &Record,
    held: &Json,
    state: &str,
) -> Target {
    let hint = js::or_empty(held.get("idToken"));
    let back = asks::slo_url(base, record);
    let mut all = Vec::new();
    if !hint.is_empty() {
        all.push(("id_token_hint", hint.as_str()));
    }
    all.extend([
        ("client_id", record.text("fedClientId")),
        ("post_logout_redirect_uri", back.as_str()),
        ("state", state),
    ]);
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(all)
        .finish();
    let at = record.trimmed("fedEndSessionUrl");
    Target::Link(format!("{}{query}", asks::joined(at)))
}

/// `wsignout1.0` at a WS-Federation partner.
#[tracing::instrument(level = "debug", skip_all)]
pub fn wsignout(record: &Record) -> Target {
    let at = record.trimmed("fedSsoUrl");
    Target::Link(format!("{}wa=wsignout1.0", asks::joined(at)))
}

/// The octets a Redirect binding's signature is over (saml-bindings-2.0-os
/// section 3.4.4.1).
#[tracing::instrument(level = "debug", skip_all)]
pub fn redirect_octets(
    field: &str,
    xml: &str,
    relay: &str,
    algorithm: &str,
) -> String {
    let message = sts_saml::binding::encode_redirect(xml);
    let mut out = format!("{field}={}", encode_uri_component(&message));
    if !relay.is_empty() {
        out.push_str(&format!("&RelayState={}", encode_uri_component(relay)));
    }
    out.push_str(&format!("&SigAlg={}", encode_uri_component(algorithm)));
    out
}

/// The address those octets and their signature are sent to.
#[tracing::instrument(level = "debug", skip_all)]
pub fn redirected(to: &str, octets: &str, signature: &str) -> Target {
    let signature = encode_uri_component(signature);
    Target::Link(format!(
        "{}{octets}&Signature={signature}",
        asks::joined(to)
    ))
}

/// Why a message that says where it was sent is not for here.
#[tracing::instrument(level = "debug", skip(message))]
pub fn sent_elsewhere(
    message: &Message,
    what: &str,
    here: &str,
    signed: bool,
) -> Option<(ErrorCode, String)> {
    let to = message.attr("Destination");
    if to == here || (to.is_empty() && !signed) {
        return None;
    }
    let why = if to.is_empty() {
        format!(
            "The {what} is signed and names no Destination, which \
             saml-bindings-2.0-os section 3.4.5.2 says a signed message MUST."
        )
    } else {
        format!(
            "The {what} is addressed to {to} and it arrived at {here}. A \
             signed message is honoured only where it was meant to go."
        )
    };
    Some((codes::STS_FED_0118, why))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn request(more: &str, inside: &str) -> String {
        format!(
            "<p:LogoutRequest xmlns:p=\"{SAMLP}\" xmlns:a=\"{SAML}\" \
             ID=\"_1\" {more}><a:Issuer> https://p.example </a:Issuer>\
             {inside}</p:LogoutRequest>"
        )
    }

    fn read(xml: &str) -> Result<Message, String> {
        Message::read(xml, "SAMLRequest", "LogoutRequest")
    }

    #[test]
    fn a_message_is_what_its_own_children_say() {
        let xml = request(
            "Destination=\"d\"",
            "<p:Extensions><a:NameID>evil</a:NameID><p:SessionIndex>x\
             </p:SessionIndex></p:Extensions><a:NameID Format=\"f\" \
             SPNameQualifier=\"us\">ann </a:NameID><p:SessionIndex>1\
             </p:SessionIndex><p:SessionIndex>2</p:SessionIndex>",
        );
        let it = read(&xml).unwrap();
        assert_eq!(it.issuer(), "https://p.example");
        let ann = Name {
            value: "ann".into(),
            format: "f".into(),
            sp_qualifier: "us".into(),
            ..Name::default()
        };
        assert_eq!(it.subject(), Subject::Clear(ann));
        assert_eq!(it.indexes(), ["1", "2"]);
        assert!(sent_elsewhere(&it, "x", "d", true).is_none());
        assert!(sent_elsewhere(&it, "x", "e", false).is_some());
        let it = read(&request("", "")).unwrap();
        assert_eq!(it.subject(), Subject::Nobody);
        assert!(sent_elsewhere(&it, "x", "d", false).is_none());
        assert!(sent_elsewhere(&it, "x", "d", true).is_some());
        assert!(read(&xml.replace(SAMLP, "urn:other")).is_err());
        assert!(read("").is_err() && read("<a/>").is_err());
        assert!(Message::read(&xml, "SAMLResponse", "LogoutResponse").is_err());
    }

    #[test]
    fn a_request_is_of_now() {
        let fresh = Fresh {
            now_ms: 1_000_000.0,
            skew_ms: 60_000.0,
            lives_ms: 600_000.0,
        };
        let at = |ms: i64| {
            let at = chrono::DateTime::from_timestamp_millis(ms).unwrap();
            at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        };
        let of = |issued: &str, until: &str| {
            let mut more = format!("IssueInstant=\"{issued}\"");
            if !until.is_empty() {
                more.push_str(&format!(" NotOnOrAfter=\"{until}\""));
            }
            read(&request(&more, "")).unwrap().expires(&fresh)
        };
        assert_eq!(of(&at(1_000_000), ""), Ok(1_660_000.0));
        let long = of(&at(1_000_000), &at(2_000_000));
        assert_eq!(long, Ok(2_060_000.0));
        assert!(of(&at(340_000), "").is_ok());
        assert!(of(&at(1_060_000), &at(940_001)).is_ok());
        for (issued, until) in [
            (String::new(), String::new()),
            ("soon".into(), String::new()),
            (at(1_060_001), String::new()),
            (at(339_999), String::new()),
            (at(1_000_000), at(940_000)),
            (at(1_000_000), "later".into()),
        ] {
            assert!(of(&issued, &until).is_err(), "{issued} {until}");
        }
        let unnamed = request("", "").replace("ID=\"_1\"", "");
        assert!(read(&unnamed).unwrap().expires(&fresh).is_err());
    }

    #[test]
    fn it_names_the_sessions_of_its_own_relationship() {
        let held = json!({ "relationship": "p", "protocol": "saml2",
                           "nameId": "ann", "nameQualifier": "q",
                           "sessionIndex": "1" });
        let ann = Name {
            value: "ann".into(),
            ..Name::default()
        };
        let one = ["1".to_string()];
        assert!(names("p", &ann, &one, &held));
        assert!(names("p", &ann, &[], &held));
        assert!(!names("p", &ann, &["2".to_string()], &held));
        assert!(!names("q", &ann, &one, &held));
        let mut other = held.clone();
        other["protocol"] = json!("oidc");
        assert!(!names("p", &ann, &one, &other));
        let but = |change: fn(&mut Name)| {
            let mut name = ann.clone();
            change(&mut name);
            names("p", &name, &one, &held)
        };
        assert!(but(|n| n.format = UNSPECIFIED.into()));
        assert!(but(|n| n.qualifier = "q".into()));
        assert!(!but(|n| n.qualifier = "r".into()));
        assert!(!but(|n| n.format = "f".into()));
        assert!(!but(|n| n.value = String::new()));
        assert!(!names("p", &ann, &one, &Json::Null));
    }

    #[test]
    fn a_decrypted_name_is_one() {
        let of = |xml: &str| decrypted_name(xml).map(|n| n.value);
        assert_eq!(of("<saml:NameID>a</saml:NameID>"), Some("a".into()));
        let own = format!("<NameID xmlns=\"{SAML}\">b</NameID>");
        assert_eq!(of(&own), Some("b".into()));
        assert_eq!(of("<saml:BaseID>a</saml:BaseID>"), None);
        assert_eq!(of("<NameID>a</NameID>"), None);
        assert_eq!(of("not xml <"), None);
    }

    #[test]
    fn what_a_page_carries_is_escaped() {
        let link = Target::Link("https://p.example/?a=1&b=\"".into());
        let drawn = link.control("<b>", "");
        assert!(drawn.contains("a=1&amp;b=&quot;"), "{drawn}");
        assert!(!drawn.contains("<b>"), "{drawn}");
        let form = Target::Form {
            action: "https://p.example/slo".into(),
            fields: vec![("SAMLRequest".into(), "\"><script>".into())],
        };
        let drawn = form.control("go", "f");
        assert!(!drawn.contains("<script"), "{drawn}");
        let record = Record::from_json(&json!({ "fedId": "p" }));
        for one in [link, form] {
            let row = one.row(&record, "SAML 2.0", String::new());
            assert_eq!(Target::of_row(&row), one);
        }
    }

    #[test]
    fn who_may_frame_it_is_the_partner() {
        let of = |peer: &str, sso: &str| {
            let all = json!({ "fedPeer": peer, "fedSsoUrl": sso });
            origins(&Record::from_json(&all))
        };
        assert_eq!(
            of("https://p.example/x", "https://p.example/sso"),
            ["https://p.example"]
        );
        assert_eq!(of("urn:p", "javascript:x").len(), 0);
    }
}
