// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-METADATAEXCHANGE FOR `/sts`, AT `POST /sts/mex`
//! (`ws-trust/wstrust_mex.ts`, #958): a WS-Transfer Get, answered with every
//! section, and `mex:GetMetadata`, answered with those its Dialect and
//! Identifier match; a dialect this service has nothing in is an empty
//! `mex:Metadata`, never a fault. The sections are the three documents
//! `GET /sts/metadata` and its siblings answer, from the same flags.
//!
//! [`answer`] is the whole decision and holds no state, so any number of
//! callers may ask at once. The door sends it `Cache-Control: no-store` and
//! marks [`Answer::code`], which is recorded and never sent.

use sts_core::errors::{codes, ErrorCode};
use sts_saml::request::parse_xml;
use sts_xml::dom::{Document, NodeId};

use crate::capabilities::{self, esc, Capabilities};
use crate::metadata::{self, Flags};
use crate::model::term;
use crate::xml_format::js_trim;

/// The address, relative to the realm's base.
pub const PATH: &str = "/sts/mex";

const MEX_NS: &str = "http://schemas.xmlsoap.org/ws/2004/09/mex";
const GET: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get";
const GET_RESPONSE: &str =
    "http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse";
const GET_METADATA: &str =
    "http://schemas.xmlsoap.org/ws/2004/09/mex/GetMetadata/Request";
const GET_METADATA_RESPONSE: &str =
    "http://schemas.xmlsoap.org/ws/2004/09/mex/GetMetadata/Response";
const WSDL_DIALECT: &str = "http://schemas.xmlsoap.org/wsdl/";
const XSD_DIALECT: &str = "http://www.w3.org/2001/XMLSchema";
// The 2004/08 submission the 2004/09 specifications were written against,
// which a client may write its headers in as well as in 1.0.
const WSA_2004: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";

/// What the address answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
    /// The refusal's code, for the audit row and the log.
    pub code: Option<ErrorCode>,
}

/// One embedded document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub dialect: &'static str,
    pub identifier: &'static str,
    pub body: String,
}

/// A document without its XML declaration, to be put inside another.
fn bare(xml: &str) -> String {
    let rest = match (xml.starts_with("<?xml"), xml.find("?>")) {
        (true, Some(end)) => &xml[end + 2..],
        _ => xml,
    };
    js_trim(rest).to_string()
}

/// `WsTrustMex.sections()`, in the order a client reads them.
#[tracing::instrument(level = "debug", skip(flags))]
pub fn sections(base: &str, issuer: &str, flags: &Flags) -> Vec<Section> {
    vec![
        Section {
            dialect: WSDL_DIALECT,
            identifier: metadata::NAMESPACE,
            body: bare(&metadata::document(base, issuer, flags)),
        },
        Section {
            dialect: capabilities::NAMESPACE,
            identifier: capabilities::NAMESPACE,
            body: bare(&Capabilities::document(base, issuer, flags.tokens)),
        },
        Section {
            dialect: XSD_DIALECT,
            identifier: capabilities::NAMESPACE,
            body: bare(&capabilities::schema()),
        },
    ]
}

/// The first child element with this namespace and local name.
fn child(
    doc: &Document,
    parent: Option<NodeId>,
    ns: &str,
    name: &str,
) -> Option<NodeId> {
    doc.child_elements(parent?).into_iter().find(|&n| {
        doc.element(n).is_some_and(|e| {
            e.local == name && e.ns.as_deref().unwrap_or("") == ns
        })
    })
}

/// An element's text, trimmed; '' for none.
fn text(doc: &Document, node: Option<NodeId>) -> String {
    node.map(|n| js_trim(&doc.text(n)).to_string())
        .unwrap_or_default()
}

/// The envelope version and the addressing one an answer is written in.
struct Wire<'a> {
    envelope: &'a str,
    addressing: &'a str,
}

impl Wire<'_> {
    fn is_soap11(&self) -> bool {
        self.envelope == term("soap.namespace", "soap11")
    }

    fn content_type(&self) -> &'static str {
        if self.is_soap11() {
            "text/xml; charset=utf-8"
        } else {
            "application/soap+xml; charset=utf-8"
        }
    }

    fn envelope(&self, headers: &str, body: &str) -> String {
        let wsa = if self.addressing.is_empty() {
            String::new()
        } else {
            format!(" xmlns:wsa=\"{}\"", esc(self.addressing))
        };
        let header = if headers.is_empty() {
            String::new()
        } else {
            format!("<soap:Header>{headers}</soap:Header>")
        };
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <soap:Envelope xmlns:soap=\"{}\"{wsa}>{header}\
             <soap:Body>{body}</soap:Body></soap:Envelope>",
            esc(self.envelope)
        )
    }

    /// `WsTrustMex.fault()`: both of this address's are the client's.
    fn fault(&self, why: &str, code: ErrorCode, status: u16) -> Answer {
        let why = esc(why);
        let body = if self.is_soap11() {
            format!(
                "<soap:Fault><faultcode>soap:Client</faultcode>\
                 <faultstring>{why}</faultstring></soap:Fault>"
            )
        } else {
            format!(
                "<soap:Fault><soap:Code><soap:Value>soap:Sender</soap:Value>\
                 </soap:Code><soap:Reason><soap:Text xml:lang=\"en\">{why}\
                 </soap:Text></soap:Reason></soap:Fault>"
            )
        };
        let headers = if self.addressing.is_empty() {
            String::new()
        } else {
            format!("<wsa:Action>{}/fault</wsa:Action>", esc(self.addressing))
        };
        Answer {
            status,
            content_type: self.content_type(),
            body: self.envelope(&headers, &body),
            code: Some(code),
        }
    }
}

/// The request's root and its envelope namespace, when it is a SOAP one.
fn envelope_of(doc: &Document) -> Option<(NodeId, &'static str)> {
    let root = doc.document_element()?;
    let e = doc.element(root).filter(|e| e.local == "Envelope")?;
    ["soap11", "soap12"]
        .into_iter()
        .map(|v| term("soap.namespace", v))
        .find(|ns| e.ns.as_deref() == Some(*ns))
        .map(|ns| (root, ns))
}

/// `WsTrustMex.answer(text, base, issuer, flags)`: one request body
/// answered.
#[tracing::instrument(level = "debug", skip(request, flags))]
pub fn answer(
    request: &str,
    base: &str,
    issuer: &str,
    flags: &Flags,
) -> Answer {
    let doc = match parse_xml(request, "request") {
        Ok(doc) => doc,
        Err(why) => {
            tracing::debug!("Caught in answer(): {why}");
            Document::new()
        }
    };
    let Some((root, envelope)) = envelope_of(&doc) else {
        // 400 and not SOAP 1.1 section 6.2's 500, which is for a fault about
        // a message: this is not a SOAP message at all.
        return Wire {
            envelope: term("soap.namespace", "soap11"),
            addressing: "",
        }
        .fault(
            "The request is not a SOAP 1.1 or SOAP 1.2 envelope.",
            codes::STS_WSTRUST_0072,
            400,
        );
    };
    let header = child(&doc, Some(root), envelope, "Header");
    let ten = term("wsa.namespace", "addressing");
    let addressed = |name: &str| {
        text(
            &doc,
            child(&doc, header, ten, name)
                .or_else(|| child(&doc, header, WSA_2004, name)),
        )
    };
    let action = addressed("Action");
    // The answer is written in the addressing the request's Action is in.
    let old = child(&doc, header, ten, "Action").is_none()
        && child(&doc, header, WSA_2004, "Action").is_some();
    let wire = Wire {
        envelope,
        addressing: if old { WSA_2004 } else { ten },
    };
    let (reply, dialect, identifier) = match action.as_str() {
        GET => (GET_RESPONSE, String::new(), String::new()),
        GET_METADATA => {
            let body = child(&doc, Some(root), envelope, "Body");
            let ask = child(&doc, body, MEX_NS, "GetMetadata");
            let asked = |name| text(&doc, child(&doc, ask, MEX_NS, name));
            (GET_METADATA_RESPONSE, asked("Dialect"), asked("Identifier"))
        }
        _ => {
            return wire.fault(
                &format!(
                    "The action \"{action}\" is not one this address \
                     answers: it answers {GET} and {GET_METADATA}."
                ),
                codes::STS_WSTRUST_0073,
                500,
            );
        }
    };
    let matching: String = sections(base, issuer, flags)
        .iter()
        .filter(|one| dialect.is_empty() || one.dialect == dialect)
        .filter(|one| identifier.is_empty() || one.identifier == identifier)
        .map(|one| {
            format!(
                "<mex:MetadataSection Dialect=\"{}\" Identifier=\"{}\">{}\
                 </mex:MetadataSection>",
                esc(one.dialect),
                esc(one.identifier),
                one.body
            )
        })
        .collect();
    let message_id = addressed("MessageID");
    let relates = if message_id.is_empty() {
        String::new()
    } else {
        format!("<wsa:RelatesTo>{}</wsa:RelatesTo>", esc(&message_id))
    };
    Answer {
        status: 200,
        content_type: wire.content_type(),
        body: wire.envelope(
            &format!("<wsa:Action>{}</wsa:Action>{relates}", esc(reply)),
            &format!(
                "<mex:Metadata xmlns:mex=\"{MEX_NS}\">{matching}\
                 </mex:Metadata>"
            ),
        ),
        code: None,
    }
}
