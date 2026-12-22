// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SOAP HALF OF `POST /sts` (`ws-trust/wstrust.ts`): which version a
//! request is in, the one writer of an envelope, and the faults.
//!
//! EVERY REFUSAL NAMES ITS SECTION 11 FAULT CODE (#183). WS-Trust 1.4
//! section 11 defines its codes "in terms of SOAP 1.1. For SOAP 1.2, the
//! Fault/Code/Value is env:Sender ... and the Fault/Code/Subcode/Value is
//! the faultcode below", so [`soap_fault`] takes the code and the request's
//! own trust namespace. [`receiver_fault`] is the one fault that is not a
//! refusal: this service failing, which section 11 has no code for.

use sts_core::errors::{codes, ErrorCode};
use sts_xml::dom::Document;

use crate::model::{attributes, children, escape, hold, term};
use crate::request::first_by_local;

/// The two versions of SOAP this service speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SoapVersion {
    V11,
    V12,
}

impl SoapVersion {
    /// `detectSoapVersion(doc, contentType)`: the root element's namespace,
    /// whatever its name; with no document, or a root in neither, the
    /// request's content type.
    #[tracing::instrument(level = "debug", skip(doc))]
    pub fn detect(doc: Option<&Document>, content_type: &str) -> SoapVersion {
        let ns = doc
            .and_then(|d| d.element(d.document_element()?))
            .and_then(|root| root.ns.as_deref());
        for version in [SoapVersion::V11, SoapVersion::V12] {
            if ns == Some(version.namespace()) {
                return version;
            }
        }
        if content_type.to_ascii_lowercase().contains("text/xml") {
            SoapVersion::V11
        } else {
            SoapVersion::V12
        }
    }

    /// `soapNsFor(version)`.
    #[tracing::instrument(level = "debug")]
    pub fn namespace(self) -> &'static str {
        term("soap.namespace", self.id())
    }

    /// The content type an answer in this version is sent as.
    #[tracing::instrument(level = "debug")]
    pub fn content_type(self) -> &'static str {
        match self {
            SoapVersion::V11 => "text/xml; charset=utf-8",
            SoapVersion::V12 => "application/soap+xml; charset=utf-8",
        }
    }

    /// `soapIdFor(version)`: the version's name in the model.
    fn id(self) -> &'static str {
        match self {
            SoapVersion::V11 => "soap11",
            SoapVersion::V12 => "soap12",
        }
    }
}

/// `trustNsOf(doc)`: the request's own trust namespace, which every answer
/// echoes; 1.3's when there is no RequestSecurityToken or it is in none.
#[tracing::instrument(level = "debug", skip(doc))]
pub fn trust_ns_of(doc: Option<&Document>) -> String {
    doc.and_then(|d| {
        let rst = first_by_local(d, Document::ROOT, "RequestSecurityToken")?;
        d.element(rst)?.ns.as_deref().map(String::from)
    })
    .filter(|ns| !ns.is_empty())
    .unwrap_or_else(|| term("wst.namespace", "trust13").to_string())
}

/// The fault codes this service answers a refusal with: WS-Trust 1.4
/// section 11's, and WS-Security's own `FailedCheck` (#1668), which is
/// `wsse:` and not section 11's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustFault {
    InvalidRequest,
    FailedAuthentication,
    RequestFailed,
    AuthenticationBadElements,
    BadRequest,
    ExpiredData,
    InvalidScope,
    FailedCheck,
}

impl TrustFault {
    /// Every code, for a caller that maps one from its name.
    pub const ALL: [TrustFault; 8] = [
        TrustFault::InvalidRequest,
        TrustFault::FailedAuthentication,
        TrustFault::RequestFailed,
        TrustFault::AuthenticationBadElements,
        TrustFault::BadRequest,
        TrustFault::ExpiredData,
        TrustFault::InvalidScope,
        TrustFault::FailedCheck,
    ];

    /// The code's local name.
    #[tracing::instrument(level = "debug")]
    pub fn name(self) -> &'static str {
        match self {
            TrustFault::InvalidRequest => term("wst.fault", "InvalidRequest"),
            TrustFault::FailedAuthentication => {
                term("wst.fault", "FailedAuthentication")
            }
            TrustFault::RequestFailed => term("wst.fault", "RequestFailed"),
            TrustFault::AuthenticationBadElements => {
                term("wst.fault", "AuthenticationBadElements")
            }
            TrustFault::BadRequest => term("wst.fault", "BadRequest"),
            TrustFault::ExpiredData => term("wst.fault", "ExpiredData"),
            TrustFault::InvalidScope => term("wst.fault", "InvalidScope"),
            TrustFault::FailedCheck => term("wsse.fault", "FailedCheck"),
        }
    }

    /// The qualified code, and the declaration its prefix needs.
    fn qualified(self, trust_ns: &str) -> (String, String) {
        let (prefix, ns) = match self {
            TrustFault::FailedCheck => {
                ("wsse", term("wsse.namespace", "secext"))
            }
            _ if trust_ns.is_empty() => {
                ("wst", term("wst.namespace", "trust13"))
            }
            _ => ("wst", trust_ns),
        };
        (
            format!("{prefix}:{}", self.name()),
            format!(" xmlns:{prefix}=\"{}\"", escape(ns)),
        )
    }
}

/// A refusal of a request: what the door answers and what it records. The
/// code is an operator's, and is never sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub code: ErrorCode,
    pub fault: TrustFault,
    pub reason: String,
}

impl Refusal {
    /// The SOAP fault it is answered with, in the request's version and
    /// trust namespace.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn body(&self, version: SoapVersion, trust_ns: &str) -> String {
        soap_fault(version, &self.reason, Some(self.fault), trust_ns)
    }

    /// `encryptionFault()`: a request its message protection refuses, or an
    /// answer that could not be protected. A 500, as every other fault of
    /// a request that was read.
    #[tracing::instrument(level = "debug", skip(reason))]
    pub(crate) fn protection(
        code: ErrorCode,
        fault: TrustFault,
        reason: impl Into<String>,
    ) -> Refusal {
        Refusal {
            status: 500,
            code,
            fault,
            reason: reason.into(),
        }
    }

    /// A request that is not a document: `why` is the parser's sentence.
    /// There is no document to read a namespace off, so its version is the
    /// content type's and its namespace 1.3's.
    #[tracing::instrument(level = "debug")]
    pub fn malformed(why: &str) -> Refusal {
        Refusal {
            status: 400,
            code: codes::STS_WSTRUST_0001,
            fault: TrustFault::InvalidRequest,
            reason: why.to_string(),
        }
    }
}

/// `preOasis(trustNs)`: May 2004 or February 2005, whose answers carry the
/// operation's own action and one RSTR rather than a collection.
#[tracing::instrument(level = "debug")]
pub fn pre_oasis(trust_ns: &str) -> bool {
    trust_ns == term("wst.namespace", "trust2004")
        || trust_ns == term("wst.namespace", "trust2005")
}

/// `envelope(version, action, bodyInner)`: THE ONE WRITER OF AN ENVELOPE,
/// its `wsa:Action` (none when empty, as a fault has none) and its Body,
/// held to the model as it goes out.
#[tracing::instrument(level = "debug", skip(body))]
pub fn envelope(version: SoapVersion, action: &str, body: &str) -> String {
    let soap = version.id();
    let header = if action.is_empty() {
        String::new()
    } else {
        let action = format!(
            "<wsa:Action xmlns:wsa=\"{}\">{action}</wsa:Action>",
            term("wsa.namespace", "addressing")
        );
        format!(
            "<soap:Header>{}</soap:Header>",
            children(&format!("{soap}.Header"), &[("action", &action)])
        )
    };
    let id = format!("{soap}.Envelope");
    let parts = children(
        &id,
        &[
            ("header", &header),
            ("body", &format!("<soap:Body>{body}</soap:Body>")),
        ],
    );
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <soap:Envelope xmlns:soap=\"{}\">{parts}</soap:Envelope>",
        version.namespace()
    );
    hold(&id, xml, "WS-Trust answer", None)
}

/// SOAP 1.1's Fault.
fn fault11(faultcode: &str, reason: &str) -> String {
    format!(
        "<soap:Fault>{}</soap:Fault>",
        children(
            "soap11.Fault",
            &[
                ("faultcode", faultcode),
                (
                    "faultstring",
                    &format!("<faultstring>{}</faultstring>", escape(reason)),
                ),
            ],
        )
    )
}

/// `fault12()`: SOAP 1.2's Fault, a Code (its Value, then the Subcode given)
/// and a Reason in English.
fn fault12(value: &str, subcode: &str, reason: &str) -> String {
    let value = format!("<soap:Value>{value}</soap:Value>");
    let code =
        children("soap12.Code", &[("value", &value), ("subcode", subcode)]);
    let text = format!(
        "<soap:Text{}>{}</soap:Text>",
        attributes("soap12.Text", &[]),
        escape(reason)
    );
    let reason = children("soap12.Reason", &[("text", &text)]);
    format!(
        "<soap:Fault>{}</soap:Fault>",
        children(
            "soap12.Fault",
            &[
                ("code", &format!("<soap:Code>{code}</soap:Code>")),
                ("reason", &format!("<soap:Reason>{reason}</soap:Reason>")),
            ],
        )
    )
}

/// `soapFault(version, reason, trustFault, trustNs)`: on 1.1 the code
/// REPLACES `soap:Client` as the faultcode, on 1.2 it is the Subcode under
/// `soap:Sender`. An empty `trust_ns` is 1.3's.
#[tracing::instrument(level = "debug")]
pub fn soap_fault(
    version: SoapVersion,
    reason: &str,
    fault: Option<TrustFault>,
    trust_ns: &str,
) -> String {
    let code = fault.map(|f| f.qualified(trust_ns));
    let body = match (version, code) {
        (SoapVersion::V11, None) => {
            let client = term("soap11.faultCode", "client");
            fault11(&format!("<faultcode>{client}</faultcode>"), reason)
        }
        (SoapVersion::V11, Some((code, declared))) => {
            fault11(&format!("<faultcode{declared}>{code}</faultcode>"), reason)
        }
        (SoapVersion::V12, code) => {
            let subcode = code.map_or(String::new(), |(code, declared)| {
                let value =
                    format!("<soap:Value{declared}>{code}</soap:Value>");
                format!(
                    "<soap:Subcode>{}</soap:Subcode>",
                    children("soap12.Subcode", &[("value", &value)])
                )
            });
            fault12(term("soap12.faultCode", "sender"), &subcode, reason)
        }
    };
    envelope(version, "", &body)
}

/// `receiverFault(version, reason)` with the endpoint's sentence: this
/// service failing, `soap:Server` on 1.1 and `soap:Receiver` on 1.2.
/// `hides_failure_detail` is the mode's answer: where it is true the caller
/// is told that it failed, and `failure` is the log's alone.
#[tracing::instrument(level = "debug", skip(failure))]
pub fn receiver_fault(
    version: SoapVersion,
    failure: &str,
    hides_failure_detail: bool,
) -> String {
    let reason = if hides_failure_detail {
        "The service could not process this request.".to_string()
    } else {
        format!("STS error: {failure}")
    };
    let body = match version {
        SoapVersion::V11 => {
            let server = term("soap11.faultCode", "server");
            fault11(&format!("<faultcode>{server}</faultcode>"), &reason)
        }
        SoapVersion::V12 => {
            fault12(term("soap12.faultCode", "receiver"), "", &reason)
        }
    };
    envelope(version, "", &body)
}
