// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE WSDL FOR `/sts` (`ws-trust/wstrust_metadata.ts`, #958): WSDL 1.1 with
//! WS-SecurityPolicy embedded, at `GET /sts/metadata`. A port type per trust
//! version, two SOAP bindings each, and every credential the STS accepts as
//! an alternative of its own.
//!
//! The Node file's header argues what a reader would otherwise undo: why
//! the IYA-STS suite has ports of its own (Apache CXF drops a policy whose
//! suite it cannot build), why each choice is an explicit ExactlyOne with an
//! empty first alternative and not `wsp:Optional`, why sp:IncludeTimestamp
//! appears only while answers are signed, and why the endpoint identity is
//! off by default.
//!
//! [`document`] is decided by [`Flags`]; [`Flags::live`] is `liveFlags()`
//! over what the runtime read of its settings, its mode and its keys. The
//! document is drawn per request and served `Cache-Control: no-store`.

use crate::capabilities::{self, esc, KERBEROS_TYPES};
use crate::model::{relative, term};
use crate::xml_format::indent;

/// The WSDL's target namespace, and its WS-MEX section's identifier.
pub const NAMESPACE: &str = "urn:iya-sts:ws-trust:metadata";
/// What `GET /sts/metadata` is served as.
pub const CONTENT_TYPE: &str = "application/wsdl+xml; charset=utf-8";
/// What the capability document and its schema are served as.
pub const CAPABILITIES_CONTENT_TYPE: &str = "application/xml; charset=utf-8";

const WSDL_NS: &str = "http://schemas.xmlsoap.org/wsdl/";
const SOAP_NS: &str = "http://schemas.xmlsoap.org/wsdl/soap/";
const SOAP12_NS: &str = "http://schemas.xmlsoap.org/wsdl/soap12/";
const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";
// WS-SecurityPolicy 1.2's namespace and not 1.3's, which declares only the
// five assertions 1.3 added.
const SP_NS: &str = "http://docs.oasis-open.org/ws-sx/ws-securitypolicy/200702";
// The IYA-STS algorithm suite: what product signs and encrypts with, which
// no published suite names (none has AES-GCM).
const SUITE_NS: &str = "urn:iya-sts:ws-securitypolicy:algorithm-suite:1";
const SUITE_PREFIX: &str = "iyasp";
const SUITE_NAME: &str = "Basic256GcmRsaOaepSha256";
const WSID_NS: &str =
    "http://schemas.xmlsoap.org/ws/2006/02/addressingidentity";
const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const WSA10_NS: &str = "http://www.w3.org/2005/08/addressing";
const XPATH10: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const WSA_SUBMISSION: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const TRANSPORT: &str = "http://schemas.xmlsoap.org/soap/http";
const WSAM_NS: &str = "http://www.w3.org/2007/05/addressing/metadata";
use capabilities::NAMESPACE as CAPABILITIES_NS;

/// An algorithm suite the document names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// sp:Basic256Sha256: AES-256-CBC with RSA-OAEP-MGF1P.
    Basic256Sha256,
    /// The IYA-STS suite: AES-256-GCM with RSA-OAEP over SHA-256.
    Iya,
}

impl Suite {
    const BOTH: [Suite; 2] = [Suite::Basic256Sha256, Suite::Iya];

    /// `responseSuiteOf()`: the suite a service-wide response cipher and key
    /// transport (`WsEncryption.effectiveCipher('')` and
    /// `effectiveTransport('')`) are, or none.
    #[tracing::instrument(level = "debug")]
    pub fn of(cipher: &str, transport: &str) -> Option<Suite> {
        match (cipher, transport) {
            ("aes256-cbc", "rsa-oaep-mgf1p") => Some(Suite::Basic256Sha256),
            ("aes256-gcm", "rsa-oaep") => Some(Suite::Iya),
            _ => None,
        }
    }

    /// What the suite's policies, bindings and ports are named with.
    fn suffix(self) -> &'static str {
        match self {
            Suite::Basic256Sha256 => "",
            Suite::Iya => "IyaSuite",
        }
    }
}

/// What the runtime read, for [`Flags::live`]: `wstrust.*` settings by
/// their names, the mode's answers and the realm's encryption certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Live {
    pub accept_kerberos: bool,
    pub issue_kerberos: bool,
    pub accept_client_certificate: bool,
    pub accept_encrypted_elements: bool,
    pub advertise_endpoint_identity: bool,
    pub sign_response: bool,
    pub encrypt_signature: bool,
    pub encrypt_response: bool,
    pub response_protection_order: String,
    /// `WsEncryption.effectiveCipher('')`.
    pub effective_cipher: String,
    /// `WsEncryption.effectiveTransport('')`.
    pub effective_transport: String,
    pub verifies_credentials: bool,
    pub uses_broken_algorithms: bool,
    pub allows_legacy_hashes: bool,
    /// The first of `ownXmlEncryptionCertificates()`; '' for none yet.
    pub encryption_certificate_pem: String,
    /// Whether that certificate parses and holds an RSA key, which both
    /// suites' key transport needs.
    pub encryption_certificate_is_rsa: bool,
}

/// Which alternatives the running service accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flags {
    /// The credentials and the issued types, as the capabilities read them.
    pub tokens: capabilities::Flags,
    /// A request may be encrypted at all (#1668).
    pub decrypts_requests: bool,
    /// The realm also reads sp:Basic256Sha256's ciphers.
    pub reads_basic256: bool,
    /// The service-wide response cipher's suite.
    pub response_suite: Option<Suite>,
    /// The realm's XML Encryption certificate, base64 DER; '' for none.
    pub encryption_certificate: String,
    pub advertise_endpoint_identity: bool,
    pub signs_responses: bool,
    pub encrypts_before_signing: bool,
    pub encrypts_signature: bool,
    /// `wstrust.encryptResponse` itself: the signature is encrypted only
    /// while answers are.
    pub response_encryption_on: bool,
}

/// A PEM's base64: `/-----[^-]+-----/g` and every white space removed.
fn base64_of(pem: &str) -> String {
    let mut out = String::new();
    let mut rest = pem;
    while let Some(at) = rest.find("-----") {
        let label = &rest[at + 5..];
        let end = label.find('-').unwrap_or(label.len());
        if end > 0 && label[end..].starts_with("-----") {
            out.push_str(&rest[..at]);
            rest = &label[end + 5..];
        } else {
            out.push_str(&rest[..at + 1]);
            rest = &rest[at + 1..];
        }
    }
    out.push_str(rest);
    out.retain(|c| !c.is_whitespace() && c != '\u{feff}');
    out
}

impl Flags {
    /// `WsTrustMetadata.liveFlags()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn live(live: &Live) -> Flags {
        Flags {
            tokens: capabilities::Flags {
                accept_kerberos: live.accept_kerberos,
                issue_kerberos: live.issue_kerberos,
                accept_client_certificate: live.accept_client_certificate,
                verifies_credentials: live.verifies_credentials,
            },
            decrypts_requests: live.encryption_certificate_is_rsa
                && live.accept_encrypted_elements,
            reads_basic256: live.uses_broken_algorithms
                && live.allows_legacy_hashes,
            response_suite: Suite::of(
                &live.effective_cipher,
                &live.effective_transport,
            ),
            encryption_certificate: base64_of(&live.encryption_certificate_pem),
            advertise_endpoint_identity: live.advertise_endpoint_identity,
            signs_responses: live.sign_response,
            encrypts_before_signing: live.response_protection_order
                == "encrypt-then-sign",
            encrypts_signature: live.encrypt_signature,
            response_encryption_on: live.encrypt_response,
        }
    }

    /// The certificate the ports carry as their identity, when they do.
    fn identity(&self) -> Option<&str> {
        Some(self.encryption_certificate.as_str())
            .filter(|c| self.advertise_endpoint_identity && !c.is_empty())
    }

    /// `offers(flags, true, suite)`: whether a request may be encrypted
    /// under one suite.
    fn reads(&self, suite: Suite) -> bool {
        self.decrypts_requests && (suite == Suite::Iya || self.reads_basic256)
    }

    /// `offers(flags, false, suite)`: whether an answer may be.
    fn answers_in(&self, suite: Suite) -> bool {
        self.response_suite == Some(suite)
    }

    /// Whether an answer has a policy: it may be encrypted, or is signed.
    fn protects_answers(&self, suite: Suite) -> bool {
        self.answers_in(suite) || self.signs_responses
    }
}

/// Every value the document quotes that the model or the Kerberos profile
/// already owns.
struct Terms {
    trust13: &'static str,
    trust14: &'static str,
    trust2005: &'static str,
    trust2004: &'static str,
    saml2: &'static str,
    saml11: &'static str,
    saml11_namespace: &'static str,
    jwt: &'static str,
    addressing: &'static str,
    utility: &'static str,
    secext: &'static str,
    soap11: &'static str,
    soap12: &'static str,
    invalid_request: &'static str,
    kerberos: [&'static str; 6],
    password_protected_transport: &'static str,
    previous_session: &'static str,
    tls_client: &'static str,
    x509: &'static str,
    kerberos_class: &'static str,
    unspecified: &'static str,
    am_password: &'static str,
    am_tls: &'static str,
    am_x509: &'static str,
}

impl Terms {
    fn new() -> Terms {
        let context = |name| term("saml2.authnContext", name);
        Terms {
            trust13: term("wst.namespace", "trust13"),
            trust14: term("wst.namespace", "trust14"),
            trust2005: term("wst.namespace", "trust2005"),
            trust2004: term("wst.namespace", "trust2004"),
            saml2: term("wst.tokenType", "saml2"),
            saml11: term("wst.tokenType", "saml11"),
            saml11_namespace: term("wst.tokenType", "saml11Namespace"),
            jwt: term("wst.tokenType", "jwt"),
            addressing: term("wsa.namespace", "addressing"),
            utility: term("wsse.namespace", "utility"),
            secext: term("wsse.namespace", "secext"),
            soap11: term("soap.namespace", "soap11"),
            soap12: term("soap.namespace", "soap12"),
            invalid_request: term("wst.fault", "InvalidRequest"),
            kerberos: KERBEROS_TYPES,
            password_protected_transport: context("passwordProtectedTransport"),
            previous_session: context("previousSession"),
            tls_client: context("tlsClient"),
            x509: context("x509"),
            kerberos_class: context("kerberos"),
            unspecified: context("unspecified"),
            am_password: term("saml11.authnMethod", "password"),
            am_tls: term("saml11.authnMethod", "tlsClient"),
            am_x509: term("saml11.authnMethod", "x509"),
        }
    }
}

/// `WsTrustMetadata.document(base, issuer, flags)`: the WSDL, one element a
/// line.
#[tracing::instrument(level = "debug", skip(flags))]
pub fn document(base: &str, issuer: &str, flags: &Flags) -> String {
    let root = base.trim_end_matches('/');
    let t = Terms::new();
    let at = |path: &str| esc(&format!("{root}{path}"));
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}\
         <wsdl:documentation>{}</wsdl:documentation>\
         <iya:TokenCapabilitiesReference wsdl:required=\"false\" \
         location=\"{}\" schemaLocation=\"{}\" metadataExchange=\"{}\"/>",
        open(&t),
        esc(&description(root, issuer, flags, &t)),
        at("/sts/metadata/capabilities"),
        at("/sts/metadata/capabilities.xsd"),
        at("/sts/mex")
    );
    xml.push_str(&policy("RequesterAuthentication", &requester(flags, &t)));
    xml.push_str(&policy(
        "RequesterAuthenticationIyaSuite",
        &exactly_one(&[signature_alternative(Suite::Iya, &t, flags)]),
    ));
    xml.push_str(&policy("IssuedTokenTypes", &issued(flags, &t)));
    for suite in Suite::BOTH {
        xml.push_str(&policy(
            &format!("RequestProtection{}", suite.suffix()),
            &request_protection(flags.reads(suite), &t),
        ));
    }
    for suite in Suite::BOTH {
        if flags.protects_answers(suite) {
            xml.push_str(&policy(
                &format!("ResponseProtection{}", suite.suffix()),
                &response_protection(
                    flags.answers_in(suite),
                    flags.signs_responses,
                    &t,
                ),
            ));
        }
    }
    xml.push_str(&types(&t));
    xml.push_str(&messages(&t));
    xml.push_str(&port_types(&t));
    xml.push_str(&bindings(&t, flags));
    xml.push_str(&service(root, &t, flags.identity()));
    xml.push_str("</wsdl:definitions>\n");
    indent(&xml)
}

/// The opening tag. The trust prefix is 1.3's namespace, which is also
/// 1.4's for everything except ActAs.
fn open(t: &Terms) -> String {
    let declared = [
        ("wsdl", WSDL_NS),
        ("xsd", XSD_NS),
        ("soap", SOAP_NS),
        ("soap12", SOAP12_NS),
        ("wsp", term("wsp.namespace", "policy")),
        ("sp", SP_NS),
        ("wst", t.trust13),
        ("wst2005", t.trust2005),
        ("wst2004", t.trust2004),
        ("wst14", t.trust14),
        ("wsam", WSAM_NS),
        ("iya", CAPABILITIES_NS),
        ("wsu", t.utility),
        ("tns", NAMESPACE),
    ];
    let prefixes: String = declared
        .iter()
        .map(|(prefix, ns)| format!(" xmlns:{prefix}=\"{}\"", esc(ns)))
        .collect();
    format!("<wsdl:definitions targetNamespace=\"{NAMESPACE}\"{prefixes}>")
}

/// The prose a person reads, not yet escaped: every version, every
/// credential, and what is not supported. The policy alternatives are the
/// machine-readable half and follow the same flags.
fn description(base: &str, issuer: &str, flags: &Flags, t: &Terms) -> String {
    let address = format!("{base}/sts");
    let request = |name| relative("wst.request", name, t.trust13);
    let (issue, renew) = (request("issue"), request("renew"));
    let (validate, cancel) = (request("validate"), request("cancel"));
    let issue_final = relative("wst.action", "issueFinal", t.trust13);
    let issue2004 = relative("wst.action", "issue", t.trust2004);
    [
        format!(
            "This document is the WSDL 1.1 description of the WS-Trust \
             security token service at {}, with WS-SecurityPolicy embedded.",
            address
        ),
        if flags.identity().is_some() {
            format!(
                "It is not signed. Each port names this realm's XML \
                 Encryption certificate as its endpoint identity \
                 (WS-AddressingIdentity), the certificate a request is \
                 encrypted to; the signing certificate is at {}/sts/cert.",
                base
            )
        } else {
            format!(
                "It is not signed. The certificate a request is encrypted to \
                 is this realm's XML Encryption certificate, the \
                 KeyDescriptor use=\"encryption\" of {}/saml2/metadata; the \
                 signing certificate is at {}/sts/cert.",
                base, base
            )
        },
        format!(
            "The message signature is an AsymmetricBinding under \
             sp:Basic256Sha256 and under the IYA-STS suite {} {}: SHA-256, \
             AES-256-GCM, RSA-OAEP with SHA-256 and MGF1-SHA-256, RSA-SHA256 \
             and exclusive c14n.",
            SUITE_NS, SUITE_NAME
        ),
        if flags.signs_responses {
            format!(
                "Answers are signed: a signed wsu:Timestamp and a \
                 ds:Signature made with this realm's XML signing key, whose \
                 certificate the answer carries in a BinarySecurityToken, {}",
                if flags.encrypts_before_signing {
                    "after any encryption.".to_string()
                } else {
                    "before any encryption.".to_string()
                }
            )
        } else {
            "Answers are not signed.".to_string()
        },
        format!(
            "WS-MetadataExchange (2004/09) answers at {}/sts/mex, with this \
             document, the token capability document and its schema as three \
             sections. The token capability document, at \
             {}/sts/metadata/capabilities, is an IYA-STS extension \
             (namespace {}, schema {}/sts/metadata/capabilities.xsd) listing \
             every credential, every issued type, and each pair as \
             supported, conditional or unsupported.",
            base, base, CAPABILITIES_NS, base
        ),
        format!(
            "The service speaks four trust versions. WS-Trust 1.3, and 1.4 \
             for everything 1.3 defines, use {}.",
            t.trust13
        ),
        format!("ActAs alone uses the 1.4 namespace {}.", t.trust14),
        format!("The February 2005 namespace is {}.", t.trust2005),
        format!(
            "The May 2004 member submission uses {}. An Issue in that \
             namespace is answered with one RequestSecurityTokenResponse, \
             action {}, and Cancel is refused as wst:{} because 2004/04 has \
             no Cancel.",
            t.trust2004, issue2004, t.invalid_request
        ),
        format!(
            "The operation is the last segment of wst:RequestType. Under the \
             1.3 namespace those are {}, {}, {} and {}. A request type that \
             is none of those is answered as Issue. An Issue in 1.3 and \
             2005/02 is answered as a \
             RequestSecurityTokenResponseCollection, action {}.",
            issue, renew, validate, cancel, issue_final
        ),
        "Each version has a port type of its own, in its own namespace, with \
         the operations that version defines: TrustMay2004 has Issue, Renew \
         and Validate; TrustFeb2005, Trust13 and Trust14 have Issue, Renew, \
         Validate and Cancel. Trust14 is Trust13's messages, because \
         WS-Trust 1.4 keeps the 1.3 namespace, with ActAs in the 1.4 \
         namespace."
            .to_string(),
        "Each input and output names the wsa:Action WS-Trust gives it, and \
         each output's is the one this service writes. Each SOAP 1.1 binding \
         carries the input action as its soapAction. The service does not \
         dispatch on SOAPAction or wsa:Action: a client may send either or \
         neither. Key Exchange Token and BatchIssue are not implemented."
            .to_string(),
        format!(
            "Every port, eight of them (each version over SOAP 1.1, {}, and \
             SOAP 1.2, {}), answers at {}. The address of this document is \
             not an RST address.",
            t.soap11, t.soap12, address
        ),
        "Eight more ports, each named with the suffix IyaSuite, are the same \
         contract with the message signature under the IYA-STS suite alone, \
         kept apart so a client that cannot build that suite still uses the \
         other eight."
            .to_string(),
        format!(
            "Every operation authenticates the requester first. A credential \
             is read from wsse:Security ({}), never from inside OnBehalfOf, \
             ActAs, RenewTarget, ValidateTarget or CancelTarget, in the \
             order below.",
            t.secext
        ),
        "First, a WS-Security signature over the SOAP Body and the \
         wsu:Timestamp of that security header, exclusive canonicalisation. \
         The certificate is named by a SecurityTokenReference in one of four \
         forms: a Reference to an X.509 v3 BinarySecurityToken in the same \
         header, a KeyIdentifier ThumbprintSHA1, a KeyIdentifier \
         X509SubjectKeyIdentifier, or an X509IssuerSerial. A signature made \
         with a Kerberos token's session key, HMAC-SHA256, HMAC-SHA384 or \
         HMAC-SHA512, is that check's other branch."
            .to_string(),
        "Then a UsernameToken. The username is a person, and a service \
         account is a person, or else an application's identifier or \
         client_id with one of that application's client secrets. A person \
         who must hold a second factor presents an application password in \
         the UsernameToken. The fault does not say whether the name was \
         unknown or the password was wrong."
            .to_string(),
        format!("Then a SAML 2.0 assertion, token type {}.", t.saml2),
        format!(
            "Then a SAML 1.1 assertion, token type {}, which an older client \
             may also name as {}. There is no SAML 1.2.",
            t.saml11, t.saml11_namespace
        ),
        format!(
            "Then a JWT, token type {}, carried in a BinarySecurityToken of \
             that ValueType.",
            t.jwt
        ),
        format!(
            "Then a Kerberos token of the Web Services Security Kerberos \
             Token Profile 1.1, one of {}. It is accepted only for this \
             service's own service principal. {}",
            t.kerberos.join(", "),
            if flags.tokens.accept_kerberos {
                "wstrust.acceptKerberos is on, so that alternative is \
                 present."
                    .to_string()
            } else {
                "wstrust.acceptKerberos is off, so that alternative is \
                 omitted."
                    .to_string()
            }
        ),
        format!(
            "Then, only when the message carries none of the above, the TLS \
             client certificate on the connection. {}",
            if flags.tokens.accept_client_certificate {
                "wstrust.acceptClientCertificate is on, so that alternative \
                 is present."
                    .to_string()
            } else {
                "wstrust.acceptClientCertificate is off, so that alternative \
                 is omitted."
                    .to_string()
            }
        ),
        if flags.tokens.verifies_credentials {
            "A request with no credential is refused. This document has no \
             empty alternative."
                .to_string()
        } else {
            "Credentials are not verified, so this document includes an \
             empty alternative. Product mode refuses a request with no \
             credential."
                .to_string()
        },
        format!(
            "The issued token types are SAML 2.0, which is what an omitted \
             TokenType issues, SAML 1.1 and JWT. A SAML or JWT proof is \
             Bearer. Kerberos is issued only when wstrust.issueKerberos is \
             on, the AppliesTo is a Kerberos service and the request is over \
             TLS, and then the proof key is a SymmetricKey BinarySecret. {}",
            if flags.tokens.issue_kerberos {
                "wstrust.issueKerberos is on, so each Kerberos ValueType is \
                 an issued type."
                    .to_string()
            } else {
                "wstrust.issueKerberos is off, so no Kerberos type is \
                 offered as an issued type."
                    .to_string()
            }
        ),
        "A Kerberos token cannot be renewed or cancelled here. SAML 2.0, \
         SAML 1.1 and JWT may each be the requester's credential, the token \
         inside OnBehalfOf or ActAs, and the issued TokenType. A \
         UsernameToken, a TLS client certificate and a message signature are \
         credentials, not types this STS issues. A Kerberos token inside \
         OnBehalfOf or ActAs must have been obtained by delegation for this \
         service's own service principal. Both OnBehalfOf and ActAs in one \
         request are refused."
            .to_string(),
        format!(
            "A SAML 2.0 assertion names the credential as {} for a \
             UsernameToken, {} for an assertion or a JWT, {} for a TLS \
             client certificate, {} for a message signature, {} for a \
             Kerberos token, and {} when the token is a delegation or the \
             request carried no credential.",
            t.password_protected_transport,
            t.previous_session,
            t.tls_client,
            t.x509,
            t.kerberos_class,
            t.unspecified
        ),
        format!(
            "A SAML 1.1 assertion uses {}, {} or {}.",
            t.am_password, t.am_tls, t.am_x509
        ),
        format!(
            "A JWT about the requester carries amr pwd for a UsernameToken \
             and amr swk for a TLS client certificate or a message \
             signature. The issuer of every token is {}.",
            issuer
        ),
    ]
    .join(" ")
}

/// One policy, attached later by wsu:Id.
fn policy(id: &str, body: &str) -> String {
    format!("<wsp:Policy wsu:Id=\"{id}\">{body}</wsp:Policy>")
}

fn all(inner: &str) -> String {
    format!("<wsp:All>{inner}</wsp:All>")
}

fn exactly_one(parts: &[String]) -> String {
    format!("<wsp:ExactlyOne>{}</wsp:ExactlyOne>", parts.concat())
}

/// The alternative that asks for nothing.
fn nothing() -> String {
    "<wsp:All/>".to_string()
}

/// The requester's alternatives, in the order the STS looks for them.
fn requester(flags: &Flags, t: &Terms) -> String {
    let mut parts = vec![
        signature_alternative(Suite::Basic256Sha256, t, flags),
        all(&nested("UsernameToken", "WssUsernameToken11")),
        all(&nested("SamlToken", "WssSamlV20Token11")),
        all(&nested("SamlToken", "WssSamlV11Token11")),
        all(&issued_token(t.jwt)),
    ];
    if flags.tokens.accept_kerberos {
        parts.push(all(&nested("KerberosToken", "WssKerberosV5ApReqToken11")));
    }
    if flags.tokens.accept_client_certificate {
        parts.push(all("<sp:HttpsToken><wsp:Policy>\
             <sp:RequireClientCertificate/></wsp:Policy></sp:HttpsToken>"));
    }
    if !flags.tokens.verifies_credentials {
        parts.push(nothing());
    }
    exactly_one(&parts)
}

/// The issued token types: Kerberos is one alternative per ValueType, and
/// only while issuance is on.
fn issued(flags: &Flags, t: &Terms) -> String {
    let kerberos: &[&str] = if flags.tokens.issue_kerberos {
        &t.kerberos
    } else {
        &[]
    };
    let parts: Vec<String> = [t.saml2, t.saml11, t.jwt]
        .iter()
        .chain(kerberos)
        .map(|one| all(&issued_token(one)))
        .collect();
    exactly_one(&parts)
}

/// A token assertion with one nested assertion, always sent to the
/// recipient.
fn nested(name: &str, inner: &str) -> String {
    format!(
        "<sp:{name} sp:IncludeToken=\"{SP_NS}/IncludeToken/\
         AlwaysToRecipient\"><wsp:Policy><sp:{inner}/></wsp:Policy>\
         </sp:{name}>"
    )
}

/// An issued token named by wst:TokenType. The empty nested wsp:Policy is
/// required: Apache CXF refuses the whole WSDL without it.
fn issued_token(token_type: &str) -> String {
    format!(
        "<sp:IssuedToken sp:IncludeToken=\"{SP_NS}/IncludeToken/\
         AlwaysToRecipient\"><sp:RequestSecurityTokenTemplate>\
         <wst:TokenType>{}</wst:TokenType>\
         </sp:RequestSecurityTokenTemplate><wsp:Policy/></sp:IssuedToken>",
        esc(token_type)
    )
}

/// The message signature's binding.
fn asymmetric_binding(suite: Suite, flags: &Flags) -> String {
    let named = match suite {
        Suite::Iya => format!(
            "<{SUITE_PREFIX}:{SUITE_NAME} xmlns:{SUITE_PREFIX}=\
             \"{SUITE_NS}\"/>"
        ),
        Suite::Basic256Sha256 => "<sp:Basic256Sha256/>".to_string(),
    };
    // Section 6.2, 6.3 and 6.4's properties, in the binding's order, only
    // while the realm signs its answers (#1917).
    let mut properties = String::new();
    if flags.signs_responses {
        properties.push_str("<sp:IncludeTimestamp/>");
        if flags.encrypts_before_signing {
            properties.push_str("<sp:EncryptBeforeSigning/>");
        } else if flags.encrypts_signature && flags.response_encryption_on {
            properties.push_str("<sp:EncryptSignature/>");
        }
    }
    format!(
        "<sp:AsymmetricBinding><wsp:Policy>\
         <sp:InitiatorToken><wsp:Policy>{}</wsp:Policy></sp:InitiatorToken>\
         <sp:RecipientToken><wsp:Policy>\
         <sp:X509Token sp:IncludeToken=\"{SP_NS}/IncludeToken/Never\">\
         <wsp:Policy><sp:WssX509V3Token11/></wsp:Policy></sp:X509Token>\
         </wsp:Policy></sp:RecipientToken>\
         <sp:AlgorithmSuite><wsp:Policy>{named}</wsp:Policy>\
         </sp:AlgorithmSuite>\
         <sp:Layout><wsp:Policy><sp:Lax/></wsp:Policy></sp:Layout>\
         {properties}<sp:OnlySignEntireHeadersAndBody/>\
         </wsp:Policy></sp:AsymmetricBinding>",
        nested("X509Token", "WssX509V3Token11")
    )
}

/// The message signature's alternative under one suite: the binding, the
/// key references the endpoint resolves a signer by, and the parts that
/// must be signed, the Body and the Timestamp.
fn signature_alternative(suite: Suite, t: &Terms, flags: &Flags) -> String {
    all(&format!(
        "{}<sp:Wss11><wsp:Policy><sp:MustSupportRefKeyIdentifier/>\
         <sp:MustSupportRefIssuerSerial/><sp:MustSupportRefThumbprint/>\
         </wsp:Policy></sp:Wss11>\
         <sp:SignedParts><sp:Body/><sp:Header Name=\"Timestamp\" \
         Namespace=\"{}\"/></sp:SignedParts>",
        asymmetric_binding(suite, flags),
        esc(t.utility)
    ))
}

/// `WsTrustMetadata.suiteSchema()`: the IYA-STS suite's schema, one empty
/// assertion, for a validator to read. Not served.
#[tracing::instrument(level = "debug")]
pub fn suite_schema() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <xs:schema xmlns:xs=\"{XSD_NS}\" targetNamespace=\"{SUITE_NS}\" \
         elementFormDefault=\"qualified\"><xs:element name=\"{SUITE_NAME}\">\
         <xs:complexType><xs:anyAttribute namespace=\"##any\" \
         processContents=\"lax\"/></xs:complexType></xs:element>\
         </xs:schema>\n"
    )
}

/// Every header block but wsse:Security, as XPath 1.0.
fn other_headers(t: &Terms) -> String {
    format!(
        "/*[local-name()='Envelope']/*[local-name()='Header']\
         /*[not(local-name()='Security' and namespace-uri()='{}')]",
        t.secext
    )
}

/// An sp:SignedElements or sp:EncryptedElements naming these paths, in an
/// alternative with the Body, which is named as a part.
fn elements(kind: &str, paths: &[String]) -> String {
    let xpaths: String = paths
        .iter()
        .map(|one| format!("<sp:XPath>{}</sp:XPath>", esc(one)))
        .collect();
    all(&format!(
        "<sp:{kind}Parts><sp:Body/></sp:{kind}Parts>\
         <sp:{kind}Elements XPathVersion=\"{XPATH10}\">{xpaths}\
         </sp:{kind}Elements>"
    ))
}

/// `messagePolicy(true, …)`: what a request may protect beyond what is
/// required. Every choice's first alternative is empty.
fn request_protection(encrypts: bool, t: &Terms) -> String {
    let mut out = exactly_one(&[nothing(), all("<sp:SignedParts/>")]);
    if encrypts {
        let token = format!(
            "/*[local-name()='Envelope']/*[local-name()='Header']\
             /*[local-name()='Security' and namespace-uri()='{}']\
             /*[local-name()='UsernameToken']",
            t.secext
        );
        out.push_str(&exactly_one(&[
            nothing(),
            all(&format!(
                "<sp:EncryptedParts><sp:Body/><sp:Header Namespace=\"{}\"/>\
                 <sp:Header Namespace=\"{WSA_SUBMISSION}\"/>\
                 </sp:EncryptedParts>",
                esc(t.addressing)
            )),
            elements("Encrypted", &[other_headers(t), token]),
        ]));
    }
    out
}

/// `messagePolicy(false, …)`: what an answer may, signing offered only
/// while the realm signs its answers.
fn response_protection(encrypts: bool, signs: bool, t: &Terms) -> String {
    let mut out = String::new();
    if signs {
        out.push_str(&exactly_one(&[
            nothing(),
            all("<sp:SignedParts/>"),
            elements("Signed", &[other_headers(t)]),
        ]));
    }
    if encrypts {
        out.push_str(&exactly_one(&[
            nothing(),
            all(&format!(
                "<sp:EncryptedParts><sp:Body/><sp:Header Namespace=\"{}\"/>\
                 </sp:EncryptedParts>",
                esc(t.addressing)
            )),
            elements("Encrypted", &[other_headers(t)]),
        ]));
    }
    out
}

/// A trust version as the contract describes it.
struct Version {
    name: &'static str,
    prefix: &'static str,
    ns: &'static str,
    title: String,
    operations: &'static [&'static str],
    /// An Issue is answered with a collection.
    collection: bool,
}

const RST: &str = "RequestSecurityToken";
const RSTR: &str = "RequestSecurityTokenResponse";
const RSTRC: &str = "RequestSecurityTokenResponseCollection";

/// The four versions, oldest first. 2004/04 has no Cancel; 1.4 keeps 1.3's
/// namespace for everything 1.3 defines.
fn versions(t: &Terms) -> [Version; 4] {
    const ALL: &[&str] = &["Issue", "Renew", "Validate", "Cancel"];
    [
        Version {
            name: "TrustMay2004",
            prefix: "wst2004",
            ns: t.trust2004,
            title: "WS-Trust May 2004 (member submission)".to_string(),
            operations: &["Issue", "Renew", "Validate"],
            collection: false,
        },
        Version {
            name: "TrustFeb2005",
            prefix: "wst2005",
            ns: t.trust2005,
            title: "WS-Trust February 2005".to_string(),
            operations: ALL,
            collection: false,
        },
        Version {
            name: "Trust13",
            prefix: "wst",
            ns: t.trust13,
            title: "WS-Trust 1.3 (OASIS Standard)".to_string(),
            operations: ALL,
            collection: true,
        },
        Version {
            name: "Trust14",
            prefix: "wst",
            ns: t.trust13,
            title: format!(
                "WS-Trust 1.4 (OASIS Standard): 1.3's messages, ActAs in {}",
                t.trust14
            ),
            operations: ALL,
            collection: true,
        },
    ]
}

impl Version {
    /// The request's action, as WS-Trust names it. The service reads
    /// wst:RequestType, not this.
    fn input_action(&self, operation: &str) -> String {
        esc(&format!("{}/RST/{operation}", self.ns))
    }

    /// The answer's action, as the endpoint writes it: the pre-OASIS
    /// versions name the operation, 1.3 and 1.4 the "Final" actions.
    fn output_action(&self, operation: &str) -> String {
        let last = if self.collection { "Final" } else { "" };
        let name = format!("{}{last}", operation.to_lowercase());
        esc(&relative("wst.action", &name, self.ns))
    }

    /// The version whose messages this one's operations carry.
    fn messages(&self) -> &'static str {
        if self.name == "Trust14" {
            "Trust13"
        } else {
            self.name
        }
    }
}

/// A schema per trust namespace, its elements open: the children are the
/// model's, and a second, weaker statement of them here would drift.
fn types(t: &Terms) -> String {
    let schema = |ns: &str, names: &[&str]| {
        let elements: String = names
            .iter()
            .map(|name| {
                format!(
                    "<xsd:element name=\"{name}\"><xsd:complexType>\
                     <xsd:sequence><xsd:any namespace=\"##any\" \
                     processContents=\"lax\" minOccurs=\"0\" \
                     maxOccurs=\"unbounded\"/></xsd:sequence>\
                     <xsd:anyAttribute namespace=\"##other\" \
                     processContents=\"lax\"/></xsd:complexType>\
                     </xsd:element>"
                )
            })
            .collect();
        format!(
            "<xsd:schema targetNamespace=\"{}\" \
             elementFormDefault=\"qualified\">{elements}</xsd:schema>",
            esc(ns)
        )
    };
    format!(
        "<wsdl:types>{}{}{}{}</wsdl:types>",
        schema(t.trust2004, &[RST, RSTR]),
        schema(t.trust2005, &[RST, RSTR, RSTRC]),
        schema(t.trust13, &[RST, RSTR, RSTRC]),
        schema(t.trust14, &["ActAs"])
    )
}

/// The messages, one set per namespace (1.4 shares 1.3's).
fn messages(t: &Terms) -> String {
    let mut out = String::new();
    for one in versions(t).iter().filter(|v| v.messages() == v.name) {
        let mut parts = vec![("RST", RST), ("RSTR", RSTR)];
        if one.collection {
            parts.push(("RSTRC", RSTRC));
        }
        for (suffix, element) in parts {
            out.push_str(&format!(
                "<wsdl:message name=\"{}{suffix}\"><wsdl:part name=\"body\" \
                 element=\"{}:{element}\"/></wsdl:message>",
                one.name, one.prefix
            ));
        }
    }
    out
}

/// A port type per version, each input and output naming its action.
fn port_types(t: &Terms) -> String {
    let mut out = String::new();
    for version in versions(t) {
        let messages = version.messages();
        let operations: String = version
            .operations
            .iter()
            .map(|&name| {
                let answer = if name == "Issue" && version.collection {
                    "RSTRC"
                } else {
                    "RSTR"
                };
                format!(
                    "<wsdl:operation name=\"{name}\">\
                     <wsdl:input message=\"tns:{messages}RST\" \
                     wsam:Action=\"{}\"/>\
                     <wsdl:output message=\"tns:{messages}{answer}\" \
                     wsam:Action=\"{}\"/></wsdl:operation>",
                    version.input_action(name),
                    version.output_action(name)
                )
            })
            .collect();
        out.push_str(&format!(
            "<wsdl:portType name=\"{}\"><wsdl:documentation>{}\
             </wsdl:documentation>{operations}</wsdl:portType>",
            version.name,
            esc(&version.title)
        ));
    }
    out
}

/// The two SOAP versions: what a binding is named with, and its prefix.
const SOAP: [(&str, &str); 2] = [("Soap11", "soap"), ("Soap12", "soap12")];

/// Two SOAP bindings per version and suite, each naming its policies.
fn bindings(t: &Terms, flags: &Flags) -> String {
    let mut out = String::new();
    for suite in Suite::BOTH {
        let suffix = suite.suffix();
        let answered = if flags.protects_answers(suite) {
            format!(
                "<wsp:PolicyReference URI=\"#ResponseProtection{suffix}\"/>"
            )
        } else {
            String::new()
        };
        for version in versions(t) {
            for (soap, prefix) in SOAP {
                let operations: String = version
                    .operations
                    .iter()
                    .map(|name| {
                        format!(
                            "<wsdl:operation name=\"{name}\">\
                             <{prefix}:operation soapAction=\"{}\" \
                             style=\"document\"/>\
                             <wsdl:input><wsp:PolicyReference \
                             URI=\"#RequestProtection{suffix}\"/>\
                             <{prefix}:body use=\"literal\"/></wsdl:input>\
                             <wsdl:output><wsp:PolicyReference \
                             URI=\"#IssuedTokenTypes\"/>{answered}\
                             <{prefix}:body use=\"literal\"/></wsdl:output>\
                             </wsdl:operation>",
                            version.input_action(name)
                        )
                    })
                    .collect();
                let name = version.name;
                out.push_str(&format!(
                    "<wsdl:binding name=\"{name}{soap}{suffix}\" \
                     type=\"tns:{name}\"><wsp:PolicyReference \
                     URI=\"#RequesterAuthentication{suffix}\"/>\
                     <{prefix}:binding style=\"document\" \
                     transport=\"{TRANSPORT}\"/>{operations}</wsdl:binding>"
                ));
            }
        }
    }
    out
}

/// Sixteen ports, every one at `{base}/sts`: the endpoint reads the version
/// from the request. While it is advertised, each carries the realm's
/// encryption certificate as its identity, where WCF reads it.
fn service(base: &str, t: &Terms, certificate: Option<&str>) -> String {
    let location = esc(&format!("{base}/sts"));
    let identity = certificate
        .map(|certificate| {
            format!(
                "<wsa10:EndpointReference xmlns:wsa10=\"{WSA10_NS}\">\
                 <wsa10:Address>{location}</wsa10:Address>\
                 <wsid:Identity xmlns:wsid=\"{WSID_NS}\">\
                 <ds:KeyInfo xmlns:ds=\"{DS_NS}\"><ds:X509Data>\
                 <ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>\
                 </ds:KeyInfo></wsid:Identity></wsa10:EndpointReference>",
                esc(certificate)
            )
        })
        .unwrap_or_default();
    let mut ports = String::new();
    for suite in Suite::BOTH {
        for version in versions(t) {
            for (soap, prefix) in SOAP {
                let name = format!("{}{soap}{}", version.name, suite.suffix());
                ports.push_str(&format!(
                    "<wsdl:port name=\"{name}\" binding=\"tns:{name}\">\
                     <{prefix}:address location=\"{location}\"/>{identity}\
                     </wsdl:port>"
                ));
            }
        }
    }
    format!(
        "<wsdl:service name=\"SecurityTokenService\">{ports}</wsdl:service>"
    )
}
