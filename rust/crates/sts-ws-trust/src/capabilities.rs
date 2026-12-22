// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT `/sts` ACCEPTS, WHAT IT ISSUES, AND WHICH PAIRS WORK
//! (`ws-trust/wstrust_capabilities.ts`, #958): the one capability model, and
//! the two documents written from it, `GET /sts/metadata/capabilities` and
//! its schema. It is this service's own extension and not a WS-* standard;
//! the Node file argues the versioning rule a client relies on and why the
//! matrix is written out pair by pair although it is regular.
//!
//! It is built from the flags the endpoint runs with, given as [`Flags`],
//! so it changes when they do.

use crate::model::term;

/// The extension's namespace, version 1.
pub const NAMESPACE: &str = "urn:iya-sts:metadata:token-capabilities:1";
const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";
// The two token type URIs no model of this service holds: the WSS
// UsernameToken Profile's and the X.509 Token Profile's.
const USERNAME_TOKEN: &str = "http://docs.oasis-open.org/wss/2004/01/\
    oasis-200401-wss-username-token-profile-1.0#UsernameToken";
const X509V3: &str = "http://docs.oasis-open.org/wss/2004/01/\
    oasis-200401-wss-x509-token-profile-1.0#X509v3";
/// `Krb5Tokens.VALUE_TYPES`' values, in its order. `kerberos/`'s other
/// halves are not ported; its crate takes this over when they are.
pub(crate) const KERBEROS_TYPES: [&str; 6] = [
    "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1\
     #Kerberosv5_AP_REQ",
    "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1\
     #GSS_Kerberosv5_AP_REQ",
    "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1\
     #Kerberosv5_AP_REQ1510",
    "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1\
     #GSS_Kerberosv5_AP_REQ1510",
    "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1\
     #Kerberosv5_AP_REQ4120",
    "http://docs.oasis-open.org/wss/oasis-wss-kerberos-token-profile-1.1\
     #GSS_Kerberosv5_AP_REQ4120",
];

/// The part of `WsTrustMetadata.liveFlags()` the model is decided by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags {
    pub accept_kerberos: bool,
    pub issue_kerberos: bool,
    pub accept_client_certificate: bool,
    pub verifies_credentials: bool,
}

/// What decides a pair, for a client to read. A `kind` a client does not
/// know is a condition it cannot check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub kind: &'static str,
    pub setting: Option<&'static str>,
    pub text: String,
}

impl Condition {
    fn new(kind: &'static str, text: &str) -> Condition {
        Condition {
            kind,
            setting: None,
            text: text.to_string(),
        }
    }

    fn setting(setting: &'static str, text: &str) -> Condition {
        Condition {
            setting: Some(setting),
            ..Condition::new("setting", text)
        }
    }

    fn is_setting(&self) -> bool {
        self.kind == "setting"
    }
}

/// A credential, in the order the endpoint looks for them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputToken {
    pub id: &'static str,
    pub name: &'static str,
    pub enabled: bool,
    pub token_types: Vec<&'static str>,
    pub policy_assertion: &'static str,
    pub conditions: Vec<Condition>,
}

/// A token type this STS issues.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputToken {
    pub id: &'static str,
    pub name: &'static str,
    pub enabled: bool,
    pub is_default: bool,
    pub token_types: Vec<&'static str>,
    pub proof_key: &'static str,
    pub operations: &'static [&'static str],
    pub conditions: Vec<Condition>,
}

/// Whether a credential can be exchanged for a token type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    Supported,
    Conditional,
    Unsupported,
}

impl Support {
    /// The word the document carries.
    #[tracing::instrument(level = "debug")]
    pub fn as_str(self) -> &'static str {
        match self {
            Support::Supported => "supported",
            Support::Conditional => "conditional",
            Support::Unsupported => "unsupported",
        }
    }
}

/// One credential and one token type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Combination {
    pub input: &'static str,
    pub output: &'static str,
    pub support: Support,
    pub conditions: Vec<Condition>,
}

/// The capability model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub issuer: String,
    pub endpoint: String,
    pub inputs: Vec<InputToken>,
    pub outputs: Vec<OutputToken>,
    pub delegation: Vec<&'static str>,
    pub combinations: Vec<Combination>,
}

fn saml2_types() -> Vec<&'static str> {
    vec![term("wst.tokenType", "saml2")]
}

fn saml11_types() -> Vec<&'static str> {
    vec![
        term("wst.tokenType", "saml11"),
        term("wst.tokenType", "saml11Namespace"),
    ]
}

fn jwt_types() -> Vec<&'static str> {
    vec![term("wst.tokenType", "jwt")]
}

/// `String(base).replace(/\/+$/, '')`.
fn without_slashes(base: &str) -> &str {
    base.trim_end_matches('/')
}

impl Capabilities {
    /// `WsTrustCapabilities.model(base, issuer, flags)`.
    #[tracing::instrument(level = "debug")]
    pub fn new(base: &str, issuer: &str, flags: Flags) -> Capabilities {
        let inputs = Self::inputs(issuer, flags);
        let outputs = Self::outputs(flags);
        let combinations = inputs
            .iter()
            .flat_map(|i| outputs.iter().map(|o| Self::combination(i, o)))
            .collect();
        let mut delegation = vec!["saml2", "saml11", "jwt"];
        if flags.accept_kerberos {
            delegation.push("kerberos");
        }
        Capabilities {
            issuer: issuer.to_string(),
            endpoint: format!("{}/sts", without_slashes(base)),
            inputs,
            outputs,
            delegation,
            combinations,
        }
    }

    fn inputs(issuer: &str, flags: Flags) -> Vec<InputToken> {
        let own = Condition::new(
            "issuer",
            &format!(
                "In product mode, issued by {issuer} and inside its validity \
                 period."
            ),
        );
        // Every credential a mode may leave unverified says so last.
        let with_mode = |mut conditions: Vec<Condition>| {
            if !flags.verifies_credentials {
                conditions.push(Condition::new(
                    "mode",
                    "Credentials are not verified in this mode; product mode \
                     verifies every one.",
                ));
            }
            conditions
        };
        vec![
            InputToken {
                id: "x509-signature",
                name: "WS-Security X.509 signature",
                enabled: true,
                token_types: vec![X509V3],
                policy_assertion: "sp:X509Token/sp:WssX509V3Token11",
                conditions: with_mode(vec![Condition::new(
                    "signature",
                    "Over the SOAP Body and the wsu:Timestamp, exclusive \
                     canonicalisation; or HMAC with a Kerberos token's \
                     session key.",
                )]),
            },
            InputToken {
                id: "username-token",
                name: "WS-Security UsernameToken",
                enabled: true,
                token_types: vec![USERNAME_TOKEN],
                policy_assertion: "sp:UsernameToken/sp:WssUsernameToken11",
                conditions: with_mode(vec![Condition::new(
                    "subject",
                    "A person or service account with their password (an \
                     application password when they must hold a second \
                     factor), or an application's identifier with one of its \
                     client secrets.",
                )]),
            },
            InputToken {
                id: "saml2",
                name: "SAML 2.0 assertion",
                enabled: true,
                token_types: saml2_types(),
                policy_assertion: "sp:SamlToken/sp:WssSamlV20Token11",
                conditions: with_mode(vec![own.clone()]),
            },
            InputToken {
                id: "saml11",
                name: "SAML 1.1 assertion",
                enabled: true,
                token_types: saml11_types(),
                policy_assertion: "sp:SamlToken/sp:WssSamlV11Token11",
                conditions: with_mode(vec![own.clone()]),
            },
            InputToken {
                id: "jwt",
                name: "JWT",
                enabled: true,
                token_types: jwt_types(),
                policy_assertion: "sp:IssuedToken",
                conditions: with_mode(vec![
                    Condition::new(
                        "carrier",
                        "In a BinarySecurityToken whose ValueType is the JWT \
                         token type.",
                    ),
                    own,
                ]),
            },
            InputToken {
                id: "kerberos",
                name: "Kerberos AP-REQ (WSS Kerberos Token Profile 1.1)",
                enabled: flags.accept_kerberos,
                token_types: KERBEROS_TYPES.to_vec(),
                policy_assertion:
                    "sp:KerberosToken/sp:WssKerberosV5ApReqToken11",
                conditions: vec![
                    Condition::setting(
                        "wstrust.acceptKerberos",
                        "Accepted only while this setting is on.",
                    ),
                    Condition::new(
                        "target",
                        "For this service's own service principal.",
                    ),
                ],
            },
            InputToken {
                id: "tls-client-certificate",
                name: "TLS client certificate",
                enabled: flags.accept_client_certificate,
                token_types: vec![],
                policy_assertion: "sp:HttpsToken/sp:RequireClientCertificate",
                conditions: vec![
                    Condition::setting(
                        "wstrust.acceptClientCertificate",
                        "Accepted only while this setting is on.",
                    ),
                    Condition::new(
                        "precedence",
                        "Read only when the message carries none of the \
                         credentials above.",
                    ),
                ],
            },
            InputToken {
                id: "none",
                name: "No credential",
                enabled: !flags.verifies_credentials,
                token_types: vec![],
                policy_assertion: "wsp:All (empty)",
                conditions: vec![Condition::new(
                    "mode",
                    "Development mode only; product mode refuses a request \
                     with no credential.",
                )],
            },
        ]
    }

    fn outputs(flags: Flags) -> Vec<OutputToken> {
        const ALL: &[&str] = &["Issue", "Renew", "Validate", "Cancel"];
        let bearer = |id, name, is_default, token_types| OutputToken {
            id,
            name,
            enabled: true,
            is_default,
            token_types,
            proof_key: "Bearer",
            operations: ALL,
            conditions: vec![],
        };
        vec![
            bearer("saml2", "SAML 2.0 assertion", true, saml2_types()),
            bearer("saml11", "SAML 1.1 assertion", false, saml11_types()),
            bearer("jwt", "JWT", false, jwt_types()),
            OutputToken {
                id: "kerberos",
                name: "Kerberos ticket (WSS Kerberos Token Profile 1.1)",
                enabled: flags.issue_kerberos,
                is_default: false,
                token_types: KERBEROS_TYPES.to_vec(),
                proof_key: "SymmetricKey",
                operations: &["Issue", "Validate"],
                conditions: vec![
                    Condition::setting(
                        "wstrust.issueKerberos",
                        "Issued only while this setting is on.",
                    ),
                    Condition::new(
                        "transport",
                        "Over TLS: the session key is the proof token.",
                    ),
                    Condition::new(
                        "target",
                        "The AppliesTo is an application with an SPN@REALM \
                         identifier or a krb5ServicePrincipalName.",
                    ),
                ],
            },
        ]
    }

    /// One pair: unsupported when either side is off, conditional when the
    /// output carries conditions, supported otherwise. The issuance policy
    /// decides every issuance and is not a condition of the pair.
    fn combination(input: &InputToken, output: &OutputToken) -> Combination {
        let settings = |conditions: &[Condition], on: bool| {
            conditions
                .iter()
                .filter(|c| c.is_setting() == on)
                .cloned()
                .collect::<Vec<_>>()
        };
        let (support, conditions) = if !input.enabled || !output.enabled {
            let mut why = Vec::new();
            if !input.enabled {
                why.extend(settings(&input.conditions, true));
                if input.id == "none" {
                    why.extend(input.conditions.iter().cloned());
                }
            }
            if !output.enabled {
                why.extend(settings(&output.conditions, true));
            }
            (Support::Unsupported, why)
        } else if output.conditions.is_empty() {
            (Support::Supported, Vec::new())
        } else {
            (Support::Conditional, settings(&output.conditions, false))
        };
        Combination {
            input: input.id,
            output: output.id,
            support,
            conditions,
        }
    }

    /// `WsTrustCapabilities.document(base, issuer, flags)`: the capability
    /// document.
    #[tracing::instrument(level = "debug")]
    pub fn document(base: &str, issuer: &str, flags: Flags) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}\n",
            Self::new(base, issuer, flags).element(base)
        )
    }

    /// `WsTrustCapabilities.element(model, base)`: the root element alone,
    /// for the WS-MetadataExchange section.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn element(&self, base: &str) -> String {
        let inputs: String = self
            .inputs
            .iter()
            .map(|one| {
                format!(
                    "<iya:InputToken id=\"{}\" enabled=\"{}\"><iya:Name>{}\
                     </iya:Name>{}<iya:PolicyAssertion>{}\
                     </iya:PolicyAssertion>{}</iya:InputToken>",
                    esc(one.id),
                    one.enabled,
                    esc(one.name),
                    types(&one.token_types),
                    esc(one.policy_assertion),
                    conditions(&one.conditions)
                )
            })
            .collect();
        let outputs: String = self
            .outputs
            .iter()
            .map(|one| {
                format!(
                    "<iya:OutputToken id=\"{}\" enabled=\"{}\" default=\"{}\">\
                     <iya:Name>{}</iya:Name>{}<iya:ProofKey>{}</iya:ProofKey>\
                     <iya:Operations>{}</iya:Operations>{}</iya:OutputToken>",
                    esc(one.id),
                    one.enabled,
                    one.is_default,
                    esc(one.name),
                    types(&one.token_types),
                    esc(one.proof_key),
                    esc(&one.operations.join(" ")),
                    conditions(&one.conditions)
                )
            })
            .collect();
        let pairs: String = self
            .combinations
            .iter()
            .map(|one| {
                let start = format!(
                    "<iya:Combination input=\"{}\" output=\"{}\" \
                     support=\"{}\"",
                    esc(one.input),
                    esc(one.output),
                    one.support.as_str()
                );
                if one.conditions.is_empty() {
                    format!("{start}/>")
                } else {
                    format!(
                        "{start}>{}</iya:Combination>",
                        conditions(&one.conditions)
                    )
                }
            })
            .collect();
        let delegation: String = self
            .delegation
            .iter()
            .map(|one| format!("<iya:Token ref=\"{}\"/>", esc(one)))
            .collect();
        format!(
            "<iya:TokenCapabilities xmlns:iya=\"{NAMESPACE}\" version=\"1\" \
             endpoint=\"{}\" issuer=\"{}\" schemaLocation=\"{}\">\
             <iya:InputTokens>{inputs}</iya:InputTokens>\
             <iya:OutputTokens>{outputs}</iya:OutputTokens>\
             <iya:Combinations>{pairs}</iya:Combinations>\
             <iya:DelegationTokens>{delegation}</iya:DelegationTokens>\
             </iya:TokenCapabilities>",
            esc(&self.endpoint),
            esc(&self.issuer),
            esc(&format!(
                "{}/sts/metadata/capabilities.xsd",
                without_slashes(base)
            ))
        )
    }
}

/// `Html.esc()`, whose apostrophe is `&#39;` and not `xmlEscape()`'s.
// A hot path of every builder: no span.
pub(crate) fn esc(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn types(list: &[&str]) -> String {
    list.iter()
        .map(|one| format!("<iya:TokenType>{}</iya:TokenType>", esc(one)))
        .collect()
}

fn conditions(list: &[Condition]) -> String {
    list.iter()
        .map(|one| {
            let setting = one
                .setting
                .map(|s| format!(" setting=\"{}\"", esc(s)))
                .unwrap_or_default();
            format!(
                "<iya:Condition kind=\"{}\"{setting}>{}</iya:Condition>",
                esc(one.kind),
                esc(&one.text)
            )
        })
        .collect()
}

/// `WsTrustCapabilities.schema()`: the extension's schema. Every complex
/// type ends with an extension point for another namespace and allows any
/// attribute from one, so a version 1 client reads a later version 1
/// document. `TokenCapabilitiesReference` is the WSDL's pointer to the
/// document, declared so a processor that loads this validates it.
#[tracing::instrument(level = "debug")]
pub fn schema() -> String {
    let ext = "<xsd:any namespace=\"##other\" processContents=\"lax\" \
               minOccurs=\"0\" maxOccurs=\"unbounded\"/>";
    let any = "<xsd:anyAttribute namespace=\"##other\" \
               processContents=\"lax\"/>";
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xsd:schema \
         xmlns:xsd=\"{XSD_NS}\" xmlns:iya=\"{NAMESPACE}\" \
         targetNamespace=\"{NAMESPACE}\" elementFormDefault=\"qualified\" \
         version=\"1\"><xsd:element name=\"TokenCapabilities\" \
         type=\"iya:TokenCapabilities\"/><xsd:element \
         name=\"TokenCapabilitiesReference\"><xsd:complexType>\
         <xsd:sequence>{ext}</xsd:sequence><xsd:attribute name=\"location\" \
         type=\"xsd:anyURI\" use=\"required\"/><xsd:attribute \
         name=\"schemaLocation\" type=\"xsd:anyURI\"/><xsd:attribute \
         name=\"metadataExchange\" type=\"xsd:anyURI\"/>{any}</xsd:complexType>\
         </xsd:element><xsd:complexType name=\"TokenCapabilities\">\
         <xsd:sequence><xsd:element name=\"InputTokens\"><xsd:complexType>\
         <xsd:sequence><xsd:element name=\"InputToken\" \
         type=\"iya:InputToken\" minOccurs=\"0\" \
         maxOccurs=\"unbounded\"/>{ext}</xsd:sequence>{any}</xsd:complexType>\
         </xsd:element><xsd:element name=\"OutputTokens\"><xsd:complexType>\
         <xsd:sequence><xsd:element name=\"OutputToken\" \
         type=\"iya:OutputToken\" minOccurs=\"0\" \
         maxOccurs=\"unbounded\"/>{ext}</xsd:sequence>{any}</xsd:complexType>\
         </xsd:element><xsd:element name=\"Combinations\"><xsd:complexType>\
         <xsd:sequence><xsd:element name=\"Combination\" \
         type=\"iya:Combination\" minOccurs=\"0\" \
         maxOccurs=\"unbounded\"/>{ext}</xsd:sequence>{any}</xsd:complexType>\
         </xsd:element><xsd:element name=\"DelegationTokens\"><xsd:complexType>\
         <xsd:sequence><xsd:element name=\"Token\" minOccurs=\"0\" \
         maxOccurs=\"unbounded\"><xsd:complexType><xsd:attribute name=\"ref\" \
         type=\"xsd:NCName\" use=\"required\"/>{any}</xsd:complexType>\
         </xsd:element>{ext}</xsd:sequence>{any}</xsd:complexType>\
         </xsd:element>{ext}</xsd:sequence><xsd:attribute name=\"version\" \
         type=\"xsd:string\" use=\"required\"/><xsd:attribute \
         name=\"endpoint\" type=\"xsd:anyURI\" use=\"required\"/>\
         <xsd:attribute name=\"issuer\" type=\"xsd:string\" use=\"required\"/>\
         <xsd:attribute name=\"schemaLocation\" \
         type=\"xsd:anyURI\"/>{any}</xsd:complexType><xsd:complexType \
         name=\"InputToken\"><xsd:sequence><xsd:element name=\"Name\" \
         type=\"xsd:string\"/><xsd:element name=\"TokenType\" \
         type=\"xsd:anyURI\" minOccurs=\"0\" maxOccurs=\"unbounded\"/>\
         <xsd:element name=\"PolicyAssertion\" type=\"xsd:string\" \
         minOccurs=\"0\"/><xsd:element name=\"Condition\" \
         type=\"iya:Condition\" minOccurs=\"0\" \
         maxOccurs=\"unbounded\"/>{ext}</xsd:sequence><xsd:attribute \
         name=\"id\" type=\"xsd:NCName\" use=\"required\"/><xsd:attribute \
         name=\"enabled\" type=\"xsd:boolean\" \
         use=\"required\"/>{any}</xsd:complexType><xsd:complexType \
         name=\"OutputToken\"><xsd:sequence><xsd:element name=\"Name\" \
         type=\"xsd:string\"/><xsd:element name=\"TokenType\" \
         type=\"xsd:anyURI\" maxOccurs=\"unbounded\"/><xsd:element \
         name=\"ProofKey\" type=\"xsd:string\"/><xsd:element \
         name=\"Operations\"><xsd:simpleType><xsd:list><xsd:simpleType>\
         <xsd:restriction base=\"xsd:token\"><xsd:enumeration value=\"Issue\"/>\
         <xsd:enumeration value=\"Renew\"/><xsd:enumeration \
         value=\"Validate\"/><xsd:enumeration value=\"Cancel\"/>\
         </xsd:restriction></xsd:simpleType></xsd:list></xsd:simpleType>\
         </xsd:element><xsd:element name=\"Condition\" type=\"iya:Condition\" \
         minOccurs=\"0\" maxOccurs=\"unbounded\"/>{ext}</xsd:sequence>\
         <xsd:attribute name=\"id\" type=\"xsd:NCName\" use=\"required\"/>\
         <xsd:attribute name=\"enabled\" type=\"xsd:boolean\" \
         use=\"required\"/><xsd:attribute name=\"default\" \
         type=\"xsd:boolean\" use=\"required\"/>{any}</xsd:complexType>\
         <xsd:complexType name=\"Combination\"><xsd:sequence><xsd:element \
         name=\"Condition\" type=\"iya:Condition\" minOccurs=\"0\" \
         maxOccurs=\"unbounded\"/>{ext}</xsd:sequence><xsd:attribute \
         name=\"input\" type=\"xsd:NCName\" use=\"required\"/><xsd:attribute \
         name=\"output\" type=\"xsd:NCName\" use=\"required\"/><xsd:attribute \
         name=\"support\" use=\"required\"><xsd:simpleType><xsd:restriction \
         base=\"xsd:token\"><xsd:enumeration value=\"supported\"/>\
         <xsd:enumeration value=\"conditional\"/><xsd:enumeration \
         value=\"unsupported\"/></xsd:restriction></xsd:simpleType>\
         </xsd:attribute>{any}</xsd:complexType><xsd:complexType \
         name=\"Condition\"><xsd:simpleContent><xsd:extension \
         base=\"xsd:string\"><xsd:attribute name=\"kind\" type=\"xsd:NCName\" \
         use=\"required\"/><xsd:attribute name=\"setting\" \
         type=\"xsd:string\"/>{any}</xsd:extension></xsd:simpleContent>\
         </xsd:complexType></xsd:schema>\n"
    )
}
