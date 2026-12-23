// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a Workbench draft SAYS: its subject and its extensions, as
//! `x509.rs` takes them (`common/pki_authoring.ts`'s `subjectFrom()`,
//! `extensionsFrom()` and the line readers under them). A line that does not
//! read refuses the certificate and says how it is written.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::errors::ErrorCode;
use sts_pki::x509::{extensions, names};

use super::{rows, text_of, word, Draft};

/// A line of the form that does not read.
#[derive(Debug)]
pub struct Unread {
    pub code: ErrorCode,
    pub sentence: String,
}

fn unread(code: ErrorCode, sentence: String) -> Unread {
    Unread { code, sentence }
}

/// `linesOf(draft, name)`: its lines, without the empty ones and comments.
fn lines_of(draft: &Draft, name: &str) -> Vec<String> {
    word(draft.get(name))
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(String::from)
        .collect()
}

/// `GENERAL_NAME_KINDS`.
const NAME_KINDS: [(&str, &str); 8] = [
    ("dns", "dns"),
    ("ip", "ip"),
    ("email", "email"),
    ("uri", "uri"),
    ("upn", "upn"),
    ("krb5", "krb5"),
    ("rid", "registeredID"),
    ("dirname", "dirName"),
];

/// `parseAltNames(lines)`.
fn alt_names(lines: &[String]) -> Result<Vec<Json>, Unread> {
    let mut out = Vec::new();
    for line in lines {
        let Some((kind, value)) = line.split_once(':') else {
            return Err(unread(
                codes::STS_PKI_0078,
                format!(
                    "Alternative name \"{line}\" has no type. Write \
                     dns:example.com, ip:10.0.0.1, email:a@b, uri:https://…, \
                     upn:user@REALM, krb5:host/x@REALM, rid:1.2.3.4, \
                     dirname:CN=x, or othername:<oid>:<base64 DER>."
                ),
            ));
        };
        let (kind, value) = (kind.trim().to_lowercase(), value.trim());
        if kind == "othername" {
            let Some((oid, der)) = value.split_once(':') else {
                return Err(unread(
                    codes::STS_PKI_0078,
                    "othername needs an OID and a base64 DER value: \
                     othername:1.2.3.4:BASE64"
                        .into(),
                ));
            };
            out.push(json!({ "kind": "otherName", "oid": oid.trim(),
                             "value": der.trim() }));
            continue;
        }
        let Some((_, as_kind)) = NAME_KINDS.iter().find(|(k, _)| *k == kind)
        else {
            let known: Vec<&str> = NAME_KINDS.iter().map(|(k, _)| *k).collect();
            return Err(unread(
                codes::STS_PKI_0078,
                format!(
                    "Unknown alternative name type \"{kind}\". The types are \
                     {} and othername.",
                    known.join(", ")
                ),
            ));
        };
        out.push(json!({ "kind": as_kind, "value": value }));
    }
    Ok(out)
}

/// `parseAccessDescriptions(lines)`.
fn access_descriptions(lines: &[String]) -> Result<Vec<Json>, Unread> {
    lines
        .iter()
        .map(|line| {
            let Some((method, url)) = line.split_once(':') else {
                return Err(unread(
                    codes::STS_PKI_0079,
                    format!(
                        "Access description \"{line}\" has no method. Write \
                         ocsp:http://… or caissuers:http://… — or \
                         <oid>:<url> for a method this page does not name."
                    ),
                ));
            };
            let method = method.trim();
            let known = extensions::AIA_METHODS
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(method))
                .map_or(method, |(name, _)| *name);
            Ok(json!({ "method": known, "url": url.trim() }))
        })
        .collect()
}

/// `parsePolicies(lines)`: `oid|cps=…|notice=…`.
fn policies(lines: &[String]) -> Vec<Json> {
    lines
        .iter()
        .map(|line| {
            let mut parts = line.split('|');
            let mut out = Map::new();
            let oid = parts.next().unwrap_or_default().trim();
            out.insert("oid".into(), json!(oid));
            for piece in parts {
                let Some((name, value)) = piece.split_once('=') else {
                    continue;
                };
                let name = name.trim().to_lowercase();
                if name == "cps" || name == "notice" {
                    out.insert(name, json!(value.trim()));
                }
            }
            Json::Object(out)
        })
        .collect()
}

/// `parsePolicyMappings(lines)`.
fn policy_mappings(lines: &[String]) -> Result<Vec<Json>, Unread> {
    lines
        .iter()
        .map(|line| match line.split_once('=') {
            Some((issuer, subject)) => Ok(json!({
                "issuer": issuer.trim(), "subject": subject.trim()
            })),
            None => Err(unread(
                codes::STS_PKI_0080,
                format!(
                    "A policy mapping is <issuer oid>=<subject oid>; got \
                     \"{line}\"."
                ),
            )),
        })
        .collect()
}

/// `parseNameConstraints(lines)`: the permitted, then the excluded.
fn name_constraints(
    lines: &[String],
) -> Result<(Vec<Json>, Vec<Json>), Unread> {
    let (mut permitted, mut excluded) = (Vec::new(), Vec::new());
    for line in lines {
        let Some((verb, name)) = line.split_once(' ') else {
            return Err(unread(
                codes::STS_PKI_0081,
                format!(
                    "A name constraint is \"permit <name>\" or \"exclude \
                     <name>\"; got \"{line}\"."
                ),
            ));
        };
        let verb = verb.trim().to_lowercase();
        let name = alt_names(&[name.trim().to_string()])?;
        match verb.as_str() {
            "permit" | "permitted" => permitted.extend(name),
            "exclude" | "excluded" => excluded.extend(name),
            _ => {
                return Err(unread(
                    codes::STS_PKI_0081,
                    format!(
                        "A name constraint starts with \"permit\" or \
                         \"exclude\"; got \"{verb}\"."
                    ),
                ))
            }
        }
    }
    Ok((permitted, excluded))
}

/// `parseCustomExtensions(lines)`: `oid|critical or -|base64 DER`.
fn custom_extensions(lines: &[String]) -> Result<Vec<Json>, Unread> {
    lines
        .iter()
        .map(|line| {
            let parts: Vec<&str> = line.splitn(3, '|').collect();
            let [oid, critical, value] = parts[..] else {
                return Err(unread(
                    codes::STS_PKI_0082,
                    format!(
                        "A custom extension is <oid>|<critical or -\
                         >|<base64 DER>; got \"{line}\"."
                    ),
                ));
            };
            let critical = critical.trim().to_lowercase().starts_with("crit");
            Ok(json!({ "oid": oid.trim(), "critical": critical,
                       "value": value.trim() }))
        })
        .collect()
}

/// `subjectFrom(draft)`: the named boxes in their order, then the extra
/// lines, each by its name where one is known and by its OID otherwise.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject_of(draft: &Draft) -> Result<Vec<Json>, Unread> {
    let mut out = Vec::new();
    for row in rows("dnFields") {
        let value = text_of(draft, &word(row.get("field")));
        if !value.is_empty() {
            out.push(json!({ "name": row["attr"], "value": value }));
        }
    }
    for line in lines_of(draft, "pki_dn_extra") {
        let Some((name, value)) = line.split_once('=') else {
            return Err(unread(
                codes::STS_PKI_0083,
                format!(
                    "An extra subject attribute is NAME=value or OID=value; \
                     got \"{line}\"."
                ),
            ));
        };
        let (name, value) = (name.trim(), value.trim());
        let known = names::DN_ATTRS.iter().any(|one| one.name == name);
        out.push(if known {
            json!({ "name": name, "value": value })
        } else {
            json!({ "oid": name, "value": value })
        });
    }
    Ok(out)
}

/// `extensionsFrom(draft)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn extensions_of(draft: &Draft) -> Result<Json, Unread> {
    let flag = |name: &str| draft.get(name) == Some(&json!(true));
    let text = |name: &str| text_of(draft, name);
    let lines = |name: &str| lines_of(draft, name);
    let ticked = |prefix: &str, names: Vec<&str>| -> Vec<String> {
        names
            .into_iter()
            .filter(|name| flag(&format!("{prefix}{name}")))
            .map(String::from)
            .collect()
    };
    let key_usages = extensions::KEY_USAGE_BITS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    let netscape = extensions::NS_CERT_TYPE_BITS
        .iter()
        .map(|(name, _)| *name)
        .collect();
    let purposes = extensions::EKU_OIDS.iter().map(|(name, _)| *name).collect();
    let mut purposes = ticked("pki_eku_", purposes);
    purposes.extend(lines("pki_eku_extra"));
    let (permitted, excluded) =
        name_constraints(&lines("pki_name_constraints"))?;
    Ok(json!({
        "basicConstraints": {
            "present": flag("pki_ext_bc"),
            "ca": flag("pki_bc_ca"),
            "pathLen": text("pki_bc_pathlen"),
            "critical": flag("pki_bc_critical"),
        },
        "keyUsage": {
            "present": flag("pki_ext_ku"),
            "usages": ticked("pki_ku_", key_usages),
            "critical": flag("pki_ku_critical"),
        },
        "extKeyUsage": {
            "present": flag("pki_ext_eku"),
            "usages": purposes,
            "critical": flag("pki_eku_critical"),
        },
        "subjectKeyIdentifier": {
            "present": flag("pki_ext_skid"), "critical": false,
        },
        "authorityKeyIdentifier": {
            "present": flag("pki_ext_akid"),
            "critical": false,
            "includeIssuerAndSerial": flag("pki_akid_issuer_serial"),
        },
        "subjectAltName": {
            "present": flag("pki_ext_san"),
            "names": alt_names(&lines("pki_san"))?,
            "critical": flag("pki_san_critical"),
        },
        "issuerAltName": {
            "present": flag("pki_ext_ian"),
            "names": alt_names(&lines("pki_ian"))?,
            "critical": flag("pki_ian_critical"),
        },
        "cRLDistributionPoints": {
            "present": flag("pki_ext_cdp"),
            "urls": lines("pki_cdp"),
            "critical": flag("pki_cdp_critical"),
        },
        "freshestCRL": {
            "present": flag("pki_ext_freshest"),
            "urls": lines("pki_freshest"),
            "critical": false,
        },
        "authorityInfoAccess": {
            "present": flag("pki_ext_aia"),
            "entries": access_descriptions(&lines("pki_aia"))?,
            "critical": false,
        },
        "subjectInfoAccess": {
            "present": flag("pki_ext_sia"),
            "entries": access_descriptions(&lines("pki_sia"))?,
            "critical": false,
        },
        "certificatePolicies": {
            "present": flag("pki_ext_policies"),
            "policies": policies(&lines("pki_policies")),
            "critical": flag("pki_policies_critical"),
        },
        "policyMappings": {
            "present": flag("pki_ext_policy_mappings"),
            "mappings": policy_mappings(&lines("pki_policy_mappings"))?,
            "critical": true,
        },
        "policyConstraints": {
            "present": flag("pki_ext_policy_constraints"),
            "requireExplicitPolicy": text("pki_require_explicit_policy"),
            "inhibitPolicyMapping": text("pki_inhibit_policy_mapping"),
            "critical": true,
        },
        "nameConstraints": {
            "present": flag("pki_ext_name_constraints"),
            "permitted": permitted,
            "excluded": excluded,
            "critical": flag("pki_nc_critical"),
        },
        "inhibitAnyPolicy": {
            "present": flag("pki_ext_inhibit_any"),
            "skipCerts": text("pki_inhibit_any_skip"),
            "critical": true,
        },
        "privateKeyUsagePeriod": {
            "present": flag("pki_ext_pkup"),
            "notBefore": text("pki_pkup_not_before"),
            "notAfter": text("pki_pkup_not_after"),
            "critical": false,
        },
        "tlsFeature": {
            "present": flag("pki_ext_tls_feature"),
            "features": lines("pki_tls_feature"),
            "critical": false,
        },
        "ocspNoCheck": {
            "present": flag("pki_ext_ocsp_nocheck"), "critical": false,
        },
        "netscapeCertType": {
            "present": flag("pki_ext_ns_cert_type"),
            "types": ticked("pki_ns_", netscape),
            "critical": false,
        },
        "netscapeComment": {
            "present": flag("pki_ext_ns_comment"),
            "text": text("pki_ns_comment"),
            "critical": false,
        },
        "custom": custom_extensions(&lines("pki_custom_extensions"))?,
    }))
}
