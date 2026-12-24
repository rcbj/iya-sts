// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Whether two distinguished names are one name (`certificate_subject.js`'s
//! `parseDn()`, `normalDn()` and `subjectOf()`): RFC 4514 read, the
//! attribute types folded to one spelling, the values compared as RFC
//! 4518's caseIgnoreMatch approximates it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::LazyLock;

use sts_pki::path::entry::Entry;
use unicode_normalization::UnicodeNormalization;

/// One `type=value`; a value beginning `#` is the hex of its BER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ava {
    pub kind: String,
    pub value: String,
}

/// A name's RDNs, leaf first.
pub type Rdns = Vec<Vec<Ava>>;

/// `TYPE_ALIASES`: each type's one spelling, by every other.
static TYPE_ALIASES: LazyLock<HashMap<&'static str, &'static str>> =
    LazyLock::new(|| {
        [
            ("cn", &["commonname", "2.5.4.3"][..]),
            ("c", &["countryname", "2.5.4.6"]),
            ("l", &["localityname", "2.5.4.7"]),
            ("st", &["stateorprovincename", "2.5.4.8"]),
            ("street", &["streetaddress", "2.5.4.9"]),
            ("o", &["organizationname", "2.5.4.10"]),
            ("ou", &["organizationalunitname", "2.5.4.11"]),
            ("dc", &["domaincomponent", "0.9.2342.19200300.100.1.25"]),
            ("uid", &["userid", "0.9.2342.19200300.100.1.1"]),
            ("sn", &["surname", "2.5.4.4"]),
            ("givenname", &["gn", "2.5.4.42"]),
            ("title", &["2.5.4.12"]),
            ("serialnumber", &["2.5.4.5"]),
            ("postalcode", &["2.5.4.17"]),
            ("dnqualifier", &["2.5.4.46"]),
            ("emailaddress", &["e", "1.2.840.113549.1.9.1"]),
        ]
        .into_iter()
        .flat_map(|(one, others)| others.iter().map(move |o| (*o, one)))
        .collect()
    });

fn is_js_space(c: char) -> bool {
    // JavaScript's `\s`: every Unicode space and the byte order mark, and
    // not U+0085.
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

fn type_holds(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    match bytes.first() {
        Some(b) if b.is_ascii_alphabetic() => bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-'),
        Some(b) if b.is_ascii_digit() => kind.split('.').all(|arc| {
            !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit())
        }),
        _ => false,
    }
}

/// `parseDn()`: `None` where the text is not RFC 4514; an empty text is a
/// name of no RDNs.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse_dn(text: &str) -> Option<Rdns> {
    let s: Vec<char> = text.chars().collect();
    let at = |i: usize| s.get(i).copied();
    let hex = |c: Option<char>| c.and_then(|c| c.to_digit(16));
    let mut rdns: Rdns = Vec::new();
    let mut rdn: Vec<Ava> = Vec::new();
    let mut i = 0;
    loop {
        while at(i) == Some(' ') {
            i += 1;
        }
        let start = i;
        while i < s.len() && s[i] != '=' {
            i += 1;
        }
        if i >= s.len() {
            if rdns.is_empty()
                && rdn.is_empty()
                && text.chars().all(is_js_space)
            {
                return Some(rdns);
            }
            return None;
        }
        let kind: String = s[start..i].iter().collect();
        let kind = kind.trim_matches(is_js_space).to_string();
        if !type_holds(&kind) {
            return None;
        }
        i += 1;
        while at(i) == Some(' ') {
            i += 1;
        }
        let value = if at(i) == Some('#') {
            i += 1;
            let from = i;
            while hex(at(i)).is_some() {
                i += 1;
            }
            if i == from || (i - from) % 2 == 1 {
                return None;
            }
            let digits: String = s[from..i].iter().collect();
            while at(i) == Some(' ') {
                i += 1;
            }
            format!("#{}", digits.to_lowercase())
        } else {
            let mut bytes: Vec<u8> = Vec::new();
            let mut trailing = 0;
            while let Some(c) = at(i) {
                if c == ',' || c == '+' {
                    break;
                }
                if c == '\\' {
                    let next = at(i + 1)?;
                    if let (Some(high), Some(low)) =
                        (hex(Some(next)), hex(at(i + 2)))
                    {
                        bytes.push((high * 16 + low) as u8);
                        i += 3;
                    } else {
                        push_units(&mut bytes, next);
                        i += 2;
                    }
                    trailing = 0;
                    continue;
                }
                if matches!(c, '"' | ';' | '<' | '>') {
                    return None;
                }
                trailing = if c == ' ' { trailing + 1 } else { 0 };
                push_units(&mut bytes, c);
                i += 1;
            }
            let value = String::from_utf8_lossy(&bytes).into_owned();
            value[..value.len() - trailing].to_string()
        };
        rdn.push(Ava { kind, value });
        match at(i) {
            Some('+') => {
                i += 1;
                continue;
            }
            Some(',') => {
                rdns.push(std::mem::take(&mut rdn));
                i += 1;
                if i >= s.len() {
                    return None;
                }
            }
            None => {
                rdns.push(rdn);
                return Some(rdns);
            }
            Some(_) => return None,
        }
    }
}

/// Node walks a string by UTF-16 unit and encodes each unit alone, so a
/// character outside the Basic Multilingual Plane becomes two replacement
/// characters. Kept, so the two services agree about every name.
fn push_units(bytes: &mut Vec<u8>, c: char) {
    if c.len_utf16() == 2 {
        bytes.extend_from_slice("\u{fffd}\u{fffd}".as_bytes());
    } else {
        let mut buffer = [0; 4];
        bytes.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
    }
}

fn normal_type(kind: &str) -> String {
    let lower = kind.to_lowercase();
    TYPE_ALIASES
        .get(lower.as_str())
        .map_or(lower, |one| (*one).to_string())
}

fn normal_value(value: &str) -> String {
    if value.starts_with('#') {
        return value.to_lowercase();
    }
    let folded = value.nfkc().collect::<String>().to_lowercase();
    folded
        .split(is_js_space)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `normalDn()`: a name's comparison key, `None` where the text is not a
/// name or names nothing. Two names are one when their keys are equal.
#[tracing::instrument(level = "debug", skip_all)]
pub fn normal_dn(text: &str) -> Option<Vec<Vec<(String, String)>>> {
    let rdns = parse_dn(text)?;
    if rdns.is_empty() {
        return None;
    }
    Some(
        rdns.iter()
            .map(|rdn| {
                let mut avas: Vec<(String, String)> = rdn
                    .iter()
                    .map(|a| (normal_type(&a.kind), normal_value(&a.value)))
                    .collect();
                avas.sort();
                avas
            })
            .collect(),
    )
}

fn escape_value(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if matches!(c, '\\' | ',' | '+' | '"' | '<' | '>' | ';' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    if out.starts_with(['#', ' ']) {
        out.insert(0, '\\');
    }
    if out.chars().count() > 1 && out.ends_with(' ') {
        out.pop();
        out.push_str("\\ ");
    }
    out
}

/// `subjectOf()`: the subject as RFC 4514 writes it, leaf first; empty
/// where it cannot be read back.
#[tracing::instrument(level = "debug", skip_all)]
pub fn subject_of(cert: &Entry) -> String {
    let read = sts_pki::x509::read::Certificate::from_der(&cert.der);
    read.map_or(String::new(), |c| written(&c.subject_der))
}

/// The issuer, written the same.
#[tracing::instrument(level = "debug", skip_all)]
pub fn issuer_of(cert: &Entry) -> String {
    let read = sts_pki::x509::read::Certificate::from_der(&cert.der);
    read.map_or(String::new(), |c| written(&c.issuer_der))
}

fn written(name: &[u8]) -> String {
    let mut rdns: Rdns = Vec::new();
    for line in sts_pki::path::entry::name_lines(name) {
        if line.chars().all(is_js_space) {
            continue;
        }
        match parse_dn(&line.replace(" + ", "+")) {
            Some(mut one) if one.len() == 1 => rdns.append(&mut one),
            _ => return String::new(),
        }
    }
    rdns.reverse();
    rdns.iter()
        .map(|rdn| {
            rdn.iter()
                .map(|a| {
                    let value = if a.value.starts_with('#') {
                        a.value.clone()
                    } else {
                        escape_value(&a.value)
                    };
                    format!("{}={}", a.kind, value)
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// RFC 8705 section 2.1.2's five parameters, by the GeneralName tag each
/// reads; the subject has none.
const MEMBERS: [(&str, Option<u8>); 5] = [
    ("tls_client_auth_subject_dn", None),
    ("tls_client_auth_san_dns", Some(0x82)),
    ("tls_client_auth_san_uri", Some(0x86)),
    ("tls_client_auth_san_ip", Some(0x87)),
    ("tls_client_auth_san_email", Some(0x81)),
];

fn address_of(octets: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(octets)
        .map(IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(octets).map(IpAddr::from))
        .ok()
}

/// `subjectAltNamesOf()`: the names of one kind.
fn alternative_names(cert: &Entry, tag: u8) -> Vec<String> {
    let Ok(read) = sts_pki::x509::read::Certificate::from_der(&cert.der) else {
        return Vec::new();
    };
    let Some(names) = read
        .extension("2.5.29.17")
        .and_then(|ext| sts_pki::der::read(&ext.value))
        .and_then(|seq| sts_pki::der::children(seq.content))
    else {
        return Vec::new();
    };
    names
        .iter()
        .filter(|name| name.tag == tag)
        .filter_map(|name| {
            if tag == 0x87 {
                return address_of(name.content).map(|a| a.to_string());
            }
            Some(name.content.iter().map(|&b| char::from(b)).collect())
        })
        .collect()
}

/// Whether a certificate carries the one subject an RFC 8705 client
/// registered, and what it carries of that kind for a refusal to quote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Matched {
    pub ok: bool,
    pub presented: Vec<String>,
}

/// `matches()`: a DN compared as a name, a dNSName without its case, an
/// address by its octets, an rfc822Name with its host's case folded (RFC
/// 5280 section 7.5), and a URI exactly.
#[tracing::instrument(level = "debug", skip(registered, der))]
pub fn matches(member: &str, registered: &str, der: &[u8]) -> Matched {
    let Some((_, tag)) = MEMBERS.iter().find(|(name, _)| *name == member)
    else {
        return Matched::default();
    };
    let Some(cert) = Entry::from_der(der) else {
        return Matched::default();
    };
    let Some(tag) = *tag else {
        let subject = subject_of(&cert);
        let wanted = normal_dn(registered);
        return Matched {
            ok: wanted.is_some() && wanted == normal_dn(&subject),
            presented: Some(subject)
                .filter(|text| !text.is_empty())
                .into_iter()
                .collect(),
        };
    };
    let key = |text: &str| -> Option<String> {
        let text = text.trim();
        let folded = match tag {
            0x82 => {
                let lower = text.to_lowercase();
                lower.strip_suffix('.').unwrap_or(&lower).to_string()
            }
            0x87 => text.parse::<IpAddr>().ok()?.to_string(),
            0x81 => match text.rsplit_once('@') {
                Some((local, host)) => {
                    format!("{local}@{}", host.to_lowercase())
                }
                None => text.to_string(),
            },
            _ => text.to_string(),
        };
        (!folded.is_empty()).then_some(folded)
    };
    let presented = alternative_names(&cert, tag);
    let wanted = key(registered);
    Matched {
        ok: wanted.is_some() && presented.iter().any(|one| key(one) == wanted),
        presented,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn one_name_in_two_spellings() {
        let a = normal_dn("CN=Alice  Smith , O=Example\\, Inc.,C=US");
        let b =
            normal_dn("commonName=alice smith,2.5.4.10=EXAMPLE\\2C inc.,c=us");
        assert!(a.is_some());
        assert_eq!(a, b);
        assert_eq!(normal_dn("CN=a+UID=b,O=c"), normal_dn("uid=B+cn=A,o=C"));
        assert_ne!(normal_dn("CN=a,O=b"), normal_dn("O=b,CN=a"));
    }

    #[test]
    fn what_is_not_a_name() {
        for text in [
            "",
            "alice",
            "CN=a,",
            "CN=\"a\"",
            "CN=a\\",
            "1..2=a",
            "CN=#0",
            "CN=#0c0161x",
        ] {
            assert_eq!(normal_dn(text), None, "{text}");
        }
        assert_eq!(parse_dn("CN=a\\ ").unwrap()[0][0].value, "a ");
        assert_eq!(parse_dn("CN=a  ").unwrap()[0][0].value, "a");
    }

    #[test]
    fn a_registered_subject_is_matched_as_its_kind_is_compared() {
        let cert = sts_pki::listener::bootstrap(
            &sts_pki::listener::ListenerIdentity {
                hostnames: vec!["Client.example".into()],
                ips: vec!["2001:db8::1".into(), "192.0.2.7".into()],
                organisation: "Acme, Inc.".into(),
                rsa_bits: 2048,
                self_signed_years: 1,
            },
            "rsa",
        )
        .unwrap();
        let der = sts_pki::x509::keys::pem_to_der(&cert.cert_pem).unwrap();
        let ask = |member: &str, value: &str| {
            matches(&format!("tls_client_auth_{member}"), value, &der)
        };
        let subject = ask("subject_dn", "CN=nobody");
        assert!(!subject.ok);
        assert!(ask("subject_dn", &subject.presented[0]).ok);
        assert!(ask("subject_dn", &subject.presented[0].to_lowercase()).ok);
        for (member, value, ok) in [
            ("san_dns", "client.EXAMPLE.", true),
            ("san_dns", "example", false),
            ("san_dns", "", false),
            ("san_ip", "2001:DB8:0:0:0:0:0:1", true),
            ("san_ip", "192.0.2.7", true),
            ("san_ip", "192.0.2.8", false),
            ("san_ip", "client.example", false),
            ("san_uri", "client.example", false),
            ("san_email", "client.example", false),
            ("nothing", "client.example", false),
        ] {
            assert_eq!(ask(member, value).ok, ok, "{member} {value}");
        }
        assert!(!matches("tls_client_auth_san_dns", "a", b"no").ok);
    }
}
