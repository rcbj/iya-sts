// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A directory name as the revocation code compares, prints and dials it:
//! `nameKey()`, `describeName()`, `escapeDnValue()`, `wholeNameOf()`,
//! `generalNameKey()`.
//!
//! Every function here is a hot path, asked of every certificate of every
//! chain, and carries no span; the walk above them has its own.

use crate::der::{self, Element};
use crate::path::facts::{is_string_type, string_of};

/// One attribute of a name; `value` is `None` where it is not a string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub oid: String,
    pub value: Option<String>,
}

/// A name, flattened as pkijs flattens it, with its own DER.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub der: Vec<u8>,
    pub attributes: Vec<Attribute>,
    /// Whether every RDN holds exactly one attribute.
    pub single_valued: bool,
}

const SHORT_NAMES: [(&str, &str); 8] = [
    ("2.5.4.3", "CN"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.6", "C"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("0.9.2342.19200300.100.1.1", "UID"),
];

fn short_name(oid: &str) -> &str {
    SHORT_NAMES
        .iter()
        .find(|(o, _)| *o == oid)
        .map_or(oid, |(_, n)| *n)
}

fn attribute_of(atv: &Element<'_>) -> Option<Attribute> {
    let parts = der::children(atv.content)?;
    let oid = der::oid_string(parts.first()?.content)?;
    let value = parts
        .get(1)
        .filter(|v| is_string_type(v.tag))
        .map(|v| string_of(v));
    Some(Attribute { oid, value })
}

impl Name {
    /// A Name read from its DER, `None` when it is not one.
    pub fn from_der(bytes: &[u8]) -> Option<Name> {
        let node = der::read(bytes)?;
        if node.tag != der::SEQUENCE {
            return None;
        }
        let mut attributes = Vec::new();
        let mut single_valued = true;
        for set in der::children(node.content)? {
            let atvs = der::children(set.content)?;
            single_valued = single_valued && atvs.len() == 1;
            for atv in &atvs {
                attributes.push(attribute_of(atv)?);
            }
        }
        Some(Name {
            der: node.raw.to_vec(),
            attributes,
            single_valued,
        })
    }

    /// `nameKey()`: compared with case and runs of white space folded.
    #[must_use]
    pub fn key(&self) -> String {
        key_of(&self.attributes)
    }

    /// `describeName()`: `CN=x, O=y`.
    #[must_use]
    pub fn describe(&self) -> String {
        self.attributes
            .iter()
            .map(|a| {
                format!(
                    "{}={}",
                    short_name(&a.oid),
                    a.value.as_deref().unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn key_of(attributes: &[Attribute]) -> String {
    attributes
        .iter()
        .map(|a| {
            let folded = a
                .value
                .as_deref()
                .unwrap_or_default()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase();
            format!("{}={}", a.oid, folded)
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// `escapeDnValue()`: RFC 4514 section 2.4.
fn escape_dn_value(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '\\' | ',' | '+' | '"' | '<' | '>' | ';' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    if out.starts_with(' ') || out.starts_with('#') {
        out.insert(0, '\\');
    }
    if out.ends_with(' ') {
        out.pop();
        out.push_str("\\ ");
    }
    out
}

/// A name relative to a CRL issuer, made whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WholeName {
    /// `dn:` and the name's key, as [`general_name_key`] writes one.
    pub key: String,
    /// RFC 4514, most specific RDN first.
    pub dn: String,
}

/// `wholeNameOf()`: an issuer's name with `nameRelativeToCRLIssuer` added
/// (RFC 5280 section 4.2.1.13), or why it has no one spelling.
pub fn whole_name(
    issuer: &Name,
    relative_rdn: &[u8],
) -> Result<WholeName, String> {
    let unreadable = |what: &str| {
        Err(format!("its relative name could not be read: {}", what))
    };
    let Some(node) = der::read(relative_rdn) else {
        return unreadable("not DER");
    };
    let Some(atvs) = der::children(node.content) else {
        return unreadable("not a RelativeDistinguishedName");
    };
    let Some(added) = atvs
        .iter()
        .map(attribute_of)
        .collect::<Option<Vec<Attribute>>>()
    else {
        return unreadable("not an AttributeTypeAndValue");
    };
    if added.len() != 1 || !issuer.single_valued {
        return Err("its name relative to the CRL issuer involves a \
                    multi-valued RDN, which cannot be written back as one \
                    unambiguous DN"
            .to_string());
    }
    let all: Vec<Attribute> =
        issuer.attributes.iter().chain(&added).cloned().collect();
    if all.iter().any(|a| a.value.is_none()) {
        return Err("its name relative to the CRL issuer carries a value \
                    that is not a string, which has no RFC 4514 spelling"
            .to_string());
    }
    let dn = all
        .iter()
        .rev()
        .map(|a| {
            format!(
                "{}={}",
                short_name(&a.oid),
                escape_dn_value(a.value.as_deref().unwrap_or_default())
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    Ok(WholeName {
        key: format!("dn:{}", key_of(&all)),
        dn,
    })
}

/// A GeneralName of the kinds these documents use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeneralName {
    Uri(String),
    Directory(Name),
    Other(u32),
}

impl GeneralName {
    /// One GeneralName, `None` when it is not one.
    pub fn from_element(e: &Element<'_>) -> Option<GeneralName> {
        if e.class != 2 || e.number > 8 {
            return None;
        }
        Some(match e.number {
            6 => GeneralName::Uri(
                e.content.iter().map(|&b| char::from(b)).collect(),
            ),
            4 => GeneralName::Directory(Name::from_der(e.content)?),
            n => GeneralName::Other(n),
        })
    }

    /// The GeneralNames inside an element, `None` when one is not readable.
    pub fn all_in(e: &Element<'_>) -> Option<Vec<GeneralName>> {
        der::children(e.content)?
            .iter()
            .map(GeneralName::from_element)
            .collect()
    }

    /// `generalNameKey()`: what two spellings of one point compare by.
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            GeneralName::Uri(u) => format!("uri:{}", u),
            GeneralName::Directory(n) => format!("dn:{}", n.key()),
            GeneralName::Other(n) => format!("type{}", n),
        }
    }
}

/// The first directory name among some general names.
#[must_use]
pub fn directory_name(names: &[GeneralName]) -> Option<Name> {
    names.iter().find_map(|n| match n {
        GeneralName::Directory(d) => Some(d.clone()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests
    use super::*;
    use crate::der::{oid, sequence, set, utf8_string};

    fn atv(o: &str, v: &str) -> Vec<u8> {
        sequence(&[oid(o).unwrap(), utf8_string(v)])
    }

    #[test]
    fn a_relative_name_is_written_as_rfc_4514() {
        let issuer = Name::from_der(&sequence(&[
            set(&[atv("2.5.4.10", "Acme, Inc.")]),
            set(&[atv("2.5.4.3", " CA  One ")]),
        ]))
        .unwrap();
        assert_eq!(issuer.key(), "2.5.4.10=acme, inc.,2.5.4.3=ca one");
        let whole = whole_name(&issuer, &set(&[atv("2.5.4.3", "#1")])).unwrap();
        assert_eq!(whole.dn, "CN=\\#1,CN=\\ CA  One\\ ,O=Acme\\, Inc.");
        // A multi-valued RDN has no one spelling.
        let two = set(&[atv("2.5.4.3", "a"), atv("2.5.4.10", "b")]);
        assert!(whole_name(&issuer, &two)
            .unwrap_err()
            .contains("multi-valued"));
    }
}
