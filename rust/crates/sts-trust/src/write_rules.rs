// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE SETTINGS OF KEYS AND CERTIFICATES MAY NOT BE SET TO. Each rule
//! is one Node hands `config.addWriteRule()` where the setting is read:
//! `SignaturePolicy.writeRule()`, `signingAlgorithmsWriteRule()`,
//! `xmlRsaExemptKeysWriteRule()`, `ForwardedClientCertificate.writeRule()`,
//! `sshUserCaLaneWriteRule()` and `OpenPgpKeys.laneWriteRule()`.
//!
//! What reads these settings skips what it cannot use, so a write that is
//! not refused here is accepted and does something other than what it says.

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{SettingValue, Settings, WriteRule};
use sts_crypto::algorithms::{Registry, Surface};

type Refused = Option<(String, ErrorCode)>;

/// A surface's list to sign with and its list to accept, and whether it
/// signs with RS256 where nothing is listed (`LISTS`).
struct Lists {
    sign: Option<&'static str>,
    accept: &'static str,
    rs256: bool,
}

const JOSE: &str = "keys.signingAlgorithms";
const DI: &str = "vc.cryptosuites";
const SAML_LIST: &str = "saml.signatureAlgorithms";
const SAML_ONE: &str = "saml.signatureAlgorithm";
const PQC_ONLY: &str = "keys.pqcOnly";
const PQ_SIGNING: &str = "keys.postQuantumSigning";

const LISTS: [Lists; 6] = [
    Lists {
        sign: Some(JOSE),
        accept: "keys.acceptedSigningAlgorithms",
        rs256: true,
    },
    Lists {
        sign: None,
        accept: "oauth2.httpSignatureAcceptedAlgorithms",
        rs256: false,
    },
    Lists {
        sign: Some("cose.algorithms"),
        accept: "cose.acceptedAlgorithms",
        rs256: false,
    },
    Lists {
        sign: Some(SAML_LIST),
        accept: "saml.acceptedSignatureAlgorithms",
        rs256: true,
    },
    Lists {
        sign: Some(DI),
        accept: "vc.acceptedCryptosuites",
        rs256: false,
    },
    Lists {
        sign: None,
        accept: "pki.acceptedSignatureAlgorithms",
        rs256: false,
    },
];

/// `CHOSEN`: a setting that names one algorithm, and the list it is in.
const CHOSEN: [(&str, &str); 10] = [
    ("oauth2.accessTokenSigningAlg", JOSE),
    ("oauth2.signedMetadataAlgorithm", JOSE),
    ("oauth2.httpSignatureResponseAlg", JOSE),
    ("wstrust.jwtAlgorithm", JOSE),
    ("ssf.signingAlgorithm", JOSE),
    ("oidfed.signingAlg", JOSE),
    ("oid4vci.credentialSigningAlgorithm", JOSE),
    ("oid4vp.requestObjectSigningAlgorithm", JOSE),
    ("oid4vp.x509SigningAlgorithm", JOSE),
    ("gnap.zcapCryptosuite", DI),
];

/// Two switches that contradict each other, and what is said of them.
struct Lanes {
    alongside: &'static str,
    only: &'static str,
    code: ErrorCode,
    why: &'static str,
}

const LANES: [Lanes; 2] = [
    Lanes {
        alongside: "pki.sshUserCaPqcAlongsideClassical",
        only: "pki.sshUserCaPqcOnly",
        code: codes::STS_PKI_0296,
        why: "post-quantum only signs a new certificate with the ML-DSA \
              authority, and a classical certificate beside one needs both",
    },
    Lanes {
        alongside: "openpgp.pqcAlongsideClassical",
        only: "openpgp.pqcOnly",
        code: codes::STS_OPENPGP_0027,
        why: "post-quantum only accepts a post-quantum key, and a \
              post-quantum key beside a classical one needs both",
    },
];

/// The rules, asked of every door that writes a setting.
pub struct KeySettingRules {
    settings: Weak<Settings>,
}

/// `parsed()`: a list, or a text of names between commas.
// A hot path (every rule of a write reads several), so no span.
fn names(value: &SettingValue) -> Vec<String> {
    let trimmed = |one: &str| {
        let one = one.trim();
        (!one.is_empty()).then(|| one.to_string())
    };
    match value {
        SettingValue::List(list) => {
            list.iter().filter_map(|one| trimmed(one)).collect()
        }
        other => other.as_str().split(',').filter_map(trimmed).collect(),
    }
}

/// Whether a text is a SHA-256 in hex.
fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `ForwardedClientCertificate.pinOf(text)` is something.
fn is_pin(text: &str) -> bool {
    let text = text.trim().to_lowercase();
    let body = text
        .strip_prefix("spki:")
        .or_else(|| text.strip_prefix("sha256:"))
        .or_else(|| text.strip_prefix("sha-256:"))
        .unwrap_or(&text);
    let hex: String = body
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    is_sha256_hex(&hex)
}

impl KeySettingRules {
    /// The rules added to the settings they are asked by, which own them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn install(settings: &Arc<Settings>) {
        settings.add_write_rule(Arc::new(KeySettingRules {
            settings: Arc::downgrade(settings),
        }));
    }

    /// `signingAlgorithmsWriteRule()`: OpenID Connect Discovery requires
    /// RS256.
    fn without_rs256(key: &str, value: &SettingValue) -> Refused {
        let list = names(value);
        if key != JOSE || list.is_empty() || list.iter().any(|a| a == "RS256") {
            return None;
        }
        Some((
            "\"keys.signingAlgorithms\" must include RS256, or be empty: \
             OpenID Connect Discovery requires RS256 in \
             id_token_signing_alg_values_supported, and it is the default \
             for ID Tokens and access tokens."
                .to_string(),
            codes::STS_KEYS_0167,
        ))
    }

    /// `xmlRsaExemptKeysWriteRule()`.
    fn exempt_keys(key: &str, value: &SettingValue) -> Refused {
        if key != "saml.xmlSignatureRsaExemptKeys" {
            return None;
        }
        let bad = names(value)
            .iter()
            .filter(|one| !is_sha256_hex(&one.replace(':', "")))
            .count();
        (bad > 0).then(|| {
            (
                format!(
                    "saml.xmlSignatureRsaExemptKeys holds the SHA-256 of each \
                     exempted key's SubjectPublicKeyInfo, 64 hexadecimal \
                     characters (colons are ignored); {bad} entr{} not one.",
                    if bad == 1 { "y is" } else { "ies are" }
                ),
                codes::STS_KEYS_0257,
            )
        })
    }

    /// `ForwardedClientCertificate.writeRule()`: a proxy is named by a pin
    /// or not at all.
    fn proxy_pins(key: &str, value: &SettingValue) -> Refused {
        const PINS: &str = "tls.trustedProxyCertificates";
        if key != PINS {
            return None;
        }
        let bad = names(value).into_iter().find(|one| !is_pin(one))?;
        let shown: String = bad.chars().take(80).collect();
        Some((
            format!(
                "{PINS} is refused: \"{shown}\" is neither the SHA-256 of a \
                 certificate (64 hex digits, colons and a sha256: prefix \
                 allowed) nor spki: followed by the SHA-256 of a \
                 SubjectPublicKeyInfo in the same form."
            ),
            codes::STS_TLS_0077,
        ))
    }

    fn lanes(settings: &Settings, key: &str, value: &SettingValue) -> Refused {
        let (row, other) = LANES.iter().find_map(|row| {
            if key == row.alongside {
                Some((row, row.only))
            } else {
                (key == row.only).then_some((row, row.alongside))
            }
        })?;
        if !value.as_bool() || !settings.beside(other).as_bool() {
            return None;
        }
        Some((
            format!(
                "\"{key}\" cannot be on while \"{other}\" is: {}. Turn \
                 \"{other}\" off first.",
                row.why
            ),
            row.code,
        ))
    }

    /// `SignaturePolicy.writeRule()`: a list names nothing twice; a realm
    /// accepts what it signs, so it cannot refuse its own tokens; a setting
    /// that chooses one algorithm chooses within its list; and
    /// `keys.pqcOnly` needs post-quantum signing on.
    fn signatures(
        settings: &Settings,
        key: &str,
        value: &SettingValue,
    ) -> Refused {
        Self::list(settings, key, value)
            .or_else(|| Self::chosen(settings, key, value))
            .or_else(|| Self::saml(settings, key, value))
            .or_else(|| Self::nothing_signs(settings, key, value))
            .or_else(|| Self::tls_names(key, value))
    }

    fn list(settings: &Settings, key: &str, value: &SettingValue) -> Refused {
        let row = LISTS
            .iter()
            .find(|row| row.sign == Some(key) || row.accept == key)?;
        let list = names(value);
        if list.iter().collect::<BTreeSet<_>>().len() != list.len() {
            return Some((
                format!("\"{key}\" names an algorithm twice."),
                codes::STS_KEYS_0189,
            ));
        }
        let (signs, accepts) = if key == row.accept {
            let signs = row.sign.map(|one| names(&settings.beside(one)));
            (signs.unwrap_or_default(), list)
        } else {
            (list, names(&settings.beside(row.accept)))
        };
        // Where nothing is listed to sign with, what the surface signs with
        // by default must still be accepted.
        let signed = if signs.is_empty() && row.rs256 {
            vec!["RS256".to_string()]
        } else {
            signs
        };
        let missing: Vec<String> = signed
            .into_iter()
            .filter(|id| !accepts.is_empty() && !accepts.contains(id))
            .collect();
        (!missing.is_empty()).then(|| {
            (
                format!(
                    "\"{}\" must include what this realm signs with, or it \
                     refuses its own signatures: {}.",
                    row.accept,
                    missing.join(", ")
                ),
                codes::STS_KEYS_0190,
            )
        })
    }

    fn chosen(settings: &Settings, key: &str, value: &SettingValue) -> Refused {
        let (_, list) = CHOSEN.iter().find(|(one, _)| *one == key)?;
        let named = value.as_str();
        let signs = names(&settings.beside(list));
        if named.is_empty()
            || named == "default"
            || signs.is_empty()
            || signs.iter().any(|one| one == named)
            || (*list == JOSE && named == "RS256")
        {
            return None;
        }
        Some((
            format!(
                "\"{key}\" must name an algorithm {list} lists; {named} is \
                 not one."
            ),
            codes::STS_KEYS_0192,
        ))
    }

    fn saml(settings: &Settings, key: &str, value: &SettingValue) -> Refused {
        let (signs, named) = match key {
            SAML_LIST => (value.clone(), settings.beside(SAML_ONE)),
            SAML_ONE => (settings.beside(SAML_LIST), value.clone()),
            _ => return None,
        };
        let (signs, named) = (names(&signs), named.as_str());
        // `xmlRowNamed()`: the row whose identifier ends in `#<name>`.
        let rows = Registry::get().on(Surface::Xml);
        let row = rows.into_iter().find(|row| {
            row.spelled(Surface::Xml).is_some_and(|uri| {
                uri.split('#').nth(1).is_some_and(|name| name == named)
            })
        })?;
        if signs.is_empty() || signs.contains(&row.id) {
            return None;
        }
        Some((
            format!(
                "\"saml.signatureAlgorithm\" must name an algorithm \
                 saml.signatureAlgorithms lists; {named} is not one."
            ),
            codes::STS_KEYS_0192,
        ))
    }

    fn nothing_signs(
        settings: &Settings,
        key: &str,
        value: &SettingValue,
    ) -> Refused {
        let refused = match key {
            PQC_ONLY => {
                value.as_bool() && !settings.beside(PQ_SIGNING).as_bool()
            }
            PQ_SIGNING => {
                !value.as_bool() && settings.beside(PQC_ONLY).as_bool()
            }
            _ => false,
        };
        refused.then(|| {
            (
                "keys.pqcOnly cannot be on while keys.postQuantumSigning is \
                 off: nothing could sign."
                    .to_string(),
                codes::STS_KEYS_0193,
            )
        })
    }

    fn tls_names(key: &str, value: &SettingValue) -> Refused {
        if key != "tls.signatureAlgorithms" {
            return None;
        }
        let unknown: Vec<&str> = value
            .as_str()
            .split(':')
            .filter(|name| {
                !name.is_empty()
                    && Registry::get().by_spelling(Surface::Tls, name).is_none()
            })
            .collect();
        (!unknown.is_empty()).then(|| {
            (
                format!(
                    "\"{key}\" names what this service has no row for: {}.",
                    unknown.join(", ")
                ),
                codes::STS_KEYS_0194,
            )
        })
    }
}

impl WriteRule for KeySettingRules {
    #[tracing::instrument(level = "debug", skip(self, parsed))]
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        // The settings own their rules: they are gone only when nothing is
        // left to write to.
        let settings = self.settings.upgrade()?;
        Self::without_rs256(key, parsed)
            .or_else(|| Self::exempt_keys(key, parsed))
            .or_else(|| Self::proxy_pins(key, parsed))
            .or_else(|| Self::lanes(&settings, key, parsed))
            .or_else(|| Self::signatures(&settings, key, parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proxy_is_named_by_a_pin() {
        let hex = "0f".repeat(32);
        for good in [
            hex.clone(),
            format!("sha256:{}", hex.to_uppercase()),
            format!("SPKI:{}", ["0f"; 32].join(":")),
        ] {
            assert!(is_pin(&good), "{good}");
        }
        for bad in ["", "spki:", "proxy.example", &hex[..62]] {
            assert!(!is_pin(bad), "{bad}");
        }
    }
}
