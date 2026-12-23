// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH KEY EXCHANGE A CONNECTION NEGOTIATED (`tls/key_exchange.ts`,
//! #2220), read off the session the server holds: the IANA Supported Groups
//! code point, its name, and whether it is post-quantum.

use serde_json::{json, Value as Json};

/// The context tag OpenSSL's `SSL_SESSION_ASN1` keeps `kex_group` under.
const KEX_GROUP_TAG: u8 = 0xb3;

// The registry's rows a TLS 1.2 or 1.3 handshake here can negotiate: the
// code point, the name, and whether it is post-quantum and a hybrid.
const GROUPS: [(u32, &str, bool, bool); 22] = [
    (0x0017, "secp256r1", false, false),
    (0x0018, "secp384r1", false, false),
    (0x0019, "secp521r1", false, false),
    (0x001a, "brainpoolP256r1", false, false),
    (0x001b, "brainpoolP384r1", false, false),
    (0x001c, "brainpoolP512r1", false, false),
    (0x001d, "x25519", false, false),
    (0x001e, "x448", false, false),
    (0x001f, "brainpoolP256r1tls13", false, false),
    (0x0020, "brainpoolP384r1tls13", false, false),
    (0x0021, "brainpoolP512r1tls13", false, false),
    (0x0100, "ffdhe2048", false, false),
    (0x0101, "ffdhe3072", false, false),
    (0x0102, "ffdhe4096", false, false),
    (0x0103, "ffdhe6144", false, false),
    (0x0104, "ffdhe8192", false, false),
    (0x0200, "MLKEM512", true, false),
    (0x0201, "MLKEM768", true, false),
    (0x0202, "MLKEM1024", true, false),
    (0x11eb, "SecP256r1MLKEM768", true, true),
    (0x11ec, "X25519MLKEM768", true, true),
    (0x11ed, "SecP384r1MLKEM1024", true, true),
];

/// What a connection's key was agreed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Group {
    /// Nothing in the session says.
    #[default]
    Unknown,
    /// RSA key transport: no key was agreed at all.
    KeyTransport,
    /// An IANA Supported Groups code point.
    Code(u32),
}

// A DER tag and length: the content, and what follows it.
fn read(from: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, rest) = from.split_first()?;
    let (first, rest) = rest.split_first()?;
    let (length, rest) = if first & 0x80 == 0 {
        (usize::from(*first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        let sum = bytes.iter().fold(0, |n, b| (n << 8) | usize::from(*b));
        (sum, rest)
    };
    (rest.len() >= length).then(|| {
        let (content, after) = rest.split_at(length);
        (*tag, content, after)
    })
}

/// `groupCodeOfSession()` and the key transport rule of `negotiatedOn()`:
/// the group in an OpenSSL `SSL_SESSION`, DER.
// Hot path (every handshake): no span.
pub fn group_of(session: &[u8], version: &str, cipher: &str) -> Group {
    let agrees = ["DHE", "EDH"].iter().any(|k| cipher.contains(k));
    if version != "TLSv1.3" && !cipher.is_empty() && !agrees {
        return Group::KeyTransport;
    }
    let Some((0x30, mut fields, _)) = read(session) else {
        return Group::Unknown;
    };
    while let Some((tag, content, after)) = read(fields) {
        if tag == KEX_GROUP_TAG {
            // [19] EXPLICIT INTEGER.
            return match read(content) {
                Some((0x02, n, _)) if (1..=4).contains(&n.len()) => {
                    Group::Code(
                        n.iter().fold(0, |v, b| (v << 8) | u32::from(*b)),
                    )
                }
                _ => Group::Unknown,
            };
        }
        fields = after;
    }
    Group::Unknown
}

/// `describeCode()`: `{group, codePoint, postQuantum, hybrid}`.
#[tracing::instrument(level = "debug")]
pub fn negotiated(group: Group) -> Json {
    let said = |name: &str, code: Option<u32>, quantum: bool, hybrid: bool| {
        json!({ "group": name, "codePoint": code, "postQuantum": quantum,
                "hybrid": hybrid })
    };
    match group {
        Group::Unknown => said("unknown", None, false, false),
        Group::KeyTransport => said("none", None, false, false),
        Group::Code(code) => match GROUPS.iter().find(|row| row.0 == code) {
            Some((_, name, quantum, hybrid)) => {
                said(name, Some(code), *quantum, *hybrid)
            }
            None => said(&format!("0x{code:04x}"), Some(code), false, false),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // SEQUENCE { INTEGER 1, [19] { INTEGER 0x11ec } }
    const HYBRID: [u8; 11] = [
        0x30, 0x09, 0x02, 0x01, 0x01, 0xb3, 0x04, 0x02, 0x02, 0x11, 0xec,
    ];

    #[test]
    fn the_group_is_read_off_the_session() {
        let tls13 =
            |der: &[u8]| group_of(der, "TLSv1.3", "TLS_AES_128_GCM_SHA256");
        assert_eq!(tls13(&HYBRID), Group::Code(0x11ec));
        let said = negotiated(Group::Code(0x11ec));
        assert_eq!(said["group"], "X25519MLKEM768");
        assert_eq!(said["postQuantum"], true);
        assert_eq!(negotiated(Group::Code(0x9999))["group"], "0x9999");
        // Cut short anywhere, it says nothing rather than something wrong.
        for n in 0..HYBRID.len() {
            assert_eq!(tls13(&HYBRID[..n]), Group::Unknown, "{n}");
        }
        assert_eq!(tls13(&[0x30, 0x03, 0x02, 0x01, 0x01]), Group::Unknown);
    }

    #[test]
    fn rsa_key_transport_agrees_no_key() {
        let on = |cipher| group_of(&HYBRID, "TLSv1.2", cipher);
        assert_eq!(on("TLS_RSA_WITH_AES_128_GCM_SHA256"), Group::KeyTransport);
        assert_eq!(
            on("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            Group::Code(0x11ec)
        );
        assert_eq!(negotiated(Group::KeyTransport)["group"], "none");
    }
}
