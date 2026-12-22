// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which hosts a destination may name (`AuditExport.bareHost()`,
//! `isMetadata()`, `isPrivate()`, `ipv4Of()`, `ipv6Bytes()`, `mappedV4()`,
//! `isIp()`, and `OutboundTls.isLoopbackHost()`), read as Node reads them:
//! by text, so a leading zero (`01.2.3.4`) is a number and not octal, and
//! RFC 6598's `100.64.0.0/10` counts as private. Cloud metadata is refused
//! in every mode, including while private destinations are allowed.

use std::net::{Ipv4Addr, Ipv6Addr};

/// `bareHost()`: brackets, a zone id and a trailing dot removed, lower
/// case.
#[tracing::instrument(level = "debug")]
pub fn bare_host(host: &str) -> String {
    let mut text = host.trim();
    text = text.strip_prefix('[').unwrap_or(text);
    text = text.strip_suffix(']').unwrap_or(text);
    let text = match text.find('%') {
        Some(cut) => &text[..cut],
        None => text,
    };
    let text = text.strip_suffix('.').unwrap_or(text);
    text.to_lowercase()
}

/// `OutboundTls.isLoopbackHost()`: `localhost`, `127.0.0.0/8`, `::1`.
#[tracing::instrument(level = "debug")]
pub fn is_loopback_host(host: &str) -> bool {
    let mut h = host;
    h = h.strip_prefix('[').unwrap_or(h);
    h = h.strip_suffix(']').unwrap_or(h);
    let h = h.to_lowercase();
    if h == "localhost" || h == "::1" {
        return true;
    }
    let parts: Vec<&str> = h.split('.').collect();
    parts.len() == 4
        && parts[0] == "127"
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
        })
}

/// `ipv4Of()`: four octets of a dotted address, or of an IPv4-mapped
/// literal (`::ffff:a.b.c.d`).
#[tracing::instrument(level = "debug")]
pub fn ipv4_of(host: &str) -> Option<[u16; 4]> {
    let mapped = host.strip_prefix("::ffff:").unwrap_or(host);
    let parts: Vec<&str> = mapped.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u16; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty()
            || part.len() > 3
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let n: u16 = part.parse().ok()?;
        if n > 255 {
            return None;
        }
        out[i] = n;
    }
    Some(out)
}

/// `isIp()`: a dotted address, or anything with a colon.
#[tracing::instrument(level = "debug")]
pub fn is_ip(host: &str) -> bool {
    ipv4_of(host).is_some() || host.contains(':')
}

/// `ipv6Bytes()`: the sixteen bytes of an IPv6 literal, or `None`.
#[tracing::instrument(level = "debug")]
pub fn ipv6_bytes(host: &str) -> Option<[u8; 16]> {
    let text = host.split('%').next().unwrap_or("");
    if !text.contains(':') {
        return None;
    }
    let halves: Vec<&str> = text.split("::").collect();
    if halves.len() > 2 {
        return None;
    }
    let parse = |side: &str| -> Option<Vec<u16>> {
        if side.is_empty() {
            return Some(Vec::new());
        }
        let mut out = Vec::new();
        for group in side.split(':') {
            if group.contains('.') {
                let v4 = ipv4_of(group)?;
                out.push((v4[0] << 8) | v4[1]);
                out.push((v4[2] << 8) | v4[3]);
                continue;
            }
            if group.is_empty()
                || group.len() > 4
                || !group.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            out.push(u16::from_str_radix(group, 16).ok()?);
        }
        Some(out)
    };
    let left = parse(halves[0])?;
    let right = if halves.len() == 2 {
        parse(halves[1])?
    } else {
        Vec::new()
    };
    let missing = 8i64 - left.len() as i64 - right.len() as i64;
    if halves.len() == 1 && missing != 0 {
        return None;
    }
    if halves.len() == 2 && missing < 0 {
        return None;
    }
    let mut groups = left;
    groups.extend(std::iter::repeat_n(0u16, missing.max(0) as usize));
    groups.extend(right);
    if groups.len() != 8 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        bytes[i * 2] = (g >> 8) as u8;
        bytes[i * 2 + 1] = (g & 0xff) as u8;
    }
    Some(bytes)
}

/// `mappedV4()`: the dotted address inside `::ffff:a.b.c.d`, or `''`.
fn mapped_v4(bytes: &[u8; 16]) -> String {
    let prefix = bytes[..10].iter().all(|b| *b == 0)
        && bytes[10] == 0xff
        && bytes[11] == 0xff;
    if !prefix {
        return String::new();
    }
    bytes[12..]
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// `CloudMetadata.NAMES` (#2480), each matched exactly or as the parent of
/// a longer name.
const METADATA_NAMES: [&str; 5] = [
    "metadata.google.internal",
    "metadata.azure.com",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.tencentyun.com",
];

/// `CloudMetadata.IPV4`: the addresses each provider documents;
/// `common/cloud_metadata.ts` carries the source of every one.
const METADATA_V4: [Ipv4Addr; 6] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(192, 0, 0, 192),
    Ipv4Addr::new(168, 63, 129, 16),
];

/// `CloudMetadata.IPV6`.
const METADATA_V6: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023),
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
];

/// `ipv4Inside(text, true)`: the IPv4 address an IPv6 address carries in
/// place of one: mapped, SIIT-translated, compatible (not `::` or `::1`),
/// NAT64's well-known prefix or 6to4.
fn ipv4_inside(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let h = address.segments();
    let dotted = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        Some(Ipv4Addr::new(a, b, c, d))
    };
    match h {
        [0, 0, 0, 0, 0, 0xffff, high, low]
        | [0, 0, 0, 0, 0xffff, 0, high, low]
        | [0x64, 0xff9b, 0, 0, 0, 0, high, low] => dotted(high, low),
        [0, 0, 0, 0, 0, 0, 0, low] if low <= 1 => None,
        [0, 0, 0, 0, 0, 0, high, low] => dotted(high, low),
        [0x2002, high, low, ..] => dotted(high, low),
        _ => None,
    }
}

/// `ipv4Shorthand()`: `2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376` and
/// the like, as the WHATWG URL parser reads them.
fn ipv4_shorthand(text: &str) -> Option<Ipv4Addr> {
    let number = text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == '.');
    if !number {
        return None;
    }
    let url = url::Url::parse(&format!("http://{text}/")).ok()?;
    match url.host() {
        Some(url::Host::Ipv4(address)) => Some(address),
        _ => None,
    }
}

/// `CloudMetadata.isMetadata()`: a cloud metadata name or address, in any
/// spelling of it.
#[tracing::instrument(level = "debug")]
pub fn is_metadata(host: &str) -> bool {
    let name = bare_host(host);
    let named = METADATA_NAMES.iter().any(|one| {
        name.strip_suffix(one)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    });
    if named {
        return true;
    }
    let v4 = if let Ok(v6) = name.parse::<Ipv6Addr>() {
        match ipv4_inside(v6) {
            Some(inside) => Some(inside),
            None => return METADATA_V6.contains(&v6),
        }
    } else {
        name.parse().ok().or_else(|| ipv4_shorthand(&name))
    };
    v4.is_some_and(|address| METADATA_V4.contains(&address))
}

/// `isPrivate()`: loopback, link-local, private, carrier-grade NAT or
/// unspecified; a name that is not an address is not.
#[tracing::instrument(level = "debug")]
pub fn is_private(host: &str) -> bool {
    let name = bare_host(host);
    if let Some(v4) = ipv4_of(&name) {
        let (a, b) = (v4[0], v4[1]);
        return a == 0
            || a == 10
            || a == 127
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 168)
            || (a == 100 && (64..=127).contains(&b));
    }
    if !name.contains(':') {
        return false;
    }
    let Some(bytes) = ipv6_bytes(&name) else {
        return false;
    };
    let mapped = mapped_v4(&bytes);
    if !mapped.is_empty() {
        return is_private(&mapped);
    }
    let all_zero = bytes.iter().all(|b| *b == 0);
    let looped =
        !all_zero && bytes[15] == 1 && bytes[..15].iter().all(|b| *b == 0);
    let ula = (bytes[0] & 0xfe) == 0xfc;
    let link = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
    all_zero || looped || ula || link
}
