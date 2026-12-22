// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The cloud metadata names and addresses (`common/cloud_metadata.ts`,
//! whose header names each one's source). A provider answers there with the
//! credentials of the workload that asks, so no request whose URL somebody
//! else chose may reach one.
//!
//! EVERY SPELLING IS ONE ADDRESS: bracketed, with a zone or a trailing dot,
//! an IPv6 address carrying an IPv4 one, or an IPv4 shorthand. This is one
//! half; the other is that what a name RESOLVES to is asked as well, and the
//! connection made to the address that was asked about.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Each matched exactly, or as the parent of a longer name.
const NAMES: [&str; 5] = [
    "metadata.google.internal",
    "metadata.azure.com",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.tencentyun.com",
];

const IPV4: [Ipv4Addr; 6] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(192, 0, 0, 192),
    Ipv4Addr::new(168, 63, 129, 16),
];

const IPV6: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23),
    Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),
];

/// `bare()`: no space, brackets, zone or trailing dot, in lower case.
// Hot path: asked of every host dialled.
pub fn bare(host: &str) -> String {
    let text = host.trim();
    let text = text.strip_prefix('[').unwrap_or(text);
    let text = text.strip_suffix(']').unwrap_or(text);
    let text = text.split('%').next().unwrap_or("");
    text.strip_suffix('.').unwrap_or(text).to_lowercase()
}

/// `ipv4Inside()`: the IPv4 address an IPv6 one carries. Mapped, SIIT
/// translated and compatible always count; NAT64's and 6to4's, which a
/// gateway reaches, only where `translated` asks for them.
// Hot path: asked of every address dialled.
pub fn ipv4_inside(address: Ipv6Addr, translated: bool) -> Option<Ipv4Addr> {
    let h = address.segments();
    let zero = |from: usize, to: usize| h[from..to].iter().all(|g| *g == 0);
    let dotted = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Some(Ipv4Addr::new(a, b, c, d))
    };
    if (zero(0, 5) && h[5] == 0xffff)
        || (zero(0, 4) && h[4] == 0xffff && h[5] == 0)
        || (zero(0, 6) && !(h[6] == 0 && h[7] <= 1))
        || (translated && h[0] == 0x64 && h[1] == 0xff9b && zero(2, 6))
    {
        return dotted(h[6], h[7]);
    }
    if translated && h[0] == 0x2002 {
        return dotted(h[1], h[2]);
    }
    None
}

/// `ipv4Shorthand()`: `2852039166`, `0xa9fea9fe`, `169.254.43518`, as the
/// URL parser and the C library's resolver read them.
fn shorthand(text: &str) -> Option<Ipv4Addr> {
    let spelled = text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == '.');
    if !spelled {
        return None;
    }
    // One too large for an address is refused by the parser, and is none.
    match url::Url::parse(&format!("http://{text}/")).ok()?.host()? {
        url::Host::Ipv4(address) => Some(address),
        _ => None,
    }
}

/// An address in any of its spellings.
// Hot path: asked of every host dialled.
pub fn address_of(host: &str) -> Option<IpAddr> {
    bare(host).parse().ok()
}

/// `isMetadata()`.
// Hot path: asked of every host dialled and every address it resolves to.
pub fn is_metadata(host: &str) -> bool {
    let name = bare(host);
    if NAMES.iter().any(|one| {
        name.strip_suffix(one)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    }) {
        return true;
    }
    let four = match name.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => Some(address),
        Ok(IpAddr::V6(address)) => match ipv4_inside(address, true) {
            Some(inside) => Some(inside),
            None => return IPV6.contains(&address),
        },
        Err(_) => shorthand(&name),
    };
    four.is_some_and(|address| IPV4.contains(&address))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spelling_of_a_metadata_address_is_one() {
        for host in [
            "169.254.169.254",
            "[::ffff:169.254.169.254]",
            "::ffff:a9fe:a9fe",
            "::a9fe:a9fe",
            "::ffff:0:a9fe:a9fe",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::",
            "2852039166",
            "0xa9fea9fe",
            "0251.0376.0251.0376",
            "169.254.43518",
            "FD00:EC2::254%eth0",
            "fd20:ce:0:0::254",
            "metadata.google.internal.",
            "a.instance-data",
            "169.254.170.2",
        ] {
            assert!(is_metadata(host), "{host}");
        }
    }

    #[test]
    fn a_neighbour_of_one_is_not() {
        for host in [
            "",
            "169.254.169.253",
            "fd00:ec2::253",
            "notinstance-data",
            "metadata.google.internal.example",
            "::1",
            "::",
            "4294967296",
            "example.com",
        ] {
            assert!(!is_metadata(host), "{host}");
        }
    }
}
