// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! An address as a dataset orders it (`RiskStore.addressNumber()`,
//! `rangeOf()`, `prefixOf()`): every IPv4 address below every IPv6 one, and
//! an IPv4-mapped IPv6 address as the IPv4 address it is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `addressNumber()`: the address of a text, or none for what is not one.
// Hot path (every line of a dataset): no span.
pub fn address(text: &str) -> Option<IpAddr> {
    text.trim().parse::<IpAddr>().ok().map(plain)
}

/// An IPv4-mapped address as the IPv4 one.
// Hot path: no span.
pub fn plain(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// The first and last address of a CIDR block, a single address, or a
/// range written `a - b`; none for what is none of them (`rangeOf()`).
// Hot path (every line of a dataset): no span.
pub fn range(text: &str) -> Option<(IpAddr, IpAddr)> {
    let raw = text.trim();
    if let Some((low, high)) = raw.split_once('-') {
        let (low, high) = (address(low)?, address(high)?);
        let one_family = low.is_ipv4() == high.is_ipv4();
        return (one_family && low <= high).then_some((low, high));
    }
    let (base, bits) = match raw.split_once('/') {
        Some((base, bits)) => (address(base)?, Some(bits)),
        None => (address(raw)?, None),
    };
    let width: u32 = if base.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        None => width,
        // A sign or a space is no prefix length, though a number parses.
        Some(b) if b.bytes().all(|c| c.is_ascii_digit()) => b.parse().ok()?,
        Some(_) => return None,
    };
    if bits > width {
        return None;
    }
    Some(match base {
        IpAddr::V4(v4) => {
            let host = u32::MAX.checked_shr(bits).unwrap_or(0);
            let low = u32::from(v4) & !host;
            (
                IpAddr::V4(Ipv4Addr::from(low)),
                IpAddr::V4(Ipv4Addr::from(low | host)),
            )
        }
        IpAddr::V6(v6) => {
            let host = u128::MAX.checked_shr(bits).unwrap_or(0);
            let low = u128::from(v6) & !host;
            (
                IpAddr::V6(Ipv6Addr::from(low)),
                IpAddr::V6(Ipv6Addr::from(low | host)),
            )
        }
    })
}

/// `prefixOf()`: the /24 of an IPv4 address and the /48 of an IPv6 one, and
/// the empty text for what is no address.
// Hot path (every sign-in): no span.
pub fn prefix(text: &str) -> String {
    let Some(address) = address(text) else {
        return String::new();
    };
    let bits = if address.is_ipv4() { 24 } else { 48 };
    range(&format!("{address}/{bits}"))
        .map(|(low, _)| format!("{low}/{bits}"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(text: &str) -> Option<String> {
        range(text).map(|(low, high)| format!("{low} {high}"))
    }

    #[test]
    fn a_range_is_read_in_each_of_its_forms() {
        let of = |t: &str| said(t).unwrap_or_default();
        assert_eq!(of("192.0.2.77/24"), "192.0.2.0 192.0.2.255");
        assert_eq!(of("192.0.2.7"), "192.0.2.7 192.0.2.7");
        assert_eq!(of("0.0.0.0/0"), "0.0.0.0 255.255.255.255");
        assert_eq!(of("192.0.2.1 - 192.0.2.9"), "192.0.2.1 192.0.2.9");
        assert_eq!(of("::ffff:192.0.2.7"), "192.0.2.7 192.0.2.7");
        assert_eq!(
            of("2001:db8::1/48"),
            "2001:db8:: 2001:db8:0:ffff:ffff:ffff:ffff:ffff"
        );
        for bad in [
            "",
            "192.0.2.9 - 192.0.2.1",
            "192.0.2.1 - 2001:db8::1",
            "192.0.2.0/33",
            "192.0.2.0/+8",
            "192.0.2.0/",
            "300.1.1.1",
            "example.com",
        ] {
            assert_eq!(said(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_prefix_names_the_network() {
        assert_eq!(prefix("192.0.2.77"), "192.0.2.0/24");
        assert_eq!(prefix("::ffff:192.0.2.77"), "192.0.2.0/24");
        assert_eq!(prefix("2001:db8:1:2::9"), "2001:db8:1::/48");
        assert_eq!(prefix("nobody"), "");
    }

    #[test]
    fn every_ipv4_address_is_below_every_ipv6_one() {
        assert!(address("255.255.255.255") < address("::"));
    }
}
