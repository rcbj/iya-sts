// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `conditional-access/ca_network.ts`: the networks a document names, IPv4
//! only, as in Node.
//!
//! Everything here runs inside a decision: a hot path, so nothing carries a
//! span (the logging rule's exemption).

use serde_json::Value;

use crate::js::{self, get};

/// A network a document gave a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub name: String,
    pub cidr: String,
}

/// `parseInt(text, 10)`: the digits it starts with.
fn leading_integer(text: &str) -> Option<i64> {
    let text = js::trim(text);
    let (sign, rest) = match text.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    let end = rest.bytes().take_while(u8::is_ascii_digit).count();
    rest[..end].parse::<i64>().ok().map(|n| sign * n)
}

/// `ipv4()`.
pub fn ipv4(text: &str) -> Option<u32> {
    let octets: Vec<&str> = js::trim(text).split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    octets.iter().try_fold(0u32, |sum, octet| {
        let digits = octet.bytes().all(|b| b.is_ascii_digit());
        if !digits || !(1..=3).contains(&octet.len()) {
            return None;
        }
        let octet: u32 = octet.parse().ok()?;
        (octet <= 255).then_some(sum << 8 | octet)
    })
}

/// `contains()`.
pub fn contains(cidr: &str, ip: u32) -> bool {
    let parts: Vec<&str> = js::trim(cidr).split('/').collect();
    let base = ipv4(parts[0]);
    let prefix = match parts.get(1) {
        None => Some(32),
        Some(prefix) => leading_integer(prefix),
    };
    let (Some(base), Some(prefix)) = (base, prefix) else {
        return false;
    };
    if parts.len() > 2 || !(0..=32).contains(&prefix) {
        return false;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    ip & mask == base & mask
}

/// `matchedNames()`: `None` where the address is not one.
pub fn matched_names(address: &str, networks: &[Named]) -> Option<Vec<String>> {
    let ip = ipv4(address)?;
    let mut names: Vec<String> = Vec::new();
    for one in networks {
        if !one.name.is_empty()
            && !names.contains(&one.name)
            && contains(&one.cidr, ip)
        {
            names.push(one.name.clone());
        }
    }
    Some(names)
}

/// `named()`: `name=address/prefix`, or the two as an object's members.
pub fn named(value: Option<&Value>) -> Option<Named> {
    let (name, cidr) = match value {
        Some(row @ Value::Object(_)) => {
            (js::defined(get(row, "name")), js::defined(get(row, "cidr")))
        }
        other => {
            let text = js::defined(other);
            let (name, cidr) = text.split_once('=')?;
            if name.is_empty() {
                return None;
            }
            (name.to_string(), cidr.to_string())
        }
    };
    let name = js::trim(&name).to_string();
    let cidr = js::trim(&cidr).to_string();
    let mut parts = cidr.split('/');
    let address = parts.next().unwrap_or_default();
    if name.is_empty() || ipv4(address).is_none() {
        return None;
    }
    let prefix = match parts.next() {
        None => Some(32),
        Some(prefix) => leading_integer(prefix),
    };
    let fits = prefix.is_some_and(|prefix| (0..=32).contains(&prefix));
    fits.then_some(Named { name, cidr })
}
