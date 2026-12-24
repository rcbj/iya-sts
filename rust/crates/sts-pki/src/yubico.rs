// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A YUBIKEY'S PIV ATTESTATION SAYS (`yubicoPivAttestationFacts()`):
//! Yubico's extensions under 1.3.6.1.4.1.41482.3. What cannot be read is
//! '' and never guessed, so a policy that asks for it refuses.

use crate::x509::read::Certificate;

/// The statement type a request carries one under.
pub const PIV_STATEMENT: &str = "1.3.6.1.4.1.41482.3.2";

const FIRMWARE: &str = "1.3.6.1.4.1.41482.3.3";
const SERIAL: &str = "1.3.6.1.4.1.41482.3.7";
const POLICY: &str = "1.3.6.1.4.1.41482.3.8";
const FORM_FACTOR: &str = "1.3.6.1.4.1.41482.3.9";
const FIPS: &str = "1.3.6.1.4.1.41482.3.10";
const CSPN: &str = "1.3.6.1.4.1.41482.3.11";

/// The facts of one certificate, the slot's or the f9 one's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PivFacts {
    pub firmware: String,
    pub serial: String,
    pub pin_policy: &'static str,
    pub touch_policy: &'static str,
    pub form_factor: &'static str,
    pub shape: &'static str,
    pub fips: bool,
    pub cspn: bool,
}

// Yubico says "encoded as an integer" and not that it is DER: every key we
// know of writes a DER INTEGER, and anything else is read as its octets.
fn serial_of(value: &[u8]) -> String {
    let raw = match value {
        [2, length, rest @ ..]
            if !rest.is_empty() && usize::from(*length) == rest.len() =>
        {
            rest
        }
        raw => raw,
    };
    if raw.is_empty() || raw.len() > 8 {
        return String::new();
    }
    raw.iter()
        .fold(0_u64, |n, octet| (n << 8) | u64::from(*octet))
        .to_string()
}

/// `yubicoPivAttestationFacts()`; `None` for what is no certificate.
#[tracing::instrument(level = "debug", skip_all)]
pub fn piv_facts(certificate: &[u8]) -> Option<PivFacts> {
    let read = Certificate::from_der(certificate)
        .inspect_err(|e| tracing::debug!("piv: no certificate: {e}"))
        .ok()?;
    let value = |oid: &str| {
        let one = read.extensions.iter().find(|one| one.oid == oid);
        one.map(|one| one.value.as_slice())
    };
    let mut out = PivFacts::default();
    if let Some([4, 3, a, b, c] | [a, b, c]) = value(FIRMWARE) {
        out.firmware = format!("{a}.{b}.{c}");
    }
    out.serial = value(SERIAL).map(serial_of).unwrap_or_default();
    if let Some([pin, touch]) = value(POLICY) {
        out.pin_policy = match pin {
            1 => "never",
            2 => "once",
            3 => "always",
            4 => "match-once",
            5 => "match-always",
            _ => "",
        };
        out.touch_policy = match touch {
            1 => "never",
            2 => "always",
            3 => "cached",
            _ => "",
        };
    }
    if let Some([shape]) = value(FORM_FACTOR) {
        (out.form_factor, out.shape) = match shape & 0x0f {
            1 => ("USB-A Keychain", "usb-a"),
            2 => ("USB-A Nano", "usb-a"),
            3 => ("USB-C Keychain", "usb-c"),
            4 => ("USB-C Nano", "usb-c"),
            5 => ("USB-C and Lightning", "lightning"),
            6 => ("USB-A Bio", "usb-a"),
            7 => ("USB-C Bio", "usb-c"),
            _ => ("", "other"),
        };
        out.fips = shape & 0x80 != 0;
        out.cspn = shape & 0x40 != 0;
    }
    out.fips |= value(FIPS).is_some();
    out.cspn |= value(CSPN).is_some();
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_serial_is_read_from_an_integer_or_from_its_octets() {
        assert_eq!(serial_of(&[2, 3, 1, 0, 0]), "65536");
        assert_eq!(serial_of(&[1, 0]), "256");
        assert_eq!(serial_of(&[]), "");
        assert_eq!(serial_of(&[1; 9]), "");
    }
}
