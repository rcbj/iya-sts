// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Which encryption types this KDC uses, with whom, and what a client is
//! told about them: the etype half of `kerberos/krb5_principals.js`.
//!
//! Three lists meet: what `krb5.enctypes` configures, what the mode permits
//! (product withholds rc4-hmac, RFC 8429) and what the principal has keys
//! for. The CLIENT's order decides among what is left, RFC 4120 section
//! 3.1.3.

use sts_kerberos::crypto::{etype_name, is_supported_etype, Enctype};
use sts_kerberos::messages::EtypeInfo2Entry;
use sts_kerberos::Krb5Result;

use crate::ports::{KdcMode, KdcSettings};
use crate::principals::Principal;

/// rc4-hmac, whose string-to-key takes neither a salt nor parameters.
pub const RC4_HMAC: i64 = 23;

/// `krb5.enctypes` read: Node's `parseEtypes()`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedEtypes {
    pub ids: Vec<i64>,
    /// What was not an enctype the codec implements, as it was written.
    pub problems: Vec<String>,
}

/// Reads a configured list, keeping its order and dropping repeats. An
/// empty list is a problem too: a KDC with no enctype issues nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn parse_etypes(list: &[String]) -> ParsedEtypes {
    let mut out = ParsedEtypes::default();
    for raw in list {
        let text = crate::ndr::js_trim(raw);
        if text.is_empty() {
            continue;
        }
        // Digits past an i64 are digits, and no enctype either.
        let id = Some(text)
            .filter(|t| t.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|t| t.parse::<i64>().ok())
            .filter(|id| is_supported_etype(*id));
        match id {
            Some(id) if !out.ids.contains(&id) => out.ids.push(id),
            Some(_) => {}
            None => out.problems.push(text.to_string()),
        }
    }
    if out.ids.is_empty() && out.problems.is_empty() {
        out.problems.push("(an empty list)".to_string());
    }
    out
}

/// Why a realm whose `krb5.enctypes` reads as `parsed` has no KDC, or
/// `None`. Node logs it under STS-KRB-0058 and, for the default realm, does
/// not start.
#[tracing::instrument(level = "debug", skip_all)]
pub fn configured_problem(parsed: &ParsedEtypes) -> Option<String> {
    if parsed.problems.is_empty() {
        return None;
    }
    Some(format!(
        "krb5.enctypes (KRB5_ENCTYPES) names {}, which the Kerberos codec \
         here does not implement. It performs 17, 18, 19, 20 and 23 \
         (aes128-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96, \
         aes128-cts-hmac-sha256-128, aes256-cts-hmac-sha384-192, \
         rc4-hmac); DES is decode-only.",
        parsed.problems.join(", ")
    ))
}

/// The configured enctypes the mode permits: Node's `offeredEtypes()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn offered(configured: &[i64], mode: &dyn KdcMode) -> Vec<i64> {
    configured
        .iter()
        .copied()
        .filter(|id| mode.permits_etype(*id))
        .collect()
}

/// Those of them this principal has a key for, in the KDC's order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn supported(
    principal: &Principal,
    configured: &[i64],
    mode: &dyn KdcMode,
) -> Vec<i64> {
    let mut out = offered(configured, mode);
    out.retain(|id| principal.etypes.contains(id));
    out
}

/// The requested enctypes when EVERY one of them is withheld by the mode,
/// and nothing otherwise: what tells "rc4 only, in product" from "nothing
/// in common".
#[tracing::instrument(level = "debug", skip_all)]
pub fn only_withheld(requested: &[i64], mode: &dyn KdcMode) -> Vec<i64> {
    if requested.iter().any(|id| mode.permits_etype(*id)) {
        return Vec::new();
    }
    requested.to_vec()
}

/// The first enctype the CLIENT asked for that both ends can use.
#[tracing::instrument(level = "debug", skip_all)]
pub fn choose(
    principal: &Principal,
    requested: &[i64],
    configured: &[i64],
    mode: &dyn KdcMode,
) -> Option<i64> {
    let usable = supported(principal, configured, mode);
    requested.iter().copied().find(|id| usable.contains(id))
}

fn iteration_bytes(count: i64) -> Vec<u8> {
    // JavaScript's `>>>`: the low 32 bits.
    (count as u32).to_be_bytes().to_vec()
}

/// `krb5.s2kparams`: whether an ordinary key's iteration count is sent.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sends_s2kparams(settings: &dyn KdcSettings) -> bool {
    settings.text("krb5.s2kparams").to_lowercase() == "send"
}

/// The parameters a key derived with a RAISED iteration count must be
/// announced with, whatever `krb5.s2kparams` says: a client that is not
/// told derives another key.
#[tracing::instrument(level = "debug", skip_all)]
pub fn key_s2kparams(
    principal: &Principal,
    etype: i64,
) -> Krb5Result<Option<Vec<u8>>> {
    if etype == RC4_HMAC {
        return Ok(None);
    }
    let usual = Enctype::by_id(etype)?.default_iterations;
    let stored = principal.iterations.get(&etype).copied().unwrap_or(0);
    if stored <= 0 || stored == i64::from(usual) {
        return Ok(None);
    }
    Ok(Some(iteration_bytes(stored)))
}

/// The ETYPE-INFO2 a client is given: the usable enctypes in the order the
/// client asked for them, or every one of them in this KDC's order when no
/// request is in hand.
#[tracing::instrument(level = "debug", skip_all)]
pub fn etype_info2(
    principal: &Principal,
    requested: Option<&[i64]>,
    configured: &[i64],
    mode: &dyn KdcMode,
    settings: &dyn KdcSettings,
) -> Krb5Result<Vec<EtypeInfo2Entry>> {
    let usable = supported(principal, configured, mode);
    let ids = match requested {
        None => usable,
        Some(asked) => {
            let mut ids = Vec::new();
            for id in asked {
                if usable.contains(id) && !ids.contains(id) {
                    ids.push(*id);
                }
            }
            ids
        }
    };
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let mut entry = EtypeInfo2Entry {
            etype: id,
            etype_name: etype_name(id),
            salt: None,
            s2kparams: None,
        };
        if id != RC4_HMAC {
            entry.salt = Some(principal.salt.clone());
            entry.s2kparams = key_s2kparams(principal, id)?;
            if entry.s2kparams.is_none() && sends_s2kparams(settings) {
                entry.s2kparams = Some(iteration_bytes(i64::from(
                    Enctype::by_id(id)?.default_iterations,
                )));
            }
        }
        out.push(entry);
    }
    Ok(out)
}
