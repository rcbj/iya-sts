// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Bytes as a decoded structure serializes them: lowercase hex, the form
//! `sts-kerberos`' own structures take and the parity vectors compare.

use serde::Serializer;
use sts_kerberos::primitives::to_hex;

// A hot path: run for every byte field a structure serializes; no span.
pub(crate) fn ser<S: Serializer>(
    bytes: &[u8],
    s: S,
) -> Result<S::Ok, S::Error> {
    s.serialize_str(&to_hex(bytes))
}

// A hot path: run for every byte field a structure serializes; no span.
pub(crate) fn opt<S: Serializer>(
    bytes: &Option<Vec<u8>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match bytes {
        Some(b) => s.serialize_str(&to_hex(b)),
        None => s.serialize_none(),
    }
}
