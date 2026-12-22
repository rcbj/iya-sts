// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The Kerberos KDC as a library (#444, phase 9): what `kerberos/`'s
//! service modules DECIDE, over the messages `sts-kerberos` reads and
//! writes and the cryptography `sts-crypto` computes.
//!
//! | Here | Node |
//! |---|---|
//! | [`ndr`] | `kerberos/krb5_ndr.js` |
//! | [`pac`], [`claims`] | `kerberos/krb5_pac.js` |
//!
//! It opens no socket, registers no route and starts no timer, and it
//! depends on no crypto library: every checksum and cipher is asked of
//! `sts-kerberos`' enctypes, which ask `sts-crypto`.

#![forbid(unsafe_code)]

pub mod claims;
mod hex;
pub mod ndr;
pub mod pac;
