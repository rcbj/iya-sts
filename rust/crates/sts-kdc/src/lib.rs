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
//! | [`principals`], [`enctypes`] | `kerberos/krb5_principals.js` |
//! | [`trusts`], [`transited`], [`sid_filter`] | `kerberos/krb5_trusts.ts` |
//! | [`s2k_grace`] | `kerberos/krb5_s2k_grace.js` |
//! | [`delegation`] | `kerberos/krb5_delegation.ts` |
//! | [`kdc`] | `kerberos/krb5_kdc.js` |
//! | [`preauth`] | `kerberos/krb5_fast.ts`, `kerberos/krb5_pkinit.ts` |
//! | [`acceptor`] | `kerberos/krb5_service.js` |
//! | [`negotiate`] | `kerberos/spnego_exchange.js` |
//! | [`factors`] | `kerberos/krb5_tokens.ts`, `factorsFor()` |
//!
//! Of the principals and the trusts it has the RULES: storing principals
//! and editing trust records is not here. What it cannot decide by itself
//! arrives through [`ports`] and [`kdc::ports`].
//!
//! It opens no socket, registers no route and starts no timer, and it
//! depends on no crypto library: every checksum and cipher is asked of
//! `sts-kerberos`' enctypes, which ask `sts-crypto`.

#![forbid(unsafe_code)]

pub mod acceptor;
pub mod claims;
pub mod delegation;
pub mod enctypes;
pub mod factors;
mod hex;
pub mod kdc;
pub mod ndr;
pub mod negotiate;
pub mod pac;
pub mod ports;
pub mod preauth;
pub mod principals;
pub mod s2k_grace;
pub mod sid_filter;
pub mod transited;
pub mod trusts;
