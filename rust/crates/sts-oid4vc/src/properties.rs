// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `oid4vc/properties.ts`: the fixed constants of this directory. Not
//! settings (`common/config.js`) and not error codes.

/// COSE_Sign1's CBOR tag (RFC 9052).
pub const TAG_COSE_SIGN1: u64 = 18;
/// `full-date` (RFC 8943).
pub const TAG_FULL_DATE: u64 = 1004;
/// Encoded CBOR data item (RFC 8949 section 3.4.5.1).
pub const TAG_ENCODED_CBOR: u64 = 24;
/// The `x5chain` header parameter (RFC 9360).
pub const X5CHAIN: i64 = 33;
/// A Bitstring Status List's smallest length, in entries.
pub const BITSTRING_MIN_ENTRIES: u64 = 131_072;
/// The most a compressed status list may expand to.
pub const DEFAULT_MAX_INFLATED: usize = 32 * 1024 * 1024;
/// How long a `c_nonce` lives.
pub const VCI_NONCE_TTL_MS: i64 = 5 * 60 * 1000;
/// How long a credential offer lives.
pub const OFFER_TTL_MS: i64 = 10 * 60 * 1000;
/// How long a presentation request lives.
pub const VP_TTL_MS: i64 = 10 * 60 * 1000;
/// The clock skew a holder's proof and a presentation are allowed.
pub const SKEW_S: i64 = 60;
/// How many self-issued subjects a person may have enrolled.
pub const MAX_SUBJECTS: usize = 10;
/// How many claims a presentation request may ask for.
pub const MAX_REQUESTED: usize = 40;
/// How much longer than what it guards a used value is remembered.
pub const CLAIM_SKEW_MS: i64 = 60 * 1000;
pub const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// How much longer than its credential a status is kept.
pub const STATUS_SIGNING_SKEW_MS: i64 = 60 * 1000;

/// How much of a wallet's own name for itself is kept.
pub const REPORTED_NAME_MAX: usize = 80;

/// How random a published DID's id is, in bytes.
pub const RID_BYTES: usize = 16;
/// How long a key's authorization of a change waits for the new key.
pub const PENDING_TTL_S: i64 = 600;
/// How many versions a published DID keeps.
pub const MAX_VERSIONS: usize = 50;
/// How many DIDs may be published for a person, deactivated ones counted.
pub const MAX_RECORDS: usize = 25;
