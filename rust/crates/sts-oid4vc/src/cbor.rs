// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_status_codec.ts`'s CBOR, which `sts_crypto` holds: the proof values
//! of its selective-disclosure cryptosuites are written in it too.

pub use sts_crypto::cbor::{decode, encode, Cbor, Tagged};
