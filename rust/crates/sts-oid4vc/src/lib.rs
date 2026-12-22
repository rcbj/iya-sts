// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID4VCI, OpenID4VP, DID Core and the credential formats (`oid4vc/`),
//! ported a module at a time (#444). A LIBRARY: it registers no route,
//! opens no socket and starts no timer. A store, a setting, a key, the
//! clock and every outbound call arrive through a trait of [`ports`].
//!
//! | Here | Node |
//! |---|---|
//! | [`algorithms`] | `vc_algorithms.ts` |
//! | [`configs`] | `vc_configs.ts` |
//! | [`cbor`] | `vc_status_codec.ts`'s CBOR |
//! | [`cose_sign1`] | `vc_status_codec.ts`'s COSE_Sign1 |
//! | [`status_codec`] | `vc_status_codec.ts`'s status lists |
//! | [`data_model`] | `vc_data_model.ts` |
//! | [`did`] | `vc_did.ts` |
//! | [`did_resolver`] | `vc_did_resolver.ts` |
//! | [`multikey`] | `vc_data_integrity.ts`'s key identifiers |
//! | [`jws`] | signing a compact JWS with a key held elsewhere |
//! | [`properties`] | `properties.ts` |
//! | [`js`] | the JavaScript the sentences and values depend on |
//!
//! WHAT IS PARSED AND WHAT IS VERIFIED ARE DIFFERENT TYPES. A function that
//! reads untrusted bytes answers a parsed type, and only a signature check
//! makes the verified one, whose fields are private to its module.
//!
//! SIGNING IS CPU WORK (`rust/DESIGN.md`, D22): a function whose comment
//! says so is called on a crypto thread. A structure to be signed is built
//! here and signed through [`ports::CoseSigner`], which the caller awaits,
//! so that a key held elsewhere, or a post-quantum signature, blocks
//! nothing here.
#![forbid(unsafe_code)]

pub mod algorithms;
pub mod cbor;
pub mod configs;
pub mod cose_sign1;
pub mod data_model;
pub mod did;
pub mod did_resolver;
pub mod error;
pub mod js;
pub mod jws;
pub mod multikey;
pub mod ports;
pub mod properties;
pub mod status_codec;

pub use error::{VcError, VcResult};
