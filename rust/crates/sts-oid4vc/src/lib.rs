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
//! | [`jose_cose`] | `vc_jose_cose.ts` |
//! | [`data_integrity`] | `vc_data_integrity.ts`'s JCS suites |
//! | [`mdoc`] | `vc_mdoc.ts` |
//! | [`mdoc_issue`] | `vc_mdoc_issue.ts` |
//! | [`sd_jwt`] | SD-JWT VC, from `vc_issuer.ts` and `vc_verifier.ts` |
//! | [`claims`] | `vc_claims.ts`, `country_codes.js` |
//! | [`issued`] | `vc_issued.ts` |
//! | [`status`] | the register of `vc_status.ts` |
//! | [`offers`] | `vc_offers.ts` |
//! | [`issuer_metadata`] | the Credential Issuer Metadata of `vc_issuer.ts` |
//! | [`proofs`] | the proofs of possession and `c_nonce`s of `vc_issuer.ts` |
//! | [`credential_request`] | the Credential Request's rules, `vc_issuer.ts` |
//! | [`jwt_vc`] | `jwt_vc_json`, from `vc_issuer.ts` |
//! | [`ldp_vc`] | `ldp_vc`, from `vc_issuer.ts` and `vc_verifier.ts` |
//! | [`dcql`] | `vc_verifier_config.ts`, and the queries of `vc_verifier.ts` |
//! | [`vp_request`] | the Authorization Requests of `vc_verifier.ts` |
//! | [`vp_jwt`] | a presented `jwt_vc_json`, from `vc_verifier.ts` |
//! | [`vp_answer`] | the answers to them, `vc_verifier.ts` and `vc_signin.ts` |
//! | [`siop`] | `siop.ts` |
//! | [`checks`] | what each check of a presentation answered |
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
pub mod checks;
pub mod claims;
pub mod configs;
pub mod cose_sign1;
pub mod credential_request;
pub mod data_integrity;
pub mod data_model;
pub mod dcql;
pub mod did;
pub mod did_resolver;
pub mod error;
pub mod history;
pub mod issued;
pub mod issuer_metadata;
pub mod jose_cose;
pub mod js;
pub mod jws;
pub mod jwt_vc;
pub mod ldp_vc;
pub mod mdoc;
pub mod mdoc_issue;
pub mod multikey;
pub mod offers;
pub mod person_did;
pub mod ports;
pub mod proofs;
pub mod properties;
pub mod sd_jwt;
pub mod siop;
pub mod status;
pub mod status_codec;
pub mod vp_answer;
pub mod vp_jwt;
pub mod vp_request;

pub use error::{VcError, VcResult};
