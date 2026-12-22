// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! GNAP (`gnap/`; RFC 9635 and RFC 9767), ported for the #444 Rust runtime,
//! phase 8.
//!
//! | Module | Node |
//! |---|---|
//! | [`model`] | `gnap/gnap_model.ts` |
//! | [`schemas`] | `gnap/gnap_schemas.ts` over ajv |
//! | [`request`] | `gnap/gnap_request.ts` |
//! | [`access`] | `gnap/gnap_access.ts` |
//! | [`limits`] | `common/access_limits.ts` |
//! | [`rights`] | `gnap/gnap_rights.ts` |
//! | [`merge`] | `gnap/grant_merge.ts` |
//! | [`sf`] | `common/structured_fields.ts` |
//! | [`httpsig`] | RFC 9421 and RFC 9530 in `common/crypto.js` |
//! | [`keys`] | `gnap/gnap_keys.ts` |
//! | [`proof`] | `gnap/gnap_proof.ts` |
//! | [`push`] | `gnap/gnap_http.ts` |
//! | [`tokens`] | `gnap/gnap_tokens.ts` |
//! | [`token_macaroon`] | `gnap/token_macaroon.ts` and its codec |
//! | [`token_biscuit`] | `gnap/token_biscuit.ts`, its engine a trait |
//! | [`token_zcap`] | `gnap/token_zcap.ts`, its proofs a trait |
//!
//! A library: no route, no socket, no store of its own and no setting read.
//! What a module needs of the service arrives as an argument or through a
//! trait, and the runtime (`bins/sts-runtime`) wires it.

#![forbid(unsafe_code)]

pub mod access;
pub mod httpsig;
pub mod js;
pub mod keys;
pub mod limits;
pub mod merge;
pub mod model;
pub mod proof;
pub mod push;
pub mod refusal;
pub mod request;
pub mod rights;
pub mod schemas;
pub mod sf;
pub mod token_biscuit;
pub mod token_macaroon;
pub mod token_zcap;
pub mod tokens;
