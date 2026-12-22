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
//! | [`store`] | `gnap/gnap_store.ts`, its tables a trait |
//! | [`spend`] | `gnap/gnap_spend.ts`, its ledger a trait |
//! | [`ownership`] | `gnap/gnap_ownership.ts` |
//! | [`delegation`] | `gnap/gnap_delegation.ts` |
//! | [`subject`] | `gnap/gnap_subject.ts` |
//! | [`approval`] | `gnap/gnap_approval.ts` |
//! | [`limits_form`] | `common/limits_form.ts`, the reading of it |
//! | [`service`] | what `gnap/gnap_grants.ts` requires, as traits |
//! | [`callers`], [`issuing`], [`grants`], [`manage`] | `gnap/gnap_grants.ts` |
//! | [`interact`] | the rules of `gnap/gnap_interact.ts` |
//! | [`revocation`] | `gnap/gnap_revocation.ts` |
//! | [`resource_servers`] | `gnap/gnap_rs.ts` |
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
pub mod application;
pub mod approval;
pub mod callers;
pub mod delegation;
pub mod grants;
pub mod httpsig;
pub mod interact;
pub mod issuing;
pub mod js;
pub mod keys;
pub mod limits;
pub mod limits_form;
pub mod manage;
pub mod merge;
pub mod model;
pub mod ownership;
pub mod proof;
pub mod push;
pub mod refusal;
pub mod request;
pub mod resource_servers;
pub mod revocation;
pub mod rights;
pub mod schemas;
pub mod service;
pub mod sf;
pub mod spend;
pub mod store;
pub mod subject;
pub mod token_biscuit;
pub mod token_macaroon;
pub mod token_zcap;
pub mod tokens;
