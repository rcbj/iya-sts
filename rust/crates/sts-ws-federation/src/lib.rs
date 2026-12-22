// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-FEDERATION 1.2'S PASSIVE REQUESTOR PROFILE (`ws-federation/`), ported
//! for the #444 Rust runtime, phase 7.
//!
//! | Module | Node (`ws-federation/wsfed.ts` unless named) |
//! |---|---|
//! | [`request`] | the parameters, `wa`, the token type, `wauth`, `wfresh` |
//! | [`return_address`] | `saml/return_address.ts`, `registeredReplyOf()` |
//! | [`refusal`] | `wsfedError()`: what a refusal says, and its page |
//! | [`signin`] | `signIn()`, `initiate()` and the issuance policy's answer |
//! | [`response`] | `claimsFor()`, the assertion, `buildRstr()` |
//! | [`encryption`] | `tokenRecipientFor()`, `encryptToken()` |
//! | [`page`] | the shell, the auto-post form, the endpoint's own page |
//! | [`signout`] | `signOut()`, `askWhichAccount()`, `cleanupTargetsFor()` |
//! | [`metadata`] | `roleDescriptor()` and the one metadata document |
//! | [`rp_metadata`] | `ws-federation/rp_metadata.ts` |
//!
//! A library: no route, no session, no store. What a step needs to know
//! about the service arrives as an argument or through a trait
//! ([`signin::RelyingParties`], [`signin::SignOn`],
//! [`rp_metadata::Registry`], [`page::Words`]),
//! and what it decides is answered as a value the runtime acts on. So a
//! decision is the same on every node, holds no state of its own, and never
//! reads back something the same operation wrote (D17).
//!
//! **Signing is a step of its own.** A document is prepared, signed and
//! finished by three calls the endpoint makes in turn
//! ([`response::prepare`], [`response::Prepared::sign`],
//! [`response::finish`]; [`metadata`] the same way), so the middle one can
//! run on the crypto threads (D22) or wait for an HSM without anything
//! around it changing. Finishing a response encrypts it, which is work for
//! those threads too.
//!
//! Every message is written from the model `ws-trust` and `saml` share
//! (`sts_ws_trust::model`), every assertion is `sts-saml`'s and every
//! signature `sts-crypto`'s.

#![forbid(unsafe_code)]

pub mod encryption;
pub mod metadata;
pub mod page;
pub mod refusal;
pub mod request;
pub mod response;
pub mod return_address;
pub mod rp_metadata;
pub mod signin;
pub mod signout;
