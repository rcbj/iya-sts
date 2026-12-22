// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WS-TRUST (`ws-trust/`), ported for the #444 Rust runtime, phase 7.
//!
//! | Module | Node |
//! |---|---|
//! | [`model`] | `ws-trust/ws_model.ts` over `common/xml_model.ts` |
//! | [`capabilities`] | `ws-trust/wstrust_capabilities.ts` |
//! | [`metadata`] | `ws-trust/wstrust_metadata.ts` |
//! | [`mex`] | `ws-trust/wstrust_mex.ts` |
//! | [`soap`] | `ws-trust/wstrust.ts`: SOAP versions, envelopes and faults |
//! | [`answer`] | `ws-trust/wstrust.ts`: the answers of each operation |
//! | [`request`] | `ws-trust/wstrust.ts`: what a RequestSecurityToken asks |
//! | [`credential`] | `ws-trust/wstrust.ts`: where a credential is read |
//! | [`verification`] | `ws-trust/wstrust.ts`: whether it is good, and whose |
//! | [`delegation`] | `ws-trust/wstrust.ts`: a token about somebody else |
//! | [`token`] | `ws-trust/wstrust.ts`: an assertion or a JWT issued |
//! | [`ticket`] | `ws-trust/wstrust.ts`: a Kerberos token issued |
//! | [`operation`] | `ws-trust/wstrust.ts`: one request, answered |
//! | [`protection`] | the switches and maps the next three read |
//! | [`xpath`] | `ws-trust/ws_encryption.ts`: the expressions of a map |
//! | [`encryption`] | `ws-trust/ws_encryption.ts` |
//! | [`decryption_key`] | `ws-trust/ws_decryption_key.ts` |
//! | [`integrity`] | `ws-trust/ws_integrity.ts` |
//! | [`xml_format`] | `common/xml_format.ts` |
//!
//! A library: no route, no store, no setting read. What a module needs to
//! know about the service arrives as an argument, and the runtime
//! (`bins/sts-runtime`) wires it when the crates it stands on are ready.
//! Every cryptographic operation is `sts-crypto`'s. What is CPU work says
//! so, and the caller runs it on a crypto thread (D22).

#![forbid(unsafe_code)]

pub mod answer;
pub mod capabilities;
pub mod credential;
pub mod decryption_key;
pub mod delegation;
pub mod encryption;
pub mod integrity;
pub mod metadata;
pub mod mex;
pub mod model;
pub mod operation;
pub mod protection;
pub mod request;
pub mod soap;
pub mod ticket;
pub mod token;
pub mod verification;
pub mod xml_format;
pub mod xpath;
