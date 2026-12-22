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
//! | [`xml_format`] | `common/xml_format.ts` |
//!
//! A library: no route, no store, no setting read. What a module needs to
//! know about the service arrives as an argument, and the runtime
//! (`bins/sts-runtime`) wires it when the crates it stands on are ready.

#![forbid(unsafe_code)]

pub mod answer;
pub mod capabilities;
pub mod credential;
pub mod metadata;
pub mod mex;
pub mod model;
pub mod request;
pub mod soap;
pub mod xml_format;
