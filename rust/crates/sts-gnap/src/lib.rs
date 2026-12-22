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
//!
//! A library: no route, no socket, no store of its own and no setting read.
//! What a module needs of the service arrives as an argument or through a
//! trait, and the runtime (`bins/sts-runtime`) wires it.

#![forbid(unsafe_code)]

pub mod access;
pub mod js;
pub mod limits;
pub mod merge;
pub mod model;
pub mod refusal;
pub mod request;
pub mod rights;
pub mod schemas;
