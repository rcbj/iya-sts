// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SCIM 2.0 (`scim/`), ported for the #444 Rust runtime, phase 7.
//!
//! | Module | Node |
//! |---|---|
//! | [`schema`] | the SCIM library's `Attribute` and `SchemaDefinition`, over the model's schemas |
//! | [`filter`] | the SCIM library's `Filter`, and `scim.ts`'s `foldFilter()` |
//! | [`instance`] | the SCIM library's `Schema`: a resource, and a change to it |
//! | [`patch`] | the SCIM library's `PatchOp`, and `scim.ts`'s `normalisePatch()` |
//! | [`list`] | the parameters of a read, `applyFilter()` and the ListResponse |
//! | [`bounds`] | `scimBody()`, `scimmyTextRefusal()` and `preconditionRefusal()` |
//! | [`map`] | `scim/scim_map.ts` |
//! | [`realm_schema`] | `scim/scim_realm_schema.ts` |
//! | [`discovery`] | the ServiceProviderConfig, the ResourceTypes and the Schemas |
//! | [`error`] | the Error body, and `scim.ts`'s `sendScimError()` |
//! | [`js`] | what JavaScript does to a value an answer shows |
//!
//! A library: no route, no socket and no timer. The directory, the settings,
//! the policy and the credentials arrive through traits, and the runtime
//! (`bins/sts-runtime`) wires them.

#![forbid(unsafe_code)]

pub mod bounds;
pub mod discovery;
pub mod error;
pub mod filter;
pub mod instance;
pub mod js;
pub mod list;
pub mod map;
pub mod patch;
pub mod realm_schema;
pub mod schema;
