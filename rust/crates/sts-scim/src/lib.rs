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
//! | [`auth`] | `scim/scim_auth.ts`: the turnstile, and HOBA registration |
//! | [`schemes`] | its table of schemes, and what is published of it |
//! | [`challenges`] | the nonces and challenges handed out, and what is spent |
//! | [`store`] | the traits the runtime fills |
//! | [`endpoint`] | its `handle()` and its routes: the one door |
//! | [`service`] | `scim/scim.ts`'s handlers |
//! | [`bulk`] | the SCIM library's `BulkRequest` |
//! | [`monitor`] | `common/admin_stats.js`'s SCIM counters |
//! | [`surface`] | `scim.ts`'s `description()`, over Node's own sentences |
//! | [`client`] | `scim/scim_client.ts`: this realm's entries at a service provider |
//! | [`error`] | the Error body, and `scim.ts`'s `sendScimError()` |
//! | [`js`] | what JavaScript does to a value an answer shows |
//!
//! A library: no route, no socket and no timer. The directory, the settings,
//! the policy and the credentials arrive through traits, and the runtime
//! (`bins/sts-runtime`) wires them.

#![forbid(unsafe_code)]

pub mod auth;
pub mod bounds;
pub mod bulk;
pub mod challenges;
pub mod client;
pub mod discovery;
pub mod endpoint;
pub mod error;
pub mod filter;
pub mod instance;
pub mod js;
pub mod list;
pub mod map;
pub mod monitor;
pub mod patch;
mod prose;
pub mod realm_schema;
pub mod schema;
pub mod schemes;
pub mod service;
pub mod store;
pub mod surface;
