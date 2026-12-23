// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OPENID FEDERATION 1.1 (`oidfed/`), ported for the #444 Rust runtime: what
//! a realm says and decides as a federation entity. A library: no route, no
//! socket, no store. What it asks of the service is [`entity::Host`].
//!
//! | Module | Of Node's |
//! |---|---|
//! | [`entity_statement`] | `entity_statement.ts` |
//! | [`metadata_policy`] | `metadata_policy.ts` |
//! | [`trust_chain`] | `trust_chain.ts`: chains and Trust Marks checked, and the walk |
//! | [`federation_keys`] | `federation_keys.ts`: the key table's steps |
//! | [`store`], [`subordinate_events`], [`page_pointer`] | the files of those names |
//! | [`entity`], [`resolving`], [`acts`], [`view`] | `oidfed.ts` |
//! | [`extended_listing`] | `extended_listing.ts`, and the plain listing |
//! | [`entity_collection`] | `entity_collection.ts` |
//! | [`registration`] | `oidfed_registration.ts` |
//! | [`relying_party`] | `oidfed_rp.ts` |

#![forbid(unsafe_code)]

pub mod acts;
pub mod entity;
pub mod entity_collection;
pub mod entity_statement;
pub mod extended_listing;
pub mod federation_keys;
pub mod metadata_policy;
pub mod page_pointer;
pub mod properties;
pub mod refused;
pub mod registration;
pub mod relying_party;
pub mod resolving;
pub mod store;
pub mod subordinate_events;
mod text;
pub mod trust_chain;
pub mod view;
