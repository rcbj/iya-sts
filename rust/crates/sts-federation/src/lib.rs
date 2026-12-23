// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! BILATERAL FEDERATION (`federation/`), ported for the #444 Rust runtime.
//!
//! | Module | Node |
//! |---|---|
//! | [`surface`] | the tables: `models/`, `consumer_providers.ts`'s profiles |
//! | [`record`] | one relationship, as `federation.js` reads it |
//! | [`rules`] | readiness, encryption policy, what a field may hold |
//! | [`pattern`] | `fedSubjectPattern` |
//! | [`providers`] | `consumer_providers.ts` |
//! | [`secrets`] | this service's credentials at a partner |
//! | [`register`] | `create()`, `update()`, `remove()` |
//! | [`usage`] | `recordUse()`, `recordFailure()` |
//! | [`graph`] | `federation_graph.ts` |
//! | [`drawing`] | `web_federation_diagram.ts` |
//! | [`links`] | `federation_links.ts` |
//! | [`map`], [`unmapped`] | `federation_map.ts` |
//! | [`subject`] | `subjectDecision()` of `federation_sp.ts` |
//! | [`person`] | what `ldap_server.js` writes of a federated sign-in |
//! | [`relying`] | the rest of `federation_sp.ts` |
//!
//! A library: no route and no store. What it reads of the realm arrives
//! through a trait, and what it decides is answered as a value.

#![forbid(unsafe_code)]

pub mod drawing;
pub mod graph;
pub mod links;
pub mod map;
pub mod pattern;
pub mod person;
pub mod pointers;
pub mod providers;
pub mod record;
pub mod register;
pub mod relying;
pub mod rules;
pub mod secrets;
pub mod subject;
pub mod surface;
pub mod unmapped;
pub mod usage;
