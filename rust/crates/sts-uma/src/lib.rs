// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! User-Managed Access 2.0 (`uma/`): the Grant for OAuth 2.0 Authorization
//! and Federated Authorization, as far as they are rules over values. What a
//! resource server may register and ask a ticket for, what a client may ask
//! with a ticket, what a claim is worth, what a policy's answer comes to,
//! and the document a resource owner shares by.
//!
//! No store, no clock and no socket: `family_uma.rs` of the runtime has
//! those, and holds what this crate decides to one request at a time.

#![forbid(unsafe_code)]
// A refusal is the answer it is sent as, and is the rare path.
#![allow(clippy::result_large_err)]

pub mod claims;
pub mod description;
pub mod js;
pub mod owner_policy;
pub mod permissions;
pub mod properties;
pub mod refusal;
pub mod verdict;

pub use refusal::Refusal;
