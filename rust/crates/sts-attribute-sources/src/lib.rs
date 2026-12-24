// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Attribute sources (`attribute-sources/`, #94): the operators' SQL
//! databases a realm reads people's attributes from.
//!
//! * [`definition`] is what a source may say of itself, and why one is
//!   refused.
//! * [`person`] is what a row becomes on a person's entry.
//! * [`status`] is what a source last did, and where a scheduled run is.
//! * [`lookups`] holds a row for a moment, for a burst of sign-ins.
//! * [`pool`] asks one source for one person's row, within the source's own
//!   limits; [`postgres`] and [`mysql`] are the two ways to ask.
//!
//! IT OPENS NO SOCKET. A connection is a [`wire::Link`] that whoever holds
//! the service's one outbound door hands in, so the rules about hosts,
//! addresses, the outbound TLS profile and a certificate's revocation are
//! the ones every other connection has. That is also why MySQL is spoken
//! here over `mysql_common`'s packets: `mysql_async` opens its own.

#![forbid(unsafe_code)]

pub mod definition;
pub mod lookups;
pub mod mysql;
pub mod person;
pub mod pool;
pub mod postgres;
pub mod status;
pub mod texts;
pub mod wire;

pub use definition::{Problem, Source};
pub use wire::Unread;
