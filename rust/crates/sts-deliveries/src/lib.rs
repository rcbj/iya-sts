// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! ONE DURABLE, COORDINATED OUTBOUND QUEUE, for every kind of thing this
//! service posts to an address a client registered
//! (`oauth-oidc/outbound_delivery.ts`, #151): a CIBA ping or push, a
//! Back-Channel Logout Token, an OpenID Provider Command. Each is a
//! [`Kind`], with a store and rules of its own.
//!
//! 1. **A delivery is a row, and the row is the retry.** Its state, its
//!    attempts, when it is next due and what is needed to send it again are
//!    on it, so a process that starts, or another node, takes it up.
//! 2. **One process sends each attempt.** The attempt is claimed for the
//!    length of a lease, and the claim's time is the fence: an outcome is
//!    recorded only while the fence stands.
//! 3. **Nothing leaves before what it tells of is stored.** A delivery
//!    queued in a unit of work is attempted after the commit and never where
//!    there is none ([`sts_core::unit::after_commit`]), and each attempt
//!    waits for this process's writes, its own claim of the row among them.
//! 4. **What may be repeated is, and no more.** A redirect, a refusal of the
//!    address or a 4xx is final; a 5xx, a timeout and a lost connection are
//!    tried again, each wait twice the last, until the attempts are spent.
//!    Then the row is a dead letter, which an operator retries by hand.
//!
//! Shared Signals' pushes are not a kind: a stream has an order, a status
//! and a queue the receiver may also collect from (`sts-ssf`).
//!
//! This is a library: the runtime gives it the door out ([`Door`]), the
//! store's commit ([`Commits`]) and the scheduler its sweep
//! ([`Deliveries::sweep_job`]).

#![forbid(unsafe_code)]

pub mod row;

mod queue;
mod sweep;

pub use queue::{
    Attempted, Codes, Commits, Deliveries, Door, Failed, Hooks, How, Kind,
    Listed, Ports, Posted, Prepared, RetryRefused, SettingKeys, Unprepared,
};
pub use sweep::SweepJob;
