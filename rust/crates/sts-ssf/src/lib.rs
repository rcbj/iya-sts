// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SHARED SIGNALS (`ssf/`), ported for the #444 Rust runtime, phase 9: the
//! Shared Signals Framework 1.0, CAEP 1.0 and RISC 1.0.
//!
//! | Module | Node (`ssf/`) |
//! |---|---|
//! | [`model`] | `ssf_model.ts` |
//! | [`subjects`] | `ssf_subjects.js`: RFC 9493 and the complex subject |
//! | [`events`] | `ssf_events.js`: the event types and their payloads |
//! | [`set`] | `ssf_events.js`: the Security Event Token |
//! | [`caep`] | `caep.ts`: the session register |
//! | [`risc`] | `risc.ts`: the account register and the opt-out |
//! | [`streams`], [`stream_rows`] | `ssf_streams.ts`, `ssf_stream_rows.ts` |
//! | [`owner`] | `ssf_streams.ts`: whose stream it is, and what it covers |
//! | [`queue`] | `ssf_streams.ts`: the queue, the poll, the dead letters |
//! | [`transmit`] | `ssf.ts`: one event onto one stream, and its status |
//! | [`push`] | `ssf_http.ts`: RFC 8935 delivery |
//! | [`received`] | a SET somebody sent, before and after it is verified |
//! | [`transmitters`] | `ssf_transmitters.ts`: a federation partner's SETs |
//! | [`receivers`] | `ssf_receivers.ts`: this service's own receivers |
//! | [`application_sessions`] | the people an application's stream is about |
//! | [`account_signals`] | which act on an account raises which event |
//! | [`service_signals`] | what a key or a certificate authority tells |
//! | [`auth`] | `ssf_auth.ts`, `common/ssf_scopes.ts` |
//!
//! A library: no route, no socket, no timer and no store of its own. What a
//! step needs of the service arrives through a trait ([`ports`],
//! [`register`]), and what it decides is answered as a value.
//!
//! **A change of a register or a stream is one atomic operation of its
//! store**, given as a function over what it changes. Nothing is read back
//! after it was written (D17), and nothing here is kept between two calls,
//! so a decision is the same on every node.

#![forbid(unsafe_code)]

pub mod account_signals;
pub mod application_sessions;
pub mod auth;
pub mod caep;
pub mod console;
pub mod dead_letter_report;
pub mod events;
pub mod model;
pub mod owner;
pub mod partner_rows;
pub mod partner_stream;
pub mod ports;
pub mod push;
pub mod queue;
pub mod received;
pub mod receivers;
pub mod register;
pub mod risc;
pub mod service_signals;
pub mod set;
pub mod stream_rows;
pub mod streams;
pub mod subjects;
pub mod surface;
mod text;
pub mod transmit;
pub mod transmitters;
