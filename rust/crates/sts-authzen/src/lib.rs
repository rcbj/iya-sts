// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE AUTHZEN AUTHORIZATION API 1.0 (`authzen/`, #563), AS A LIBRARY: an
//! adapter over the XACML engine, which decides. Nothing here is a route, a
//! store or a socket.
//!
//! * [`model`] reads a request, and holds an answer, by the model file the
//!   Node service reads;
//! * [`catalogue`] is the grammar of the realm's attribute catalogue;
//! * [`map`] turns an evaluation into an XACML request and an answer back;
//! * [`caller`] is what a caller may ask about;
//! * [`service`] answers an evaluation, a batch and a search;
//! * [`search`] names a search's candidates;
//! * [`access_request`] is how a denial becomes a request and a request an
//!   approval: every rule of the Access Request and Approval Profile that
//!   needs no store and no signature;
//! * [`exchange`] is the token-exchange binding, and [`external`] the same
//!   question asked of somebody else's PDP.
//!
//! The remote PEP answers AuthZEN at the edge with the first three, so a
//! request is mapped one way wherever it is decided.

#![forbid(unsafe_code)]

pub mod access_request;
pub mod caller;
pub mod catalogue;
pub mod exchange;
pub mod external;
pub mod map;
pub mod model;
pub mod search;
pub mod service;
