// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The service's own policy decisions (#444 phase 4): what surrounds the
//! `sts-xacml` engine when this service is its own enforcement point. The
//! README has the survey, the order the slices were taken in, the traits
//! the wiring fills and what is not here.

#![forbid(unsafe_code)]

pub mod access;
pub mod answer;
pub mod builtin;
pub mod ca;
pub mod eligibility;
pub mod engine;
pub mod fga;
mod hashing;
pub mod issuance;
pub mod js;
pub mod passkey_rules;
pub mod pattern_safety;
pub mod pip;
pub mod pip_query;
pub mod ports;
pub mod reactions;
pub mod request;
pub mod revisions;
pub mod role_pep;
pub mod root;
pub mod say;
pub mod store;
pub mod verdicts;
pub mod vocabulary;
