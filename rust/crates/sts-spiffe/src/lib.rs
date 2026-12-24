// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SPIFFE (`spiffe/`), ported for the #444 Rust runtime, phase 9.
//!
//! | Module | Node |
//! |---|---|
//! | [`id`] | `spiffe/spiffe_id.ts` |
//! | [`model`] | `spiffe/spiffe_model.ts` over `models/generated/spiffe.json` |
//! | [`agent_path`] | `spiffe/spiffe_agent_path.ts` |
//! | [`registry`] | `spiffe/spiffe_registry.ts` |
//! | [`attest`] | `spiffe/spiffe_node_attestation.ts` and its nine attestors |
//! | [`tpm`] | `spiffe/spiffe_tpm.ts` |
//! | [`authority`] | `spiffe/spiffe_ca.ts` |
//! | [`workload`] | `spiffe/spiffe_workload_attestation.ts` |
//! | [`proto`] | `spiffe/protos/`, compiled |
//! | [`brokers`] | `parseBrokers()`, `spiffe/spiffe_auth.ts` |
//! | [`surface`] | `description()` and `state()`, over Node's own sentences |
//! | [`form`] | the bodies of `admin-core/admin_actions.ts`'s SPIFFE acts |
//! | [`patterns`] | `csvPatternProblem()`, `common/pattern_safety.js` |
//!
//! A library: no socket, no gRPC server, no route, no timer. What a module
//! needs to know about the service arrives as an argument or through a
//! trait, and the runtime (`bins/sts-runtime`) wires it when the crates it
//! stands on are ready.

#![forbid(unsafe_code)]

pub mod agent_path;
pub mod attest;
pub mod authority;
pub mod brokers;
pub mod form;
pub mod id;
mod js;
pub mod model;
pub mod patterns;
pub mod ports;
pub mod proto;
pub mod registry;
pub mod surface;
pub mod tpm;
pub mod workload;
pub mod workload_docker;
pub mod workload_k8s;
