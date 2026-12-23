// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RISK SCORING AND ITS DATASETS (`risk/`), ported for the #444 Rust
//! runtime.
//!
//! | Module | Node (`risk/`) |
//! |---|---|
//! | [`catalogue`] | `risk_datasets.ts`: what is read, and from what |
//! | [`terms`] | `risk_terms.ts`: whose data it is, and who accepted that |
//! | [`expand`] | `risk_expand.ts`: a compressed file, bounded |
//! | [`formats`] | `risk_datasets.ts`: a line, as a row |
//! | [`import`] | `risk_datasets.ts`: a version loaded and put in use |
//! | [`versions`] | `risk_datasets.ts`: activated, rolled back, deleted |
//! | [`lookup`] | `risk_datasets.ts`: what an address is known as |
//! | [`authenticators`] | `risk_datasets.ts`: the FIDO and Android lists |
//! | [`store`] | `risk_store.ts`: which store holds what |
//! | [`useragent`] | what a User-Agent header names, and whether it is a bot |
//! | [`model`] | `risk_model.ts`: how unusual a sign-in is for its person |
//! | [`engine`] | `risk_engine.ts`: the score, the levels, what follows |
//! | [`quota`] | `risk_upload_quota.ts`: uploads in progress |
//! | [`upload`] | `risk_upload.ts`: a file, kept until it is loaded |
//! | [`failures`] | `risk_failures.ts`: every refused password, attributed |
//!
//! **RISK DECIDES NOTHING.** What is here answers what is known and how
//! unusual it is; the issuance policy decides what follows.
//!
//! A library: no route, no socket and no timer. What it needs of the
//! service arrives through [`ports`].

#![forbid(unsafe_code)]

pub mod authenticators;
pub mod catalogue;
pub mod datasets;
pub mod engine;
pub mod expand;
pub mod failures;
pub mod formats;
pub mod import;
pub mod lookup;
pub mod model;
pub mod ports;
pub mod properties;
pub mod quota;
pub mod refusal;
pub mod store;
pub mod terms;
pub mod upload;
pub mod useragent;
pub mod versions;
