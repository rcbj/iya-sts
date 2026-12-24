// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The reports of a realm (`report/`): what may be asked, by whom, and what
//! is answered. `report/CLAUDE.md` argues the design.

#![forbid(unsafe_code)]

pub mod api;
pub mod artifacts;
pub mod catalog;
pub mod executor;
pub mod formats;
pub mod jobs;
pub mod js;
pub mod limits;
pub mod narrow;
pub mod openapi;
pub mod passkeys;
pub mod people;
pub mod projections;
pub mod properties;
pub mod query;
pub mod refusal;
pub mod rights;
pub mod rows;
pub mod runs;
pub mod staging;
