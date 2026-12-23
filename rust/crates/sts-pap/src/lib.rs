// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE POLICY ADMINISTRATION POINT (#444): how the policies in
//! `ou=policies` are made and changed. The engine is `sts-xacml` and the
//! repository `sts_pdp::store`; neither is written again here.

#![forbid(unsafe_code)]

pub mod admin;
pub mod alfa;
pub mod editor;
pub mod monitor;
pub mod peps;
pub mod surface;
pub mod templates;
pub mod tree;
pub mod views;
