// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Conditional access (`conditional-access/`, #1396): documents a realm's
//! administrators write, compiled to XACML and asked of the same engine as
//! everything else, over an issuance the role decision has already answered.
//!
//! [`document`] checks what is written, [`compile`] turns a document into
//! policies, [`facts`] reads an issuance question into a context, [`context`]
//! the context into a request, [`evaluate`] asks and reads the answer, and
//! [`service`] is what the gate and the administration call, over the rows
//! [`store`] keeps.
//!
//! **A FACT NOBODY KNOWS IS NEITHER TRUE NOR FALSE.** Every condition has an
//! availability beside its value, and a document says what an unknown one
//! means; where it says nothing the document DENIES.

pub mod compile;
pub mod context;
pub mod document;
pub mod evaluate;
pub mod facts;
pub mod names;
pub mod network;
pub mod service;
pub mod store;
pub mod time;
