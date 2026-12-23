// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DEVICES OF A REALM (`common/devices.ts` and the modules beside it).
//!
//! A device is an ENTRY under `ou=devices` with one owner, a person or an
//! application, and the keys it was seen to hold. [`model`] is what one is;
//! [`register`] is every act on it.
//!
//! **AN ACT DECIDES AND WRITES THE ENTRY; WHAT FOLLOWS FROM IT IS SAID AND
//! NOT DONE** ([`follow::Step`]). The directory may ask for an act again,
//! where somebody wrote to the realm meanwhile, and a session is not ended
//! nor a receiver told for an act that was not kept.

#![forbid(unsafe_code)]

pub mod admin;
pub mod attestation;
pub mod follow;
pub mod index;
pub mod model;
pub mod recognition;
pub mod register;
pub mod requirement;
