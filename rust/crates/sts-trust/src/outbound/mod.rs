// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE RULES OF THE ONE OUTBOUND DOOR, without its sockets: which hosts may
//! be dialled ([`hosts`]), over what transport and trusting whom
//! ([`policy`]), with which TLS parameters ([`profiles`]), and whether the
//! certificate that answered names the host that was asked for
//! ([`identity`]). The runtime's door asks all of them for every connection
//! and owns the only sockets.

pub mod hosts;
pub mod identity;
pub mod metadata;
pub mod policy;
pub mod profiles;
