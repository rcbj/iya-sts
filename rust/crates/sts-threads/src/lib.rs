// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE THREADS OF A PROCESS, AND WHAT LIMITS THEM (#444, rust/DESIGN.md
//! 4.6.1, D22). What replaces `common/request_pool.js`'s worker pools and
//! `common/pq_native.js`'s use of libuv's thread pool.
//!
//! | Pool | Runs | Here |
//! |---|---|---|
//! | Request threads | every request, timer and socket | tokio's, sized by [`sizes`]; [`request::RequestThreads`] measures them |
//! | Crypto threads | signing, key generation, password hashing | [`crypto::CryptoPool`] |
//! | Blocking threads | files, and libraries that block | tokio's, sized by [`sizes`]; [`blocking::BlockingThreads`] counts what this service gives them |
//! | Database connections | the store | `sts-store`'s |
//!
//! [`batch::BatchLane`] is no pool: it limits how much of the request
//! threads SCIM and signal deliveries may use (`workers.batch*`).
//! [`container`] reads the cgroup the process runs in, which is where the
//! defaults come from.

#![forbid(unsafe_code)]

pub mod batch;
pub mod blocking;
pub mod container;
pub mod crypto;
pub mod request;
pub mod shed;
pub mod sizes;
