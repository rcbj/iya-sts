// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The gRPC messages and services of the three SPIFFE surfaces, built from
//! `protos/`, which is `spiffe/protos/` of the Node service byte for byte
//! (`tests/protos.rs` holds the two together; a copy because the image's
//! Rust stage is given `rust/` and nothing else). `protox` compiles the
//! definitions, so no build needs a `protoc` on its machine.
//!
//! The client half is generated only with the feature `client`, which the
//! runtime's tests turn on: this service dials no SPIFFE API of its own.

use std::error::Error;

const FILES: [&str; 8] = [
    "workloadapi.proto",
    "brokerapi.proto",
    "spire/api/server/entry/v1/entry.proto",
    "spire/api/server/agent/v1/agent.proto",
    "spire/api/server/bundle/v1/bundle.proto",
    "spire/api/server/svid/v1/svid.proto",
    "spire/api/server/trustdomain/v1/trustdomain.proto",
    "spire/api/server/debug/v1/debug.proto",
];

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=protos");
    let described = protox::compile(FILES, ["protos"])?;
    tonic_prost_build::configure()
        .build_transport(false)
        .build_client(std::env::var_os("CARGO_FEATURE_CLIENT").is_some())
        .compile_fds(described)?;
    Ok(())
}
