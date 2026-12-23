// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The wire types and service traits `build.rs` generates from `protos/`:
//! what `@grpc/proto-loader` gives `spiffe/spiffe_grpc.ts` at run time.
//!
//! The Workload API's file declares no package, as its specification
//! publishes it, so its service's path is `/SpiffeWorkloadAPI/…`.

#![allow(missing_docs, clippy::all, clippy::pedantic)]

/// `workloadapi.proto`, which has no package.
pub mod workload {
    tonic::include_proto!("_");
}

/// `brokerapi.proto`, `spiffe.broker`.
pub mod broker {
    tonic::include_proto!("spiffe.broker");
}

/// The SPIRE API SDK's packages, nested as their names are, because the
/// generated code names one package from another by its path.
pub mod spire {
    pub mod api {
        pub mod types {
            tonic::include_proto!("spire.api.types");
        }
        pub mod server {
            pub mod entry {
                pub mod v1 {
                    tonic::include_proto!("spire.api.server.entry.v1");
                }
            }
            pub mod agent {
                pub mod v1 {
                    tonic::include_proto!("spire.api.server.agent.v1");
                }
            }
            pub mod bundle {
                pub mod v1 {
                    tonic::include_proto!("spire.api.server.bundle.v1");
                }
            }
            pub mod svid {
                pub mod v1 {
                    tonic::include_proto!("spire.api.server.svid.v1");
                }
            }
            pub mod trustdomain {
                pub mod v1 {
                    tonic::include_proto!("spire.api.server.trustdomain.v1");
                }
            }
            pub mod debug {
                pub mod v1 {
                    tonic::include_proto!("spire.api.server.debug.v1");
                }
            }
        }
    }
}
