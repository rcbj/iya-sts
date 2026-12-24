// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Every signing, encryption and key algorithm this service offers — a port
//! of `common/crypto.js` and the modules under it (rust/DESIGN.md section
//! 6), over OpenSSL. A LEAF: no I/O, no settings, no mode; a policy that
//! differs by mode arrives as an argument.

#![deny(unsafe_code)]

pub mod algorithms;
pub mod b64;
pub mod bbs;
pub mod cbor;
pub mod composite_kem;
pub mod content_hash;
pub mod cose;
pub mod data_integrity;
pub mod der_lite;
pub mod dkim;
pub mod error;
pub mod hpke;
pub mod httpsig;
pub mod jsonld;
pub mod jwe;
pub mod jws;
pub mod jws_alg;
pub mod key_files;
pub mod keys;
pub mod krb5;
pub mod krb5_prf;
mod mac;
pub mod pkcs7;
pub mod pq;
pub mod pq_x509;
pub mod pskc;
pub mod random;
pub mod raw_sig;
mod rdf;
pub mod secrets;
pub mod signature_policy;
pub mod signer;
pub mod sigstore;
pub mod structured_fields;
pub mod tls_client;
pub mod webauthn;
pub mod wss_keys;
pub mod xml_composites;
pub mod xmldsig;
pub mod xmlenc;
pub mod yubiotp;

pub use error::{CryptoError, CryptoResult};
