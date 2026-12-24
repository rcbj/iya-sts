// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The certificate and key a TLS client of this service presents
//! (`tlsClientKeyPairProblem()` of `common/crypto.js`), read and checked
//! before anything is dialled with them.

use openssl::asn1::Asn1Time;
use openssl::pkey::{PKey, Private};
use openssl::ssl::SslConnectorBuilder;
use openssl::x509::X509;

use crate::error::CryptoResult;

/// A certificate, the chain in its file, and its key.
#[derive(Clone)]
pub struct TlsClientPair {
    leaf: X509,
    chain: Vec<X509>,
    key: PKey<Private>,
    /// What it was read from.
    pem: String,
    /// Milliseconds since 1970.
    pub not_after: i64,
    /// `CN=…`, a line for each name, as node writes one.
    pub subject: String,
}

impl PartialEq for TlsClientPair {
    fn eq(&self, other: &TlsClientPair) -> bool {
        self.pem == other.pem
    }
}

impl std::fmt::Debug for TlsClientPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TlsClientPair({})", self.subject)
    }
}

/// Why two files are no pair: what is wrong with the one, or that they do
/// not belong together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairProblem {
    Certificate(String),
    Key(String),
    Mismatch,
}

fn not_after_of(leaf: &X509) -> i64 {
    let since =
        Asn1Time::from_unix(0).and_then(|epoch| epoch.diff(leaf.not_after()));
    since.map_or(0, |d| {
        (i64::from(d.days) * 86_400 + i64::from(d.secs)) * 1000
    })
}

fn subject_of(leaf: &X509) -> String {
    let name = |e: &openssl::x509::X509NameEntryRef| {
        let key = e.object().nid().short_name().unwrap_or("?").to_string();
        let value = e.data().to_string();
        format!("{key}={}", value.unwrap_or_default())
    };
    let names: Vec<String> = leaf.subject_name().entries().map(name).collect();
    names.join("\n")
}

impl TlsClientPair {
    /// From the text of two PEM files.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(
        certificate: &str,
        key: &str,
    ) -> Result<TlsClientPair, PairProblem> {
        let blocks = certificate.matches("-----BEGIN CERTIFICATE-----").count();
        let of_certificate = |why: String| Err(PairProblem::Certificate(why));
        if blocks == 0 {
            return of_certificate("it holds no PEM CERTIFICATE block".into());
        }
        let mut chain =
            X509::stack_from_pem(certificate.as_bytes()).unwrap_or_default();
        if chain.len() != blocks {
            let at = chain.len() + 1;
            return of_certificate(format!(
                "certificate {at} of {blocks} does not parse as X.509"
            ));
        }
        if key.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")
            || key.contains("4,ENCRYPTED")
        {
            return Err(PairProblem::Key(
                "the private key is encrypted; give it as an unencrypted \
                 PEM private key, readable only by this service"
                    .into(),
            ));
        }
        let Ok(read) = PKey::private_key_from_pem(key.as_bytes()) else {
            let why = "it does not parse as a PEM private key";
            return Err(PairProblem::Key(why.into()));
        };
        let leaf = chain.remove(0);
        if !leaf.public_key().is_ok_and(|of| of.public_eq(&read)) {
            return Err(PairProblem::Mismatch);
        }
        Ok(TlsClientPair {
            not_after: not_after_of(&leaf),
            subject: subject_of(&leaf),
            pem: format!("{certificate}\n{key}"),
            leaf,
            chain,
            key: read,
        })
    }

    /// Has a client present it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn present(&self, tls: &mut SslConnectorBuilder) -> CryptoResult<()> {
        tls.set_certificate(&self.leaf)?;
        for one in &self.chain {
            tls.add_extra_chain_cert(one.clone())?;
        }
        tls.set_private_key(&self.key)?;
        Ok(tls.check_private_key()?)
    }

    /// As one PKCS#12 with no password, for a client that takes nothing
    /// else.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pkcs12(&self) -> CryptoResult<Vec<u8>> {
        crate::keys::pkcs12_of_pem(self.pem.as_bytes(), "")
    }
}
