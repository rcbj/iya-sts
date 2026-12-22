// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What this crate asks of the service around it. Nothing here opens,
//! dials or schedules anything; the composition root supplies each one.

use async_trait::async_trait;
use sts_core::settings::Settings as CoreSettings;
use sts_crypto::algorithms::Cause;

use crate::VcResult;

/// The ambient realm's settings (`config.value(key)`), read at each
/// question and never copied.
pub trait Settings: Send + Sync {
    fn text(&self, key: &str) -> String;
    fn flag(&self, key: &str) -> bool;
    fn number(&self, key: &str) -> i64;
    fn list(&self, key: &str) -> Vec<String>;
}

impl Settings for CoreSettings {
    fn text(&self, key: &str) -> String {
        self.value_of(key).as_str().to_string()
    }

    fn flag(&self, key: &str) -> bool {
        self.value_of(key).as_bool()
    }

    fn number(&self, key: &str) -> i64 {
        self.value_of(key).as_int()
    }

    fn list(&self, key: &str) -> Vec<String> {
        self.value_of(key).as_list().to_vec()
    }
}

/// What `signature_policy.ts` answers about JOSE for the ambient realm.
pub trait JosePolicy: Send + Sync {
    /// `postQuantumSigningOn()`.
    fn post_quantum_on(&self) -> bool;
    /// `eddsaOn()`.
    fn eddsa_on(&self) -> bool;
    /// `signCause('jose', alg)`.
    fn sign_cause(&self, alg: &str) -> Option<Cause>;
    /// `defaultJoseAlg()`: the first algorithm the realm may sign with.
    fn default_alg(&self) -> String;
}

/// `resourceBytes(url)`: the bytes of a JSON-LD context this service holds.
/// It fetches none.
pub trait HeldResources: Send + Sync {
    fn bytes(&self, url: &str) -> Option<Vec<u8>>;
}

/// The key a COSE_Sign1 is signed with, wherever it is held. The signature
/// is CPU work or another machine's (D22), so it is awaited.
#[async_trait]
pub trait CoseSigner: Send + Sync {
    /// The signature over the Sig_structure of `protected` and `payload`
    /// (`sts_crypto::cose::sig_structure`, with no external data), r||s for
    /// ECDSA. The signer asks the realm's `cose` sign cause.
    async fn sign(
        &self,
        cose_alg: i64,
        protected: &[u8],
        payload: &[u8],
    ) -> VcResult<Vec<u8>>;
}
