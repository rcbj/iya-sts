// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The pre-authentication the exchanges ask for through their ports:
//! [`fast::Fast`] is `kerberos/krb5_fast.ts`, with the one-time password it
//! carries in [`otp`]; [`pkinit::Certificates`] is `kerberos/krb5_pkinit.ts`.
//!
//! One provider is one trust realm's, over [`PreauthRealm`]: everything it
//! asks of the service, bound to that realm.
//!
//! **What may be used once is used by one atomic claim** (`Claims::claim`),
//! never by a look and then a write, and a claim store that cannot be asked
//! is a refusal. Nothing written here is read back (D17).

pub mod fast;
pub mod otp;
pub mod pkinit;

use sts_cluster::scheduler::{ClaimRefused, Claims};
use sts_core::errors::ErrorCode;
use sts_crypto::krb5_prf::krb_fx_cf2;
use sts_crypto::signer::CryptoThreads;
use sts_kerberos::asn1;
use sts_kerberos::crypto::Enctype;
use sts_kerberos::messages::{EncryptedData, EncryptionKey};
use sts_kerberos::{Krb5Error, Krb5Result};

use crate::enctypes;
use crate::kdc::ports::{Database, KdcRandom, Refusal};
use crate::ports::{kdc_now_ms, KdcClock, KdcMode, KdcSettings};
use crate::principals::{retained_key, KerberosRealm, Principal};

/// The realm an anonymous client is named in (RFC 8062).
pub const ANONYMOUS_REALM: &str = "WELLKNOWN:ANONYMOUS";
/// The skew where `krb5.clockSkew` says none.
const DEFAULT_SKEW_SECONDS: f64 = 300.0;
/// What a one-time value is remembered for past twice the skew.
const CLAIM_MARGIN_MS: i64 = 60_000;

/// What pre-authentication asks of the service, for one trust realm.
#[derive(Clone, Copy)]
pub struct PreauthRealm<'a> {
    pub realm: &'a KerberosRealm,
    pub settings: &'a dyn KdcSettings,
    pub mode: &'a dyn KdcMode,
    pub clock: &'a dyn KdcClock,
    pub random: &'a dyn KdcRandom,
    pub database: &'a dyn Database,
    /// The cluster's atomic claims.
    pub claims: &'a dyn Claims,
    /// Where the CPU work runs (D22).
    pub threads: &'a dyn CryptoThreads,
    /// `krbtgtUnavailableReason()`: why this realm has no krbtgt key, when
    /// it has none.
    pub krbtgt_unavailable: &'a str,
}

/// Whether a one-time value was unused until now.
pub(crate) enum Once {
    Fresh,
    Used,
    /// The store could not be asked: nobody knows.
    Unproved,
}

/// A refusal, logged as Node logs it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refuse<T>(
    code: i64,
    error_code: ErrorCode,
    e_text: impl Into<String>,
) -> Result<T, Refusal> {
    let e_text = e_text.into();
    tracing::info!(
        "krb5 pre-authentication: refusing with {code} ({}): {e_text}",
        error_code.as_str()
    );
    Err(Refusal {
        code,
        error_code,
        e_text,
        e_data: None,
    })
}

/// KRB-FX-CF2 of two keys, the first one's enctype.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn cf2(
    one: &EncryptionKey,
    two: &EncryptionKey,
    pepper1: &str,
    pepper2: &str,
) -> Krb5Result<EncryptionKey> {
    // An enctype past an i32 is none this service has.
    let id = |etype: i64| i32::try_from(etype).unwrap_or(-1);
    let (_, key) = krb_fx_cf2(
        (id(one.etype), &one.key),
        (id(two.etype), &two.key),
        pepper1.as_bytes(),
        pepper2.as_bytes(),
    )?;
    Ok(EncryptionKey::new(one.etype, key))
}

/// Encrypts under a key, with a fresh confounder.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn seal(
    key: &EncryptionKey,
    kvno: Option<i64>,
    usage: u32,
    plain: &[u8],
) -> Krb5Result<EncryptedData> {
    let cipher =
        Enctype::by_id(key.etype)?.encrypt(&key.key, usage, plain, None)?;
    Ok(EncryptedData::new(key.etype, kvno, cipher))
}

/// Opens an EncryptedData as the enctype IT names, under a key.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn unseal(
    sealed: &EncryptedData,
    key: &[u8],
    usage: u32,
) -> Krb5Result<Vec<u8>> {
    Enctype::by_id(sealed.etype)?.decrypt(key, usage, &sealed.cipher)
}

/// `name@REALM`, as the messages say it.
// A hot path: called for every name in every log line; no span.
pub(crate) fn at_realm(name: &[String], realm: &str) -> String {
    format!("{}@{realm}", name.join("/"))
}

impl PreauthRealm<'_> {
    /// The KDC's own time.
    // A hot path: arithmetic, asked several times a request; no span.
    pub(crate) fn now(&self) -> i64 {
        kdc_now_ms(self.clock, self.mode)
    }

    /// `skewMs()`: a skew of none is the default one.
    // A hot path: arithmetic, asked several times a request; no span.
    pub(crate) fn skew_ms(&self) -> i64 {
        let seconds = self.settings.number("krb5.clockSkew");
        let seconds = if seconds == 0.0 || seconds.is_nan() {
            DEFAULT_SKEW_SECONDS
        } else {
            seconds
        };
        (seconds * 1000.0) as i64
    }

    /// Is an instant outside the clock tolerance?
    // A hot path: arithmetic, asked several times a request; no span.
    pub(crate) fn skewed(&self, at_ms: i64) -> bool {
        self.now().saturating_sub(at_ms).saturating_abs() > self.skew_ms()
    }

    /// The krbtgt of a realm this KDC answers as.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn krbtgt(&self, realm: &str) -> Option<Principal> {
        self.database
            .find(&["krbtgt".to_string(), realm.to_string()], realm)
    }

    /// `tgsKey()`: the krbtgt key a token of this KDC's own is sealed
    /// under, in its first enctype; or the one a `kvno` names, while it is
    /// kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn tgs_key(
        &self,
        realm: &str,
        kvno: Option<i64>,
    ) -> Krb5Result<Option<(EncryptionKey, Option<i64>)>> {
        let Some(krbtgt) = self.krbtgt(realm) else {
            return Ok(None);
        };
        let usable =
            enctypes::supported(&krbtgt, &self.realm.etypes, self.mode);
        let Some(etype) = usable.first().copied() else {
            return Ok(None);
        };
        if krbtgt.directory_keys && kvno.is_some_and(|v| v != krbtgt.kvno) {
            let now = self.clock.now_ms();
            let kept = retained_key(&krbtgt, etype, kvno, now, self.mode);
            return Ok(kept.map(|(key, version)| {
                (EncryptionKey::new(etype, key.to_vec()), Some(version))
            }));
        }
        let key = self.database.long_term_key(&krbtgt, etype, self.mode)?;
        Ok(Some((
            EncryptionKey::new(etype, key),
            krbtgt.directory_keys.then_some(krbtgt.kvno),
        )))
    }

    /// A token of this KDC's own: four letters and an EncryptedData under
    /// the krbtgt key. `None` where there is no such key.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn seal_token(
        &self,
        realm: &str,
        magic: &[u8; 4],
        usage: u32,
        body: &[u8],
    ) -> Krb5Result<Option<Vec<u8>>> {
        let Some((key, kvno)) = self.tgs_key(realm, None)? else {
            return Ok(None);
        };
        let sealed = seal(&key, kvno, usage, body)?;
        Ok(Some([magic.as_slice(), &sealed.encode()].concat()))
    }

    /// What such a token held. `Ok(None)` where the key it names is gone.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn open_token(
        &self,
        realm: &str,
        magic: &[u8; 4],
        usage: u32,
        token: &[u8],
    ) -> Krb5Result<Option<Vec<u8>>> {
        let sealed = token
            .strip_prefix(magic.as_slice())
            .filter(|rest| !rest.is_empty())
            .ok_or_else(|| Krb5Error::new("not a token of this KDC"))?;
        let sealed = EncryptedData::read(&asn1::read_tlv(sealed, 0, 0)?)?;
        let Some((key, _)) = self.tgs_key(realm, sealed.kvno)? else {
            return Ok(None);
        };
        unseal(&sealed, &key.key, usage).map(Some)
    }

    /// Uses a one-time value: ONE ATOMIC CLAIM, held for as long as the
    /// value could still be presented.
    #[tracing::instrument(level = "debug", skip_all, fields(scope = scope))]
    pub(crate) async fn once(&self, scope: &str, value: &str) -> Once {
        let ttl = 2 * self.skew_ms() + CLAIM_MARGIN_MS;
        let claimed = self
            .claims
            .claim(scope, value, &self.realm.id, ttl as f64)
            .await;
        match claimed {
            Ok(_) => Once::Fresh,
            Err(ClaimRefused::Held) => Once::Used,
            Err(ClaimRefused::Store(why)) => {
                tracing::debug!("Caught in once(): {why}");
                Once::Unproved
            }
        }
    }
}
