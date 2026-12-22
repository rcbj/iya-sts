// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE KEY A SIGNATURE IS MADE WITH, WHEREVER IT IS (#1955, #444 phase 2c).
//!
//! A realm's signing key may be in this process, in an HSM behind PKCS#11,
//! or in a cloud's key service. [`SigningKey`] is the one interface to all
//! three, and it is asynchronous from the caller's side, because the last
//! two answer over a wire and nobody may hold a request thread while they do
//! (the owner's rule on Node's event loop, 2026-11-23, and D22's here).
//!
//! **ONLY THE SOFTWARE KEY IS IMPLEMENTED.** What the other two will need is
//! decided here so that no caller changes when they arrive:
//!
//! * a caller asks by what it is writing — a JOSE algorithm, an XML
//!   SignatureMethod, a certificate's signature — and a token is asked in
//!   JOSE names ([`SignatureScheme::token_algorithm`]), as Node's
//!   `hsmXmlAlg()` and `hsmSigningAlg()` translate;
//! * a document is laid out, signed and finished in three steps
//!   ([`crate::xmldsig::PreparedSignature`]), so nothing is signed twice and
//!   no placeholder is searched for, which is how `signXmlOffLoop()` had to
//!   do it;
//! * Node's `keys.pkcs11SynchronousSign` has no counterpart. It is the
//!   opt-in to a blocking `C_Sign` on the event loop; a PKCS#11 key here
//!   calls a blocking module on a blocking thread and is awaited like any
//!   other.
//!
//! **SOFTWARE SIGNING IS CPU WORK**, from tens of microseconds (Ed25519) to
//! hundreds of milliseconds (SLH-DSA's small sets), and belongs on D22's
//! crypto threads. This crate has no runtime and starts no thread, so
//! [`SoftwareKey`] is given a [`CryptoThreads`] and hands it the work;
//! [`InPlace`] runs it where it is polled, which is for tests, start-up and
//! code already on a crypto thread.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use openssl::pkey::{PKey, Private};
use sts_core::errors::codes;

use crate::error::{CryptoError, CryptoResult};
use crate::jws;
use crate::jws_alg::{Family as JwsFamily, JwsAlg};
use crate::keys::{JwsKey, Material};
use crate::raw_sig::p1363_to_der;
use crate::xmldsig::{self, Family as XmlFamily, SignatureMethod};

/// A signature, or why there is none, once it has been made.
pub type SignatureFuture<'a> =
    Pin<Box<dyn Future<Output = CryptoResult<Vec<u8>>> + Send + 'a>>;

/// What is being signed, in the terms of the thing it goes into. Each
/// decides the encoding too: an ECDSA signature is `r || s` in a JWS and in
/// XML, and DER in a certificate.
#[derive(Clone, Copy, Debug)]
pub enum SignatureScheme {
    /// A JWS, a COSE structure or an HTTP message signature, by the JOSE
    /// algorithm.
    Jose(&'static JwsAlg),
    /// An XML signature, by its SignatureMethod.
    Xml(&'static SignatureMethod),
    /// A certificate, a CRL, an OCSP answer or a CMS structure, by the JOSE
    /// name of its algorithm.
    X509(&'static JwsAlg),
}

impl SignatureScheme {
    /// By JOSE name. An HMAC is no signature of a private key, and is
    /// refused here.
    #[tracing::instrument(level = "debug")]
    pub fn jose(name: &str) -> CryptoResult<SignatureScheme> {
        Ok(SignatureScheme::Jose(asymmetric(name)?))
    }

    /// By XML SignatureMethod URI.
    #[tracing::instrument(level = "debug")]
    pub fn xml(uri: &str) -> CryptoResult<SignatureScheme> {
        xmldsig::signature_method(uri)
            .filter(|m| m.family != XmlFamily::Hmac)
            .map(SignatureScheme::Xml)
            .ok_or_else(|| {
                CryptoError::new(format!(
                    "{} is not a SignatureMethod this service signs with",
                    uri
                ))
            })
    }

    /// A certificate's signature, by JOSE name.
    #[tracing::instrument(level = "debug")]
    pub fn x509(name: &str) -> CryptoResult<SignatureScheme> {
        Ok(SignatureScheme::X509(asymmetric(name)?))
    }

    /// WHAT A TOKEN IS ASKED FOR, as a JOSE name: `hsmXmlAlg()` for XML. RSA,
    /// RSA-PSS and ECDSA over SHA-256, SHA-384 or SHA-512, and the
    /// post-quantum algorithms; anything else is refused rather than made in
    /// software behind an operator's back.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn token_algorithm(&self) -> CryptoResult<&'static str> {
        let method = match self {
            SignatureScheme::Jose(alg) | SignatureScheme::X509(alg) => {
                return Ok(alg.name)
            }
            SignatureScheme::Xml(method) => method,
        };
        let hash = method.hash.map(|h| h.node_name());
        Ok(match (method.family, hash) {
            (XmlFamily::Rsa, Some("sha256")) => "RS256",
            (XmlFamily::Rsa, Some("sha384")) => "RS384",
            (XmlFamily::Rsa, Some("sha512")) => "RS512",
            (XmlFamily::RsaPss, Some("sha256")) => "PS256",
            (XmlFamily::RsaPss, Some("sha384")) => "PS384",
            (XmlFamily::RsaPss, Some("sha512")) => "PS512",
            (XmlFamily::Ecdsa, Some("sha256")) => "ES256",
            (XmlFamily::Ecdsa, Some("sha384")) => "ES384",
            (XmlFamily::Ecdsa, Some("sha512")) => "ES512",
            (XmlFamily::PostQuantum, _) if method.pq_alg.is_some() => {
                method.pq_alg.unwrap_or_default()
            }
            _ => {
                return Err(CryptoError::coded(
                    format!(
                        "a signing key in the HSM signs XML with RSA, RSA-PSS \
                         or ECDSA over SHA-256, SHA-384 or SHA-512 only ({} \
                         is not one)",
                        method.label
                    ),
                    codes::STS_KEYS_0206,
                ))
            }
        })
    }
}

fn asymmetric(name: &str) -> CryptoResult<&'static JwsAlg> {
    JwsAlg::by_name(name)
        .filter(|alg| alg.is_asymmetric())
        .ok_or_else(|| {
            CryptoError::new(format!(
                "{} is not a signature algorithm of this service",
                name
            ))
        })
}

/// A private key that signs. Every signature of the service can go through
/// it; the caller awaits, and does not know where the key is.
///
/// An implementation is shared between requests, so it takes `&self`, and
/// serializes its own access to a device that allows one operation at a
/// time. A future dropped before it ends must leave the key usable.
pub trait SigningKey: fmt::Debug + Send + Sync {
    /// Signs `octets`, and answers the signature in the scheme's encoding.
    /// A scheme the key cannot sign is an error and never another scheme.
    fn sign<'a>(
        &'a self,
        scheme: SignatureScheme,
        octets: &'a [u8],
    ) -> SignatureFuture<'a>;
}

/// Work for a crypto thread.
pub type SigningWork = Box<dyn FnOnce() -> CryptoResult<Vec<u8>> + Send>;

/// Where a software key's CPU work runs: D22's crypto threads, which the
/// runtime owns and bounds (`threads.crypto`, `threads.cryptoQueueLimit`). A
/// full queue is an error of the future, and the caller's 503.
pub trait CryptoThreads: fmt::Debug + Send + Sync {
    fn run(&self, work: SigningWork) -> SignatureFuture<'static>;
}

/// Runs the work where the future is polled. Never on a request thread.
#[derive(Clone, Copy, Debug, Default)]
pub struct InPlace;

impl CryptoThreads for InPlace {
    #[tracing::instrument(level = "debug", skip_all)]
    fn run(&self, work: SigningWork) -> SignatureFuture<'static> {
        Box::pin(async move { work() })
    }
}

/// A signing key in this process.
#[derive(Clone)]
pub struct SoftwareKey {
    key: Arc<JwsKey>,
    threads: Arc<dyn CryptoThreads>,
}

impl fmt::Debug for SoftwareKey {
    /// The key is not shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKey").finish_non_exhaustive()
    }
}

impl SoftwareKey {
    /// A key as the key sets hold one: a private key, or an `AKP`'s raw
    /// bytes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(key: JwsKey, threads: Arc<dyn CryptoThreads>) -> SoftwareKey {
        SoftwareKey {
            key: Arc::new(key),
            threads,
        }
    }

    /// A key OpenSSL has loaded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(
        key: PKey<Private>,
        threads: Arc<dyn CryptoThreads>,
    ) -> SoftwareKey {
        SoftwareKey::new(JwsKey::of(Material::Private(key)), threads)
    }
}

impl SigningKey for SoftwareKey {
    #[tracing::instrument(level = "debug", skip_all)]
    fn sign<'a>(
        &'a self,
        scheme: SignatureScheme,
        octets: &'a [u8],
    ) -> SignatureFuture<'a> {
        let key = self.key.clone();
        // Copied, because the work outlives this borrow on another thread.
        let octets = octets.to_vec();
        self.threads
            .run(Box::new(move || sign_in_software(scheme, &key, &octets)))
    }
}

/// The same signers the synchronous doors use, so a signature made through
/// a [`SigningKey`] is the one they make.
fn sign_in_software(
    scheme: SignatureScheme,
    key: &JwsKey,
    octets: &[u8],
) -> CryptoResult<Vec<u8>> {
    match (scheme, &key.material) {
        (SignatureScheme::Xml(method), Material::Private(private)) => {
            xmldsig::sign_octets(&method.uri, private, octets)
        }
        // A post-quantum key held as raw bytes.
        (SignatureScheme::Xml(method), _) => {
            let alg = method.pq_alg.ok_or_else(|| {
                CryptoError::new("signing needs a private key")
            })?;
            sign_jose(alg, key, octets)
        }
        (SignatureScheme::Jose(alg), _) => sign_jose(alg.name, key, octets),
        (SignatureScheme::X509(alg), _) => {
            let signature = sign_jose(alg.name, key, octets)?;
            match alg.family {
                JwsFamily::Ec { .. } => {
                    p1363_to_der(&signature, signature.len() / 2).ok_or_else(
                        || CryptoError::new("no DER ECDSA signature"),
                    )
                }
                _ => Ok(signature),
            }
        }
    }
}

fn sign_jose(alg: &str, key: &JwsKey, octets: &[u8]) -> CryptoResult<Vec<u8>> {
    // An ML-DSA or SLH-DSA key OpenSSL has loaded: `sign_input()` takes the
    // raw bytes of one.
    if let Material::Private(private) = &key.material {
        let row = JwsAlg::by_name(alg);
        if let Some(
            JwsFamily::MlDsa { name, .. } | JwsFamily::SlhDsa { name },
        ) = row.map(|r| r.family)
        {
            return crate::pq::sign_message(private, name, octets, None);
        }
    }
    jws::sign_input(alg, key, octets)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a test

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread::{self, Thread, ThreadId};

    use openssl::hash::MessageDigest;
    use openssl::rsa::Rsa;
    use openssl::sign::Verifier;
    use serde_json::Map;

    use super::*;
    use crate::jws::SignOptions;
    use crate::xmldsig::{
        sign_enveloped, sign_enveloped_by, sign_query_string,
        sign_query_string_by, EnvelopedOptions, XmlPolicy,
    };

    struct Unpark(Thread);

    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    /// Runs a future on this thread, and holds it to `Send`.
    fn wait<T>(future: impl Future<Output = T> + Send) -> T {
        let mut future = Box::pin(future);
        let waker = Waker::from(Arc::new(Unpark(thread::current())));
        let mut context = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(out) => return out,
                Poll::Pending => thread::park(),
            }
        }
    }

    type Made = Option<CryptoResult<Vec<u8>>>;

    /// What a pool answers with, and who waits for it.
    #[derive(Default)]
    struct Slot(Mutex<(Made, Option<Waker>)>);

    struct Answer(Arc<Slot>);

    impl Future for Answer {
        type Output = CryptoResult<Vec<u8>>;

        fn poll(
            self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<Self::Output> {
            let mut slot = self.0 .0.lock().unwrap();
            match slot.0.take() {
                Some(out) => Poll::Ready(out),
                None => {
                    slot.1 = Some(context.waker().clone());
                    Poll::Pending
                }
            }
        }
    }

    /// One crypto thread behind a channel, as a pool is.
    #[derive(Debug)]
    struct OneThread {
        work: Mutex<mpsc::Sender<(SigningWork, Arc<Slot>)>>,
        ran_on: Arc<Mutex<Vec<ThreadId>>>,
        asked: AtomicUsize,
    }

    impl OneThread {
        fn start() -> OneThread {
            let (work, jobs) = mpsc::channel::<(SigningWork, Arc<Slot>)>();
            let ran_on = Arc::new(Mutex::new(Vec::new()));
            let seen = ran_on.clone();
            thread::spawn(move || {
                for (job, slot) in jobs {
                    seen.lock().unwrap().push(thread::current().id());
                    let out = job();
                    let mut slot = slot.0.lock().unwrap();
                    slot.0 = Some(out);
                    if let Some(waker) = slot.1.take() {
                        waker.wake();
                    }
                }
            });
            OneThread {
                work: Mutex::new(work),
                ran_on,
                asked: AtomicUsize::new(0),
            }
        }
    }

    impl CryptoThreads for OneThread {
        fn run(&self, work: SigningWork) -> SignatureFuture<'static> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            let slot = Arc::new(Slot::default());
            self.work
                .lock()
                .unwrap()
                .send((work, slot.clone()))
                .unwrap();
            Box::pin(Answer(slot))
        }
    }

    fn rsa() -> PKey<Private> {
        PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
    }

    const RSA_SHA256: &str =
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    /// RSA PKCS#1 v1.5 is deterministic, so each door and its twin make the
    /// same bytes; and the work was done on the crypto thread.
    #[test]
    fn every_door_signs_the_same_through_the_interface() {
        let pkey = rsa();
        let threads = Arc::new(OneThread::start());
        let key = SoftwareKey::of(pkey.clone(), threads.clone());
        let xml = "<a ID='x'><b/></a>";
        let options = EnvelopedOptions {
            omit_key_info: true,
            ..EnvelopedOptions::default()
        };
        assert_eq!(
            wait(sign_enveloped_by(xml, &key, &options)).unwrap(),
            sign_enveloped(xml, &pkey, &options).unwrap()
        );
        let policy = XmlPolicy::default();
        assert_eq!(
            wait(sign_query_string_by("a=b", &key, Some(RSA_SHA256), &policy))
                .unwrap(),
            sign_query_string("a=b", &pkey, Some(RSA_SHA256), &policy).unwrap()
        );
        let signing = SignOptions {
            now: Some(1),
            ..SignOptions::default()
        };
        let claims = Map::new();
        assert_eq!(
            wait(jws::sign_jws_by(&claims, &key, &signing)).unwrap(),
            jws::sign_jws(
                &claims,
                &JwsKey::of(Material::Private(pkey)),
                &signing
            )
            .unwrap()
        );
        assert_eq!(threads.asked.load(Ordering::Relaxed), 3);
        let ran_on = threads.ran_on.lock().unwrap();
        assert!(ran_on.iter().all(|id| *id != thread::current().id()));
        assert_eq!(ran_on.len(), 3);
    }

    /// Requests share one key.
    #[test]
    fn one_key_signs_for_many_at_once() {
        let pkey = rsa();
        let key: Arc<dyn SigningKey> =
            Arc::new(SoftwareKey::of(pkey, Arc::new(OneThread::start())));
        let scheme = SignatureScheme::jose("RS256").unwrap();
        thread::scope(|scope| {
            for n in 0..8u8 {
                let key = key.clone();
                scope.spawn(move || {
                    let first = wait(key.sign(scheme, &[n])).unwrap();
                    assert_eq!(first, wait(key.sign(scheme, &[n])).unwrap());
                    assert_ne!(first, wait(key.sign(scheme, &[9])).unwrap());
                });
            }
        });
    }

    /// `r || s` in a JWS, DER in a certificate.
    #[test]
    fn the_scheme_decides_the_encoding() {
        let group = openssl::ec::EcGroup::from_curve_name(
            openssl::nid::Nid::X9_62_PRIME256V1,
        )
        .unwrap();
        let ec = openssl::ec::EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let key = SoftwareKey::of(pkey.clone(), Arc::new(InPlace));
        let jose = SignatureScheme::jose("ES256").unwrap();
        assert_eq!(wait(key.sign(jose, b"x")).unwrap().len(), 64);
        let x509 = SignatureScheme::x509("ES256").unwrap();
        let der = wait(key.sign(x509, b"x")).unwrap();
        let mut verifier =
            Verifier::new(MessageDigest::sha256(), &pkey).unwrap();
        assert!(verifier.verify_oneshot(&der, b"x").unwrap());
        // Never another scheme than the one asked for.
        for other in ["RS256", "PS256", "ES384", "EdDSA", "ML-DSA-65"] {
            let scheme = SignatureScheme::jose(other).unwrap();
            assert!(wait(key.sign(scheme, b"x")).is_err(), "{other}");
        }
        let rsa = SoftwareKey::of(rsa(), Arc::new(InPlace));
        for other in ["ES256", "EdDSA", "ML-DSA-65"] {
            let scheme = SignatureScheme::jose(other).unwrap();
            assert!(wait(rsa.sign(scheme, b"x")).is_err(), "{other}");
        }
        assert!(SignatureScheme::jose("HS256").is_err());
    }

    /// An ML-DSA key as OpenSSL loads it, and as a key set holds it.
    #[test]
    fn a_post_quantum_key_signs_in_either_form() {
        let pkey = crate::pq::generate("ML-DSA-65").unwrap();
        let public = crate::pq::public_from_raw(
            "ML-DSA-65",
            &pkey.raw_public_key().unwrap(),
        )
        .unwrap();
        let held = jws::generate_key("ML-DSA-65").unwrap();
        let Material::Akp { public: raw, .. } = &held.material else {
            unreachable!("an ML-DSA key is an AKP");
        };
        let held_public = crate::pq::public_from_raw("ML-DSA-65", raw).unwrap();
        for (key, public) in [
            (SoftwareKey::of(pkey, Arc::new(InPlace)), public),
            (SoftwareKey::new(held, Arc::new(InPlace)), held_public),
        ] {
            let method = xmldsig::signature_methods()
                .iter()
                .find(|m| m.pq_alg == Some("ML-DSA-65"))
                .unwrap();
            for scheme in [
                SignatureScheme::jose("ML-DSA-65").unwrap(),
                SignatureScheme::xml(&method.uri).unwrap(),
            ] {
                let made = wait(key.sign(scheme, b"x")).unwrap();
                assert!(crate::pq::verify_message(
                    &public,
                    "ML-DSA-65",
                    b"x",
                    &made,
                    None
                )
                .unwrap());
            }
        }
    }

    /// `hsmXmlAlg()`.
    #[test]
    fn a_token_is_asked_in_jose_names() {
        let ask =
            |uri: &str| SignatureScheme::xml(uri).unwrap().token_algorithm();
        assert_eq!(ask(RSA_SHA256), Ok("RS256"));
        assert_eq!(
            ask("http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1"),
            Ok("PS384")
        );
        assert_eq!(
            ask("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"),
            Ok("ES512")
        );
        let refused =
            ask("http://www.w3.org/2000/09/xmldsig#rsa-sha1").unwrap_err();
        assert_eq!(refused.code(), Some(codes::STS_KEYS_0206));
    }
}
