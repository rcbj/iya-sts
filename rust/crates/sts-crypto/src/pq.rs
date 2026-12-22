// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! **THE ONLY `unsafe` CODE IN THE WORKSPACE** (rust/DESIGN.md section 6):
//! the post-quantum operations OpenSSL 3.5 has and the `openssl` crate does
//! not yet bind, called through `openssl-sys`. The Node service makes the
//! same calls on the same library (`common/pq_native.js`, #363).
//!
//! * key generation and raw key import BY NAME (`EVP_PKEY_CTX_new_from_name`,
//!   `EVP_PKEY_new_raw_*_key_ex`) — the crate's `KeyType` has no SLH-DSA;
//! * message signing with a CONTEXT STRING (`EVP_PKEY_sign_message_init` with
//!   `context-string`), which a composite's ML-DSA half needs;
//! * ML-KEM encapsulation and decapsulation (`EVP_PKEY_encapsulate`).
//!
//! Every function here is small, owns what it allocates through a guard that
//! frees it on every path, checks every return code, and hands back a safe
//! `openssl` type or plain bytes. Nothing else in the crate is `unsafe`.

#![allow(unsafe_code)]

use std::ffi::CString;
use std::ptr;

use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, PKeyRef, Private, Public};
use openssl_sys as ffi;

use crate::error::{CryptoError, CryptoResult};

/// An `EVP_PKEY_CTX` freed when dropped.
struct Ctx(*mut ffi::EVP_PKEY_CTX);

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: the pointer came from an EVP_PKEY_CTX constructor, was
        // checked non-null, and is freed exactly once.
        unsafe { ffi::EVP_PKEY_CTX_free(self.0) }
    }
}

/// An `EVP_SIGNATURE` freed when dropped.
struct Signature(*mut ffi::EVP_SIGNATURE);

impl Drop for Signature {
    fn drop(&mut self) {
        // SAFETY: as for `Ctx`.
        unsafe { ffi::EVP_SIGNATURE_free(self.0) }
    }
}

fn name(algorithm: &str) -> CryptoResult<CString> {
    CString::new(algorithm)
        .map_err(|_| CryptoError::new("an algorithm name holds a NUL byte"))
}

fn check(code: i32) -> CryptoResult<()> {
    if code > 0 {
        Ok(())
    } else {
        Err(ErrorStack::get().into())
    }
}

fn context_for(pkey: *mut ffi::EVP_PKEY) -> CryptoResult<Ctx> {
    // SAFETY: `pkey` is a live EVP_PKEY borrowed from a PKeyRef for the
    // duration of the caller; the context takes its own reference.
    let ctx = unsafe { ffi::EVP_PKEY_CTX_new(pkey, ptr::null_mut()) };
    if ctx.is_null() {
        return Err(ErrorStack::get().into());
    }
    Ok(Ctx(ctx))
}

/// A fresh key pair of the named algorithm (`ML-DSA-65`,
/// `SLH-DSA-SHAKE-128s`, `ML-KEM-768` …).
pub fn generate(algorithm: &str) -> CryptoResult<PKey<Private>> {
    let alg = name(algorithm)?;
    // SAFETY: a NUL-terminated name and null library context and properties
    // (the defaults); the result is checked before use.
    let ctx = unsafe {
        ffi::EVP_PKEY_CTX_new_from_name(
            ptr::null_mut(),
            alg.as_ptr(),
            ptr::null(),
        )
    };
    if ctx.is_null() {
        return Err(CryptoError::new(format!(
            "OpenSSL has no key type \"{}\"",
            algorithm
        )));
    }
    let ctx = Ctx(ctx);
    // SAFETY: `ctx` is live; the out pointer starts null and is owned by
    // the returned PKey once set.
    unsafe {
        check(ffi::EVP_PKEY_keygen_init(ctx.0))?;
        let mut key: *mut ffi::EVP_PKEY = ptr::null_mut();
        check(ffi::EVP_PKEY_generate(ctx.0, &mut key))?;
        if key.is_null() {
            return Err(ErrorStack::get().into());
        }
        Ok(PKey::from_ptr(key))
    }
}

/// A private key of the named algorithm from its raw encoding (SLH-DSA's
/// whole secret key; ML-DSA's expanded one).
pub fn private_from_raw(
    algorithm: &str,
    raw: &[u8],
) -> CryptoResult<PKey<Private>> {
    let alg = name(algorithm)?;
    // SAFETY: the buffer is read for `raw.len()` bytes and copied.
    let key = unsafe {
        ffi::EVP_PKEY_new_raw_private_key_ex(
            ptr::null_mut(),
            alg.as_ptr(),
            ptr::null(),
            raw.as_ptr(),
            raw.len(),
        )
    };
    if key.is_null() {
        return Err(CryptoError::new(format!(
            "a {} private key of {} bytes could not be read",
            algorithm,
            raw.len()
        )));
    }
    // SAFETY: a new, owned, non-null EVP_PKEY.
    Ok(unsafe { PKey::from_ptr(key) })
}

/// A public key of the named algorithm from its raw encoding.
pub fn public_from_raw(
    algorithm: &str,
    raw: &[u8],
) -> CryptoResult<PKey<Public>> {
    let alg = name(algorithm)?;
    // SAFETY: as for `private_from_raw`.
    let key = unsafe {
        ffi::EVP_PKEY_new_raw_public_key_ex(
            ptr::null_mut(),
            alg.as_ptr(),
            ptr::null(),
            raw.as_ptr(),
            raw.len(),
        )
    };
    if key.is_null() {
        return Err(CryptoError::new(format!(
            "a {} public key of {} bytes could not be read",
            algorithm,
            raw.len()
        )));
    }
    // SAFETY: a new, owned, non-null EVP_PKEY.
    Ok(unsafe { PKey::from_ptr(key) })
}

/// The parameters for one message operation: the context string, if any.
/// The returned array borrows `context`, which must outlive its use.
fn context_params(context: Option<&[u8]>) -> [ffi::OSSL_PARAM; 2] {
    let key = c"context-string";
    // SAFETY: constructing OSSL_PARAMs only records pointers; OpenSSL
    // reads the context through them during the call they are passed to,
    // while the caller's borrow is still alive.
    unsafe {
        match context {
            Some(bytes) => [
                ffi::OSSL_PARAM_construct_octet_string(
                    key.as_ptr(),
                    bytes.as_ptr() as *mut std::ffi::c_void,
                    bytes.len(),
                ),
                ffi::OSSL_PARAM_construct_end(),
            ],
            None => [
                ffi::OSSL_PARAM_construct_end(),
                ffi::OSSL_PARAM_construct_end(),
            ],
        }
    }
}

fn fetch_signature(algorithm: &str) -> CryptoResult<Signature> {
    let alg = name(algorithm)?;
    // SAFETY: a NUL-terminated name; the result is checked.
    let sig = unsafe {
        ffi::EVP_SIGNATURE_fetch(ptr::null_mut(), alg.as_ptr(), ptr::null())
    };
    if sig.is_null() {
        return Err(CryptoError::new(format!(
            "OpenSSL has no signature algorithm \"{}\"",
            algorithm
        )));
    }
    Ok(Signature(sig))
}

/// A signature over a MESSAGE (pure, never pre-hashed), with an optional
/// context string — ML-DSA (hedged, OpenSSL's default) and SLH-DSA.
pub fn sign_message(
    key: &PKeyRef<Private>,
    algorithm: &str,
    message: &[u8],
    context: Option<&[u8]>,
) -> CryptoResult<Vec<u8>> {
    let signature = fetch_signature(algorithm)?;
    let ctx = context_for(key.as_ptr())?;
    let params = context_params(context);
    // SAFETY: every pointer is live for the calls: the context and the
    // signature by their guards, the params and the context string by the
    // caller's borrows; `out` is sized by the first EVP_PKEY_sign call and
    // truncated to what the second wrote.
    unsafe {
        check(ffi::EVP_PKEY_sign_message_init(
            ctx.0,
            signature.0,
            params.as_ptr(),
        ))?;
        let mut length: usize = 0;
        check(ffi::EVP_PKEY_sign(
            ctx.0,
            ptr::null_mut(),
            &mut length,
            message.as_ptr(),
            message.len(),
        ))?;
        let mut out = vec![0u8; length];
        check(ffi::EVP_PKEY_sign(
            ctx.0,
            out.as_mut_ptr(),
            &mut length,
            message.as_ptr(),
            message.len(),
        ))?;
        out.truncate(length);
        Ok(out)
    }
}

/// Whether a signature over a message verifies. A malformed signature is
/// `false`, never an error: the caller refuses either way.
pub fn verify_message(
    key: &PKeyRef<Public>,
    algorithm: &str,
    message: &[u8],
    signature_bytes: &[u8],
    context: Option<&[u8]>,
) -> CryptoResult<bool> {
    let signature = fetch_signature(algorithm)?;
    let ctx = context_for(key.as_ptr())?;
    let params = context_params(context);
    // SAFETY: as for `sign_message`; the inputs are only read.
    let answer = unsafe {
        check(ffi::EVP_PKEY_verify_message_init(
            ctx.0,
            signature.0,
            params.as_ptr(),
        ))?;
        ffi::EVP_PKEY_verify(
            ctx.0,
            signature_bytes.as_ptr(),
            signature_bytes.len(),
            message.as_ptr(),
            message.len(),
        )
    };
    // A refused verification leaves an error on the thread's queue; it is
    // the answer, not a fault, so it is cleared rather than reported.
    let _cleared = ErrorStack::get();
    Ok(answer == 1)
}

/// Whether a key is of the named algorithm (`ML-DSA-44`,
/// `SLH-DSA-SHA2-128s`, ...). The `openssl` crate's `Id` has no value for a
/// post-quantum key, so its type can be asked only by name.
pub fn is_a<T>(key: &PKeyRef<T>, algorithm: &str) -> bool {
    let Ok(wanted) = name(algorithm) else {
        return false;
    };
    // SAFETY: the key is borrowed for the call and the name outlives it;
    // EVP_PKEY_is_a only reads both.
    unsafe { ffi::EVP_PKEY_is_a(key.as_ptr(), wanted.as_ptr()) == 1 }
}

/// ML-KEM encapsulation to a public key: `(ciphertext, shared secret)`.
pub fn encapsulate(key: &PKeyRef<Public>) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
    let ctx = context_for(key.as_ptr())?;
    // SAFETY: as for `sign_message`; both buffers are sized by the first
    // call and truncated to what the second wrote.
    unsafe {
        check(ffi::EVP_PKEY_encapsulate_init(ctx.0, ptr::null()))?;
        let (mut wrapped_len, mut secret_len) = (0usize, 0usize);
        check(ffi::EVP_PKEY_encapsulate(
            ctx.0,
            ptr::null_mut(),
            &mut wrapped_len,
            ptr::null_mut(),
            &mut secret_len,
        ))?;
        let mut wrapped = vec![0u8; wrapped_len];
        let mut secret = vec![0u8; secret_len];
        check(ffi::EVP_PKEY_encapsulate(
            ctx.0,
            wrapped.as_mut_ptr(),
            &mut wrapped_len,
            secret.as_mut_ptr(),
            &mut secret_len,
        ))?;
        wrapped.truncate(wrapped_len);
        secret.truncate(secret_len);
        Ok((wrapped, secret))
    }
}

/// ML-KEM decapsulation: the shared secret. ML-KEM's implicit rejection
/// means a wrong ciphertext yields a pseudo-random secret, not an error.
pub fn decapsulate(
    key: &PKeyRef<Private>,
    ciphertext: &[u8],
) -> CryptoResult<Vec<u8>> {
    let ctx = context_for(key.as_ptr())?;
    // SAFETY: as for `encapsulate`.
    unsafe {
        check(ffi::EVP_PKEY_decapsulate_init(ctx.0, ptr::null()))?;
        let mut secret_len = 0usize;
        check(ffi::EVP_PKEY_decapsulate(
            ctx.0,
            ptr::null_mut(),
            &mut secret_len,
            ciphertext.as_ptr(),
            ciphertext.len(),
        ))?;
        let mut secret = vec![0u8; secret_len];
        check(ffi::EVP_PKEY_decapsulate(
            ctx.0,
            secret.as_mut_ptr(),
            &mut secret_len,
            ciphertext.as_ptr(),
            ciphertext.len(),
        ))?;
        secret.truncate(secret_len);
        Ok(secret)
    }
}

// ---------------------------------------------------------------------------
// THE ONE TLS CONTEXT KNOB THE `openssl` CRATE DOES NOT BIND (#444 phase 3,
// the `tls` slice): `SSL_CTX_set_timeout`. node's `sessionTimeout` option is
// that call (`tls/tls_server.js`'s `protocolOptions()`, `tls.sessionTimeoutS`,
// 300 s), and it is what a TLS 1.3 NewSessionTicket carries as its
// `ticket_lifetime` — so a listener left at OpenSSL's own 7200 s would tell
// every client a different lifetime than the Node service does. openssl-sys
// declares no binding for it, so it is declared here; the symbol is
// libssl's, which openssl-sys already links.
// ---------------------------------------------------------------------------

extern "C" {
    fn SSL_CTX_set_timeout(
        ctx: *mut ffi::SSL_CTX,
        t: std::os::raw::c_long,
    ) -> std::os::raw::c_long;
}

/// `X509_V_ERR_APPLICATION_VERIFICATION`: the verdict an application gives a
/// chain OpenSSL verified, which OpenSSL never gives one itself. Here
/// because naming a verdict by number is `unsafe` in rust-openssl.
#[tracing::instrument(level = "debug")]
pub fn application_verdict() -> openssl::x509::X509VerifyResult {
    // SAFETY: from_raw() only stores the number.
    unsafe {
        openssl::x509::X509VerifyResult::from_raw(
            openssl_sys::X509_V_ERR_APPLICATION_VERIFICATION,
        )
    }
}

/// Sets how long a session made by a context may be resumed, in seconds
/// (`SSL_CTX_set_timeout`), as node's `sessionTimeout` does.
#[tracing::instrument(level = "debug", skip(builder))]
pub fn set_session_timeout(
    builder: &mut openssl::ssl::SslContextBuilder,
    seconds: u32,
) {
    // SAFETY: the builder owns a live SSL_CTX for the duration of the call;
    // SSL_CTX_set_timeout only stores the value and returns the old one.
    let _previous: std::os::raw::c_long = unsafe {
        SSL_CTX_set_timeout(
            builder.as_ptr(),
            std::os::raw::c_long::from(seconds),
        )
    };
}

/// THE SESSION ID CONTEXT OF ONE CONNECTION (`SSL_set_session_id_context`,
/// unbound by the `openssl` crate). The listener scopes it to the server
/// name a ClientHello offers, so a TLS 1.2 session is resumed only under the
/// name it was made under (RFC 6066 section 3) — what node's session cache
/// does by hand (`tls_server.js`'s `attachSessionCache()`, #429, #507).
#[tracing::instrument(level = "debug", skip_all)]
pub fn set_connection_session_id_context(
    ssl: &mut openssl::ssl::SslRef,
    sid_ctx: &[u8],
) -> CryptoResult<()> {
    extern "C" {
        fn SSL_set_session_id_context(
            ssl: *mut ffi::SSL,
            sid_ctx: *const std::os::raw::c_uchar,
            sid_ctx_len: std::os::raw::c_uint,
        ) -> std::os::raw::c_int;
    }
    let len = std::os::raw::c_uint::try_from(sid_ctx.len())
        .map_err(|_| CryptoError::new("a session id context is too long"))?;
    // SAFETY: the SslRef is a live SSL for the duration of the call, and
    // OpenSSL copies at most 32 bytes from the slice, failing beyond that.
    check(unsafe {
        SSL_set_session_id_context(ssl.as_ptr(), sid_ctx.as_ptr(), len)
    })
}

/// A distinguished name as node prints `X509Certificate.issuer`: one RDN to
/// a line, RFC 2253 and control-character escaping, UTF-8, short field
/// names (`X509_NAME_print_ex`, unbound by the `openssl` crate).
#[tracing::instrument(level = "debug", skip_all)]
pub fn name_lines(name: &openssl::x509::X509NameRef) -> CryptoResult<String> {
    use std::os::raw::{c_int, c_ulong};
    extern "C" {
        fn X509_NAME_print_ex(
            out: *mut ffi::BIO,
            name: *const ffi::X509_NAME,
            indent: c_int,
            flags: c_ulong,
        ) -> c_int;
    }
    // ASN1_STRFLGS_ESC_2253 | ESC_CTRL | UTF8_CONVERT, and
    // XN_FLAG_SEP_MULTILINE; XN_FLAG_FN_SN is zero.
    const FLAGS: c_ulong = 0x01 | 0x02 | 0x10 | (4 << 16);
    // SAFETY: the name is borrowed for the call. The memory BIO is made
    // here, checked, freed once on the only path out after that, and the
    // slice over its buffer is copied before it is freed.
    unsafe {
        let bio = ffi::BIO_new(ffi::BIO_s_mem());
        if bio.is_null() {
            return Err(openssl::error::ErrorStack::get().into());
        }
        let written = X509_NAME_print_ex(bio, name.as_ptr(), 0, FLAGS);
        let mut data: *mut std::os::raw::c_char = ptr::null_mut();
        let len = ffi::BIO_get_mem_data(bio, &mut data);
        let text = if written < 0 {
            None
        } else if data.is_null() || len <= 0 {
            Some(Vec::new())
        } else {
            Some(
                std::slice::from_raw_parts(data.cast::<u8>(), len as usize)
                    .to_vec(),
            )
        };
        ffi::BIO_free_all(bio);
        match text {
            Some(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
            None => Err(openssl::error::ErrorStack::get().into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #3082: a verdict given in the verify callback is the session's, so a
    /// resumption, which hands over the leaf alone, still answers it.
    #[test]
    fn an_application_verdict_is_resumed_with_the_session() {
        use openssl::ssl::{
            SslConnector, SslContext, SslMethod, SslSessionCacheMode,
            SslStream, SslVerifyMode,
        };
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};

        let group = openssl::ec::EcGroup::from_curve_name(
            openssl::nid::Nid::X9_62_PRIME256V1,
        )
        .unwrap();
        let key =
            PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap())
                .unwrap();
        let mut b = openssl::x509::X509::builder().unwrap();
        b.set_pubkey(&key).unwrap();
        let day = |n| openssl::asn1::Asn1Time::days_from_now(n).unwrap();
        b.set_not_before(&day(0)).unwrap();
        b.set_not_after(&day(1)).unwrap();
        b.sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        let cert = b.build();

        let mut b = SslContext::builder(SslMethod::tls_server()).unwrap();
        b.set_certificate(&cert).unwrap();
        b.set_private_key(&key).unwrap();
        b.set_session_id_context(b"t").unwrap();
        b.set_verify_callback(SslVerifyMode::PEER, |_, ctx| {
            ctx.set_error(application_verdict());
            true
        });
        let server = b.build();
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = socket.local_addr().unwrap();
        let serving = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..2 {
                let ssl = openssl::ssl::Ssl::new(&server).unwrap();
                let mut tls =
                    SslStream::new(ssl, socket.accept().unwrap().0).unwrap();
                tls.accept().unwrap();
                seen.push((
                    tls.ssl().session_reused(),
                    tls.ssl().verify_result(),
                ));
                tls.write_all(b"x").unwrap();
            }
            seen
        });

        let mut c = SslConnector::builder(SslMethod::tls_client()).unwrap();
        c.set_verify(SslVerifyMode::NONE);
        c.set_certificate(&cert).unwrap();
        c.set_private_key(&key).unwrap();
        c.set_session_cache_mode(SslSessionCacheMode::CLIENT);
        let kept = Arc::new(Mutex::new(None));
        let keep = kept.clone();
        c.set_new_session_callback(move |_, session| {
            *keep.lock().unwrap() = Some(session);
        });
        let client = c.build();
        for _ in 0..2 {
            let mut ssl =
                client.configure().unwrap().into_ssl("localhost").unwrap();
            if let Some(session) = kept.lock().unwrap().take() {
                // SAFETY: the session is this same context's.
                unsafe { ssl.set_session(&session) }.unwrap();
            }
            let tcp = std::net::TcpStream::connect(at).unwrap();
            let mut tls = SslStream::new(ssl, tcp).unwrap();
            tls.connect().unwrap();
            tls.read_exact(&mut [0]).unwrap();
            // OpenSSL does not resume a session whose connection was
            // dropped without a close_notify.
            tls.shutdown().unwrap();
        }
        assert_eq!(
            serving.join().unwrap(),
            [
                (false, application_verdict()),
                (true, application_verdict())
            ]
        );
    }

    fn public_of(key: &PKey<Private>, alg: &str) -> PKey<Public> {
        let raw = key.raw_public_key().unwrap();
        public_from_raw(alg, &raw).unwrap()
    }

    #[test]
    fn ml_dsa_with_and_without_a_context() {
        let key = generate("ML-DSA-65").unwrap();
        let public = public_of(&key, "ML-DSA-65");
        let sig =
            sign_message(&key, "ML-DSA-65", b"m", Some(b"label")).unwrap();
        assert_eq!(sig.len(), 3309);
        assert!(verify_message(
            &public,
            "ML-DSA-65",
            b"m",
            &sig,
            Some(b"label")
        )
        .unwrap());
        assert!(
            !verify_message(&public, "ML-DSA-65", b"m", &sig, None).unwrap()
        );
        assert!(!verify_message(
            &public,
            "ML-DSA-65",
            b"x",
            &sig,
            Some(b"label")
        )
        .unwrap());
    }

    #[test]
    fn slh_dsa_from_raw() {
        let key = generate("SLH-DSA-SHA2-128s").unwrap();
        let raw = key.raw_private_key().unwrap();
        let again = private_from_raw("SLH-DSA-SHA2-128s", &raw).unwrap();
        let sig =
            sign_message(&again, "SLH-DSA-SHA2-128s", b"m", None).unwrap();
        let public = public_of(&key, "SLH-DSA-SHA2-128s");
        assert!(
            verify_message(&public, "SLH-DSA-SHA2-128s", b"m", &sig, None)
                .unwrap()
        );
    }

    #[test]
    fn ml_kem_round_trip() {
        let key = generate("ML-KEM-768").unwrap();
        let public = public_of(&key, "ML-KEM-768");
        let (ct, ss) = encapsulate(&public).unwrap();
        assert_eq!(ct.len(), 1088);
        assert_eq!(decapsulate(&key, &ct).unwrap(), ss);
    }

    #[test]
    fn an_unknown_name_is_an_error() {
        assert!(generate("NOT-AN-ALGORITHM").is_err());
    }
}
