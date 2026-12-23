// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `scim/scim_auth.ts`: the turnstile in front of `/scim/v2` (RFC 7644
//! section 2), and HOBA's key registration (RFC 7486 section 7).
//!
//! **WHAT WAS SENT AND WHO IT PROVED ARE TWO TYPES.** A [`Presented`] is
//! whatever arrived. A [`Caller`] is somebody whose credential was verified,
//! spent where it may be used once, held to its scopes and let through by
//! the access policy. Only [`Turnstile::admit`] and [`Turnstile::discover`]
//! make one, nothing else can, and every operation asks for one:
//!
//! ```compile_fail
//! let caller = sts_scim::auth::Caller {
//!     principal: "alice".to_string(),
//!     is_client: false,
//! };
//! ```
//!
//! ```compile_fail
//! fn answer(sent: &sts_scim::auth::Presented<'_>) {
//!     let _who: &str = sent.principal();
//! }
//! ```
//!
//! **NO SETTING TURNS IT OFF.** The settings say which schemes are offered;
//! with every one of them off, nobody gets in. The discovery documents are
//! readable without a credential unless `scim.authDiscovery` says
//! otherwise, because that is where a client learns which one to send;
//! [`Turnstile::discover`] then answers `None`, and nothing that takes a
//! [`Caller`] can be asked with that.
//!
//! **CPU WORK (D22)**: [`Turnstile::admit`] and [`Turnstile::discover`]
//! verify a password (scrypt) or a signature, and
//! [`Turnstile::register_hoba_key`] reads a key. The runtime runs them off
//! its event loop.

use std::fmt;
use std::sync::{Arc, LazyLock};

use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_crypto::jws_alg::Hash;
use sts_crypto::raw_sig::{
    public_key_from_spki, verify_raw_signature, RawFamily, RawHash, RawScheme,
    Salt,
};
use sts_crypto::secrets::{constant_time_equals, credential_digest};
use sts_directory::{Attributes, Entry};

use crate::challenges::{Bounds, Kind, Ledger, Spent};
use crate::error::ScimError;
use crate::js;
use crate::schemes::{AuthSettings, Scheme, ALL};
use crate::store::{
    as_one, Create, Directory, NewPerson, NotHeld, WriteRefused, Writing,
};

/// The password no sign-in is accepted with, in any mode.
pub const REFUSED_PASSWORD: &str = "invalid";
/// Where a person's HOBA keys are: `<kid> <base64 of the DER>`.
pub const HOBA_ATTRIBUTE: &str = "hobaPublicKey";
/// RFC 7486's algorithm 0, RSA with SHA-256: the only one taken.
pub const HOBA_ALG_RSA_SHA256: &str = "0";

// How often a registration is written again when the entry changed under it.
const ATTEMPTS: usize = 64;

/// What an operation needs of its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Read,
    Write,
}

/// What arrived: evidence of nothing yet.
#[derive(Clone, Copy)]
pub struct Presented<'a> {
    pub method: &'a str,
    /// The request-target as it was sent, in the realm's own terms.
    pub target: &'a str,
    /// This service's address in the request's realm.
    pub base: &'a str,
    /// The Authorization header.
    pub authorization: Option<&'a str>,
    /// The Cookie header.
    pub cookie: Option<&'a str>,
    /// The DPoP header.
    pub dpop: Option<&'a str>,
    /// Where the request came from, for the limit on guesses.
    pub address: Option<&'a str>,
    pub connection: &'a dyn Connection,
}

// Never what was sent: every one of these headers is a credential.
impl fmt::Debug for Presented<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presented")
            .field("method", &self.method)
            .field("target", &self.target)
            .field("scheme", &scheme_of(self))
            .finish_non_exhaustive()
    }
}

/// The connection a request arrived over.
pub trait Connection: Send + Sync {
    /// The client certificate on it, as `common/tls_client_certificates`
    /// and the revocation check answer about it.
    fn certificate(&self) -> Certificate;
    /// The same certificate as it was presented, DER, whether or not an
    /// anchor verified it: an access token is bound to a certificate and not
    /// to who issued it (RFC 8705 section 3).
    fn presented_certificate(&self) -> Option<&[u8]>;
}

/// What a client certificate came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Certificate {
    /// No TLS, no certificate, or one no anchor verified.
    None,
    /// It is revoked, or could not be shown not to be.
    Revoked(Option<ErrorCode>, String),
    /// From an outside authority, and no entry stores it.
    NotStored(String),
    /// From an outside authority, and several entries store it.
    StoredTwice(String),
    /// Refused for another reason.
    Refused(String),
    /// The gate could not answer.
    Unknown,
    /// Verified, and issued by this realm to an application. `subject` is
    /// the certificate's own, in RFC 4514 form: one without a subject is
    /// nobody's credential, whatever the gate found.
    Application {
        name: String,
        subject: String,
        fingerprint: Option<String>,
    },
    /// Verified, from an outside authority, and stored on one entry.
    Stored {
        person: String,
        dn: String,
        subject: String,
        fingerprint: Option<String>,
    },
    /// Verified, and named by its subject in RFC 4514 form.
    Subject {
        dn: String,
        fingerprint: Option<String>,
    },
}

/// An access token, after `dpop.presentedAccessToken()`.
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    /// Not one this service signed. What it says is not here to be read.
    Unverified,
    /// Signed by this service, in time, for these endpoints, and shown with
    /// a fresh proof of its key where it is bound to one.
    Verified {
        dpop: bool,
        claims: Value,
        /// The thumbprint of the key it is bound to.
        jkt: Option<String>,
    },
}

/// A refusal with an answer of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenRefused {
    pub status: Option<u16>,
    pub code: Option<ErrorCode>,
    pub detail: Option<String>,
    pub headers: Vec<(String, String)>,
}

/// The authorization server, as these endpoints ask it.
pub trait Tokens: Send + Sync {
    /// Verifies the token presented. A DPoP proof is spent by this, in one
    /// check and record.
    fn present(&self, sent: &Presented<'_>) -> Result<Token, TokenRefused>;
    fn is_revoked(&self, jti: &str) -> bool;
    /// The person a subject is of.
    fn name_of(&self, subject: &str) -> Option<String>;
}

/// What a password came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Password {
    /// It passes, by the mode's rule.
    Accepted,
    /// It is one of the person's app passwords, of this name.
    App(String),
    /// It is [`REFUSED_PASSWORD`].
    Reserved(Option<ErrorCode>),
    Refused(Option<ErrorCode>),
}

/// `common/credentials.js`, behind the limit on guesses.
pub trait Passwords: Send + Sync {
    /// Whether too many guesses have failed from here or for this name.
    fn is_blocked(&self, sent: &Presented<'_>, name: &str) -> bool;
    /// Verifies a password: CPU work (scrypt), D22.
    fn verify(&self, name: &str, password: &str) -> Password;
    fn failed(&self, sent: &Presented<'_>, name: &str);
    fn succeeded(&self, sent: &Presented<'_>, name: &str);
    /// `scim.digestPassword`, which every user of HTTP Digest shares.
    fn shared_digest_password(&self) -> String;
}

/// A sign-on session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub user_name: String,
    pub acr: String,
    /// Whether anybody authenticated in it.
    pub authenticated: bool,
}

/// `authn/`.
pub trait Sessions: Send + Sync {
    /// The live session a request's cookie names.
    fn of(&self, sent: &Presented<'_>) -> Option<Session>;
    /// Records that a credential was accepted. The session is a record and
    /// nothing a client can show. `key` is what makes one per caller.
    fn record(&self, caller: &Caller, key: &str) -> Result<Session, String>;
}

/// What the access policy is asked.
#[derive(Debug)]
pub struct Ask<'a> {
    pub need: Option<Need>,
    pub caller: &'a Caller,
    /// The name the session recorded for it, or its own.
    pub name: &'a str,
    /// One of these is needed, where they are named.
    pub roles: Option<&'static [&'static str]>,
    /// The console groups the caller is in, where the roles are asked for.
    pub groups: Option<Vec<String>>,
    pub session: Option<&'a str>,
    pub method: &'a str,
    pub target: &'a str,
}

/// The policies of `common/scope_policy` and `common/access_gate`.
pub trait Access: Send + Sync {
    /// Whether an application declares a scope now.
    fn declares(&self, application: &str, scope: &str) -> bool;
    /// The names of the console groups a person is in.
    fn console_groups(&self, name: &str) -> Vec<String>;
    /// The access policy's decision; the refusal's code and reason.
    fn check(&self, ask: &Ask<'_>) -> Result<(), (Option<ErrorCode>, String)>;
}

/// The digests RFC 7616 is computed with: lower-case hex, by the name in
/// [`crate::schemes::DIGEST_ALGORITHMS`]; `None` where there is none.
pub trait DigestHashes: Send + Sync {
    fn hex(&self, hash: &str, text: &str) -> Option<String>;
}

/// The clock and the randomness.
pub trait Host: Send + Sync {
    fn now_ms(&self) -> i64;
    fn random(&self, bytes: usize) -> Vec<u8>;
}

/// What is written down.
pub trait Records: Send + Sync {
    /// A credential was accepted, by a scheme that is counted here.
    fn signed_in(&self, caller: &Caller) -> Result<(), String>;
    /// A verified certificate was not taken as a credential.
    fn not_taken(&self, code: ErrorCode, target: &str, why: &str);
    /// A HOBA key was registered: the audit row and the account signal.
    fn key_registered(&self, key: &Registered);
}

/// What the turnstile rests on, for one realm.
#[derive(Clone)]
pub struct AuthDeps {
    pub tokens: Arc<dyn Tokens>,
    pub passwords: Arc<dyn Passwords>,
    pub sessions: Arc<dyn Sessions>,
    pub access: Arc<dyn Access>,
    pub ledger: Arc<dyn Ledger>,
    pub hashes: Arc<dyn DigestHashes>,
    pub host: Arc<dyn Host>,
    pub records: Arc<dyn Records>,
    pub directory: Arc<dyn Directory>,
}

/// Somebody whose credential was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    principal: String,
    is_client: bool,
    scheme: Scheme,
    scopes: String,
    client_id: String,
    // The application a certificate was issued to.
    application: Option<String>,
    note: String,
    // Headers the answer carries: RFC 7616's Authentication-Info.
    headers: Vec<(String, String)>,
}

impl Caller {
    fn new(scheme: Scheme, principal: &str, note: String) -> Caller {
        Caller {
            principal: principal.to_string(),
            is_client: false,
            scheme,
            scopes: String::new(),
            client_id: String::new(),
            application: None,
            note,
            headers: Vec::new(),
        }
    }

    // A hot path: an accessor, as are the others here.
    /// The name it authenticated as.
    pub fn principal(&self) -> &str {
        &self.principal
    }

    // A hot path.
    /// Whether it is an application rather than a person.
    pub fn is_client(&self) -> bool {
        self.is_client
    }

    // A hot path.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    // A hot path.
    /// The application, where there is one.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    // A hot path.
    /// How it authenticated, for the audit log.
    pub fn note(&self) -> &str {
        &self.note
    }

    // A hot path.
    /// Headers its answer carries, whatever the answer.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
}

/// A refusal at the turnstile.
#[derive(Debug, Clone, PartialEq)]
pub struct Denied {
    pub error: ScimError,
    /// Headers the answer carries, the challenges among them.
    pub headers: Vec<(String, String)>,
}

// What is still to be spent before a credential counts.
struct Spend {
    kind: Kind,
    key: String,
    value: String,
    here: Denial,
    elsewhere: Denial,
}

struct Denial {
    code: ErrorCode,
    detail: String,
}

struct Found {
    caller: Caller,
    spend: Option<Spend>,
}

type Attempt = Result<Option<Found>, Denied>;

/// A key somebody asks to have registered, as its form was read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registration {
    /// `pub`: a PEM SubjectPublicKeyInfo.
    pub public_key: String,
    pub kid: String,
    pub username: String,
}

/// A registered key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub kid: String,
    pub username: String,
    pub dn: String,
    /// Whether it took the place of one with the same id.
    pub replaced: bool,
    /// The document the client reads.
    pub body: Value,
}

/// A registration that was refused: a status and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRegistered {
    pub status: u16,
    pub code: ErrorCode,
    pub detail: String,
}

/// The turnstile, for one request's settings.
pub struct Turnstile<'a> {
    pub deps: &'a AuthDeps,
    pub settings: &'a AuthSettings,
}

// The scheme's name in the Authorization header, in lower case.
fn scheme_of(sent: &Presented<'_>) -> String {
    let header = js::trim(sent.authorization.unwrap_or_default());
    header
        .split(js::is_space)
        .next()
        .unwrap_or_default()
        .to_lowercase()
}

// `authParams()`: the parameters after the scheme's name.
fn auth_params(header: &str) -> IndexMap<String, String> {
    static NAME: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"^\s*[A-Za-z][A-Za-z0-9_-]*\s+").ok());
    static PAIR: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            r#"([a-zA-Z0-9_-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,\s]+))"#,
        )
        .ok()
    });
    let mut out = IndexMap::new();
    let (Some(name), Some(pair)) = (NAME.as_ref(), PAIR.as_ref()) else {
        return out;
    };
    let text = name.replace(header, "");
    for found in pair.captures_iter(&text) {
        let value = match (found.get(2), found.get(3)) {
            (Some(quoted), _) => unescape(quoted.as_str()),
            (_, Some(bare)) => bare.as_str().to_string(),
            _ => continue,
        };
        out.insert(found[1].to_lowercase(), value);
    }
    out
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' {
            chars.next().unwrap_or(c)
        } else {
            c
        });
    }
    out
}

// What is after `Basic`.
fn basic_text(header: &str) -> String {
    let text = header.trim_start_matches(js::is_space);
    let rest = text
        .get(..5)
        .filter(|n| n.eq_ignore_ascii_case("basic"))
        .and_then(|_| text.get(5..))
        .filter(|rest| rest.starts_with(js::is_space));
    let encoded = js::trim(rest.unwrap_or(header));
    String::from_utf8_lossy(&js::base64(encoded)).into_owned()
}

fn digest_of(value: &str) -> Result<String, Denied> {
    credential_digest(value).map_err(|e| {
        tracing::error!(
            "{}scim: a credential could not be hashed: {e}",
            tag(codes::STS_SCIM_0078)
        );
        denied(
            500,
            codes::STS_SCIM_0078,
            "This credential could not be \
            checked. Retry with a fresh one."
                .to_string(),
        )
    })
}

fn denied(status: u16, code: ErrorCode, detail: String) -> Denied {
    Denied {
        error: ScimError::new(status, None, detail).coded(code),
        headers: Vec::new(),
    }
}

fn plural_text(claims: &Value, name: &str) -> String {
    js::or_empty(claims.get(name))
}

fn shown_fingerprint(fingerprint: &Option<String>) -> String {
    fingerprint
        .as_ref()
        .map_or(String::new(), |f| format!(" ({f})"))
}

// RFC 7486 section 5: each field after its length in octets.
fn hoba_tbs(fields: &[&str]) -> String {
    fields.iter().map(|f| format!("{}:{f}", f.len())).collect()
}

// `hobaOrigin()`: the origin, its port written out.
fn hoba_origin(base: &str) -> String {
    let Some((scheme, rest)) = base.split_once("://").filter(|(s, _)| {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphabetic())
    }) else {
        return base.to_string();
    };
    let host = rest.split(['/', ':']).next().unwrap_or_default();
    if host.is_empty() {
        return base.to_string();
    }
    let scheme = scheme.to_lowercase();
    let port: String = rest[host.len()..]
        .strip_prefix(':')
        .unwrap_or_default()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let port = match (port.is_empty(), scheme.as_str()) {
        (false, _) => port,
        (true, "https") => "443".to_string(),
        (true, _) => "80".to_string(),
    };
    format!("{scheme}://{host}:{port}")
}

fn values_of<'e>(held: &'e Attributes, name: &str) -> &'e [String] {
    held.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map_or(&[], |(_, v)| v.as_slice())
}

// `usernameOfEntry()`.
fn name_of_entry(entry: &Entry) -> String {
    if let Some(uid) = values_of(&entry.attributes, "uid").first() {
        return uid.clone();
    }
    let rdn = entry.dn.split(',').next().unwrap_or_default();
    rdn.split_once('=').map_or(rdn, |(_, v)| v).to_string()
}

fn is_rsa(der: &[u8]) -> bool {
    // id-RSASSA-PSS, 1.2.840.113549.1.1.10: another algorithm's key.
    const PSS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 10];
    let head = der.get(..32).unwrap_or(der);
    public_key_from_spki(der).kind == "rsa"
        && !head.windows(PSS.len()).any(|w| w == PSS)
}

impl Turnstile<'_> {
    /// Admits a caller to an operation, or refuses. CPU work (D22).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn admit(
        &self,
        sent: &Presented<'_>,
        need: Need,
    ) -> Result<Caller, Denied> {
        match self.present(sent)? {
            Some(found) => self.settle(sent, Some(need), found),
            None => Err(self.nobody(sent)),
        }
    }

    /// Admits a reader of the discovery documents: `None` where nobody
    /// said who they are and nobody has to. A credential that is shown is
    /// verified all the same. CPU work (D22).
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn discover(
        &self,
        sent: &Presented<'_>,
    ) -> Result<Option<Caller>, Denied> {
        match self.present(sent)? {
            Some(found) => self.settle(sent, None, found).map(Some),
            None if self.settings.discovery => Err(self.nobody(sent)),
            None => Ok(None),
        }
    }

    // -- the challenges ----------------------------------------------------

    /// The challenges a 401 carries, one per scheme and digest algorithm.
    fn challenges(&self, stale: bool) -> Vec<(String, String)> {
        let settings = self.settings;
        let realm = settings.realm();
        let mut out = Vec::new();
        for scheme in ALL.into_iter().filter(|s| settings.offers(*s)) {
            match scheme {
                Scheme::Bearer => out.push(format!(
                    "Bearer realm=\"{realm}\", scope=\"{} {}\"",
                    settings.scope_read(),
                    settings.scope_write()
                )),
                Scheme::Basic => out.push(format!(
                    "Basic realm=\"{realm}\", charset=\"UTF-8\""
                )),
                Scheme::Digest => {
                    let Some(nonce) = self.issue(Kind::Digest) else {
                        continue;
                    };
                    let opaque: String = self
                        .deps
                        .host
                        .random(8)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    let stale = if stale { ", stale=true" } else { "" };
                    out.extend(settings.digest_algorithms().map(
                        |(token, _)| {
                            format!(
                                "Digest realm=\"{realm}\", qop=\"auth\", \
                             algorithm={token}, nonce=\"{nonce}\", \
                             opaque=\"{opaque}\", charset=UTF-8{stale}"
                            )
                        },
                    ));
                }
                Scheme::Hoba => {
                    if let Some(challenge) = self.issue(Kind::Hoba) {
                        out.push(format!(
                            "HOBA challenge=\"{challenge}\", max-age=\"{}\", \
                             realm=\"{realm}\"",
                            settings.hoba_max_age_seconds
                        ));
                    }
                }
                Scheme::Dpop | Scheme::Cookie | Scheme::ClientCertificate => {}
            }
        }
        let name = || "WWW-Authenticate".to_string();
        out.into_iter().map(|one| (name(), one)).collect()
    }

    fn bounds(&self, kind: Kind) -> Bounds {
        let settings = self.settings;
        let (seconds, challenges) = match kind {
            Kind::Digest => {
                (settings.digest_nonce_seconds, settings.max_digest_nonces)
            }
            Kind::Hoba => {
                (settings.hoba_max_age_seconds, settings.max_hoba_challenges)
            }
        };
        Bounds {
            lifetime_ms: seconds.saturating_mul(1000),
            challenges,
            signatures: settings.max_hoba_seen,
        }
    }

    // A fresh challenge, held by its digest alone.
    fn issue(&self, kind: Kind) -> Option<String> {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let host = &self.deps.host;
        let text = match kind {
            Kind::Digest => STANDARD.encode(host.random(18)),
            Kind::Hoba => sts_crypto::b64::encode(&host.random(16)),
        };
        let key = match credential_digest(&text) {
            Ok(key) => key,
            Err(e) => {
                tracing::error!("scim: no challenge could be issued: {e}");
                return None;
            }
        };
        let bounds = self.bounds(kind);
        self.deps.ledger.issued(kind, &key, host.now_ms(), &bounds);
        Some(text)
    }

    // A 401: what was wrong, and what to send instead.
    fn unauthenticated(
        &self,
        code: ErrorCode,
        detail: impl Into<String>,
    ) -> Denied {
        Denied {
            headers: self.challenges(false),
            ..denied(401, code, detail.into())
        }
    }

    // The same, where the credentials may be fine and the nonce is not.
    fn stale(&self, code: ErrorCode, detail: String) -> Denied {
        Denied {
            headers: self.challenges(true),
            ..denied(401, code, detail)
        }
    }

    // Why a request that showed nothing usable is refused.
    fn nobody(&self, sent: &Presented<'_>) -> Denied {
        let settings = self.settings;
        let scheme = scheme_of(sent);
        if scheme == "digest" && settings.is_digest_refused_by_mode() {
            return self.unauthenticated(
                codes::STS_SCIM_0056,
                "HTTP Digest is not offered in product mode. RFC 7616 \
                 requires the server to hold each password or its digest \
                 hash, and this service holds a person's password only as a \
                 salted scrypt hash, from which neither can be computed; the \
                 one Digest it could perform would share scim.digestPassword \
                 across every user. Use a Bearer token, HTTP Basic over TLS, \
                 HOBA or a client certificate — the WWW-Authenticate headers \
                 list them.",
            );
        }
        if !scheme.is_empty() {
            return self.unauthenticated(
                codes::STS_SCIM_0057,
                format!(
                    "This request carries an \"{scheme}\" credential and \
                     this service offers {}. The WWW-Authenticate headers on \
                     this response say what to send.",
                    settings.offered_names()
                ),
            );
        }
        let (read, write) = (settings.scope_read(), settings.scope_write());
        let which = if settings.verifies_credentials {
            format!(
                "Any of the schemes in the WWW-Authenticate headers will do: \
                 an access token from this service's own token endpoint with \
                 the \"{read}\" or \"{write}\" scope, a directory person's \
                 username and password over Basic, a HOBA key registered by \
                 its signed-in owner, or a verified client certificate. "
            )
        } else {
            format!(
                "Any of the schemes in the WWW-Authenticate headers will do, \
                 and every one of them is permissive: an access token from \
                 this service's own token endpoint with the \"{read}\" or \
                 \"{write}\" scope, any username with any password but one \
                 over Basic, any username over Digest with the shared \
                 password, or a HOBA key anybody may register. "
            )
        };
        self.unauthenticated(
            codes::STS_SCIM_0058,
            format!(
                "These endpoints create, change and delete accounts, and \
                 they now require a credential. {which}The \
                 ServiceProviderConfig at /scim/v2/ServiceProviderConfig \
                 lists them, and it is readable without a credential for \
                 that reason."
            ),
        )
    }

    // -- the credentials ---------------------------------------------------

    fn present(&self, sent: &Presented<'_>) -> Attempt {
        for scheme in ALL.into_iter().filter(|s| self.settings.offers(*s)) {
            let found = match scheme {
                Scheme::Bearer => self.bearer(sent)?,
                // The same check as Bearer's, which has been asked.
                Scheme::Dpop => None,
                Scheme::Basic => self.basic(sent)?,
                Scheme::Digest => self.digest(sent)?,
                Scheme::Hoba => self.hoba(sent)?,
                Scheme::Cookie => self.cookie(sent),
                Scheme::ClientCertificate => self.client_certificate(sent),
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    fn bearer(&self, sent: &Presented<'_>) -> Attempt {
        if !matches!(scheme_of(sent).as_str(), "bearer" | "dpop") {
            return Ok(None);
        }
        let token = self.deps.tokens.present(sent).map_err(|e| Denied {
            headers: e.headers,
            ..denied(
                e.status.unwrap_or(401),
                e.code.unwrap_or(codes::STS_SCIM_0030),
                e.detail.filter(|d| !d.is_empty()).unwrap_or_else(|| {
                    "This access token could not be accepted.".to_string()
                }),
            )
        })?;
        let Token::Verified { dpop, claims, jkt } = token else {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0031,
                "This access token was not issued by this service, or its \
                 signature does not verify against the key at /oauth2/jwks. \
                 Unlike the OID4VCI credential endpoints, which accept a \
                 token from a separate authorization server, these endpoints \
                 cannot: the scope on a token nobody verified is a \
                 permission its holder wrote for themselves. Get a token \
                 from this service's token endpoint with any grant.",
            ));
        };
        let kind = plural_text(&claims, "typ");
        if kind != "Bearer" {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0032,
                format!(
                    "This is a \"{}\" token, not an access token. Every \
                     token this service issues is signed with the same key, \
                     so the typ claim is the only thing that tells a refresh \
                     token or an ID Token apart from the access token these \
                     endpoints need.",
                    if kind.is_empty() { "unknown" } else { &kind }
                ),
            ));
        }
        if self.deps.tokens.is_revoked(&plural_text(&claims, "jti")) {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0033,
                "This access token was revoked — at /oauth2/revoke, from the \
                 admin console, or by being rotated. Introspection reports \
                 it inactive and these endpoints answer the same way; a \
                 revocation only some endpoints honoured would be worse than \
                 none.",
            ));
        }
        let client_id = plural_text(&claims, "client_id");
        let sub = plural_text(&claims, "sub");
        let username = plural_text(&claims, "username");
        let of_client = !client_id.is_empty()
            && (sub == client_id
                || sub == format!("urn:sts:client:{client_id}"));
        let is_client = username.is_empty() && (sub.is_empty() || of_client);
        let principal = [
            is_client.then(|| client_id.clone()),
            self.deps.tokens.name_of(&sub),
            Some(username),
            Some(sub),
            Some(client_id.clone()),
        ]
        .into_iter()
        .flatten()
        .find(|name| !name.is_empty())
        .unwrap_or_default();
        let scheme = if dpop { Scheme::Dpop } else { Scheme::Bearer };
        let bound = jkt.filter(|j| !j.is_empty()).map_or(String::new(), |j| {
            format!(" (jkt {}...)", j.chars().take(12).collect::<String>())
        });
        let note = format!(
            "access token{}{bound}",
            if dpop { ", DPoP-bound" } else { "" }
        );
        Ok(Some(Found {
            caller: Caller {
                is_client,
                scopes: plural_text(&claims, "scope"),
                client_id,
                ..Caller::new(scheme, js::trim(&principal), note)
            },
            spend: None,
        }))
    }

    fn basic(&self, sent: &Presented<'_>) -> Attempt {
        if scheme_of(sent) != "basic" {
            return Ok(None);
        }
        let text = basic_text(sent.authorization.unwrap_or_default());
        let Some((name, password)) = text.split_once(':') else {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0035,
                "A Basic credential is base64(user-id \":\" password) — RFC \
                 7617 section 2. What arrived carries no colon, so there is \
                 no way to tell where the username ends.",
            ));
        };
        let name = js::trim(name);
        let verifies = self.settings.verifies_credentials;
        if name.is_empty() {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0036,
                format!(
                    "The Basic credential names nobody. {}",
                    if verifies {
                        "A password is verified against a person's directory \
                         entry, and an empty username names no entry to \
                         verify it against."
                    } else {
                        "This realm is in development mode and checks no \
                         password, so the username is the whole of what it \
                         authenticates and an empty one authenticates \
                         nothing."
                    }
                ),
            ));
        }
        let passwords = &self.deps.passwords;
        if passwords.is_blocked(sent, name) {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0089,
                "Too many failed attempts. Wait and try again.",
            ));
        }
        let note = match passwords.verify(name, password) {
            Password::Accepted if verifies => {
                "HTTP Basic (the password was verified)".to_string()
            }
            Password::Accepted => {
                "HTTP Basic (no password was checked)".to_string()
            }
            Password::App(app) => {
                format!("HTTP Basic (an app password, \"{app}\", was verified)")
            }
            Password::Reserved(code) => {
                passwords.failed(sent, name);
                return Err(self.unauthenticated(
                    code.unwrap_or(codes::STS_SCIM_0037),
                    format!(
                        "The password \"{REFUSED_PASSWORD}\" is refused on \
                         purpose — the same reserved value the OAuth \
                         password grant, WS-Trust, the WS-Federation sign-in \
                         screen and every LDAP bind here refuse. In \
                         development mode every other password is accepted, \
                         including no password at all. Nothing else about \
                         this request was wrong."
                    ),
                ));
            }
            Password::Refused(code) => {
                passwords.failed(sent, name);
                return Err(self.unauthenticated(
                    code.unwrap_or(codes::STS_SCIM_0037),
                    "Authentication failed. In product mode a Basic \
                     credential is verified against the hashed userPassword \
                     on the person's directory entry, and a person with none \
                     cannot authenticate at all.",
                ));
            }
        };
        passwords.succeeded(sent, name);
        Ok(Some(Found {
            caller: Caller::new(Scheme::Basic, name, note),
            spend: None,
        }))
    }

    // The digest of a text by a credential's algorithm, `-sess` or not.
    fn hashed(&self, algorithm: &str, text: &str) -> Option<String> {
        let upper = algorithm.to_uppercase();
        let base = upper.strip_suffix("-SESS").unwrap_or(&upper);
        let (_, hash) = self
            .settings
            .digest_algorithms()
            .find(|(token, _)| *token == base)?;
        self.deps.hashes.hex(hash, text)
    }

    fn digest(&self, sent: &Presented<'_>) -> Attempt {
        if scheme_of(sent) != "digest" {
            return Ok(None);
        }
        let params = auth_params(sent.authorization.unwrap_or_default());
        let of = |name: &str| params.get(name).map_or("", String::as_str);
        let algorithm = match of("algorithm") {
            "" => "MD5",
            named => named,
        };
        if of("userhash").eq_ignore_ascii_case("true") {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0038,
                "This credential sets userhash=true (RFC 7616 section \
                 3.4.4), and this server does not support it — which is why \
                 its challenges never carry userhash=true. It would have to \
                 find the user by the hash of their name, and a directory \
                 that creates every name it is shown has nothing to search. \
                 Send the username in the clear.",
            ));
        }
        let no_such = || {
            let offered: Vec<&str> = self
                .settings
                .digest_algorithms()
                .map(|(token, _)| token)
                .collect();
            let is_md5 = algorithm
                .get(..3)
                .is_some_and(|a| a.eq_ignore_ascii_case("md5"));
            self.unauthenticated(
                codes::STS_SCIM_0039,
                format!(
                    "This credential names algorithm={algorithm} and this \
                     server offers {} (each also with the -sess variant). \
                     The challenge lists what it will accept.{}",
                    offered.join(", "),
                    if !self.settings.digest_md5 && is_md5 {
                        " MD5 is turned off on this service \
                         (scim.digestMd5)."
                    } else {
                        ""
                    }
                ),
            )
        };
        if self.hashed(algorithm, "").is_none() {
            return Err(no_such());
        }
        let qop = of("qop").to_lowercase();
        if !matches!(qop.as_str(), "" | "auth") {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0040,
                format!(
                    "This credential asks for qop={qop} and this server \
                     offers qop=\"auth\" only. auth-int hashes the entity \
                     body, and the body this service sees has already been \
                     decoded and re-encoded by its own parser — an integrity \
                     check computed over that could disagree with what was \
                     sent, which is a worse answer than not offering it."
                ),
            ));
        }
        let counted = qop == "auth";
        let username = js::trim(of("username"));
        let (nonce, response) = (of("nonce"), of("response"));
        if [username, nonce, response].contains(&"") {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0041,
                "A Digest credential needs at least username, realm, nonce, \
                 uri and response (RFC 7616 section 3.4), and with qop=auth \
                 it needs cnonce and nc as well. What arrived is missing one \
                 of them.",
            ));
        }
        let ledger = &self.deps.ledger;
        let key = digest_of(nonce)?;
        let forgotten = || {
            self.stale(
                codes::STS_SCIM_0042,
                "This nonce is not one this server issued, or it has already \
                 been forgotten. A fresh challenge is on this response with \
                 stale=true, which RFC 7616 section 3.3 says a client should \
                 retry with the same credentials rather than asking a person \
                 again."
                    .to_string(),
            )
        };
        let Some(at) = ledger.issued_at(Kind::Digest, &key) else {
            return Err(forgotten());
        };
        let seconds = self.settings.digest_nonce_seconds;
        let lifetime = self.bounds(Kind::Digest).lifetime_ms;
        if self.deps.host.now_ms() - at > lifetime {
            ledger.forget(Kind::Digest, &key);
            return Err(self.stale(
                codes::STS_SCIM_0043,
                format!(
                    "This nonce is older than {seconds} seconds \
                     (scim.digestNonceSeconds). The challenge on this \
                     response carries stale=true, so retry it with the same \
                     credentials."
                ),
            ));
        }
        let (nc, cnonce) = (of("nc"), of("cnonce"));
        let replayed = format!(
            "This nonce count (nc={nc}) has been used with this nonce \
             already. That is a replay, and it is refused WITHOUT stale=true \
             — stale would mean the credential was fine and should be \
             retried, and this one has been seen before. Increment nc."
        );
        let mut spend = None;
        if counted {
            if nc.is_empty() || cnonce.is_empty() {
                return Err(self.unauthenticated(
                    codes::STS_SCIM_0044,
                    "With qop=auth a credential must carry both cnonce and \
                     nc (RFC 7616 section 3.4). Without the nonce count \
                     there is nothing to stop the same credential being \
                     replayed, which is most of what the nonce is for.",
                ));
            }
            let value = digest_of(nc)?;
            if ledger.is_spent(Kind::Digest, &key, &value) {
                return Err(
                    self.unauthenticated(codes::STS_SCIM_0045, replayed)
                );
            }
            spend = Some(Spend {
                kind: Kind::Digest,
                key,
                value,
                here: Denial {
                    code: codes::STS_SCIM_0045,
                    detail: replayed,
                },
                elsewhere: Denial {
                    code: codes::STS_SCIM_0076,
                    detail: format!(
                        "This nonce count (nc={nc}) has been used with this \
                         nonce already, at another node of this service. \
                         That is a replay, and it is refused WITHOUT \
                         stale=true. Increment nc."
                    ),
                },
            });
        }
        let uri = of("uri");
        if !uri.is_empty() && uri != sent.target {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0046,
                format!(
                    "The uri in this credential is \"{uri}\" and this \
                     request was for \"{}\". RFC 7616 section 3.4.6 hashes \
                     the request-target into the response, so the two have \
                     to be the same string — a credential computed over a \
                     different URI was minted for a different request.",
                    sent.target
                ),
            ));
        }
        let proof = self.digest_proof(sent, algorithm, username, &params);
        let Some((expected, rspauth)) = proof else {
            return Err(no_such());
        };
        let given = response.to_lowercase();
        if !constant_time_equals(given.as_bytes(), expected.as_bytes()) {
            // The password is named only where the test controls are open.
            let shared = if self.settings.opens_test_controls {
                let held = self.deps.passwords.shared_digest_password();
                let held = if held.is_empty() { "(empty)" } else { &held };
                format!(
                    ", which is \"{held}\" unless scim.digestPassword has \
                     been changed. Any username works with it."
                )
            } else {
                " (scim.digestPassword). It is not repeated here.".to_string()
            };
            return Err(self.unauthenticated(
                codes::STS_SCIM_0047,
                format!(
                    "The digest response does not match. This is the one \
                     scheme here where the password is really checked — it \
                     has to be, since the response IS a hash over it — so \
                     every user shares one password{shared}"
                ),
            ));
        }
        let note = format!(
            "HTTP Digest ({algorithm}), and the password really was checked"
        );
        let mut caller = Caller::new(Scheme::Digest, username, note);
        if counted {
            caller.headers.push((
                "Authentication-Info".to_string(),
                format!(
                    "qop=auth, rspauth=\"{rspauth}\", cnonce=\"{cnonce}\", \
                     nc={nc}"
                ),
            ));
        }
        Ok(Some(Found { caller, spend }))
    }

    // The response RFC 7616 section 3.4.1 expects, and the server's own.
    fn digest_proof(
        &self,
        sent: &Presented<'_>,
        algorithm: &str,
        username: &str,
        params: &IndexMap<String, String>,
    ) -> Option<(String, String)> {
        let of = |name: &str| params.get(name).map_or("", String::as_str);
        let hash = |text: &str| self.hashed(algorithm, text);
        let (nonce, cnonce, nc) = (of("nonce"), of("cnonce"), of("nc"));
        let password = self.deps.passwords.shared_digest_password();
        let realm = self.settings.realm();
        let mut ha1 = hash(&format!("{username}:{realm}:{password}"))?;
        if algorithm.to_lowercase().ends_with("-sess") {
            ha1 = hash(&format!("{ha1}:{nonce}:{cnonce}"))?;
        }
        let over = |a2: &str| {
            let ha2 = hash(a2)?;
            if of("qop").is_empty() {
                return hash(&format!("{ha1}:{nonce}:{ha2}"));
            }
            hash(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"))
        };
        let uri = of("uri");
        let method = match sent.method {
            "" => "GET".to_string(),
            method => method.to_uppercase(),
        };
        Some((over(&format!("{method}:{uri}"))?, over(&format!(":{uri}"))?))
    }

    // Who a key id is registered to, and the key.
    fn holder(&self, kid: &str) -> Option<(Entry, String)> {
        let wanted = format!("{kid} ");
        let all = self.deps.directory.people_holding(HOBA_ATTRIBUTE);
        all.into_iter().find_map(|entry| {
            let key = values_of(&entry.attributes, HOBA_ATTRIBUTE)
                .iter()
                .find_map(|v| v.strip_prefix(&wanted))?
                .to_string();
            Some((entry, key))
        })
    }

    fn hoba(&self, sent: &Presented<'_>) -> Attempt {
        if scheme_of(sent) != "hoba" {
            return Ok(None);
        }
        let params = auth_params(sent.authorization.unwrap_or_default());
        let result = params.get("result").map_or("", String::as_str);
        let parts: Vec<&str> = result.split('.').collect();
        let [kid, challenge, nonce, signature] = parts[..] else {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0048,
                format!(
                    "A HOBA credential is result=\"kid.challenge.nonce.sig\", \
                     four base64url fields separated by full stops (RFC 7486 \
                     section 6). What arrived has {}.",
                    parts.len()
                ),
            ));
        };
        let ledger = &self.deps.ledger;
        let key = digest_of(challenge)?;
        let age = self.settings.hoba_max_age_seconds;
        let Some(at) = ledger.issued_at(Kind::Hoba, &key) else {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0050,
                format!(
                    "This challenge is not one this server issued, or it has \
                     been forgotten. A fresh one is in the WWW-Authenticate \
                     header on this response; RFC 7486 section 5 lets a \
                     client reuse a challenge until its max-age runs out, \
                     which here is {age} seconds."
                ),
            ));
        };
        let lifetime = self.bounds(Kind::Hoba).lifetime_ms;
        if self.deps.host.now_ms() - at > lifetime {
            ledger.forget(Kind::Hoba, &key);
            return Err(self.unauthenticated(
                codes::STS_SCIM_0051,
                format!(
                    "This challenge is older than its max-age of {age} \
                     seconds (scim.hobaMaxAgeSeconds). A fresh one is on \
                     this response."
                ),
            ));
        }
        let value = digest_of(&format!("{kid}.{challenge}.{nonce}"))?;
        let replayed = "This exact credential has been presented before (same \
            key id, challenge and nonce). The challenge may be reused until \
            its max-age runs out, but the nonce is what makes each signature \
            single-use — generate a fresh one per request.";
        if ledger.is_spent(Kind::Hoba, &key, &value) {
            return Err(self.unauthenticated(codes::STS_SCIM_0052, replayed));
        }
        let Some((entry, der)) = self.holder(kid) else {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0053,
                format!(
                    "No public key is registered here under the key id \
                     \"{kid}\". Register one with a form-encoded POST to \
                     /.well-known/hoba/register carrying pub=<PEM public \
                     key> and username=<who it is for> (RFC 7486 section 7). \
                     Anybody may register any key for any name, exactly as \
                     any name authenticates everywhere else in this service."
                ),
            ));
        };
        let described = public_key_from_spki(&js::base64(&der));
        if described.kind.is_empty() {
            tracing::error!(
                "{}scim: the HOBA key stored on {} under kid {kid} could not \
                 be read back.",
                tag(codes::STS_SCIM_0054),
                entry.dn
            );
            return Err(self.unauthenticated(
                codes::STS_SCIM_0054,
                "The key registered under that id cannot be read back by \
                 this server. Register it again.",
            ));
        }
        let origin = hoba_origin(sent.base);
        let realm = self.settings.realm();
        let tbs = hoba_tbs(&[
            nonce,
            HOBA_ALG_RSA_SHA256,
            &origin,
            &realm,
            kid,
            challenge,
        ]);
        let scheme = RawScheme {
            family: RawFamily::RsaPkcs1,
            hash: Some(RawHash::Sha256),
            encoding: None,
            salt: Salt::Auto,
        };
        let signature = js::base64(signature);
        if !verify_raw_signature(
            &scheme,
            &described,
            tbs.as_bytes(),
            &signature,
        ) {
            return Err(self.unauthenticated(
                codes::STS_SCIM_0055,
                format!(
                    "This HOBA signature does not verify against the key \
                     registered under \"{kid}\". The to-be-signed blob is \
                     RFC 7486 section 5's: each field prefixed with its \
                     length in octets and a colon, concatenated with nothing \
                     between them, in the order nonce, algorithm, origin, \
                     realm, kid, challenge. This server computed it over \
                     origin \"{origin}\" and realm \"{realm}\" — note that \
                     the origin carries an explicit port even when it is the \
                     default, because RFC 7486 gives it none."
                ),
            ));
        }
        let note =
            format!("HOBA, RSA-SHA256 over the RFC 7486 blob (kid {kid})");
        Ok(Some(Found {
            caller: Caller::new(Scheme::Hoba, &name_of_entry(&entry), note),
            spend: Some(Spend {
                kind: Kind::Hoba,
                key,
                value,
                here: Denial {
                    code: codes::STS_SCIM_0052,
                    detail: replayed.to_string(),
                },
                elsewhere: Denial {
                    code: codes::STS_SCIM_0077,
                    detail: "This exact credential has been presented before \
                             (same key id, challenge and nonce), at another \
                             node of this service. The nonce is what makes \
                             each signature single-use — generate a fresh \
                             one per request."
                        .to_string(),
                },
            }),
        }))
    }

    fn cookie(&self, sent: &Presented<'_>) -> Option<Found> {
        if !scheme_of(sent).is_empty() {
            return None;
        }
        let session = self.deps.sessions.of(sent)?;
        let name = js::trim(&session.user_name);
        if name.is_empty() {
            return None;
        }
        let acr = match session.acr.as_str() {
            "" => "no acr",
            acr => acr,
        };
        let note = format!("the browser sign-on session ({acr})");
        Some(Found {
            caller: Caller::new(Scheme::Cookie, name, note),
            spend: None,
        })
    }

    fn client_certificate(&self, sent: &Presented<'_>) -> Option<Found> {
        if !scheme_of(sent).is_empty() {
            return None;
        }
        let not_taken = |code, why: &str| {
            self.deps.records.not_taken(code, sent.target, why);
            None
        };
        let refused = |why: &str| {
            format!(
                "a verified client certificate was not accepted as a SCIM \
                 credential: {why}"
            )
        };
        let scheme = Scheme::ClientCertificate;
        let caller = match sent.connection.certificate() {
            Certificate::None => return None,
            Certificate::Revoked(code, why) => {
                let code = code.unwrap_or(codes::STS_PKI_0118);
                return not_taken(code, &refused(&why));
            }
            Certificate::NotStored(why) => {
                return not_taken(codes::STS_SCIM_0084, &refused(&why));
            }
            Certificate::StoredTwice(why) => {
                return not_taken(codes::STS_SCIM_0085, &refused(&why));
            }
            Certificate::Unknown => {
                return not_taken(
                    codes::STS_SCIM_0088,
                    "the identity gate could not answer about a verified \
                     client certificate, so it was not taken as a SCIM \
                     credential",
                );
            }
            Certificate::Refused(why) => {
                tracing::info!(
                    "scim: a verified client certificate was not taken as a \
                     SCIM credential: {why}."
                );
                return None;
            }
            Certificate::Application { subject, .. }
            | Certificate::Stored { subject, .. }
                if subject.is_empty() =>
            {
                return None;
            }
            Certificate::Application {
                name, fingerprint, ..
            } => Caller {
                is_client: true,
                client_id: name.clone(),
                application: Some(name.clone()),
                ..Caller::new(
                    scheme,
                    &name,
                    format!(
                        "a TLS client certificate this realm issued to the \
                         application {name}{}",
                        shown_fingerprint(&fingerprint)
                    ),
                )
            },
            Certificate::Stored {
                person,
                dn,
                fingerprint,
                ..
            } => {
                let on = if dn.is_empty() { &person } else { &dn };
                let note = format!(
                    "a client certificate from an outside certificate \
                     authority, stored on {on}{}",
                    shown_fingerprint(&fingerprint)
                );
                Caller::new(scheme, &person, note)
            }
            Certificate::Subject { dn, fingerprint } => Caller::new(
                scheme,
                &dn,
                format!(
                    "a client certificate that verified against the client \
                     truststore{}",
                    shown_fingerprint(&fingerprint)
                ),
            ),
        };
        // A certificate that names nobody is nobody's.
        (!caller.principal.is_empty()).then_some(Found {
            caller,
            spend: None,
        })
    }

    // -- what a verified credential may do ---------------------------------

    fn spend(&self, spend: Spend, scheme: Scheme) -> Result<(), Denied> {
        let came = self.deps.ledger.spend(
            spend.kind,
            &spend.key,
            &spend.value,
            self.deps.host.now_ms(),
            &self.bounds(spend.kind),
        );
        let again =
            |why: Denial| Err(self.unauthenticated(why.code, why.detail));
        match came {
            Spent::First => Ok(()),
            Spent::Here => again(spend.here),
            Spent::Elsewhere => {
                tracing::info!(
                    "scim: a {} credential was refused as a replay another \
                     process had already accepted.",
                    scheme.facts().id
                );
                again(spend.elsewhere)
            }
            // It stood when it was looked at, and does not now.
            Spent::Forgotten => match spend.kind {
                Kind::Digest => Err(self.stale(
                    codes::STS_SCIM_0042,
                    "This nonce has already been forgotten. A fresh \
                     challenge is on this response with stale=true."
                        .to_string(),
                )),
                Kind::Hoba => Err(self.unauthenticated(
                    codes::STS_SCIM_0050,
                    "This challenge has been forgotten. A fresh one is in \
                     the WWW-Authenticate header on this response.",
                )),
            },
            Spent::Unknown(why) => {
                let id = scheme.facts().id;
                tracing::error!(
                    "{}scim: a {id} credential could not be proved unspent \
                     ({why}); it is refused.",
                    tag(codes::STS_SCIM_0078)
                );
                Err(denied(
                    500,
                    codes::STS_SCIM_0078,
                    format!(
                        "This {id} credential could not be checked against \
                         the credentials already used, because the store \
                         that records them could not be asked. It is refused \
                         rather than accepted unchecked. Retry with a fresh \
                         one."
                    ),
                ))
            }
        }
    }

    fn settle(
        &self,
        sent: &Presented<'_>,
        need: Option<Need>,
        found: Found,
    ) -> Result<Caller, Denied> {
        let Found { caller, spend } = found;
        if let Some(spend) = spend {
            self.spend(spend, caller.scheme)?;
        }
        if let Some(need) = need {
            self.scoped(&caller, need)?;
        }
        let facts = caller.scheme.facts();
        let records = &self.deps.records;
        if facts.recorded && !caller.principal.is_empty() {
            if let Err(e) = records.signed_in(&caller) {
                tracing::warn!(
                    "{}scim: an accepted credential could not be recorded: \
                     {e}",
                    tag(codes::STS_SCIM_0062)
                );
            }
        }
        let session = self.record(&caller);
        let roles: Option<&'static [&'static str]> = match need {
            Some(need)
                if !facts.scoped
                    && !facts.application_scoped
                    && self.settings.restricts_unscoped_people =>
            {
                Some(match need {
                    Need::Write => &["ADMIN_WRITE"],
                    Need::Read => &["ADMIN_READ", "ADMIN_WRITE"],
                })
            }
            _ => None,
        };
        let access = &self.deps.access;
        let recorded = session.as_ref().map(|s| s.user_name.as_str());
        let ask = Ask {
            need,
            caller: &caller,
            name: recorded
                .filter(|n| !n.is_empty())
                .unwrap_or(&caller.principal),
            roles,
            groups: roles.map(|_| access.console_groups(&caller.principal)),
            session: session.as_ref().map(|s| s.id.as_str()),
            method: sent.method,
            target: sent.target,
        };
        if let Err((code, why)) = access.check(&ask) {
            tracing::info!(
                "scim: the access policy refused {} {} for {}. {why}",
                sent.method,
                sent.target,
                caller.principal
            );
            return Err(denied(
                403,
                code.unwrap_or(codes::STS_SCIM_0060),
                format!(
                    "The access policy refused this request. {why} This is a \
                     POLICY decision rather than a missing credential: the \
                     credential presented was accepted. The document is on \
                     /admin/xacml and xacml.enforceAccess turns the whole \
                     layer off."
                ),
            ));
        }
        Ok(caller)
    }

    // The scopes: a token's own and its client's, or an application's.
    fn scoped(&self, caller: &Caller, need: Need) -> Result<(), Denied> {
        let settings = self.settings;
        let (read, write) = (settings.scope_read(), settings.scope_write());
        let needed = match need {
            Need::Read => read,
            Need::Write => write,
        };
        let access = &self.deps.access;
        if caller.scheme.facts().scoped {
            let kind = match caller.scheme {
                Scheme::Dpop => "DPoP",
                _ => "Bearer",
            };
            let refused = |code, detail, why: String| {
                let challenge = format!(
                    "{kind} realm=\"{}\", error=\"insufficient_scope\", \
                     error_description=\"{why}\", scope=\"{needed}\"",
                    settings.realm()
                );
                Err(Denied {
                    headers: vec![("WWW-Authenticate".to_string(), challenge)],
                    ..denied(403, code, detail)
                })
            };
            let held = &caller.scopes;
            if !held.split(js::is_space).any(|one| one == needed) {
                let with = if held.is_empty() {
                    "no scope at all".to_string()
                } else {
                    format!("\"{held}\"")
                };
                return refused(
                    codes::STS_SCIM_0059,
                    format!(
                        "This operation needs the \"{needed}\" scope and the \
                         access token was issued with {with}. Ask for it at \
                         the authorization or token endpoint, as a client \
                         whose oauthAllowedScope declares it. Reads need \
                         \"{read}\" and writes need \"{write}\"; one does \
                         not imply the other, deliberately, so that a \
                         client's handling of a read-only credential is \
                         something you can actually produce here."
                    ),
                    format!("this operation needs the {needed} scope"),
                );
            }
            if !access.declares(&caller.client_id, needed) {
                return refused(
                    codes::STS_SCIM_0079,
                    format!(
                        "This access token carries \"{needed}\", and the \
                         client it was issued to, \"{}\", does not declare \
                         that scope in its oauthAllowedScope. A SCIM scope \
                         is honoured only while the client declares it, so \
                         removing it from the application cuts off tokens \
                         already issued.",
                        caller.client_id
                    ),
                    format!("the client does not declare {needed}"),
                );
            }
        }
        let Some(application) = &caller.application else {
            return Ok(());
        };
        if access.declares(application, needed) {
            return Ok(());
        }
        tracing::info!(
            "scim: the application {application} presented its TLS client \
             certificate and does not declare {needed}."
        );
        Err(denied(
            403,
            codes::STS_SCIM_0083,
            format!(
                "This operation needs the \"{needed}\" scope, and the TLS \
                 client certificate presented was issued to the application \
                 \"{application}\", which does not declare it in its \
                 oauthAllowedScope. A certificate carries no scopes, so an \
                 application's certificate may do only what the application \
                 declares: \"{read}\" to read and \"{write}\" to write. \
                 Neither implies the other."
            ),
        ))
    }

    // `sessionFor()`: that a credential was accepted, as a session.
    fn record(&self, caller: &Caller) -> Option<Session> {
        if caller.principal.is_empty() {
            return None;
        }
        let of =
            format!("scim {} {}", caller.scheme.facts().id, caller.principal);
        let key: String = Hash::Sha256
            .digest(of.as_bytes())
            .iter()
            .take(12)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        self.deps
            .sessions
            .record(caller, &key)
            .map_err(|e| {
                tracing::error!(
                    "{}scim: a session could not be recorded and the request \
                     is unaffected: {e}",
                    tag(codes::STS_SCIM_0061)
                );
            })
            .ok()
    }

    // -- HOBA registration -------------------------------------------------

    /// `registerHobaKey()`. Outside development only the signed-in owner of
    /// an account may add a key to it, and no account is made. CPU work
    /// (D22).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register_hoba_key(
        &self,
        sent: &Presented<'_>,
        asked: &Registration,
    ) -> Result<Registered, NotRegistered> {
        let refuse = |status, code, detail: String| {
            Err(NotRegistered {
                status,
                code,
                detail,
            })
        };
        if !self.settings.enabled {
            return refuse(
                501,
                codes::STS_SCIM_0001,
                "SCIM is turned off on this service (scim.enabled), and HOBA \
                 registration is part of its authentication surface. The \
                 route is registered, which is why this is a 501 and not a \
                 404."
                    .to_string(),
            );
        }
        if !self.settings.hoba {
            return refuse(
                501,
                codes::STS_SCIM_0063,
                "HOBA is turned off on this service (scim.authHoba). The \
                 route is registered, which is why this is a 501 and not a \
                 404."
                    .to_string(),
            );
        }
        let pem = js::trim(&asked.public_key);
        if pem.is_empty() {
            return refuse(
                400,
                codes::STS_SCIM_0064,
                "A registration carries pub=<PEM public key> (RFC 7486 \
                 section 7), form-encoded. Nothing else in the body is \
                 required by this service."
                    .to_string(),
            );
        }
        let spki = spki_of(pem);
        let Some(spki) = spki else {
            return refuse(
                400,
                codes::STS_SCIM_0065,
                "That public key could not be read. It should be a PEM \
                 SubjectPublicKeyInfo block — the \"-----BEGIN PUBLIC \
                 KEY-----\" one, not a certificate and not a private key."
                    .to_string(),
            );
        };
        if !is_rsa(&spki) {
            return refuse(
                400,
                codes::STS_SCIM_0066,
                "That is not an RSA key, and RFC 7486 registers two \
                 signature algorithms — 0 (RSA-SHA256) and 1 (RSA-SHA1) — so \
                 there is no algorithm number for anything else. This \
                 service accepts 0 only: SHA-1 is not something to be \
                 building a client around, and publishing that refusal is \
                 better than leaving it to be discovered."
                    .to_string(),
            );
        }
        // As the key is encoded, whatever the one that arrived looked like.
        let der = public_key_from_spki(&spki)
            .key
            .and_then(|k| k.public_key_to_der().ok())
            .unwrap_or(spki);
        let kid = match js::trim(&asked.kid) {
            "" => sts_crypto::b64::encode(&Hash::Sha256.digest(&der))
                .chars()
                .take(22)
                .collect(),
            kid => kid.to_string(),
        };
        if kid.contains(|c| c == '.' || js::is_space(c)) {
            return refuse(
                400,
                codes::STS_SCIM_0067,
                "A key id cannot contain a full stop or whitespace: the \
                 credential is \"kid.challenge.nonce.sig\" and a kid \
                 carrying a full stop could not be read back out of it."
                    .to_string(),
            );
        }
        let session = self.deps.sessions.of(sent);
        let name = match (asked.username.as_str(), &session) {
            ("", Some(session)) => js::trim(&session.user_name),
            (name, _) => js::trim(name),
        };
        let signed_in = session
            .as_ref()
            .filter(|s| s.authenticated)
            .map_or("", |s| js::trim(&s.user_name));
        if name.is_empty() {
            return refuse(
                400,
                codes::STS_SCIM_0068,
                "This registration names nobody. RFC 7486 registers a key \
                 against an already-authenticated account; there is rarely \
                 one here, so send username=<who this key is for>, or \
                 register from a browser that has signed in at /authn/login."
                    .to_string(),
            );
        }
        // One registration of a key id at a time, on any node: whose key it
        // is may not be decided by two requests at once.
        let held =
            self.deps
                .directory
                .hold(Create::HobaKey(&kid))
                .map_err(|why| {
                    let (status, code, detail) = match why {
                        NotHeld::Name(why) => (400, codes::STS_LDAP_0210, why),
                        NotHeld::Store(why) => (500, codes::STS_LDAP_0093, why),
                        NotHeld::Taken(why) => (409, codes::STS_LDAP_0092, why),
                    };
                    NotRegistered {
                        status,
                        code,
                        detail,
                    }
                })?;
        let done = as_one(self.deps.directory.as_ref(), || {
            self.add_key(name, signed_in, &kid, &der)
        });
        held.settle(done.is_ok());
        let done = done?;
        tracing::info!(
            "scim: a HOBA public key was registered for {name} at {} under \
             kid {kid}. {}",
            done.dn,
            if self.settings.opens_test_controls {
                "Nothing was checked about who registered it — see GET /scim."
                    .to_string()
            } else {
                let by = if signed_in.is_empty() {
                    name
                } else {
                    signed_in
                };
                format!("It was registered by {by}, signed in.")
            }
        );
        self.deps.records.key_registered(&done);
        Ok(done)
    }

    fn add_key(
        &self,
        name: &str,
        signed_in: &str,
        kid: &str,
        der: &[u8],
    ) -> Result<Registered, NotRegistered> {
        let refusal = |status, code, detail: String| NotRegistered {
            status,
            code,
            detail,
        };
        let settings = self.settings;
        let directory = &self.deps.directory;
        let mut entry = directory.person_named(name);
        if entry.is_some()
            && !settings.opens_test_controls
            && signed_in.to_lowercase() != name.to_lowercase()
        {
            return Err(refusal(
                403,
                codes::STS_SCIM_0069,
                format!(
                    "A HOBA key authenticates as the account it is \
                     registered to, so a key may be added to an existing \
                     account only by that account's owner. Sign in as {name} \
                     at /authn/login and register from that browser session, \
                     or have an administrator provision the credential. This \
                     is refused outside development mode (global.mode)."
                ),
            ));
        }
        if entry.is_none() && !settings.auto_creates {
            return Err(refusal(
                404,
                codes::STS_SCIM_0070,
                format!(
                    "There is no account named {name}, and in product mode a \
                     key registration does not create one (global.mode). \
                     Provision the person first — the console, \
                     /admin-api/users, SCIM or an LDAP add — and register \
                     the key while signed in as them."
                ),
            ));
        }
        let other = self.holder(kid).is_some_and(|(holder, _)| {
            entry.as_ref().is_none_or(|e| holder.dn != e.dn)
        });
        if other {
            return Err(refusal(
                409,
                codes::STS_SCIM_0071,
                format!(
                    "The key id \"{kid}\" is already registered to another \
                     account, and a HOBA credential names its key by id \
                     alone — two accounts under one id would make which of \
                     them a signature authenticates depend on directory \
                     order. Choose another kid, or omit it and one is \
                     derived from the key."
                ),
            ));
        }
        if entry.is_none() {
            let dn = directory
                .create_person(
                    &NewPerson {
                        user_name: name,
                        invent: true,
                        by: None,
                    },
                    &|| true,
                )
                .map_err(|e| {
                    refusal(
                        if e.existing { 409 } else { 400 },
                        e.code.unwrap_or(codes::STS_SCIM_0072),
                        e.errors.join(" "),
                    )
                })?;
            entry = directory.person(&dn);
        }
        let unread = || {
            refusal(
                500,
                codes::STS_SCIM_0073,
                format!(
                    "The directory entry for {name} could not be read back."
                ),
            )
        };
        let mut entry = entry.ok_or_else(unread)?;
        let own = format!("{kid} ");
        let unwritten = |dn: &str, why: &str, code: Option<ErrorCode>| {
            let status = if why == "full" { 507 } else { 400 };
            refusal(
                status,
                code.unwrap_or(codes::STS_SCIM_0074),
                format!("The key could not be written to {dn} ({why})."),
            )
        };
        for _ in 0..ATTEMPTS {
            // What the directory writes itself is not written back to it.
            let mut held = entry.attributes.clone();
            held.retain(|k, _| {
                !["entrydn", "createtimestamp", "modifytimestamp"]
                    .contains(&k.to_lowercase().as_str())
            });
            let stored = held
                .keys()
                .find(|k| k.eq_ignore_ascii_case(HOBA_ATTRIBUTE))
                .cloned()
                .unwrap_or_else(|| HOBA_ATTRIBUTE.to_string());
            let keys = held.entry(stored).or_default();
            let before = keys.len();
            keys.retain(|v| !v.starts_with(&own));
            let replaced = keys.len() != before;
            keys.push(format!("{own}{}", encoded(der)));
            let writing = Writing {
                by: None,
                completes_create: false,
                derived_name: false,
            };
            let dn = entry.dn.clone();
            match directory.write_person(&entry, &held, writing, &|| true) {
                Ok(()) => return Ok(self.registered(name, kid, dn, replaced)),
                Err(WriteRefused::Changed) => {
                    entry = directory.person(&dn).ok_or_else(unread)?;
                }
                Err(WriteRefused::Full(code)) => {
                    return Err(unwritten(&dn, "full", code));
                }
                Err(WriteRefused::Protected(_)) => {
                    return Err(unwritten(&dn, "protected-field", None));
                }
                Err(WriteRefused::Dangling(code, _)) => {
                    return Err(unwritten(&dn, "dangling", code));
                }
                Err(WriteRefused::Roster(e) | WriteRefused::Other(e)) => {
                    return Err(unwritten(&dn, &e.why, e.code));
                }
            }
        }
        Err(refusal(
            409,
            codes::STS_SCIM_0074,
            format!(
                "The entry at {} changed each time the key was about to be \
                 written. Nothing was written: register it again.",
                entry.dn
            ),
        ))
    }

    fn registered(
        &self,
        name: &str,
        kid: &str,
        dn: String,
        replaced: bool,
    ) -> Registered {
        let how = if self.settings.opens_test_controls {
            "Nothing about this registration was authenticated, and the key \
             is "
            .to_string()
        } else {
            format!(
                "The registration was made from {name}'s own session, and \
                 the key is "
            )
        };
        let body = json!({
            "kid": kid,
            "username": name,
            "dn": dn,
            "algorithm": HOBA_ALG_RSA_SHA256,
            "attribute": HOBA_ATTRIBUTE,
            "note": format!(
                "Registered. {how}on the directory entry — an ldapsearch and \
                 /admin/users show it. Authenticate with Authorization: HOBA \
                 result=\"kid.challenge.nonce.sig\"."
            ),
        });
        Registered {
            kid: kid.to_string(),
            username: name.to_string(),
            dn,
            replaced,
            body,
        }
    }
}

fn encoded(der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    STANDARD.encode(der)
}

// The DER of a `PUBLIC KEY` PEM that sts-crypto reads a key from; nothing
// for a certificate, a private key or a body with no armour.
fn spki_of(pem: &str) -> Option<Vec<u8>> {
    let (_, rest) = pem.split_once("-----BEGIN PUBLIC KEY-----")?;
    let (body, _) = rest.split_once("-----END PUBLIC KEY-----")?;
    let body: String = body.split_ascii_whitespace().collect();
    let plain =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=');
    if body.is_empty() || !body.chars().all(plain) {
        return None;
    }
    let der = js::base64(&body);
    (!public_key_from_spki(&der).kind.is_empty()).then_some(der)
}
