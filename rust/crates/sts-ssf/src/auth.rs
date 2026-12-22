// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY READ A STREAM, AND WHO MAY CHANGE ONE (`ssf_auth.ts`, and
//! `common/ssf_scopes.ts` with it).
//!
//! Four credentials are taken, in this order: an OAuth access token, a GNAP
//! access token, HTTP Basic, and a TLS client certificate where no
//! `Authorization` header was sent. **What decides whether one is genuine
//! is the runtime's** ([`Credentials`]); what it may do here is decided in
//! this module, and a credential that was presented and not accepted is a
//! refusal, never a fall through to the next.
//!
//! The one exception is Node's: where the operation needs nothing
//! ([`Need::Open`]), a certificate that is not a receiver's is ignored,
//! because the connection carries it whatever is asked.

use std::fmt;
use std::future::Future;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_credentials::js::{self, Object};

use crate::owner::Principal;
use crate::ports::World;
use crate::text::field;

/// The password that is refused in every mode.
pub const REFUSED_PASSWORD: &str = "invalid";

/// The CAEP Interoperability Profile's read scope (section 2.7.3).
pub const PROFILE_READ: &str = "ssf.read";
/// The profile's manage scope, which includes read.
pub const PROFILE_MANAGE: &str = "ssf.manage";

/// What an operation needs of its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    /// Nothing: the transmitter's metadata.
    Open,
    Read,
    Write,
}

/// What a poll needs: a poll that acknowledges changes the queue.
#[tracing::instrument(level = "debug", skip_all)]
pub fn need_of_poll(body: &Json) -> Need {
    let acks = body["ack"].as_array().is_some_and(|a| !a.is_empty());
    let errs = match &body["setErrs"] {
        Json::Object(map) => !map.is_empty(),
        Json::Array(all) => !all.is_empty(),
        _ => false,
    };
    if acks || errs {
        Need::Write
    } else {
        Need::Read
    }
}

/// `X-Iya-Pep-Name`: the remote PEP a receiver says it is. `Err` is a
/// header that is no PEP's name (STS-SSF-0163); several headers are joined
/// with a comma, which no name holds.
#[tracing::instrument(level = "debug", skip_all)]
pub fn pep_member(header: Option<&str>) -> Result<String, AuthRefusal> {
    let Some(name) = header else {
        return Ok(String::new());
    };
    let legal = |c: u8| c.is_ascii_alphanumeric() || b"._-".contains(&c);
    if (1..=128).contains(&name.len()) && name.bytes().all(legal) {
        return Ok(name.to_string());
    }
    Err(AuthRefusal {
        code: codes::STS_SSF_0163,
        status: 400,
        err: "invalid_request".into(),
        description: "X-Iya-Pep-Name is not a PEP name. It is one token of \
                      1 to 128 letters, digits, \".\", \"_\" or \"-\", the \
                      name this PEP registered as. Omit the header to use \
                      the untagged stream."
            .into(),
        headers: Vec::new(),
    })
}

/// The Shared Signals scopes of a realm: the two an operator names and the
/// profile's two, which are always understood.
#[derive(Clone, Copy)]
pub struct Scopes<'a> {
    world: World<'a>,
}

impl<'a> Scopes<'a> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(world: World<'a>) -> Scopes<'a> {
        Scopes { world }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn configured_read(&self) -> String {
        self.world.text("ssf.authScopeRead", PROFILE_READ)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn configured_write(&self) -> String {
        self.world.text("ssf.authScopeWrite", PROFILE_MANAGE)
    }

    /// Every scope these endpoints understand, the configured ones first.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn published(&self) -> Vec<String> {
        distinct([
            self.configured_read(),
            self.configured_write(),
            PROFILE_READ.to_string(),
            PROFILE_MANAGE.to_string(),
        ])
    }

    fn grants(&self, name: &str, need: Need) -> bool {
        // A name configured for both is the write scope: write includes
        // read. The profile's read scope never becomes more.
        if name == PROFILE_READ {
            return need == Need::Read;
        }
        if name == PROFILE_MANAGE || name == self.configured_write() {
            return true;
        }
        name == self.configured_read() && need == Need::Read
    }

    /// The published names that grant a permission.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn names_granting(&self, need: Need) -> Vec<String> {
        let mut out = self.published();
        out.retain(|one| self.grants(one, need));
        out
    }

    /// Whether held scopes cover what is needed; nothing needed is covered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn covers(&self, held: &[String], need: Need) -> bool {
        need == Need::Open || held.iter().any(|one| self.grants(one, need))
    }

    /// Whether a declaration covers everything a scope permits.
    fn declaration_covers(&self, declared: &[String], scope: &str) -> bool {
        let wanted: Vec<Need> = [Need::Read, Need::Write]
            .into_iter()
            .filter(|need| self.grants(scope, *need))
            .collect();
        !wanted.is_empty()
            && wanted.iter().all(|need| self.covers(declared, *need))
    }
}

fn distinct(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for one in names {
        if !one.is_empty() && !out.contains(&one) {
            out.push(one);
        }
    }
    out
}

fn split(scope: &str) -> Vec<String> {
    distinct(scope.split(js::is_space).map(str::to_string))
}

/// What came of the access token under `Bearer` or `DPoP`.
#[derive(Clone, Debug)]
pub enum TokenAnswer {
    /// Not presented acceptably: a proof, a binding, a header. The answer
    /// is the verifier's, and so is its code where it has one.
    Refused {
        code: Option<ErrorCode>,
        status: u16,
        description: String,
        headers: Vec<(String, String)>,
    },
    /// No token this service issued, or one that does not verify.
    Unverified,
    /// Verified, live, and its sender constraint met.
    Verified { claims: Object, dpop: bool },
}

/// A GNAP access token that was accepted.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GnapToken {
    pub instance_id: String,
    pub format: String,
    /// How its key was proved.
    pub method: String,
    /// The resource servers it was issued for.
    pub rs_identifiers: Vec<String>,
    /// The access it holds (RFC 9635 section 8).
    pub access: Json,
}

/// What came of the GNAP access token.
#[derive(Clone, Debug)]
pub enum GnapAnswer {
    /// This process cannot judge one.
    Unjudged,
    /// The proof could not be confirmed unused across the cluster.
    Unspent,
    /// Nothing usable was presented.
    Missing,
    /// The proof was used before, or could not be spent.
    ProofRefused {
        code: Option<ErrorCode>,
        why: String,
    },
    Refused {
        code: Option<ErrorCode>,
        why: String,
        err: String,
    },
    Accepted(GnapToken),
}

/// What came of a username and password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordAnswer {
    /// Verified, or in development accepted. The name is the app
    /// password's, where one was used.
    Accepted {
        app_password: Option<String>,
    },
    /// The reserved password.
    Reserved,
    /// The person must present a second factor, which Basic cannot carry.
    SecondFactor,
    Refused,
}

/// The holder of a client certificate that is an identity here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertificateHolder {
    /// `application`, `person`, …
    pub kind: String,
    pub name: String,
    pub serial_hex: String,
    pub fingerprint: String,
    /// Known by being stored on the entry, rather than issued here.
    pub stored: bool,
    /// How it is known, in words.
    pub why: String,
}

/// What came of the client certificate on the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateAnswer {
    /// None was presented and verified, or it is nobody's here and nobody
    /// claims it is.
    Absent,
    Revoked {
        code: Option<ErrorCode>,
        why: String,
    },
    /// From an outside authority, and on no entry.
    NotStored,
    /// From an outside authority, and on more than one entry.
    StoredTwice,
    /// Issued here and not accepted.
    Refused {
        why: String,
    },
    Held(CertificateHolder),
}

/// The realm's verifiers, asked about ONE request. The request is the
/// implementation's; nothing of a credential passes through here but what
/// was presented under Basic.
///
/// A method that cannot answer refuses: there is no answer here that means
/// "accepted, but not checked".
pub trait Credentials: Send + Sync {
    /// The access token on the request. It spends a DPoP proof, and
    /// verifying a signature is CPU work.
    fn access_token(&self) -> impl Future<Output = TokenAnswer> + Send;

    /// The GNAP access token on the request, its proof spent. CPU work.
    fn gnap_token(&self) -> impl Future<Output = GnapAnswer> + Send;

    /// `accessCovers(access, [wanted])`: whether an access list holds one
    /// right.
    fn gnap_covers(&self, access: &Json, wanted: &Json) -> bool;

    /// Whether this door is closed to this name from this address after
    /// too many failures.
    fn door_blocked(&self, user: &str) -> impl Future<Output = bool> + Send;

    /// A password, checked as this realm's mode checks one. CPU work.
    fn password(
        &self,
        user: &str,
        password: &str,
    ) -> impl Future<Output = PasswordAnswer> + Send;

    /// What the password came to, for the door.
    fn door_result(
        &self,
        user: &str,
        accepted: bool,
    ) -> impl Future<Output = ()> + Send;

    /// Whether this person holds Admin Write in the realm.
    fn admin_write(&self, user: &str) -> impl Future<Output = bool> + Send;

    /// The client certificate the connection was authorized with.
    fn certificate(&self) -> impl Future<Output = CertificateAnswer> + Send;

    /// Whether the holder's entry still lists the certificate.
    fn still_held(
        &self,
        holder: &CertificateHolder,
    ) -> impl Future<Output = bool> + Send;

    /// The scopes a client's `oauthAllowedScope` declares; none for a
    /// client that is not there or could not be read.
    fn declared_scopes(
        &self,
        client: &str,
    ) -> impl Future<Output = Option<Vec<String>>> + Send;

    /// `rolePermissions.narrowScope()`: of these scopes, those the
    /// application's roles authorize.
    fn narrow_scope(
        &self,
        scopes: &[String],
        application: &str,
    ) -> impl Future<Output = Vec<String>> + Send;
}

/// What the realm's mode says of these endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthMode {
    /// `mode.gatesSharedSignals()`.
    pub gates_shared_signals: bool,
    /// `mode.verifiesCredentials()`.
    pub verifies_credentials: bool,
    /// `mode.restrictsUnscopedPeople()`.
    pub restricts_unscoped_people: bool,
}

/// How a caller authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Bearer,
    Dpop,
    Gnap,
    Basic,
    ClientCertificate,
    Anonymous,
}

impl Scheme {
    #[tracing::instrument(level = "debug")]
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Bearer => "bearer",
            Scheme::Dpop => "dpop",
            Scheme::Gnap => "gnap",
            Scheme::Basic => "basic",
            Scheme::ClientCertificate => "clientcert",
            Scheme::Anonymous => "anonymous",
        }
    }
}

/// A caller that may do what it asked to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub scheme: Scheme,
    /// Whose streams it reaches; '' for nobody.
    pub principal: String,
    pub scopes: Vec<String>,
    /// What a stream it makes is owned as.
    pub who: Principal,
    pub note: String,
}

/// A caller that may not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthRefusal {
    pub code: ErrorCode,
    pub status: u16,
    pub err: String,
    pub description: String,
    /// `WWW-Authenticate` once for each challenge, or the verifier's own.
    pub headers: Vec<(String, String)>,
}

/// What a request presents, as far as this module reads it.
#[derive(Clone, Default)]
pub struct Request {
    /// The `Authorization` header; '' for none.
    pub authorization: String,
    /// `baseUrlOf(req)`.
    pub base_url: String,
    /// The path asked for, for an audit row.
    pub target: String,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("authorization", &self.scheme())
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl Request {
    fn scheme(&self) -> String {
        self.authorization
            .split(' ')
            .next()
            .unwrap_or("")
            .to_lowercase()
    }
}

/// `SCHEMES`: each one's id and `spec_urn`.
const SCHEMES: [(&str, &str); 4] = [
    ("oauth", "urn:ietf:rfc:6749"),
    ("basic", "urn:ietf:rfc:7617"),
    ("gnap", "urn:ietf:rfc:9635"),
    ("clientcert", "urn:ietf:rfc:8705"),
];

/// The turnstile of one realm.
pub struct Gate<'a, C: Credentials> {
    pub world: World<'a>,
    pub mode: AuthMode,
    pub credentials: &'a C,
}

/// The schemes the transmitter's metadata offers
/// (`authorization_schemes`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn schemes_for_metadata(world: World<'_>) -> Json {
    SCHEMES
        .iter()
        .filter(|(id, _)| offered(world, id))
        .map(|(_, urn)| json!({ "spec_urn": urn }))
        .collect()
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn offered(world: World<'_>, id: &str) -> bool {
    let key = match id {
        "basic" => "ssf.authBasic",
        "gnap" => "gnap.enabled",
        "clientcert" => "ssf.authClientCert",
        _ => return true,
    };
    world.settings.value(key) != Json::Bool(false)
}

fn quoted_or(names: &[String], between: &str) -> String {
    names.join(&format!("\"{between}\""))
}

/// The user and password of a Basic credential: '' where there is none.
fn basic_pair(authorization: &str) -> (String, String) {
    // With no space, all of it: `header.slice(header.indexOf(' ') + 1)`.
    let encoded = authorization
        .split_once(' ')
        .map_or(authorization, |(_, rest)| rest);
    let bytes = sts_crypto::b64::decode_as_node(js::trim(encoded));
    let text = String::from_utf8_lossy(&bytes).into_owned();
    match text.split_once(':') {
        Some((user, password)) => (user.to_string(), password.to_string()),
        None => (text, String::new()),
    }
}

/// `principalOfClaims()`: a client acting for itself is its client id.
#[tracing::instrument(level = "debug", skip_all)]
pub fn principal_of_claims(claims: &Object) -> String {
    let sub = field(claims, "sub");
    let client = field(claims, "client_id");
    let itself = sub == client
        || sub.strip_prefix("urn:sts:client:") == Some(client.as_str());
    if sub.is_empty() || (!client.is_empty() && itself) {
        client
    } else {
        sub
    }
}

type Decision = Result<Caller, AuthRefusal>;

impl<C: Credentials> Gate<'_, C> {
    /// `authenticate(req, need)`.
    #[tracing::instrument(level = "debug", skip_all, fields(need = ?need))]
    pub async fn authenticate(&self, req: &Request, need: Need) -> Decision {
        match req.scheme().as_str() {
            "bearer" | "dpop" => return self.oauth(need).await,
            "gnap" => return self.gnap(req, need).await,
            "basic" => return self.basic(req).await,
            "" => {
                let found = self.certificate(req, need).await;
                if let Some(decision) = found {
                    return decision;
                }
            }
            // A scheme nobody offers authenticates nobody.
            _ => {}
        }
        let scopes = self.scopes();
        if !self.mode.gates_shared_signals {
            return Ok(Caller {
                scheme: Scheme::Anonymous,
                principal: String::new(),
                scopes: vec![
                    scopes.configured_read(),
                    scopes.configured_write(),
                ],
                who: Principal::Software,
                note: "authentication is turned off".into(),
            });
        }
        if need == Need::Open {
            return Ok(Caller {
                scheme: Scheme::Anonymous,
                principal: String::new(),
                scopes: Vec::new(),
                who: Principal::Software,
                note: "this endpoint is open \u{2014} a receiver has to be \
                       able to read what the endpoints are before it can \
                       authenticate to one"
                    .into(),
            });
        }
        Err(self.nothing_presented(req))
    }

    fn scopes(&self) -> Scopes<'_> {
        Scopes { world: self.world }
    }

    /// `challenges(req, need)`: GNAP's names the grant endpoint, so it
    /// needs the request.
    fn challenges(
        &self,
        req: Option<&Request>,
        need: Need,
    ) -> Vec<(String, String)> {
        let named = match need {
            Need::Open => self.scopes().published(),
            other => self.scopes().names_granting(other),
        };
        let mut all = vec![format!(
            "Bearer realm=\"ssf\", scope=\"{}\"",
            named.join(" ")
        )];
        if offered(self.world, "basic") {
            all.push("Basic realm=\"ssf\", charset=\"UTF-8\"".into());
        }
        if let Some(req) = req.filter(|_| offered(self.world, "gnap")) {
            all.push(format!("GNAP as_uri=\"{}/gnap\"", req.base_url));
        }
        all.into_iter()
            .map(|one| ("WWW-Authenticate".to_string(), one))
            .collect()
    }

    fn unauthenticated(
        &self,
        code: ErrorCode,
        req: Option<&Request>,
        description: impl Into<String>,
    ) -> AuthRefusal {
        AuthRefusal {
            code,
            status: 401,
            err: "authentication_failed".into(),
            description: description.into(),
            headers: self.challenges(req, Need::Open),
        }
    }

    fn denied(
        &self,
        code: ErrorCode,
        req: Option<&Request>,
        need: Need,
        description: impl Into<String>,
    ) -> AuthRefusal {
        AuthRefusal {
            code,
            status: 403,
            err: "access_denied".into(),
            description: description.into(),
            headers: self.challenges(req, need),
        }
    }

    async fn oauth(&self, need: Need) -> Decision {
        let (claims, dpop) = match self.credentials.access_token().await {
            TokenAnswer::Verified { claims, dpop } => (claims, dpop),
            TokenAnswer::Refused {
                code,
                status,
                description,
                headers,
            } => {
                let described = if description.is_empty() {
                    "This access token could not be accepted.".into()
                } else {
                    description
                };
                return Err(AuthRefusal {
                    code: code.unwrap_or(codes::STS_SSF_0002),
                    status: if status == 0 { 401 } else { status },
                    err: "authentication_failed".into(),
                    description: described,
                    headers,
                });
            }
            TokenAnswer::Unverified => {
                return Err(self.unauthenticated(
                    codes::STS_SSF_0003,
                    None,
                    "This access token was not issued by this service, or \
                     its signature does not verify against the key at \
                     /oauth2/jwks. A scope on a token nobody verified is a \
                     permission its holder wrote for themselves, and these \
                     endpoints decide what this transmitter delivers to \
                     whom. Get a token from this service's token endpoint \
                     with any grant.",
                ));
            }
        };
        if claims.get("typ").and_then(Json::as_str) != Some("Bearer") {
            return Err(self.unauthenticated(
                codes::STS_SSF_0004,
                None,
                format!(
                    "This is a \"{}\" token, not an access token. Every \
                     token this service issues is signed with the same key, \
                     so the typ claim is the only thing that tells a \
                     refresh token or an ID Token apart from the access \
                     token these endpoints need.",
                    js::string_or(claims.get("typ"), "unknown")
                ),
            ));
        }
        let scope = field(&claims, "scope");
        let held = split(&scope);
        if !self.scopes().covers(&held, need) {
            let carries = if scope.is_empty() {
                "no scope at all".to_string()
            } else {
                format!("the scope(s) \"{scope}\"")
            };
            let accepted = self.scopes().names_granting(need);
            return Err(self.denied(
                codes::STS_SSF_0005,
                None,
                need,
                format!(
                    "This access token carries {carries} and this operation \
                     needs one of \"{}\". Write includes read. A read scope \
                     reads a stream, its status and its poll queue, and a \
                     write scope changes what this transmitter delivers and \
                     to whom, including acknowledging polled events (ack, \
                     setErrs). Ask for the one you need, as a client whose \
                     oauthAllowedScope declares that permission.",
                    quoted_or(&accepted, ", ")
                ),
            ));
        }
        let client = field(&claims, "client_id");
        self.still_declared(&client, &held, need).await?;
        let principal = principal_of_claims(&claims);
        let who = if !principal.is_empty() && principal != client {
            Principal::Person {
                sub: principal.clone(),
                client,
            }
        } else {
            Principal::Software
        };
        Ok(Caller {
            scheme: if dpop { Scheme::Dpop } else { Scheme::Bearer },
            principal,
            scopes: held,
            who,
            note: String::new(),
        })
    }

    /// `undeclaredRefusal()`: a scope is honoured only while the client
    /// still declares it. Answers the declaration.
    async fn still_declared(
        &self,
        client: &str,
        held: &[String],
        need: Need,
    ) -> Result<Vec<String>, AuthRefusal> {
        let found = self.credentials.declared_scopes(client).await;
        let declared = found.unwrap_or_default();
        if self.scopes().covers(held, need)
            && self.scopes().covers(&declared, need)
        {
            return Ok(declared);
        }
        Err(self.denied(
            codes::STS_SSF_0107,
            None,
            need,
            format!(
                "This token carries a Shared Signals scope this operation \
                 needs, and the client it was issued to, \"{client}\", no \
                 longer declares that permission in its oauthAllowedScope. \
                 A read stays honoured while a read or a write scope stays \
                 declared, because write includes read; a write stays \
                 honoured while a write scope stays declared. Removing the \
                 declaration from the application cuts off tokens already \
                 issued."
            ),
        ))
    }

    fn gnap_covers(&self, access: &Json, need: Need) -> bool {
        let named = self
            .scopes()
            .names_granting(need)
            .into_iter()
            .any(|name| self.credentials.gnap_covers(access, &name.into()));
        let actions: &[&str] = match need {
            Need::Read => &["read", "write"],
            _ => &["write"],
        };
        named || actions.iter().any(|one| self.gnap_action(access, one))
    }

    fn gnap_action(&self, access: &Json, action: &str) -> bool {
        let wanted = json!({ "type": "ssf", "actions": [action] });
        self.credentials.gnap_covers(access, &wanted)
    }

    fn gnap_held(&self, access: &Json) -> Vec<String> {
        let scopes = self.scopes();
        let mut held = scopes.published();
        held.retain(|name| {
            self.credentials.gnap_covers(access, &name.as_str().into())
        });
        for (action, name) in [
            ("read", scopes.configured_read()),
            ("write", scopes.configured_write()),
        ] {
            if self.gnap_action(access, action) && !held.contains(&name) {
                held.push(name);
            }
        }
        held
    }

    async fn gnap(&self, req: &Request, need: Need) -> Decision {
        // As Node: the challenge names the request, the error is the
        // token's.
        let refused = |code, description: String, err: &str| AuthRefusal {
            err: err.to_string(),
            ..self.unauthenticated(code, Some(req), description)
        };
        const TOKEN: &str = "invalid_token";
        if !offered(self.world, "gnap") {
            return Err(self.unauthenticated(
                codes::STS_SSF_0077,
                Some(req),
                "The GNAP scheme is not offered on these endpoints because \
                 GNAP is switched off in this realm (gnap.enabled). The \
                 WWW-Authenticate header says what to send instead.",
            ));
        }
        let could_not = "This GNAP access token could not be accepted";
        let token = match self.credentials.gnap_token().await {
            GnapAnswer::Accepted(token) => token,
            GnapAnswer::Unjudged => {
                return Err(self.unauthenticated(
                    codes::STS_SSF_0077,
                    Some(req),
                    "The GNAP scheme cannot be judged in this process.",
                ));
            }
            GnapAnswer::Unspent => {
                return Err(refused(
                    codes::STS_SSF_0099,
                    "This GNAP key proof could not be confirmed unused \
                     across the cluster: the request did not reach the step \
                     that spends it."
                        .into(),
                    TOKEN,
                ));
            }
            GnapAnswer::Missing => {
                let why = format!("{could_not}.");
                return Err(refused(codes::STS_SSF_0078, why, TOKEN));
            }
            GnapAnswer::ProofRefused { code, why } => {
                let why = if why.is_empty() {
                    "its key proof could not be spent"
                } else {
                    &why
                };
                return Err(refused(
                    code.unwrap_or(codes::STS_SSF_0099),
                    format!("{could_not}: {why}"),
                    TOKEN,
                ));
            }
            GnapAnswer::Refused { code, why, err } => {
                return Err(refused(
                    code.unwrap_or(codes::STS_SSF_0078),
                    format!("{could_not}: {why}"),
                    if err.is_empty() { TOKEN } else { &err },
                ));
            }
        };
        let scopes = self.scopes();
        if !token.rs_identifiers.is_empty() {
            let why = format!(
                "This GNAP access token was issued for the resource server \
                 \"{}\", and this transmitter is not it. Ask the grant \
                 endpoint for a token whose access names \"{}\" and no \
                 resource server.",
                quoted_or(&token.rs_identifiers, ", "),
                quoted_or(&scopes.published(), " or ")
            );
            return Err(refused(codes::STS_SSF_0079, why, TOKEN));
        }
        if need != Need::Open && !self.gnap_covers(&token.access, need) {
            let action = if need == Need::Read { "read" } else { "write" };
            return Err(self.denied(
                codes::STS_SSF_0080,
                Some(req),
                need,
                format!(
                    "This GNAP access token's access does not include \
                     \"{}\". Write includes read. Ask for one as a reference \
                     string, or as an object of type \"ssf\" with the \
                     \"{action}\" action.",
                    quoted_or(&scopes.names_granting(need), " or ")
                ),
            ));
        }
        let mut held = self.gnap_held(&token.access);
        let instance = token.instance_id;
        let declared = self.still_declared(&instance, &held, need).await?;
        held.retain(|name| scopes.declaration_covers(&declared, name));
        Ok(Caller {
            scheme: Scheme::Gnap,
            principal: instance,
            scopes: held,
            who: Principal::Software,
            note: format!(
                "GNAP access token ({}, proofed by {})",
                token.format, token.method
            ),
        })
    }

    async fn basic(&self, req: &Request) -> Decision {
        let refused = |code, description: String| {
            Err(self.unauthenticated(code, None, description))
        };
        if !offered(self.world, "basic") {
            return refused(
                codes::STS_SSF_0006,
                "HTTP Basic is not offered on these endpoints \
                 (ssf.authBasic is off). Present an OAuth 2.0 access token \
                 carrying the read scope (ssf.read) or the write scope \
                 (ssf.manage), which includes read; the WWW-Authenticate \
                 header says what to send."
                    .into(),
            );
        }
        let verifies = self.mode.verifies_credentials;
        let (user, password) = basic_pair(&req.authorization);
        if user.is_empty() {
            let checked = if verifies {
                "the password is verified against the person's directory \
                 entry."
                    .to_string()
            } else {
                format!(
                    "this realm, in development mode, accepts any username \
                     with any password except \"{REFUSED_PASSWORD}\"."
                )
            };
            return refused(
                codes::STS_SSF_0007,
                format!(
                    "The Basic credential did not decode to \
                     \"user:password\". It is base64 of those two joined by \
                     a colon, and {checked}"
                ),
            );
        }
        if self.credentials.door_blocked(&user).await {
            return refused(
                codes::STS_SSF_0156,
                "Too many failed attempts. Wait and try again.".into(),
            );
        }
        let answer = self.credentials.password(&user, &password).await;
        let accepted = matches!(answer, PasswordAnswer::Accepted { .. });
        self.credentials.door_result(&user, accepted).await;
        let failed = "Authentication failed. In product mode a Basic \
                      credential is verified against the hashed userPassword \
                      on the person's directory entry, and a person with \
                      none cannot authenticate at all.";
        let app_password = match answer {
            PasswordAnswer::Accepted { app_password } => app_password,
            PasswordAnswer::Reserved => {
                return refused(
                    codes::STS_SSF_0008,
                    format!(
                        "The password \"{REFUSED_PASSWORD}\" is reserved \
                         and always refused, so that a wrong-credential \
                         path exists at all. In development mode every \
                         other password for every username is accepted."
                    ),
                );
            }
            PasswordAnswer::SecondFactor => {
                return refused(codes::STS_AUTHN_0213, failed.into());
            }
            PasswordAnswer::Refused => {
                return refused(codes::STS_SSF_0009, failed.into());
            }
        };
        if self.mode.restricts_unscoped_people
            && !self.credentials.admin_write(&user).await
        {
            return Err(AuthRefusal {
                code: codes::STS_SSF_0157,
                status: 403,
                err: "authentication_failed".into(),
                description: "This credential carries no scope, and the \
                              person it names does not hold Admin Write. \
                              Use an OAuth access token."
                    .into(),
                headers: Vec::new(),
            });
        }
        let note = match app_password {
            Some(name) => {
                format!(
                    "HTTP Basic (an app password, \"{name}\", was verified)"
                )
            }
            None if verifies => "HTTP Basic (the password was verified)".into(),
            None => "HTTP Basic (no password was checked)".into(),
        };
        let scopes = self.scopes();
        Ok(Caller {
            scheme: Scheme::Basic,
            principal: user.clone(),
            scopes: vec![scopes.configured_read(), scopes.configured_write()],
            who: Principal::Basic { name: user },
            note,
        })
    }

    /// `attemptClientCertificate()`. None is "no certificate decided this",
    /// and where the operation needs nothing only an accepted one does.
    async fn certificate(&self, req: &Request, need: Need) -> Option<Decision> {
        if !offered(self.world, "clientcert") {
            return None;
        }
        let decision = self.judge_certificate(req, need).await?;
        (need != Need::Open || decision.is_ok()).then_some(decision)
    }

    async fn judge_certificate(
        &self,
        req: &Request,
        need: Need,
    ) -> Option<Decision> {
        let refused = |code, description: String| {
            Some(Err(self.unauthenticated(code, Some(req), description)))
        };
        let on_this = "The TLS client certificate on this connection";
        let holder = match self.credentials.certificate().await {
            CertificateAnswer::Absent => return None,
            CertificateAnswer::Revoked { code, why } => {
                self.record_revoked(req, code, &why);
                let why = if why.is_empty() { "revoked" } else { &why };
                return refused(
                    codes::STS_SSF_0150,
                    format!(
                        "{on_this} was refused on revocation ({why}), so it \
                         authenticates no receiver. Present a certificate \
                         this realm issued to your application and has not \
                         revoked, or an access token."
                    ),
                );
            }
            CertificateAnswer::StoredTwice => {
                return refused(
                    codes::STS_SSF_0152,
                    format!(
                        "{on_this} is from an outside certificate authority \
                         and is stored on more than one entry here, so it \
                         names no receiver. Store it on the application's \
                         entry alone. Or present an access token."
                    ),
                );
            }
            CertificateAnswer::NotStored => {
                return refused(
                    codes::STS_SSF_0151,
                    format!(
                        "{on_this} is from an outside certificate authority \
                         and is not stored on any entry here. An outside \
                         certificate authenticates a receiver only when it \
                         is stored, byte for byte, in userCertificate on \
                         that application's entry; a renewed certificate is \
                         stored again. Or present an access token."
                    ),
                );
            }
            CertificateAnswer::Refused { why } => {
                let why = if why.is_empty() {
                    "it is not an identity here".to_string()
                } else {
                    why
                };
                return refused(
                    codes::STS_SSF_0147,
                    not_a_receiver(on_this, &why),
                );
            }
            CertificateAnswer::Held(holder) => holder,
        };
        let name = holder.name.clone();
        if holder.kind != "application" || name.is_empty() {
            let kind = if holder.kind.is_empty() {
                "holder"
            } else {
                &holder.kind
            };
            let why = format!(
                "it was issued to the {kind} \"{name}\", and a receiver \
                 authenticated by its certificate is an application"
            );
            return refused(codes::STS_SSF_0147, not_a_receiver(on_this, &why));
        }
        if !self.credentials.still_held(&holder).await {
            return refused(
                codes::STS_SSF_0148,
                format!(
                    "{on_this} was issued to the application \"{name}\" \
                     (serial {}), and its record no longer lists it \
                     \u{2014} it was taken off or replaced. A certificate \
                     the application does not hold is not its credential.",
                    holder.serial_hex
                ),
            );
        }
        let mut scopes = Vec::new();
        if need != Need::Open {
            match self.application_scopes(req, need, &name).await {
                Ok(held) => scopes = held,
                Err(refusal) => return Some(Err(refusal)),
            }
        }
        let known = if holder.stored {
            format!("SHA-256 {}", holder.fingerprint)
        } else {
            format!("serial {}", holder.serial_hex)
        };
        let why = if holder.why.is_empty() {
            "issued by this realm"
        } else {
            &holder.why
        };
        Some(Ok(Caller {
            scheme: Scheme::ClientCertificate,
            principal: name,
            scopes,
            who: Principal::Software,
            note: format!("TLS client certificate ({known}, {why})"),
        }))
    }

    /// A certificate holds what a token for the application would be
    /// issued: what its entry declares, narrowed by its roles.
    async fn application_scopes(
        &self,
        req: &Request,
        need: Need,
        name: &str,
    ) -> Result<Vec<String>, AuthRefusal> {
        let published = self.scopes().published();
        let mut declared = self
            .credentials
            .declared_scopes(name)
            .await
            .unwrap_or_default();
        declared.retain(|one| published.contains(one));
        let held = if declared.is_empty() {
            Vec::new()
        } else {
            self.credentials.narrow_scope(&declared, name).await
        };
        if self.scopes().covers(&held, need) {
            return Ok(held);
        }
        let has = if declared.is_empty() {
            "declares no Shared Signals scope in its oauthAllowedScope".into()
        } else {
            let authorized = if held.is_empty() {
                "none of them".to_string()
            } else {
                format!("only {}", held.join(" "))
            };
            format!(
                "declares {} and is authorized {authorized} by its roles",
                declared.join(", ")
            )
        };
        let accepted = self.scopes().names_granting(need);
        Err(self.denied(
            codes::STS_SSF_0149,
            Some(req),
            need,
            format!(
                "The TLS client certificate authenticates the application \
                 \"{name}\", which {has}, and this operation needs one of \
                 \"{}\". Write includes read. A certificate holds what a \
                 token for the application would be issued: the scope \
                 declared on the application, and the application a member \
                 of SSF_READ or SSF_MANAGE.",
                quoted_or(&accepted, ", ")
            ),
        ))
    }

    fn record_revoked(
        &self,
        req: &Request,
        code: Option<ErrorCode>,
        why: &str,
    ) {
        self.world.audit.record(crate::ports::AuditRow {
            action: "protocol.failure",
            protocol: "SSF",
            target: req.target.clone(),
            summary: format!(
                "a verified client certificate was not accepted as a \
                 Shared Signals receiver credential: {why}"
            ),
            detail: Object::new(),
            code: Some(code.unwrap_or(codes::STS_PKI_0118)),
        });
    }

    fn nothing_presented(&self, req: &Request) -> AuthRefusal {
        let basic = offered(self.world, "basic");
        let certificate = if offered(self.world, "clientcert") {
            ", or a TLS client certificate this realm issued to your \
             application"
        } else {
            ""
        };
        let ways = if self.mode.verifies_credentials {
            let person = if basic {
                ", or a directory person's username and password over Basic"
            } else {
                ""
            };
            format!(
                "Send an access token from this service's own token endpoint \
                 with the read scope (ssf.read) or the write scope \
                 (ssf.manage), which includes read{person}{certificate}."
            )
        } else {
            let person = if basic {
                format!(
                    ", or any username with any password but \
                     \"{REFUSED_PASSWORD}\" over Basic"
                )
            } else {
                String::new()
            };
            format!(
                "Any scheme in the WWW-Authenticate headers will do and \
                 each is permissive: an access token from this service's \
                 own token endpoint with the read scope (ssf.read) or the \
                 write scope (ssf.manage), which includes \
                 read{person}{certificate}."
            )
        };
        self.unauthenticated(
            codes::STS_SSF_0010,
            Some(req),
            format!(
                "These endpoints decide what this transmitter delivers and \
                 to whom, so they require a credential. {ways} The \
                 transmitter configuration at /.well-known/ssf-configuration \
                 lists the schemes and is readable without a credential for \
                 exactly that reason."
            ),
        )
    }
}

fn not_a_receiver(on_this: &str, why: &str) -> String {
    format!(
        "{on_this} does not authenticate a Shared Signals receiver here: \
         {why}. A receiver presents a TLS client certificate this realm \
         issued to its application, or an access token."
    )
}

#[cfg(test)]
mod tests {
    use super::basic_pair;

    #[test]
    fn a_basic_credential_is_base64_of_a_pair() {
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(basic_pair("Basic YTpiOmM="), pair("a", "b:c"));
        assert_eq!(basic_pair("Basic YTo/Pz8+"), pair("a", "???>"));
        for none in ["Basic ", "Basic !!"] {
            assert_eq!(basic_pair(none), pair("", ""), "{none}");
        }
        // The scheme alone is itself read as base64, as Node reads it.
        assert_eq!(basic_pair("Basic"), pair("\u{5}\u{fffd}\"", ""));
        assert_eq!(basic_pair("Basic Y T"), pair("a", ""));
    }
}
