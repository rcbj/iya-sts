// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! RFC 7591 section 2.3's software statement (`software_statement.ts`): a
//! signed document that says what a piece of software is, whoever installs
//! it. A trusted one's claims win over the registration it came with; one
//! taken unverified never does.
//!
//! A statement is trusted by its SIGNATURE and by whose it is: this realm's
//! own, typed so that none of its other tokens is one, or a publisher's, an
//! application an administrator declared the issuer on.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::Settings;
use sts_crypto::jws::{verify_jws, ClaimChecks};
use sts_crypto::keys::KeyPolicy;
use sts_registers::applications::registration::StatementFacts;
use sts_registers::applications::ApplicationRegistry;

use crate::client_auth::{jwt_error_text, ClientAuth, RegisteredKey};
use crate::js::{string_of, to_number};
use crate::jwt_access_token::JwtAccessTokens;
use crate::registration_rules::check_document;
use crate::token_endpoint::Signer;

/// The `typ` a statement this service issues carries.
pub const TYPE: &str = "software-statement+jwt";
/// RFC 7519's claims, which describe the statement and not the software.
pub const JWT_CLAIMS: [&str; 7] =
    ["iss", "sub", "aud", "exp", "nbf", "iat", "jti"];
/// What the server assigns, which a statement cannot choose.
pub const SERVER_MEMBERS: [&str; 7] = [
    "client_id",
    "client_secret",
    "client_id_issued_at",
    "client_secret_expires_at",
    "registration_access_token",
    "registration_client_uri",
    "software_statement",
];

const INVALID: &str = "invalid_software_statement";
const UNAPPROVED: &str = "unapproved_software_statement";

type Meta = Map<String, Json>;

/// A refused statement, in section 3.2.2's vocabulary.
#[derive(Debug, Clone, PartialEq)]
pub struct StatementRefusal {
    pub code: ErrorCode,
    pub error: &'static str,
    pub description: String,
}

/// A registration with its statement applied.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Resolved {
    pub metadata: Meta,
    /// `None` where the document carried none.
    pub statement: Option<StatementFacts>,
}

/// What verifies a statement.
#[derive(Clone)]
pub struct SoftwareStatements {
    pub settings: Arc<Settings>,
    pub applications: Arc<ApplicationRegistry>,
    /// Whose keys a publisher signs with, and what says one may be used.
    pub auth: Arc<ClientAuth>,
    pub signer: Arc<dyn Signer>,
}

fn invalid<T>(
    code: ErrorCode,
    description: impl Into<String>,
) -> Result<T, StatementRefusal> {
    Err(StatementRefusal {
        code,
        error: INVALID,
        description: description.into(),
    })
}

fn unapproved<T>(
    code: ErrorCode,
    description: impl Into<String>,
) -> Result<T, StatementRefusal> {
    Err(StatementRefusal {
        code,
        error: UNAPPROVED,
        description: description.into(),
    })
}

/// `metadataFrom()`: the claims that are client metadata.
fn metadata_from(claims: &Meta) -> Meta {
    claims
        .iter()
        .filter(|(name, _)| {
            !JWT_CLAIMS.contains(&name.as_str())
                && !SERVER_MEMBERS.contains(&name.as_str())
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

struct Decoded {
    header: Json,
    claims: Meta,
}

/// `decode()`: the three segments read, and nothing believed.
fn decode(statement: &str) -> Result<Decoded, StatementRefusal> {
    let parts = statement.split('.').count();
    if parts == 5 {
        return invalid(
            codes::STS_OAUTH_0300,
            "this software statement is a JWE. RFC 7591 section 2.3 requires \
             a statement to be signed or MACed using JWS; an encrypted one is \
             not defined, and nothing in it is secret — it is shipped with \
             the software.",
        );
    }
    if parts != 3 {
        return invalid(
            codes::STS_OAUTH_0300,
            "software_statement is not a compact JWS (three base64url \
             segments separated by dots).",
        );
    }
    let read = |at| crate::js::segment_json(statement, at);
    match (read(0), read(1)) {
        (Ok(header @ Json::Object(_)), Ok(Json::Object(claims))) => {
            Ok(Decoded { header, claims })
        }
        (Err(why), _) | (_, Err(why)) => invalid(
            codes::STS_OAUTH_0301,
            format!(
                "the software statement's header or claims are not JSON: {why}"
            ),
        ),
        _ => invalid(
            codes::STS_OAUTH_0301,
            "the software statement's header and claims must each be a JSON \
             object.",
        ),
    }
}

/// `updateProblem()`: a client a TRUSTED statement admitted to a closed
/// endpoint is updated on the strength of one from the same issuer, or a
/// registration nobody vouches for would follow from one somebody did.
#[tracing::instrument(level = "debug", skip_all)]
pub fn update_problem(
    held: Option<&StatementFacts>,
    now: Option<&StatementFacts>,
    open: bool,
) -> Option<StatementRefusal> {
    let held = held.filter(|h| !open && h.trusted && !h.issuer.is_empty())?;
    let says = match now {
        Some(one) if one.trusted && one.issuer == held.issuer => return None,
        Some(one) if one.trusted => {
            format!("This one is from \"{}\".", one.issuer)
        }
        Some(_) => "This one is not trusted.".to_string(),
        None => "This update carries none.".to_string(),
    };
    unapproved::<()>(
        codes::STS_OAUTH_0315,
        format!(
            "this client was registered on the strength of a software \
             statement from \"{}\", at an endpoint that registers nobody \
             without one, so an update must carry a trusted software \
             statement from that issuer too. {says}",
            held.issuer
        ),
    )
    .err()
}

impl SoftwareStatements {
    // A setting that is on unless it says `false`.
    fn on(&self, key: &str) -> bool {
        !self.auth.is_off(key)
    }

    /// `opensRegistration()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn opens_registration(&self) -> bool {
        self.on("oauth2.softwareStatementOpensRegistration")
    }

    /// `addressedHere(aud, base)`: this authorization server's issuer or its
    /// registration endpoint, compared whole.
    fn addressed_here(&self, aud: &Json, base: &str) -> bool {
        let tokens = JwtAccessTokens::new(self.settings.clone());
        let here = |one: &Json| {
            let text = string_of(Some(one));
            tokens.is_hosted_issuer(&text, base)
                || text.strip_suffix("/oauth2/register").is_some_and(|at| {
                    !at.is_empty()
                        && (at == base || tokens.is_hosted_issuer(at, base))
                })
        };
        match aud {
            Json::Array(all) => all.iter().any(here),
            one => here(one),
        }
    }

    /// The claims of a statement this realm issued. Every other token it
    /// signs is signed by the same keys, so the type is asked first.
    fn own(
        &self,
        statement: &str,
        header: &Json,
        iss: &str,
    ) -> Result<Json, StatementRefusal> {
        if string_of(header.get("typ")) != TYPE {
            return invalid(
                codes::STS_OAUTH_0305,
                format!(
                    "this software statement names this authorization server \
                     (\"{iss}\") as its issuer and is not typed \"{TYPE}\". \
                     Every statement this service issues carries that `typ`; \
                     a JWT without it is one of this service's other tokens, \
                     and its claims are not client metadata."
                ),
            );
        }
        let now = self.auth.now_s();
        let skew = self.auth.skew();
        let instant = |claims: &Json, name: &str| match claims.get(name) {
            None => Ok(None),
            Some(at) => Some(to_number(at))
                .filter(|at| at.is_finite())
                .map(Some)
                .ok_or_else(|| format!("invalid {name} value")),
        };
        self.signer
            .verify_own_signature(statement, now)
            .and_then(|claims| {
                if instant(&claims, "nbf")?
                    .is_some_and(|at| at > (now + skew) as f64)
                {
                    return Err("jwt not active".to_string());
                }
                if instant(&claims, "exp")?
                    .is_some_and(|at| (now - skew) as f64 >= at)
                {
                    return Err("jwt expired".to_string());
                }
                Ok(claims)
            })
            .or_else(|why| {
                invalid(
                    codes::STS_OAUTH_0309,
                    format!(
                        "the software statement did not verify: {why}. It \
                         must be signed by a key this realm holds now — a \
                         statement this service issued stops verifying when \
                         the realm's signing key is replaced, which in \
                         development mode is every restart, and be unexpired."
                    ),
                )
            })
    }

    /// The claims of a publisher's statement, and the publisher.
    async fn published(
        &self,
        statement: &str,
        header: &Json,
        alg: &str,
        iss: &str,
        entry: &Json,
    ) -> Result<(Json, String), StatementRefusal> {
        let identifier = string_of(entry.get("identifier"));
        let fields = &entry["fields"];
        let registered = json!({
            "jwks": fields["oauthJwks"],
            "assertion_jwks": fields["oauthAssertionJwks"],
            "jwks_uri": fields["oauthJwksUri"],
        });
        let client = string_of(fields.get("oauthClientId"));
        let found = self.auth.keys_for(&client, &registered, header).await;
        // A certificate of this realm's authority proves whom it was issued
        // to, and only the publisher is the publisher.
        let mut stranger = String::new();
        let mut keys: Vec<RegisteredKey> = match found {
            Ok(keys) => keys,
            Err(why)
                if [codes::STS_OAUTH_0005, codes::STS_OAUTH_0006]
                    .contains(&why.code) =>
            {
                return unapproved(
                    codes::STS_OAUTH_0307,
                    format!(
                        "\"{iss}\" is declared by the application \
                         \"{identifier}\", which holds no key this service \
                         can verify a statement with ({}) Register its \
                         public keys by value as `jwks`, or issue it a key \
                         pair from /admin/pki.",
                        why.description
                    ),
                );
            }
            Err(why) => return unapproved(why.code, why.description),
        };
        keys.retain(|key| match &key.issued {
            Some(cert)
                if cert.kind != "application" || cert.name != identifier =>
            {
                stranger = if cert.kind.is_empty() {
                    "something this service cannot name".to_string()
                } else {
                    format!("the {} \"{}\"", cert.kind, cert.name)
                };
                false
            }
            _ => true,
        });
        if keys.is_empty() {
            return unapproved(
                codes::STS_OAUTH_0306,
                format!(
                    "this software statement carries a certificate that \
                     chains to this realm's certificate authority and was \
                     issued to {stranger}, not to \"{identifier}\", which is \
                     the application that declared \"{iss}\". A certificate \
                     from this realm proves who it was issued to, and that is \
                     not the publisher."
                ),
            );
        }
        let kid = string_of(header.get("kid"));
        if keys.iter().any(|key| !kid.is_empty() && key.kid == kid) {
            keys.retain(|key| key.kid == kid);
        }
        let checks = ClaimChecks {
            issuer: Some(iss.to_string()),
            audience: Vec::new(),
            clock_tolerance: self.auth.skew(),
            now: Some(self.auth.now_s()),
        };
        let policy = KeyPolicy {
            weak_rsa_allowed: false,
            short_hmac_allowed: false,
        };
        let mut why = String::new();
        for key in &keys {
            match verify_jws(statement, &key.key, Some(&[alg]), &checks, policy)
            {
                Ok(claims) => {
                    self.key_may_be_used(key, iss).await?;
                    return Ok((claims, identifier));
                }
                Err(e) => why = jwt_error_text(&e),
            }
        }
        invalid(
            codes::STS_OAUTH_0309,
            format!(
                "the software statement did not verify: {why}. It must be \
                 signed by a key held by the application \"{identifier}\", \
                 and be unexpired."
            ),
        )
    }

    /// The key that verified it: its certificate's chain, and whether it
    /// was withdrawn.
    async fn key_may_be_used(
        &self,
        key: &RegisteredKey,
        iss: &str,
    ) -> Result<(), StatementRefusal> {
        if !key.jwk.is_object() {
            return Ok(());
        }
        let used = self.auth.keys.registered_key(key, iss).await;
        used.or_else(|why| {
            invalid(
                why.code,
                format!(
                    "the key that verified this software statement may not be \
                     used: {}",
                    why.description
                ),
            )
        })
    }

    /// `verify(statement, { base })`. The signature before any claim is
    /// believed.
    async fn verify(
        &self,
        statement: &str,
        base: &str,
    ) -> Result<(Meta, StatementFacts), StatementRefusal> {
        let decoded = decode(statement)?;
        let alg = string_of(decoded.header.get("alg"));
        if alg == "none" {
            return invalid(
                codes::STS_OAUTH_0302,
                "this software statement says alg=\"none\". RFC 7591 section \
                 2.3: a software statement \"MUST be digitally signed or \
                 MACed using JSON Web Signature (JWS)\".",
            );
        }
        let asymmetric = sts_crypto::jws_alg::asymmetric_algs();
        if !asymmetric.contains(&alg.as_str()) {
            let mac = if alg.starts_with("HS") {
                " A MAC needs a key this service shares with the publisher, \
                 and there is none: a client presenting a statement has no \
                 secret yet — it is registering to be given one."
            } else {
                ""
            };
            return invalid(
                codes::STS_OAUTH_0303,
                format!(
                    "this software statement is signed \"{alg}\", and this \
                     authorization server verifies statements signed with \
                     {}.{mac}",
                    asymmetric.join(", ")
                ),
            );
        }
        let iss = string_of(decoded.claims.get("iss"));
        if iss.is_empty() {
            return invalid(
                codes::STS_OAUTH_0304,
                "RFC 7591 section 2.3: a software statement \"MUST contain an \
                 \"iss\" (issuer) claim denoting the party attesting to the \
                 claims\". This one has none.",
            );
        }
        let hosted = JwtAccessTokens::new(self.settings.clone())
            .is_hosted_issuer(&iss, base);
        let (claims, publisher) = if hosted {
            let claims = self.own(statement, &decoded.header, &iss)?;
            let publisher = string_of(claims.get("sub"));
            (claims, publisher)
        } else if let Some(entry) = self
            .applications
            .declaring("oauthSoftwareStatementIssuer", &iss)
        {
            self.published(statement, &decoded.header, &alg, &iss, &entry)
                .await?
        } else if self.on("oauth2.softwareStatementRequireTrustedIssuer") {
            tracing::warn!(
                "software_statement: a software statement from \"{iss}\" was \
                 refused — no application in this realm declares it in \
                 oauthSoftwareStatementIssuer."
            );
            return unapproved(
                codes::STS_OAUTH_0308,
                format!(
                    "nothing in this realm trusts \"{iss}\" to issue software \
                     statements. Declare it on the publisher's application \
                     entry as `oauthSoftwareStatementIssuer`, with a `jwks` \
                     or a key pair issued from /admin/pki — or present a \
                     statement this authorization server issued itself, from \
                     the application's page. \
                     `oauth2.softwareStatementRequireTrustedIssuer` turns \
                     this refusal off; with it off the statement is taken as \
                     unverified and its claims do not take precedence."
                ),
            );
        } else {
            tracing::warn!(
                "software_statement: a software statement from the undeclared \
                 issuer \"{iss}\" is accepted UNVERIFIED, because \
                 oauth2.softwareStatementRequireTrustedIssuer is off."
            );
            let facts = StatementFacts {
                issuer: iss,
                ..StatementFacts::default()
            };
            return Ok((metadata_from(&decoded.claims), facts));
        };
        let claims = claims.as_object().cloned().unwrap_or_default();
        self.issued_for_here(&claims, base)?;
        let metadata = metadata_from(&claims);
        if let Err(why) = check_document(&metadata, "software statement") {
            return invalid(codes::STS_OAUTH_0313, why);
        }
        tracing::info!(
            "software_statement: a software statement from \"{iss}\" \
             ({publisher}) verified. alg={alg}."
        );
        let native_sso = metadata.get("native_sso").map(|on| {
            let group = string_of(metadata.get("native_sso_group"));
            (*on == Json::Bool(true), group)
        });
        let facts = StatementFacts {
            issuer: iss,
            trusted: true,
            publisher,
            native_sso,
        };
        Ok((metadata, facts))
    }

    // When it says it was issued, and to whom it is addressed.
    fn issued_for_here(
        &self,
        claims: &Meta,
        base: &str,
    ) -> Result<(), StatementRefusal> {
        let given = |name: &str| claims.get(name).filter(|v| !v.is_null());
        let latest = (self.auth.now_s() + self.auth.skew()) as f64;
        if let Some(iat) = given("iat").map(to_number) {
            // An instant that cannot be read is not one in the past.
            if !iat.is_finite() || iat > latest {
                return invalid(
                    codes::STS_OAUTH_0311,
                    format!(
                        "this software statement says it was issued at {}, \
                         which is in the future. One of the two clocks is \
                         wrong (oauth2.clientAssertionSkewS allows {} \
                         seconds).",
                        if iat.is_finite() {
                            crate::js::iso_instant((iat * 1000.0) as i64)
                        } else {
                            "no instant".to_string()
                        },
                        self.auth.skew()
                    ),
                );
            }
        }
        match given("aud") {
            Some(aud) if !self.addressed_here(aud, base) => invalid(
                codes::STS_OAUTH_0312,
                format!(
                    "this software statement is addressed to {aud}, which is \
                     not this authorization server's issuer or registration \
                     endpoint. RFC 7591 does not require an `aud`; one that \
                     is present says whom the statement is for."
                ),
            ),
            _ => Ok(()),
        }
    }

    /// `resolve(document, { base })`: the document with its statement's
    /// claims over it where that is trusted, and under it where it is not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn resolve(
        &self,
        document: &Meta,
        base: &str,
    ) -> Result<Resolved, StatementRefusal> {
        let mut json = document.clone();
        let presented = json.shift_remove("software_statement");
        let statement = match presented {
            None | Some(Json::Null) => String::new(),
            Some(Json::String(text)) => text,
            Some(_) => {
                return invalid(
                    codes::STS_OAUTH_0300,
                    "software_statement must be a string holding the entire \
                     signed JWT (RFC 7591 section 3.1.1).",
                );
            }
        };
        if statement.is_empty() {
            let required =
                self.settings.value_of("oauth2.softwareStatementRequired");
            if required.as_bool() {
                return invalid(
                    codes::STS_OAUTH_0314,
                    "this authorization server registers a client only with a \
                     software statement (RFC 7591 section 2.3), and this \
                     registration carries none. \
                     `oauth2.softwareStatementRequired` is on.",
                );
            }
            return Ok(Resolved {
                metadata: json,
                statement: None,
            });
        }
        let (said, facts) = self.verify(&statement, base).await?;
        let (mut metadata, over) = if facts.trusted {
            (json, said)
        } else {
            (said, json)
        };
        for (name, value) in over {
            metadata.insert(name, value);
        }
        metadata.insert("software_statement".into(), Json::from(statement));
        Ok(Resolved {
            metadata,
            statement: Some(facts),
        })
    }
}

/// Why a statement was not issued.
pub type IssueRefusal = (ErrorCode, String);

/// A statement as it is asked for.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// The publisher, an application of this realm.
    pub identifier: &'a str,
    /// The client metadata it fixes: an object, or the text of one.
    pub metadata: &'a Json,
    /// How long it is good for, in seconds; the setting where it is absent,
    /// and for ever where it is nothing.
    pub lifetime: &'a Json,
    /// The realm's base, whose issuer signs it.
    pub base: &'a str,
}

impl SoftwareStatements {
    /// `issuedLifetimeSeconds()`: 0 for no expiry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issued_lifetime(&self) -> i64 {
        self.settings
            .value_of("oauth2.softwareStatementLifetimeS")
            .as_int()
            .max(0)
    }

    /// `metadata`, read and held to what a registration may say.
    fn fixed(&self, given: &Json) -> Result<Meta, IssueRefusal> {
        let not = |why: String| (codes::STS_ADMIN_0647, why);
        let read = match given {
            Json::Null => Json::Object(Meta::new()),
            Json::String(text) if text.trim().is_empty() => {
                Json::Object(Meta::new())
            }
            Json::String(text) => {
                serde_json::from_str(text.trim()).map_err(|e| {
                    not(format!("The client metadata is not JSON: {e}"))
                })?
            }
            one => one.clone(),
        };
        let Json::Object(metadata) = read else {
            return Err(not(
                "The client metadata must be a JSON object of RFC 7591 \
                 members, such as {\"redirect_uris\": \
                 [\"https://app.example/cb\"]}."
                    .to_string(),
            ));
        };
        check_document(&metadata, "software statement").map_err(not)?;
        let reserved: Vec<&str> = metadata
            .keys()
            .map(String::as_str)
            .filter(|name| {
                JWT_CLAIMS.contains(name) || SERVER_MEMBERS.contains(name)
            })
            .collect();
        if !reserved.is_empty() {
            return Err((
                codes::STS_ADMIN_0648,
                format!(
                    "A software statement cannot fix {}: the JWT claims are \
                     set by this service, and client_id, the secret, the \
                     registration access token and their times are assigned \
                     at registration (RFC 7591 section 3.2.1).",
                    reserved.join(", ")
                ),
            ));
        }
        let apps = &self.applications;
        match apps
            .registration_uri_problem(&metadata)
            .or_else(|| apps.introspection_registration_problem(&metadata))
        {
            Some(problem) => Err((problem.code, problem.description)),
            None => Ok(metadata),
        }
    }

    /// `draft(opts)`: the claims of a statement, or why there is none.
    /// `jti` is the caller's, a random one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn draft(
        &self,
        asked: &Asked<'_>,
        jti: String,
    ) -> Result<Meta, IssueRefusal> {
        let identifier = asked.identifier.trim();
        if identifier.is_empty() || self.applications.get(identifier).is_none()
        {
            return Err((
                codes::STS_ADMIN_0646,
                format!(
                    "There is no application called \"{identifier}\" here to \
                     issue a software statement for."
                ),
            ));
        }
        let metadata = self.fixed(asked.metadata)?;
        let iss =
            JwtAccessTokens::new(self.settings.clone()).issuer_for(asked.base);
        if iss.is_empty() {
            return Err((
                codes::STS_ADMIN_0650,
                "There is no issuer to put in the statement: the request \
                 address was not passed and oauth2.issuer is not set."
                    .to_string(),
            ));
        }
        let now = self.auth.now_s();
        let lifetime = match asked.lifetime {
            Json::Null => self.issued_lifetime(),
            Json::String(text) if text.is_empty() => self.issued_lifetime(),
            // What is no number of seconds is none: no expiry, as the 0 an
            // administrator writes. A cast saturates, and is refused below.
            given => match to_number(given) {
                seconds if seconds.is_nan() => 0,
                seconds => seconds.floor().max(0.0) as i64,
            },
        };
        let expires = now.saturating_add(lifetime);
        // The last instant a JavaScript date, and so the console, can write.
        if expires > 8_640_000_000_000 {
            return Err((
                codes::STS_ADMIN_0915,
                "lifetimeSeconds is too large: the statement would expire \
                 after the last date this service can write."
                    .to_string(),
            ));
        }
        let mut claims = Meta::new();
        claims.insert("software_id".into(), Json::from(identifier));
        claims.extend(metadata);
        claims.insert("iss".into(), Json::from(iss));
        claims.insert("sub".into(), Json::from(identifier));
        claims.insert("iat".into(), Json::from(now));
        claims.insert("jti".into(), Json::from(jti));
        if lifetime > 0 {
            claims.insert("exp".into(), Json::from(expires));
        }
        Ok(claims)
    }

    /// The statement, signed by the realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn sign(&self, claims: &Meta) -> Result<String, IssueRefusal> {
        let set = self.settings.value_of("oauth2.softwareStatementSigningAlg");
        let alg = match set.as_str() {
            "" => "RS256",
            named => named,
        };
        let alg = crate::token_algorithms::usable_in_realm(
            &self.settings,
            alg.to_string(),
        );
        let signed = self.signer.sign(claims, TYPE, &alg).await;
        signed.map_err(|why| {
            tracing::error!(
                "{}software_statement: a statement could not be signed: {why}",
                sts_core::log::tag(codes::STS_ADMIN_0649)
            );
            (
                codes::STS_ADMIN_0649,
                format!("The statement could not be signed: {why}"),
            )
        })
    }

    /// `applicationSoftwareStatementState(row).json`: the `softwareStatements`
    /// of an application's page. `usableKeys` counts the keys the entry
    /// carries and those an administrator bound to it; a key set that only a
    /// fetch from `jwks_uri` would give is not counted, since a page dials
    /// nobody.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn state(&self, row: &Json) -> Json {
        let named = string_of(row.get("identifier"));
        let fields = &row["fields"];
        let values = |name: &str| -> Vec<String> {
            match &fields[name] {
                Json::Null => Vec::new(),
                Json::Array(all) => {
                    all.iter().map(|one| string_of(Some(one))).collect()
                }
                one => vec![string_of(Some(one))],
            }
        };
        let issuers: Vec<String> = values("oauthSoftwareStatementIssuer")
            .into_iter()
            .filter(|one| !one.is_empty())
            .collect();
        let issued = values("oauthIssuedSoftwareStatement")
            .into_iter()
            .find(|one| !one.is_empty())
            .map(|statement| {
                let mut said = self.describe(&statement);
                said["statement"] = Json::from(statement);
                said
            });
        let facts = self.applications.software_statement_facts_of(&named);
        json!({
            "declaredIssuers": issuers,
            "usableKeys": self.auth.keys_held(&string_of(
                fields.get("oauthClientId")), fields),
            "issued": issued,
            "registeredWith": facts.map(|one| json!({
                "issuer": one.issuer, "trusted": one.trusted,
                "publisher": one.publisher,
            })),
            "settings": {
                "requireTrustedIssuer":
                    self.on("oauth2.softwareStatementRequireTrustedIssuer"),
                "opensRegistration": self.opens_registration(),
                "required": self
                    .settings
                    .value_of("oauth2.softwareStatementRequired")
                    .as_bool(),
                "lifetimeSeconds": self.issued_lifetime(),
            },
        })
    }

    /// `describe(statement)`: the statement on an entry for the console,
    /// and whether it still verifies under this realm's keys.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn describe(&self, statement: &str) -> Json {
        let decoded = match decode(statement) {
            Ok(decoded) => decoded,
            Err(why) => {
                return json!({ "readable": false, "why": why.description });
            }
        };
        let verified = self.signer.verify_own(statement, self.auth.now_s());
        let claims = &decoded.claims;
        let instant = |name: &str| {
            let at = claims.get(name).map(to_number);
            let at = at.filter(|at| at.is_finite()).unwrap_or(0.0);
            crate::js::number(at * 1000.0)
        };
        let digest = sts_crypto::b64::encode(
            &sts_crypto::jws_alg::Hash::Sha256.digest(statement.as_bytes()),
        );
        json!({
            "readable": true,
            "verifies": verified.is_ok(),
            "why": verified.err().unwrap_or_default(),
            "typed": string_of(decoded.header.get("typ")) == TYPE,
            "issuer": string_of(claims.get("iss")),
            "issuedAt": instant("iat"),
            "expiresAt": instant("exp"),
            "metadata": metadata_from(claims),
            "thumbprint": digest.get(..16).unwrap_or_default(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn facts(issuer: &str, trusted: bool) -> StatementFacts {
        StatementFacts {
            issuer: issuer.into(),
            trusted,
            ..StatementFacts::default()
        }
    }

    #[test]
    fn what_a_trusted_statement_admitted_is_updated_by_one_of_the_same_issuer()
    {
        let held = facts("an-issuer", true);
        let of = |now: Option<&StatementFacts>, open| {
            update_problem(Some(&held), now, open).map(|r| r.code)
        };
        let refused = Some(codes::STS_OAUTH_0315);
        assert_eq!(of(None, false), refused);
        assert_eq!(of(Some(&facts("another", true)), false), refused);
        assert_eq!(of(Some(&facts("an-issuer", false)), false), refused);
        assert_eq!(of(Some(&facts("an-issuer", true)), false), None);
        assert_eq!(of(None, true), None);
        assert!(update_problem(None, None, false).is_none());
    }

    #[test]
    fn what_is_no_signed_document_is_not_read() {
        let of = |text: &str| decode(text).err().map(|r| r.code);
        assert_eq!(of("a.b.c.d.e"), Some(codes::STS_OAUTH_0300));
        assert_eq!(of("a.b"), Some(codes::STS_OAUTH_0300));
        assert_eq!(of("*.*.*"), Some(codes::STS_OAUTH_0301));
        let b = |t: &str| sts_crypto::b64::encode(t.as_bytes());
        let list = format!("{}.{}.x", b("{}"), b("[]"));
        assert_eq!(of(&list), Some(codes::STS_OAUTH_0301));
        assert_eq!(of(&format!("{}.{}.x", b("{}"), b("{}"))), None);
    }

    #[test]
    fn a_statement_fixes_nothing_the_server_assigns() {
        let claims = json!({ "iss": "i", "exp": 1, "client_id": "mine",
                             "client_name": "A test" });
        let kept = metadata_from(claims.as_object().unwrap());
        assert_eq!(Json::Object(kept), json!({ "client_name": "A test" }));
    }
}
