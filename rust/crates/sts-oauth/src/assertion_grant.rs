// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ASSERTION AS AN AUTHORIZATION GRANT: RFC 7523 section 2.1
//! (`assertion_grant.js`), what RFC 7522's grant shares with it
//! ([`crate::saml_assertion`]), and the token endpoint's branch for both.
//!
//! A trusted party signs a document saying who a token is for, and this
//! server issues one. There is no browser, no password and no consent, so
//! the signature is the whole of the authorization, and a document from an
//! issuer nobody declared is refused in every mode unless the setting says
//! otherwise. A person may be an issuer too, about themselves only.
//!
//! **A CLAIM THIS SERVER MAKES ITSELF IS NEVER TAKEN FROM AN ASSERTION.**
//! What else the assertion says goes onto the access token (RFC 7523
//! section 3 claim 8). Node strips the profile's own claims and lets the
//! token's members win where the token has them; one it leaves out on
//! purpose — `act`, `acr`, `amr` — would be filled in by whoever signed the
//! assertion, and a resource server reads it as this server's statement.
//! [`OWN_CLAIMS`] are therefore dropped here, which is stricter than Node.

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_crypto::jws::{verify_jws, ClaimChecks};
use sts_crypto::jws_alg::JwsAlg;
use sts_crypto::keys::KeyPolicy;

use crate::client_auth::{
    jwt_error_text, AssertionClaim, AuthRefusal, ClientAuth, RegisteredKey,
    Spent,
};

/// RFC 7523 section 2.1.
pub const JWT_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// RFC 7522 section 2.1.
pub const SAML_GRANT: &str = "urn:ietf:params:oauth:grant-type:saml2-bearer";

const AUTHORIZATION_GRANT: &str = "authorization-grant";

/// The profile's claims (`PROTOCOL_CLAIMS`), and those an access token
/// carries on this server's own word.
pub const OWN_CLAIMS: [&str; 24] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "scope",
    "cnf",
    "typ",
    "azp",
    "client_id",
    "username",
    "act",
    "may_act",
    "auth_time",
    "acr",
    "amr",
    "sid",
    "status",
    "claims",
    "claims_locales",
    "authorization_details",
    "grant_id",
];

/// RFC 9068 section 2.2.3's, which say what a person may do. A declared
/// party may say so of somebody; nobody may of themselves.
const AUTHORITY_CLAIMS: [&str; 3] = ["roles", "groups", "entitlements"];

/// Which of the two documents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Jwt,
    Saml,
}

/// A person who holds a signing key pair of their own.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Person {
    pub username: String,
    /// The names they issue under: what they declared, or their username.
    pub issuers: Vec<String>,
    /// The public halves of their valid RFC 7523 key pairs, a JWK Set.
    pub jwks: Json,
    /// Their valid RFC 7522 certificates, each with its chain, as PEM.
    pub certificates: Vec<(String, String)>,
}

/// Who an `iss` or an `<Issuer>` names (`issuerEntry()`).
#[derive(Clone, Debug, PartialEq)]
pub enum Party {
    Application {
        identifier: String,
        /// The entry's fields, by attribute name.
        fields: Json,
        declared: bool,
    },
    Person {
        person: Person,
        declared: bool,
    },
}

impl Party {
    fn declared(&self) -> bool {
        match self {
            Party::Application { declared, .. }
            | Party::Person { declared, .. } => *declared,
        }
    }
}

/// Who may assert in this realm.
pub trait AssertionIssuers: Send + Sync {
    /// `issuerEntry(iss)`: the application that declares it, a person who
    /// issues under it, then the application whose client_id or identifier
    /// it is. An `Err` is a register that could not be read.
    fn issuer(
        &self,
        profile: Profile,
        issuer: &str,
    ) -> Result<Option<Party>, AuthRefusal>;
    /// `personAssertions.recordFor(username)`, or the bare name.
    fn person(
        &self,
        profile: Profile,
        username: &str,
    ) -> Result<Person, AuthRefusal>;
    /// `subjectIsSelf()`: whether a subject names this person — their
    /// username, a name they issue under, or their `urn:uuid:` subject.
    fn is_self(&self, person: &Person, subject: &str) -> bool;
    /// `applicationNamed()`: the application registered in this realm that
    /// an audience names, `""` for none.
    fn relying_party(&self, _audience: &str) -> String {
        String::new()
    }
    /// `clientAcs()`: the assertion consumer services registered on a
    /// client.
    fn consumer_services(&self, _client_id: &str) -> Vec<String> {
        Vec::new()
    }
}

/// Nobody may.
pub struct NoIssuers;

impl AssertionIssuers for NoIssuers {
    fn issuer(
        &self,
        _: Profile,
        _: &str,
    ) -> Result<Option<Party>, AuthRefusal> {
        Ok(None)
    }
    fn person(&self, _: Profile, name: &str) -> Result<Person, AuthRefusal> {
        Ok(Person {
            username: name.to_string(),
            issuers: vec![name.to_string()],
            ..Person::default()
        })
    }
    fn is_self(&self, person: &Person, subject: &str) -> bool {
        person.username == subject
    }
}

/// WHAT A TOKEN EXCHANGE DECIDES OTHERWISE THAN THE GRANT (#114): it is not
/// the grant, whose setting does not switch it off; its declared type says
/// which SAML version; and its audience may be widened.
#[derive(Clone, Debug)]
pub struct Exchange {
    /// `2.0` or `1.1`. SAML 1.1 has no profile of RFC 7521, and is
    /// exchanged all the same.
    pub version: &'static str,
    /// `oauth2.tokenExchangeAudience` is `any-declared-relying-party`: an
    /// assertion addressed to an application registered in this realm is
    /// taken, and its Recipient may be an assertion consumer service of the
    /// exchanging client.
    pub forwarding: bool,
}

/// What a grant's document is checked against.
#[derive(Clone, Debug, Default)]
pub struct GrantAsk {
    pub assertion: String,
    /// What the request asked for.
    pub scope: String,
    /// This server's names: the token endpoint, the issuer, the base.
    pub audiences: Vec<String>,
    /// The client asking, `""` for none.
    pub client_id: String,
    /// Its registration, for the secret an assertion may be encrypted
    /// under.
    pub registered: Json,
    /// Presented to the token exchange, and not as a grant.
    pub exchange: Option<Exchange>,
}

impl GrantAsk {
    /// What the used-assertion history says it was used as.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn used_as(&self) -> &'static str {
        if self.exchange.is_some() {
            "token-exchange"
        } else {
            AUTHORIZATION_GRANT
        }
    }
}

/// An assertion that holds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Asserted {
    pub issuer: String,
    pub subject: String,
    /// The application behind the issuer, `""` for none and for a person.
    pub application: String,
    /// The person who asserted themselves, `""` otherwise.
    pub person: String,
    pub declared: bool,
    pub scope: Vec<String>,
    /// The signature's algorithm.
    pub alg: String,
    pub identifier: String,
    /// `""` where it was not encrypted.
    pub encryption: String,
    /// The key came with the assertion, in a chain this realm issued.
    pub by_chain: bool,
    /// RFC 7522 section 3 item 7: the issuer authenticated the subject.
    pub directly_authenticated: bool,
    /// What goes onto the access token.
    pub claims: Map<String, Json>,
    /// `jwt`, `saml` or `saml11`.
    pub format: &'static str,
    /// The audience it was accepted for.
    pub audience: String,
    /// The application registered here that audience names, where it was
    /// FORWARDED: addressed to that application and not to this server.
    pub relying_party: String,
    /// What a JWT exchanged said, whole. What is read of it is said by
    /// [`crate::token_endpoint`]'s exchange.
    pub said: Json,
}

/// A refused grant: its code, the OAuth error and why.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refused(
    code: ErrorCode,
    description: impl Into<String>,
) -> AuthRefusal {
    AuthRefusal {
        code,
        description: description.into(),
        error: "invalid_grant".to_string(),
        status: 400,
    }
}

#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn refused_as(
    error: &str,
    code: ErrorCode,
    description: impl Into<String>,
) -> AuthRefusal {
    AuthRefusal {
        error: error.to_string(),
        ..refused(code, description)
    }
}

/// The two scopes intersected: what the assertion allows of what the
/// request asks, and the assertion's where the request asks nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn scope_of(
    issuer: &str,
    asserted: &str,
    requested: &str,
) -> Vec<String> {
    let words = |text: &str| -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    };
    let (asserted, requested) = (words(asserted), words(requested));
    if asserted.is_empty() {
        return requested;
    }
    if requested.is_empty() {
        return asserted;
    }
    let (kept, dropped): (Vec<String>, Vec<String>) = requested
        .into_iter()
        .partition(|one| asserted.contains(one));
    if !dropped.is_empty() {
        tracing::warn!(
            "assertion_grant: \"{issuer}\" presented an assertion that does \
             not carry every scope asked for. Dropped: {}.",
            dropped.join(" ")
        );
    }
    kept
}

/// `extraClaimsFrom()`, without what this server states itself, and
/// without what a person says of their own authority.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn carried(
    claims: impl IntoIterator<Item = (String, Json)>,
    of_themselves: bool,
) -> Map<String, Json> {
    claims
        .into_iter()
        .filter(|(name, _)| !OWN_CLAIMS.contains(&name.as_str()))
        .filter(|(name, _)| {
            !of_themselves || !AUTHORITY_CLAIMS.contains(&name.as_str())
        })
        .collect()
}

/// A registration, as [`ClientAuth::keys_for`] reads one, out of what the
/// issuer holds.
fn registration_of(party: &Party) -> (String, Json) {
    match party {
        Party::Person { person, .. } => {
            (String::new(), json!({ "jwks": person.jwks }))
        }
        Party::Application { fields, .. } => (
            crate::js::string_of(fields.get("oauthClientId")),
            json!({ "jwks": fields["oauthJwks"],
                    "assertion_jwks": fields["oauthAssertionJwks"],
                    "jwks_uri": fields["oauthJwksUri"] }),
        ),
    }
}

impl ClientAuth {
    /// `assertionGrant.verify()`: RFC 7523 section 3, for a grant.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn verify_jwt_grant(
        &self,
        ask: &GrantAsk,
    ) -> Result<Asserted, AuthRefusal> {
        if ask.exchange.is_none() && self.is_off("oauth2.jwtBearerGrant") {
            return Err(refused_as(
                "unsupported_grant_type",
                codes::STS_OAUTH_0037,
                "This authorization server does not perform the JWT bearer \
                 grant (RFC 7523 section 2.1). oauth2.jwtBearerGrant is off.",
            ));
        }
        if ask.assertion.is_empty() {
            return Err(refused_as(
                "invalid_request",
                codes::STS_OAUTH_0038,
                format!(
                    "grant_type=\"{JWT_GRANT}\" takes the assertion in an \
                     `assertion` parameter (RFC 7521 section 4.1). This \
                     request carried none."
                ),
            ));
        }
        let encrypted = ask.assertion.trim().split('.').count() == 5;
        let encryption = if encrypted {
            let named = |m| crate::js::header_member(ask.assertion.trim(), m);
            format!("{}/{}", named("alg"), named("enc"))
        } else {
            String::new()
        };
        let jws = self
            .keys
            .unwrap(&ask.assertion, &ask.registered)
            .await
            .map_err(as_grant)?;
        let not_a_jwt = |why: String| {
            refused(
                codes::STS_OAUTH_0039,
                format!("the assertion is not a JWT: {why}"),
            )
        };
        let header = crate::js::segment_json(&jws, 0).map_err(not_a_jwt)?;
        let unverified = crate::js::segment_json(&jws, 1).map_err(not_a_jwt)?;
        let alg = crate::js::string_of(header.get("alg"));
        if alg == "none" {
            return Err(refused(
                codes::STS_OAUTH_0040,
                "this assertion says alg=\"none\". RFC 7523 section 3 claim 9 \
                 requires the assertion to be digitally signed or MACed — an \
                 unsigned assertion is a request to issue a token for anybody \
                 who asks.",
            ));
        }
        // No MAC either: the keys tried are public ones.
        if JwsAlg::by_name(&alg).is_none() || alg.starts_with("HS") {
            return Err(refused(
                codes::STS_OAUTH_0041,
                format!(
                    "this assertion is signed \"{alg}\", which this service \
                     does not verify."
                ),
            ));
        }
        let iss = crate::js::string_of(unverified.get("iss"));
        if iss.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0042,
                "RFC 7523 section 3 claim 1: an assertion must carry an `iss` \
                 naming the party that issued it.",
            ));
        }
        let party = self.issuers.issuer(Profile::Jwt, &iss)?;
        let found = self.keys_of_issuer(&iss, party.as_ref(), &header).await?;
        let (claims, used) =
            self.verify_against(ask, &jws, &alg, &iss, &found, &header)?;
        let named: Vec<String> = match claims.get("aud") {
            None => Vec::new(),
            Some(Json::Array(all)) => all
                .iter()
                .map(|one| crate::js::string_of(Some(one)))
                .collect(),
            one => vec![crate::js::string_of(one)],
        };
        let (audience, relying_party) = self.audience_for(ask, &named)?;
        if used.jwk.is_object() {
            self.keys
                .registered_key(&used, &iss)
                .await
                .map_err(as_grant)?;
        }
        let sub = crate::js::string_of(claims.get("sub"));
        if sub.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0048,
                "RFC 7523 section 3 claim 2: an assertion used as an \
                 authorization grant must carry a `sub` naming the principal \
                 the token is for.",
            ));
        }
        let person = match (&party, &used.issued) {
            (Some(Party::Person { person, .. }), _) => Some(person.clone()),
            (_, Some(key)) if key.kind == "person" => {
                Some(self.issuers.person(Profile::Jwt, &key.name)?)
            }
            _ => None,
        };
        if let Some(person) = &person {
            if !self.issuers.is_self(person, &sub) {
                return Err(refused(
                    codes::STS_OAUTH_0049,
                    format!(
                        "\"{iss}\" is a PERSON in this realm, and a person's \
                         assertion may only be about themselves — this one \
                         names \"{sub}\" as its `sub`. A party that may \
                         assert about other people is an APPLICATION with the \
                         issuer declared on it as `oauthAssertionIssuer`."
                    ),
                ));
            }
        } else if let Some(key) = &used.issued {
            let named = match &party {
                Some(Party::Application { identifier, .. }) => identifier,
                _ => &iss,
            };
            if !self.keys.names_client(key, named) {
                return Err(refused(
                    codes::STS_OAUTH_1001,
                    format!(
                        "the certificate in x5c was not issued to \"{iss}\". \
                         A certificate from this realm's authority verifies \
                         only the application it names."
                    ),
                ));
            }
        }
        let expires = self.jwt_window(&claims)?;
        let jti = crate::js::string_of(claims.get("jti"));
        if jti.is_empty() {
            return Err(refused(
                codes::STS_OAUTH_0053,
                "RFC 7523 section 3 claim 7 makes `jti` optional and this \
                 authorization server requires one: an assertion with no \
                 `jti` cannot be remembered, so accepting one means accepting \
                 a credential this service has no way to spend.",
            ));
        }
        self.spend_grant(
            &AssertionClaim {
                format: "jwt",
                used_as: ask.used_as(),
                issuer: iss.clone(),
                identifier: jti.clone(),
                client_id: ask.client_id.clone(),
                subject: sub.clone(),
                expires_at: (expires + self.skew()) * 1000,
            },
            codes::STS_OAUTH_0054,
            codes::STS_OAUTH_0055,
        )
        .await?;
        if claims.get("cnf").is_some_and(Json::is_object) {
            tracing::warn!(
                "assertion_grant: the assertion from \"{iss}\" carries a \
                 `cnf` (RFC 7521 section 6.3), which this grant has no \
                 parameter to prove and does not enforce."
            );
        }
        Ok(Asserted {
            scope: scope_of(
                &iss,
                &crate::js::string_of(claims.get("scope")),
                &ask.scope,
            ),
            application: match &party {
                Some(Party::Application { identifier, .. }) => {
                    identifier.clone()
                }
                _ => String::new(),
            },
            claims: carried(
                claims.as_object().cloned().unwrap_or_default(),
                person.is_some(),
            ),
            person: person.map(|p| p.username).unwrap_or_default(),
            declared: party.as_ref().is_some_and(Party::declared),
            issuer: iss,
            subject: sub,
            alg,
            identifier: jti,
            encryption,
            by_chain: used.issued.is_some(),
            directly_authenticated: false,
            format: "jwt",
            audience,
            relying_party,
            said: if ask.exchange.is_some() {
                claims
            } else {
                Json::Null
            },
        })
    }

    /// The audience an assertion is taken for, and the application it was
    /// addressed to where that is not this server. A grant's audience was
    /// checked by its own profile.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn audience_for(
        &self,
        ask: &GrantAsk,
        named: &[String],
    ) -> Result<(String, String), AuthRefusal> {
        let ours = named.iter().find(|one| ask.audiences.contains(one));
        let Some(exchange) = &ask.exchange else {
            return Ok((ours.cloned().unwrap_or_default(), String::new()));
        };
        if let Some(ours) = ours {
            return Ok((ours.clone(), String::new()));
        }
        if exchange.forwarding {
            for one in named {
                let party = self.issuers.relying_party(one);
                if !party.is_empty() {
                    return Ok((one.clone(), party));
                }
            }
        }
        let ours = ask.audiences.join(" or ");
        Err(refused(
            codes::STS_OAUTH_0796,
            format!(
                "this assertion is addressed to {}, which \
                 oauth2.tokenExchangeAudience does not accept for a token \
                 exchange: it must name this authorization server \
                 ({ours}){}.",
                if named.is_empty() {
                    "nobody".to_string()
                } else {
                    named.join(", ")
                },
                if exchange.forwarding {
                    " or an application registered in this realm"
                } else {
                    "; `any-declared-relying-party` would also accept a \
                     registered relying party"
                }
            ),
        ))
    }

    /// The keys an issuer may have signed with, and the refusal of one
    /// nobody declared.
    async fn keys_of_issuer(
        &self,
        iss: &str,
        party: Option<&Party>,
        header: &Json,
    ) -> Result<Vec<RegisteredKey>, AuthRefusal> {
        let nothing = json!({});
        let found = match party.map(registration_of) {
            Some((client, registered)) => {
                self.keys_for(&client, &registered, header).await
            }
            None => self.keys_for("", &nothing, header).await,
        };
        let refusal = match found {
            Ok(keys) => return Ok(keys),
            Err(refusal) => refusal,
        };
        if party.is_none()
            && refusal.code == codes::STS_OAUTH_0006
            && !self.is_off("oauth2.jwtBearerRequireRegisteredIssuer")
        {
            tracing::warn!(
                "assertion_grant: an assertion grant was presented for \
                 iss=\"{iss}\", which nothing in this realm has declared. \
                 Refused."
            );
            return Err(refused(
                codes::STS_OAUTH_0043,
                format!(
                    "nothing in this realm is registered to issue assertions \
                     as \"{iss}\" — no application declares it and nobody in \
                     ou=users holds a signing key pair under it. This is the \
                     one grant here that cannot be permissive: an assertion \
                     IS the whole authorization, so accepting one from \
                     anybody would mean anybody who can reach this port \
                     getting an access token as anybody. Declare the issuer \
                     on an application entry as `oauthAssertionIssuer`, and \
                     give it a `jwks` or a key pair issued from /admin/pki — \
                     or, for a person asserting about THEMSELVES, issue that \
                     person a key pair from the same page, which adds a \
                     `stsAssertionKeyPair` to their entry. \
                     `oauth2.jwtBearerRequireRegisteredIssuer` turns this \
                     refusal off, and reading what it says before doing so \
                     is the point of it having a description."
                ),
            ));
        }
        // The same three findings, in this profile's codes.
        let code = refusal.code;
        Err(if code == codes::STS_OAUTH_0005 {
            refused(codes::STS_OAUTH_0044, refusal.description)
        } else if code == codes::STS_OAUTH_0006 {
            refused(
                codes::STS_OAUTH_0046,
                format!(
                    "there is no key registered against \"{iss}\" to verify \
                     this assertion with. Put a JWKS on the application entry \
                     as `jwks`, or issue a signing key pair from /admin/pki — \
                     to the application, or to the person, depending on which \
                     of the two \"{iss}\" names."
                ),
            )
        } else if [
            codes::STS_OAUTH_0026,
            codes::STS_OAUTH_0027,
            codes::STS_OAUTH_0028,
        ]
        .contains(&code)
        {
            refused(codes::STS_OAUTH_0045, refusal.description)
        } else {
            as_grant(refusal)
        })
    }

    fn verify_against(
        &self,
        ask: &GrantAsk,
        jws: &str,
        alg: &str,
        iss: &str,
        found: &[RegisteredKey],
        header: &Json,
    ) -> Result<(Json, RegisteredKey), AuthRefusal> {
        let kid = crate::js::string_of(header.get("kid"));
        let named: Vec<&RegisteredKey> = found
            .iter()
            .filter(|one| !kid.is_empty() && one.kid == kid)
            .collect();
        let tried = if named.is_empty() {
            found.iter().collect()
        } else {
            named
        };
        let checks = ClaimChecks {
            issuer: Some(iss.to_string()),
            // An exchange's is asked by its own rule, once the signature
            // vouches for the claim.
            audience: if ask.exchange.is_some() {
                Vec::new()
            } else {
                ask.audiences.clone()
            },
            clock_tolerance: self.skew(),
            now: Some(self.now_s()),
        };
        let policy = KeyPolicy {
            weak_rsa_allowed: false,
            short_hmac_allowed: false,
        };
        let mut why = String::new();
        let mut code = None;
        for one in tried {
            match verify_jws(jws, &one.key, Some(&[alg]), &checks, policy) {
                Ok(claims) => return Ok((claims, one.clone())),
                Err(e) => {
                    code = e.code().filter(|c| c.subsystem() == "KEYS");
                    why = jwt_error_text(&e);
                }
            }
        }
        Err(refused(
            code.unwrap_or(codes::STS_OAUTH_0047),
            format!(
                "the assertion did not verify: {why}. It must be signed by a \
                 key registered for \"{iss}\", name one of {} as `aud`, and be \
                 unexpired.",
                ask.audiences.join(" or ")
            ),
        ))
    }

    /// `exp`, `iat` and the lifetime between them; the expiry, in seconds.
    fn jwt_window(&self, claims: &Json) -> Result<i64, AuthRefusal> {
        let number = |name: &str| {
            claims
                .get(name)
                .filter(|v| !v.is_null())
                .map(crate::js::to_number)
        };
        let Some(exp) = number("exp").filter(|exp| exp.is_finite()) else {
            return Err(refused(
                codes::STS_OAUTH_0050,
                "RFC 7523 section 3 claim 4: an assertion must carry an \
                 `exp`. One without it never expires, which makes it a \
                 credential anybody who captures it can use for ever.",
            ));
        };
        let now = self.now_s();
        let iat = number("iat");
        if iat.is_some_and(|iat| {
            !iat.is_finite() || iat > (now + self.skew()) as f64
        }) {
            return Err(refused(
                codes::STS_OAUTH_0051,
                format!(
                    "this assertion says it was issued in the future. One of \
                     the two clocks involved is wrong, and this service \
                     allows {} seconds of difference \
                     (oauth2.clientAssertionSkewS).",
                    self.skew()
                ),
            ));
        }
        let cap = self.seconds("oauth2.jwtBearerMaxLifetimeS");
        let lifetime = exp - iat.unwrap_or(now as f64);
        if cap > 0 && lifetime > cap as f64 {
            return Err(refused(
                codes::STS_OAUTH_0052,
                format!(
                    "this assertion is valid for {lifetime} seconds{} and \
                     this authorization server accepts at most {cap} \
                     (oauth2.jwtBearerMaxLifetimeS). An assertion is meant to \
                     be spent within seconds of being minted.",
                    if iat.is_some() {
                        ""
                    } else {
                        " from now (it carries no `iat`, so its lifetime is \
                         measured from when it arrived)"
                    }
                ),
            ));
        }
        Ok(exp as i64)
    }

    /// A document claimed as used, or the refusal in its profile's codes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn spend_grant(
        &self,
        claim: &AssertionClaim,
        replayed: ErrorCode,
        full: ErrorCode,
    ) -> Result<(), AuthRefusal> {
        let remembered = if claim.format == "jwt" {
            "Its `jti` is remembered until the assertion expires"
        } else {
            "Its ID is remembered until it expires"
        };
        match self.history.claim(claim).await {
            Spent::Ok => Ok(()),
            Spent::Replay(used_as) => {
                tracing::warn!(
                    "assertion_grant: \"{}\" replayed the assertion {}. \
                     Refused.",
                    claim.issuer,
                    claim.identifier
                );
                Err(refused(
                    replayed,
                    format!(
                        "this assertion has been used already{used_as}. \
                         {remembered}, because a signed assertion captured \
                         off the wire is a credential until then. Mint a \
                         fresh one per request."
                    ),
                ))
            }
            Spent::Full(_) => Err(refused(
                full,
                "this authorization server is holding as many unexpired \
                 assertions as it is configured to remember \
                 (oauth2.assertionReplayCacheSize), and it will not forget \
                 one that could still be replayed in order to accept yours. \
                 Retry shortly.",
            )),
            Spent::Failed => Err(refused(
                codes::STS_OAUTH_0243,
                "this assertion verified, and this authorization server could \
                 not record that it has been used, so it is refused rather \
                 than accepted unrecorded. Retry with a fresh assertion.",
            )),
        }
    }
}

/// A finding a client assertion shares, answered as a grant's.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn as_grant(refusal: AuthRefusal) -> AuthRefusal {
    AuthRefusal {
        error: "invalid_grant".to_string(),
        status: 400,
        ..refusal
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_scope_the_assertion_does_not_carry_is_dropped() {
        let words = |a, r| scope_of("an-issuer", a, r).join(" ");
        assert_eq!(words("", "read write"), "read write");
        assert_eq!(words("read", ""), "read");
        assert_eq!(words("read", "read write"), "read");
        assert_eq!(words("read", "write"), "");
    }

    #[test]
    fn what_this_server_states_itself_is_not_carried() {
        let said = json!({ "exp": 1, "acr": "high", "act": { "sub": "x" },
                           "department": "seven", "roles": ["one"] });
        let kept = |themselves| {
            Json::Object(carried(
                said.as_object().cloned().unwrap(),
                themselves,
            ))
        };
        assert_eq!(kept(true), json!({ "department": "seven" }));
        let by_another = json!({ "department": "seven", "roles": ["one"] });
        assert_eq!(kept(false), by_another);
    }
}
