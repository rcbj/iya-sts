// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `scim/scim_auth.ts`'s table: the ways a client may say who it is
//! (RFC 7644 section 2), which of them are on, and what is published of
//! them.

use serde_json::{json, Value};

use crate::prose;

/// A way to authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    Bearer,
    Dpop,
    Basic,
    Digest,
    Hoba,
    Cookie,
    ClientCertificate,
}

/// Every one, in the order they are tried and published.
pub const ALL: [Scheme; 7] = [
    Scheme::Bearer,
    Scheme::Dpop,
    Scheme::Basic,
    Scheme::Digest,
    Scheme::Hoba,
    Scheme::Cookie,
    Scheme::ClientCertificate,
];

/// What is fixed about one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    pub id: &'static str,
    /// The `type` the ServiceProviderConfig publishes.
    pub kind: &'static str,
    /// Whether RFC 7643 section 5 names that type.
    pub canonical: bool,
    pub name: &'static str,
    /// The setting that turns it off.
    pub setting: &'static str,
    /// Whether the credential carries scopes.
    pub scoped: bool,
    /// Whether an application is held to the scopes it declares.
    pub application_scoped: bool,
    /// Whether accepting one is counted as a sign-in here; the others are
    /// counted where the credential was made.
    pub recorded: bool,
    /// Whether a 401 asks for it.
    pub challenged: bool,
    pub spec: &'static str,
    pub spec_uri: &'static str,
    pub description: &'static str,
}

impl Scheme {
    // A hot path: a table look-up, several per request.
    pub fn facts(self) -> Facts {
        let base = Facts {
            id: "",
            kind: "",
            canonical: true,
            name: "",
            setting: "",
            scoped: false,
            application_scoped: false,
            recorded: false,
            challenged: true,
            spec: "",
            spec_uri: "",
            description: "",
        };
        match self {
            Scheme::Bearer => Facts {
                id: "bearer",
                kind: "oauthbearertoken",
                name: "OAuth 2.0 Bearer Token",
                setting: "scim.authBearer",
                scoped: true,
                spec: "RFC 6750",
                spec_uri: "https://www.rfc-editor.org/rfc/rfc6750",
                description: prose::BEARER,
                ..base
            },
            Scheme::Dpop => Facts {
                id: "dpop",
                kind: "oauth2",
                name: "OAuth 2.0 DPoP (proof-of-possession) token",
                setting: "scim.authBearer",
                scoped: true,
                challenged: false,
                spec: "RFC 9449",
                spec_uri: "https://www.rfc-editor.org/rfc/rfc9449",
                description: prose::DPOP,
                ..base
            },
            Scheme::Basic => Facts {
                id: "basic",
                kind: "httpbasic",
                name: "HTTP Basic",
                setting: "scim.authBasic",
                recorded: true,
                spec: "RFC 7617",
                spec_uri: "https://www.rfc-editor.org/rfc/rfc7617",
                description: prose::BASIC,
                ..base
            },
            Scheme::Digest => Facts {
                id: "digest",
                kind: "httpdigest",
                name: "HTTP Digest",
                setting: "scim.authDigest",
                recorded: true,
                spec: "RFC 7616",
                spec_uri: "https://www.rfc-editor.org/rfc/rfc7616",
                description: prose::DIGEST,
                ..base
            },
            Scheme::Hoba => Facts {
                id: "hoba",
                kind: "hoba",
                canonical: false,
                name: "HOBA (HTTP Origin-Bound Authentication)",
                setting: "scim.authHoba",
                recorded: true,
                spec: "RFC 7486",
                spec_uri: "https://www.rfc-editor.org/rfc/rfc7486",
                description: prose::HOBA,
                ..base
            },
            Scheme::Cookie => Facts {
                id: "cookie",
                kind: "httpcookie",
                canonical: false,
                name: "Session cookie",
                setting: "scim.authCookie",
                challenged: false,
                spec: "RFC 7644 section 2 (\"Cookies\")",
                spec_uri: "https://www.rfc-editor.org/rfc/rfc7644#section-2",
                description: prose::COOKIE,
                ..base
            },
            Scheme::ClientCertificate => Facts {
                id: "clientcert",
                kind: "tlsclientauth",
                canonical: false,
                name: "TLS client certificate",
                setting: "scim.authClientCert",
                application_scoped: true,
                challenged: false,
                spec: "RFC 8446 / RFC 5280",
                spec_uri: "https://www.rfc-editor.org/rfc/rfc8446",
                description: prose::CLIENTCERT,
                ..base
            },
        }
    }
}

/// The realm's settings and its mode, as the turnstile reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSettings {
    /// `scim.enabled`.
    pub enabled: bool,
    /// `scim.authBearer`.
    pub bearer: bool,
    /// `scim.authBasic`.
    pub basic: bool,
    /// `scim.authDigest`.
    pub digest: bool,
    /// `scim.authHoba`.
    pub hoba: bool,
    /// `scim.authCookie`.
    pub cookie: bool,
    /// `scim.authClientCert`.
    pub client_cert: bool,
    /// `scim.authDiscovery`: whether the discovery documents ask for a
    /// credential as well.
    pub discovery: bool,
    /// `scim.authRealm`, as it was set.
    pub realm: String,
    /// `scim.scopeRead`.
    pub scope_read: String,
    /// `scim.scopeWrite`.
    pub scope_write: String,
    /// `scim.digestMd5`, as the mode leaves it in force.
    pub digest_md5: bool,
    /// `scim.digestNonceSeconds`.
    pub digest_nonce_seconds: i64,
    /// `scim.maxDigestNonces`.
    pub max_digest_nonces: usize,
    /// `scim.hobaMaxAgeSeconds`.
    pub hoba_max_age_seconds: i64,
    /// `scim.maxHobaChallenges`.
    pub max_hoba_challenges: usize,
    /// `scim.maxHobaSeen`.
    pub max_hoba_seen: usize,
    /// `mode.verifiesCredentials()`.
    pub verifies_credentials: bool,
    /// `mode.opensTestControls()`.
    pub opens_test_controls: bool,
    /// `mode.autoCreates()`.
    pub auto_creates: bool,
    /// `mode.restrictsUnscopedPeople()`.
    pub restricts_unscoped_people: bool,
}

/// `scim.authRealm`'s value and the two scopes where they are not set.
const REALM: &str = "SCIM";
const SCOPE_READ: &str = "scim:read";
const SCOPE_WRITE: &str = "scim:write";

/// The digest algorithms there are: the token a challenge names, and the
/// hash.
pub const DIGEST_ALGORITHMS: [(&str, &str); 3] = [
    ("SHA-256", "sha256"),
    ("SHA-512-256", "sha512-256"),
    ("MD5", "md5"),
];

fn or<'a>(value: &'a str, fallback: &'a str) -> &'a str {
    if value.is_empty() {
        fallback
    } else {
        value
    }
}

impl AuthSettings {
    fn is_on(&self, scheme: Scheme) -> bool {
        match scheme {
            Scheme::Bearer | Scheme::Dpop => self.bearer,
            Scheme::Basic => self.basic,
            Scheme::Digest => self.digest,
            Scheme::Hoba => self.hoba,
            Scheme::Cookie => self.cookie,
            Scheme::ClientCertificate => self.client_cert,
        }
    }

    // A hot path: several per request, no work.
    /// Whether a scheme is offered. HTTP Digest never is where passwords
    /// are verified: only a scrypt hash is held.
    pub fn offers(&self, scheme: Scheme) -> bool {
        self.is_on(scheme)
            && !(scheme == Scheme::Digest && self.verifies_credentials)
    }

    // A hot path, as `offers()`.
    /// Whether only the mode keeps HTTP Digest from being offered.
    pub fn is_digest_refused_by_mode(&self) -> bool {
        self.digest && self.verifies_credentials
    }

    // A hot path, as `offers()`.
    /// `realm()`: the realm a challenge names, with nothing in it that
    /// could end the quoted string.
    pub fn realm(&self) -> String {
        let kept: String = or(&self.realm, REALM)
            .chars()
            .filter(|c| matches!(c, ' '..='~') && *c != '"')
            .collect();
        or(kept.trim(), REALM).to_string()
    }

    // A hot path, as `offers()`.
    pub fn scope_read(&self) -> &str {
        or(&self.scope_read, SCOPE_READ)
    }

    // A hot path, as `offers()`.
    pub fn scope_write(&self) -> &str {
        or(&self.scope_write, SCOPE_WRITE)
    }

    // A hot path, as `offers()`.
    /// The digest algorithms offered: MD5 only where it is turned on.
    pub fn digest_algorithms(
        &self,
    ) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        DIGEST_ALGORITHMS
            .into_iter()
            .filter(|(token, _)| self.digest_md5 || *token != "MD5")
    }

    // A hot path: a list of names, for a refusal's sentence.
    /// The names of the schemes offered.
    pub(crate) fn offered_names(&self) -> String {
        let names: Vec<&str> = ALL
            .into_iter()
            .filter(|s| self.offers(*s))
            .map(|s| s.facts().name)
            .collect();
        names.join(", ")
    }
}

/// The ServiceProviderConfig's `authenticationSchemes`: the types RFC 7643
/// names first, then the others, OAuth marked as the primary one.
#[tracing::instrument(level = "debug", skip(settings))]
pub fn published(settings: &AuthSettings, base: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for canonical in [true, false] {
        for scheme in ALL.into_iter().filter(|s| settings.offers(*s)) {
            let facts = scheme.facts();
            if facts.canonical != canonical {
                continue;
            }
            let mut one = json!({
                "type": facts.kind,
                "name": facts.name,
                "description": facts.description,
                "specUri": facts.spec_uri,
                "documentationUri": format!("{base}/scim"),
            });
            if scheme == Scheme::Bearer {
                one["primary"] = json!(true);
            }
            out.push(one);
        }
    }
    out
}

/// `describe()`: the whole of it, for the console and `GET /scim`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn describe(settings: &AuthSettings) -> Value {
    let schemes: Vec<Value> = ALL
        .into_iter()
        .map(|scheme| {
            let facts = scheme.facts();
            let refused = scheme == Scheme::Digest
                && settings.is_digest_refused_by_mode();
            json!({
                "id": facts.id,
                "type": facts.kind,
                "canonical": facts.canonical,
                "name": facts.name,
                "enabled": settings.offers(scheme),
                "refusedByMode":
                    if refused { prose::REFUSED_BY_MODE } else { "" },
                "setting": facts.setting,
                "primary": scheme == Scheme::Bearer,
                "scoped": facts.scoped,
                "applicationScoped": facts.application_scoped,
                "recorded": facts.recorded,
                "challenged": facts.challenged,
                "spec": facts.spec,
                "specUri": facts.spec_uri,
                "description": facts.description,
            })
        })
        .collect();
    let algorithms: Vec<&str> = settings
        .digest_algorithms()
        .map(|(token, _)| token)
        .collect();
    json!({
        "required": true,
        "discoveryOpen": !settings.discovery,
        "realm": settings.realm(),
        "scopes": {
            "read": settings.scope_read(),
            "write": settings.scope_write(),
        },
        "hobaRegistration": "/.well-known/hoba/register",
        "digestAlgorithms": algorithms,
        "schemes": schemes,
        "policy": [
            prose::POLICY_OAUTH
                .replace("{{read}}", settings.scope_read())
                .replace("{{write}}", settings.scope_write()),
            prose::POLICY_OTHERS,
            prose::POLICY_CERTIFICATE,
            prose::POLICY_RFC,
            prose::POLICY_TIED,
        ],
    })
}
