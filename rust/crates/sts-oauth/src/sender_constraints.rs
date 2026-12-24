// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `sender_constraints.js`'s resource-server half: a resource configured to
//! accept only a sender-constrained access token refuses one that is not
//! (`oauth2.accessTokenRequireDpop`, `oauth2.accessTokenRequireMtls`, both
//! off by default because neither OAuth 2.1 nor RFC 9700 asks for them).
//! And the token endpoint's half: what a realm asks of a token it issues and
//! of a refresh token it redeems, beyond the binding the token itself has.

use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{keys, Settings};

/// What a resource knows of the token and the connection.
#[derive(Clone, Copy, Debug, Default)]
pub struct Presented<'a> {
    /// What to call the resource in a refusal.
    pub where_: &'a str,
    /// The token's `cnf.jkt`.
    pub bound_jkt: &'a str,
    /// A DPoP proof of that key was verified.
    pub proof_ok: bool,
    /// The token's `cnf["x5t#S256"]`.
    pub bound_thumbprint: &'a str,
    /// The connection presented a client certificate.
    pub certificate: bool,
    /// It is the one the token is bound to: RFC 8705 section 3 binds a token
    /// to a certificate and not to an authority, so its chain is not asked.
    pub certificate_matches: bool,
    /// The port can ask for a client certificate.
    pub mtls_available: bool,
    /// The token was issued to a client [`dpop_bound_public_client`] names.
    pub client_bound: bool,
}

/// A refusal: the error, the code, the setting that asked for it, and why.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub error: &'static str,
    pub code: ErrorCode,
    pub setting: &'static str,
    pub description: String,
}

/// The hosted clients that are DPoP-bound whenever they are public clients
/// (#446, then #568's portal and #956's reports): not a setting.
pub const DPOP_BOUND_PUBLIC_CLIENTS: [&str; 3] =
    ["sts-admin-console", "sts-user-portal", "sts-report"];

/// `MTLS_EXEMPT_CLIENTS`: the hosted surfaces, which run in a browser and
/// have no certificate to present.
pub const MTLS_EXEMPT_CLIENTS: [&str; 3] =
    ["sts-admin-console", "sts-user-portal", "sts-report"];

/// `rotationRequired()`: RFC 9700, OAuth 2.1 or product mode, or
/// `oauth2.refreshTokenRotation`. FAPI 2.0 forbids it (section 5.3.2.1
/// item 9) "except in extraordinary circumstances", which an operator
/// declares by the setting: asked before every mode that implies it.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rotation_required(settings: &Settings, bcp_enabled: bool) -> bool {
    let set = settings.value_of("oauth2.refreshTokenRotation").as_bool();
    if crate::fapi::Fapi::of(settings).second() {
        return set;
    }
    bcp_enabled || set
}

/// `refreshDpopRequired()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refresh_dpop_required(settings: &Settings) -> bool {
    settings
        .value_of("oauth2.refreshTokenRequireDpop")
        .as_bool()
}

/// `refreshMtlsRequired()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refresh_mtls_required(settings: &Settings) -> bool {
    settings
        .value_of("oauth2.refreshTokenRequireMtls")
        .as_bool()
}

/// What the token endpoint knows of the keys proved on a request.
#[derive(Clone, Copy, Debug, Default)]
pub struct Proved<'a> {
    pub grant: &'a str,
    /// The DPoP proof key's thumbprint, `""` with no proof.
    pub dpop_jkt: &'a str,
    /// The connection presented a client certificate.
    pub certificate: bool,
    /// Its chain verified and it was not refused.
    pub certificate_verified: bool,
    /// The port can ask for a client certificate.
    pub mtls_available: bool,
    pub client_id: &'a str,
}

/// `accessTokenIssuanceRefusal()` (#2183): an access token nothing binds is
/// not minted where the realm issues only sender-constrained ones.
#[tracing::instrument(level = "debug", skip_all)]
pub fn access_token_issuance_refusal(
    settings: &Settings,
    p: &Proved,
) -> Option<Refusal> {
    let setting = "oauth2.accessTokenRequireSenderConstraint";
    if !settings.value_of(setting).as_bool()
        || !p.dpop_jkt.is_empty()
        || p.certificate
    {
        return None;
    }
    Some(Refusal {
        error: "invalid_dpop_proof",
        code: codes::STS_OAUTH_1013,
        setting,
        description: format!(
            "this authorization server issues only sender-constrained access \
             tokens, and the {} request could bind its token to nothing: send \
             a DPoP header (RFC 9449), or make the request over mutual TLS \
             with the client's certificate (RFC 8705).",
            if p.grant.is_empty() { "token" } else { p.grant }
        ),
    })
}

/// FAPI's `senderConstraintRefusal()`: under FAPI 1.0 Advanced and FAPI 2.0
/// every access token is bound, to the certificate of the connection or to
/// a DPoP key, and to the certificate alone where a realm on Advanced turned
/// `oauth2.fapiRequireMtls` on. A public client of this service's own has no
/// certificate to present, so its DPoP proof counts there too. `method` is
/// what the client's entry declares.
#[tracing::instrument(level = "debug", skip_all)]
pub fn fapi_refusal(
    settings: &Settings,
    p: &Proved,
    method: &str,
) -> Option<Refusal> {
    let profile = crate::authorization_servers::fapi_profile(settings);
    let advanced = profile == "1-advanced";
    if !advanced && !profile.starts_with('2') {
        return None;
    }
    let setting = "oauth2.fapiRequireMtls";
    let mtls_only = advanced && settings.value_of(setting).as_bool();
    let proved = !p.dpop_jkt.is_empty();
    if p.certificate
        || proved
            && (!mtls_only || dpop_bound_public_client(p.client_id, method))
    {
        return None;
    }
    let why = if mtls_only {
        "this request presented no TLS client certificate, and every access \
         token here is bound to one — oauth2.fapiRequireMtls is on (Part 2 \
         section 5.2.2 items 5 and 6)"
            .to_string()
    } else {
        format!(
            "this request neither presented a TLS client certificate nor \
             carried a DPoP proof, and every access token here is \
             sender-constrained ({})",
            if advanced {
                "Part 2 section 5.2.2 item 5"
            } else {
                "FAPI 2.0 section 5.3.2.1 item 4"
            }
        )
    };
    Some(Refusal {
        error: "invalid_request",
        code: codes::STS_OAUTH_0583,
        setting,
        description: format!(
            "{why} ({}, oauth2.fapi={profile}).",
            match profile.as_str() {
                "1-advanced" =>
                    "FAPI 1.0 Part 2: Advanced Security Profile (final)",
                "2-message-signing" => {
                    "FAPI 2.0 Message Signing (final), over FAPI 2.0 \
                     Security Profile (final)"
                }
                _ => "FAPI 2.0 Security Profile (final)",
            }
        ),
    })
}

/// `browserAccessTokenRefusal()` (#2183): a token minted at the
/// authorization endpoint can be bound to nothing.
#[tracing::instrument(level = "debug", skip_all)]
pub fn browser_access_token_refusal(settings: &Settings) -> Option<Refusal> {
    let setting = "oauth2.accessTokenRequireSenderConstraint";
    settings.value_of(setting).as_bool().then(|| Refusal {
        error: "unsupported_response_type",
        code: codes::STS_OAUTH_1014,
        setting,
        description: "this authorization server issues only \
                      sender-constrained access tokens, and a token returned \
                      from the authorization endpoint cannot be bound; use \
                      response_type=code and redeem the code with a DPoP \
                      proof or over mutual TLS."
            .to_string(),
    })
}

/// The certificate half of `refreshIssuanceRefusal()`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refresh_mtls_issuance_refusal(
    settings: &Settings,
    p: &Proved,
) -> Option<Refusal> {
    if !refresh_mtls_required(settings)
        || MTLS_EXEMPT_CLIENTS.contains(&p.client_id)
    {
        return None;
    }
    let setting = "oauth2.refreshTokenRequireMtls";
    if !p.mtls_available {
        return Some(Refusal {
            error: "invalid_request",
            code: codes::STS_OAUTH_0527,
            setting,
            description: "this authorization server is configured to issue \
                          refresh tokens only over mutual TLS (RFC 8705), but \
                          its main port is not bound as HTTPS and cannot ask \
                          for a client certificate. Set global.https, or turn \
                          oauth2.refreshTokenRequireMtls off."
                .to_string(),
        });
    }
    (!p.certificate_verified).then(|| Refusal {
        error: "invalid_client",
        code: codes::STS_OAUTH_0522,
        setting,
        description: format!(
            "this authorization server is configured to issue refresh tokens \
             only over mutual TLS (RFC 8705), and this connection presented \
             {}. Present one issued for this client, or ask for a grant that \
             mints no refresh token.",
            presented(p.certificate)
        ),
    })
}

/// The certificate half of `refreshRedemptionRefusal()`: what the setting
/// asks beyond the token's own binding. `section71` is RFC 8705 section
/// 7.1's client, whose certificate is its authentication.
#[tracing::instrument(level = "debug", skip_all)]
pub fn refresh_mtls_redemption_refusal(
    settings: &Settings,
    p: &Proved,
    token_thumbprint: &str,
    section71: bool,
) -> Option<Refusal> {
    if !refresh_mtls_required(settings)
        || MTLS_EXEMPT_CLIENTS.contains(&p.client_id)
    {
        return None;
    }
    let refused = |error, code, description: String| {
        Some(Refusal {
            error,
            code,
            setting: "oauth2.refreshTokenRequireMtls",
            description,
        })
    };
    if !p.mtls_available {
        return refused(
            "invalid_request",
            codes::STS_OAUTH_0527,
            "this authorization server is configured to accept a refresh \
             token only over mutual TLS (RFC 8705), but its main port is not \
             bound as HTTPS and cannot ask for a client certificate."
                .to_string(),
        );
    }
    if section71 {
        return None;
    }
    if !p.certificate_verified {
        return refused(
            "invalid_client",
            codes::STS_OAUTH_0526,
            format!(
                "this authorization server is configured to accept a refresh \
                 token only over mutual TLS (RFC 8705), and this connection \
                 presented {}.",
                presented(p.certificate)
            ),
        );
    }
    if token_thumbprint.is_empty() {
        return refused(
            "invalid_grant",
            codes::STS_OAUTH_0525,
            "this refresh token is not bound to a certificate. It was issued \
             before oauth2.refreshTokenRequireMtls was turned on, or by a \
             realm that does not have it on, and it is refused rather than \
             bound to the certificate presenting it now. Sign in again, or \
             authenticate this client with tls_client_auth, which section \
             7.1 binds to the client rather than to the certificate."
                .to_string(),
        );
    }
    None
}

fn presented(certificate: bool) -> &'static str {
    if certificate {
        "a client certificate that did not verify"
    } else {
        "no client certificate"
    }
}

/// `dpopBoundPublicClient()`: the admin console running as a public client,
/// every token issued to which must be DPoP-bound — a key the browser
/// cannot export (#446, reversing #444's D9 for the console on that
/// condition). Not in force while the seeded entry is still confidential.
pub fn dpop_bound_public_client(client_id: &str, method: &str) -> bool {
    method == "none" && DPOP_BOUND_PUBLIC_CLIENTS.contains(&client_id)
}

/// `publicClientIssuanceRefusal()`: at the token endpoint, a request from
/// that client carrying no DPoP proof (STS-OAUTH-0943). `dpop_jkt` is the
/// proof key's thumbprint, `""` with no proof.
pub fn public_client_issuance_refusal(
    client_id: &str,
    method: &str,
    dpop_jkt: &str,
    grant: &str,
) -> Option<Refusal> {
    if !dpop_bound_public_client(client_id, method) || !dpop_jkt.is_empty() {
        return None;
    }
    Some(Refusal {
        error: "invalid_dpop_proof",
        code: codes::STS_OAUTH_0943,
        setting: "the admin console is a public client",
        description: format!(
            "the admin console is a public client, and every token issued to it is bound to a key it proves \
             possession of (RFC 9449). The {} request carried no DPoP proof. Send a DPoP header signed with the \
             key the tokens are to be bound to.",
            if grant.is_empty() { "token" } else { grant }
        ),
    })
}

/// `accessTokenDpopRequired()`.
pub fn access_token_dpop_required(settings: &Settings) -> bool {
    settings
        .value(keys::OAUTH2_ACCESS_TOKEN_REQUIRE_DPOP)
        .as_bool()
}

/// `accessTokenMtlsRequired()`.
pub fn access_token_mtls_required(settings: &Settings) -> bool {
    settings
        .value(keys::OAUTH2_ACCESS_TOKEN_REQUIRE_MTLS)
        .as_bool()
}

/// `accessTokenRefusal()`: `None` to accept.
pub fn access_token_refusal(
    settings: &Settings,
    o: &Presented,
) -> Option<Refusal> {
    access_token_refusal_with(settings, o, access_token_dpop_required(settings))
}

/// `accessTokenRefusal({ dpopRequired })` (Node's #28, 2026-11-15): the
/// management API asks `oauth2.accessTokenRequireDpop` in the realm that
/// ISSUED the token, so a realm's switch does not refuse the service-wide
/// API client's bearer; [`access_token_refusal`] leaves it to the ambient
/// realm, as before.
#[tracing::instrument(level = "debug", skip_all)]
pub fn access_token_refusal_with(
    settings: &Settings,
    o: &Presented,
    dpop_required: bool,
) -> Option<Refusal> {
    let at = if o.where_.is_empty() {
        "this resource"
    } else {
        o.where_
    };
    let dpop = "oauth2.accessTokenRequireDpop";
    let mtls = "oauth2.accessTokenRequireMtls";
    // #446: whatever the two settings say, an unbound token issued to the
    // console as a public client was not issued by the token endpoint as it
    // stands, and is refused rather than believed.
    if o.client_bound && o.bound_jkt.is_empty() {
        return Some(Refusal { error: "invalid_token", code: codes::STS_OAUTH_0944,
            setting: "the admin console is a public client", description: format!(
            "{} accepts an access token issued to the admin console only when it is DPoP-bound (RFC 9449), \
             because the console is a public client, and this token carries no cnf.jkt.", at) });
    }
    if dpop_required {
        if o.bound_jkt.is_empty() {
            return Some(Refusal { error: "invalid_token", code: codes::STS_OAUTH_0528, setting: dpop, description: format!(
                "{} is configured to accept only a DPoP-bound access token (RFC 9449), and this token carries no \
                 cnf.jkt. Ask the authorization server for one with a DPoP proof on the token request.", at) });
        }
        if !o.proof_ok {
            return Some(Refusal { error: "invalid_token", code: codes::STS_OAUTH_0529, setting: dpop, description: format!(
                "{} is configured to accept only a DPoP-bound access token, and this request presented one \
                 without proving possession of its key. Send the token as Authorization: DPoP with a DPoP \
                 header.", at) });
        }
    }
    if access_token_mtls_required(settings) {
        if !o.mtls_available {
            return Some(Refusal { error: "invalid_request", code: codes::STS_OAUTH_0527, setting: mtls, description: format!(
                "{} is configured to accept only a certificate-bound access token (RFC 8705), but the port it \
                 answers on cannot ask for a client certificate.", at) });
        }
        if o.bound_thumbprint.is_empty() {
            return Some(Refusal { error: "invalid_token", code: codes::STS_OAUTH_0530, setting: mtls, description: format!(
                "{} is configured to accept only a certificate-bound access token (RFC 8705), and this token \
                 carries no cnf[\"x5t#S256\"]. Ask the authorization server for one over a connection presenting \
                 a client certificate.", at) });
        }
        if !o.certificate_matches {
            return Some(Refusal { error: "invalid_token", code: codes::STS_OAUTH_0531, setting: mtls, description: format!(
                "{} is configured to accept only a certificate-bound access token, and this connection presented \
                 {}.", at, if o.certificate { "a different certificate" } else { "no client certificate" }) });
        }
    }
    None
}
