// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A REGISTRATION DOCUMENT MAY SAY: the `…MetadataProblem()` functions
//! of `common/applications.js` as `POST /oauth2/register`, an RFC 7592
//! update and the register itself ask them of a whole RFC 7591 document.
//!
//! The parent module asks the same rules of ONE attribute being written,
//! whose value is always text. A document's members are JSON, so what is
//! added here is the refusal of a member of the wrong type, the rules that
//! read several members together, and the error of RFC 7591 section 3.2.2
//! each refusal is answered with. The rules themselves have one copy, the
//! parent's.

use serde_json::{Map, Value};
use sts_core::errors::{codes, ErrorCode};

use super::*;
use crate::applications::checks::{uris, validation::js_url};

/// Why a registration document is refused, in RFC 7591 section 3.2.2's
/// vocabulary.
#[derive(Debug, Clone, PartialEq)]
pub struct MetadataRefusal {
    pub code: ErrorCode,
    pub error: &'static str,
    pub description: String,
}

/// `CIBA_ATTRIBUTES`.
pub const CIBA_ATTRIBUTES: &[(&str, &str)] = &[
    (
        "backchannel_token_delivery_mode",
        "oauthBackchannelTokenDeliveryMode",
    ),
    (
        "backchannel_client_notification_endpoint",
        "oauthBackchannelClientNotificationEndpoint",
    ),
    (
        "backchannel_authentication_request_signing_alg",
        "oauthBackchannelAuthenticationRequestSigningAlg",
    ),
];

/// `CLIENT_DISPLAY_MEMBERS`.
pub const CLIENT_DISPLAY_MEMBERS: &[(&str, &str)] = &[
    ("logo_uri", "oauthLogoUri"),
    ("policy_uri", "oauthPolicyUri"),
    ("tos_uri", "oauthTosUri"),
];

const METADATA: &str = "invalid_client_metadata";
const REDIRECT: &str = "invalid_redirect_uri";
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

fn metadata_refusal(
    code: ErrorCode,
    description: impl Into<String>,
) -> MetadataRefusal {
    MetadataRefusal {
        code,
        error: METADATA,
        description: description.into(),
    }
}

fn coded(code: ErrorCode, problem: Refusal) -> MetadataRefusal {
    metadata_refusal(code, problem.description)
}

// `value !== undefined && value !== null`.
fn given<'v>(values: &'v Map<String, Value>, name: &str) -> Option<&'v Value> {
    values.get(name).filter(|v| !v.is_null())
}

// The first of `names` that is present and not a string.
fn not_a_string(
    values: &Map<String, Value>,
    names: &[&str],
    words: &str,
) -> Option<Refusal> {
    names
        .iter()
        .find(|name| given(values, name).is_some_and(|v| !v.is_string()))
        .map(|name| refusal(name, words))
}

const ONE_ALGORITHM: &str = "must be a string naming one algorithm.";

// `/^https:\/\/[^\s]+$/i`, and with `no_fragment` `/^https:\/\/[^\s#]+$/i`.
fn https_shaped(text: &str, no_fragment: bool) -> bool {
    text.get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        && text.len() > 8
        && !text[8..]
            .chars()
            .any(|c| js::is_space(c) || (no_fragment && c == '#'))
}

fn json_text(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

/// `grantsAndResponseTypesOf(values)`: the grant and response types with
/// RFC 7591 section 2's defaults, each response type in a fixed word order.
/// `code` is the default only where a grant redirects.
#[tracing::instrument(level = "debug", skip_all)]
pub fn grants_and_response_types_of(
    values: &Map<String, Value>,
) -> (Vec<String>, Vec<String>) {
    let list = |name: &str| {
        values
            .get(name)
            .and_then(Value::as_array)
            .map(|l| l.iter().map(js::string).collect::<Vec<String>>())
    };
    let grants = list("grant_types")
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| vec!["authorization_code".into()]);
    let redirects = grants
        .iter()
        .any(|g| g == "authorization_code" || g == "implicit");
    let types = list("response_types")
        .unwrap_or_else(|| {
            if redirects {
                vec!["code".into()]
            } else {
                Vec::new()
            }
        })
        .iter()
        .map(|one| {
            crate::applications::checks::values::canonical_response_type(one)
        })
        .collect();
    (grants, types)
}

impl ApplicationRegistry {
    /// `registrationUriProblem(metadata)`: the four members that become
    /// addresses this service sends a person, a token or a frame to.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn registration_uri_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        for (member, attribute, error) in [
            ("redirect_uris", "oauthRedirectUri", REDIRECT),
            (
                "post_logout_redirect_uris",
                "oauthPostLogoutRedirectUri",
                METADATA,
            ),
            (
                "frontchannel_logout_uri",
                "oauthFrontchannelLogoutUri",
                METADATA,
            ),
            (
                "backchannel_logout_uri",
                "oauthBackchannelLogoutUri",
                METADATA,
            ),
        ] {
            let refused = |why: String| MetadataRefusal {
                code: codes::STS_REG_0070,
                error,
                description: format!("{}: {}", member, why),
            };
            let blank = meta.get(member).and_then(Value::as_array).is_some_and(
                |list| {
                    list.iter().any(|one| {
                        one.is_null() || js::trim(&js::string(one)).is_empty()
                    })
                },
            );
            if blank {
                return Some(refused("an empty string is not a URI.".into()));
            }
            for value in values_of(meta.get(member)) {
                if let Some(why) = uris::address_problem(attribute, &value) {
                    return Some(refused(why));
                }
            }
        }
        let first = |name: &str| values_of(meta.get(name)).into_iter().next();
        if let Some(uri) = first("backchannel_logout_uri") {
            let public =
                js::or_empty(meta.get("token_endpoint_auth_method")) == "none";
            let dial = |url: &str| self.effects.dial_problem(url);
            if let Some(why) =
                uris::backchannel_scheme_problem(&uri, public, &dial)
            {
                return Some(metadata_refusal(why.code, why.message));
            }
        }
        let uri = first("frontchannel_logout_uri")?;
        uris::frontchannel_origin_problem(&uri, meta.get("redirect_uris")).map(
            |why| {
                metadata_refusal(
                    codes::STS_REG_0170,
                    format!("frontchannel_logout_uri: {}", why),
                )
            },
        )
    }

    /// `introspectionResponseProblem(values)` (RFC 9701 section 6).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn introspection_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        let names: Vec<&str> =
            INTROSPECTION_ATTRIBUTES.iter().map(|(m, _)| *m).collect();
        not_a_string(meta, &names, ONE_ALGORITHM)
            .or_else(|| introspection_response_problem(self, meta))
            .map(|p| coded(codes::STS_REG_0072, p))
    }

    fn pair_registration_problem(
        &self,
        meta: &Map<String, Value>,
        pair: &EncryptionPair,
        code: ErrorCode,
    ) -> Option<MetadataRefusal> {
        not_a_string(meta, &[pair.alg, pair.enc], ONE_ALGORITHM)
            .or_else(|| encryption_pair_problem(self, meta, pair))
            .map(|p| coded(code, p))
    }

    /// `idTokenEncryptionMetadataProblem(values)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn id_token_encryption_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        self.pair_registration_problem(
            meta,
            &ID_TOKEN_PAIR,
            codes::STS_REG_0164,
        )
    }

    /// `userinfoEncryptionMetadataProblem(values)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn userinfo_encryption_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        self.pair_registration_problem(
            meta,
            &USERINFO_PAIR,
            codes::STS_REG_0339,
        )
    }

    /// `jarmMetadataProblem(values)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jarm_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        not_a_string(
            meta,
            &[
                "authorization_signed_response_alg",
                "authorization_encrypted_response_alg",
                "authorization_encrypted_response_enc",
            ],
            ONE_ALGORITHM,
        )
        .or_else(|| jarm_problem(self, meta))
        .map(|p| coded(codes::STS_REG_0179, p))
    }

    // `signedResponseAlgProblem(values)`.
    fn signed_response_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        signed_response_alg_problem(self, meta)
            .map(|p| coded(codes::STS_REG_0185, p))
    }

    // `requestDefaultsProblem(values)`.
    fn request_defaults_registration_problem(
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        request_defaults_problem(meta).map(|p| coded(codes::STS_REG_0187, p))
    }

    /// `requestObjectMetadataProblem(values)` (RFC 9101).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn request_object_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        let refused = |p: Refusal| coded(codes::STS_REG_0100, p);
        if let Some(uris) = given(meta, "request_uris") {
            let Some(list) = uris.as_array() else {
                return Some(refused(refusal(
                    "request_uris",
                    "must be an array of URLs.",
                )));
            };
            for one in list {
                let why = match one.as_str() {
                    None => Some("every member must be a string.".to_string()),
                    Some(uri) => {
                        request_uri_problem(self, uri).map(|p| p + ".")
                    }
                };
                if let Some(why) = why {
                    return Some(refused(refusal("request_uris", why)));
                }
            }
        }
        if let Some(p) = not_a_string(
            meta,
            &[
                "request_object_signing_alg",
                "request_object_encryption_alg",
                "request_object_encryption_enc",
            ],
            ONE_ALGORITHM,
        ) {
            return Some(refused(p));
        }
        let member = "require_signed_request_object";
        if given(meta, member).is_some_and(|v| !v.is_boolean()) {
            return Some(refused(refusal(member, "must be true or false.")));
        }
        request_object_metadata_problem(self, meta).map(refused)
    }

    /// `pushedAuthorizationMetadataProblem(values)` (RFC 9126 section 6).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn pushed_authorization_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        given(meta, "require_pushed_authorization_requests")
            .filter(|v| !v.is_boolean())
            .map(|v| {
                metadata_refusal(
                    codes::STS_REG_0120,
                    format!(
                        "require_pushed_authorization_requests must be true \
                         or false (RFC 9126 section 6), and this \
                         registration gives {}.",
                        json_text(v)
                    ),
                )
            })
    }

    /// `oidcSubjectMetadataProblem(values)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn oidc_subject_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        let names: Vec<&str> =
            OIDC_SUBJECT_ATTRIBUTES.iter().map(|(m, _)| *m).collect();
        not_a_string(meta, &names, "must be a string.")
            .or_else(|| oidc_subject_metadata_problem(self, meta))
            .map(|p| coded(codes::STS_REG_0167, p))
    }

    /// `cibaMetadataProblem(values)` (CIBA Core section 4).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn ciba_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        let refused = |member: &str, why: String| {
            Some(coded(codes::STS_REG_0197, refusal(member, why)))
        };
        let mode = meta.get("backchannel_token_delivery_mode");
        if let Some(mode) = mode {
            if !["poll", "ping", "push"].contains(&js::string(mode).as_str()) {
                return refused(
                    "backchannel_token_delivery_mode",
                    "must be poll, ping or push (CIBA Core section 4).".into(),
                );
            }
        }
        let endpoint = meta.get("backchannel_client_notification_endpoint");
        let named = mode.and_then(Value::as_str).unwrap_or("");
        if (named == "ping" || named == "push")
            && !endpoint.is_some_and(js::truthy)
        {
            return refused(
                "backchannel_client_notification_endpoint",
                format!(
                    "is required for the {} mode (CIBA Core section 4).",
                    named
                ),
            );
        }
        if endpoint.is_some_and(|e| !https_shaped(&js::string(e), true)) {
            return refused(
                "backchannel_client_notification_endpoint",
                "must be an https URL with no fragment (CIBA Core section 4)."
                    .into(),
            );
        }
        let member = "backchannel_authentication_request_signing_alg";
        if let Some(alg) = meta.get(member) {
            let alg = js::string(alg);
            let asymmetric = jws_signing_algs()
                .into_iter()
                .filter(|one| !one.starts_with("HS"))
                .collect();
            if !offered_jws_algs(self, asymmetric).contains(&alg) {
                return refused(
                    member,
                    format!(
                        "\"{}\" is not an asymmetric JWS algorithm this \
                         service verifies (CIBA Core section 4 forbids none).",
                        alg
                    ),
                );
            }
        }
        let member = "backchannel_user_code_parameter";
        if meta.get(member).is_some_and(|v| !v.is_boolean()) {
            return refused(member, "must be a boolean.".into());
        }
        None
    }

    /// `commandMetadataProblem(values)` (OpenID Provider Commands 1.0).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn command_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        let endpoint = given(meta, "command_endpoint")?;
        let text = js::string(endpoint);
        if text.is_empty() || https_shaped(&text, true) {
            return None;
        }
        Some(metadata_refusal(
            codes::STS_REG_0199,
            "command_endpoint: must be an https URL with no fragment (OpenID \
             Provider Commands 1.0).",
        ))
    }

    // Section 2 of OpenID Connect Registration on where a native and a web
    // client may be answered.
    fn redirect_shape_problem(
        kind: &str,
        implicit: bool,
        uri: &str,
    ) -> Option<MetadataRefusal> {
        let url = js_url(uri)?;
        let why = if kind == "native"
            && (url.protocol == "https:"
                || (url.protocol == "http:"
                    && !LOOPBACK_HOSTS.contains(&url.hostname.as_str())))
        {
            "is not a private-use scheme or an http loopback address, which \
             is what a native client registers (OpenID Connect Registration \
             section 2)."
        } else if kind == "web"
            && implicit
            && (url.protocol != "https:" || url.hostname == "localhost")
        {
            "is not an https URL off localhost, which a web client using the \
             implicit grant must register (OpenID Connect Registration \
             section 2)."
        } else {
            return None;
        };
        Some(MetadataRefusal {
            code: codes::STS_REG_0182,
            error: REDIRECT,
            description: format!("redirect_uris: \"{}\" {}", uri, why),
        })
    }

    // RFC 7591 section 2.1: the grant types and the response types agree.
    fn flow_clash(grants: &[String], types: &[String]) -> &'static str {
        let uses = |word: &str| {
            types
                .iter()
                .any(|one| one.split(' ').any(|part| part == word))
        };
        let has = |grant: &str| grants.iter().any(|g| g == grant);
        let only_none = !types.is_empty() && types.iter().all(|t| t == "none");
        if uses("code") && !has("authorization_code") {
            "a response type with code needs the authorization_code grant"
        } else if uses("token") && !has("implicit") {
            "a response type with token needs the implicit grant"
        } else if has("authorization_code") && !uses("code") && !only_none {
            "the authorization_code grant needs a response type with code"
        } else if has("implicit") && !uses("token") && !uses("id_token") {
            "the implicit grant needs a response type with token or id_token"
        } else {
            ""
        }
    }

    /// `oidcRegistrationProblem(values)`: the rules of OpenID Connect
    /// Registration section 2 and RFC 7591 section 2.1 that read several
    /// members together.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn oidc_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        let web = Value::String("web".into());
        let kind = meta.get("application_type").unwrap_or(&web);
        if kind != "web" && kind != "native" {
            return Some(metadata_refusal(
                codes::STS_REG_0181,
                format!(
                    "application_type: {} is not web or native (OpenID \
                     Connect Registration section 2).",
                    json_text(kind)
                ),
            ));
        }
        let (grants, types) = grants_and_response_types_of(meta);
        let has = |grant: &str| grants.iter().any(|g| g == grant);
        let redirects: Vec<String> = meta
            .get("redirect_uris")
            .and_then(Value::as_array)
            .map(|l| l.iter().map(js::string).collect())
            .unwrap_or_default();
        let kind = kind.as_str().unwrap_or("web");
        if let Some(refused) = redirects.iter().find_map(|uri| {
            Self::redirect_shape_problem(kind, has("implicit"), uri)
        }) {
            return Some(refused);
        }
        let clash = Self::flow_clash(&grants, &types);
        if !clash.is_empty() {
            return Some(metadata_refusal(
                codes::STS_REG_0183,
                format!(
                    "grant_types: {} (RFC 7591 section 2.1); this \
                     registration says grant_types {} and response_types {}.",
                    clash,
                    json_text(&Value::from(grants)),
                    json_text(&Value::from(types))
                ),
            ));
        }
        if (has("authorization_code") || has("implicit"))
            && redirects.is_empty()
        {
            return Some(MetadataRefusal {
                code: codes::STS_REG_0184,
                error: REDIRECT,
                description: "redirect_uris: a client using the \
                              authorization_code or implicit grant must \
                              register at least one (RFC 7591 section 2)."
                    .into(),
            });
        }
        if let Some(p) = self.signed_response_registration_problem(meta) {
            return Some(p);
        }
        let jwks_uri = meta.get("jwks_uri");
        if meta.contains_key("jwks") && jwks_uri.is_some() {
            return Some(metadata_refusal(
                codes::STS_REG_0186,
                "jwks_uri: a registration carries jwks or jwks_uri, never \
                 both (RFC 7591 section 2).",
            ));
        }
        if jwks_uri.is_some_and(|u| !https_shaped(&js::string(u), false)) {
            return Some(metadata_refusal(
                codes::STS_REG_0186,
                "jwks_uri: must be an https URL.",
            ));
        }
        if let Some(p) = Self::request_defaults_registration_problem(meta) {
            return Some(p);
        }
        if meta
            .get("initiate_login_uri")
            .is_some_and(|u| !https_shaped(&js::string(u), false))
        {
            return Some(metadata_refusal(
                codes::STS_REG_0188,
                "initiate_login_uri: must be an https URL (OpenID Connect \
                 Registration section 2).",
            ));
        }
        for (member, _) in CLIENT_DISPLAY_MEMBERS {
            let Some(value) = meta.get(*member) else {
                continue;
            };
            // A value that is not text is refused as an empty one is.
            let text = value.as_str().unwrap_or("");
            if let Some(why) = uris::client_display_uri_problem(member, text) {
                return Some(metadata_refusal(codes::STS_REG_0365, why));
            }
        }
        super::super::localized::registration_problem(meta)
            .map(|why| metadata_refusal(codes::STS_REG_0377, why))
    }

    /// `mtlsMetadataProblem(values)` (RFC 8705 sections 2.1.2 and 3.4).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mtls_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        let present: Vec<(&str, &Value)> = TLS_SUBJECT_MEMBERS
            .iter()
            .filter_map(|(m, _, _)| given(meta, m).map(|v| (*m, v)))
            .collect();
        for (member, value) in &present {
            // `valueProblem()` refuses what is not text as unprintable.
            let text = value.as_str().unwrap_or("");
            if let Some(said) = certificate_value_problem(member, text) {
                return Some(metadata_refusal(
                    codes::STS_REG_0130,
                    format!("RFC 8705 section 2.1.2: {}", said),
                ));
            }
        }
        if present.len() > 1 {
            let names: Vec<&str> = present.iter().map(|(m, _)| *m).collect();
            return Some(metadata_refusal(
                codes::STS_REG_0131,
                format!(
                    "RFC 8705 section 2.1.2: a client uses exactly one \
                     certificate subject parameter, and this registration \
                     gives {} ({}). Register the one subject the certificate \
                     will carry.",
                    names.len(),
                    names.join(", ")
                ),
            ));
        }
        given(meta, "tls_client_certificate_bound_access_tokens")
            .filter(|v| !v.is_boolean())
            .map(|v| {
                metadata_refusal(
                    codes::STS_REG_0132,
                    format!(
                        "tls_client_certificate_bound_access_tokens must be \
                         true or false (RFC 8705 section 3.4), and this \
                         registration gives {}.",
                        json_text(v)
                    ),
                )
            })
    }

    /// `authorizationDetailsMetadataProblem(values)` (RFC 9396 section 10).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn authorization_details_registration_problem(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        let types = given(meta, "authorization_details_types")?;
        let why = match types.as_array() {
            None => "must be an array of type names (RFC 9396 section 10)."
                .to_string(),
            Some(list) => {
                let named = list
                    .iter()
                    .map(type_name_problem)
                    .find(|p| !p.is_empty())?;
                named + "."
            }
        };
        Some(metadata_refusal(
            codes::STS_REG_0110,
            format!("authorization_details_types: {}", why),
        ))
    }

    /// The checks `register()` and `updateRegistration()` make themselves,
    /// so that a caller that asked none of them cannot write an address or
    /// an algorithm nothing would then check.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn registration_backstop(
        &self,
        meta: &Map<String, Value>,
    ) -> Option<MetadataRefusal> {
        self.registration_uri_problem(meta)
            .or_else(|| self.introspection_registration_problem(meta))
            .or_else(|| self.id_token_encryption_registration_problem(meta))
            .or_else(|| self.userinfo_encryption_registration_problem(meta))
            .or_else(|| self.jarm_registration_problem(meta))
            .or_else(|| self.signed_response_registration_problem(meta))
            .or_else(|| Self::request_defaults_registration_problem(meta))
            .or_else(|| self.request_object_registration_problem(meta))
            .or_else(|| self.pushed_authorization_registration_problem(meta))
            .or_else(|| self.oidc_subject_registration_problem(meta))
            .or_else(|| self.ciba_registration_problem(meta))
            .or_else(|| self.command_registration_problem(meta))
            .or_else(|| self.mtls_registration_problem(meta))
            .or_else(|| self.authorization_details_registration_problem(meta))
    }

    /// `clientResponseMembersOf(fields, identifier)`: the response and
    /// request-default members an entry holds, as the document's types. A
    /// default nobody could act on (an LDAP modification reaches the
    /// attribute unchecked) is ignored and logged.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn client_response_members_of(
        &self,
        fields: &Fields,
        identifier: &str,
    ) -> Map<String, Value> {
        let mut out = Map::new();
        for (member, attribute) in CLIENT_RESPONSE_ATTRIBUTES {
            let text = trimmed(&held(fields, attribute));
            if text.is_empty() {
                continue;
            }
            let value = client_response_member_value(member, &text);
            let mut one = Map::new();
            one.insert((*member).into(), value.clone());
            if member.starts_with("default_")
                && request_defaults_problem(&one).is_some()
            {
                tracing::warn!(
                    "{}applications: \"{}\" holds {} in {}, which is not a \
                     usable {}; it is ignored.",
                    sts_core::log::tag(codes::STS_REG_0341),
                    identifier,
                    quoted(&js::slice_utf16(&text, 60)),
                    attribute,
                    member
                );
                continue;
            }
            out.insert((*member).into(), value);
        }
        out
    }
}
