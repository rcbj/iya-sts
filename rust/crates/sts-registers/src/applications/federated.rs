// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CLIENT REGISTERED THROUGH AN OPENID FEDERATION, WRITTEN (#134):
//! `applications.register(clientId, registration, {federation})` and
//! `applyRegistrationFields()`, and the registrations that have ended.
//!
//! A registration REPLACES what an earlier one said: a member it leaves out
//! is cleared, so a client never keeps a key, an address or a permission
//! its own metadata no longer names. The checks are the caller's, asked
//! before anything is written (`checks::oauth::registration`).

use serde_json::{json, Map, Value};
use sts_core::errors::codes;

use super::checks::oauth::registration::{
    tls_subject_attributes, CIBA_ATTRIBUTES, CLIENT_DISPLAY_MEMBERS,
};
use super::checks::oauth::{
    CLIENT_RESPONSE_ATTRIBUTES, INTROSPECTION_ATTRIBUTES,
    OIDC_SUBJECT_ATTRIBUTES, TLS_BOUND_TOKENS_ATTRIBUTE,
};
use super::checks::{values, Coded};
use super::record::{first_of, values_of, Record};
use super::write::{add_to, clear_observed_mark, note_description, How};
use super::ApplicationRegistry;

/// What a federation says of a registration beside the client's metadata.
#[derive(Clone, Debug, PartialEq)]
pub struct Federation {
    /// `automatic` or `explicit`.
    pub manner: String,
    /// When it ends, in seconds.
    pub expires_s: i64,
    pub trust_anchor: String,
}

/// Members kept as the text they are: a member, and its attribute.
const TEXTS: &[(&str, &str)] = &[
    ("request_object_signing_alg", "oauthRequestObjectSigningAlg"),
    (
        "request_object_encryption_alg",
        "oauthRequestObjectEncryptionAlg",
    ),
    (
        "request_object_encryption_enc",
        "oauthRequestObjectEncryptionEnc",
    ),
    ("command_endpoint", "oauthCommandEndpoint"),
];
/// Members kept as TRUE or FALSE.
const FLAGS: &[(&str, &str)] = &[
    (
        "tls_client_certificate_bound_access_tokens",
        TLS_BOUND_TOKENS_ATTRIBUTE,
    ),
    (
        "require_signed_request_object",
        "oauthRequireSignedRequestObject",
    ),
    (
        "require_pushed_authorization_requests",
        "oauthRequirePushedAuthorizationRequests",
    ),
    (
        "backchannel_user_code_parameter",
        "oauthBackchannelUserCodeParameter",
    ),
];
/// Members Node adds to what the entry holds, where they say something.
const ADDED: &[(&str, &str)] = &[
    ("jwks_uri", "oauthJwksUri"),
    ("redirect_uris", "oauthRedirectUri"),
    ("post_logout_redirect_uris", "oauthPostLogoutRedirectUri"),
    ("frontchannel_logout_uri", "oauthFrontchannelLogoutUri"),
    ("backchannel_logout_uri", "oauthBackchannelLogoutUri"),
    ("client_uri", "appHomePageUrl"),
];
const SESSION_REQUIRED: &[(&str, &str)] = &[
    (
        "frontchannel_logout_session_required",
        "oauthFrontchannelLogoutSessionRequired",
    ),
    (
        "backchannel_logout_session_required",
        "oauthBackchannelLogoutSessionRequired",
    ),
];
/// The facts of a software statement, which a federation sends none of.
const STATEMENT: [&str; 3] = [
    "appSoftwareStatementIssuer",
    "appSoftwareStatementTrusted",
    "appSoftwareStatementPublisher",
];

/// `responseModesFor()`, in `FLOW_RESPONSE_MODES`' order.
fn response_modes_for(types: &[String]) -> Vec<&'static str> {
    let types: Vec<String> = types
        .iter()
        .map(|one| values::canonical_response_type(one))
        .filter(|one| !one.is_empty())
        .collect();
    if types.is_empty() {
        return Vec::new();
    }
    let in_query = |one: &String| one == "code" || one == "none";
    let query = types.iter().any(in_query);
    let fragment = !types.iter().all(in_query);
    let modes = [
        ("query", query),
        ("fragment", fragment),
        ("form_post", true),
        ("jwt", true),
        ("query.jwt", query),
        ("fragment.jwt", fragment),
        ("form_post.jwt", true),
    ];
    let kept = modes.into_iter().filter(|(_, wanted)| *wanted);
    kept.map(|(mode, _)| mode).collect()
}

fn same(one: &[String], other: &[&str]) -> bool {
    let mut one: Vec<&str> = one.iter().map(String::as_str).collect();
    let mut other = other.to_vec();
    one.sort_unstable();
    other.sort_unstable();
    one == other
}

impl ApplicationRegistry {
    fn write_or_clear(
        &self,
        record: &mut Record,
        attribute: &str,
        value: Value,
    ) -> Result<(), Coded> {
        record.fields.shift_remove(attribute);
        let nothing = match &value {
            Value::Null => true,
            Value::String(text) => text.is_empty(),
            Value::Array(all) => all.is_empty(),
            _ => false,
        };
        if !nothing {
            self.set_field(record, attribute, &value)?;
        }
        Ok(())
    }

    /// `applyRegistrationFields()`.
    fn apply_registration(
        &self,
        record: &mut Record,
        meta: &Map<String, Value>,
        created: bool,
    ) -> Result<(), Coded> {
        let text = |name: &str| {
            json!(crate::js::trim(&crate::js::or_empty(meta.get(name))))
        };
        let list = |name: &str| match meta.get(name) {
            Some(Value::Array(all)) => all
                .iter()
                .map(|one| crate::js::trim(&crate::js::string(one)).to_string())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        };
        for name in STATEMENT {
            record.fields.shift_remove(name);
        }
        // The secret is kept in its own attribute, and only there.
        let mut whole = meta.clone();
        whole.shift_remove("client_secret");
        let whole = Value::Object(whole).to_string();
        self.set_field(record, "appRegistrationJson", &json!(whole))?;
        let id = json!(record.identifier);
        self.set_field(record, "oauthClientId", &id)?;
        let expires = meta
            .get("client_secret_expires_at")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let secret = meta.get("client_secret").unwrap_or(&Value::Null);
        self.put_client_secret(record, secret, Some(expires))?;
        if let Some(jwks) = meta.get("jwks").filter(|v| crate::js::truthy(v)) {
            let jwks = match jwks {
                Value::String(text) => text.clone(),
                set => set.to_string(),
            };
            self.set_field(record, "oauthJwks", &json!(jwks))?;
        }
        let texts = TEXTS
            .iter()
            .chain(INTROSPECTION_ATTRIBUTES)
            .chain(OIDC_SUBJECT_ATTRIBUTES)
            .chain(CIBA_ATTRIBUTES)
            .copied()
            .chain(tls_subject_attributes());
        for (member, attribute) in texts {
            self.write_or_clear(record, attribute, text(member))?;
        }
        for (member, attribute) in FLAGS {
            let flag = meta.get(*member).and_then(Value::as_bool);
            let flag = flag.map(|on| if on { "TRUE" } else { "FALSE" });
            self.write_or_clear(record, attribute, json!(flag))?;
        }
        for (member, attribute) in CLIENT_RESPONSE_ATTRIBUTES {
            let value = match meta.get(*member) {
                Some(Value::Array(_)) => {
                    let mut words = list(member);
                    words.retain(|one| !one.is_empty());
                    json!(words.join(" "))
                }
                // A default_max_age of 0 is one.
                Some(other) if !other.is_null() => {
                    json!(crate::js::trim(&crate::js::string(other)))
                }
                _ => Value::Null,
            };
            self.write_or_clear(record, attribute, value)?;
        }
        let uris = json!(list("request_uris"));
        self.write_or_clear(record, "oauthRequestUri", uris)?;
        let types = json!(list("authorization_details_types"));
        const DETAILS: &str = "oauthAuthorizationDetailsTypes";
        self.write_or_clear(record, DETAILS, types)?;
        for (member, attribute) in ADDED {
            let value = meta.get(*member).unwrap_or(&Value::Null);
            self.set_field(record, attribute, value)?;
        }
        // An address a registration names is registered, however the entry
        // first came by it.
        for uri in values_of(meta.get("redirect_uris")) {
            clear_observed_mark(record, "oauthRedirectUri", &uri);
        }
        for (member, attribute) in SESSION_REQUIRED {
            if let Some(flag) = meta.get(*member) {
                let on = crate::js::truthy(flag);
                let flag = if on { "TRUE" } else { "FALSE" };
                self.set_field(record, attribute, &json!(flag))?;
            }
        }
        const LOGIN: (&str, &str) =
            ("initiate_login_uri", "oauthInitiateLoginUri");
        for (member, attribute) in CLIENT_DISPLAY_MEMBERS.iter().chain([&LOGIN])
        {
            let uri = meta.get(*member).and_then(Value::as_str);
            self.write_or_clear(record, attribute, json!(uri))?;
        }
        // A federation's registration carries no language-tagged member.
        const TAGGED: &str = "oauthLocalizedClientMetadata";
        self.write_or_clear(record, TAGGED, Value::Null)?;
        self.apply_flows(record, meta, created)?;
        let scope: Vec<String> = crate::js::or_empty(meta.get("scope"))
            .split(crate::js::is_space)
            .filter(|one| !one.is_empty())
            .map(str::to_string)
            .collect();
        self.write_or_clear(record, "oauthAllowedScope", json!(scope))?;
        const METHOD: &str = "oauthTokenEndpointAuthMethod";
        let method = match meta.get("token_endpoint_auth_method") {
            None => "client_secret_basic".to_string(),
            Some(stated) => {
                crate::js::trim(&crate::js::string(stated)).to_string()
            }
        };
        if !method.is_empty() {
            self.write_or_clear(record, METHOD, json!(method))?;
        }
        values::record_oauth_confidential(record, None);
        Ok(())
    }

    /// The grant and response types, and what follows from them.
    fn apply_flows(
        &self,
        record: &mut Record,
        meta: &Map<String, Value>,
        created: bool,
    ) -> Result<(), Coded> {
        const TYPES: &str = "oauthResponseType";
        const MODES: &str = "oauthResponseMode";
        let before = values_of(record.fields.get(TYPES));
        let given = |name: &str| meta.get(name).cloned().unwrap_or(Value::Null);
        self.write_or_clear(record, "oauthGrantType", given("grant_types"))?;
        self.write_or_clear(record, TYPES, given("response_types"))?;
        let held = values_of(record.fields.get(MODES));
        let derived = response_modes_for(&values_of(record.fields.get(TYPES)));
        if created {
            if held.is_empty() && !derived.is_empty() {
                self.set_field(record, MODES, &json!(derived))?;
            }
        } else {
            // `followDerivedResponseModes()`: a list somebody wrote is
            // theirs, and an empty one stays empty.
            let old = response_modes_for(&before);
            if !held.is_empty() && !old.is_empty() && same(&held, &old) {
                self.write_or_clear(record, MODES, json!(derived))?;
            }
        }
        let mut tokens: Vec<String> = Vec::new();
        for one in values_of(meta.get("response_types")) {
            let one = values::canonical_response_type(&one);
            if values::TOKEN_RESPONSE_TYPES.contains(&one.as_str())
                && !tokens.contains(&one)
            {
                tokens.push(one);
            }
        }
        const TOKENS: &str = "oauthAllowedTokenResponseTypes";
        self.write_or_clear(record, TOKENS, json!(tokens))
    }

    /// `register(clientId, registration, {federation})`: the client's entry
    /// written, over an earlier registration of the same client.
    #[tracing::instrument(level = "debug", skip(self, registration))]
    pub fn register_federated(
        &self,
        client_id: &str,
        registration: &Map<String, Value>,
        federation: &Federation,
    ) -> Result<(), Coded> {
        let loaded = self.load(client_id);
        let mut record = loaded.record;
        // An entry only a sighting made says nobody registered it.
        let sighted = loaded.known
            && !record.registered
            && first_of(&record.fields, "appRegisteredBy").is_empty();
        let now = self.env.now_ms();
        record.registered = true;
        let manner = &federation.manner;
        let expires = federation.expires_s.to_string();
        for (name, value) in [
            ("appRegisteredBy", format!("oidfed-{manner}")),
            ("appFederationRegistration", manner.clone()),
            ("appFederationExpiresAt", expires),
            ("appFederationTrustAnchor", federation.trust_anchor.clone()),
        ] {
            self.set_field(&mut record, name, &json!(value))?;
        }
        if record.first_at == 0 {
            record.first_at = now;
        }
        record.last_at = now;
        add_to(&mut record.kinds, "oauth2-client");
        add_to(&mut record.protocols, "OAuth 2.0");
        note_description(
            &mut record,
            &format!(
                "registered through an OpenID Federation Trust Chain \
                 ({manner})"
            ),
        );
        let name = crate::js::or_empty(registration.get("client_name"));
        if !name.is_empty() {
            record.name = name;
        }
        let created = !loaded.known || sighted;
        self.apply_registration(&mut record, registration, created)?;
        if !self.save(&mut record, &How::default()) {
            let code = if self.directory.is_none() {
                codes::STS_REG_0002
            } else {
                codes::STS_REG_0020
            };
            return Err(Coded::new(
                code,
                format!(
                    "client \"{client_id}\" could not be stored: there is \
                     no directory, or it is full"
                ),
            ));
        }
        let action = if loaded.known { "update" } else { "create" };
        let redirects = values_of(registration.get("redirect_uris")).len();
        self.effects.audit(&json!({
            "action": format!("application.{action}"), "actor": "",
            "protocol": "OAuth 2.0", "channel": "internal",
            "target": client_id,
            "summary": format!(
                "Client \"{client_id}\" registered through OpenID \
                 Federation ({manner})"),
            "detail": { "identifier": client_id, "registered": true,
                        "redirectUris": redirects,
                        "storedInDirectory": true },
        }));
        Ok(())
    }

    /// `federatedRegistrations()` that have ended, by identifier. One whose
    /// end cannot be read has.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn ended_federated_registrations(&self) -> Vec<String> {
        let now_s = self.env.now_ms().div_euclid(1000) as f64;
        let all = self.all_applications().into_iter();
        all.map(|entry| Record::from_attributes(&entry.attributes))
            .filter(|record| {
                let held = |name: &str| first_of(&record.fields, name);
                let ends = held("appFederationExpiresAt").parse::<f64>();
                !held("appFederationRegistration").is_empty()
                    && !ends.is_ok_and(|at| at > now_s)
            })
            .map(|record| record.identifier)
            .collect()
    }
}
