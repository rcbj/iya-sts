// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A CLIENT'S REGISTRATION ON ITS ENTRY (`common/applications.js`):
//! `register()`, `updateRegistration()`, `registrationOf()`,
//! `forgetRegistration()`, `revokeRegistrationAccessToken()` and
//! `softwareStatementFactsOf()` — what `POST /oauth2/register` and RFC
//! 7592's three operations write and read.
//!
//! `applyRegistrationFields()` is here WHOLE. `seed.rs` carries the part a
//! seeded row reaches, where the record is always blank.
//!
//! AN UPDATE REPLACES THE REGISTRATION (RFC 7592 section 2.2), so a member
//! the document leaves out is CLEARED from the entry. Keeping it would go
//! on using a key, an address or a permission the client has withdrawn.
//!
//! AN UPDATE OF A REGISTRATION THAT IS GONE IS REFUSED: the entry survives
//! a DELETE, and what was withdrawn with it stays withdrawn.

use serde_json::{json, Map, Value};
use sts_core::errors::codes;

use super::checks::oauth::{
    CIBA_ATTRIBUTES, CLIENT_DISPLAY_MEMBERS, CLIENT_RESPONSE_ATTRIBUTES,
    INTROSPECTION_ATTRIBUTES, OIDC_SUBJECT_ATTRIBUTES,
    REQUEST_OBJECT_ATTRIBUTES, TLS_BOUND_TOKENS_ATTRIBUTE, TLS_SUBJECT_MEMBERS,
};
use super::checks::{localized, values, Coded};
use super::federated::Federation;
use super::record::{first_of, values_of, Fields, Record};
use super::write::{add_to, clear_observed_mark, note_description, How};
use super::ApplicationRegistry;
use crate::js;

/// What a software statement said, as `software_statement.resolve()`
/// verified it: never read off the document, whose member is only the
/// string the client sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatementFacts {
    pub issuer: String,
    pub trusted: bool,
    pub publisher: String,
    /// `native_sso` and its group, where a TRUSTED statement carried them.
    pub native_sso: Option<(bool, String)>,
}

/// How a client came to register (`register()`'s `options`).
#[derive(Debug, Clone, Copy)]
pub enum By<'a> {
    /// By itself (RFC 7591), with what its software statement said.
    Itself(Option<&'a StatementFacts>),
    /// Through an OpenID Federation, which says when it ends. A new one
    /// takes the place of an earlier one.
    Federation(&'a Federation),
}

/// The three attributes written about a statement
/// (`softwareStatementFactNames()`).
const STATEMENT_FACTS: [&str; 3] = [
    "appSoftwareStatementIssuer",
    "appSoftwareStatementTrusted",
    "appSoftwareStatementPublisher",
];

const RESPONSE_MODE: &str = "oauthResponseMode";
const RESPONSE_TYPE: &str = "oauthResponseType";

// `responseModesFor(responseTypes)`: the response modes a client of these
// response types can be answered in, in the register's order.
fn response_modes_for(types: Option<&Value>) -> Vec<&'static str> {
    let types: Vec<String> = values_of(types)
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
    [
        ("query", query),
        ("fragment", fragment),
        ("form_post", true),
        ("jwt", true),
        ("query.jwt", query),
        ("fragment.jwt", fragment),
        ("form_post.jwt", true),
    ]
    .into_iter()
    .filter_map(|(mode, wanted)| wanted.then_some(mode))
    .collect()
}

fn same_set(held: &[String], other: &[&str]) -> bool {
    let mut a: Vec<&str> = held.iter().map(String::as_str).collect();
    let mut b = other.to_vec();
    a.sort_unstable();
    b.sort_unstable();
    a == b
}

fn upper(flag: bool) -> Value {
    Value::from(if flag { "TRUE" } else { "FALSE" })
}

fn reads_true(value: &str) -> bool {
    value.to_uppercase() == "TRUE"
}

// A record being written from a document: every write goes through
// `set_field()`, and a seal that fails stops the whole registration.
struct Writing<'r> {
    reg: &'r ApplicationRegistry,
    record: &'r mut Record,
    meta: &'r Map<String, Value>,
}

impl Writing<'_> {
    fn set(&mut self, name: &str, value: &Value) -> Result<(), Coded> {
        self.reg.set_field(self.record, name, value).map(|_| ())
    }

    fn clear(&mut self, name: &str) {
        self.record.fields.shift_remove(name);
    }

    fn replace(&mut self, name: &str, value: &Value) -> Result<(), Coded> {
        self.clear(name);
        self.set(name, value)
    }

    // The member written where the document has one, over what is held.
    fn keep(&mut self, name: &str, member: &str) -> Result<(), Coded> {
        match self.meta.get(member).cloned() {
            Some(value) => self.set(name, &value),
            None => Ok(()),
        }
    }

    // `String(meta[member] || '').trim()`, cleared where that is empty.
    fn text(&mut self, name: &str, member: &str) -> Result<(), Coded> {
        let value = js::trim(&js::or_empty(self.meta.get(member))).to_string();
        self.replace(name, &Value::from(value))
    }

    // A boolean member as TRUE or FALSE, cleared where it is not one.
    fn flag(&mut self, name: &str, member: &str) -> Result<(), Coded> {
        match self.meta.get(member).and_then(Value::as_bool) {
            Some(flag) => self.replace(name, &upper(flag)),
            None => {
                self.clear(name);
                Ok(())
            }
        }
    }

    // A list member's values as text, cleared where there is none.
    fn list(&mut self, name: &str, member: &str) -> Result<(), Coded> {
        let values: Vec<String> = self
            .meta
            .get(member)
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .map(|one| js::trim(&js::string(one)).to_string())
                    .collect()
            })
            .unwrap_or_default();
        self.clear(name);
        if values.is_empty() {
            return Ok(());
        }
        self.set(name, &json!(values))
    }

    fn statement(
        &mut self,
        statement: Option<&StatementFacts>,
    ) -> Result<(), Coded> {
        for name in STATEMENT_FACTS {
            self.clear(name);
        }
        let Some(held) = statement.filter(|s| !s.issuer.is_empty()) else {
            return Ok(());
        };
        self.set(STATEMENT_FACTS[0], &json!(held.issuer))?;
        self.set(STATEMENT_FACTS[1], &upper(held.trusted))?;
        self.set(STATEMENT_FACTS[2], &json!(held.publisher))?;
        // NATIVE SSO (#130): only from a trusted statement. The group is
        // the boundary between apps that may share a device session, so a
        // client that could name its own would join any vendor's apps.
        if let (true, Some((on, group))) = (held.trusted, &held.native_sso) {
            self.set("oauthNativeSso", &upper(*on))?;
            self.replace("oauthNativeSsoGroup", &json!(group))?;
        }
        Ok(())
    }

    fn credentials(&mut self) -> Result<(), Coded> {
        // The secret has an attribute of its own, which a reading puts back
        // (`registration_of()` here and `registrationOf()` in Node), so the
        // document is not a second place that holds it.
        let mut document = self.meta.clone();
        document.shift_remove("client_secret");
        let document = Value::Object(document).to_string();
        self.set("appRegistrationJson", &Value::from(document))?;
        self.keep("appRegistrationAccessToken", "registration_access_token")?;
        let id = Value::from(self.record.identifier.clone());
        self.set("oauthClientId", &id)?;
        let expires = self
            .meta
            .get("client_secret_expires_at")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let secret = self
            .meta
            .get("client_secret")
            .cloned()
            .unwrap_or(Value::Null);
        self.reg
            .put_client_secret(self.record, &secret, Some(expires))?;
        if let Some(jwks) = self.meta.get("jwks").filter(|j| js::truthy(j)) {
            let text = match jwks {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            self.set("oauthJwks", &Value::from(text))?;
        }
        self.keep("oauthJwksUri", "jwks_uri")?;
        for (member, attribute, _) in TLS_SUBJECT_MEMBERS {
            self.text(attribute, member)?;
        }
        self.flag(
            TLS_BOUND_TOKENS_ATTRIBUTE,
            "tls_client_certificate_bound_access_tokens",
        )
    }

    fn protection(&mut self) -> Result<(), Coded> {
        for (member, attribute) in INTROSPECTION_ATTRIBUTES
            .iter()
            .chain(OIDC_SUBJECT_ATTRIBUTES)
            .chain(CIBA_ATTRIBUTES)
        {
            self.text(attribute, member)?;
        }
        for (member, attribute) in REQUEST_OBJECT_ATTRIBUTES {
            match *member {
                "request_uris" => self.list(attribute, member)?,
                "require_signed_request_object" => {
                    self.flag(attribute, member)?;
                }
                _ => self.text(attribute, member)?,
            }
        }
        self.flag(
            "oauthRequirePushedAuthorizationRequests",
            "require_pushed_authorization_requests",
        )?;
        self.text("oauthCommandEndpoint", "command_endpoint")?;
        self.flag(
            "oauthBackchannelUserCodeParameter",
            "backchannel_user_code_parameter",
        )?;
        for (member, attribute) in CLIENT_RESPONSE_ATTRIBUTES {
            // The acr values are one space-separated value, in order, and a
            // maximum age of 0 is a value.
            let value = match self.meta.get(*member) {
                Some(Value::Array(list)) => list
                    .iter()
                    .map(|one| js::trim(&js::string(one)).to_string())
                    .filter(|one| !one.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
                other => js::trim(&js::unless_null(other)).to_string(),
            };
            self.replace(attribute, &Value::from(value))?;
        }
        self.list(
            "oauthAuthorizationDetailsTypes",
            "authorization_details_types",
        )
    }

    fn addresses(&mut self) -> Result<(), Coded> {
        self.keep("oauthRedirectUri", "redirect_uris")?;
        // A registration is an explicit statement, so an address it names
        // is registered however it first got onto the entry.
        for uri in values_of(self.meta.get("redirect_uris")) {
            clear_observed_mark(self.record, "oauthRedirectUri", &uri);
        }
        self.keep("oauthPostLogoutRedirectUri", "post_logout_redirect_uris")?;
        for (uri, member, flag, session) in [
            (
                "oauthFrontchannelLogoutUri",
                "frontchannel_logout_uri",
                "oauthFrontchannelLogoutSessionRequired",
                "frontchannel_logout_session_required",
            ),
            (
                "oauthBackchannelLogoutUri",
                "backchannel_logout_uri",
                "oauthBackchannelLogoutSessionRequired",
                "backchannel_logout_session_required",
            ),
        ] {
            self.keep(uri, member)?;
            // Written only where the document SAID something: "false" and
            // "not stated" are different facts about a client.
            if let Some(said) = self.meta.get(session) {
                let said = upper(js::truthy(said));
                self.set(flag, &said)?;
            }
        }
        self.keep("appHomePageUrl", "client_uri")?;
        self.clear("oauthInitiateLoginUri");
        self.keep("oauthInitiateLoginUri", "initiate_login_uri")?;
        for (member, attribute) in CLIENT_DISPLAY_MEMBERS {
            self.clear(attribute);
            if self.meta.get(*member).is_some_and(Value::is_string) {
                self.keep(attribute, member)?;
            }
        }
        let tagged = localized::registration_values(self.meta);
        self.clear("oauthLocalizedClientMetadata");
        if tagged.is_empty() {
            return Ok(());
        }
        self.set("oauthLocalizedClientMetadata", &json!(tagged))
    }

    fn flows(&mut self, created: bool) -> Result<(), Coded> {
        let before = response_modes_for(self.record.fields.get(RESPONSE_TYPE));
        for (attribute, member) in [
            ("oauthGrantType", "grant_types"),
            (RESPONSE_TYPE, "response_types"),
        ] {
            self.clear(attribute);
            self.keep(attribute, member)?;
        }
        // THE RESPONSE MODES (ASVS 5.0.0 10.4.12) are derived from the
        // response types where this registration made the client. On an
        // entry that existed the list follows only where it was the
        // derivation of the old types: an administrator's list is kept, and
        // an empty one stays empty.
        let held = values_of(self.record.fields.get(RESPONSE_MODE));
        let after = response_modes_for(self.record.fields.get(RESPONSE_TYPE));
        let derive = if created {
            held.is_empty()
        } else {
            !held.is_empty()
                && same_set(&held, &before)
                && !same_set(&held, &after)
        };
        if derive {
            self.clear(RESPONSE_MODE);
            if !after.is_empty() {
                self.set(RESPONSE_MODE, &json!(after))?;
            }
        }
        // The token response types asked for are ALSO the client's
        // permission to use them (#1296): the endpoint has refused any the
        // realm does not let a client enable for itself.
        let mut allowed: Vec<String> = Vec::new();
        for one in self
            .meta
            .get("response_types")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let one = values::canonical_response_type(&js::string(one));
            if values::TOKEN_RESPONSE_TYPES.contains(&one.as_str())
                && !allowed.contains(&one)
            {
                allowed.push(one);
            }
        }
        self.clear("oauthAllowedTokenResponseTypes");
        if !allowed.is_empty() {
            self.set("oauthAllowedTokenResponseTypes", &json!(allowed))?;
        }
        // `scope` is a DECLARATION, so it goes on the declared attribute
        // and never on `oauthScope`, which is what the client ASKED for.
        let declared: Vec<String> =
            js::split_on(&js::or_empty(self.meta.get("scope")), js::is_space)
                .into_iter()
                .filter(|one| !one.is_empty())
                .collect();
        self.clear("oauthAllowedScope");
        if !declared.is_empty() {
            self.set("oauthAllowedScope", &json!(declared))?;
        }
        // An omitted method means client_secret_basic, and the entry states
        // the effective value. One that is present and blank is not an
        // omission, and clears nothing.
        let method = "oauthTokenEndpointAuthMethod";
        let stated = match self.meta.get("token_endpoint_auth_method") {
            None => "client_secret_basic".to_string(),
            Some(stated) => js::trim(&js::string(stated)).to_string(),
        };
        if !stated.is_empty() {
            self.replace(method, &json!(stated))?;
        }
        Ok(())
    }
}

impl ApplicationRegistry {
    // `applyRegistrationFields(record, registration, statement, options)`.
    fn apply_registration(
        &self,
        record: &mut Record,
        meta: &Map<String, Value>,
        statement: Option<&StatementFacts>,
        created: bool,
    ) -> Result<(), Coded> {
        let mut writing = Writing {
            reg: self,
            record,
            meta,
        };
        writing.statement(statement)?;
        writing.credentials()?;
        writing.protection()?;
        writing.addresses()?;
        writing.flows(created)?;
        values::record_oauth_confidential(record, None);
        Ok(())
    }

    // Who registered it. An administrator's entry that registers itself
    // later is the administrator's still. When a federation's registration
    // ends is what its client is known until, so one that cannot be written
    // refuses the registration.
    fn registered_by(
        &self,
        record: &mut Record,
        by: By<'_>,
    ) -> Result<(), Coded> {
        let of = match by {
            By::Federation(of) => of,
            By::Itself(_) => {
                if first_of(&record.fields, "appRegisteredBy").is_empty() {
                    let itself = json!("rfc7591");
                    self.set_field(record, "appRegisteredBy", &itself)?;
                }
                return Ok(());
            }
        };
        for (name, value) in [
            ("appRegisteredBy", format!("oidfed-{}", of.manner)),
            ("appFederationRegistration", of.manner.clone()),
            ("appFederationExpiresAt", of.expires_s.to_string()),
            ("appFederationTrustAnchor", of.trust_anchor.clone()),
        ] {
            record.fields.shift_remove(name);
            self.set_field(record, name, &json!(value))?;
        }
        Ok(())
    }

    // The document's `client_name` as the application's name.
    fn name_from(record: &mut Record, meta: &Map<String, Value>) {
        if let Some(name) = meta.get("client_name").filter(|n| js::truthy(n)) {
            record.name = js::string(name);
        }
    }

    /// `register(clientId, registration, {softwareStatement, federation})`:
    /// a registration written onto the client's entry, created where there is
    /// none. False where the document is refused, a credential could not be
    /// sealed or the directory would not take it: NOT STORED IS NOT
    /// REGISTERED, and the caller answers so.
    #[tracing::instrument(level = "debug", skip(self, meta, by))]
    pub fn register(
        &self,
        client_id: &str,
        meta: &Map<String, Value>,
        by: By<'_>,
    ) -> bool {
        if let Some(problem) = self.registration_backstop(meta) {
            tracing::warn!(
                "{}applications: client \"{}\" was not registered: {}",
                sts_core::log::tag(problem.code),
                client_id,
                problem.description
            );
            return false;
        }
        let loaded = self.load(client_id);
        let known = loaded.known;
        let mut record = loaded.record;
        // An entry only a sighting made is created by its registration.
        let sighting_only = known
            && !record.registered
            && first_of(&record.fields, "appRegisteredBy").is_empty();
        let now = self.env().now_ms();
        record.registered = true;
        let (statement, through) = match by {
            By::Itself(statement) => (statement, "RFC 7591".to_string()),
            By::Federation(of) => {
                (None, format!("OpenID Federation ({})", of.manner))
            }
        };
        if let Err(e) = self.registered_by(&mut record, by) {
            tracing::error!(
                "{}applications: client \"{}\" was not registered: {}",
                sts_core::log::tag(e.code),
                client_id,
                e.message
            );
            return false;
        }
        if record.first_at == 0 {
            record.first_at = now;
        }
        record.last_at = now;
        add_to(&mut record.kinds, "oauth2-client");
        add_to(&mut record.protocols, "OAuth 2.0");
        let described = match by {
            By::Itself(_) => "registered through RFC 7591 dynamic client \
                              registration"
                .to_string(),
            By::Federation(of) => format!(
                "registered through an OpenID Federation Trust Chain ({})",
                of.manner
            ),
        };
        note_description(&mut record, &described);
        Self::name_from(&mut record, meta);
        if let Err(e) = self.apply_registration(
            &mut record,
            meta,
            statement,
            !known || sighting_only,
        ) {
            tracing::error!(
                "{}applications: client \"{}\" was not registered: {}",
                sts_core::log::tag(e.code),
                client_id,
                e.message
            );
            return false;
        }
        let written = self.save(&mut record, &How::default());
        self.effects.audit(&json!({
            "action": if known { "application.update" }
                      else { "application.create" },
            "actor": "", "protocol": "OAuth 2.0", "channel": "internal",
            "target": client_id,
            "summary": format!(
                "Client \"{}\" registered through {}", client_id, through),
            "detail": {
                "identifier": client_id, "registered": true,
                "redirectUris": meta.get("redirect_uris")
                    .and_then(Value::as_array).map_or(0, Vec::len),
                "storedInDirectory": written,
            },
        }));
        if !written {
            tracing::warn!(
                "{}applications: client \"{}\" could not be stored — there \
                 is no directory or it is full — and is not registered.",
                sts_core::log::tag(if self.registry_available() {
                    codes::STS_REG_0020
                } else {
                    codes::STS_REG_0002
                }),
                client_id
            );
        }
        written
    }

    /// `updateRegistration(clientId, registration, options)` (RFC 7592
    /// section 2.2): the registration replaced. False where the document is
    /// refused, the registration is gone or nothing could be written.
    #[tracing::instrument(level = "debug", skip(self, meta, statement))]
    pub fn update_registration(
        &self,
        client_id: &str,
        meta: &Map<String, Value>,
        statement: Option<&StatementFacts>,
    ) -> bool {
        if let Some(problem) = self.registration_backstop(meta) {
            tracing::warn!(
                "{}applications: client \"{}\" was not updated: {}",
                sts_core::log::tag(problem.code),
                client_id,
                problem.description
            );
            return false;
        }
        let loaded = self.load(client_id);
        let mut record = loaded.record;
        if !loaded.known || !record.registered {
            return false;
        }
        record.last_at = self.env().now_ms();
        Self::name_from(&mut record, meta);
        if let Err(e) =
            self.apply_registration(&mut record, meta, statement, false)
        {
            tracing::error!(
                "{}applications: client \"{}\" was not updated: {}",
                sts_core::log::tag(e.code),
                client_id,
                e.message
            );
            return false;
        }
        self.save(&mut record, &How::default())
    }

    /// `forgetRegistration(clientId)` (RFC 7592 section 2.3): the
    /// REGISTRATION goes, with its secret and its registration access
    /// token, and the entry stays: this register records what the service
    /// has seen. Whether there was one to forget.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget_registration(&self, client_id: &str) -> bool {
        let loaded = self.load(client_id);
        if !loaded.known {
            return false;
        }
        let mut record = loaded.record;
        record.registered = false;
        if first_of(&record.fields, "appRegisteredBy") == "rfc7591" {
            record.fields.shift_remove("appRegisteredBy");
        }
        for name in [
            "appRegistrationJson",
            "appRegistrationAccessToken",
            "oauthClientSecret",
        ]
        .into_iter()
        .chain(STATEMENT_FACTS)
        {
            record.fields.shift_remove(name);
        }
        values::record_oauth_confidential(&mut record, None);
        note_description(&mut record, "its RFC 7592 registration was deleted");
        record.last_at = self.env().now_ms();
        self.save(&mut record, &How::default())
    }

    // `federationExpired(fields)` (#134, 12.3): a federation registration
    // that has ended is no registration.
    fn federation_ended(&self, fields: &Fields) -> bool {
        // An end that cannot be read is one that has passed.
        !first_of(fields, "appFederationRegistration").is_empty()
            && !first_of(fields, "appFederationExpiresAt")
                .parse::<i64>()
                .is_ok_and(|at| at > self.now_sec())
    }

    /// `registrationOf(clientId)`: the registration as RFC 7592 section 3
    /// answers it — the document kept whole, with the entry's attributes
    /// over it, since an administrator edits those.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn registration_of(
        &self,
        client_id: &str,
    ) -> Option<Map<String, Value>> {
        let loaded = self.load(client_id);
        let record = &loaded.record;
        let fields = &record.fields;
        if !loaded.known || !record.registered || self.federation_ended(fields)
        {
            return None;
        }
        let raw = first_of(fields, "appRegistrationJson");
        let mut out = match serde_json::from_str(&raw) {
            Ok(Value::Object(document)) => document,
            _ if raw.is_empty() => Map::new(),
            _ => {
                tracing::warn!(
                    "{}applications: appRegistrationJson on \"{}\" is not a \
                     JSON object and was ignored; the registration is \
                     rebuilt from the attributes beside it.",
                    sts_core::log::tag(codes::STS_REG_0024),
                    client_id
                );
                Map::new()
            }
        };
        if let Some(secret) = self.primary_client_secret_of(fields, None) {
            out.insert("client_secret".into(), json!(secret.secret));
            out.insert(
                "client_secret_expires_at".into(),
                json!(secret.expires_at),
            );
        }
        if fields.contains_key("appRegistrationAccessToken") {
            out.insert(
                "registration_access_token".into(),
                json!(self.registration_access_token_of(fields)),
            );
        }
        // Written over the document where the entry holds them, and left as
        // the document has them where it does not.
        for (member, attribute) in [
            ("redirect_uris", "oauthRedirectUri"),
            ("post_logout_redirect_uris", "oauthPostLogoutRedirectUri"),
            ("grant_types", "oauthGrantType"),
            ("response_types", RESPONSE_TYPE),
        ] {
            if fields.contains_key(attribute) {
                out.insert(
                    member.into(),
                    json!(values_of(fields.get(attribute))),
                );
            }
        }
        for (member, attribute) in [
            ("frontchannel_logout_uri", "oauthFrontchannelLogoutUri"),
            ("backchannel_logout_uri", "oauthBackchannelLogoutUri"),
            ("command_endpoint", "oauthCommandEndpoint"),
            ("token_endpoint_auth_method", "oauthTokenEndpointAuthMethod"),
        ] {
            let held = first_of(fields, attribute);
            if !held.is_empty() {
                out.insert(member.into(), json!(held));
            }
        }
        for (member, attribute) in [
            (
                "frontchannel_logout_session_required",
                "oauthFrontchannelLogoutSessionRequired",
            ),
            (
                "backchannel_logout_session_required",
                "oauthBackchannelLogoutSessionRequired",
            ),
        ] {
            let held = first_of(fields, attribute);
            if !held.is_empty() {
                out.insert(member.into(), json!(reads_true(&held)));
            }
        }
        // The entry's word alone: a member it does not hold is withdrawn.
        let mut only = |member: &str, value: Option<Value>| match value {
            Some(value) => {
                out.insert(member.to_string(), value);
            }
            None => {
                out.shift_remove(member);
            }
        };
        let text = |attribute: &str| {
            let held = first_of(fields, attribute);
            (!js::trim(&held).is_empty()).then(|| Value::from(held))
        };
        let flag = |attribute: &str| {
            let held = first_of(fields, attribute);
            (!js::trim(&held).is_empty()).then(|| json!(reads_true(&held)))
        };
        let list = |attribute: &str| {
            let held = values_of(fields.get(attribute));
            (!held.is_empty()).then(|| json!(held))
        };
        let scopes: Vec<String> = values_of(fields.get("oauthAllowedScope"))
            .into_iter()
            .filter(|one| !js::trim(one).is_empty())
            .collect();
        only(
            "scope",
            (!scopes.is_empty()).then(|| json!(scopes.join(" "))),
        );
        for (member, attribute) in INTROSPECTION_ATTRIBUTES
            .iter()
            .chain(OIDC_SUBJECT_ATTRIBUTES)
        {
            only(member, text(attribute));
        }
        let responses = self.client_response_members_of(fields, client_id);
        for (member, _) in CLIENT_RESPONSE_ATTRIBUTES {
            only(member, responses.get(*member).cloned());
        }
        for (member, attribute) in REQUEST_OBJECT_ATTRIBUTES {
            let held = match *member {
                "request_uris" => list(attribute),
                "require_signed_request_object" => flag(attribute),
                _ => text(attribute),
            };
            only(member, held);
        }
        only(
            "require_pushed_authorization_requests",
            flag("oauthRequirePushedAuthorizationRequests"),
        );
        for (member, attribute, _) in TLS_SUBJECT_MEMBERS {
            only(member, text(attribute));
        }
        only(
            "tls_client_certificate_bound_access_tokens",
            flag(TLS_BOUND_TOKENS_ATTRIBUTE),
        );
        only(
            "authorization_details_types",
            list("oauthAuthorizationDetailsTypes"),
        );
        out.insert("client_id".into(), json!(record.identifier));
        Some(out)
    }

    /// `revokeRegistrationAccessToken(token)` (RFC 7592 section 2): a token
    /// presented for a client that is not there is another client's, and
    /// that client's is revoked. Whose it was, or empty.
    ///
    /// THIS READS EVERY APPLICATION THAT HOLDS ONE: the token is sealed on
    /// its entry, so no index finds its value.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn revoke_registration_access_token(&self, token: &str) -> String {
        if token.is_empty() {
            return String::new();
        }
        let holder = self.having("appRegistrationAccessToken").into_iter();
        let holder = holder.map(|item| item.record).find(|record| {
            let held = self.registration_access_token_of(&record.fields);
            !held.is_empty()
                && sts_crypto::secrets::constant_time_equals(
                    token.as_bytes(),
                    held.as_bytes(),
                )
        });
        let Some(mut record) = holder else {
            return String::new();
        };
        record.fields.shift_remove("appRegistrationAccessToken");
        if !self.save(&mut record, &How::default()) {
            tracing::error!(
                "{}applications: the registration access token of \"{}\", \
                 presented for another client, could not be revoked.",
                sts_core::log::tag(codes::STS_REG_0020),
                record.identifier
            );
            return String::new();
        }
        tracing::warn!(
            "{}applications: a registration access token of \"{}\" was \
             presented for another client, and is revoked (RFC 7592 section \
             2).",
            sts_core::log::tag(codes::STS_OAUTH_0596),
            record.identifier
        );
        record.identifier
    }

    /// `softwareStatementFactsOf(clientId)`: how a registered client got in
    /// as far as a software statement goes; `None` when it presented none.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn software_statement_facts_of(
        &self,
        client_id: &str,
    ) -> Option<StatementFacts> {
        let loaded = self.load(client_id);
        let held = |name: &str| first_of(&loaded.record.fields, name);
        let issuer = held(STATEMENT_FACTS[0]);
        (loaded.known && !issuer.is_empty()).then(|| StatementFacts {
            issuer,
            trusted: held(STATEMENT_FACTS[1]) == "TRUE",
            publisher: held(STATEMENT_FACTS[2]),
            native_sso: None,
        })
    }
}
