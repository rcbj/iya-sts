// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE COMPOSITION ROOT'S ONE CALL (`common/protocol_stack.ts`'s `23a`,
//! second to last): the sign-out built over what the runtime holds, its
//! routes, and the `/authn-api` door's page operations filled.
//!
//! WHAT EACH PORT IS ANSWERED WITH TODAY, and who fills it later:
//!
//! * the SESSION is `sts-authn`'s `Sessions` ([`SessionsPort`]) — every
//!   end through `end_session_by_id()`, so the RFC 9700 refresh rule, the
//!   product revocation of the session's access tokens (#1449), CAEP and
//!   the audit row are the session core's, exactly as in Node;
//! * the TOKENS are `sts-oauth`'s register where the runtime holds one
//!   ([`TokensPort`]): listed by holder, revoked into the ONE revocation
//!   set; assertions, tickets, SVIDs and credentials are `sts-registers`'
//!   `IssuedArtifacts`;
//! * the front and the back CHANNEL are [`crate::channels`];
//! * the authorization CODES are `sts-oauth`'s ([`crate::codes`]);
//! * SAML 2.0, the wallet families and Kerberos fill a [`Slot`] each when
//!   they are built, which is after the sign-out is;
//! * every other family answers as Node answers where that family has
//!   nothing configured ([`Unported`]): nobody is notified through
//!   WS-Federation or a federation partner;
//!   and there is no grant of Grant Management's, no UMA token and no
//!   directory connection, because this runtime makes none.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::{json, Map, Value};
use sts_authn::ports::{People, Request, Response};
use sts_authn::Sessions;
use sts_core::mode::Mode;
use sts_core::realm::RealmRegistry;
use sts_core::settings::{SettingValue, Settings};
use sts_oauth::grant_signals::Act;

use crate::door::{SignOutDoor, SignOutPages};
use crate::js::{or_empty, string_of, truthy};
use crate::logout::{Logout, LogoutDeps};
use crate::ports::*;

/// A setting as Node's `config.value()` answers it.
fn json_of(value: SettingValue) -> Value {
    match value {
        SettingValue::Text(t) => Value::String(t),
        SettingValue::Int(n) => json!(n),
        SettingValue::Bool(b) => Value::Bool(b),
        SettingValue::List(l) => json!(l),
    }
}

fn now_ms() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64
}

/// The session core's request, with the door's.
fn request_of(asked: &Asked) -> &Request {
    &asked.request
}

fn into_reply(reply: &mut Reply, response: Response) {
    reply.cookies.extend(response.cookies);
}

/// `authn/authn.ts`, over `sts-authn`'s `Sessions`.
pub struct SessionsPort {
    pub sessions: Arc<Sessions>,
    pub begin: Arc<dyn Fn(&Value) -> String + Send + Sync>,
}

impl AuthnPort for SessionsPort {
    // The session window (#350) is not in this runtime: every session is
    // in the one in-memory map, so the walk is the read.
    fn session_window_on(&self) -> bool {
        false
    }

    fn sessions_held_under(
        &self,
        username: &str,
        subject: &str,
    ) -> Option<Vec<Value>> {
        Some(
            self.sessions
                .store()
                .entries()
                .into_iter()
                .map(|(_, v)| v)
                .filter(|s| {
                    let user = s.get("user");
                    or_empty(user.and_then(|u| u.get("username"))) == username
                        || (!subject.is_empty()
                            && or_empty(user.and_then(|u| u.get("sub")))
                                == subject)
                })
                .collect(),
        )
    }

    fn sessions_matching(&self) -> Option<Vec<Value>> {
        let now = now_ms();
        Some(
            self.sessions
                .store()
                .entries()
                .into_iter()
                .map(|(_, v)| v)
                .filter(|s| {
                    self.sessions.session_ended(Some(s), now).is_empty()
                })
                .collect(),
        )
    }

    fn session_by_id(&self, id: &str) -> Option<Value> {
        self.sessions.session_by_id(id)
    }

    fn session_view(&self, session: &Value) -> Value {
        let view = sts_authn::record::view(session.as_object());
        serde_json::to_value(view).unwrap_or(Value::Null)
    }

    fn session_started_at(&self, session: &Value) -> f64 {
        self.sessions.session_started_at(session) as f64
    }

    fn session_ended(&self, session: &Value, now_ms: f64) -> bool {
        !self
            .sessions
            .session_ended(Some(session), now_ms)
            .is_empty()
    }

    fn session_lifetime_ms(&self) -> f64 {
        self.sessions.session_lifetime_ms()
    }

    fn session_idle_timeout_ms(&self) -> f64 {
        self.sessions.session_idle_timeout_ms()
    }

    fn device_binding_of(&self, session: &Value) -> Value {
        self.sessions.device_binding_of(session)
    }

    fn end_session_by_id(&self, id: &str, via: &str, entity: &str) -> bool {
        self.sessions.end_session_by_id(id, via, entity).is_some()
    }

    fn note_session_changed(&self, session: &Value) {
        let sid = string_of(session.get("id"));
        let replacement = session.as_object().cloned().unwrap_or_default();
        if !self
            .sessions
            .note_session_changed(&sid, |o| *o = replacement)
        {
            tracing::debug!("logout: the session {} had gone.", sid);
        }
    }

    fn multiple_accounts(&self) -> bool {
        self.sessions.multiple_accounts()
    }

    fn hint_account_key(&self, asked: &Asked, key: &str) {
        self.sessions.hint_account_key(request_of(asked), key);
    }

    fn hint_account(&self, asked: &Asked, hint: &Value) {
        self.sessions.hint_account(request_of(asked), hint);
    }

    fn session_of(&self, asked: &Asked) -> Option<Value> {
        self.sessions.session_to_end(request_of(asked))
    }

    fn signed_in_accounts(&self, asked: &Asked) -> Vec<Value> {
        self.sessions.signed_in_accounts(request_of(asked))
    }

    fn after_account_sign_out(&self, asked: &Asked, reply: &mut Reply) {
        let mut response = Response::default();
        let _moved = self
            .sessions
            .after_account_sign_out(request_of(asked), &mut response);
        into_reply(reply, response);
    }

    fn clear_session_cookie(&self, reply: &mut Reply) {
        let mut response = Response::default();
        self.sessions.clear_session_cookie(&mut response, "");
        into_reply(reply, response);
    }

    fn clear_site_data_after_sign_out(&self, asked: &Asked, reply: &mut Reply) {
        if self
            .sessions
            .clear_site_data_after_sign_out(request_of(asked))
        {
            reply
                .headers
                .push(("clear-site-data".into(), "\"storage\"".into()));
        }
    }

    fn arrival(&self, asked: &Asked, reply: &mut Reply) {
        let request = request_of(asked);
        self.sessions.touch_arrival_session(request);
        if self
            .sessions
            .cookie_session(Some(request), "sts_session")
            .is_some()
        {
            return;
        }
        let mut response = Response::default();
        if self
            .sessions
            .start_arrival_session(request, &mut response, "arrival")
            .is_none()
        {
            tracing::debug!("logout: no arrival session was started.");
        }
        into_reply(reply, response);
    }

    fn begin_authentication(
        &self,
        opts: &Value,
        _asked: Option<&Asked>,
    ) -> String {
        (self.begin)(opts)
    }

    fn session_names_factor(&self, session: &Value, factor: &Value) -> bool {
        let kind = or_empty(factor.get("kind"));
        let print = if kind == "webauthn" {
            credential_fingerprint(&or_empty(factor.get("credentialId")))
        } else {
            String::new()
        };
        if kind.is_empty() || (kind == "webauthn" && print.is_empty()) {
            return false;
        }
        let events = session
            .get("events")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        events.iter().any(|event| {
            let given = event
                .get("context")
                .and_then(|c| c.get("credential"))
                .cloned()
                .unwrap_or(Value::Null);
            let was = or_empty(given.get("kind"));
            match kind.as_str() {
                "webauthn" => {
                    was == "webauthn"
                        && or_empty(given.get("fingerprint")) == print
                }
                "email" => {
                    was.starts_with("email-")
                        && event
                            .get("amr")
                            .and_then(Value::as_array)
                            .is_some_and(|a| a.len() > 1)
                }
                _ => was == kind,
            }
        })
    }
}

/// `credentialFingerprint(id)`: base64url of its SHA-256.
fn credential_fingerprint(identifier: &str) -> String {
    if identifier.is_empty() {
        return String::new();
    }
    sts_crypto::b64::encode(
        &sts_crypto::jws_alg::Hash::Sha256.digest(identifier.as_bytes()),
    )
}

/// `identityOf(value).key` (`common/admin_stats.js`): a `urn:uuid:` subject
/// is its person's name where it resolves; a realm-qualified name is the
/// name; a DN or a DID is itself.
pub struct IdentityKeys {
    pub people: Arc<dyn People>,
}

impl IdentityKeys {
    fn of(&self, value: &str) -> (String, bool) {
        let text = value.trim();
        if text.is_empty() {
            return (String::new(), false);
        }
        let rest = text.strip_prefix("urn:sts:user:").unwrap_or(text);
        if rest.len() >= 9 && rest[..9].eq_ignore_ascii_case("urn:uuid:") {
            let named = self.people.name_for_subject(rest);
            if named.is_empty() {
                return (rest.to_string(), true);
            }
            return (named, false);
        }
        let dn = {
            let mut c = rest.chars();
            matches!(c.next(), Some(ch) if ch.is_ascii_alphabetic())
                && rest.split_once('=').is_some_and(|(n, _)| {
                    n.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
                })
        };
        let did = rest.len() > 4
            && rest[..4].eq_ignore_ascii_case("did:")
            && rest[4..].split_once(':').is_some_and(|(m, _)| {
                !m.is_empty() && m.chars().all(|c| c.is_ascii_alphanumeric())
            });
        if !dn && !did {
            if let Some(at) = rest.rfind('@').filter(|a| *a > 0) {
                return (rest[..at].to_string(), false);
            }
        }
        (rest.to_string(), false)
    }

    /// `identityKeyOf(value)`.
    // A hot path: once per row and per record; no span.
    pub fn key_of(&self, value: &str) -> String {
        self.of(value).0
    }

    /// `holderKeyOf(username, sub)`.
    // A hot path: once per row and per record; no span.
    pub fn holder_key_of(&self, username: &str, sub: &str) -> String {
        if sub.len() >= 9 && sub[..9].eq_ignore_ascii_case("urn:uuid:") {
            let (key, unresolved) = self.of(sub);
            if !key.is_empty() && !unresolved {
                return key;
            }
        }
        self.key_of(if username.is_empty() { sub } else { username })
    }
}

/// `common/admin_stats.js` over `sts-oauth`'s token register.
pub struct TokensPort {
    /// What was issued that is no JWT.
    pub artifacts: Arc<sts_registers::issued_artifacts::IssuedArtifacts>,
    pub keys: IdentityKeys,
    pub register: Option<Arc<sts_oauth::minted::TokenRegister>>,
    pub settings: Arc<Settings>,
}

impl TokensPort {
    /// `tokenStateOf(record, now)`.
    fn state_of(&self, record: &Value, now: f64) -> &'static str {
        let skew = self.settings.value_of("oauth2.clockSkewS").as_int() as f64
            * 1000.0;
        let exp = crate::js::number_or_zero(record.get("exp"));
        let nbf = crate::js::number_or_zero(record.get("nbf"));
        if truthy(record.get("revoked")) {
            return "revoked";
        }
        if exp != 0.0 && exp * 1000.0 + skew <= now {
            return "expired";
        }
        if nbf != 0.0 && nbf * 1000.0 - skew > now {
            return "not yet valid";
        }
        if exp == 0.0 {
            return "no expiry stated";
        }
        "valid"
    }
}

impl TokensPort {
    /// `holdingsOf()`'s artifacts: each under its subject and, where it was
    /// issued for somebody its subject does not name, under them.
    fn artifacts_into(&self, out: &mut Map<String, Value>) {
        for row in self.artifacts.list() {
            let named =
                |member: &str| self.keys.key_of(&or_empty(row.get(member)));
            let (subject, person) = (named("subject"), named("person"));
            let mut whose = vec![subject];
            if !person.is_empty() && person != whose[0] {
                whose.push(person);
            }
            for key in whose {
                let held = out.get_mut(&key);
                if let Some(Value::Array(list)) =
                    held.and_then(|h| h.get_mut("artifacts"))
                {
                    list.push(row.clone());
                }
            }
        }
    }
}

impl StatsPort for TokensPort {
    fn holder_key_of(&self, username: &Value, sub: &Value) -> String {
        self.keys
            .holder_key_of(&or_empty(Some(username)), &or_empty(Some(sub)))
    }

    fn identity_key_of(&self, name: &str) -> String {
        self.keys.key_of(name)
    }

    fn holdings_of(&self, keys: &[String]) -> Map<String, Value> {
        let mut out = Map::new();
        for k in keys {
            out.insert(k.clone(), json!({ "tokens": [], "artifacts": [] }));
        }
        let Some(register) = &self.register else {
            self.artifacts_into(&mut out);
            return out;
        };
        // THE REGISTER'S ROWS, READ THROUGH ITS ONE WALK: `revoke_where()`
        // hands its predicate every revocable, unrevoked row — the only
        // rows the `token` family lists — and a predicate that answers
        // false revokes none of them. `sts-oauth` offers no listing of its
        // own yet (the OAuth slice's, part two).
        let seen = std::sync::Mutex::new(Vec::new());
        {
            let collect = |record: &Value| -> bool {
                if let Ok(mut s) = seen.lock() {
                    s.push(record.clone());
                }
                false
            };
            let realm = sts_core::realm::current_id();
            let none = register.revoke_where(
                &realm,
                &collect,
                "",
                Act::default(),
                now_ms() as i64,
            );
            debug_assert_eq!(none, 0);
        }
        let rows = seen.into_inner().unwrap_or_default();
        let now = now_ms();
        for record in rows {
            let key = self.holder_key_of(
                record.get("username").unwrap_or(&Value::Null),
                record.get("sub").unwrap_or(&Value::Null),
            );
            if let Some(held) = out.get_mut(&key) {
                let mut row = Map::new();
                row.insert("state".into(), json!(self.state_of(&record, now)));
                if let Value::Object(o) = &record {
                    for (k, v) in o {
                        row.insert(k.clone(), v.clone());
                    }
                }
                if let Some(Value::Array(list)) = held.get_mut("tokens") {
                    list.push(Value::Object(row));
                }
            }
        }
        self.artifacts_into(&mut out);
        out
    }

    fn revoke(&self, jti: &str, why: &str, opts: &Value) -> bool {
        let entity = opts["initiatingEntity"].as_str().unwrap_or("");
        match &self.register {
            Some(r) => r.revoke(
                &sts_core::realm::current_id(),
                jti,
                why,
                Act::by(entity),
                now_ms() as i64,
            ),
            None => false,
        }
    }

    fn artifact_by_key(&self, key: &str) -> Option<Value> {
        self.artifacts.by_key(key)
    }

    fn revoke_artifact(&self, record: &Value, why: &str) -> bool {
        self.artifacts.revoke(&or_empty(record.get("key")), why)
    }

    fn issued_artifacts_of_kind(&self, kind: &str) -> Vec<Value> {
        let mut rows = self.artifacts.list();
        rows.retain(|row| row["kind"] == kind);
        rows
    }
}

/// The families not in this runtime yet, answered as Node answers where
/// each has nothing configured.
pub struct Unported {
    pub settings: Arc<Settings>,
}

impl FrontChannelPort for Unported {
    // What rides on the session is read from it, so the row says so.
    fn clients_of(&self, session: &Value) -> Vec<Value> {
        session
            .get("oidcClients")
            .and_then(Value::as_object)
            .map(|o| o.keys().map(|k| json!(k)).collect())
            .unwrap_or_default()
    }

    fn notifications_for(&self, _session: &Value, _issuer: &str) -> Vec<Value> {
        Vec::new()
    }

    fn render(&self, _notifications: &[Value]) -> String {
        String::new()
    }

    fn frame_origins_of(&self, _notifications: &[Value]) -> Vec<String> {
        Vec::new()
    }
}

impl BackchannelPort for Unported {
    fn mark(&self) -> Value {
        Value::Null
    }

    fn plan(&self, _session: &Value, _opts: &Value) -> Vec<Value> {
        Vec::new()
    }

    fn dispatch(&self, _planned: &[Value]) {}

    fn deliveries_for(&self, _ids: &[String], _mark: &Value) -> Vec<Value> {
        Vec::new()
    }

    fn summarize(&self, _rows: &[Value]) -> String {
        String::new()
    }

    fn render(&self, _rows: &[Value]) -> String {
        String::new()
    }
}

impl LdapPort for Unported {
    fn bound_connections(&self) -> Vec<Value> {
        Vec::new()
    }

    fn drop_connections_for(&self, _key: &str) -> Vec<Value> {
        Vec::new()
    }

    fn sign_out_across_cluster(&self, _key: &str) -> Value {
        Value::Null
    }
}

impl GnapPort for Unported {
    fn grants_by_key(&self, keys: &[String]) -> Map<String, Value> {
        keys.iter().map(|k| (k.clone(), json!([]))).collect()
    }

    fn is_live(&self, _grant: &Value) -> bool {
        false
    }

    fn grants_held_by(&self, _key: &str) -> Vec<Value> {
        Vec::new()
    }

    fn live_tokens_of(&self, _grant: &Value) -> Vec<Value> {
        Vec::new()
    }

    fn end_grant(&self, _grant: &Value, _opts: &Value) -> bool {
        false
    }

    fn live_held_grants(&self) -> Vec<Value> {
        Vec::new()
    }

    fn holder_key_of(&self, _grant: &Value) -> String {
        String::new()
    }
}

impl GrantsPort for Unported {
    fn list(&self) -> Vec<Value> {
        Vec::new()
    }

    fn revoke(&self, _id: &str, _key: &str, _by: &str, _entity: &str) -> Value {
        json!({ "ok": false })
    }
}

impl UmaPort for Unported {
    fn pcts_of(&self, _subject: &str) -> Vec<Value> {
        Vec::new()
    }

    fn delete_pct(&self, _key: &str) -> bool {
        false
    }
}

/// The settings, the mode, the realm, the directory's resolver, the
/// secret, the clock.
pub struct Host {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub people: Arc<dyn People>,
    pub secret: Vec<u8>,
    /// The audit log (the HTTP layer's); `None` writes rows to the log.
    pub audit: Option<Arc<sts_audit::AuditLog>>,
}

impl HostPort for Host {
    fn setting(&self, key: &str) -> Value {
        json_of(self.settings.value_of(key))
    }

    fn opens_test_controls(&self) -> bool {
        self.mode.opens_test_controls()
    }

    fn verifies_credentials(&self) -> bool {
        self.mode.verifies_credentials()
    }

    // `audit.audit(row)` and `audit.failure(code, row)`, into the ring the
    // HTTP layer writes its call log to.
    fn audit(&self, row: &Value) {
        match &self.audit {
            Some(log) => {
                log.audit(row);
            }
            None => tracing::info!("audit: {}", row),
        }
    }

    fn audit_failure(&self, code: &str, row: &Value) {
        match &self.audit {
            Some(log) => {
                log.failure(code, row);
            }
            None => tracing::info!("audit: {} {}", code, row),
        }
    }

    fn subject_for_name(&self, name: &str) -> String {
        self.people.subject_for_name(name)
    }

    fn name_for_subject(&self, subject: &str) -> String {
        self.people.name_for_subject(subject)
    }

    fn result_secret(&self) -> Vec<u8> {
        self.secret.clone()
    }

    // One cell: a no-op, as Node's is in single-cell mode.
    fn subject_terminated(&self, _realm: &str, _key: &str) {}

    // No OpenID Provider Commands are configured in this runtime.
    fn person_signed_out(&self, _key: &str) {}

    fn realm_id(&self) -> String {
        sts_core::realm::current_id()
    }

    fn realm_prefix(&self) -> String {
        self.registry.current_prefix()
    }

    fn now_ms(&self) -> f64 {
        now_ms()
    }
}

/// The `logout-result` cluster secret (`cluster/cluster_secrets.ts`): the
/// environment's `STS_LOGOUT_RESULT_SECRET`, or 32 random bytes made for
/// this process, as text whose UTF-8 is the key.
fn result_secret() -> Vec<u8> {
    if let Ok(text) = std::env::var("STS_LOGOUT_RESULT_SECRET") {
        if !text.is_empty() {
            return text.into_bytes();
        }
    }
    let bytes =
        sts_crypto::random::or_stop(sts_crypto::random::random_bytes(32));
    sts_crypto::b64::encode(&bytes).into_bytes()
}

/// A family's port, which it fills once it is built: the sign-out is made
/// before the families are. Until then, and in a process without that family,
/// nothing of its is listed and nobody is told.
pub struct Slot<P: ?Sized>(OnceLock<Weak<P>>);

impl<P: ?Sized> Default for Slot<P> {
    fn default() -> Slot<P> {
        Slot(OnceLock::new())
    }
}

impl<P: ?Sized> Slot<P> {
    /// The family's port. The first one given stands.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set(&self, port: &Arc<P>) {
        if self.0.set(Arc::downgrade(port)).is_err() {
            tracing::debug!("logout: that family's port was already set.");
        }
    }

    fn port(&self) -> Option<Arc<P>> {
        self.0.get()?.upgrade()
    }
}

/// SAML 2.0's.
pub type Saml2Slot = Slot<dyn Saml2Port>;

/// The wallet families'.
pub type Oid4vcSlot = Slot<dyn Oid4vcPort>;

/// Kerberos's.
pub type Krb5Slot = Slot<dyn Krb5Port>;

/// The back channel, for the session core, which is made before the
/// authorization server is.
pub type BackSlot = Slot<dyn sts_authn::ports::Backchannel>;

impl sts_authn::ports::Backchannel for BackSlot {
    fn on_expiry(&self) -> bool {
        self.port().is_some_and(|port| port.on_expiry())
    }

    fn plan(&self, session: &Value, opts: &Value) -> Value {
        self.port()
            .map_or_else(|| json!([]), |port| port.plan(session, opts))
    }

    fn dispatch(&self, planned: &Value) {
        if let Some(port) = self.port() {
            port.dispatch(planned);
        }
    }
}

impl Oid4vcPort for Oid4vcSlot {
    fn pre_authorized_codes(&self) -> Vec<(String, Value)> {
        let port = self.port();
        port.map(|p| p.pre_authorized_codes()).unwrap_or_default()
    }

    fn delete_pre_authorized_code(&self, digest: &str) {
        if let Some(port) = self.port() {
            port.delete_pre_authorized_code(digest);
        }
    }

    fn sign_ins_awaiting_collection(&self) -> Vec<Value> {
        self.port()
            .map(|p| p.sign_ins_awaiting_collection())
            .unwrap_or_default()
    }

    fn withdraw_sign_in(&self, state: &str, why: &str) -> bool {
        self.port().is_some_and(|p| p.withdraw_sign_in(state, why))
    }

    fn rows_for_subject(&self, subject: &str) -> Vec<Value> {
        let port = self.port();
        port.map(|p| p.rows_for_subject(subject))
            .unwrap_or_default()
    }

    fn disown(&self, key: &str, why: &str) -> bool {
        self.port().is_some_and(|p| p.disown(key, why))
    }
}

impl Krb5Port for Krb5Slot {
    fn realm(&self) -> String {
        self.port().map(|p| p.realm()).unwrap_or_default()
    }

    fn kerberos_realm_of(&self) -> Value {
        self.port().map_or_else(
            || json!({ "enabled": false }),
            |p| p.kerberos_realm_of(),
        )
    }

    fn signed_out_at(&self, names: &[String], realm: &str) -> Value {
        self.port()
            .map_or(Value::Null, |p| p.signed_out_at(names, realm))
    }

    fn find(&self, names: &[String], realm: &str) -> Value {
        self.port().map_or(Value::Null, |p| p.find(names, realm))
    }

    fn sign_out(&self, names: &[String], realm: &str) -> Value {
        self.port()
            .map_or(Value::Null, |p| p.sign_out(names, realm))
    }

    fn clear_sign_out(&self, names: &[String], realm: &str) -> Value {
        self.port()
            .map_or(Value::Null, |p| p.clear_sign_out(names, realm))
    }
}

impl Saml2Port for Saml2Slot {
    fn logout_addresses_for(&self, session: &Value) -> Vec<Value> {
        self.port()
            .map(|port| port.logout_addresses_for(session))
            .unwrap_or_default()
    }

    fn logout_targets_for(&self, session: &Value) -> Vec<Value> {
        self.port()
            .map(|port| port.logout_targets_for(session))
            .unwrap_or_default()
    }
}

/// WS-Federation's, filled the same way.
#[derive(Default)]
pub struct WsFedSlot(OnceLock<Weak<dyn WsFedPort>>);

impl WsFedSlot {
    /// The family's port. The first one given stands.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set(&self, port: &Arc<dyn WsFedPort>) {
        if self.0.set(Arc::downgrade(port)).is_err() {
            tracing::debug!("logout: WS-Federation's port was already set.");
        }
    }
}

impl WsFedPort for WsFedSlot {
    fn cleanup_targets_for(&self, session: &Value) -> Vec<Value> {
        self.0
            .get()
            .and_then(Weak::upgrade)
            .map(|port| port.cleanup_targets_for(session))
            .unwrap_or_default()
    }
}

/// Federation's port, filled as SAML 2.0's is. Until then no partner can be
/// told, and that is said.
#[derive(Default)]
pub struct FederationSlot(OnceLock<Weak<dyn FederationSloPort>>);

impl FederationSlot {
    /// The family's port. The first one given stands.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set(&self, port: &Arc<dyn FederationSloPort>) {
        if self.0.set(Arc::downgrade(port)).is_err() {
            tracing::debug!("logout: federation's port was already set.");
        }
    }

    fn port(&self) -> Option<Arc<dyn FederationSloPort>> {
        self.0.get()?.upgrade()
    }
}

fn no_federation() -> Value {
    json!({ "ok": false, "why": "federation is not in this process" })
}

impl FederationSloPort for FederationSlot {
    fn can_tell_partner(&self, held: &Value) -> Value {
        self.port()
            .map_or_else(no_federation, |port| port.can_tell_partner(held))
    }

    fn partner_logout_for(&self, session: &Value, base: &str) -> Value {
        self.port().map_or_else(no_federation, |port| {
            port.partner_logout_for(session, base)
        })
    }

    fn render_partner_logouts(
        &self,
        targets: &[Value],
        t: &sts_http::i18n::Translator<'_>,
    ) -> String {
        self.port()
            .map(|port| port.render_partner_logouts(targets, t))
            .unwrap_or_default()
    }
}

/// What the composition root hands [`LogoutStack::build`].
pub struct LogoutParts {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub sessions: Arc<Sessions>,
    pub people: Arc<dyn People>,
    pub tokens: Option<Arc<sts_oauth::minted::TokenRegister>>,
    /// The sign-in surface's pending store, which `beginAuthentication()`
    /// writes a sign-in into.
    pub pending: sts_core::realm_store::RealmMap<Value>,
    pub http: Arc<sts_http::HttpLayer>,
    pub surfaces: Arc<sts_http::surfaces::SurfaceHost>,
    /// How the relying parties of a session are told.
    pub channels: Arc<crate::channels::Channels>,
    pub saml2: Arc<Saml2Slot>,
    pub wsfed: Arc<WsFedSlot>,
    pub federation: Arc<FederationSlot>,
    pub artifacts: Arc<sts_registers::issued_artifacts::IssuedArtifacts>,
    pub wallet: Arc<Oid4vcSlot>,
    pub kerberos: Arc<Krb5Slot>,
    /// The authorization codes.
    pub grants: Arc<sts_oauth::grants::GrantStores>,
    /// The GNAP grants a person gave; `None` in a process without GNAP.
    pub gnap: Option<Arc<dyn GnapPort>>,
}

/// The sign-out, built.
pub struct LogoutStack {
    pub logout: Arc<Logout>,
    pub door: Arc<SignOutDoor>,
}

/// `beginAuthentication(opts)` for a sign-out's sign-in: the pending
/// record of a sign-in no application asked for — the password screen,
/// nothing narrowed, no federation (`beginAuthenticationHere()` with no
/// application) — and the screen's address. Member for member the record
/// Node's own writes for `/logout` (probed in the tests image: `restart`
/// null, `mechanismSource` `default`, `federation` null), so the
/// unchanged sign-in bundle draws its screen. The authentication
/// policy's per-application mechanisms (`mechanismFor()`), which an
/// application-less sign-in never consults, are the policy slice's.
fn begin_with(
    pending: sts_core::realm_store::RealmMap<Value>,
    settings: Arc<Settings>,
) -> Arc<dyn Fn(&Value) -> String + Send + Sync> {
    Arc::new(move |opts: &Value| {
        let bytes =
            sts_crypto::random::or_stop(sts_crypto::random::random_bytes(18));
        let id = sts_crypto::b64::encode(&bytes);
        let ttl = settings.value_of("authn.pendingTtlS").as_int().max(1) as f64
            * 1000.0;
        let record = json!({
            "id": id,
            "restart": null,
            "returnTo": opts.get("returnTo"),
            "details": opts.get("details").cloned().unwrap_or(json!([])),
            "hint": or_empty(opts.get("hint")),
            "lockedUsername": "",
            "allowedMechanisms": [],
            "forceMfa": false,
            "forceKey": false,
            "phishingClass": "",
            "forcePasswordless": false,
            "integrated": false,
            "walletDoor": false,
            "mechanism": "password",
            "mechanismSource": "default",
            "mechanismVia": "",
            "mechanismProblem": "",
            "protocol": or_empty(opts.get("protocol")),
            "application": "",
            "uiLocales": "",
            "reauthentication": "",
            "federation": null,
            "expires": crate::js::num(now_ms() + ttl),
        });
        pending.set(&id, record);
        format!(
            "/authn/login?authn={}",
            crate::js::encode_uri_component(&id)
        )
    })
}

impl LogoutStack {
    /// Builds the sign-out over the runtime's parts.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn build(parts: LogoutParts) -> LogoutStack {
        let unported = Arc::new(Unported {
            settings: parts.settings.clone(),
        });
        let deps = LogoutDeps {
            authn: Arc::new(SessionsPort {
                sessions: parts.sessions.clone(),
                begin: begin_with(
                    parts.pending.clone(),
                    parts.settings.clone(),
                ),
            }),
            stats: Arc::new(TokensPort {
                artifacts: parts.artifacts,
                keys: IdentityKeys {
                    people: parts.people.clone(),
                },
                register: parts.tokens.clone(),
                settings: parts.settings.clone(),
            }),
            frontchannel: parts.channels.front.clone(),
            backchannel: parts.channels.back.clone(),
            wsfed: parts.wsfed,
            saml2: parts.saml2,
            federation_slo: parts.federation,
            oauth2: Arc::new(crate::codes::Codes {
                grants: parts.grants,
                keys: IdentityKeys {
                    people: parts.people.clone(),
                },
                now_ms: Arc::new(now_ms),
            }),
            oid4vc: parts.wallet,
            krb5: parts.kerberos,
            ldap: unported.clone(),
            gnap: parts.gnap.unwrap_or_else(|| unported.clone()),
            grants: unported.clone(),
            uma: unported,
            host: Arc::new(Host {
                settings: parts.settings.clone(),
                mode: parts.mode.clone(),
                registry: parts.registry.clone(),
                people: parts.people.clone(),
                secret: result_secret(),
                audit: parts.http.audit_log(),
            }),
        };
        let logout = Arc::new(Logout::new(deps));
        let door = Arc::new(SignOutDoor {
            logout: logout.clone(),
            surfaces: parts.surfaces,
            http: parts.http,
            settings: parts.settings,
        });
        LogoutStack { logout, door }
    }

    /// Fills the `/authn-api` door's page operations and answers the
    /// router to merge.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn mount(&self, api: &sts_authn_api::door::AuthnApi) -> axum::Router {
        api.set_sign_out(Arc::new(SignOutPages {
            logout: self.logout.clone(),
        }));
        self.door.router()
    }
}
