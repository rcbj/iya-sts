// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/account-api` over the runtime: the user portal's only door
//! (`account-api/account_api.ts`). The gate and the route wrapper are
//! `sts_mgmt_api::account`; here is what they read, and the operations'
//! handlers, a file for each group of the portal's pages.
//!
//! **THE PERSON IS THE TOKEN'S**, handed to a handler as `asked.who()`. No
//! handler reads a name of a person out of a query or a body.
//!
//! A request is worked on whole on the blocking pool ([`Shared::waiting`]),
//! so a handler may verify, hash and wait for the directory.

mod offers;
mod secrets;

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_core::settings::SettingValue;
use sts_core::windows::{SharedWindows, RATE_LIMIT_SCOPE};
use sts_credentials::limits::Limit;
use sts_credentials::Verdict;
use sts_mgmt_api::account::{
    AccountApi, AccountPorts, AccountServices, Arrived, Asked, Out, BASE,
};
use sts_mgmt_api::acts::{ActCounter, ProcessCounter};
use sts_mgmt_api::router::KeySource;
use sts_store::key_sets::KeySet;
use sts_store::persistence::Persistence;
use sts_store::windows::StoreWindows;
use tokio::runtime::Handle;

use crate::family::{Family, Shared};

/// The most of a body that is read.
const MOST_BODY: usize = 1 << 20;

/// The realm's keys, and the nonce of a proof.
struct Keys {
    persistence: Arc<Persistence>,
    dpop: Arc<sts_oauth::dpop_stores::DpopStores>,
}

impl KeySource for Keys {
    fn key_set(&self, realm_id: &str) -> Option<KeySet> {
        let id = match realm_id {
            realm::DEFAULT_ID => "",
            other => other,
        };
        self.persistence.key_sets().and_then(|sets| sets.open(id))
    }
    fn issue_nonce(&self) -> String {
        self.dpop.issue_nonce().unwrap_or_else(|e| {
            tracing::error!("account-api: no DPoP nonce could be drawn: {e}");
            String::new()
        })
    }
}

/// What the API reads and does, in the ambient realm.
pub(crate) struct Account {
    pub shared: Arc<Shared>,
    counted: ProcessCounter,
    windows: StoreWindows,
}

/// The family.
pub struct AccountFamily {
    shared: Arc<Shared>,
    api: Arc<AccountApi>,
}

impl AccountFamily {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn family(shared: Arc<Shared>) -> Arc<dyn Family> {
        let deps = &shared.deps;
        let dpop = deps.oauth.tokens.dpop.clone();
        let services = AccountServices {
            settings: deps.settings.clone(),
            mode: deps.mode.clone(),
            registry: deps.registry.clone(),
            tokens: Arc::new(
                sts_oauth::jwt_access_token::JwtAccessTokens::new(
                    deps.settings.clone(),
                ),
            ),
            keys: Arc::new(Keys {
                persistence: deps.persistence.clone(),
                dpop: dpop.clone(),
            }),
            dpop,
            version: deps.surfaces.shells().surfaces.version.clone(),
        };
        let ports = Arc::new(Account {
            shared: shared.clone(),
            counted: ProcessCounter::default(),
            windows: StoreWindows::new(&deps.persistence),
        });
        let api = Arc::new(AccountApi { services, ports });
        Arc::new(AccountFamily { shared, api })
    }

    async fn serve(self: Arc<Self>, request: Request) -> Response {
        let address = {
            let extensions = request.extensions();
            let peer = extensions.get::<sts_http::client_address::Peer>();
            let http = &self.shared.deps.http;
            http.client_address_of(request.headers(), peer)
        };
        let (parts, raw) = request.into_parts();
        let body = match axum::body::to_bytes(raw, MOST_BODY).await {
            Ok(body) => body,
            Err(e) => {
                tracing::debug!("account-api: a body was not read: {e}");
                Bytes::new()
            }
        };
        let arrived = Arrived {
            parts,
            body: body.to_vec(),
            address: address.clone(),
        };
        let api = self.api.clone();
        let done = self.shared.waiting(address, move || api.run(&arrived));
        done.await.unwrap_or_else(|why| AccountApi::failed(&why))
    }
}

impl Family for AccountFamily {
    fn name(&self) -> &'static str {
        "account"
    }

    fn routes(self: Arc<Self>) -> axum::Router {
        let all = axum::routing::any(move |request: Request| {
            self.clone().serve(request)
        });
        axum::Router::new()
            .route(BASE, all.clone())
            .route(&format!("{BASE}/"), all.clone())
            .route(&format!("{BASE}/{{*rest}}"), all)
    }
}

impl Account {
    /// The first of an attribute's values on the person's entry, or ''.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn first(&self, name: &str, attribute: &str) -> String {
        self.person_entry(name)
            .and_then(|e| {
                e["attributes"][attribute][0].as_str().map(str::to_string)
            })
            .unwrap_or_default()
    }

    /// The person's own language, English after it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn languages(&self, username: &str) -> Vec<String> {
        if username.is_empty() {
            return Vec::new();
        }
        let own = self.first(username, "preferredlanguage");
        sts_http::i18n::accept_language(&own)
    }

    /// A page's words, in the person's language.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn said(&self, username: &str, key: &str) -> String {
        self.text(username, key, &[])
    }

    /// `websecurity.attempt(what, req, who)`, counted in the shared store.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn attempt(&self, what: &str, asked: &Asked<'_>) -> Verdict {
        let limit = Limit::default();
        let limits = &self.shared.deps.limits;
        Handle::current().block_on(limits.attempt_shared(
            what,
            &asked.address,
            asked.who(),
            &limit,
        ))
    }

    /// `websecurity.succeeded(what, req, who)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn succeeded(&self, what: &str, asked: &Asked<'_>) {
        let limits = &self.shared.deps.limits;
        Handle::current().block_on(limits.succeeded_shared(
            what,
            &asked.address,
            asked.who(),
        ));
    }

    /// `PortalKit.audit(req, row)`: the person's own act at the portal.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn record(&self, asked: &Asked<'_>, mut row: Json) {
        if let Some(row) = row.as_object_mut() {
            for (key, value) in [
                ("actor", asked.who()),
                ("target", asked.who()),
                ("channel", "portal"),
                ("outcome", "success"),
            ] {
                row.entry(key).or_insert_with(|| json!(value));
            }
        }
        self.audit(&row);
    }

    /// `accountSignals.credentialChanged()`, by the person's own hand.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn changed(&self, who: &str, mut change: Json) {
        change["username"] = json!(who);
        change["initiatingEntity"] = json!("user");
        self.shared.deps.signin.facts.credential_changed(&change);
    }

    /// The answer of a change after which the other sessions may be ended.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn done(&self, who: &str, key: &str) -> Out {
        let message = format!(
            "{} {}",
            self.said(who, key),
            self.said(who, "portal.done.endOthers")
        );
        Out::ok(json!({ "ok": true, "message": message }))
    }

    fn off(&self, key: &str) -> bool {
        let value = self.shared.deps.settings.value_of(key);
        matches!(value, SettingValue::Bool(false))
    }

    // The window in the store every process shares; `None` where there is
    // none, or it could not be asked.
    fn shared_window(&self, key: &str, window_ms: i64) -> Option<(i64, i64)> {
        if !self.windows.shares() {
            return None;
        }
        let asked = self.windows.count(RATE_LIMIT_SCOPE, key, window_ms);
        match Handle::current().block_on(asked) {
            Ok(one) => Some((one.count, one.remaining_ms)),
            Err(e) => {
                tracing::warn!(
                    "account-api: the shared count of a person's writes \
                     could not be asked, so this process's own decides: {e}"
                );
                None
            }
        }
    }
}

impl AccountPorts for Account {
    fn name_for_subject(&self, sub: &str) -> String {
        let id = realm::current_id();
        self.shared
            .door
            .dir()
            .with(|tree| tree.name_for_subject(&id, sub))
    }
    fn subject_is_gone(&self, sub: &str) -> bool {
        sub.trim().to_lowercase().starts_with("urn:uuid:")
            && self.name_for_subject(sub).is_empty()
    }
    fn session_id_of(&self, jti: &str) -> String {
        let register = &self.shared.deps.oauth.tokens.register;
        register
            .get(&realm::current_id(), jti)
            .and_then(|row| row["sessionId"].as_str().map(str::to_string))
            .unwrap_or_default()
    }
    fn session(&self, sid: &str) -> Option<Json> {
        self.shared.deps.sessions.session_by_id(sid)
    }
    fn sign_on_facts(&self, session: &Json) -> Json {
        self.shared.deps.sessions.sign_on_facts_for(session)
    }
    fn person_entry(&self, name: &str) -> Option<Json> {
        self.shared.door.read(|tree, r| {
            tree.existing_user_entry(r, name)
                .map(|e| json!({ "dn": e.dn, "attributes": e.attributes }))
        })?
    }
    fn mechanisms(&self, name: &str) -> Json {
        // `credentials.mechanismsFor(name)`'s members the pages read.
        // The emailed second factor (#64, off by default) is not ported.
        let deps = &self.shared.deps;
        let held = &deps.credentials;
        let keys = held.keys_of(name);
        let second = deps.signin.facts.key_use_allowed("mfa").is_ok();
        let mfa = if second { keys.len() } else { 0 };
        let totp = held.totp_of(name);
        let unusable =
            totp.as_ref().is_some_and(|t| t["unusable"] == json!(true));
        json!({
            "password": held.has_password(name),
            "keys": keys,
            "totp": totp.is_some(),
            "totpUsable": totp.is_some() && !unusable,
            "mfaRequired": mfa > 0 || totp.is_some(),
            "secondFactor": if mfa > 0 { "webauthn" }
                            else if totp.is_some() { "totp" } else { "" },
            "backupCodes": held.backup_code_status(name),
        })
    }
    fn times_signed_in(&self, _name: &str) -> Option<i64> {
        // `stats.userDetail()` is the identity register's, not ported: no
        // row, so the page draws no figure rather than a zero.
        None
    }
    fn photo_path(&self, _name: &str) -> String {
        String::new()
    }
    fn photo_view(&self, name: &str) -> Json {
        // `ProfilePhoto.viewFor(name)`: the photos themselves are not
        // ported (#719), so there is no path and no origin; the settings
        // are the realm's.
        let settings = &self.shared.deps.settings;
        let n = |k: &str| settings.value_of(k).as_int();
        json!({ "path": self.photo_path(name), "origin": "",
                "selfService":
                    settings.value_of("profilePhoto.selfService").as_bool(),
                "limits": {
                    "maxFileBytes": n("profilePhoto.maxFileBytes"),
                    "maxStoredBytes": n("profilePhoto.maxStoredBytes"),
                    "minPixels": n("profilePhoto.minPixels"),
                    "maxPixels": n("profilePhoto.maxPixels"),
                    "types": ["image/jpeg", "image/png"],
                } })
    }
    fn locale(&self, headers: &HeaderMap, username: &str) -> Json {
        let catalogs = &self.shared.deps.oauth.catalogs;
        let mut preferences = self.languages(username);
        preferences
            .extend(sts_mgmt_api::console::preferences_of(headers, None));
        let mut data = sts_mgmt_api::console::locale_data(
            catalogs,
            &preferences,
            // The certificate dialog's words are the console's (#2302).
            &[
                "portal",
                "chooser",
                "consoleCertificateDialog",
                "consolePqcBadge",
            ],
        );
        // Of the refusals only the rate limits' (#2167): the portal's
        // others are English.
        for (tag, held) in
            data["catalogs"].as_object_mut().into_iter().flatten()
        {
            for (key, words) in catalogs.merged(tag, "refusals") {
                if key.starts_with("refusals.limits.") {
                    held[key.as_str()] = words;
                }
            }
        }
        data
    }
    fn offered(&self) -> Vec<Json> {
        self.shared.deps.oauth.catalogs.offered()
    }
    fn text(
        &self,
        username: &str,
        key: &str,
        params: &[(&str, &str)],
    ) -> String {
        let languages = self.languages(username);
        let catalogs = &self.shared.deps.oauth.catalogs;
        catalogs.translator(&languages, "en").text(key, params)
    }
    fn custom_attributes(&self, _entry: &Json) -> Vec<Json> {
        // A realm's custom attributes (#719) are not ported.
        Vec::new()
    }
    fn revoked(&self, jti: &str) -> bool {
        self.shared.deps.oauth.tokens.register.is_revoked(jti)
    }
    fn disabled(&self, name: &str) -> bool {
        self.shared.deps.credentials.account_disabled(name)
    }
    fn session_ended(&self, sid: &str) -> bool {
        let sessions = self.shared.deps.sessions.as_ref();
        !sts_oauth::token_endpoint::GrantSessions::ended(sessions, sid)
            .is_empty()
    }
    fn client_method(&self, client: &str) -> String {
        let clients = &self.shared.registers.clients;
        clients.client_config_of(client)["token_endpoint_auth_method"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
    fn declares(&self, client: &str, scope: &str) -> bool {
        // `scopePolicy.declares()`: a word a delegated permission grant
        // governs, by that grant alone (#1141); otherwise an exact listing.
        let scopes = &self.shared.registers.scopes;
        if !scopes.delegated_permission_api_of(scope).is_empty() {
            let held = scopes.delegated_permission_scopes(client);
            return held.iter().any(|one| one == scope);
        }
        let held = scopes.declared_scopes(client);
        held.is_some_and(|held| held.iter().any(|one| one == scope))
    }
    fn access(&self, asked: &Json) -> Result<(), String> {
        let answer = self.shared.access.check(asked);
        if answer.allowed {
            Ok(())
        } else {
            Err(answer.why.to_string())
        }
    }
    fn last_authenticated_at(&self, session: Option<&Json>) -> i64 {
        let session = session.and_then(Json::as_object);
        sts_authn::record::last_authenticated_at(session)
    }
    fn holds_admin_write(&self, who: &str) -> bool {
        use sts_registers::port::RosterRoles;
        let roster = self.shared.registers.roster.as_ref();
        let held = roster.roles_of(who, &realm::current_id());
        held["write"] == json!(true) && held["open"] != json!(true)
    }
    fn over_budget(
        &self,
        what: &str,
        subject: &str,
        most: i64,
        window_s: i64,
    ) -> Option<i64> {
        let key = format!("{what}|id|{}", subject.to_lowercase());
        let now = chrono::Utc::now().timestamp();
        // Counted here as well, so a store that goes away starts nobody
        // afresh.
        let (count, until) = self.counted.count(&key, window_s, now);
        let (count, wait) = self
            .shared_window(&key, window_s * 1000)
            .map_or((count, until - now), |(count, left)| {
                (count, (left + 999) / 1000)
            });
        (count > most).then_some(wait.max(1))
    }
    fn checked(
        &self,
        value: &Json,
        where_: &str,
        schema: &Json,
    ) -> Result<Map<String, Json>, String> {
        sts_authn_api::body::check_parsed(value, where_, schema)
            .map_err(|problem| problem.detail)
    }
    fn announcements(&self, since: i64) -> Json {
        let deps = &self.shared.deps;
        crate::admin_api::announcements_for(
            &deps.announcements,
            &deps.settings,
            "user-portal",
            since,
        )
    }
    fn masking(&self) -> Option<Json> {
        None
    }
    fn offers(&self, name: &str) -> Json {
        self.offers_of(name)
    }
    fn audit(&self, row: &Json) {
        self.shared.deps.audit.audit(row);
    }
    fn answer(&self, asked: &Asked<'_>) -> Option<Out> {
        // Each of the model's operations this runtime has; what is not
        // here is answered as not ported.
        Some(match asked.id {
            "getPassword" => self.password(asked),
            "changePassword" => self.change_password(asked),
            "getAppPasswords" => self.app_passwords(asked),
            "changeAppPasswords" => self.change_app_passwords(asked),
            _ => return None,
        })
    }
}

#[cfg(test)]
#[path = "family_account_tests.rs"]
mod tests;
