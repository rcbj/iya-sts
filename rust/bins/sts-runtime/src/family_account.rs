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
//! A request is worked on on the blocking pool ([`Shared::waiting`]), so a
//! handler may verify, hash and wait for the directory. What it redeems is
//! asked of the registry on its own task, between the gate and the handler.

mod access_requests;
mod activation;
mod certificates;
pub(crate) mod claim_locales;
mod connected;
mod custom_attributes;
mod devices;
mod email;
mod factors;
mod gnap;
mod grants;
mod kerberos;
mod lacking;
mod offers;
mod own_certificates;
mod passkeys;
mod person;
mod person_doors;
mod reset;
mod resources;
mod secrets;
mod self_issued;
mod self_service;
mod sharing;
mod sign_ins;
mod signals;
mod signing_keys;
mod ssh_certificates;
mod tokens;
mod wallet;

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_core::realm_store::RealmMap;
use sts_core::settings::SettingValue;
use sts_core::windows::{SharedWindows, RATE_LIMIT_SCOPE};
use sts_credentials::credentials::RESERVED_REFUSAL;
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
use crate::family_policy::PersonAttributes;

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
    wrong_codes: grants::WrongCodes,
    /// `ssh_user_ca.issued`.
    ssh_issued: RealmMap<Json>,
}

/// What a removed credential's sessions came to.
pub(crate) struct Ended {
    pub count: i64,
    /// In the person's language; '' where nothing ended.
    pub sentence: String,
}

impl Ended {
    /// The removal's answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn answer(&self, said: String) -> Out {
        let message = if self.sentence.is_empty() {
            said
        } else {
            format!("{said} {}", self.sentence)
        };
        Out::ok(json!({ "ok": true, "message": message,
                        "sessionsEnded": self.count }))
    }
}

/// `localePolicy.defaultLocaleFor()` for the pages: the language of who
/// asked for none, by the directory as it is now.
struct PageLocales(std::sync::Weak<Shared>);

impl sts_http::shell::LocaleDefaults for PageLocales {
    fn default_locale_for(&self, application: &str, person: &str) -> String {
        let Some(shared) = self.0.upgrade() else {
            return "en".to_string();
        };
        shared.door.refresh();
        PersonAttributes::new(
            shared.door.dir().clone(),
            shared.deps.settings.clone(),
            shared.deps.mode.clone(),
        )
        .default_locale_for(application, person)
    }
}

/// The family.
pub struct AccountFamily {
    shared: Arc<Shared>,
    api: Arc<AccountApi>,
    account: Arc<Account>,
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
            transactions: deps.transactions.clone(),
        };
        let locales = Arc::new(PageLocales(Arc::downgrade(&shared)));
        deps.surfaces.set_locales(locales);
        let account = Arc::new(Account {
            shared: shared.clone(),
            counted: ProcessCounter::default(),
            windows: StoreWindows::new(&deps.persistence),
            wrong_codes: grants::WrongCodes::default(),
            ssh_issued: ssh_certificates::declare(
                &deps.lifecycle,
                &deps.handles,
            ),
        });
        let api = Arc::new(AccountApi {
            services,
            ports: account.clone(),
        });
        Arc::new(AccountFamily {
            shared,
            api,
            account,
        })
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
        let arrived = Arc::new(Arrived {
            parts,
            body: body.to_vec(),
            address: address.clone(),
        });
        let (api, asked) = (self.api.clone(), arrived.clone());
        let admitted = self
            .shared
            .waiting(address.clone(), move || api.admit(&asked))
            .await;
        let admitted = match admitted {
            Ok(Ok(admitted)) => admitted,
            Ok(Err(answered)) => return *answered,
            Err(why) => return AccountApi::failed(&why),
        };
        // On the request's own task, which the registry's layer watches.
        if let Some(answered) = self.api.transactions(&arrived, &admitted).await
        {
            return answered;
        }
        let api = self.api.clone();
        let done = self
            .shared
            .waiting(address, move || api.act(&arrived, admitted));
        done.await.unwrap_or_else(|why| AccountApi::failed(&why))
    }
}

impl Family for AccountFamily {
    fn name(&self) -> &'static str {
        "account"
    }

    fn administers(&self, name: &str) -> bool {
        name == "person-doors"
    }

    fn admin(
        &self,
        asked: &sts_mgmt_api::families::Asked<'_>,
    ) -> Option<sts_mgmt_api::setup::Answered> {
        self.account.done_to_a_person(asked)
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

/// `breached_passwords.screen()` at a person's own door, before the password
/// is set: this thread may wait for the service.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn screened(deps: &crate::family::FamilyDeps, password: &str) {
    Handle::current().block_on(deps.signin.facts.breached(password));
}

/// The same of a password typed twice with a link, where it can be set at
/// all.
fn screened_new(deps: &crate::family::FamilyDeps, asked: &Asked<'_>) {
    let password = asked.said("password");
    let is_taken = password == asked.said("confirm");
    if is_taken && !password.is_empty() && password != RESERVED_REFUSAL {
        screened(deps, &password);
    }
}

/// The secret a link carries, on the request that opens it: a header, so it
/// is in no address and no access log.
fn link_token(asked: &Asked<'_>) -> String {
    let token = asked.headers.get("x-link-token");
    let token = token.and_then(|held| held.to_str().ok());
    token.unwrap_or("").to_string()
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
            asked.address,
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
            asked.address,
            asked.who(),
        ));
    }

    /// `PortalKit.audit(req, row)`: the person's own act at the portal.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn record(&self, asked: &Asked<'_>, mut row: Json) {
        if let Some(row) = row.as_object_mut() {
            for (key, value) in [
                ("category", "authentication"),
                ("actor", asked.who()),
                ("outcome", "success"),
            ] {
                row.entry(key).or_insert_with(|| json!(value));
            }
            let detail = row.entry("detail").or_insert_with(|| json!({}));
            detail["address"] = json!(asked.address);
        }
        self.audit(&row);
    }

    /// The realm's attribute and password policies.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn policies(&self) -> PersonAttributes {
        let deps = &self.shared.deps;
        PersonAttributes::new(
            self.shared.door.dir().clone(),
            deps.settings.clone(),
            deps.mode.clone(),
        )
    }

    /// `accountSignals.credentialChanged()`, by the person's own hand.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn changed(&self, who: &str, mut change: Json) {
        change["username"] = json!(who);
        change["initiatingEntity"] = json!("user");
        self.shared.deps.signin.facts.credential_changed(&change);
    }

    /// A sentence, and that the other sessions may be ended.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn done_text(&self, who: &str, key: &str) -> String {
        let end = self.said(who, "portal.done.endOthers");
        format!("{} {end}", self.said(who, key))
    }

    /// The answer of a change after which the other sessions may be ended.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn done(&self, who: &str, key: &str) -> Out {
        Out::ok(json!({ "ok": true, "message": self.done_text(who, key) }))
    }

    /// `AccountApi.endFactorSessions()`: the sessions a credential the
    /// person removed signed in.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn end_factor_sessions(
        &self,
        who: &str,
        factor: &Json,
        what: &str,
    ) -> Ended {
        let options = sts_logout::TerminateOptions {
            actor: who.to_string(),
            by: format!("{who} removing {what} at /portal"),
            channel: "http".into(),
            initiating_entity: "user".into(),
            ..Default::default()
        };
        let logout = &self.shared.deps.logout;
        let done = logout.end_factor_sessions(who, factor, &options);
        let count = done["sessionsEnded"].as_i64().unwrap_or(0);
        let many = count.to_string();
        let sentence = match count {
            0 => String::new(),
            1 => self.said(who, "portal.done.sessionsEndedOne"),
            _ => {
                self.text(who, "portal.done.sessionsEndedMany", &[("n", &many)])
            }
        };
        Ended { count, sentence }
    }

    /// `credentials.mechanismsFor(name)`: what the person holds.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn held_by(&self, name: &str) -> Json {
        let deps = &self.shared.deps;
        let mut held = deps.signin.mechanisms_for(name);
        let password = deps.credentials.has_password(name);
        let second = held["mfaKeys"].as_i64().unwrap_or(0) > 0 && password;
        let advised = deps.credentials.backup_codes().offered()
            && (second || held["oneTimeCode"] == json!(true))
            && !deps.credentials.holds_backup_codes(name);
        held["password"] = json!(password);
        held["recoveryAdvised"] = json!(advised);
        held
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
        let mut held = self.held_by(name);
        held["keys"] = json!(self.shared.deps.credentials.keys_of(name));
        held
    }
    fn times_signed_in(&self, name: &str) -> Option<i64> {
        // `stats.userDetail(name).user.authentications`: `None` with no
        // row, so the page draws no figure rather than a zero.
        let rows = self.shared.deps.identities.in_realm(&realm::current_id());
        rows.get(name)?["authentications"].as_i64()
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
    fn custom_attributes(&self, entry: &Json) -> Vec<Json> {
        self.custom_attributes_on(entry)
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
    fn masking(&self) -> Json {
        // `security_settings.maskingState()`: the directory's own names and
        // the realm's custom attributes that are masked.
        let standard = &sts_directory::DirectoryModel::get().names.masked;
        let custom = self.policies().definitions();
        let all: std::collections::BTreeSet<String> = standard
            .iter()
            .map(|name| name.to_lowercase())
            .chain(
                custom
                    .iter()
                    .filter(|row| row.masked)
                    .map(|row| row.name.to_lowercase()),
            )
            .filter(|name| !name.is_empty())
            .collect();
        let settings = &self.shared.deps.settings;
        let on = settings.value_of("security.maskSensitiveValues").as_bool();
        json!({ "on": on, "attributes": all })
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
            "getActivation" => self.open_activation(asked),
            "activate" => self.activate(asked),
            "getKerberos" => return self.kerberos(asked),
            "makeKeytab" => return self.make_keytab(asked),
            "getPasswordReset" => self.open_reset(asked),
            "spendPasswordReset" => self.spend_reset(asked),
            "getForgotPassword" => self.forgot_password(),
            "requestPasswordReset" => self.ask_for_reset(asked),
            "getEmail" => self.email(asked),
            "postEmail" => self.change_email(asked),
            "getEmailVerification" => self.open_verification(asked),
            "verifyEmail" => self.verify_email(asked),
            "getPassword" => self.password(asked),
            "changePassword" => self.change_password(asked),
            "getAppPasswords" => self.app_passwords(asked),
            "changeAppPasswords" => self.change_app_passwords(asked),
            "getApplications" => self.applications(asked),
            "getConsents" => self.consents(asked),
            "withdrawConsent" => self.withdraw_consent(asked),
            "getOwnedRoles" => self.owned(asked, "roles"),
            "getOwnedGroups" => self.owned(asked, "groups"),
            "getOwnedServiceAccounts" => self.owned(asked, "service-accounts"),
            "getOwnedApplications" => self.owned(asked, "applications"),
            "setLanguage" => self.set_language(asked),
            "setCustomAttribute" => self.set_custom_attribute(asked),
            "getLocalizedClaims" => self.localized_claims(asked),
            "postLocalizedClaims" => self.change_localized_claims(asked),
            "getPseudonyms" => self.pseudonyms(asked),
            "postPseudonyms" => self.change_pseudonyms(asked),
            "getPseudonymVerification" => self.verify_pseudonym(asked, false),
            "verifyPseudonym" => self.verify_pseudonym(asked, true),
            "getDelegate" => self.delegate(asked),
            "setDelegate" => self.change_delegate(asked),
            "findDelegateCandidates" => self.delegate_candidates(asked),
            "getDeviceRequest" => self.device_request(asked),
            "answerDeviceRequest" => self.answer_device(asked),
            "getAccessRequestForm" => self.access_request_form(asked),
            "submitAccessRequestForm" => self.submit_access_request(asked),
            "getAccessRequests" => self.access_requests(asked),
            "decideAccessRequest" => {
                return self.decide_access_request(asked);
            }
            "getGnapGrants" => return self.gnap_grants(asked),
            "revokeGnapGrant" => return self.revoke_gnap_grant(asked),
            "getShared" => return self.shared_resources(asked),
            "actShared" => return self.act_on_shared(asked),
            "getSharedWithMe" => return self.shared_with_me(asked),
            "getDevices" => self.devices(asked),
            "actOnDevices" => self.act_on_devices(asked),
            "deviceChallenge" => self.device_challenge(asked),
            "deviceProof" => self.device_proof(asked),
            "getSecurityActivity" => self.security_activity(asked),
            "moveRiscParticipation" => self.move_participation(asked),
            "listSshCertificates" => self.ssh_certificates(asked),
            "getSignIns" => self.sign_ins(asked),
            "answerSignIn" => self.answer_about_sign_in(asked),
            "getSignInRequests" => self.sign_in_requests(asked),
            "answerSignInRequest" => self.answer_sign_in(asked),
            "getCertificates" => return self.certificates(asked),
            "changeCertificates" => return self.change_certificates(asked),
            "getPivCertificate" => return self.piv_certificate(asked),
            "getSmimeCertificate" => return self.smime_certificate(asked),
            "getConnectedAccounts" => self.connected_accounts(asked),
            "connectAccount" => self.change_connected(asked),
            "getTokens" | "getTokensAndKeys" => self.hardware_tokens(asked),
            "actOnTokens" => return self.act_on_tokens(asked),
            "getMfa" => self.mfa(asked),
            "changeMfa" => return self.change_mfa(asked),
            "getKeys" => self.keys(asked),
            "enrolKey" => self.enrol_key(asked),
            "removeKey" => self.drop_key(asked),
            "renameKey" => self.name_key(asked),
            "getSelfIssued" => self.self_issued(asked),
            "getSelfIssuedDidDocument" => self.self_issued_document(asked),
            "removeSelfIssued" => self.change_self_issued(asked),
            "actOnPublishedDid" => self.act_on_published_did(asked),
            "getSigningKeys" => return self.signing_keys(asked),
            "changeSigningKeys" => return self.change_signing_keys(asked),
            "getOfferableCredentials" => return self.offerable(asked),
            "createCredentialOffer" => return self.offer_credential(asked),
            "removeIssuedCredential" => return self.remove_credential(asked),
            _ => return self.self_service(asked),
        })
    }
}

#[cfg(test)]
#[path = "family_account_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "family_account/keys_at_once_tests.rs"]
mod keys_at_once_tests;
