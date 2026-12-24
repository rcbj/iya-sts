// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT KERBEROS REALM A TRUST REALM IS, and the accounts its settings
//! build (`kerberos/krb5_principals.js`'s contexts). The default trust
//! realm's is read once, when the service is built; another realm has a
//! KDC only by its OWN `krb5.enabled` and `krb5.realm`, and is built again
//! when a setting it is built from changes.
//!
//! Pure: a context is computed, and the principal store
//! (`principals.rs`) puts its accounts where they are kept. The store's
//! reconcile rule runs under the store's lock, so nothing here may touch
//! it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use indexmap::IndexMap;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, Realm, RealmRegistry, DEFAULT_ID};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::{DefaultValue, SettingValue, Settings};
use sts_kdc::ports::Secret;
use sts_kdc::principals::{
    host_salt, rid, service_salt, uac, user_salt, KerberosRealm, PacIdentity,
    Principal, DEV_PARTNER_DOMAIN, DEV_PARTNER_REALM,
};

/// The settings a realm's principals are built from (`BUILT_FROM`).
const BUILT_FROM: [&str; 12] = [
    "krb5.enabled",
    "krb5.realm",
    "krb5.domainSid",
    "krb5.krbtgtPassword",
    "krb5.servicePrincipal",
    "krb5.servicePassword",
    "krb5.serviceSalt",
    "krb5.kvno",
    "krb5.enctypes",
    "krb5.userPassword",
    "krb5.autoServicePassword",
    "global.mode",
];

/// The SIDs a person's PAC carries beside the groups: an identity asserted
/// by the authentication authority, and an authenticated user.
pub const PERSON_SIDS: [&str; 2] = ["S-1-18-1", "S-1-5-11"];

/// What one account may do for another, which the directory is told once
/// (`delegationSeeds()`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DelegationSeed {
    pub ok_as_delegate: bool,
    pub trusted_to_authenticate: bool,
    pub allowed_to_delegate_to: Vec<String>,
    pub allowed_to_act_on_behalf_of: Vec<String>,
}

/// The acceptor's account (`ctx.serviceAccount`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceAccount {
    pub spn: String,
    pub available: bool,
    /// Why it has no key of the settings' making, or ''.
    pub reason: String,
    pub password_refused: bool,
}

/// One trust realm's Kerberos realm.
#[derive(Debug, Clone, Default)]
pub struct Context {
    pub kerberos: KerberosRealm,
    /// Why this realm has no KDC, or ''.
    pub inactive_reason: String,
    pub krbtgt_from_password: bool,
    pub user_password: String,
    pub auto_service_password: String,
    pub service: ServiceAccount,
    /// The accounts the settings build, by key.
    pub configured: IndexMap<String, Principal>,
    pub seeds: Vec<(Vec<String>, DelegationSeed)>,
    signature: String,
}

/// The contexts held, and what they are computed from.
pub struct Contexts {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    registry: Arc<RealmRegistry>,
    lifecycle: Arc<RealmLifecycle>,
    // realm: forgotten with it.
    held: Mutex<HashMap<String, Arc<Context>>>,
    // realm: only which log lines were said.
    collisions: Mutex<HashSet<String>>,
}

/// A setting that is a number, or 0. A hot path: no span.
pub(super) fn whole(value: &SettingValue) -> i64 {
    match value {
        SettingValue::Int(n) => *n,
        SettingValue::Text(t) => t.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn listed(value: SettingValue) -> Vec<String> {
    match value {
        SettingValue::List(l) => l,
        SettingValue::Text(t) => t.split(',').map(String::from).collect(),
        _ => Vec::new(),
    }
}

/// `parseEtypes()`: the etypes the codec performs, and what it does not.
fn parse_etypes(names: &[String]) -> Result<Vec<i64>, String> {
    let mut ids = Vec::new();
    let mut problems = Vec::new();
    for name in names.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
        match name.parse::<i64>() {
            Ok(id) if matches!(id, 17 | 18 | 19 | 20 | 23) => {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            _ => problems.push(name.to_string()),
        }
    }
    if ids.is_empty() && problems.is_empty() {
        problems.push("(an empty list)".to_string());
    }
    if problems.is_empty() {
        return Ok(ids);
    }
    Err(format!(
        "krb5.enctypes (KRB5_ENCTYPES) names {}, which the Kerberos codec \
         here does not implement. It performs 17, 18, 19, 20 and 23 \
         (aes128-cts-hmac-sha1-96, aes256-cts-hmac-sha1-96, \
         aes128-cts-hmac-sha256-128, aes256-cts-hmac-sha384-192, rc4-hmac); \
         DES is decode-only.",
        problems.join(", ")
    ))
}

impl Contexts {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        mode: Arc<Mode>,
        registry: Arc<RealmRegistry>,
        lifecycle: Arc<RealmLifecycle>,
    ) -> Contexts {
        Contexts {
            settings,
            mode,
            registry,
            lifecycle,
            held: Mutex::new(HashMap::new()),
            collisions: Mutex::new(HashSet::new()),
        }
    }

    fn own(&self, id: &str, key: &str) -> Option<Json> {
        self.lifecycle
            .overrides(id)
            .and_then(|o| o.get(key).cloned())
            .filter(|v| !v.is_null())
    }

    // `builtFromSignature()`: a realm's own values, never the settings
    // under them (Node rebuilds for those by a restart).
    fn signature(&self, id: &str) -> String {
        if id == DEFAULT_ID {
            return String::new();
        }
        let own = self.lifecycle.overrides(id).unwrap_or_default();
        let row: Vec<Json> =
            BUILT_FROM.iter().map(|k| json!([k, own.get(*k)])).collect();
        Json::Array(row).to_string()
    }

    fn default_realm(&self) -> Arc<Realm> {
        self.registry.default_realm()
    }

    /// `nameOf()`: the Kerberos realm name a trust realm has.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn name_of(&self, id: &str) -> String {
        if id == DEFAULT_ID {
            return realm::run_sync(self.default_realm(), || {
                self.settings.value_of("krb5.realm").as_str().to_string()
            });
        }
        match self.own(id, "krb5.realm") {
            Some(Json::String(s)) => s.trim().to_string(),
            Some(other) => other.to_string().trim().to_string(),
            None => String::new(),
        }
    }

    /// `enabledIn()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn enabled_in(&self, id: &str) -> bool {
        if id == DEFAULT_ID {
            return realm::run_sync(self.default_realm(), || {
                self.settings.value_of("krb5.enabled").as_bool()
            });
        }
        let Some(own) = self.own(id, "krb5.enabled") else {
            return false;
        };
        let on = sts_core::settings::row("krb5.enabled")
            .map(|r| r.parse(Some(&own)))
            .is_some_and(|v| matches!(v, SettingValue::Bool(true)));
        on && !self.name_of(id).is_empty()
    }

    /// `contextOf()`: the realm's context, built when none is held or a
    /// setting it was built from has changed.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn of(&self, id: &str) -> Arc<Context> {
        let signature = self.signature(id);
        let held = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned();
        let ctx = match held.filter(|c| c.signature == signature) {
            Some(ctx) => ctx,
            None => {
                let built = Arc::new(self.build(id, signature));
                self.held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(id.to_string(), built.clone());
                built
            }
        };
        // Whether the default realm's KDC is on is asked each time.
        if ctx.kerberos.is_default
            && ctx.kerberos.active
            && !self.enabled_in(id)
        {
            let mut off = (*ctx).clone();
            off.kerberos.active = false;
            off.inactive_reason =
                "Kerberos is off in this realm (krb5.enabled)".to_string();
            return Arc::new(off);
        }
        ctx
    }

    /// A removed realm's context, forgotten.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget(&self, id: &str) {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }

    fn inactive(&self, id: &str, signature: String, why: String) -> Context {
        let name = self.name_of(id);
        Context {
            kerberos: KerberosRealm {
                id: id.to_string(),
                domain: name.to_lowercase(),
                realm: name,
                ..KerberosRealm::default()
            },
            service: ServiceAccount {
                reason: why.clone(),
                ..ServiceAccount::default()
            },
            inactive_reason: why,
            signature,
            ..Context::default()
        }
    }

    fn build(&self, id: &str, signature: String) -> Context {
        let Some(found) = self.registry.get(id) else {
            let why =
                format!("there is no trust realm \"{id}\" in this process");
            return self.inactive(id, signature, why);
        };
        if id != DEFAULT_ID && !self.enabled_in(id) {
            let why = format!(
                "Kerberos is off in trust realm \"{id}\" (krb5.enabled, with \
                 a krb5.realm of its own)"
            );
            return self.inactive(id, signature, why);
        }
        realm::run_sync(found, || self.build_here(id, signature))
    }

    // `buildContext()` and `buildDatabase()`, in the realm.
    fn build_here(&self, id: &str, signature: String) -> Context {
        let is_default = id == DEFAULT_ID;
        let name = self.name_of(id);
        let text = |key: &str| self.settings.value_of(key).as_str().to_string();
        let etypes =
            parse_etypes(&listed(self.mode.value_in_force("krb5.enctypes")));
        let etypes = match etypes {
            Ok(ids) => ids,
            Err(why) => {
                // The default realm's stops the start
                // ([`Contexts::startup_problem`]); another realm has no KDC.
                tracing::error!(
                    "{}krb5: realm \"{id}\" has no KDC: {why}",
                    tag(codes::STS_KRB_0058)
                );
                let mut off = self.inactive(id, signature, why);
                off.kerberos.is_default = is_default;
                return off;
            }
        };
        let kerberos = KerberosRealm {
            id: id.to_string(),
            is_default,
            active: true,
            domain: name.to_lowercase(),
            realm: name,
            seeds_demo: self.mode.seeds_demo_data(),
            etypes,
            kvno: whole(&self.settings.value_of("krb5.kvno")),
            domain_sid: text("krb5.domainSid"),
            service_domains: listed(
                self.settings.value_of("krb5.serviceDomains"),
            )
            .iter()
            .map(|d| d.to_lowercase())
            .collect(),
        };
        let mut ctx = Context {
            kerberos,
            krbtgt_from_password: self.mode.derives_krbtgt_from_password(),
            user_password: text("krb5.userPassword"),
            auto_service_password: text("krb5.autoServicePassword"),
            signature,
            ..Context::default()
        };
        self.build_accounts(&mut ctx);
        tracing::info!(
            "krb5: principal database for Kerberos realm {} (trust realm \
             \"{id}\") — {}",
            ctx.kerberos.realm,
            ctx.configured
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
        ctx
    }

    fn build_accounts(&self, ctx: &mut Context) {
        let service = self.service_account(ctx);
        let mut krbtgt = ctx.account(
            &["krbtgt", &ctx.kerberos.realm],
            2,
            "the ticket-granting service, whose key seals every TGT",
        );
        krbtgt.salt = user_salt(&ctx.kerberos.realm, "krbtgt");
        if ctx.krbtgt_from_password {
            krbtgt.password = Some(Secret(
                self.mode
                    .value_in_force("krb5.krbtgtPassword")
                    .as_str()
                    .to_string(),
            ));
        } else {
            krbtgt.password = None;
            krbtgt.directory_keys = true;
            krbtgt.description.push_str(
                ": a RANDOM key kept sealed on the directory and rotated",
            );
        }
        let mut accounts = vec![(krbtgt, DelegationSeed::default())];
        if ctx.kerberos.seeds_demo {
            accounts.extend(fixtures(ctx));
        }
        if let Some(service) = service {
            let seed = DelegationSeed {
                ok_as_delegate: ctx.kerberos.seeds_demo,
                ..DelegationSeed::default()
            };
            // The configured account takes the place of a fixture of its
            // name.
            match accounts.iter().position(|(p, _)| {
                p.name == service.name && p.realm == service.realm
            }) {
                Some(at) => accounts[at] = (service, seed),
                None => accounts.push((service, seed)),
            }
        }
        for (account, seed) in accounts {
            if ctx.kerberos.seeds_demo
                && account.r#type != 1
                && account.name[0] != "krbtgt"
                && account.realm == ctx.kerberos.realm
            {
                ctx.seeds.push((account.name.clone(), seed));
            }
            ctx.configured.insert(account.key(), account);
        }
    }

    // `servicePrincipalFor()`: another realm's acceptor is at its own
    // domain unless somebody named one.
    fn service_principal(&self, ctx: &Context) -> String {
        let key = "krb5.servicePrincipal";
        let configured = self.settings.value_of(key);
        let configured = configured.as_str().trim().to_string();
        let id = &ctx.kerberos.id;
        if ctx.kerberos.is_default
            || self.own(id, key).is_some()
            || configured != published_default(key)
        {
            return configured;
        }
        format!("HTTP/web.{}", ctx.kerberos.domain)
    }

    // `configuredServiceDefinition()`.
    fn service_account(&self, ctx: &mut Context) -> Option<Principal> {
        let spn = self.service_principal(ctx);
        ctx.service.spn = spn.clone();
        let parts: Vec<String> = spn.split('/').map(String::from).collect();
        if parts.len() < 2 || parts.iter().any(String::is_empty) {
            let why = format!(
                "krb5.servicePrincipal is \"{spn}\", which is not a \
                 service/host name — an SPN has at least two components, so \
                 no account was created for the acceptor."
            );
            tracing::warn!("{}krb5: {why}", tag(codes::STS_KRB_0059));
            ctx.service.reason = why;
            return None;
        }
        let password = self.settings.value_of("krb5.servicePassword");
        let password = password.as_str().to_string();
        let whose = format!("{spn}@{}", ctx.kerberos.realm);
        if password.is_empty() {
            let why = format!(
                "krb5.servicePassword (KRB5_SERVICE_PASSWORD) is empty, so \
                 the account {whose} was not created and the acceptor holds \
                 no key to decrypt a ticket with."
            );
            tracing::warn!("{}krb5: {why}", tag(codes::STS_KRB_0060));
            ctx.service.password_refused = true;
            ctx.service.reason = why;
            return None;
        }
        if !ctx.kerberos.seeds_demo
            && password == published_default("krb5.servicePassword")
        {
            let why = format!(
                "product mode refuses the published default \
                 krb5.servicePassword: that value is written in this \
                 service's source, so a key derived from it would let anybody \
                 mint a ticket this acceptor accepts. The account {whose} was \
                 NOT created, so the acceptor at /authn/spnego accepts no \
                 ticket. Set KRB5_SERVICE_PASSWORD to the password of that \
                 SPN's account in the KDC that issues its tickets (and \
                 KRB5_SERVICE_SALT to its salt), or leave it and let this KDC \
                 key the SPN at random, which a product service does by \
                 itself where it can store the key."
            );
            tracing::warn!("{}krb5: {why}", tag(codes::STS_KRB_0061));
            ctx.service.password_refused = true;
            ctx.service.reason = why;
            return None;
        }
        ctx.service.available = true;
        let names: Vec<&str> = parts.iter().map(String::as_str).collect();
        let mut account = ctx.account(
            &names,
            3,
            "an HTTP service principal, flagged ok-as-delegate",
        );
        account.password = Some(Secret(password));
        let salt = self.settings.value_of("krb5.serviceSalt");
        account.salt = match salt.as_str() {
            "" => service_salt(&ctx.kerberos.realm, &parts),
            own => own.to_string(),
        };
        Some(account)
    }

    /// Why this process may not start: the default realm's encryption
    /// types are not ones the codec performs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn startup_problem(&self) -> Option<String> {
        if !self.enabled_in(DEFAULT_ID) {
            return None;
        }
        let names = realm::run_sync(self.default_realm(), || {
            listed(self.mode.value_in_force("krb5.enctypes"))
        });
        let why = parse_etypes(&names).err()?;
        Some(format!(
            "{}krb5: NOT STARTING. {why}",
            tag(codes::STS_KRB_0058)
        ))
    }

    /// `trustRealmFor()`: which trust realm answers for a Kerberos realm
    /// name; the default realm's names first, then the first realm in the
    /// registry's order that claims it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn trust_realm_for(&self, name: &str) -> Option<String> {
        if name.is_empty() {
            return None;
        }
        let served = self.of(DEFAULT_ID).kerberos.served();
        if served.iter().any(|one| one == name) {
            return Some(DEFAULT_ID.to_string());
        }
        let matching: Vec<String> = self
            .registry
            .list()
            .iter()
            .map(|r| r.id.clone())
            .filter(|id| id != DEFAULT_ID)
            .filter(|id| self.name_of(id) == name && self.enabled_in(id))
            .collect();
        if matching.len() > 1
            && self
                .collisions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(name.to_string())
        {
            tracing::warn!(
                "{}krb5: the Kerberos realm {name} is claimed by trust \
                 realms {}; requests naming it reach \"{}\" only. Give the \
                 others a name of their own.",
                tag(codes::STS_KRB_0127),
                matching
                    .iter()
                    .map(|id| format!("\"{id}\""))
                    .collect::<Vec<_>>()
                    .join(", "),
                matching[0]
            );
        }
        matching.into_iter().next()
    }
}

/// `publishedDefault()`: what the source says a setting is.
fn published_default(key: &str) -> String {
    match sts_core::settings::row(key).map(|r| &r.default) {
        Some(DefaultValue::Text(t)) => t.to_string(),
        _ => String::new(),
    }
}

impl Context {
    /// `register()`: an account with a realm's defaults, holding the
    /// password every person here shares until the caller says otherwise.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn account(
        &self,
        name: &[&str],
        r#type: i64,
        description: &str,
    ) -> Principal {
        let name: Vec<String> = name.iter().map(|n| n.to_string()).collect();
        Principal {
            salt: user_salt(&self.kerberos.realm, &name.concat()),
            name,
            r#type,
            realm: self.kerberos.realm.clone(),
            password: Some(Secret(self.user_password.clone())),
            etypes: self.kerberos.etypes.clone(),
            kvno: self.kerberos.kvno,
            requires_pre_auth: true,
            description: description.to_string(),
            ..Principal::default()
        }
    }
}

fn pac(rid: u32, groups: &[u32], control: u32) -> PacIdentity {
    PacIdentity {
        rid,
        groups: groups.to_vec(),
        user_account_control: control,
        ..PacIdentity::default()
    }
}

/// `definitionsFor()`: the accounts a demonstration realm starts with.
fn fixtures(ctx: &Context) -> Vec<(Principal, DelegationSeed)> {
    use rid::{DOMAIN_ADMINS, DOMAIN_COMPUTERS, DOMAIN_USERS, PROTECTED_USERS};
    use uac::NORMAL_ACCOUNT;
    let realm = ctx.kerberos.realm.clone();
    let domain = ctx.kerberos.domain.clone();
    let sids = || PERSON_SIDS.map(String::from).to_vec();
    let none = DelegationSeed::default;
    let mut out = Vec::new();

    let mut alice = ctx.account(
        &["alice"],
        1,
        "an ordinary user; pre-authentication required, as Active Directory \
         requires it",
    );
    alice.pac = pac(1104, &[DOMAIN_USERS, DOMAIN_ADMINS], NORMAL_ACCOUNT);
    alice.pac.full_name = Some("Alice Example".to_string());
    alice.pac.extra_sids = sids();
    out.push((alice, none()));

    let mut bob = ctx.account(
        &["bob"],
        1,
        "a second user, for impersonation and delegation cases",
    );
    bob.pac = pac(1105, &[DOMAIN_USERS], NORMAL_ACCOUNT);
    bob.pac.full_name = Some("Bob Example".to_string());
    bob.pac.extra_sids = sids();
    out.push((bob, none()));

    let mut open = ctx.account(
        &["noreauth"],
        1,
        "pre-authentication NOT required, so the AS-REQ is answered directly",
    );
    open.requires_pre_auth = false;
    open.pac = pac(
        1106,
        &[DOMAIN_USERS],
        NORMAL_ACCOUNT | uac::DONT_REQUIRE_PREAUTH,
    );
    open.pac.extra_sids = sids();
    out.push((open, none()));

    let mut locked = ctx.account(
        &["locked"],
        1,
        "a disabled or locked-out account (KDC_ERR_CLIENT_REVOKED)",
    );
    locked.revoked = true;
    locked.pac = pac(
        1107,
        &[DOMAIN_USERS],
        NORMAL_ACCOUNT | uac::ACCOUNT_DISABLED | uac::ACCOUNT_AUTO_LOCKED,
    );
    out.push((locked, none()));

    let mut expired = ctx.account(
        &["expired"],
        1,
        "a password past its expiry (KDC_ERR_KEY_EXPIRED)",
    );
    expired.password_expired = true;
    expired.pac = pac(
        1108,
        &[DOMAIN_USERS],
        NORMAL_ACCOUNT | uac::PASSWORD_EXPIRED,
    );
    // 2020-01-01T00:00:00Z.
    expired.pac.password_must_change = Some(1_577_836_800_000);
    out.push((expired, none()));

    let mut aes = ctx.account(
        &["aesonly"],
        1,
        "AES only — offers no RC4, which is what a hardened AD account looks \
         like",
    );
    aes.etypes = vec![18, 17];
    aes.pac = pac(1109, &[DOMAIN_USERS, PROTECTED_USERS], NORMAL_ACCOUNT);
    out.push((aes, none()));

    let mut rc4 = ctx.account(
        &["rc4only"],
        1,
        "arcfour-hmac-md5 only — the legacy account that a 2025 baseline \
         breaks",
    );
    rc4.etypes = vec![23];
    rc4.pac = pac(
        1110,
        &[DOMAIN_USERS],
        NORMAL_ACCOUNT | uac::USE_DES_KEY_ONLY,
    );
    out.push((rc4, none()));

    let mut sensitive = ctx.account(
        &["sensitive"],
        1,
        "flagged sensitive and cannot be delegated — the KDC refuses it a \
         forwardable ticket, so no service can forward its TGT",
    );
    sensitive.pac = pac(
        1130,
        &[DOMAIN_USERS, DOMAIN_ADMINS, PROTECTED_USERS],
        NORMAL_ACCOUNT | uac::NOT_DELEGATED,
    );
    out.push((sensitive, none()));

    let secret = |s: &str| Some(Secret(s.to_string()));
    let mut host = ctx.account(
        &["host", &format!("ws01.{domain}")],
        3,
        "a computer account, whose salt is host-shaped rather than \
         name-shaped",
    );
    host.password = secret("machine-account-password");
    host.salt = host_salt(&realm, "ws01", &domain);
    host.pac = pac(1111, &[DOMAIN_COMPUTERS], uac::WORKSTATION_TRUST_ACCOUNT);
    host.pac.primary_group_rid = DOMAIN_COMPUTERS;
    out.push((host, none()));

    let http = |short: &str, password: &str, description: &str| {
        let mut p = ctx.account(
            &["HTTP", &format!("{short}.{domain}")],
            3,
            description,
        );
        p.password = secret(password);
        p.salt = user_salt(&realm, &format!("HTTP{short}"));
        p
    };
    let backend = format!("HTTP/backend.{domain}");
    out.push((
        http(
            "web",
            "service-account-password",
            "an HTTP service principal, flagged ok-as-delegate",
        ),
        DelegationSeed {
            ok_as_delegate: true,
            ..none()
        },
    ));
    let mut front = http(
        "frontend",
        "frontend-service-password",
        "a front-end service trusted for CLASSIC constrained delegation \
         (S4U2Self + S4U2Proxy to HTTP/backend), and for protocol transition",
    );
    front.pac = pac(
        1120,
        &[DOMAIN_USERS],
        NORMAL_ACCOUNT
            | uac::TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION
            | uac::DONT_EXPIRE_PASSWORD,
    );
    out.push((
        front,
        DelegationSeed {
            ok_as_delegate: true,
            trusted_to_authenticate: true,
            allowed_to_delegate_to: vec![backend.clone()],
            ..none()
        },
    ));
    let mut back = http(
        "backend",
        "backend-service-password",
        "the back-end reached by CLASSIC constrained delegation — it \
         authorizes nothing itself; the permission is on the front end",
    );
    back.pac = pac(1121, &[DOMAIN_USERS], NORMAL_ACCOUNT);
    out.push((back, none()));
    let mut not_trusted = http(
        "notrusted",
        "notrusted-service-password",
        "allowed to delegate to HTTP/backend but NOT trusted for protocol \
         transition, so its S4U2Self ticket is not forwardable and classic \
         S4U2Proxy fails",
    );
    not_trusted.pac = pac(1123, &[DOMAIN_USERS], NORMAL_ACCOUNT);
    out.push((
        not_trusted,
        DelegationSeed {
            allowed_to_delegate_to: vec![backend],
            ..none()
        },
    ));
    let mut rbcd = http(
        "rbcd",
        "rbcd-service-password",
        "a back-end that authorizes RESOURCE-BASED constrained delegation \
         itself, naming HTTP/frontend as permitted to act on its behalf",
    );
    rbcd.pac = pac(1122, &[DOMAIN_USERS], NORMAL_ACCOUNT);
    out.push((
        rbcd,
        DelegationSeed {
            allowed_to_act_on_behalf_of: vec![format!(
                "HTTP/frontend.{domain}"
            )],
            ..none()
        },
    ));
    if ctx.kerberos.is_default {
        out.extend(partner_fixtures(ctx));
    }
    out
}

// The partner realm a demonstration's default realm also answers as.
fn partner_fixtures(ctx: &Context) -> Vec<(Principal, DelegationSeed)> {
    let there = |mut p: Principal, salt: &str| {
        p.realm = DEV_PARTNER_REALM.to_string();
        p.salt = user_salt(DEV_PARTNER_REALM, salt);
        p
    };
    let mut krbtgt = there(
        ctx.account(
            &["krbtgt", DEV_PARTNER_REALM],
            2,
            "PARTNER.COM's own ticket-granting service — NOT the trust key",
        ),
        "krbtgt",
    );
    krbtgt.password = Some(Secret("partner-krbtgt-password".to_string()));
    let mut carol = there(
        ctx.account(
            &["carol"],
            1,
            "a user in PARTNER.COM, so that realm is a realm and not just a \
             target",
        ),
        "carol",
    );
    carol.pac = pac(2104, &[rid::DOMAIN_USERS], uac::NORMAL_ACCOUNT);
    carol.pac.full_name = Some("Carol Partner".to_string());
    carol.pac.extra_sids = PERSON_SIDS.map(String::from).to_vec();
    let mut app = there(
        ctx.account(
            &["HTTP", &format!("app.{DEV_PARTNER_DOMAIN}")],
            3,
            "a service in PARTNER.COM, reachable only by following a \
             referral",
        ),
        "HTTPapp",
    );
    app.password = Some(Secret("partner-service-password".to_string()));
    app.pac = pac(2101, &[rid::DOMAIN_USERS], uac::NORMAL_ACCOUNT);
    [krbtgt, carol, app]
        .map(|p| (p, DelegationSeed::default()))
        .into()
}
