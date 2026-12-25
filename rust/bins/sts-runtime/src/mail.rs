// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE MAIL CHANNEL IN THIS RUNTIME (`common/mail.ts`, `mail_uses.ts` and
//! `admin-ui/mail_admin.ts`): what `sts_mail` is made of here, who asks it
//! to send, and what an administrator does with it. The channel itself, its
//! outbox and its rules are `sts_mail`'s.
//!
//! A MESSAGE GOES TO AN ADDRESS OF THE DIRECTORY'S, never to one a request
//! names. It is queued by the operation it is about and goes with it: the
//! first attempt waits for the commit, and one that is put back sent
//! nothing.
//!
//! **NOT HERE YET**: the cloud transports (`ses`, `acs`, `gmail`), an access
//! token fetched for an SMTP login with a refresh token, the DKIM selector
//! switch, and encryption to a person's own key. Where one of them is
//! configured or chosen the message is refused by name, and never sent
//! another way.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{json, Map, Value as Json};
use sts_cluster::scheduler::{ClaimRefused, Claims as ClusterClaims};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_core::secrets::{self, Secrets};
use sts_core::settings::Settings;
use sts_directory::{Directory as Tree, EntryExt as _};
use sts_http::i18n::Catalogs;
use sts_mail::channel::{
    compare_rows, ActRefusal, AuditSink, ClaimAnswer, Claims, Directory,
    Encryption, Encryptions, LinkBases, LocalePolicy, Mail, MailDeps,
    MailStore, Message, RealmInfo, Recipient, SendRequest, Store,
    ValueResolver, STATES,
};
use sts_mail::transports::{
    BoxFuture, Builder, Cloud, CloudFactory, CloudMail, FileReader,
    MailSecrets, Secret, SendError,
};
use sts_mail::uses::{CredentialChange, Made, MailUses, VERIFY_PATH};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::paging::{Options, Paging};
use sts_mgmt_api::setup::Answered;
use sts_registers::port as rp;
use sts_trust::files::ConfinedFiles;
use sts_trust::ports::NamedFiles;

use sts_store::live_directory::EntryWrite;
use sts_store::shadow::EntryLookup as _;

use crate::account_events::{former_address, Change, Hears, Signals};
use crate::admin_api::{text_of, LiveDir};
use crate::family::Door;
use crate::family_policy::PersonAttributes;

/// What the management API's acts are recorded as coming through.
const VIA: &str = "the management API at /admin-api/mail";
const PAGE: &str = "/admin/mail";
/// A followed verification link, spent once at every node.
const VERIFY_SCOPE: &str = "mail.address-verification";
/// A minute past the link's own end, for clocks that differ.
const VERIFY_CLAIM_SKEW_MS: f64 = 60_000.0;
/// A notice about a sign-in, made by one node where several see the same.
const SIGN_IN_SCOPE: &str = "mail.sign-in-notice";
/// How long that lasts: until every node has read the outbox's row, which
/// holds the rest of the window.
const SIGN_IN_CLAIM_MS: f64 = 30_000.0;
/// How long the changes to one person's credentials are gathered into one
/// message: an act that removes them all tells of them one by one.
const GATHERED: Duration = Duration::from_millis(100);

// ---- what the channel is made of -------------------------------------------

/// The realms' three stores, under Node's names.
struct Stores {
    outbox: RealmMap<Json>,
    templates: RealmMap<Json>,
    preferences: RealmMap<Json>,
}

impl Stores {
    fn of(&self, store: Store) -> &RealmMap<Json> {
        match store {
            Store::Outbox => &self.outbox,
            Store::Templates => &self.templates,
            Store::Preferences => &self.preferences,
        }
    }
}

impl MailStore for Stores {
    fn get(&self, realm: &str, store: Store, key: &str) -> Option<Json> {
        self.of(store).in_realm(realm).get(key)
    }
    fn set(&self, realm: &str, store: Store, key: &str, value: Json) {
        self.of(store).in_realm(realm).set(key, value);
    }
    fn delete(&self, realm: &str, store: Store, key: &str) {
        self.of(store).in_realm(realm).delete(key);
    }
    fn entries(&self, realm: &str, store: Store) -> Vec<(String, Json)> {
        self.of(store).in_realm(realm).entries()
    }
}

/// `mergeRow()`: the newer of two copies of one message.
fn newer(mine: &Json, theirs: &Json) -> Json {
    let row = |one: &Json| serde_json::from_value::<Message>(one.clone());
    match (row(mine), row(theirs)) {
        (Ok(a), Ok(b)) if compare_rows(&a, &b).is_gt() => mine.clone(),
        (Ok(_), Err(_)) => mine.clone(),
        _ => theirs.clone(),
    }
}

/// The entries as they are held, through no register's copy.
struct Entries(Arc<sts_authn_api::wiring::DirectoryPorts>);

/// What the channel reads of an entry, as it names them.
const READ: [&str; 8] = [
    "mail",
    "stsMailVerified",
    "displayName",
    "cn",
    "preferredLanguage",
    "stsMailEncryption",
    // Where the link of a sign-in name goes, and nothing else.
    "stsPseudonymVerifyAddress",
    // Where the link of a changed address goes, and nothing else.
    "stsMailVerifyAddress",
];

impl Directory for Entries {
    fn person_entry(&self, username: &str) -> Option<Map<String, Json>> {
        self.0.person_attribute(username, "uid")?;
        let read = |name: &&str| {
            let values = self.0.person_attribute(username, name)?;
            Some((name.to_string(), json!(values)))
        };
        Some(READ.iter().filter_map(read).collect())
    }

    fn group_entry(&self, dn: &str) -> Option<Map<String, Json>> {
        let key = dn.trim().to_lowercase();
        let entry = self.0.directory.entry_at(&realm::current_id(), &key)?;
        let read = |name: &&str| {
            let values = entry.attributes.get(&name.to_ascii_lowercase())?;
            Some((name.to_string(), json!(values)))
        };
        Some(READ.iter().filter_map(read).collect())
    }
}

/// `encryptionFor()`: a person who chose it is not written to in the clear.
impl Encryptions for Entries {
    fn encryption_for(&self, username: &str, _address: &str) -> Encryption {
        let held = self.0.person_attribute(username, "stsMailEncryption");
        let chosen = held.and_then(|v| v.into_iter().next());
        let chosen = chosen.unwrap_or_default().trim().to_lowercase();
        if chosen.is_empty() || chosen == "none" {
            return Encryption::None;
        }
        Encryption::Unavailable {
            chosen,
            why: "this runtime does not encrypt mail yet".to_string(),
        }
    }
}

struct Ambient(Arc<RealmRegistry>);

impl RealmInfo for Ambient {
    fn id(&self) -> String {
        realm::current_id()
    }
    fn name(&self) -> String {
        realm::current().name.clone()
    }
    fn domain(&self) -> String {
        self.0.domain_of(&realm::current())
    }
    fn prefix(&self) -> String {
        self.0.current_prefix()
    }
}

/// The cluster's claims: an attempt is made by one node.
struct Attempts(Arc<dyn ClusterClaims>);

impl Claims for Attempts {
    fn claim<'a>(
        &'a self,
        scope: &'a str,
        value: &'a str,
        ttl_ms: i64,
        realm: &'a str,
    ) -> BoxFuture<'a, ClaimAnswer> {
        Box::pin(async move {
            let held = self.0.claim(scope, value, realm, ttl_ms as f64).await;
            match held {
                Ok(held) => ClaimAnswer {
                    ok: true,
                    reason: String::new(),
                    claimed_at: held.claimed_at as i64,
                },
                Err(why) => ClaimAnswer {
                    ok: false,
                    reason: match why {
                        ClaimRefused::Held => "claimed".to_string(),
                        ClaimRefused::Store(why) => {
                            tracing::debug!("mail: no claim: {why}");
                            "store".to_string()
                        }
                    },
                    claimed_at: 0,
                },
            }
        })
    }
}

/// `resolveValues()`: a value in the words of who reads it.
struct Words(Arc<Catalogs>);

impl Words {
    fn word(&self, value: &Json, langs: &[String]) -> String {
        let t = self.0.translator(langs, "en");
        let key = value["i18n"].as_str().unwrap_or("");
        let named = key.strip_prefix("mailValues.").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        });
        if named {
            let none = Map::new();
            return t.chosen(key, value["params"].as_object().unwrap_or(&none));
        }
        let locale = &t.negotiated.locale;
        if let Some(date) = value.get("date") {
            let at = date.as_i64().or_else(|| {
                let text = date.as_str()?;
                let at = chrono::DateTime::parse_from_rfc3339(text).ok()?;
                Some(at.timestamp_millis())
            });
            let said = at.and_then(|at| sts_http::formats::date(locale, at));
            return said.unwrap_or_default();
        }
        let Some(list) = value["list"].as_array() else {
            return String::new();
        };
        let said = list.iter().map(|one| match one {
            Json::String(text) => text.clone(),
            Json::Object(_) => self.word(one, langs),
            Json::Null => String::new(),
            other => other.to_string(),
        });
        let said: Vec<String> = said.filter(|one| !one.is_empty()).collect();
        sts_http::formats::list(locale, &said)
    }
}

impl ValueResolver for Words {
    fn resolve(
        &self,
        given: &Map<String, Json>,
        langs: &[String],
    ) -> Map<String, Json> {
        let word = |(name, value): (&String, &Json)| {
            (name.clone(), json!(self.word(value, langs)))
        };
        given
            .iter()
            .filter(|(_, v)| v.is_object())
            .map(word)
            .collect()
    }
}

impl LocalePolicy for PersonAttributes {
    fn default_locale_for(&self, application: &str, person: &str) -> String {
        PersonAttributes::default_locale_for(self, application, person)
    }
}

/// Every hosted application is on the main listener in this runtime.
struct MainListener;

impl LinkBases for MainListener {
    fn advertised_base(&self, _path: &str) -> Option<String> {
        None
    }
}

struct Audit(Arc<sts_audit::AuditLog>);

impl AuditSink for Audit {
    fn audit(&self, event: Json) {
        self.0.audit(&event);
    }
}

struct Kept(Secrets);

impl MailSecrets for Kept {
    fn read(
        &self,
        which: Secret,
    ) -> BoxFuture<'_, Result<Option<String>, SendError>> {
        let spec = match which {
            Secret::SmtpPassword => &secrets::MAIL_SMTP_PASSWORD,
            Secret::DkimKey => &secrets::MAIL_DKIM_KEY,
            Secret::AcsConnectionString => &secrets::MAIL_ACS_CONNECTION_STRING,
            Secret::GmailKey => &secrets::MAIL_GMAIL_KEY,
        };
        Box::pin(async move {
            let read = self.0.text_of(spec).await;
            read.map_err(|(code, message)| SendError {
                message,
                code,
                retry: None,
            })
        })
    }
}

struct Files(ConfinedFiles);

impl FileReader for Files {
    fn read(&self, path: &str) -> Result<String, String> {
        self.0.read(path).map_err(|e| e.message())
    }
}

struct NoClouds;

impl CloudFactory for NoClouds {
    fn client(
        &self,
        cloud: Cloud,
        _cfg: &Json,
        _credential: Option<&str>,
    ) -> Result<Arc<dyn CloudMail>, SendError> {
        Err(SendError::new(
            format!(
                "this runtime does not send through {} yet; the smtp \
                 transport can",
                match cloud {
                    Cloud::Ses => "Amazon SES",
                    Cloud::Acs => "Azure Communication Services",
                    Cloud::Gmail => "the Gmail API",
                }
            ),
            codes::STS_MAIL_0004,
            false,
        ))
    }
}

// ---- the channel -----------------------------------------------------------

/// What the channel is declared over.
pub struct MailParts {
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub registry: Arc<RealmRegistry>,
    pub lifecycle: Arc<sts_core::realm_lifecycle::RealmLifecycle>,
    pub handles: Arc<sts_core::realm_store::StoreHandles>,
    pub directory: Arc<sts_authn_api::wiring::DirectoryPorts>,
    pub claims: Arc<dyn ClusterClaims>,
    pub catalogs: Arc<Catalogs>,
    /// The policies, for a person's language.
    pub policies: PersonAttributes,
    pub audit: Arc<sts_audit::AuditLog>,
    pub outbound: Arc<crate::outbound::OutboundDoor>,
    pub administrators: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    pub threads: crate::threads::Threads,
    pub node_name: String,
}

/// The changes to one person's credentials that go in one message.
// realm: only while they are gathered.
type Gathered = Mutex<Vec<(String, CredentialChange)>>;

/// The channel, and what this runtime asks of it.
pub struct MailChannel {
    pub mail: Arc<Mail>,
    uses: MailUses,
    directory: Arc<sts_authn_api::wiring::DirectoryPorts>,
    settings: Arc<Settings>,
    registry: Arc<RealmRegistry>,
    threads: crate::threads::Threads,
    gathered: Gathered,
    audit: Arc<sts_audit::AuditLog>,
    claims: Arc<dyn ClusterClaims>,
}

/// An address waiting to be proved, as the entry holds it. It has the
/// link's hash, so it has no `Debug`.
#[derive(PartialEq, Eq)]
struct Verification {
    dn: String,
    token: String,
    expires: i64,
    address: String,
    current: String,
}

/// One sentence for every way a verification link can fail.
const INVALID: &str = "This verification link is not valid: it may have been \
    used, have expired, or have been sent to an address the account no longer \
    has.";

fn unsent(code: ErrorCode, why: String) -> ActRefusal {
    ActRefusal {
        code,
        errors: vec![why],
    }
}

/// `boundToken()`: the token as it is hashed, with the address the account
/// has.
fn bound_token(token: &str, address: &str) -> String {
    format!("{token}\n{}", address.trim().to_lowercase())
}

/// The verification a person's entry waits for.
fn pending(tree: &Tree, r: usize, username: &str) -> Option<Verification> {
    let entry = tree.locate(r, username);
    let entry = entry.filter(|e| tree.is_person_dn(r, &e.dn))?;
    let of = |name: &str| entry.first(name).unwrap_or("").to_string();
    Some(Verification {
        dn: entry.dn.clone(),
        token: of("stsmailverifytoken"),
        expires: of("stsmailverifyexpires").parse().unwrap_or(0),
        address: of("stsmailverifyaddress"),
        current: of("mail"),
    })
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn text<'a>(row: &'a Json, member: &str) -> &'a str {
    row[member].as_str().unwrap_or("")
}

fn answered(done: Result<Json, ActRefusal>) -> Answered {
    match done {
        Ok(json) => Answered::ok(json),
        Err(refused) => Answered::refused(refused.code, refused.errors),
    }
}

fn refused(code: ErrorCode, why: impl Into<String>) -> Answered {
    Answered::refused(code, vec![why.into()])
}

impl MailChannel {
    /// Declares its stores, so it is called before the store opens.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(parts: MailParts) -> Arc<MailChannel> {
        let audit = parts.audit.clone();
        let claims = parts.claims.clone();
        let store = |name: &str, more: fn(&mut StoreSpec)| {
            let mut spec = StoreSpec::persisted(name);
            more(&mut spec);
            RealmMap::new(&parts.lifecycle, &parts.handles, spec)
        };
        let stores = Stores {
            outbox: store("mail.outbox", |spec| {
                spec.tombstone = true;
                spec.merge_row = Some(Arc::new(newer));
            }),
            templates: store("mail.templates", |_| {}),
            preferences: store("mail.preferences", |_| {}),
        };
        let env = std::env::vars().collect();
        let mail = Mail::running(MailDeps {
            settings: parts.settings.clone(),
            mode: parts.mode.clone(),
            store: Arc::new(stores),
            directory: Arc::new(Entries(parts.directory.clone())),
            realm: Arc::new(Ambient(parts.registry.clone())),
            claims: Arc::new(Attempts(parts.claims)),
            resolver: Arc::new(Words(parts.catalogs)),
            locales: Arc::new(parts.policies),
            links: Arc::new(MainListener),
            audit: Arc::new(Audit(parts.audit)),
            encryptions: Arc::new(Entries(parts.directory.clone())),
            transports: Arc::new(Builder {
                secrets: Arc::new(Kept(Secrets::new(
                    parts.settings.clone(),
                    env,
                ))),
                relays: Arc::new(crate::smtp::Relays(parts.outbound)),
                clouds: Arc::new(NoClouds),
                files: Arc::new(Files(ConfinedFiles::new(
                    parts.settings.clone(),
                    parts.mode.clone(),
                ))),
                clock: Arc::new(now_ms),
                boundary: Arc::new(sts_mail::compose::base_boundary),
            }),
            administrators: parts.administrators,
            now: Arc::new(now_ms),
            id: Arc::new(|| {
                let drawn = sts_crypto::random::random_token(Some(128));
                sts_crypto::random::or_stop(drawn)
            }),
            holder: parts.node_name,
        });
        parts.lifecycle.forgotten_by(&mail);
        let uses = MailUses::new(
            mail.clone(),
            parts.settings.clone(),
            Arc::new(now_ms),
        );
        Arc::new(MailChannel {
            mail,
            uses,
            directory: parts.directory,
            settings: parts.settings,
            registry: parts.registry,
            threads: parts.threads,
            gathered: Mutex::default(),
            audit,
            claims,
        })
    }

    /// Its delivery, on the one scheduler, and the account's changes, which
    /// it tells people of.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn started(
        self: &Arc<Self>,
        scheduler: &sts_cluster::scheduler::Scheduler,
        signals: &Signals,
    ) -> Result<(), String> {
        let registry = self.registry.clone();
        let realms = Arc::new(move || registry.list());
        Mail::register_jobs(&self.mail, scheduler, realms)?;
        signals.mailed_by(Arc::new(Notices(Arc::downgrade(self))));
        Ok(())
    }

    /// `startupProblem()`, in every realm: why a product service whose
    /// chosen transport cannot be built does not start.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn startup_problem(&self) -> Option<String> {
        for one in self.registry.list() {
            let problem = self.mail.startup_problem();
            let problem = realm::run(one, problem).await;
            if !problem.is_empty() {
                return Some(problem);
            }
        }
        None
    }

    /// Something a use made: what it queued goes once the operation is
    /// committed.
    fn with<R>(&self, work: impl FnOnce(&MailUses, &mut Made) -> R) -> R {
        let mut made = Made::default();
        let out = work(&self.uses, &mut made);
        self.mail.send_after_commit(made.queued);
        out
    }

    /// `resetOffered()`: whether a forgotten password can be reset by its
    /// person.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn offers_reset(&self, mode: &Mode) -> bool {
        self.settings.value_of("mail.selfServiceReset").as_bool()
            && mode.verifies_credentials()
            && self.mail.available()
    }

    /// `startVerification()`: a single-use link to the address the account
    /// has now, bound to it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn start_verification(
        &self,
        username: &str,
        via: &str,
        actor: &str,
    ) -> Result<Json, ActRefusal> {
        let who = self.of(username)?;
        if who.address.is_empty() {
            let why = "The entry has no email address to verify.";
            return Err(unsent(codes::STS_MAIL_0011, why.to_string()));
        }
        if who.verified {
            let message = format!("{} is already verified.", who.address);
            return Ok(json!({ "ok": true, "verified": true,
                              "message": message }));
        }
        let minutes = self.mail_link(username, &who, None, via, actor)?;
        Ok(json!({ "ok": true, "message": format!(
            "A link was sent to {}. Follow it within {minutes} minutes to \
             verify it.", who.address) }))
    }

    /// `startAddressChange()`: a link to the NEW address, which becomes the
    /// account's when it is followed and not before.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn start_address_change(
        &self,
        username: &str,
        address: &str,
        via: &str,
        actor: &str,
    ) -> Result<Json, ActRefusal> {
        let who = self.of(username)?;
        let wanted = address.trim();
        let bad = sts_mail::transports::address_problem(wanted);
        if wanted.is_empty() || !bad.is_empty() {
            let shown: String = wanted.chars().take(80).collect();
            let because = if bad.is_empty() {
                String::new()
            } else {
                format!(": it {bad}")
            };
            return Err(unsent(
                codes::STS_MAIL_0039,
                format!(
                    "\"{shown}\" is not an address this service can send to\
                     {because}."
                ),
            ));
        }
        let same = who.address.to_lowercase() == wanted.to_lowercase();
        if same && !who.address.is_empty() {
            return self.start_verification(username, via, actor);
        }
        let minutes =
            self.mail_link(username, &who, Some(wanted), via, actor)?;
        let now = if who.address.is_empty() {
            "unset"
        } else {
            who.address.as_str()
        };
        Ok(json!({ "ok": true, "message": format!(
            "A link was sent to {wanted}. Your address changes to it when \
             you follow the link, within {minutes} minutes; until then it \
             stays {now}.") }))
    }

    fn of(&self, username: &str) -> Result<Recipient, ActRefusal> {
        self.mail.recipient(username).ok_or_else(|| {
            unsent(
                codes::STS_MAIL_0012,
                format!("There is nobody called \"{username}\" in this realm."),
            )
        })
    }

    // The link written on the entry and mailed: to the address the account
    // has, or to the one it is to have. How many minutes it lives.
    fn mail_link(
        &self,
        username: &str,
        who: &Recipient,
        changes_to: Option<&str>,
        via: &str,
        actor: &str,
    ) -> Result<i64, ActRefusal> {
        use sts_crypto::random::{or_stop, random_token};
        let token = or_stop(random_token(Some(256)));
        // Of the token AND the address, so that a link outlives no change of
        // it.
        let bound = bound_token(&token, &who.address);
        let hashed = or_stop(sts_crypto::secrets::hash_secret(
            &bound,
            sts_crypto::secrets::ScryptCost::of(&self.settings),
        ));
        let ttl = self
            .settings
            .value_of("mail.verificationTtlMinutes")
            .as_int();
        let expires = now_ms().saturating_add(ttl.saturating_mul(60_000));
        let address = changes_to.unwrap_or(&who.address);
        for (attribute, value) in [
            ("stsMailVerifyToken", hashed),
            ("stsMailVerifyExpires", expires.to_string()),
            ("stsMailVerifyAddress", address.to_string()),
        ] {
            let written = self.directory.write_attribute(
                username,
                attribute,
                Some(vec![value]),
            );
            if !matches!(written, Ok(true)) {
                return Err(unsent(
                    codes::STS_MAIL_0012,
                    format!(
                        "There is nobody called \"{username}\" in this realm."
                    ),
                ));
            }
        }
        let link = format!(
            "{VERIFY_PATH}?user={}#token={token}",
            sts_mail::uses::encode_component(username)
        );
        let ask = SendRequest::from_json(&json!({
            "username": username, "template": "address-verification",
            "values": { "username": username, "address": address,
                        "expiresMinutes": ttl.to_string() },
            "links": { "link": link },
            "via": via,
            "actor": if actor.is_empty() { username } else { actor },
        }));
        let sent = match changes_to {
            Some(_) => self.mail.send_to_pending_address(&ask),
            None => self.mail.send(&ask),
        };
        if !sent.ok {
            let code = sent.refused.first().map(|one| one.code);
            let why = sent.error.unwrap_or("it was refused".to_string());
            return Err(unsent(
                code.unwrap_or(codes::STS_MAIL_0001),
                format!("No verification link was sent: {why}."),
            ));
        }
        self.mail.send_after_commit(sent.queued);
        Ok(ttl)
    }

    // The link outstanding for somebody, where `token` is its token and it
    // stands.
    fn verifies(
        &self,
        door: &Door,
        username: &str,
        token: &str,
    ) -> Option<Verification> {
        let read = |tree: &Tree, r: usize| pending(tree, r, username);
        let held = door.read(read).flatten()?;
        let is_live = !token.is_empty()
            && !held.token.is_empty()
            && !held.address.is_empty()
            && held.expires >= now_ms();
        let bound = bound_token(token, &held.current);
        (is_live && sts_crypto::secrets::verify_secret(&bound, &held.token))
            .then_some(held)
    }

    /// `checkVerification()`: the address the link proves. Nothing is
    /// spent: a mail scanner opens links too.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn check_verification(
        &self,
        door: &Door,
        username: &str,
        token: &str,
    ) -> Result<String, (ErrorCode, String)> {
        let held = self.verifies(door, username, token);
        held.map(|held| held.address)
            .ok_or_else(|| (codes::STS_MAIL_0024, INVALID.to_string()))
    }

    /// `completeVerification()`: the address a followed link proves, which
    /// becomes the person's where it was a change of it. The link is
    /// compared again in the act that spends it, so it is spent once and
    /// against the address it was sent to; and it is claimed before that, for
    /// another node reads its own copy of the entry.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn complete_verification(
        &self,
        door: &Door,
        username: &str,
        token: &str,
    ) -> Result<String, (ErrorCode, String)> {
        const NOT_STORED: &str =
            "The new address could not be stored. Try again.";
        let invalid = || (codes::STS_MAIL_0024, INVALID.to_string());
        let not_stored = |code| (code, NOT_STORED.to_string());
        let held = self.verifies(door, username, token).ok_or_else(invalid)?;
        // The hash stands for the link: the token is in no row.
        let value = format!("{}\n{}", held.dn.to_lowercase(), held.token);
        let here = realm::current_id();
        let left = held.expires.saturating_sub(now_ms()).max(0) as f64;
        let ttl = left + VERIFY_CLAIM_SKEW_MS;
        let claim = self.claims.claim(VERIFY_SCOPE, &value, &here, ttl);
        let claim = match crate::family::asked_of_the_cluster(claim) {
            Ok(claim) => claim,
            Err(ClaimRefused::Held) => return Err(invalid()),
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}mail: a verification link for {username} could not be \
                     proved unspent ({why}), so it was refused.",
                    sts_core::log::tag(codes::STS_MAIL_0038)
                );
                return Err(not_stored(codes::STS_MAIL_0038));
            }
        };
        let address = held.address.clone();
        let is_change = address.to_lowercase() != held.current.to_lowercase();
        let written = door.act(
            |dir| {
                let mut tree = dir.tree();
                let r = LiveDir::realm_index(&tree, &realm::current_id())
                    .ok_or_else(invalid)?;
                if pending(&tree, r, username).as_ref() != Some(&held) {
                    return Err(invalid());
                }
                let other = tree.existing_user_entry(r, &address);
                let is_other = is_change
                    && other
                        .is_some_and(|e| !e.dn.eq_ignore_ascii_case(&held.dn));
                if is_other {
                    return Err(not_stored(codes::STS_LDAP_0202));
                }
                let mut change: Vec<(String, Vec<String>)> = [
                    "stsMailVerifyToken",
                    "stsMailVerifyExpires",
                    "stsMailVerifyAddress",
                ]
                .map(|name| (name.to_string(), Vec::new()))
                .into();
                let is = vec![address.clone()];
                change.push(("stsMailVerified".to_string(), is.clone()));
                if is_change {
                    change.push(("mail".to_string(), is));
                }
                match tree.write_person_attributes(r, &held.dn, &change) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(invalid()),
                    Err(why) => {
                        tracing::warn!(
                            "mail: a verified address was not written: {}",
                            why.message
                        );
                        Err(not_stored(codes::STS_MAIL_0038))
                    }
                }
            },
            || not_stored(codes::STS_MAIL_0038),
        );
        if let Err(refused) = written {
            // Nothing was written: the link is as good as it was.
            let back = self.claims.release(&claim.handle);
            crate::family::asked_of_the_cluster(back);
            return Err(refused);
        }
        self.audit.audit(&json!({
            "action": "mail.verified", "actor": username,
            "target": username, "protocol": "Mail", "channel": "http",
            "summary": format!("{username} verified the address {address}"),
            "detail": { "address": address },
        }));
        Ok(address)
    }

    // ---- /admin-api/mail ---------------------------------------------------

    /// `settingsView()`: the channel, its messages and its settings; one
    /// message's wording where the query names it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, asked: &Asked<'_>) -> Answered {
        let mut out = self.mail.status();
        out["templates"] = json!(self.mail.list_templates());
        out["settings"] = match asked.setup {
            Some(setup) => setup.page_settings(PAGE),
            None => json!([]),
        };
        let named = text_of(asked.query, "template");
        if !named.is_empty() {
            let lang = match text_of(asked.query, "lang") {
                lang if lang.is_empty() => "en".to_string(),
                lang => lang,
            };
            match self.mail.template_view(&named, &lang) {
                Some(one) => out["template"] = one,
                None => {
                    let why = format!("There is no message \"{named}\".");
                    return Answered {
                        status: 404,
                        ..refused(codes::STS_MAIL_0017, why)
                    };
                }
            }
        }
        Answered::ok(out)
    }

    /// `settingsAction()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn act(&self, asked: &Asked<'_>) -> Answered {
        let body = asked.body;
        let (id, lang) = (text(body, "template"), text(body, "lang"));
        match asked.action {
            "test" => self.test(text(body, "user").trim()),
            "verify" => {
                let who = text(body, "user").trim();
                if who.is_empty() {
                    let why = "Name the person whose address to verify in \
                               `user`.";
                    return refused(codes::STS_MAIL_0012, why);
                }
                if !self.mail.available() {
                    let why = "This realm has no mail transport, so no \
                               verification link can be sent.";
                    return refused(codes::STS_MAIL_0032, why);
                }
                answered(self.start_verification(who, VIA, VIA))
            }
            "save-template" => {
                answered(self.mail.save_template(id, lang, body, VIA))
            }
            "reset-template" => {
                answered(self.mail.reset_template(id, lang, VIA))
            }
            other => refused(
                codes::STS_MAIL_0025,
                format!(
                    "Unknown action \"{other}\". The four are: test, verify, \
                     save-template, reset-template."
                ),
            ),
        }
    }

    fn test(&self, who: &str) -> Answered {
        if who.is_empty() {
            let why = "Name the person to send the test message to in `user` \
                       — a person in this realm's directory, whose own \
                       address it goes to. It is never an address.";
            return refused(codes::STS_MAIL_0027, why);
        }
        let person = self.mail.recipient(who);
        if !person.as_ref().is_some_and(|one| !one.address.is_empty()) {
            let what = match person {
                Some(_) => format!("{who}'s entry has no mail attribute"),
                None => {
                    format!("There is no \"{who}\" in this realm's directory")
                }
            };
            return refused(
                codes::STS_MAIL_0027,
                format!("{what}, so a test message has nowhere to go."),
            );
        }
        let sent = self.mail.send(&SendRequest::from_json(&json!({
            "username": who, "template": "test-message",
            "values": { "username": who, "when": { "date": now_ms() },
                        "transport": self.mail.effective_transport() },
            "via": VIA, "actor": "",
        })));
        if !sent.ok {
            let code = sent.refused.first().map(|one| one.code);
            let why = sent.error.unwrap_or_default();
            return refused(
                code.unwrap_or(codes::STS_MAIL_0001),
                format!("The test message was not queued: {why}."),
            );
        }
        let (message, id) = match sent.queued.first() {
            Some(row) => (
                format!(
                    "A test message to {} was queued through the {} \
                     transport. The outbox (Monitoring → Mail) shows where \
                     it got to.",
                    text(row, "to"),
                    text(row, "transport")
                ),
                text(row, "id").to_string(),
            ),
            None => ("A test message was queued.".to_string(), String::new()),
        };
        self.mail.send_after_commit(sent.queued);
        Answered::ok(
            json!({ "ok": true, "message": message, "message_id": id }),
        )
    }

    /// `outboxView()`: the messages, a page of them; one with its body only
    /// where it was captured.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn outbox(&self, asked: &Asked<'_>) -> Json {
        let asked_for = |name: &str| text_of(asked.query, name);
        let state = Some(asked_for("state"))
            .filter(|s| STATES.contains(&s.as_str()))
            .unwrap_or_default();
        let rows = self.mail.list(&state, "", &asked_for("q"));
        let paging = Paging::of(
            asked.query,
            rows.len(),
            Options {
                noun: "messages",
                ..Options::default()
            },
        );
        let mut out = json!({
            "realm": realm::current_id(),
            "transport": self.mail.effective_transport(),
            "counts": self.mail.counts(),
            "state": state,
            "q": asked_for("q"),
            "rows": paging.slice(&rows),
            "rowsPaging": paging.to_json(),
        });
        let one = asked_for("message");
        if !one.is_empty() {
            out["message"] = json!(self.mail.message(&one));
        }
        out
    }

    /// `outboxAction()`: a dead letter queued again.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn outbox_act(&self, asked: &Asked<'_>) -> Answered {
        if asked.action != "retry" {
            return refused(
                codes::STS_MAIL_0025,
                format!(
                    "Unknown action \"{}\". The one is: retry.",
                    asked.action
                ),
            );
        }
        let named = match text(asked.body, "message") {
            "" => text(asked.body, "id"),
            named => named,
        };
        if named.trim().is_empty() {
            let why = "Name the dead letter to retry in `message`.";
            return refused(codes::STS_MAIL_0018, why);
        }
        let done = self.mail.retry(named.trim(), "the management API");
        if let Ok(done) = &done {
            self.mail.send_after_commit(vec![done["row"].clone()]);
        }
        answered(done)
    }
}

/// `mailedLink()`: an administrator's link, mailed and not shown.
impl rp::LinkMailer for MailChannel {
    fn mailed_link(
        &self,
        kind: &str,
        who: &str,
        token: &str,
        body: &Json,
        actor: &str,
        via: &str,
    ) -> Json {
        if body["deliver"] != "mail" {
            return Json::Null;
        }
        let via = if via.is_empty() {
            "the admin console"
        } else {
            via
        };
        self.with(|uses, made| {
            uses.mail_administrator_link(kind, who, token, actor, via, made)
                .0
        })
    }
}

impl rp::AccountEffects for MailChannel {
    // A write that takes something away is committed before its answer goes,
    // here as everything is.
    fn note_revoking_write(&self, _what: &str) {}

    fn mail_account_disabled(&self, name: &str, why: &str, by_system: bool) {
        self.with(|uses, made| {
            uses.account_disabled(name, why, by_system, made);
        });
    }
}

/// What a person is told of the sign-ins to their account, from whichever
/// service saw them.
#[derive(Clone)]
pub(crate) enum SignInNotice {
    Unusual(sts_risk::engine::Alert),
    Refused {
        count: i64,
        minutes: i64,
    },
    SecondFactor {
        method: String,
        after_password: bool,
    },
}

impl MailChannel {
    /// `tellsRefusals()`: whether a person can be told of one, now.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn tells_sign_ins(&self) -> bool {
        self.uses.sign_in_alerts_on()
    }

    /// Tells a person of the ambient realm, once what it is about is
    /// committed, and where nobody waits.
    #[tracing::instrument(level = "debug", skip(self, notice))]
    pub(crate) fn tell_sign_in(
        self: &Arc<Self>,
        username: &str,
        notice: SignInNotice,
    ) {
        if username.is_empty() || !self.tells_sign_ins() {
            return;
        }
        let (channel, username) = (self.clone(), username.to_string());
        let ambient = realm::current();
        sts_core::unit::after_commit(move || {
            realm::run_sync(ambient, || {
                let told = channel.clone();
                channel.later("signIn", move || {
                    told.sign_in_told(&username, notice);
                });
            });
        });
    }

    fn sign_in_told(&self, username: &str, notice: SignInNotice) {
        self.with(|uses, made| match notice {
            SignInNotice::Unusual(mut alert) => {
                let mine = |kind: &String| self.mine_to_tell(username, kind);
                alert.kinds.retain(mine);
                let facts = json!({
                    "kinds": alert.kinds, "at": alert.at,
                    "city": alert.city, "subdivision": alert.subdivision,
                    "country": alert.country, "browser": alert.browser,
                    "os": alert.os, "method": alert.method,
                });
                uses.sign_in_alert(username, &facts, made);
            }
            SignInNotice::Refused { count, minutes } => {
                if self.mine_to_tell(username, "refusals") {
                    uses.refused_attempts(username, count, minutes, made);
                }
            }
            SignInNotice::SecondFactor {
                method,
                after_password,
            } => {
                if self.mine_to_tell(username, "second-factor") {
                    uses.second_factor_refused(
                        username,
                        &method,
                        after_password,
                        made,
                    );
                }
            }
        });
    }

    // Whether no other request, here or at another node, is telling the
    // same just now. Where the cluster cannot say, the person is told:
    // twice is better than not at all.
    fn mine_to_tell(&self, username: &str, what: &str) -> bool {
        let here = realm::current_id();
        let value = format!("{username}\n{what}");
        let claim =
            self.claims
                .claim(SIGN_IN_SCOPE, &value, &here, SIGN_IN_CLAIM_MS);
        match crate::family::asked_of_the_cluster(claim) {
            Ok(_) => true,
            Err(ClaimRefused::Held) => false,
            Err(ClaimRefused::Store(why)) => {
                tracing::debug!("mail: a notice could not be claimed: {why}");
                true
            }
        }
    }
}

// ---- what changed about an account, told to whose it is --------------------

/// `fromAccountSignal()` at every door: the notices of a password, of the
/// other credentials, of a recovery and of a compromise.
struct Notices(std::sync::Weak<MailChannel>);

impl Hears for Notices {
    // Told perhaps under a lock of the writer's and inside an operation that
    // may yet be put back: nothing is read here, and nothing is said of it
    // before the commit.
    fn changed(&self, change: Change) {
        let (act, notice) = match change {
            Change::Entries { realm, writes, .. } => {
                if let Some(channel) = self.0.upgrade() {
                    channel.moved(&realm, &writes);
                }
                return;
            }
            Change::Credential(notice) => ("credentialChanged", notice),
            Change::Compromised(notice) => ("credentialCompromised", notice),
            Change::Recovery(notice) => ("recoveryActivated", notice),
            Change::RecoveryInformation(notice) => {
                ("recoveryInformationChanged", notice)
            }
            _ => return,
        };
        let Some(channel) = self.0.upgrade() else {
            return;
        };
        sts_core::unit::after_commit(move || channel.told(act, notice));
    }
}

impl MailChannel {
    // An address that changed, told to the one the entry had.
    fn moved(self: Arc<Self>, at: &str, writes: &[EntryWrite]) {
        for one in writes {
            let named = one.after.as_ref().and_then(|entry| {
                entry.attributes.get("uid")?.first().cloned()
            });
            let moved = former_address(one);
            let (Some(name), Some((was, now))) = (named, moved) else {
                continue;
            };
            let (was, now) = (was.to_string(), now.to_string());
            let (channel, at) = (self.clone(), at.to_string());
            sts_core::unit::after_commit(move || {
                let Some(there) = channel.registry.get(&at) else {
                    return;
                };
                let told = channel.clone();
                realm::run_sync(there, || {
                    channel.later("addressChanged", move || {
                        told.with(|uses, made| {
                            uses.address_changed(&name, &was, &now, made);
                        });
                    });
                });
            });
        }
    }

    // Works on it where nobody waits. A credential's change waits for the
    // others of its act.
    fn told(self: Arc<Self>, act: &'static str, notice: Json) {
        let mut gathering = None;
        if let Some(change) = CredentialChange::of(act, &notice) {
            let mut held =
                self.gathered.lock().unwrap_or_else(PoisonError::into_inner);
            let here = realm::current_id();
            let first = !held
                .iter()
                .any(|(r, c)| *r == here && c.username == change.username);
            let username = change.username.clone();
            held.push((here.clone(), change));
            if !first {
                return;
            }
            gathering = Some(Gathering {
                channel: self.clone(),
                realm: here,
                username,
                told: false,
            });
        }
        let channel = self.clone();
        let tell = move || channel.tell(act, &notice, gathering);
        self.later(act, tell);
    }

    fn later(
        self: Arc<Self>,
        act: &'static str,
        tell: impl FnOnce() + Send + 'static,
    ) {
        if tokio::runtime::Handle::try_current().is_err() {
            tracing::debug!("mail: nothing runs to tell of {act}");
            return;
        }
        let ambient = realm::current();
        sts_core::unit::background(
            "a notice is the channel's own, the change being committed",
            async move {
                if act == "credentialChanged" {
                    tokio::time::sleep(GATHERED).await;
                }
                let blocking = self.threads.blocking.clone();
                let done = blocking.run(move || {
                    realm::run_sync(ambient, tell);
                });
                if let Err(e) = done.await {
                    tracing::warn!("mail: a notice was not made: {e}");
                }
            },
        );
    }

    fn tell(&self, act: &str, notice: &Json, all: Option<Gathering>) {
        let Some(mut all) = all else {
            self.with(|uses, made| uses.from_account_signal(act, notice, made));
            return;
        };
        let changes = all.take();
        self.with(|uses, made| {
            uses.credentials_changed(&all.username, &changes, made)
        });
    }
}

/// The changes to one person's credentials that wait to be told together.
/// Whoever holds it tells them. Where that never comes to run, they are
/// taken off the list all the same: left there, they would stand for a
/// notice under way, and nobody would be told of any later change.
struct Gathering {
    channel: Arc<MailChannel>,
    realm: String,
    username: String,
    told: bool,
}

impl Gathering {
    fn take(&mut self) -> Vec<CredentialChange> {
        self.told = true;
        let mut changes = Vec::new();
        let list = &self.channel.gathered;
        list.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(r, c)| {
                let ours = *r == self.realm && c.username == self.username;
                if ours {
                    changes.push(c.clone());
                }
                !ours
            });
        changes
    }
}

impl Drop for Gathering {
    fn drop(&mut self) {
        if !self.told {
            let lost = self.take().len();
            tracing::warn!("mail: {lost} credential changes were not told.");
        }
    }
}
