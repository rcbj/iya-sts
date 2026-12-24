// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE RISK OF A SIGN-IN (`risk/risk_engine.ts`): the model's score, times
//! what each piece of evidence is worth, as a level.
//!
//! | Module | What it does |
//! |---|---|
//! | [`signals`] | the evidence, and its factors |
//! | `assess` | a sign-in scored, recorded, and amended with its device |
//! | `standing` | a person's last risk, and the facts a policy is told |
//! | `live` | what becomes of an assessment, and live sessions re-checked |
//! | `respond` | what a change of a person's level sets off |
//! | `owed` | the changes whose reactions are still owed |
//! | [`report`] | the metrics, the calibration, the pages |
//!
//! **IT DECIDES NOTHING.** The issuance policy is told [`Facts`] and
//! decides; the risk-response policy names the reactions, and this takes
//! those it permits. **And it is never why a sign-in fails**: an assessment
//! that cannot be made is `None`, which the policy reads as nothing known.
//!
//! Every read and write of a history is a statement of its own, outside the
//! unit of the sign-in it is about: the record of an attempt outlives the
//! attempt.

mod assess;
mod held;
mod live;
mod owed;
pub mod report;
mod respond;
pub mod signals;
mod standing;

use std::collections::HashMap;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sts_cache::CacheRegistry;
use sts_core::realm::{self, Realm};
use sts_core::settings::Settings;
use sts_credentials::js;
use sts_store::risk::{
    address::prefix, AssessmentRow, HistoryTables, SessionContext, StandingRow,
};

use crate::datasets::Datasets;
use crate::ports::{AccessReview, PersonMail, PortFuture};
use crate::properties::{DURATIONS_KEPT, HOUR_MS, OWED_FIRST_MS};
use crate::refusal::Refusal;
use crate::store::RiskStore;

pub use live::{ClonedKey, Heard, Outcome, Said};
pub use owed::OwedRun;
pub use respond::Answered;
pub use standing::satisfied_by;

use held::{Populations, Standings};
use live::TlsStacks;
use signals::Factors;

/// Whose rows the realm's own counts are.
pub(crate) const POPULATION: &str = "*";
/// The features the engine counts beside the model's levels
/// (`HISTORY_FEATURES`). None may be a level's name.
pub(crate) const DEVICE_ID: &str = "device-id";
pub(crate) const TLS_STACK: &str = "ja4";
pub(crate) const CREDENTIAL: &str = "credential";

/// The door a replayed one-time code is recorded under, and the one an
/// account a federated sign-in created is. Neither is a refused password.
pub const TOTP_REPLAY_DOOR: &str = "a replayed one-time code";
pub const FEDERATED_SIGNUP_DOOR: &str =
    "an account a federated sign-in created";

// A hot path (every assessment): no span.
pub(crate) fn not_password_doors() -> Vec<String> {
    vec![TOTP_REPLAY_DOOR.into(), FEDERATED_SIGNUP_DOOR.into()]
}

/// The network a row is of. A column of networks cannot be empty, and no
/// address is recorded under all of them.
// A hot path (every assessment): no span.
pub(crate) fn network_or_none(prefix: &str) -> String {
    if prefix.is_empty() {
        "0.0.0.0/0"
    } else {
        prefix
    }
    .to_string()
}

/// `credentialFingerprint()`: base64url of a SHA-256.
// A hot path (every assessment): no span.
pub(crate) fn fingerprint(text: &str) -> String {
    let digest = sts_crypto::jws_alg::Hash::Sha256.digest(text.as_bytes());
    sts_crypto::b64::encode(&digest)
}

/// `UNSCORED` below `LOW` below `MEDIUM` below `HIGH`.
// A hot path (every assessment): no span.
pub(crate) fn rank(level: &str) -> u8 {
    match level {
        "LOW" => 1,
        "MEDIUM" => 2,
        "HIGH" => 3,
        _ => 0,
    }
}

/// The credential a sign-in presented.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Credential {
    pub kind: String,
    pub fingerprint: String,
    pub relationship: String,
    pub aaguid: String,
    pub backup_eligible: Option<bool>,
    pub backup_state: Option<bool>,
}

/// Where a sign-in came from (`eventContext()`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Context {
    pub address: String,
    pub ua_fingerprint: String,
    pub ja4: String,
    pub tls_stack: String,
    /// The browser's own fingerprint.
    pub device: String,
    pub credential: Credential,
}

impl Context {
    /// An event's `context`, as a session records it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(context: &Json) -> Context {
        let text = |name: &str| js::string_or(context.get(name), "");
        let held = context.get("credential").unwrap_or(&Json::Null);
        let of = |name: &str| js::string_or(held.get(name), "");
        let flag = |name: &str| held.get(name).and_then(Json::as_bool);
        Context {
            address: text("address"),
            ua_fingerprint: text("uaFingerprint"),
            ja4: text("ja4"),
            tls_stack: text("tlsStack"),
            device: text("device"),
            credential: Credential {
                kind: of("kind"),
                fingerprint: of("fingerprint"),
                relationship: of("relationship"),
                aaguid: of("aaguid"),
                backup_eligible: flag("backupEligible"),
                backup_state: flag("backupState"),
            },
        }
    }

    /// The TLS client, by the finer name where there is one.
    // A hot path (every assessment): no span.
    pub(crate) fn stack(&self) -> &str {
        if self.tls_stack.is_empty() {
            &self.ja4
        } else {
            &self.tls_stack
        }
    }

    /// What a live session is compared by: its browser, its TLS client and
    /// its network.
    // Hot path (every request with a session): no span.
    pub fn place(&self) -> (String, String, String) {
        (
            self.ua_fingerprint.clone(),
            self.stack().to_string(),
            prefix(&self.address),
        )
    }
}

/// The registered device a sign-in proved, as the register recognised it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceFact {
    pub id: String,
    pub via: String,
    pub status: String,
    pub compliance: String,
    pub attestation: String,
    /// It is the person's own.
    pub own: bool,
    /// What its remembered-browser cookie showed.
    pub replayed: bool,
    pub foreign: bool,
    pub context_changed: bool,
}

impl DeviceFact {
    /// `registeredDevice` of an event; none for null.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(fact: &Json, username: &str) -> Option<DeviceFact> {
        if !js::truthy(fact) {
            return None;
        }
        let text = |name: &str| js::string_or(fact.get(name), "");
        let own = match fact.get("ownerMatches") {
            Some(matches) => matches == &Json::Bool(true),
            None => {
                text("ownerKind") == "person" && text("ownerName") == username
            }
        };
        let via = text("via");
        let token = fact
            .get("browserToken")
            .filter(|_| via == "browser-cookie")
            .unwrap_or(&Json::Null);
        let said = |name: &str| js::truthy_opt(token.get(name));
        Some(DeviceFact {
            id: text("id"),
            status: text("status"),
            compliance: text("compliance"),
            attestation: text("attestation"),
            own: own && !username.is_empty(),
            replayed: said("replayed"),
            foreign: said("foreign"),
            context_changed: said("contextChanged"),
            via,
        })
    }
}

/// A sign-in to assess.
#[derive(Clone, Debug, Default)]
pub struct SignIn {
    pub subject: String,
    pub username: String,
    /// The session, where there is one already.
    pub session_id: String,
    pub door: String,
    pub client_id: String,
    pub context: Context,
    /// Read, and kept nowhere.
    pub user_agent: String,
    pub device: Option<DeviceFact>,
    /// A ceremony that may prove the device follows ([`Engine::amend`]).
    pub device_awaited: bool,
    /// A live session, seen from somewhere else: scored against the
    /// history, and not part of it.
    pub of_a_session: bool,
}

/// What an assessment waits for.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Awaited {
    pub fingerprint: String,
    /// The person had history enough for what is new to mean anything.
    pub enough: bool,
}

/// An assessment: the row that is stored, and what the sign-in it is of
/// still needs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Assessment {
    #[serde(flatten)]
    pub row: AssessmentRow,
    /// The TLS client alone made it more than LOW.
    pub tls_only: bool,
    /// What an e-mail to the person would say was unusual, and what of it
    /// is said whatever the level.
    pub alerts: Vec<String>,
    pub alerts_any_level: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_awaited: Option<Awaited>,
    /// The TLS client, to be known once the sign-in has succeeded.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tls_pending: String,
}

impl Assessment {
    /// The model's row of the signals.
    fn model(&self) -> &Json {
        let all = self.row.signals.as_array();
        all.into_iter()
            .flatten()
            .find(|s| s["signal"] == signals::MODEL)
            .unwrap_or(&Json::Null)
    }

    fn raised(&self) -> Vec<signals::Raised> {
        let all = self.row.signals.as_array().into_iter().flatten();
        all.filter_map(signals::Raised::read).collect()
    }

    /// The row a session's own context is, for one that started.
    fn context_of(&self, session: &str) -> SessionContext {
        let row = &self.row;
        SessionContext {
            realm: row.realm.clone(),
            session_id: session.to_string(),
            subject: row.subject.clone(),
            address_prefix: row.address_prefix.clone(),
            asn: row.asn,
            country: row.country.clone(),
            ua_hash: row.ua_hash.clone(),
            ja4: row.ja4.clone(),
            jkt: String::new(),
            score: row.score,
            level: row.level.clone(),
            updated_at: row.at,
        }
    }
}

/// The browser and the system of a session's sign-in, without versions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Family {
    pub browser: String,
    pub os: String,
    /// The registered device that proved it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registered: Option<String>,
}

impl Family {
    /// `familyOf()`: `Chrome 141` is `Chrome`, `macOS Sequoia` is `macOS`.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn of(browser: &str, os: &str) -> Family {
        let cut = browser
            .trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
            .len();
        let kept = browser[..cut].trim_end();
        // Only a version after a space is one: `K-9` is a name.
        let versioned = kept.len() < cut && cut < browser.len();
        Family {
            browser: if versioned { kept } else { browser }.to_string(),
            os: os.split_whitespace().next().unwrap_or("").to_string(),
            registered: None,
        }
    }
}

/// The browser and the system a User-Agent names.
#[tracing::instrument(level = "debug", skip_all)]
pub fn browser_of(user_agent: &str) -> Family {
    let read = crate::useragent::Device::of(user_agent);
    Family::of(&read.browser, &read.os)
}

/// The risk a session carries, and a person's standing is (`riskOf()`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Risk {
    pub level: String,
    /// None where there was no history to score against.
    pub score: Option<f64>,
    pub signals: Vec<String>,
    pub assessment_id: String,
    pub at: i64,
    pub known_context: bool,
    pub tls_only: bool,
    pub country: String,
    /// The browser it was assessed from; a standing read back has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<Family>,
}

impl Risk {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(assessment: &Assessment) -> Risk {
        let row = &assessment.row;
        let model = assessment.model();
        let mut family = Family::of(&row.ua_family, &row.ua_os);
        let device = &model["device"];
        if js::truthy_opt(device.get("own")) {
            family.registered = Some(js::string_or(device.get("id"), ""));
        }
        let unscored = model.get("score") == Some(&Json::Null);
        Risk {
            level: row.level.clone(),
            score: (!unscored).then_some(row.score),
            signals: assessment
                .raised()
                .into_iter()
                .map(|s| s.signal)
                .collect(),
            assessment_id: row.id.clone(),
            at: row.at,
            known_context: js::truthy_opt(model.get("knownContext")),
            tls_only: assessment.tls_only,
            country: row.country.clone(),
            device: Some(family),
        }
    }

    /// The risk a session holds; none where it holds none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(held: &Json) -> Option<Risk> {
        let risk = Risk::deserialize(held)
            .inspect_err(|e| tracing::debug!("risk: not a risk: {e}"))
            .ok()?;
        (!risk.level.is_empty()).then_some(risk)
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        serde_json::to_value(self).unwrap_or_else(|e| {
            tracing::debug!("risk: a risk that is no JSON: {e}");
            Json::Null
        })
    }
}

/// What an issuance policy is told of a risk (`factsOf()`): the whole of
/// what risk scoring says to a decision. A caller that holds none asks a
/// policy that then decides on what else it knows.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Facts {
    pub level: String,
    pub score: Option<f64>,
    pub signals: Vec<String>,
    /// The factors this authentication presented, which answer a step-up.
    pub satisfied: Vec<&'static str>,
    /// Whether what is decided on it is enforced, or only observed.
    pub enforced: bool,
    pub assessment_id: String,
    pub tls_only: bool,
    pub country: String,
}

/// A person's level moved.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Change {
    pub realm: String,
    pub subject: String,
    pub username: String,
    pub level: String,
    pub previous: String,
    pub score: Option<f64>,
    pub signals: Vec<String>,
    /// The sessions the person had before the sign-in that moved it, which
    /// alone a reaction ends; none: every one.
    pub held_before: Option<Vec<String>>,
    /// Whoever detected it has already announced the compromise.
    pub compromise_announced: bool,
    pub assessment: String,
    /// What each reaction is claimed under, once of every node.
    pub claim: String,
}

/// The reactions the risk-response policy permits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decided {
    pub reactions: Vec<String>,
    pub policy: String,
    /// What could not be decided, and why; empty where all of it was.
    pub undecided: String,
}

/// What a person is told of an unusual sign-in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Alert {
    pub kinds: Vec<String>,
    pub at: i64,
    pub city: String,
    pub subdivision: String,
    pub country: String,
    pub browser: String,
    pub os: String,
    pub method: String,
}

/// A session that carries a risk.
#[derive(Clone, Debug)]
pub struct LiveSession {
    pub realm: Arc<Realm>,
    pub id: String,
    pub session: Json,
}

/// The service, as the engine asks it. Each is asked in the realm it is
/// about.
pub trait EnginePorts: Send + Sync {
    fn now_ms(&self) -> i64;
    /// Whether an address can be sealed: only then does a history reach a
    /// database.
    fn sealed(&self) -> bool;
    fn keyed_digest(&self, label: &str, text: &str) -> Option<String>;
    /// An address, sealed; empty where it cannot be.
    fn seal_address(&self, address: &str) -> String;
    /// Whether this mode only observes (`mode.observesRiskOnly()`).
    fn observes_risk_only(&self) -> bool;
    /// A loopback, private or otherwise special-purpose address.
    fn is_internal(&self, address: &str) -> bool;
    /// The person has registered a device.
    fn holds_device(&self, username: &str) -> bool;
    fn set_device_level(
        &self,
        id: &str,
        level: &str,
        reason: &str,
    ) -> Result<(), String>;
    /// The sessions a person has now.
    fn held_by(&self, username: &str) -> Option<Vec<String>>;
    /// What a person holds now and held before `at`.
    fn held_before(
        &self,
        username: &str,
        at: i64,
    ) -> Result<Vec<String>, String>;
    /// An error where the policy could not be asked, which is not the
    /// answer that it permits nothing.
    fn decide(&self, change: &Change) -> Result<Decided, String>;
    /// Some reactions stay owed: the job that takes them is asked for.
    fn stays_owed(&self);
    /// `None` for a realm that is gone.
    fn realm(&self, id: &str) -> Option<Arc<Realm>>;
    fn take<'a>(
        &'a self,
        reaction: &'a str,
        change: &'a Change,
    ) -> PortFuture<'a, Result<(), String>>;
    fn audit(&self, event: Json);
    /// Every session of every realm that carries a risk.
    fn live_sessions(&self) -> Vec<LiveSession>;
    /// A session's risk, replaced; `false` where it has ended.
    fn adopt(&self, session: &str, risk: &Risk) -> bool;
}

/// What this process has done, for the metrics.
#[derive(Clone, Debug, Default)]
struct Tally {
    since: i64,
    assessed: u64,
    failed: u64,
    durations: std::collections::VecDeque<i64>,
    taken: std::collections::BTreeMap<String, u64>,
    observed: std::collections::BTreeMap<String, u64>,
    refused: std::collections::BTreeMap<String, u64>,
    rescored: Rescored,
}

/// What a re-check of the live sessions came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Rescored {
    pub runs: u64,
    pub sessions: u64,
    pub raised: u64,
}

/// The engine. One for the process, whichever realm it is asked in.
pub struct Engine {
    settings: Arc<Settings>,
    store: Arc<RiskStore>,
    pub datasets: Arc<Datasets>,
    ports: Arc<dyn EnginePorts>,
    mail: Option<Arc<dyn PersonMail>>,
    access: Option<Arc<dyn AccessReview>>,
    standings: Arc<Standings>,
    populations: Arc<Populations>,
    stacks: TlsStacks,
    // realm: nothing, its key is the text of a setting and it is bounded.
    parsed: Mutex<HashMap<String, Arc<Factors>>>,
    tally: Mutex<Tally>,
    /// How long until what is owed is looked at again.
    owed_every_ms: AtomicI64,
}

fn lock<T>(held: &Mutex<T>) -> MutexGuard<'_, T> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Who is told of what a person's risk came to: whoever writes to them, and
/// whoever decides again on their access. Neither has to exist.
pub type Followed =
    (Option<Arc<dyn PersonMail>>, Option<Arc<dyn AccessReview>>);

impl Engine {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        store: Arc<RiskStore>,
        datasets: Arc<Datasets>,
        ports: Arc<dyn EnginePorts>,
        (mail, access): Followed,
        caches: Option<&CacheRegistry>,
    ) -> Arc<Engine> {
        let tally = Tally {
            since: ports.now_ms(),
            ..Tally::default()
        };
        Arc::new(Engine {
            standings: Standings::new(settings.clone(), caches),
            populations: Populations::new(settings.clone(), caches),
            stacks: TlsStacks::default(),
            parsed: Mutex::new(HashMap::new()),
            tally: Mutex::new(tally),
            owed_every_ms: AtomicI64::new(OWED_FIRST_MS),
            settings,
            store,
            datasets,
            ports,
            mail,
            access,
        })
    }

    fn number(&self, key: &str) -> i64 {
        self.settings.value_of(key).as_int()
    }

    fn on(&self, key: &str) -> bool {
        self.settings.value_of(key).as_bool()
    }

    /// A threshold: a setting in hundredths.
    fn line(&self, key: &str) -> f64 {
        self.number(key) as f64 / 100.0
    }

    fn high(&self) -> f64 {
        self.line("risk.highScorePercent")
    }

    fn medium(&self) -> f64 {
        self.line("risk.mediumScorePercent")
    }

    fn minimum_history(&self) -> i64 {
        self.number("risk.minimumHistory").max(1)
    }

    /// Whether what a policy decides on a risk is done, or only recorded
    /// (`enforced()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn enforced(&self) -> bool {
        !self.ports.observes_risk_only() || self.on("risk.enforceInDevelopment")
    }

    /// Whether sign-ins are assessed at all.
    // Hot path: no span.
    pub fn assesses(&self) -> bool {
        self.on("risk.assessSignIns")
    }

    fn history(&self) -> &dyn HistoryTables {
        self.store.history(self.ports.sealed())
    }

    /// What each signal multiplies by in this realm (`factors()`). An entry
    /// that says nothing usable is said once for each list that has it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn factors(&self) -> Arc<Factors> {
        let entries = self.settings.value_of("risk.signalFactors");
        let raw = entries.as_list().join(",");
        if let Some(held) = lock(&self.parsed).get(&raw) {
            return held.clone();
        }
        let read = Arc::new(Factors::read(entries.as_list()));
        if !read.invalid.is_empty() {
            tracing::warn!(
                "{}risk: risk.signalFactors entries ignored, each needing a \
                 known signal and a positive factor: {}.",
                sts_core::log::tag(sts_core::errors::codes::STS_RISK_0026),
                read.invalid.join(", ")
            );
        }
        let mut parsed = lock(&self.parsed);
        if parsed.len() > 64 {
            parsed.clear();
        }
        parsed.insert(raw, read.clone());
        read
    }

    /// Since when a refusal counts against a sign-in.
    fn an_hour_ago(&self) -> i64 {
        self.ports.now_ms() - HOUR_MS
    }

    fn assessed_in(&self, ms: i64) {
        let mut tally = lock(&self.tally);
        tally.assessed += 1;
        tally.durations.push_back(ms);
        while tally.durations.len() > DURATIONS_KEPT {
            tally.durations.pop_front();
        }
    }

    /// A person's standing, stored; the change it makes is answered in the
    /// background. The level it replaces is the store's word, so of two
    /// sign-ins at two nodes one alone sees it move. That it is to be
    /// answered is stored with it.
    async fn stand(
        self: &Arc<Self>,
        username: &str,
        row: StandingRow,
        risk: Risk,
        change: Change,
    ) -> Result<(), Refusal> {
        let realm = realm::current_id();
        let change = Change {
            realm,
            subject: row.subject.clone(),
            username: username.to_string(),
            level: row.level.clone(),
            ..change
        };
        let owed = (!username.is_empty()).then(|| change.owed());
        let history = self.history();
        let stood = history.put_standing(&change.realm, &row, owed.as_ref());
        let stood = stood.await.map_err(Refusal::store)?;
        self.standings
            .hold(&change.realm, &row.subject, username, risk);
        let previous = if stood.before == "UNSCORED" {
            String::new()
        } else {
            stood.before
        };
        self.level_moved(Change { previous, ..change }, stood.earlier);
        Ok(())
    }

    /// Drops what this process holds of a realm that is gone.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn forget_realm(&self, realm: &str) {
        self.standings.forget_realm(realm);
        self.populations.forget_realm(realm);
    }
}
