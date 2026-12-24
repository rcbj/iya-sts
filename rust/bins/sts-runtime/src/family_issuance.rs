// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE ISSUANCE GATE AS A BROWSER PROTOCOL ASKS IT
//! (`common/issuance_gate.js`): may this application have an assertion or a
//! token for this person, over the families' own registers and policies.
//! SAML 2.0, SAML 1.1, WS-Trust and WS-Federation ask through it.
//!
//! WHAT IS NOT BUILT YET REFUSES, where something would have been decided on
//! it. No risk is assessed, so where its engines are enforced a person is
//! refused unless the session carries an assessment a Node service made.
//!
//! [`SignInGateSlot`] is the same gate as the central sign-in asks it, where
//! a session starts.

use std::sync::{Arc, OnceLock, Weak};

use serde_json::{json, Map, Value as Json};
use sts_authn::mechanisms;
use sts_authn::ports::{RoleOffer, RoleQuestion};
use sts_authn_api::ports::SignInGate;
use sts_authn_api::wiring::DirectoryPorts;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_credentials::phishing::PhishingResistance;
use sts_directory::{AccountLock, EntryExt};
use sts_pdp::answer::Answer;
use sts_pdp::eligibility::{self, EligibleRoles, RoleEligibility, RoleRow};
use sts_pdp::issuance::{HeldToken, IssuanceFacts, IssuanceGate, Kind, SignIn};
use sts_pdp::ports::{Asked, Fault, SignInFacts};
use sts_pdp::role_pep::RolePep;
use sts_pdp::say::Sentence;
use sts_registers::applications::write::declared_families_of;

use crate::admin_api::{LiveDir, Registers};
use crate::family::{FamilyDeps, Shared};
use crate::family_gate::Engines;
use crate::family_policy::SignInPolicies;

type Object = Map<String, Json>;

fn missing<T>(what: &str) -> Asked<T> {
    Err(Fault(format!(
        "{what} is not available in this runtime yet"
    )))
}

fn text(v: &Json) -> &str {
    v.as_str().unwrap_or("")
}

fn list(v: &Json) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| one.as_str().map(str::to_string))
        .collect()
}

// `satisfiedBy(session)`: the union over a session's events, or one event's.
fn satisfied(
    sign_in: SignIn<'_>,
    of: impl Fn(&Json) -> Vec<&'static str>,
) -> Vec<String> {
    let of = |event| of(event).into_iter().map(str::to_string);
    let session = match sign_in {
        SignIn::Event(event) => return of(event).collect(),
        SignIn::Session(session) => session,
    };
    let mut out: Vec<String> = Vec::new();
    for event in session["events"].as_array().into_iter().flatten() {
        for id in of(event) {
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out
}

/// What the gate asks beside the policies, in the ambient realm.
struct Facts {
    devices: Arc<crate::devices::Register>,
    engines: Arc<Engines>,
    apps: Arc<sts_registers::applications::ApplicationRegistry>,
    roles: Arc<sts_registers::roles::Roles>,
    dir: Arc<LiveDir>,
    lifecycle: Arc<RealmLifecycle>,
    people: DirectoryPorts,
    policies: SignInPolicies,
    passkeys: Arc<sts_authn_api::passkey_wiring::PasskeyProfiles>,
    audit: Arc<sts_audit::AuditLog>,
    settings: Arc<Settings>,
    mode: Arc<Mode>,
}

impl Facts {
    fn fields(&self, application: &str) -> Option<Object> {
        self.apps.get(application)?["fields"].as_object().cloned()
    }

    // `mechanismsFor(fields, person)`'s list under `member`.
    fn allowed(
        &self,
        application: &str,
        person: &str,
        member: &str,
    ) -> Vec<String> {
        let fields = self.fields(application);
        if fields.is_none() && person.is_empty() {
            return Vec::new();
        }
        let found = self.policies.mechanisms_for(fields.as_ref(), person);
        let mut out: Vec<String> = Vec::new();
        for id in list(&found[member]) {
            let id = id.trim().to_string();
            if !id.is_empty() && !out.contains(&id) {
                out.push(id);
            }
        }
        out
    }
}

impl Facts {
    // `RiskEngine.enforced()`, where sign-ins are assessed at all.
    fn enforces_risk(&self) -> bool {
        let on = |key| self.settings.value_of(key).as_bool();
        on("risk.assessSignIns")
            && (!self.mode.observes_risk_only()
                || on("risk.enforceInDevelopment"))
    }

    // `RiskEngine.factsOf()` of the assessment a session carries.
    fn risk_of_session(&self, session: &Json) -> Option<Json> {
        let risk = &session["risk"];
        let on = |key| self.settings.value_of(key).as_bool();
        if text(&risk["level"]).is_empty() || !on("risk.assessSignIns") {
            return None;
        }
        let amr = list(&session["amr"]);
        let by_email =
            session["events"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|event| {
                    text(&event["context"]["credential"]["kind"])
                        .starts_with("email-")
                });
        let satisfied = if amr.iter().any(|a| a == "hwk") {
            json!(["security-key", "second-factor"])
        } else if text(&session["acr"]) == "mfa" && !by_email {
            json!(["second-factor"])
        } else {
            json!([])
        };
        Some(json!({
            "level": risk["level"],
            "score": risk["score"].as_f64(),
            "signals": list(&risk["signals"]),
            "satisfied": satisfied,
            "enforced": self.enforces_risk(),
            "assessmentId": text(&risk["assessmentId"]),
            "tlsOnly": risk["tlsOnly"] == json!(true),
            "country": text(&risk["country"]),
        }))
    }
}

// The gate reads a fault here as the fact being absent, so each of these
// answers the refusing way itself.
impl IssuanceFacts for Facts {
    fn retiring(&self, realm: &str) -> Asked<Option<String>> {
        Ok(self.lifecycle.retiring_refusal(realm).map(|(_, why)| why))
    }
    fn is_disabled(&self, _: &str, username: &str) -> Asked<bool> {
        Ok(self.people.disabled_state(username) != AccountLock::Enabled)
    }
    fn registration_blocks(&self, realm: &str, name: &str) -> Asked<bool> {
        let status = self.dir.with(|t| {
            let r = LiveDir::realm_index(t, realm)?;
            t.locate(r, name)?
                .first("stsregistrationstatus")
                .map(str::to_string)
        });
        Ok(status.is_some_and(|s| !s.is_empty() && s != "active"))
    }
    fn risk(&self, _: &str, asked: &Json) -> Asked<Option<Json>> {
        Ok(self.risk_of_session(&asked["session"]))
    }
    fn current_device(&self, realm: &str, fact: &Json) -> Asked<Option<Json>> {
        Ok(self.devices.in_realm(realm, |all| all.current(fact)))
    }
    fn admin_device_in_force(&self, realm: &str) -> bool {
        self.devices.in_realm(realm, |all| all.admin_in_force())
    }
    fn admin_device_enforced(&self, realm: &str) -> bool {
        self.devices.in_realm(realm, |all| all.admin_enforced())
    }
    fn note_admin_allowed(
        &self,
        realm: &str,
        asked: &Json,
        device: Option<&Json>,
    ) {
        self.devices
            .in_realm(realm, |all| all.note_admin_allowed(asked, device));
    }
    fn is_application(&self, _: &str, name: &str) -> Asked<bool> {
        Ok(self.apps.get(name).is_some())
    }
    fn kerberos_service_of(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Asked<Option<String>> {
        Ok(None)
    }
    fn declared_families(
        &self,
        _: &str,
        application: &str,
    ) -> Asked<Vec<String>> {
        Ok(self
            .fields(application)
            .map(|f| declared_families_of(&f))
            .unwrap_or_default())
    }
    fn allowed_mechanisms(
        &self,
        _: &str,
        application: &str,
        person: &str,
    ) -> Asked<Vec<String>> {
        Ok(self.allowed(application, person, "mechanisms"))
    }
    fn mechanisms_of(&self, sign_in: SignIn<'_>) -> Vec<String> {
        satisfied(sign_in, mechanisms::of_event)
    }
    fn allowed_second_factors(
        &self,
        _: &str,
        application: &str,
        person: &str,
    ) -> Asked<Vec<String>> {
        Ok(self.allowed(application, person, "secondFactors"))
    }
    fn second_factors_of(&self, sign_in: SignIn<'_>) -> Vec<String> {
        satisfied(sign_in, |event| {
            mechanisms::second_factor_of_event(event)
                .into_iter()
                .collect()
        })
    }
    fn phishing_resistance(&self, sign_in: SignIn<'_>) -> Asked<Json> {
        let earned = match sign_in {
            SignIn::Event(event) => PhishingResistance::of_event(event),
            SignIn::Session(session) => PhishingResistance::of_session(session),
        };
        Ok(json!(PhishingResistance::fact_of(&earned)))
    }
    fn latest_event_of(&self, session: &Json) -> Asked<Option<Json>> {
        Ok(PhishingResistance::latest_event_of(session).cloned())
    }
    fn hardware_token(&self, _: &str, _: &str) -> Asked<Option<HeldToken>> {
        missing("the hardware token register")
    }
    fn audit(&self, _: &str, row: Object) {
        self.audit.audit(&Json::Object(row));
    }
}

impl SignInFacts for Facts {
    fn held_factors(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        missing("the factors a person holds")
    }
    fn device_bound_required(&self, _: &str, application: &str) -> Asked<bool> {
        Ok(self.passkeys.device_bound_required(application))
    }
}

fn role_row(row: sts_registers::roles::RoleRow) -> RoleRow {
    RoleRow {
        is_dynamic: row.is_dynamic(),
        is_required: row.selection == "required",
        name: row.name,
        local_name: row.local_name,
        display_name: row.display_name,
        description: row.description,
        application: row.application,
        eligibility_policy: row.eligibility_policy,
        exclusive_group: row.exclusive_group,
    }
}

impl EligibleRoles for Facts {
    fn role(&self, _: &str, name: &str) -> Asked<Option<RoleRow>> {
        Ok(self.roles.read(name).map(role_row))
    }
    fn dynamic_roles(&self, _: &str) -> Asked<Vec<RoleRow>> {
        let mut rows: Vec<RoleRow> = self
            .roles
            .all()
            .into_iter()
            .map(role_row)
            .filter(|row| row.is_dynamic)
            .collect();
        rows.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(rows)
    }
    fn refer(&self, _: &str, _: &str, _: &str) -> Asked<Result<(), String>> {
        missing("naming a role's policy")
    }
    fn application_of(&self, _: &str, named: &str) -> Asked<Option<String>> {
        let found = self
            .apps
            .get(named)
            .or_else(|| self.apps.for_client_id(named))
            .or_else(|| self.apps.for_applies_to(named))
            .or_else(|| self.apps.for_service_principal(named));
        Ok(found.and_then(|a| a["identifier"].as_str().map(String::from)))
    }
    fn selection_on(&self, _: &str, application: &str) -> Asked<bool> {
        Ok(
            self.apps.setting_for(application, "roles.dynamicSelection")
                == true,
        )
    }
}

/// The issuance gate and the role choice, in the ambient realm.
pub struct Issuance {
    facts: Arc<Facts>,
    gate: IssuanceGate,
    eligibility: RoleEligibility,
}

/// What nobody could decide: a role is required, and none can be chosen.
const NOBODY_KNOWS: RoleOffer = RoleOffer {
    offered: Vec::new(),
    required: true,
};

fn question_of(asked: &RoleQuestion<'_>) -> eligibility::Question {
    eligibility::Question {
        username: asked.username.to_string(),
        application: asked.application.to_string(),
        acr: asked.acr.to_string(),
        amr: asked.amr.to_vec(),
        ..eligibility::Question::default()
    }
}

impl Issuance {
    /// `roleBoxOffered()`: the choice is on for the application, and the
    /// realm has a dynamic role. A register that cannot be read draws none.
    fn offers_roles(&self, application: &str) -> bool {
        let realm = realm::current_id();
        !application.is_empty()
            && self.eligibility.selection_on(&realm, application)
            && self
                .facts
                .dynamic_roles(&realm)
                .is_ok_and(|roles| !roles.is_empty())
    }

    /// `roleOfferFor()`, and for a sign-in to no application the roles the
    /// realm requires of everybody.
    fn role_offer(&self, asked: &RoleQuestion<'_>) -> Asked<RoleOffer> {
        let realm = realm::current_id();
        let question = question_of(asked);
        if asked.application.is_empty() {
            let needed = self.eligibility.required_for(&realm, &question)?;
            return Ok(RoleOffer {
                offered: Vec::new(),
                required: !needed.roles.is_empty(),
            });
        }
        if !self.eligibility.selection_on(&realm, asked.application) {
            return Ok(RoleOffer::default());
        }
        let offered = self.eligibility.offer(&realm, &question)?;
        let row = |role: &RoleRow| {
            let local = if role.local_name.is_empty() {
                &role.name
            } else {
                &role.local_name
            };
            json!({ "name": role.name, "localName": local,
                    "displayName": role.display_name,
                    "description": role.description,
                    "selection":
                        if role.is_required { "required" } else { "optional" },
                    "exclusiveGroup": role.exclusive_group })
        };
        Ok(RoleOffer {
            required: offered.iter().any(|role| role.is_required),
            offered: offered.iter().map(row).collect(),
        })
    }

    fn role_eligible(&self, role: &str, asked: &RoleQuestion<'_>) -> bool {
        let question = eligibility::Question {
            role: role.to_string(),
            stage: eligibility::Stage::Issue,
            ..question_of(asked)
        };
        let realm = realm::current_id();
        self.eligibility.decide(&realm, &question).is_eligible
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        deps: &FamilyDeps,
        registers: &Registers,
        engines: Arc<Engines>,
    ) -> Issuance {
        let facts = Arc::new(Facts {
            devices: deps.devices.clone(),
            apps: registers.apps.clone(),
            roles: registers.roles.clone(),
            dir: registers.dir.clone(),
            lifecycle: deps.lifecycle.clone(),
            people: DirectoryPorts {
                directory: deps.live.clone(),
                index: sts_directory::LiveIndex::new(deps.live.clone()),
                persistence: deps.persistence.clone(),
                registry: deps.registry.clone(),
                settings: deps.settings.clone(),
                mode: deps.mode.clone(),
            },
            policies: SignInPolicies::new(
                registers.dir.clone(),
                deps.settings.clone(),
                deps.mode.clone(),
            ),
            passkeys: deps.passkeys.clone(),
            audit: deps.audit.clone(),
            settings: deps.settings.clone(),
            mode: deps.mode.clone(),
            engines: engines.clone(),
        });
        let pep = Arc::new(RolePep::new(
            engines.engine.clone(),
            facts.clone(),
            engines.journal.clone(),
        ));
        Issuance {
            gate: IssuanceGate::new(
                engines.engine.clone(),
                facts.engines.environment.clone(),
                facts.clone(),
                Some(pep),
                Some(deps.conditional.clone()),
            ),
            eligibility: RoleEligibility::new(
                engines.engine.clone(),
                engines.store.clone(),
                facts.clone(),
                engines.journal.clone(),
            ),
            facts,
        }
    }

    // A person whose risk has to be decided on and was never assessed.
    fn refused_on_risk(&self, asked: &Json) -> Option<Answer> {
        let subject = &asked["subject"];
        if text(&subject["kind"]) != "user"
            || subject["authenticated"] == json!(false)
            || !self.facts.enforces_risk()
            || self.facts.risk_of_session(&asked["session"]).is_some()
        {
            return None;
        }
        tracing::warn!(
            "{}issuance: {} was refused for \"{}\": risk.assessSignIns is on \
             and its engines are enforced here, the session carries no \
             assessment, and this runtime has no risk engine to ask yet.",
            tag(codes::STS_RISK_0016),
            text(&subject["name"]),
            text(&asked["application"]),
        );
        Some(Answer::refused(
            "Deny",
            "The sign-in could not be assessed.",
            Some(codes::STS_RISK_0016),
        ))
    }

    /// `gate.check(asked)`, `asked` as Node's callers write it but for its
    /// `kind`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check(&self, kind: Kind, asked: &Json) -> Answer {
        if let Some(refused) = self.refused_on_risk(asked) {
            return refused;
        }
        self.gate.check(&realm::current_id(), kind, asked)
    }

    /// What would be decided of a token that is out already, with nothing
    /// audited or counted. The risk of its sign-in was judged then.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn preview(&self, kind: Kind, asked: &Json) -> Answer {
        self.gate.check(&realm::current_id(), kind, asked)
    }

    /// `roleEligibility.decide()` of a role a token carries.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn eligible(
        &self,
        asked: &eligibility::Question,
    ) -> eligibility::Eligibility {
        self.eligibility.decide(&realm::current_id(), asked)
    }

    /// `gate.checkExchange(asked)`: the realm's own policy, asked whether
    /// one party may act for another.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check_exchange(&self, asked: &Json) -> Json {
        self.gate.check_exchange(&realm::current_id(), asked)
    }

    /// `gate.checkScopes(asked)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn check_scopes(&self, asked: &Json) -> Json {
        self.gate.check_scopes(&realm::current_id(), asked)
    }

    /// `authn.roleChoiceOwed(session, application)`, of this realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn role_choice_owed(&self, session: &Json, application: &str) -> bool {
        role_choice_owed(&self.eligibility, session, application)
    }
}

// A question that names nothing the gate knows, refused.
fn unknown_kind(asked: &Json) -> Answer {
    tracing::error!(
        "{}issuance: \"{}\" is nothing the issuance gate knows, so it is \
         refused for \"{}\".",
        tag(codes::STS_XACML_0183),
        text(&asked["kind"]),
        text(&asked["application"]),
    );
    Answer::refused(
        "Indeterminate",
        Sentence::say("refusals.policy.noIssuanceDecision"),
        Some(codes::STS_XACML_0183),
    )
}

/// `authn.roleChoiceOwed(session, application)`: whether the person has
/// still to choose a dynamic role this application requires. One that
/// cannot be decided is not owed: the issuance reads the roles the
/// session holds, and it holds none for it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn role_choice_owed(
    eligibility: &RoleEligibility,
    session: &Json,
    application: &str,
) -> bool {
    let user = &session["user"];
    let username = user["username"].as_str().or(user.as_str());
    let username = username.unwrap_or("");
    if username.is_empty()
        || application.is_empty()
        || session["authenticated"] == json!(false)
    {
        return false;
    }
    let realm = realm::current_id();
    let needed = eligibility.required_for(
        &realm,
        &eligibility::Question {
            username: username.to_string(),
            application: application.to_string(),
            acr: text(&session["acr"]).to_string(),
            amr: list(&session["amr"]),
            ..eligibility::Question::default()
        },
    );
    let needed = match needed {
        Ok(needed) if needed.roles.is_empty() => return false,
        Ok(needed) => needed,
        Err(e) => {
            tracing::error!(
                "{}authn: whether a role choice is owed for \
                 \"{application}\" could not be decided: {e}",
                tag(codes::STS_XACML_0318)
            );
            return false;
        }
    };
    let chosen = session["selectedRoles"].as_array();
    let held = chosen.into_iter().flatten().any(|row| {
        !text(&row["role"]).is_empty()
            && eligibility.application_of(&realm, text(&row["application"]))
                == needed.application
    });
    if !held {
        tracing::info!(
            "{}authn: the session of \"{username}\" chose no dynamic \
             role for \"{application}\", which requires one; the person \
             signs in again to choose.",
            tag(codes::STS_XACML_0333)
        );
    }
    !held
}

/// `authn/role_selection.ts`'s `selectedFor()`: the dynamic roles a session
/// chose for an application, each asked of its policy again at every
/// issuance. One no longer permitted is dropped from the token and audited;
/// one the person did not choose is never added.
///
/// The directory's copy is not brought up to date here: whoever asks for the
/// roles is reading it, and has done so.
pub(crate) struct RoleSelection(Weak<Shared>);

impl RoleSelection {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn over(shared: &Arc<Shared>) -> RoleSelection {
        RoleSelection(Arc::downgrade(shared))
    }
}

impl sts_registers::roles::SelectedRoles for RoleSelection {
    #[tracing::instrument(level = "debug", skip(self))]
    fn selected_for(
        &self,
        username: &str,
        session_id: &str,
        applications: &[String],
    ) -> Vec<String> {
        let Some(shared) = self.0.upgrade() else {
            return Vec::new();
        };
        // A SESSION THAT ENDED, EXPIRED, OR IS SOMEBODY ELSE'S HAS NO
        // CHOICE.
        let Some(session) =
            shared.deps.oauth.sessions.session_by_id(session_id)
        else {
            return Vec::new();
        };
        let expires = session["expires"].as_f64().unwrap_or(0.0);
        let now = chrono::Utc::now().timestamp_millis() as f64;
        let user = &session["user"];
        let holder = user["username"].as_str().or(user.as_str()).unwrap_or("");
        if (expires != 0.0 && expires <= now)
            || holder.to_lowercase() != username.to_lowercase()
        {
            return Vec::new();
        }
        // ONLY WHERE THE CHOICE IS ON for the application: turned off, a
        // choice stored while it was on is not carried.
        let realm = realm::current_id();
        let eligibility = &shared.issuance.eligibility;
        let wanted: Vec<String> = applications
            .iter()
            .map(|one| eligibility.application_of(&realm, one))
            .filter(|one| {
                !one.is_empty() && eligibility.selection_on(&realm, one)
            })
            .collect();
        let amr = list(&session["amr"]);
        let mut out = Vec::new();
        for row in session["selectedRoles"].as_array().into_iter().flatten() {
            let named = text(&row["application"]);
            let application = eligibility.application_of(&realm, named);
            let role = text(&row["role"]);
            if role.is_empty() || !wanted.contains(&application) {
                continue;
            }
            let answer = eligibility.decide(
                &realm,
                &eligibility::Question {
                    role: role.to_string(),
                    username: holder.to_string(),
                    application: application.clone(),
                    acr: text(&session["acr"]).to_string(),
                    amr: amr.clone(),
                    stage: eligibility::Stage::Issue,
                    ..eligibility::Question::default()
                },
            );
            if answer.is_eligible {
                out.push(role.to_string());
                continue;
            }
            shared.issuance.facts.audit.audit(&json!({
                "action": "roles.selection.dropped",
                "actor": holder,
                "target": role,
                "protocol": "XACML",
                "errorCode": answer.code.map(|c| c.to_string()),
                "detail": format!(
                    "the dynamic role \"{role}\", chosen for \
                     \"{application}\", was left off a token: the person is \
                     no longer eligible"
                ),
            }));
        }
        out
    }
}

/// WHETHER A SESSION MAY START (`gate.check()` with `ISSUANCE.SESSION`):
/// the issuance policy as the sign-in screen and the session core ask it,
/// over the families' registers. The sign-in is built before the families
/// are, so this is filled by [`Shared::new`].
///
/// AN EMPTY SLOT REFUSES: a session nobody was asked about is one an
/// application may have narrowed.
///
/// RISK IS NOT ASKED ABOUT HERE: no engine assesses a sign-in in this
/// runtime. The gate at the issue refuses where one would be enforced.
#[derive(Default)]
pub struct SignInGateSlot(OnceLock<Weak<Shared>>);

impl SignInGateSlot {
    /// The first one given stands.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn set(&self, shared: &Arc<Shared>) {
        if self.0.set(Arc::downgrade(shared)).is_err() {
            tracing::debug!("issuance: the sign-in's gate was already set.");
        }
    }

    // The families with their copy of the directory brought up to date, so
    // that a role taken away a moment ago is not one still held.
    fn asked(&self) -> Option<Arc<Shared>> {
        let shared = self.0.get().and_then(Weak::upgrade)?;
        shared.door.refresh();
        Some(shared)
    }
}

/// An answer under the names the session core reads.
fn answered(answer: &Answer) -> Json {
    let mut out = answer.detail.clone();
    out.insert("allowed".to_string(), json!(answer.allowed));
    out.insert("decision".to_string(), json!(answer.decision));
    out.insert("why".to_string(), json!(answer.why.text()));
    if let Some(sentence) = answer.why.sentence() {
        out.insert("message".to_string(), sentence.to_json());
    }
    out.insert("policy".to_string(), json!(answer.policy));
    Json::Object(out)
}

impl sts_authn::ports::Gate for SignInGateSlot {
    #[tracing::instrument(level = "debug", skip_all)]
    fn check(&self, ask: &Json) -> Json {
        let Some(shared) = self.asked() else {
            tracing::error!(
                "{}issuance: a session was asked about and nothing here can \
                 answer; it is refused.",
                tag(codes::STS_XACML_0052)
            );
            return answered(&Answer::refused(
                "Indeterminate",
                Sentence::say("refusals.policy.noIssuanceDecision"),
                Some(codes::STS_XACML_0052),
            ));
        };
        let gate = &shared.issuance.gate;
        answered(&match Kind::named(text(&ask["kind"])) {
            Some(kind) => gate.check(&realm::current_id(), kind, ask),
            None => unknown_kind(ask),
        })
    }

    // With nobody to ask, no sign-in goes on as if nothing were required.
    #[tracing::instrument(level = "debug", skip_all)]
    fn role_offer(&self, asked: &RoleQuestion<'_>) -> RoleOffer {
        let Some(shared) = self.asked() else {
            return NOBODY_KNOWS;
        };
        shared.issuance.role_offer(asked).unwrap_or_else(|fault| {
            tracing::error!(
                "{}authn: which dynamic roles \"{}\" may choose could not be \
                 decided, and no session starts: {fault}",
                tag(codes::STS_XACML_0318),
                asked.username
            );
            NOBODY_KNOWS
        })
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn role_application(&self, named: &str) -> String {
        self.asked().map_or_else(
            || named.to_string(),
            |shared| {
                let eligibility = &shared.issuance.eligibility;
                eligibility.application_of(&realm::current_id(), named)
            },
        )
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn device_requirement(&self) -> Vec<String> {
        // With nobody to ask, the session is refused by `check` instead.
        let Some(shared) = self.asked() else {
            return vec!["compliant".to_string()];
        };
        let gate = &shared.issuance.gate;
        gate.device_requirement(&realm::current_id())
            .into_iter()
            .map(str::to_string)
            .collect()
    }
}

impl SignInGate for SignInGateSlot {
    #[tracing::instrument(level = "debug", skip_all)]
    fn check_passkey(&self, question: &Json) -> Json {
        let Some(shared) = self.asked() else {
            tracing::error!(
                "{}issuance: a passkey was asked about and nothing here can \
                 answer; it is refused.",
                tag(codes::STS_XACML_0052)
            );
            return json!({ "verdict": "refuse", "reason": "",
                           "code": codes::STS_XACML_0052.as_str() });
        };
        let gate = &shared.issuance.gate;
        gate.check_passkey(&realm::current_id(), question)
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn role_box_offered(&self, application: &str) -> bool {
        self.asked()
            .is_some_and(|shared| shared.issuance.offers_roles(application))
    }

    #[tracing::instrument(level = "debug", skip_all)]
    fn role_eligible(&self, role: &str, asked: &RoleQuestion<'_>) -> bool {
        self.asked()
            .is_some_and(|shared| shared.issuance.role_eligible(role, asked))
    }

    // The GROUPS a person is in, and not `read` and `write`: those are true
    // of everybody while the console is open.
    #[tracing::instrument(level = "debug", skip(self))]
    fn console_roles_of(&self, username: &str) -> (bool, bool) {
        let Some(shared) = self.asked() else {
            return (true, true);
        };
        let roster = shared.registers.roster.rbac(&realm::current_id());
        let held = roster.roles_of(username);
        let holds = |role: &str| {
            let groups = held["groups"].as_array();
            groups.is_some_and(|all| all.iter().any(|g| g["role"] == role))
        };
        let write = holds("write");
        (write || holds("read"), write)
    }

    fn bootstrap_name(&self) -> String {
        let shared = self.0.get().and_then(Weak::upgrade);
        shared.map_or_else(String::new, |shared| {
            shared.registers.roster.bootstrap_name()
        })
    }
}

#[cfg(test)]
#[path = "family_issuance_tests.rs"]
mod doors;
