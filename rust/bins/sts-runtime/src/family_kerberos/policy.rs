// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE POLICY SAYS OF A TICKET: the issuance gate over the PDP, the
//! dynamic roles nobody can be asked for here, and the delegation policy.
//!
//! The PDP's ports each read the registers in a section of their own, so
//! the PDP IS NEVER ASKED INSIDE ONE ([`Register::with`] is not
//! re-entrant): a delegation's facts are gathered in one section, and the
//! policy asked about them after it.
//!
//! WHAT IS NOT BUILT YET REFUSES. No risk is assessed in this runtime, so a
//! ticket is refused wherever a risk decision would be enforced; nor is
//! conditional access decided, so a realm that turned it on issues none.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_audit::AuditLog;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm;
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::settings::Settings;
use sts_kdc::delegation::{
    CertificateIdentity, Decision, DelegationPolicy as KdcDelegation,
    Mechanism, PartyFacts, PolicyQuestion, ServiceEntry,
};
use sts_kdc::kdc::ports::{
    KdcFuture, KdcPolicy, RoleQuestion, SignInDetail, Unusable,
};
use sts_oauth::delegation_policy::{
    refused_because, values_of, Decision as Written, DelegationPolicy, Question,
};
use sts_pdp::eligibility::{self, EligibleRoles, RoleEligibility, RoleRow};
use sts_pdp::engine::Engine;
use sts_pdp::issuance::{
    Condition, ConditionalAccess, HeldToken, IssuanceFacts, IssuanceGate, Kind,
    Known, SignIn,
};
use sts_pdp::ports::{
    Asked, Environment, Fault, Information, Journal, OwnedObject,
    PolicyDirectory, Registers, SignInFacts, StoredPolicy,
};
use sts_pdp::role_pep::RolePep;
use sts_pdp::store::PolicyStore;
use sts_registers::applications::write::declared_families_of;
use sts_registers::roles::Who;

use super::basics::setting_json;
use super::register::{Delegating, Register, Via};

type Object = serde_json::Map<String, Json>;

fn missing<T>(what: &str) -> Asked<T> {
    Err(Fault(format!(
        "{what} is not available in this runtime yet"
    )))
}

/// Everything the PDP asks outside itself, in the ambient realm.
pub struct World {
    pub(crate) devices: Arc<crate::devices::Register>,
    pub passkeys: Arc<sts_authn_api::passkey_wiring::PasskeyProfiles>,
    pub settings: Arc<Settings>,
    pub mode: Arc<Mode>,
    pub lifecycle: Arc<RealmLifecycle>,
    pub register: Arc<Register>,
    pub audit: Arc<AuditLog>,
    pub watch: Arc<crate::policy_watch::PolicyWatch>,
    pub(crate) risk: Arc<crate::risk::Risk>,
}

impl World {
    fn disabled(&self, username: &str) -> bool {
        self.register
            .with(|view| view.person(username))
            .is_some_and(|p| p.disabled)
    }
}

impl Environment for World {
    fn value(&self, _realm: &str, key: &str) -> Json {
        match sts_core::settings::row(key) {
            Some(_) => setting_json(self.settings.value_of(key)),
            None => Json::Null,
        }
    }
    fn mode(&self, _realm: &str) -> String {
        self.mode.current().to_string()
    }
    fn fails_open_on_policy_fault(&self, _realm: &str) -> bool {
        self.mode.fails_open_on_policy_fault()
    }
    fn issues_through_undeclared_protocols(&self, _realm: &str) -> bool {
        self.mode.issues_through_undeclared_protocols()
    }
}

impl PolicyDirectory for World {
    fn all(&self, _realm: &str) -> Asked<Vec<StoredPolicy>> {
        let entries = self.register.with(|v| v.entries_under("policies"));
        Ok(entries
            .into_iter()
            .map(|e| StoredPolicy {
                name: e["name"].as_str().unwrap_or("").to_string(),
                dn: e["dn"].as_str().unwrap_or("").to_string(),
                attributes: e["attributes"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
            })
            .collect())
    }
    // Every change to the directory moves it on, a policy's among them.
    fn generation(&self, _realm: &str) -> Asked<Option<String>> {
        Ok(Some(self.register.live.changes().to_string()))
    }
    fn write(&self, _: &str, _: &str, _: &Object) -> Asked<bool> {
        missing("writing a policy from the issuance gate")
    }
    fn delete(&self, _: &str, _: &str) -> Asked<bool> {
        missing("deleting a policy from the issuance gate")
    }
}

impl Registers for World {
    fn required_roles_of(
        &self,
        _realm: &str,
        application: &str,
    ) -> Asked<Vec<String>> {
        Ok(self
            .register
            .with(|v| v.apps.required_roles_of(application)))
    }
    fn requires_narrowed_roles(
        &self,
        _realm: &str,
        application: &str,
    ) -> Asked<bool> {
        Ok(self
            .register
            .with(|v| v.apps.requires_narrowed_roles(application)))
    }
    fn roles_of(&self, _realm: &str, subject: &Object) -> Asked<Vec<String>> {
        let who = Who::from_json(&Json::Object(subject.clone()));
        Ok(self.register.with(|v| v.roles.roles_of(&who)))
    }
    fn roles_in_claims(&self, _realm: &str, claims: &Json) -> Vec<String> {
        self.register.with(|v| v.roles.roles_in_claims(claims))
    }
    fn configured_roles_of(
        &self,
        _realm: &str,
        subject: &Object,
    ) -> Asked<Vec<String>> {
        let who = Who::from_json(&Json::Object(subject.clone()));
        Ok(self.register.with(|v| v.roles.configured_roles_of(&who)))
    }
}

impl Information for World {
    fn entry_of(&self, _realm: &str, subject: &str) -> Asked<Option<Object>> {
        let found = self.register.with(|v| v.attributes_of(subject));
        Ok(found.and_then(|a| a.as_object().cloned()))
    }
    fn object_of(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Asked<Option<OwnedObject>> {
        missing("an administered object's owners")
    }
    fn owner_identity_of(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        missing("an owner's identity")
    }
}

impl SignInFacts for World {
    fn held_factors(&self, _: &str, _: &str) -> Asked<Vec<String>> {
        missing("the factors a person holds")
    }
    fn device_bound_required(&self, _: &str, application: &str) -> Asked<bool> {
        Ok(self.passkeys.device_bound_required(application))
    }
}

impl Journal for World {
    fn audit(&self, _realm: &str, row: Object) {
        self.audit.audit(&Json::Object(row));
    }
    fn record(&self, realm: &str, asker: &str, decision: &str, allowed: bool) {
        self.watch.monitor.record(realm, asker, decision, allowed);
    }
}

// The gate reads a fault here as the fact being absent, so each of these
// answers the refusing way itself.
impl IssuanceFacts for World {
    fn retiring(&self, realm: &str) -> Asked<Option<String>> {
        Ok(self.lifecycle.retiring_refusal(realm).map(|(_, why)| why))
    }
    fn is_disabled(&self, _realm: &str, username: &str) -> Asked<bool> {
        Ok(self.disabled(username))
    }
    fn registration_blocks(&self, _realm: &str, name: &str) -> Asked<bool> {
        let person = self.register.with(|view| view.person(name));
        let status = person.map(|p| p.registration_status).unwrap_or_default();
        Ok(!status.is_empty() && status != "active")
    }
    fn risk(&self, _: &str, asked: &Json) -> Asked<Option<Json>> {
        Ok(self.risk.facts_for_issuance(asked))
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
    fn is_application(&self, _realm: &str, name: &str) -> Asked<bool> {
        Ok(self.register.with(|v| v.apps.get(name).is_some()))
    }
    fn kerberos_service_of(
        &self,
        _realm: &str,
        principal: &str,
        kerberos_realm: &str,
    ) -> Asked<Option<String>> {
        let holder = self.register.service_of(principal, kerberos_realm);
        Ok((holder.via == Via::Listed).then_some(holder.identifier))
    }
    fn declared_families(
        &self,
        _realm: &str,
        application: &str,
    ) -> Asked<Vec<String>> {
        let app = self.register.with(|v| v.apps.get(application));
        Ok(app
            .and_then(|a| a["fields"].as_object().cloned())
            .map(|fields| declared_families_of(&fields))
            .unwrap_or_default())
    }
    // A NAMED authentication policy (`appAuthnPolicy`, a group's
    // `stsAuthnPolicy`) is not resolved in this runtime yet, so a sign-in
    // one governs cannot be judged. Nothing named is every mechanism.
    fn allowed_mechanisms(
        &self,
        _: &str,
        application: &str,
        person: &str,
    ) -> Asked<Vec<String>> {
        if self
            .register
            .with(|v| v.names_authn_policy(application, person))
        {
            return missing("a named authentication policy");
        }
        Ok(Vec::new())
    }
    fn mechanisms_of(&self, _sign_in: SignIn<'_>) -> Vec<String> {
        Vec::new()
    }
    fn allowed_second_factors(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Asked<Vec<String>> {
        missing("an application's allowed second factors")
    }
    fn second_factors_of(&self, _sign_in: SignIn<'_>) -> Vec<String> {
        Vec::new()
    }
    fn phishing_resistance(&self, _: SignIn<'_>) -> Asked<Json> {
        missing("phishing resistance")
    }
    fn latest_event_of(&self, _: &Json) -> Asked<Option<Json>> {
        missing("a session's events")
    }
    fn hardware_token(&self, _: &str, _: &str) -> Asked<Option<HeldToken>> {
        missing("the hardware token register")
    }
    fn audit(&self, _realm: &str, row: Object) {
        self.audit.audit(&Json::Object(row));
    }
}

/// Conditional access: whether it is on is known, what it says is not.
struct Conditional(Arc<Settings>);

impl ConditionalAccess for Conditional {
    fn enabled(&self, _realm: &str) -> Asked<bool> {
        Ok(self.0.value_of("conditionalAccess.enabled").as_bool())
    }
    fn decide(
        &self,
        _: &str,
        _: &Json,
        _: &sts_pdp::answer::Answer,
        _: &Known,
    ) -> Asked<Option<Condition>> {
        missing("conditional access")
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

impl EligibleRoles for World {
    fn role(&self, _realm: &str, name: &str) -> Asked<Option<RoleRow>> {
        Ok(self.register.with(|v| v.roles.read(name)).map(role_row))
    }
    fn dynamic_roles(&self, _realm: &str) -> Asked<Vec<RoleRow>> {
        let mut rows: Vec<RoleRow> = self
            .register
            .with(|v| v.roles.all())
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
        let found = self.register.with(|v| {
            v.apps
                .get(named)
                .or_else(|| v.apps.for_client_id(named))
                .or_else(|| v.apps.for_applies_to(named))
                .or_else(|| v.apps.for_service_principal(named))
        });
        Ok(found.and_then(|a| a["identifier"].as_str().map(String::from)))
    }
    fn selection_on(&self, _: &str, application: &str) -> Asked<bool> {
        let key = "roles.dynamicSelection";
        Ok(
            self.register.with(|v| v.apps.setting_for(application, key))
                == true,
        )
    }
}

/// The policies of every realm; what is asked is asked in the ambient one.
pub struct Policies {
    world: Arc<World>,
    gate: IssuanceGate,
    eligibility: RoleEligibility,
    delegation: DelegationPolicy,
}

impl Policies {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        world: Arc<World>,
        caches: Option<&sts_cache::CacheRegistry>,
    ) -> Policies {
        let store = Arc::new(PolicyStore::new(world.clone(), caches, None));
        let engine = Arc::new(Engine::new(
            store.clone(),
            world.clone(),
            world.clone(),
            world.clone(),
        ));
        let pep = Arc::new(RolePep::new(
            engine.clone(),
            world.clone(),
            world.clone(),
        ));
        Policies {
            gate: IssuanceGate::new(
                engine.clone(),
                world.clone(),
                world.clone(),
                Some(pep),
                Some(Arc::new(Conditional(world.settings.clone()))),
            ),
            eligibility: RoleEligibility::new(
                engine,
                store,
                world.clone(),
                world.clone(),
            ),
            delegation: DelegationPolicy {
                directory: Arc::new(world.register.delegating()),
                settings: world.settings.clone(),
                mode: world.mode.clone(),
            },
            world,
        }
    }

    /// The issuance policy, for another family's tokens.
    /// A hot path, so it carries no span.
    pub fn gate(&self) -> &IssuanceGate {
        &self.gate
    }

    /// The registers the policies are asked about.
    // Hot path: a field.
    pub fn register(&self) -> Arc<Register> {
        self.world.register.clone()
    }

    /// `gate.check()`, as its callers write the question.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn issuance(
        &self,
        realm: &str,
        kind: Kind,
        asked: &Json,
    ) -> sts_pdp::answer::Answer {
        self.gate.check(realm, kind, asked)
    }

    fn delegating(&self) -> Delegating {
        self.world.register.delegating()
    }

    /// `authn.roleChoiceOwed()`: whether this session still owes a choice.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn role_choice_owed(&self, session: &Json, application: &str) -> bool {
        crate::family_issuance::role_choice_owed(
            &self.eligibility,
            session,
            application,
        )
    }

    /// `role_selection.noBrowserRefusal()`: why, where this person has to
    /// choose a dynamic role the door named cannot ask for.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn role_to_choose(
        &self,
        username: &str,
        application: &str,
        protocol: &str,
    ) -> Option<String> {
        let username = username.trim();
        if username.is_empty() {
            return None;
        }
        let why = "This application needs you to choose a role when you \
                   sign in, which cannot be done this way. Sign in at this \
                   service's sign-in screen.";
        let needed = self.eligibility.required_for(
            &realm::current_id(),
            &eligibility::Question {
                username: username.to_string(),
                application: application.to_string(),
                protocol: protocol.to_string(),
                ..eligibility::Question::default()
            },
        );
        let needed = match needed {
            Ok(needed) if needed.roles.is_empty() => return None,
            Ok(needed) => needed,
            Err(e) => {
                tracing::error!(
                    "{}role_selection: whether \"{username}\" has to choose \
                     a role could not be asked ({e}); refused.",
                    tag(codes::STS_XACML_0332)
                );
                return Some(why.to_string());
            }
        };
        tracing::info!(
            "{}role_selection: {protocol} for \"{username}\" was refused: {} \
             requires a dynamic role the person must choose at the sign-in \
             screen ({}).",
            tag(codes::STS_XACML_0332),
            if needed.application.is_empty() {
                "this realm".to_string()
            } else {
                format!("\"{}\"", needed.application)
            },
            needed.roles.join(", ")
        );
        self.world.audit.audit(&json!({
            "action": "roles.selection.refused", "outcome": "failure",
            "actor": username, "target": username,
            "errorCode": codes::STS_XACML_0332.to_string(),
            "protocol": protocol,
            "summary": format!(
                "{protocol} for {username} was refused: a required dynamic \
                 role cannot be chosen there"
            ),
            "detail": {
                "application": needed.application, "roles": needed.roles,
            },
        }));
        Some(why.to_string())
    }

    /// `decideSignIn(name, detail)` (`krb5_person_keys.ts`, #499): a
    /// person's pre-authentication is assessed as every sign-in is, and the
    /// issuance policy asked about the ticket-granting ticket with what that
    /// came to. No application is named, so only a denial about risk can
    /// refuse; and nobody can be asked for more here, so a step-up is a
    /// refusal unless the pre-authentication met it already.
    #[tracing::instrument(level = "debug", skip_all)]
    async fn decide_sign_in(
        &self,
        name: &str,
        detail: &SignInDetail,
    ) -> Option<Unusable> {
        let said = |one: &str| detail.indicators.iter().any(|i| i == one);
        let otp = said("otp");
        let amr: &[&str] = match (detail.pkinit, detail.hardware, otp) {
            (true, true, _) if said("pkinit-smartcard") => &["hwk", "sc"],
            (true, true, _) => &["hwk"],
            (true, false, _) => &["swk"],
            (false, _, true) => &["pwd", "otp"],
            (false, _, false) => &["pwd"],
        };
        let amr: Vec<String> = amr.iter().map(|m| m.to_string()).collect();
        let credential = if detail.pkinit {
            "certificate"
        } else {
            "kerberos-key"
        };
        let risk = &self.world.risk;
        let door = "Kerberos AS-REQ";
        let made = Box::pin(risk.assess_named(name, door, credential)).await?;
        let acr = if otp { "mfa" } else { "1" };
        let facts = risk.facts_about(&made, &amr, acr);
        let answer = self.gate.check(
            &realm::current_id(),
            Kind::KerberosTicket,
            &json!({
                "application": "",
                "subject": { "kind": "user", "name": name,
                             "authenticated": true },
                "claims": null, "risk": facts,
            }),
        );
        let on = answer.detail.get("risk").filter(|risk| risk.is_object());
        let action = on.and_then(|r| r["action"].as_str()).unwrap_or("permit");
        let observed = on.is_some_and(|r| r["observed"] == json!(true));
        let refused = !answer.allowed && on.is_some() && !observed;
        let steps = action == "step-up";
        let code = if steps {
            codes::STS_RISK_0017
        } else {
            codes::STS_RISK_0016
        };
        risk.decided(
            &made,
            &format!("{}{action}", if observed { "observe:" } else { "" }),
            answer.policy.as_deref().unwrap_or(""),
            refused.then_some(code),
        );
        // It names neither the level nor the signals.
        let text = if steps {
            "a stronger authentication is required: use FAST with OTP \
             pre-authentication or PKINIT"
        } else {
            "authentication failed"
        };
        refused.then(|| Unusable {
            error_code: code,
            e_text: text.to_string(),
        })
    }
}

impl KdcPolicy for Policies {
    fn may_issue(&self, question: &RoleQuestion) -> Result<(), String> {
        let subject = &question.subject;
        let mut asked = json!({
            "application": question.application,
            "subject": {
                "kind": "user", "name": subject.name, "authenticated": true,
            },
            "claims": null,
        });
        if subject.cross_realm {
            asked["subject"]["crossRealm"] = json!(true);
            asked["subject"]["sids"] = json!(subject.sids);
        }
        if let Some(actor) = &question.actor {
            asked["actor"] = json!(actor);
        }
        let answer =
            self.gate
                .check(&realm::current_id(), Kind::KerberosTicket, &asked);
        if answer.allowed {
            Ok(())
        } else {
            Err(answer.why.text())
        }
    }

    fn role_choice_refusal(
        &self,
        username: &str,
        application: Option<&str>,
    ) -> Option<String> {
        self.role_to_choose(username, application.unwrap_or(""), "Kerberos")
    }

    fn sign_in<'a>(
        &'a self,
        name: &'a [String],
        _kerberos_realm: &'a str,
        detail: &'a SignInDetail,
    ) -> KdcFuture<'a, Option<Unusable>> {
        Box::pin(
            async move { self.decide_sign_in(&name.join("/"), detail).await },
        )
    }
}

fn entry(app: &Json) -> ServiceEntry {
    let list = |name: &str| -> Vec<String> {
        let raw = &app["fields"][name];
        match raw {
            Json::Array(all) => all
                .iter()
                .filter_map(Json::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            Json::String(s) if !s.is_empty() => vec![s.clone()],
            _ => Vec::new(),
        }
    };
    ServiceEntry {
        identifier: app["identifier"].as_str().unwrap_or("").to_string(),
        trusted_for_delegation: list("krb5TrustedForDelegation")
            .into_iter()
            .next(),
        allowed_to_delegate_to: list("appAllowedToDelegateTo"),
        allowed_to_act_on_behalf_of: list("appAllowedToActOnBehalfOf"),
    }
}

/// One realm's delegation, for one request.
pub struct RealmDelegation {
    pub policies: Arc<Policies>,
    pub local: String,
}

impl RealmDelegation {
    // `decide()`'s facts and settings, over one read of the registers.
    fn facts(&self, q: &PolicyQuestion) -> (Json, Json) {
        let policy = &self.policies.delegation;
        let directory = self.policies.delegating();
        use sts_oauth::delegation_policy::DelegationDirectory as _;
        let id_of = |facts: &Json| facts["id"].as_str().unwrap_or("").into();
        let across = q.across.as_ref();
        let mut subject = policy.party_facts(&q.subject);
        let mut actor = policy.party_facts(&q.actor);
        let given = q.source.clone().unwrap_or_default();
        let mut source_id = policy.resolve_target(&given, "audience");
        if source_id.is_empty() {
            source_id = policy
                .application_for(&given)
                .and_then(|a| a["identifier"].as_str().map(String::from))
                .unwrap_or_default();
        }
        if !source_id.is_empty() && directory.is_resource_server(&source_id) {
            source_id.clear();
        }
        if source_id.is_empty() && across.is_some_and(|a| a.foreign_source) {
            source_id = given;
        }
        let source =
            (!source_id.is_empty()).then(|| policy.party_facts(&source_id));
        let unregistered = across.is_some_and(|a| a.foreign_source)
            && source.as_ref().is_some_and(|s| s["registered"] != true);
        let wanted = q.target.trim().to_string();
        let target_id = policy.resolve_target(&wanted, "audience");
        let target =
            (!target_id.is_empty()).then(|| policy.party_facts(&target_id));
        let roles = |id: &str| directory.required_roles_of(id);
        let of = |facts: &Option<Json>, name: &str| match facts {
            Some(facts) => facts[name].clone(),
            None => json!([]),
        };
        let mut asked = json!({
            "id": if target_id.is_empty() { &wanted } else { &target_id },
            "count": usize::from(!wanted.is_empty()),
            "registered": !target_id.is_empty(),
            "requiredRoles": if target_id.is_empty() {
                Vec::new()
            } else {
                roles(&target_id)
            },
            "accepts": of(&target, "accepts"),
        });
        let mut settings = json!({
            "defaultSemantics": self.setting("delegation.defaultSemantics"),
            "actorRole": self.setting("delegation.actorRole"),
        });
        let mut more = Object::new();
        if let Some(a) = across {
            if subject["registered"] != true {
                let name: String = id_of(&subject);
                let who = Who::from_json(&json!({
                    "kind": "user", "name": name, "authenticated": true,
                    "crossRealm": true, "sids": a.subject_sids,
                }));
                subject["roles"] = json!(directory.roles.roles_of(&who));
            }
            more.insert(
                "trust".into(),
                json!({
                    "partner": a.trust.partner, "type": a.trust.r#type,
                    "direction": a.trust.direction,
                    "attributes": a.trust.attributes,
                    "enabled": a.trust.enabled,
                }),
            );
            more.insert("localRealm".into(), json!(a.local_realm));
            more.insert(
                "mechanism".into(),
                json!(match (q.mechanism, q.rbcd) {
                    (Mechanism::S4U2Proxy, true) => "S4U2Proxy-rbcd",
                    (Mechanism::S4U2Proxy, false) => "S4U2Proxy-classic",
                    (Mechanism::S4U2Self, _) => "S4U2Self",
                    (Mechanism::Forwarded, _) => "forwarded",
                }),
            );
            subject["realm"] = json!(a.subject_realm);
            actor["realm"] = json!(a.actor_realm);
            asked["realm"] = json!(a.target_realm);
            asked["foreignTgtDelegation"] = match &target {
                Some(target) => target["foreignTgtDelegation"].clone(),
                None => json!(""),
            };
            settings["crossRealmClassicDelegation"] =
                json!(self.setting("krb5.crossRealmClassicDelegation") == true);
        }
        let mut facts = json!({
            "subject": subject, "actor": actor,
            "source": {
                "id": source_id,
                "requiredRoles": if source_id.is_empty() || unregistered {
                    Vec::new()
                } else {
                    roles(&source_id)
                },
                "delegatesTo": of(&source, "delegatesTo"),
            },
            "target": asked, "requestedSemantics": q.requested(),
            "mayActPresent": false, "mayActNamesActor": false,
            "protectedGroups": policy.protected_group_keys(),
        });
        if let Some(facts) = facts.as_object_mut() {
            facts.extend(more);
        }
        (facts, settings)
    }

    fn setting(&self, key: &str) -> Json {
        setting_json(self.policies.world.settings.value_of(key))
    }
}

fn text(value: &Json) -> &str {
    value.as_str().unwrap_or("")
}

/// `refusedBecause()`, with the two sentences only a trust can bring.
fn why_refused(said: &Written, facts: &Json, q: &PolicyQuestion) -> String {
    let actor = text(&facts["actor"]["id"]);
    match said.refusal.as_str() {
        "self-realm" => {
            let realm = match text(&facts["subject"]["realm"]) {
                "" => "the user's realm",
                realm => realm,
            };
            format!(
                "\"{actor}\" does not list {realm} in krb5S4uSelfRealm, the \
                 realms whose users it may obtain S4U2Self tickets for \
                 (empty: its own realm only)."
            )
        }
        "tgt-delegation" => {
            let partner = match text(&facts["trust"]["partner"]) {
                "" => "the other realm",
                partner => partner,
            };
            let target = match text(&facts["target"]["id"]) {
                "" => "the unnamed target".to_string(),
                target => format!("\"{target}\""),
            };
            format!(
                "A TGT is not delegated across the trust with {partner}: \
                 [MS-KILE] 3.3.5.7.5 needs the trust to be within the forest \
                 or to enable TGT delegation, and neither to forbid it nor \
                 be quarantined, and {target} must not refuse it \
                 (krb5ForeignTgtDelegation)."
            )
        }
        _ => refused_because(
            said,
            facts,
            &Question {
                protocol: "Kerberos".to_string(),
                requested: q.requested().to_string(),
                target_kind: "audience".to_string(),
                ..Question::default()
            },
        ),
    }
}

/// `allowedBecause()`, for Kerberos.
fn why_allowed(said: &Written, facts: &Json, q: &PolicyQuestion) -> String {
    let actor = text(&facts["actor"]["id"]);
    if said.semantics == "self" {
        return format!(
            "nothing was needed: \"{actor}\" acts for nobody but itself."
        );
    }
    let own = q.mechanism == Mechanism::S4U2Self;
    let mechanism = match (own, q.rbcd) {
        (true, _) => {
            "S4U2Self, protocol transition: the service named the user in \
             PA-FOR-USER and holds no credential of theirs"
        }
        (false, true) => "S4U2Proxy, resource-based constrained delegation",
        (false, false) => "S4U2Proxy, classic constrained delegation",
    };
    let evidence = match text(&facts["source"]["id"]) {
        "" => String::new(),
        id => format!("; the evidence ticket was issued to \"{id}\""),
    };
    format!(
        "the issuance policy allowed {} by \"{actor}\" for \"{}\" to \
         \"{}\", the service the {} ({mechanism}{evidence}).",
        said.semantics,
        text(&facts["subject"]["id"]),
        said.audience,
        if own {
            "ticket is for"
        } else {
            "requested SPN names"
        },
    )
}

impl KdcDelegation for RealmDelegation {
    fn service(&self, principal: &str) -> Result<Option<ServiceEntry>, String> {
        let register = &self.policies.world.register;
        let holder = register.service_of(principal, &self.local);
        Ok(match (holder.via, holder.application) {
            (Via::Nobody, _) | (_, None) => None,
            (_, Some(app)) => Some(entry(&app)),
        })
    }

    fn application(&self, identifier: &str) -> Option<ServiceEntry> {
        let register = &self.policies.world.register;
        register
            .with(|v| v.apps.get(identifier))
            .map(|app| entry(&app))
    }

    fn party_facts(&self, name: &str) -> PartyFacts {
        let facts = self
            .policies
            .world
            .register
            .with(|_| self.policies.delegation.party_facts(name));
        PartyFacts {
            delegates_to: values_of(facts.get("delegatesTo")),
            accepts: values_of(facts.get("accepts")),
        }
    }

    fn subject_protected(&self, name: &str) -> bool {
        let (facts, guarded) = self.policies.world.register.with(|_| {
            let policy = &self.policies.delegation;
            (policy.party_facts(name), policy.protected_group_keys())
        });
        facts["notDelegated"] == true
            || values_of(facts.get("groups"))
                .iter()
                .any(|one| guarded.contains(one))
    }

    fn decide(&self, q: &PolicyQuestion) -> Decision {
        let world = &self.policies.world;
        let (facts, settings) = world.register.with(|_| self.facts(q));
        let answer = self.policies.gate.check_exchange(
            &realm::current_id(),
            &json!({
                "facts": facts, "mode": world.mode.current(),
                "protocol": "Kerberos", "settings": settings,
            }),
        );
        let allowed = answer["verdict"] == "allow";
        let semantics =
            text(&answer[if allowed { "semantics" } else { "chosen" }]);
        let known = ["self", "delegation", "impersonation"];
        let mut said = Written {
            allowed,
            semantics: if known.contains(&semantics) {
                semantics.to_string()
            } else {
                String::new()
            },
            ..Written::default()
        };
        if allowed {
            said.audience = text(&answer["audience"]).to_string();
            return Decision {
                allowed,
                refusal: String::new(),
                why: String::new(),
                authorized_by: why_allowed(&said, &facts, q),
            };
        }
        said.refusal = match text(&answer["refusal"]) {
            "" => "policy".to_string(),
            refusal => refusal.to_string(),
        };
        let why = why_refused(&said, &facts, q);
        tracing::info!(
            "delegation_policy: {} Kerberos {} by \"{}\" for \"{}\": {why}",
            if answer["enforced"] == false {
                "would have refused (development records it)"
            } else {
                "REFUSED"
            },
            if said.semantics.is_empty() {
                "act"
            } else {
                &said.semantics
            },
            text(&facts["actor"]["id"]),
            text(&facts["subject"]["id"]),
        );
        Decision {
            allowed,
            refusal: said.refusal,
            why,
            authorized_by: String::new(),
        }
    }

    // The gate a presented certificate goes through is not in this runtime
    // yet, so none names anybody.
    fn certificate(&self, _der: &[u8]) -> Option<CertificateIdentity> {
        tracing::warn!(
            "krb5: a PA-S4U-X509-USER certificate was not judged: this \
             runtime has no certificate gate yet, so the request is refused."
        );
        None
    }
}
