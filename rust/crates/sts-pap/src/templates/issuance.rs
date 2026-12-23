// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `role-issuance`: the policy asked before anything is issued. Most of its
//! rules are there or not by one answer and are the exported ones; the risk
//! rules, the authentication ones and the device exemption are made of what
//! was answered.

use serde_json::{json, Value as Json};
use sts_pdp::vocabulary::{authn, issuance, risk};
use sts_xacml::model::{attribute, rule_alg};

use super::build::{
    absent, and, bag, counted, holds, not, obligation, or, policy, rule,
    shares, strings, ENVIRONMENT, RESOURCE, SUBJECT,
};
use super::{exported, Given, RULES};

fn level(wanted: &str) -> Json {
    holds(ENVIRONMENT, risk::LEVEL, wanted)
}

fn satisfied(factor: &str) -> Json {
    holds(ENVIRONMENT, risk::SATISFIED, factor)
}

fn held(factor: &str) -> Json {
    holds(ENVIRONMENT, risk::HELD, factor)
}

fn tls_only() -> Json {
    holds(ENVIRONMENT, risk::TLS_ONLY, "true")
}

// One of these applications is asked about, or `None` for no list.
fn application_in(names: &[String]) -> Option<Json> {
    (!names.is_empty())
        .then(|| shares(strings(RESOURCE, attribute::RESOURCE_ID), bag(names)))
}

fn signal_in(names: &[String]) -> Option<Json> {
    (!names.is_empty())
        .then(|| shares(strings(ENVIRONMENT, risk::SIGNAL), bag(names)))
}

/// The risk rules' answers and the conditions made of them.
struct Risk {
    base: String,
    key_signals: Vec<String>,
    step_up_signals: Vec<String>,
    refuse_signals: Vec<String>,
    never_lock_out: Vec<String>,
}

impl Risk {
    fn new(given: &Given<'_>, base: &str) -> Risk {
        Risk {
            base: base.to_string(),
            key_signals: given.list("keySignals"),
            step_up_signals: given.list_or_none("stepUpSignals"),
            refuse_signals: given.list("refuseSignals"),
            never_lock_out: given.list_or_none("neverLockOut"),
        }
    }

    // An application that may not be locked out is not refused by the rules
    // for everybody else.
    fn unprotected(&self, condition: Json) -> Json {
        match application_in(&self.never_lock_out) {
            Some(app) => and(vec![condition, not(app)]),
            None => condition,
        }
    }

    fn not_refused_by_signal(&self) -> Option<Json> {
        signal_in(&self.refuse_signals).map(not)
    }

    fn elevated(&self) -> Json {
        let mut arms =
            vec![level("HIGH"), and(vec![level("MEDIUM"), not(tls_only())])];
        arms.extend(signal_in(&self.refuse_signals));
        arms.extend(signal_in(&self.step_up_signals));
        or(arms)
    }

    fn elevated_words(&self) -> String {
        let signals: Vec<&str> = self
            .refuse_signals
            .iter()
            .chain(&self.step_up_signals)
            .map(String::as_str)
            .collect();
        let or_a_signal = if signals.is_empty() {
            String::new()
        } else {
            format!(" (or with a signal of {})", signals.join(", "))
        };
        format!(
            "at HIGH, or at MEDIUM unless the rise is the TLS stack \
             alone{or_a_signal}"
        )
    }

    // A Deny carrying what the enforcement point does about it.
    fn deny(
        &self,
        slug: &str,
        said: String,
        condition: Json,
        (action, factor): (&str, &str),
    ) -> Json {
        let mut assignments = vec![(risk::ACTION, action)];
        if !factor.is_empty() {
            assignments.push((risk::FACTOR, factor));
        }
        let id = format!("{}:rule:{slug}", self.base);
        let mut made = rule(id, "Deny", said, condition);
        made["obligations"] =
            json!([obligation(risk::OBLIGATION, "Deny", &assignments)]);
        made
    }

    fn rules(&self) -> Vec<Json> {
        let excepted = if self.never_lock_out.is_empty() {
            String::new()
        } else {
            format!(
                " — except for {}, which the step-up rules below decide",
                self.never_lock_out.join(", ")
            )
        };
        let mut rules = vec![self.deny(
            "risk-high",
            format!(
                "Refuse an authentication whose risk is HIGH, whatever roles \
                 the subject holds and however many factors it \
                 presented{excepted}."
            ),
            self.unprotected(level("HIGH")),
            ("refuse", ""),
        )];
        if let Some(refused) = signal_in(&self.refuse_signals) {
            rules.push(self.deny(
                "risk-signal-refuse",
                format!(
                    "Refuse an authentication carrying one of these signals, \
                     whatever its level: {}.",
                    self.refuse_signals.join(", ")
                ),
                self.unprotected(and(vec![refused, not(level("HIGH"))])),
                ("refuse", ""),
            ));
        }
        let key_signal = signal_in(&self.key_signals);
        if let Some(key) = key_signal.clone() {
            let mut when = vec![
                level("MEDIUM"),
                key,
                not(satisfied("security-key")),
                not(tls_only()),
            ];
            when.extend(self.not_refused_by_signal());
            rules.push(
                self.deny(
                    "risk-medium-key",
                    "At MEDIUM, with a signal about the device or the TLS \
                 client, refuse until the authentication used a SECURITY KEY \
                 — the obligation asks for one. A MEDIUM that is the TLS \
                 stack alone is not this rule."
                        .to_string(),
                    self.unprotected(and(when)),
                    ("step-up", "security-key"),
                ),
            );
        }
        let mut when = vec![
            level("MEDIUM"),
            not(satisfied("second-factor")),
            not(tls_only()),
        ];
        when.extend(key_signal.map(not));
        when.extend(self.not_refused_by_signal());
        rules.push(
            self.deny(
                "risk-medium-second-factor",
                "At MEDIUM, refuse until the authentication carried a SECOND \
             FACTOR — the obligation asks for one. A MEDIUM that is the TLS \
             stack alone is not this rule."
                    .to_string(),
                self.unprotected(and(when)),
                ("step-up", "second-factor"),
            ),
        );
        if let Some(step_up) = signal_in(&self.step_up_signals) {
            let mut when = vec![
                step_up,
                not(level("HIGH")),
                not(level("MEDIUM")),
                not(satisfied("second-factor")),
            ];
            when.extend(self.not_refused_by_signal());
            rules.push(self.deny(
                "risk-signal-step-up",
                format!(
                    "Below MEDIUM, with one of these signals ({}), refuse \
                     until the authentication carried a SECOND FACTOR — the \
                     obligation asks for one.",
                    self.step_up_signals.join(", ")
                ),
                self.unprotected(and(when)),
                ("step-up", "second-factor"),
            ));
        }
        if let Some(app) = application_in(&self.never_lock_out) {
            rules.extend(self.protected(&app));
        }
        rules
    }

    fn protected(&self, app: &Json) -> [Json; 3] {
        let names = self.never_lock_out.join(", ");
        let words = self.elevated_words();
        [
            self.deny(
                "risk-protected-key",
                format!(
                    "For {names}, {words}, ask a person who holds a security \
                     key for it — never a refusal."
                ),
                and(vec![
                    app.clone(),
                    self.elevated(),
                    held("security-key"),
                    not(satisfied("security-key")),
                ]),
                ("step-up", "security-key"),
            ),
            self.deny(
                "risk-protected-second-factor",
                format!(
                    "For {names}, {words}, ask a person who holds a second \
                     factor and no security key for it — never a refusal."
                ),
                and(vec![
                    app.clone(),
                    self.elevated(),
                    not(held("security-key")),
                    held("second-factor"),
                    not(satisfied("second-factor")),
                ]),
                ("step-up", "second-factor"),
            ),
            self.deny(
                "risk-protected-refuse",
                format!(
                    "For {names}, at HIGH, with no second factor to ask for, \
                     refuse while the realm says so \
                     (risk.refuseProtectedHighWithoutStepUp)."
                ),
                and(vec![
                    app.clone(),
                    level("HIGH"),
                    not(held("second-factor")),
                    holds(ENVIRONMENT, risk::POLICY, "refuse-protected-high"),
                ]),
                (risk::REFUSE_UNANSWERABLE, ""),
            ),
        ]
    }

    // The Permit a protected application ends in when nobody can be asked.
    fn alarm(&self, condition: &Json) -> Option<Json> {
        let app = application_in(&self.never_lock_out)?;
        let mut made = rule(
            format!("{}:rule:risk-protected-alarm", self.base),
            "Permit",
            format!(
                "For {}, {}, with no second factor to ask for: permit on the \
                 roles, and raise the alarm.",
                self.never_lock_out.join(", "),
                self.elevated_words()
            ),
            and(vec![
                app,
                self.elevated(),
                not(held("second-factor")),
                condition.clone(),
            ]),
        );
        made["obligations"] =
            json!([obligation(risk::ALARM_OBLIGATION, "Permit", &[])]);
        Some(made)
    }

    fn clause(&self) -> String {
        let key = if self.key_signals.is_empty() {
            " — a second factor".to_string()
        } else {
            format!(
                " — a security key where a signal is about the device or TLS \
                 client ({}), a second factor otherwise",
                self.key_signals.join(", ")
            )
        };
        let when = |names: &[String], said: &dyn Fn(String) -> String| {
            if names.is_empty() {
                String::new()
            } else {
                said(names.join(", "))
            }
        };
        let step_up = when(&self.step_up_signals, &|names| {
            format!(
                "; below MEDIUM, one carrying {names} is refused until it \
                 carries a second factor (#503)"
            )
        });
        let refuse = when(&self.refuse_signals, &|names| {
            format!("; one carrying {names} is refused at any level (#503)")
        });
        let protected = when(&self.never_lock_out, &|names| {
            format!(
                " {names} is never refused on risk: it is stepped up to the \
                 strongest factor the person holds, and permitted with an \
                 alarm when they hold none (#226) — refused instead, at \
                 HIGH, where risk.refuseProtectedHighWithoutStepUp is on."
            )
        });
        format!(
            " AND IT DECIDES ON RISK (#62): an authentication whose risk is \
             HIGH is refused, and one at MEDIUM is refused until it carries \
             the step-up the risk obligation names — except a MEDIUM that is \
             the TLS stack alone, which is decided on roles \
             (#1389){key}{step_up}{refuse}. The risk rules deny and override \
             the role rule; an authentication with no assessment is decided \
             on roles alone.{protected}"
        )
    }
}

// A Deny over how somebody signed in.
fn refused_sign_in(
    base: &str,
    slug: &str,
    said: String,
    condition: Json,
    lacked: Option<&str>,
) -> Json {
    let assignments: Vec<(&str, &str)> = lacked
        .map(|what| (authn::REFUSAL, what))
        .into_iter()
        .collect();
    let mut made = rule(format!("{base}:rule:{slug}"), "Deny", said, condition);
    made["obligations"] =
        json!([obligation(authn::OBLIGATION, "Deny", &assignments)]);
    made
}

fn sign_in_rules(given: &Given<'_>, base: &str) -> Vec<Json> {
    let mut rules = Vec::new();
    if given.yes("refuseEmailFactor", false) {
        let mailed = ["email-code", "email-link"].map(str::to_string);
        rules.push(refused_sign_in(
            base,
            "email-factor",
            "Refuse a session whose authentication used an emailed code or \
             sign-in link."
                .to_string(),
            shares(strings(ENVIRONMENT, authn::CREDENTIAL_KIND), bag(&mailed)),
            None,
        ));
    }
    let earned =
        |what: &str| holds(ENVIRONMENT, authn::PHISHING_RESISTANCE, what);
    let resistant = given.list("requirePhishingResistant");
    if let Some(app) = application_in(&resistant) {
        rules.push(refused_sign_in(
            base,
            "phishing-resistant",
            format!(
                "Refuse {} an issuance on an authentication that was not \
                 phishing-resistant (OpenID Connect EAP ACR Values 1.0, phr).",
                resistant.join(", ")
            ),
            and(vec![app, earned("none")]),
            Some("phishing-resistant"),
        ));
    }
    let hardware = given.list("requireHardwareProtected");
    if let Some(app) = application_in(&hardware) {
        rules.push(refused_sign_in(
            base,
            "hardware-protected",
            format!(
                "Refuse {} an issuance on an authentication whose key was \
                 not shown to be hardware-protected (OpenID Connect EAP ACR \
                 Values 1.0, phrh).",
                hardware.join(", ")
            ),
            and(vec![
                app,
                counted(
                    ENVIRONMENT,
                    authn::PHISHING_RESISTANCE,
                    "integer-greater-than",
                    "0",
                ),
                not(earned("phrh")),
            ]),
            Some("hardware-protected"),
        ));
    }
    rules
}

fn exported_rules(rules: &Json, base: &str) -> Vec<Json> {
    match exported(rules, base) {
        Json::Array(list) => list,
        _ => Vec::new(),
    }
}

// The exported device rules, an exempt application out of the one that
// requires a device.
fn device_rules(exempt: &[String], base: &str) -> Vec<Json> {
    let mut rules = exported_rules(&RULES["devices"], base);
    let Some(app) = application_in(exempt) else {
        return rules;
    };
    let required = format!("{base}:rule:device-required");
    for one in rules.iter_mut().filter(|one| one["id"] == *required) {
        if let Some(args) = one
            .pointer_mut("/condition/args")
            .and_then(Json::as_array_mut)
        {
            args.push(not(app.clone()));
        }
        let said = one["description"].as_str().unwrap_or("");
        let said = said.strip_suffix('.').unwrap_or(said);
        one["description"] =
            json!(format!("{said} — except for {}.", exempt.join(", ")));
    }
    rules
}

fn device_clause(exempt: &[String]) -> String {
    let never = if exempt.is_empty() {
        String::new()
    } else {
        format!(" (never for {})", exempt.join(", "))
    };
    format!(
        " AND ON THE REGISTERED DEVICE (#164): a compromised device is \
         refused while the realm refuses one, and — while it requires one — \
         anything but the subject's own compliant device{never}; and, while \
         the realm requires it of its administrators (#2179), a person's \
         credential for the administrative surface from anything but a \
         compliant device of their own."
    )
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn build(given: &Given<'_>, base: &str) -> Json {
    let on = |name: &str| given.yes(name, true);
    let token_roles = on("allowTokenRoles");
    let permit_empty = on("permitWhenNothingRequired");
    let decide_risk = on("decideRisk");
    let decide_devices = on("decideDevices");
    let intersects = |of: &str| {
        shares(
            strings(SUBJECT, of),
            strings(RESOURCE, issuance::REQUIRED_ROLE),
        )
    };
    let mut arms = vec![intersects(sts_xacml::builder::vocabulary::ROLE)];
    if token_roles {
        arms.push(intersects(issuance::TOKEN_ROLE));
    }
    if permit_empty {
        arms.push(absent(RESOURCE, issuance::REQUIRED_ROLE));
    }
    let condition = if arms.len() == 1 {
        arms.remove(0)
    } else {
        or(arms)
    };
    let risk = Risk::new(given, base);
    let exempt = given.list_or_none("deviceExempt");
    let mut said = "THE ISSUANCE POLICY. The embedded PEP asks this before \
                    this service issues a token, a ticket, an assertion or a \
                    session. It permits when the party being authenticated \
                    holds one of the roles the application requires"
        .to_string();
    if token_roles {
        said.push_str(
            ", or when a role in a PRESENTED TOKEN's claim is one of them — \
             which is weaker, because this service does not verify tokens it \
             did not issue",
        );
    }
    if permit_empty {
        said.push_str(", or when the application requires nothing at all");
    }
    said.push_str(
        ". Everything else is denied: an issuance decision must not depend \
         on a PEP's bias.",
    );
    let mut rules = Vec::new();
    if decide_risk {
        said.push_str(&risk.clause());
    }
    if decide_devices {
        said.push_str(&device_clause(&exempt));
        rules.extend(device_rules(&exempt, base));
    }
    // The exported groups are in the order of Node's policy, with the risk
    // and sign-in rules after the first three.
    let empty = Vec::new();
    let groups = RULES["issuance"].as_array().unwrap_or(&empty);
    let mut any_group = false;
    let mut middle = Some(());
    for group in groups {
        let name = group["name"].as_str().unwrap_or("");
        if name == "decideScopes" && middle.take().is_some() {
            if decide_risk {
                rules.extend(risk.rules());
            }
            rules.extend(sign_in_rules(given, base));
            rules.extend(exported_rules(&RULES["deviceBound"], base));
        }
        if on(name) {
            any_group = true;
            said.push_str(group["clause"].as_str().unwrap_or(""));
            rules.extend(exported_rules(&group["rules"], base));
        }
    }
    if decide_risk {
        rules.extend(risk.alarm(&condition));
    }
    rules.push(rule(
        format!("{base}:rule:holds-a-required-role"),
        "Permit",
        "Permit when the roles the subject holds and the roles the resource \
         requires share a member."
            .to_string(),
        condition,
    ));
    let denies_first = any_group
        || decide_risk
        || decide_devices
        || given.yes("refuseEmailFactor", false);
    let algorithm = if denies_first {
        rule_alg::ORDERED_DENY_OVERRIDES
    } else {
        rule_alg::DENY_UNLESS_PERMIT
    };
    policy(base, said, algorithm, rules)
}
