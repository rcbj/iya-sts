// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE HAND-OFF TO SIGN-IN (`authn/authn.ts`'s `beginAuthentication()`): a
//! protocol with nobody signed in writes a PENDING SIGN-IN — where to come
//! back to, why, and how the person is to authenticate — and sends the
//! browser to the screen that row names. The sign-in surface
//! (`/authn-api`, `sts-authn-api`) reads the row and, once a session is
//! made, returns the browser to `returnTo`, so the authorization request is
//! answered again, this time with a session.
//!
//! [`SignInHandOff`] is the port the authorization endpoint calls;
//! [`PendingSignIns`] is Node's body over the `authn.pending` store, the
//! row Node's, member for member:
//!
//! * the account half (#561) first, through the session core's
//!   `begin_account_choice()` and `route_to_accounts()`: the picker where a
//!   browser holding several accounts named none, or the request asked for
//!   it (`prompt=select_account`);
//! * then `beginAuthenticationHere()`: the application's mechanism
//!   (`mechanismFor()`), and where that leads. A partner chosen by
//!   configuration, or by a `domain_hint`, is gone to at once, with no
//!   record, since nothing of this service's waits. Else the record, and
//!   the screen it names: `/authn/login`, the chooser where the application
//!   names several partners, or the wallet's or SPNEGO's door.
//!
//! WHAT IS NOT HERE: the multi-cell restart record (cells are phase 9:
//! single cell, nothing to record). The application's own mechanisms come
//! through [`MechanismPolicy`], whose default answers what Node answers for
//! an entry naming none, and the partners through
//! [`HomeRealmsSlot`], and no sign-in is begun while nothing is in it.

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_authn::account_sets::encode_uri_component;
use sts_authn::home_realms::{HomeRealmsSlot, Unasked};
use sts_authn::ports::Request;
use sts_authn::Sessions;
use sts_core::realm_store::RealmMap;
use sts_core::settings::Settings;

/// `LOGIN_PATH`, `SPNEGO_PATH`, `WALLET_PATH`.
pub const LOGIN_PATH: &str = "/authn/login";
pub const SPNEGO_PATH: &str = "/authn/spnego";
pub const WALLET_PATH: &str = "/authn/wallet";
/// `SELECT_IDP_PATH`, and `federation.PATHS.login`.
pub const SELECT_IDP_PATH: &str = "/authn/select-idp";
const PARTNER_PATH: &str = "/federation/login";

/// What a protocol asks of the sign-in (`beginAuthentication(opts)`).
#[derive(Debug, Clone, Default)]
pub struct Begin {
    pub return_to: String,
    pub details: Json,
    pub hint: String,
    pub locked_username: String,
    pub force_mfa: bool,
    pub force_key: bool,
    pub phishing_class: String,
    /// `always`, `never` or ''.
    pub account_choice: String,
    pub reauthentication: String,
    pub protocol: String,
    pub application: String,
    pub ui_locales: String,
    pub domain_hint: String,
}

/// The hand-off the authorization endpoint makes.
pub trait SignInHandOff: Send + Sync {
    /// The path to send the browser to, or why none could be made.
    fn begin_authentication(
        &self,
        begin: &Begin,
        request: &Request,
    ) -> Result<String, String>;
}

/// The application's authentication mechanisms
/// (`authn_policy.mechanismsFor(fields, person)` through
/// `declaredMechanismsFor()`): the ids it allows, empty for every one.
pub trait MechanismPolicy: Send + Sync {
    fn allowed_for(&self, application: &str) -> Vec<String>;
    /// The policy the application names that the realm does not hold.
    fn missing_for(&self, _application: &str) -> Option<String> {
        None
    }
}

/// No application narrows its mechanisms.
pub struct EveryMechanism;

impl MechanismPolicy for EveryMechanism {
    fn allowed_for(&self, _application: &str) -> Vec<String> {
        Vec::new()
    }
}

/// `federation.MECHANISM_IDS`.
pub const MECHANISM_IDS: [&str; 7] = [
    "password",
    "password-mfa",
    "webauthn",
    "federation",
    "spnego",
    "attested-hardware",
    "wallet",
];

/// `mechanismFor()`'s answer.
#[derive(Default)]
struct Chosen {
    mechanism: String,
    source: String,
    /// The relationship that decided it, where one did.
    via: String,
    problem: String,
    allowed: Vec<String>,
    /// The partners to go to or to choose between, `Null` for none.
    federation: Json,
}

impl Chosen {
    fn of(mechanism: &str, source: &str) -> Chosen {
        Chosen {
            mechanism: mechanism.into(),
            source: source.into(),
            federation: Json::Null,
            ..Chosen::default()
        }
    }

    /// The one partner this sign-in goes to without a page.
    fn straight_to(&self) -> Option<&str> {
        let home = &self.federation;
        let one = home["relationship"]["fedId"].as_str()?;
        (home["auto"] == true && !one.is_empty()).then_some(one)
    }

    /// How many partners there are to choose between, on a page of their
    /// own.
    fn choosing(&self) -> bool {
        self.federation["auto"] == true
            && self.straight_to().is_none()
            && self.federation["usable"]
                .as_array()
                .is_some_and(|usable| usable.len() > 1)
    }
}

/// What the hand-off asks of the session core: the pending row's lifetime
/// and the account half (#561).
pub trait AccountChoices: Send + Sync {
    /// `pendingTtlMs()`.
    fn pending_ttl_ms(&self) -> f64;
    /// `begin_account_choice()`: `(pick, hint)`, or `None` with the setting
    /// off.
    fn begin_account_choice(
        &self,
        request: &Request,
        account_choice: &str,
        hinted: bool,
    ) -> Option<(String, Option<String>)>;
    /// `routeToAccounts()`: the record to set and the picker's address.
    fn route_to_accounts(
        &self,
        existing: Option<Map<String, Json>>,
        opts: &Json,
        target: &str,
        why: &str,
        request: &Request,
    ) -> (Map<String, Json>, String);
}

impl AccountChoices for Sessions {
    fn pending_ttl_ms(&self) -> f64 {
        Sessions::pending_ttl_ms(self)
    }

    fn begin_account_choice(
        &self,
        request: &Request,
        account_choice: &str,
        hinted: bool,
    ) -> Option<(String, Option<String>)> {
        Sessions::begin_account_choice(
            self,
            Some(request),
            account_choice,
            hinted,
        )
        .map(|c| (c.pick, c.hint))
    }

    fn route_to_accounts(
        &self,
        existing: Option<Map<String, Json>>,
        opts: &Json,
        target: &str,
        why: &str,
        request: &Request,
    ) -> (Map<String, Json>, String) {
        Sessions::route_to_accounts(
            self,
            existing,
            opts,
            target,
            why,
            Some(request),
        )
    }
}

/// Node's `beginAuthentication()` over the `authn.pending` store.
pub struct PendingSignIns {
    pub sessions: Arc<dyn AccountChoices>,
    pub pending: RealmMap<Json>,
    pub settings: Arc<Settings>,
    pub mechanisms: Arc<dyn MechanismPolicy>,
    pub homes: Arc<HomeRealmsSlot>,
    pub random_id: Arc<dyn Fn(usize) -> String + Send + Sync>,
    pub now_ms: Arc<dyn Fn() -> f64 + Send + Sync>,
}

impl PendingSignIns {
    /// `declaredMechanismsFor()`: what the application allows, what of it can
    /// be offered now, and what is wrong with the rest.
    fn declared_for(&self, wanted: &str) -> (Vec<String>, Vec<String>, String) {
        let allowed = self.mechanisms.allowed_for(wanted);
        if let Some(policy) = self.mechanisms.missing_for(wanted) {
            let problem = format!(
                "The application \"{wanted}\" names the authentication policy \
                 \"{policy}\", which this realm does not hold, so nobody can \
                 sign in to it until the policy exists or its appAuthnPolicy \
                 changes."
            );
            return (allowed, Vec::new(), problem);
        }
        let mut problems: Vec<String> = Vec::new();
        let on = |key: &str| self.settings.value_of(key).as_bool();
        let mut usable = allowed.clone();
        usable.retain(|declared| {
            let problem = match declared.as_str() {
                "spnego" if !on("krb5.spnegoAuthentication") => format!(
                    "The application \"{wanted}\" allows signing in with a \
                     Kerberos ticket over SPNEGO, and \
                     krb5.spnegoAuthentication is off on this service, so \
                     that door is not offered."
                ),
                "wallet" if !on("oid4vp.signIn") => format!(
                    "The application \"{wanted}\" allows signing in with a \
                     wallet, and oid4vp.signIn is off on this service, so \
                     that door is not offered."
                ),
                known if MECHANISM_IDS.contains(&known) => return true,
                other => format!(
                    "The application \"{wanted}\" allows the authentication \
                     mechanism \"{other}\", which is not one this service \
                     has: they are {}.",
                    MECHANISM_IDS.join(", ")
                ),
            };
            problems.push(problem);
            false
        });
        if !allowed.is_empty() && usable.is_empty() {
            problems.push(format!(
                "None of the mechanisms \"{wanted}\" allows can be offered \
                 here, so nobody can sign in to it until its authentication \
                 policy (appAuthnPolicy) or this service's settings change."
            ));
        }
        (allowed, usable, problems.join(" "))
    }

    /// `mechanismFor()`: what this sign-in is going to do. A relationship
    /// that says what its partner's people do comes first, being about the
    /// exchange itself; then the application's own list; then the partners
    /// its entry names. What cannot be done is carried as a sentence and
    /// shown: a password box in a partner's place looks just like it working.
    fn mechanism_for(&self, application: &str) -> Result<Chosen, Unasked> {
        let wanted = application.trim();
        if wanted.is_empty() {
            return Ok(Chosen::of("password", "default"));
        }
        let (allowed, usable, problem) = self.declared_for(wanted);
        if let Some(broker) = self.homes.broker_for(wanted)? {
            tracing::info!(
                "authn: the federation relationship \"{}\" says this sign-in \
                 is \"{}\". {}",
                broker.via,
                broker.mechanism,
                broker.problem
            );
            let mechanism = match broker.mechanism.as_str() {
                "" => "password",
                known => known,
            };
            return Ok(Chosen {
                via: broker.via,
                problem: broker.problem,
                allowed,
                federation: broker.onward.unwrap_or(Json::Null),
                ..Chosen::of(mechanism, "relationship")
            });
        }
        let mut chosen = Chosen {
            problem,
            allowed,
            ..Chosen::of("password", "application")
        };
        match usable.as_slice() {
            [one] if one != "federation" => chosen.mechanism.clone_from(one),
            [] if !chosen.allowed.is_empty() || !chosen.problem.is_empty() => {}
            // Several: the screen, with what is allowed. A partner is a
            // button on it, for the person is choosing between it and the
            // rest.
            [_, _, ..] => {
                let asked = usable.iter().any(|one| one == "federation");
                let partners = match asked {
                    true => self.homes.partners_of(wanted)?,
                    false => None,
                };
                if let Some(mut partners) = partners {
                    partners["auto"] = json!(false);
                    chosen.federation = partners;
                }
            }
            only => {
                if let Some(home) = self.homes.partners_of(wanted)? {
                    let own = home["problem"].as_str().unwrap_or("");
                    if !own.is_empty() {
                        chosen.problem = own.to_string();
                    }
                    chosen.mechanism = "federation".into();
                    chosen.federation = home;
                } else if only.is_empty() {
                    chosen.source = "default".into();
                } else {
                    chosen.problem = format!(
                        "The application \"{wanted}\" authenticates its users \
                         through a federation relationship and its entry \
                         names none that this service can use. Set \
                         appFederationRelationship on it."
                    );
                }
            }
        }
        Ok(chosen)
    }

    /// Where a sign-in goes that a partner makes: no record is written, for
    /// the browser comes back to the partner's own door, which finishes it.
    fn partner_for(
        &self,
        opts: &Begin,
        chosen: &Chosen,
    ) -> Result<Option<String>, Unasked> {
        let (id, why) = match chosen.straight_to() {
            Some(id) => (id.to_string(), "configured"),
            None => match self.homes.home_realm(&opts.domain_hint)? {
                Some(id) => (id, "domain_hint"),
                None => return Ok(None),
            },
        };
        let problems = &chosen.federation["problems"];
        tracing::info!(
            application = %opts.application, relationship = %id, why,
            via = %chosen.via, %problems,
            "authn: this sign-in goes straight to a partner"
        );
        Ok(Some(format!(
            "{PARTNER_PATH}/{}?returnTo={}&application={}",
            encode_uri_component(&id),
            encode_uri_component(&opts.return_to),
            encode_uri_component(&opts.application)
        )))
    }

    /// `beginAuthenticationHere(opts)`.
    /// Answers where to, and the record's id where one waits.
    fn begin_here(
        &self,
        opts: &Begin,
    ) -> Result<(String, Option<String>), String> {
        let return_to = opts.return_to.as_str();
        if !return_to.starts_with('/') || return_to[1..].starts_with('/') {
            return Err(format!(
                "beginAuthentication() needs a path on this service to return to, not \"{}\".",
                return_to
            ));
        }
        let unasked = |no: Unasked| no.to_string();
        let chosen = self.mechanism_for(&opts.application).map_err(unasked)?;
        if let Some(partner) =
            self.partner_for(opts, &chosen).map_err(unasked)?
        {
            return Ok((partner, None));
        }
        let choosing = chosen.choosing();
        let allows = |id: &str| chosen.allowed.iter().any(|a| a == id);
        let several =
            chosen.allowed.len() > 1 && chosen.mechanism == "password";
        let force_mfa = opts.force_mfa
            || chosen.mechanism == "password-mfa"
            || (several
                && allows("password-mfa")
                && !allows("password")
                && !allows("webauthn"));
        let mut force_passwordless = chosen.mechanism == "webauthn"
            || (several
                && allows("webauthn")
                && !allows("password")
                && !allows("password-mfa"));
        let mut integrated = chosen.mechanism == "spnego";
        if integrated && (opts.force_key || force_mfa) {
            integrated = false;
        }
        if force_passwordless && force_mfa {
            force_passwordless = false;
        }
        let locked = opts.locked_username.trim().to_string();
        let id = (self.random_id)(18);
        let now = (self.now_ms)();
        let mut record = Map::new();
        let put = |r: &mut Map<String, Json>, k: &str, v: Json| {
            r.insert(k.to_string(), v);
        };
        put(&mut record, "id", json!(id));
        put(&mut record, "restart", Json::Null);
        put(&mut record, "returnTo", json!(return_to));
        put(
            &mut record,
            "details",
            if opts.details.is_array() {
                opts.details.clone()
            } else {
                json!([])
            },
        );
        put(
            &mut record,
            "hint",
            json!(if locked.is_empty() {
                opts.hint.clone()
            } else {
                locked.clone()
            }),
        );
        put(&mut record, "lockedUsername", json!(locked));
        put(&mut record, "allowedMechanisms", json!(chosen.allowed));
        put(&mut record, "forceMfa", json!(force_mfa));
        put(&mut record, "forceKey", json!(opts.force_key));
        put(
            &mut record,
            "phishingClass",
            json!(if opts.phishing_class == "phrh" {
                "phrh"
            } else {
                ""
            }),
        );
        put(&mut record, "forcePasswordless", json!(force_passwordless));
        put(&mut record, "integrated", json!(integrated));
        put(
            &mut record,
            "walletDoor",
            json!(chosen.mechanism == "wallet"),
        );
        put(&mut record, "mechanism", json!(chosen.mechanism));
        put(&mut record, "mechanismSource", json!(chosen.source));
        put(&mut record, "mechanismVia", json!(chosen.via));
        put(&mut record, "mechanismProblem", json!(chosen.problem));
        put(
            &mut record,
            "protocol",
            json!(if opts.protocol.is_empty() {
                "OAuth 2.0 / OIDC"
            } else {
                &opts.protocol
            }),
        );
        put(&mut record, "application", json!(opts.application));
        put(
            &mut record,
            "uiLocales",
            json!(js_slice(&opts.ui_locales, 256)),
        );
        put(
            &mut record,
            "reauthentication",
            json!(if ["prompt_login", "max_age"]
                .contains(&opts.reauthentication.as_str())
            {
                opts.reauthentication.clone()
            } else {
                String::new()
            }),
        );
        put(&mut record, "federation", chosen.federation);
        put(
            &mut record,
            "expires",
            json!(now + self.sessions.pending_ttl_ms()),
        );
        let walled = chosen.mechanism == "wallet";
        self.pending.set(&id, Json::Object(record));
        self.pending
            .in_realm(&sts_core::realm::current_id())
            .retain(|_, v| crate::js::to_number(&v["expires"]) >= now);
        let encoded = encode_uri_component(&id);
        let path = if choosing {
            SELECT_IDP_PATH
        } else if integrated {
            SPNEGO_PATH
        } else if walled {
            WALLET_PATH
        } else {
            LOGIN_PATH
        };
        Ok((format!("{}?authn={}", path, encoded), Some(id)))
    }
}

fn js_slice(text: &str, n: usize) -> String {
    String::from_utf16_lossy(&text.encode_utf16().take(n).collect::<Vec<u16>>())
}

impl SignInHandOff for PendingSignIns {
    #[tracing::instrument(level = "debug", skip(self, request))]
    fn begin_authentication(
        &self,
        begin: &Begin,
        request: &Request,
    ) -> Result<String, String> {
        let hinted =
            !begin.hint.is_empty() || !begin.locked_username.is_empty();
        let Some((pick, hint)) = self.sessions.begin_account_choice(
            request,
            &begin.account_choice,
            hinted,
        ) else {
            return self.begin_here(begin).map(|(t, _)| t);
        };
        let mut given = begin.clone();
        if let Some(h) = hint.filter(|_| !hinted) {
            given.hint = h;
        }
        let (target, id) = self.begin_here(&given)?;
        if pick.is_empty() {
            return Ok(target);
        }
        // A partner's address has no record: the picker's is then its own.
        let existing = id
            .and_then(|id| self.pending.get(&id))
            .and_then(|v| v.as_object().cloned());
        let opts = json!({
            "returnTo": given.return_to, "details": given.details,
            "protocol": given.protocol, "application": given.application,
            "uiLocales": given.ui_locales,
        });
        let (record, location) = self
            .sessions
            .route_to_accounts(existing, &opts, &target, &pick, request);
        let rid = crate::js::string_of(record.get("id"));
        self.pending.set(&rid, Json::Object(record));
        Ok(location)
    }
}
