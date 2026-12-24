// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ACTIVATION LINK, CHECKED AND SPENT (`portal/account_activation.ts`):
//! `getActivation` and `activate`, which take no access token. The person is
//! the link's, and every way the link can fail answers the same sentence.
//!
//! The link is claimed before anything is set, so of two requests carrying
//! it, on any node, one does the work. The claim is given back unless the
//! setup finishes, because a setup may take three requests: a password, a
//! passkey's ceremony and an authenticator's code.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_cluster::scheduler::{
    release_unless_committed, Claim, ClaimRefused, Claims,
};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_credentials::credentials::Credentials;
use sts_credentials::webauthn::enrolment::{key_credential_type, lane_user};
use sts_credentials::webauthn::policy::lane_or_primary;
use sts_credentials::Verdict;
use sts_mgmt_api::account::{refuse, Asked, Out};
use tokio::runtime::Handle;

use super::secrets::{detail, or, why};
use super::Account;

/// The one sentence for every way a link can fail.
const REFUSED: &str = "This activation link is not valid. It may have \
     expired, it may already have been used, or it may never have been \
     issued. Ask whoever set up your account for a new one.";
const HEADING: &str = "Activation link";
const DOOR: &str = "activation";
const SCOPE: &str = "credentials.activation";
const VIA: &str = "portal activation";
/// A minute past the link's own end, for clocks that differ.
const SKEW_MS: f64 = 60_000.0;

/// The link's claim: given back when the request ends, unless it finished.
struct Held {
    claims: Arc<dyn Claims>,
    claim: Option<Claim>,
}

impl Held {
    // The setup finished, so the claim stands if what it wrote is kept.
    fn spent(mut self) {
        if let Some(claim) = self.claim.take() {
            release_unless_committed(&self.claims, &claim);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(claim) = self.claim.take() {
            Handle::current().block_on(self.claims.release(&claim.handle));
        }
    }
}

/// Whose link it is, and the request that carries it.
struct Link<'a> {
    asked: &'a Asked<'a>,
    who: String,
    token: String,
}

fn refused_view(title: &str, why: &str) -> Json {
    json!({ "step": "refused", "title": title, "refused": why })
}

fn with_view(status: u16, code: ErrorCode, why: String, view: Json) -> Out {
    refuse(status, code, why, json!({ "view": view }))
}

fn step(view: Json) -> Out {
    Out::ok(json!({ "ok": true, "view": view }))
}

impl Account {
    // `websecurity.attemptShared('activation', req, username)`.
    fn may_try(&self, link: &Link<'_>) -> Verdict {
        let limits = &self.shared.deps.limits;
        Handle::current().block_on(limits.attempt_shared(
            DOOR,
            link.asked.address,
            &link.who,
            &Default::default(),
        ))
    }

    fn note_link(&self, link: &Link<'_>, mut row: Json) {
        row["actor"] = json!(link.who);
        self.record(link.asked, row);
    }

    // The gate both operations pass: the limit on guesses, then the link.
    fn link_holds(&self, link: &Link<'_>, opening: bool) -> Result<(), Out> {
        let said = |why: &str| {
            if opening {
                why.to_string()
            } else {
                String::new()
            }
        };
        let allowed = self.may_try(link);
        if !allowed.ok() {
            let why = detail(&allowed);
            let view = refused_view("Too many attempts", &said(&why));
            let code = allowed.code.unwrap_or(codes::STS_PORTAL_0002);
            return Err(with_view(429, code, why, view));
        }
        let credentials = &self.shared.deps.credentials;
        let checked = credentials.check_activation(&link.who, &link.token);
        if checked.ok() {
            return Ok(());
        }
        let code = checked.code.unwrap_or(codes::STS_PORTAL_0003);
        tracing::info!(
            "portal: an activation link was refused for \"{}\" ({}).",
            link.who,
            checked.reason()
        );
        if opening {
            self.note_link(
                link,
                json!({
                    "action": "portal.activate.refused",
                    "outcome": "failure", "errorCode": code.as_str(),
                    "summary": "an activation link was refused",
                    "detail": { "reason": checked.reason() },
                }),
            );
        }
        let view = refused_view(HEADING, &said(REFUSED));
        Err(with_view(400, code, REFUSED.into(), view))
    }

    /// `GET /account-api/activation`: the first step, for a link that holds.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn open_activation(&self, asked: &Asked<'_>) -> Out {
        let link = Link {
            asked,
            who: asked.asked("user").trim().to_string(),
            token: super::link_token(asked),
        };
        let _chosen = self.chosen(&link.who);
        match self.link_holds(&link, true) {
            Ok(()) => Out::ok(self.setup_view(&link)),
            Err(out) => out,
        }
    }

    /// `POST /account-api/activation`: one step of the setup.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn activate(&self, asked: &Asked<'_>) -> Out {
        let link = Link {
            asked,
            who: asked.said("user").trim().to_string(),
            token: asked.said("token"),
        };
        let _chosen = self.chosen(&link.who);
        let step = asked.said("step");
        let held = match self.link_holds(&link, false).and_then(|()| {
            if !matches!(step.as_str(), "totp" | "key") {
                // Before the link is claimed: nobody else's request waits
                // for what another service takes to answer.
                super::screened_new(&self.shared.deps, asked);
            }
            self.claimed(&link)
        }) {
            Ok(held) => held,
            Err(out) => return out,
        };
        match step.as_str() {
            // Neither carries a password, so the password's own rules do
            // not run on them.
            "totp" => self.code_step(&link, held),
            "key" => self.key_step(&link, held),
            _ => self.first_step(&link, held),
        }
    }

    // `credentials.spendActivation()`: the link claimed across the cluster.
    fn claimed(&self, link: &Link<'_>) -> Result<Held, Out> {
        let deps = &self.shared.deps;
        let left = deps.credentials.activation_remaining_ms(&link.who);
        let value = format!("{}\n{}", link.who, link.token);
        let realm_id = realm::current_id();
        let asked = deps.claims.claim(
            SCOPE,
            &value,
            &realm_id,
            (left + SKEW_MS).max(SKEW_MS),
        );
        let (code, reason) = match Handle::current().block_on(asked) {
            Ok(claim) => {
                return Ok(Held {
                    claims: deps.claims.clone(),
                    claim: Some(claim),
                })
            }
            Err(ClaimRefused::Held) => {
                tracing::warn!(
                    "credentials: an activation link for {} was REFUSED: \
                     another request is spending it or has spent it, on \
                     this node or another.",
                    link.who
                );
                (codes::STS_AUTHN_0183, "spent")
            }
            Err(ClaimRefused::Store(e)) => {
                tracing::error!(
                    "{}credentials: an activation link for {} could not be \
                     proved unspent ({e}), so it was refused.",
                    tag(codes::STS_AUTHN_0182),
                    link.who
                );
                (codes::STS_AUTHN_0182, "store")
            }
        };
        self.note_link(
            link,
            json!({
                "action": "portal.activate.refused", "outcome": "failure",
                "errorCode": code.as_str(),
                "summary": "a link was refused: another request is spending \
                            it or has spent it",
                "detail": { "reason": reason },
            }),
        );
        let view = refused_view(HEADING, "");
        Err(with_view(400, code, REFUSED.into(), view))
    }

    fn setup_view(&self, link: &Link<'_>) -> Json {
        let rules = self.password_rules(&link.who);
        let policy = &self.shared.deps.signin.webauthn;
        let on = &policy.settings()["enabled"];
        json!({
            "step": "setup", "user": link.who, "token": link.token,
            "base": link.asked.base,
            "rules": { "enforced": rules.enforced, "rules": rules.rules },
            "webauthnEnabled": sts_credentials::js::truthy(on),
            "passkeyOffered": policy.enrolment_allowed().ok(),
            "passkeyAlone": policy.use_allowed("primary").ok(),
            "kinds": policy.authenticator_kinds(),
            "lanes": policy.lanes(),
            "totpOffered": self.shared.deps.credentials.totp().offered(),
        })
    }

    fn setup_refused(
        &self,
        link: &Link<'_>,
        code: ErrorCode,
        why: impl Into<String>,
    ) -> Out {
        with_view(400, code, why.into(), self.setup_view(link))
    }

    fn key_view(&self, link: &Link<'_>, pending: &Json, totp: bool) -> Json {
        let signin = &self.shared.deps.signin;
        let policy = &signin.webauthn;
        let rp_id = signin.rp_id_of(link.asked.base);
        let lane = lane_or_primary(pending["lane"].as_str().unwrap_or(""));
        let shown = policy.display_name_for(&link.who, &link.who);
        let user = lane_user(&link.who, &shown, lane);
        let kind = pending["kind"].as_str().unwrap_or("");
        let second = self.shared.deps.credentials.has_password(&link.who)
            && policy.use_allowed("mfa").ok();
        json!({
            "step": "key", "user": link.who, "token": link.token,
            "passkey": true, "secondStep": second, "wantsTotp": totp,
            "pending": {
                "id": pending["id"], "kind": kind, "lane": lane,
                "challenge": pending["challenge"], "rpId": rp_id,
                "user": user["name"],
                "userHandle": pending["userHandle"].as_str().unwrap_or(""),
                "display": user["displayName"],
                "exclude": or(&pending["exclude"], json!([])),
                "options":
                    policy.creation_options(&rp_id, kind, lane, false),
            },
        })
    }

    // THE APP'S STEP: a code for an enrolment already waiting.
    fn code_step(&self, link: &Link<'_>, held: Held) -> Out {
        let credentials = &self.shared.deps.credentials;
        let waiting = self.totp_setup(&link.who, link.asked.base);
        if waiting.is_null() {
            return self.setup_refused(
                link,
                codes::STS_PORTAL_0004,
                "That authenticator setup expired before it was confirmed. \
                 Nothing was lost — set it up again below, or leave the box \
                 unticked and use your password alone.",
            );
        }
        let key = wants_key(link.asked);
        let code = json!(link.asked.said("code"));
        let done = credentials
            .confirm_totp_enrolment(&link.who, &code)
            .unwrap_or_else(|e| {
                Verdict::of(json!({ "ok": false, "errors": [e] }))
            });
        if !done.ok() {
            let code = done.code.unwrap_or(codes::STS_PORTAL_0005);
            self.note_link(
                link,
                json!({
                    "action": "portal.activate.mfa.refused",
                    "outcome": "failure", "errorCode": code.as_str(),
                    "summary": "an authenticator app was not confirmed \
                                during activation",
                    "detail": { "reason": done.reason() },
                }),
            );
            // The same secret again: six digits mistyped are no reason to
            // scan another.
            let view = json!({
                "step": "totp", "user": link.who, "token": link.token,
                "passkey": key, "enrolment": waiting, "warning": "",
            });
            let said = why(&done.value, "That code is not right.");
            return with_view(400, code, said, view);
        }
        tracing::info!(
            "portal: {} set up an authenticator app while spending an \
             activation link.",
            link.who
        );
        self.finish(link, held, key, true, "")
    }

    // The passkey's ceremony, answered.
    fn key_step(&self, link: &Link<'_>, held: Held) -> Out {
        let signin = &self.shared.deps.signin;
        let totp = link.asked.said("totp") == "1";
        let who = &link.who;
        let Some(waiting) = signin.keys.pending_key_enrolment_for(who) else {
            return self.setup_refused(
                link,
                codes::STS_PORTAL_0102,
                "That passkey setup expired before it was finished. Nothing \
                 was lost — choose again below.",
            );
        };
        let kind = waiting["kind"].as_str().unwrap_or("");
        let key = match self.key_made(link, kind) {
            Ok(id) => self
                .shared
                .deps
                .credentials
                .keys_of(who)
                .into_iter()
                .find(|key| key["credentialId"] == id)
                .unwrap_or(Json::Null),
            Err((code, said)) => {
                self.note_link(
                    link,
                    json!({
                        "action": "portal.activate.key.refused",
                        "outcome": "failure", "errorCode": code.as_str(),
                        "summary": "a security key was not registered \
                                    during activation",
                        "detail": { "reason": said },
                    }),
                );
                // A new challenge: the one that failed is not used again.
                signin.keys.abandon_key_enrolment(who);
                let lane = waiting["lane"].as_str().unwrap_or("");
                let again = signin.keys.begin_key_enrolment(
                    who,
                    &json!({ "kind": kind, "label": waiting["label"],
                             "lane": lane_or_primary(lane) }),
                );
                let fresh = again
                    .ok()
                    .then(|| signin.keys.pending_key_enrolment_for(who))
                    .flatten();
                let view = match fresh {
                    Some(fresh) => self.key_view(link, &fresh, totp),
                    None => self.setup_view(link),
                };
                return with_view(400, code, said, view);
            }
        };
        self.changed(
            who,
            json!({
                "credentialType": key_credential_type(&key),
                "fido2Aaguid": key["aaguid"].as_str().unwrap_or(""),
                "friendlyName": key["label"].as_str().unwrap_or(""),
                "changeType": "create", "via": VIA,
                "reasonAdmin": format!("{who} registered a security key \
                    when activating their account."),
                "reasonUser":
                    "You registered a security key for your new account.",
            }),
        );
        self.note_link(
            link,
            json!({
                "action": "portal.activate.key.enrolled",
                "summary":
                    format!("{who} registered a passkey while activating"),
                "detail": {
                    "algorithm": Credentials::key_algorithm(&key)["text"],
                },
            }),
        );
        tracing::info!(
            "portal: {who} registered a passkey while spending an \
             activation link."
        );
        self.after_key(link, held, true, totp, "")
    }

    // The registered key's id, or what refuses it.
    fn key_made(
        &self,
        link: &Link<'_>,
        kind: &str,
    ) -> Result<Json, (ErrorCode, String)> {
        let signin = &self.shared.deps.signin;
        let answered = link.asked.said("credential");
        let ceremony =
            serde_json::from_str::<Json>(&answered).unwrap_or_else(|e| {
                tracing::debug!("portal: a passkey's answer is not JSON: {e}");
                Json::Null
            });
        let code = codes::STS_PORTAL_0102;
        if !sts_credentials::js::truthy(&ceremony) {
            return Err((
                code,
                "Your browser did not run the ceremony, so there is nothing \
                 to register. A passkey is created by the browser and no \
                 form can do it."
                    .into(),
            ));
        }
        let elsewhere = signin.rp_id_problem(link.asked.base);
        if !elsewhere.is_empty() {
            return Err((code, elsewhere.to_string()));
        }
        let done = crate::family::asked_of_the_cluster(
            signin.keys.confirm_key_enrolment(
                &link.who,
                &link.asked.said("enrolment_id"),
                &ceremony,
                &json!({
                    "origin":
                        signin.expected_origin_for(link.asked.base, &ceremony),
                    "rpId": signin.rp_id_of(link.asked.base), "door": DOOR,
                }),
            ),
        );
        if done.ok() {
            return Ok(done.value["credentialId"].clone());
        }
        let mut said = why(&done.value, "The passkey could not be created.");
        if done.reason() == "browser" {
            said.push_str(if kind == "security-key" {
                " If you have no security key to hand, open your activation \
                 link again and choose \"A passkey on this device or your \
                 phone\"."
            } else {
                " You can try again, save it to your phone when the browser \
                 offers, or open your activation link again and choose \"A \
                 security key\"."
            });
        }
        Err((done.code.unwrap_or(code), said))
    }

    // The password, and the passkey and the app that were asked for.
    fn first_step(&self, link: &Link<'_>, held: Held) -> Out {
        let deps = &self.shared.deps;
        let policy = &deps.signin.webauthn;
        let password = link.asked.said("password");
        let (key, totp) =
            (wants_key(link.asked), link.asked.said("totp") == "1");
        if !password.is_empty() && password != link.asked.said("confirm") {
            let code = codes::STS_PORTAL_0006;
            let why = "The two passwords do not match.";
            return self.setup_refused(link, code, why);
        }
        if password.is_empty() && !key {
            return self.setup_refused(
                link,
                codes::STS_PORTAL_0007,
                "Set a password, or register a passkey. You need at least \
                 one way to sign in.",
            );
        }
        // A key that is no way in by itself is not the only one held. A
        // realm that takes no new key at all is refused at the enrolment.
        if password.is_empty() && policy.enrolment_allowed().ok() {
            let alone = policy.use_allowed("primary");
            if !alone.ok() {
                let why = alone.value["why"].as_str().unwrap_or("");
                let said = format!(
                    "A passkey cannot sign anybody in on its own here, so it \
                     cannot be your only way in ({why}). Set a password as \
                     well; your passkey is asked for after it."
                );
                return self.setup_refused(link, codes::STS_PORTAL_0007, said);
            }
        }
        if !password.is_empty() {
            let own = json!({ "initiatingEntity": "user" });
            let set = deps
                .credentials
                .set_password(&link.who, &password, &own)
                .unwrap_or_else(|e| {
                    Verdict::of(json!({ "ok": false, "errors": [e] }))
                });
            if !set.ok() {
                return self.setup_refused(
                    link,
                    set.code.unwrap_or(codes::STS_PORTAL_0008),
                    why(&set.value, "The password could not be set."),
                );
            }
            // With the password's write (#900): somebody who stops at the
            // next step has a password that works all the same.
            deps.credentials.note_activation_recovery(policy, &link.who);
        }
        if key {
            return self.begin_key(link, held, !password.is_empty(), totp);
        }
        self.after_key(link, held, false, totp, "")
    }

    // The ceremony drawn, the link not spent.
    fn begin_key(
        &self,
        link: &Link<'_>,
        held: Held,
        password: bool,
        totp: bool,
    ) -> Out {
        let doors = &self.shared.deps.signin.keys;
        let who = &link.who;
        let begun = doors.begin_key_enrolment(
            who,
            &json!({ "kind": link.asked.said("kind"),
                     "lane": lane_or_primary(&link.asked.said("lane")) }),
        );
        let pending = begun
            .ok()
            .then(|| doors.pending_key_enrolment_for(who))
            .flatten();
        if let Some(pending) = pending {
            let kind = pending["kind"].as_str().unwrap_or("");
            let lane = pending["lane"].as_str().unwrap_or("");
            self.note_link(
                link,
                json!({
                    "action": "portal.activate.key.started",
                    "summary": format!("{who} started registering a passkey \
                                        while activating"),
                    "detail": {
                        "kind": if kind.is_empty() { "any" } else { kind },
                        "lane": lane_or_primary(lane),
                    },
                }),
            );
            return step(self.key_view(link, &pending, totp));
        }
        let why = why(&begun.value, "it was refused.");
        if !password {
            let said = format!(
                "A passkey cannot be set up here: {why} Set a password \
                 instead."
            );
            return self.setup_refused(link, codes::STS_PORTAL_0101, said);
        }
        tracing::warn!(
            "{}portal: a security key was asked for while activating \
             \"{who}\" and could not be started ({why}). The activation goes \
             on without it rather than being refused.",
            tag(codes::STS_PORTAL_0100)
        );
        let warning = format!(
            "The passkey could NOT be set up: {why} Everything else is set \
             up, and you can create one on your Passkeys page after you sign \
             in."
        );
        self.after_key(link, held, false, totp, &warning)
    }

    // The app's step where one was asked for, else the end.
    fn after_key(
        &self,
        link: &Link<'_>,
        held: Held,
        key: bool,
        totp: bool,
        warning: &str,
    ) -> Out {
        let credentials = &self.shared.deps.credentials;
        if !totp || !credentials.totp().offered() {
            return self.finish(link, held, key, false, warning);
        }
        let who = &link.who;
        let base = link.asked.base;
        let begun = credentials.begin_totp_enrolment(who, base);
        let enrolment = if begun.ok() {
            self.totp_setup(who, base)
        } else {
            Json::Null
        };
        if !enrolment.is_null() {
            self.note_link(
                link,
                json!({
                    "action": "portal.activate.mfa.started",
                    "summary": format!("{who} started setting up an \
                        authenticator app while activating"),
                }),
            );
            return step(json!({
                "step": "totp", "user": who, "token": link.token,
                "passkey": key, "enrolment": enrolment, "warning": warning,
            }));
        }
        let why = why(&begun.value, "it was refused.");
        tracing::warn!(
            "{}portal: an authenticator app was asked for while activating \
             \"{who}\" and could not be started ({why}). The activation \
             finishes without it rather than being refused.",
            tag(codes::STS_PORTAL_0009)
        );
        let lead = if warning.is_empty() {
            String::new()
        } else {
            format!("{warning} ")
        };
        let warning = format!(
            "{lead}The authenticator app could NOT be set up: {why} \
             Everything else is set up, and you can add one from your \
             account pages after you sign in."
        );
        self.finish(link, held, key, false, &warning)
    }

    // THE ONE PLACE AN ACTIVATION FINISHES: the link spent, and *account
    // ready*.
    fn finish(
        &self,
        link: &Link<'_>,
        held: Held,
        key: bool,
        totp: bool,
        warning: &str,
    ) -> Out {
        let deps = &self.shared.deps;
        let who = &link.who;
        let has = self.held_by(who);
        let password = has["password"] == json!(true);
        let second =
            key && password && has["mfaKeys"].as_i64().unwrap_or(0) > 0;
        deps.credentials
            .note_activation_recovery(&deps.signin.webauthn, who);
        deps.credentials.consume_activation(who);
        held.spent();
        self.note_link(
            link,
            json!({
                "action": "portal.activate",
                "summary": format!("{who} completed account setup"),
                "detail": { "password": password, "passkey": key,
                            "totp": totp, "backupCodes": 0 },
            }),
        );
        if password {
            self.changed(
                who,
                json!({
                    "credentialType": "password", "changeType": "create",
                    "via": VIA,
                    "reasonAdmin": format!("{who} set a password when \
                        activating their account."),
                    "reasonUser": "You set a password for your new account.",
                }),
            );
        }
        if totp {
            self.changed(
                who,
                json!({
                    "credentialType": "app", "changeType": "create",
                    "via": VIA,
                    "reasonAdmin": format!("{who} set up an authenticator \
                        app when activating their account."),
                    "reasonUser": "You set up an authenticator app.",
                }),
            );
        }
        step(json!({
            "step": "ready", "password": password, "passkey": key,
            "secondStep": second, "withTotp": totp, "warning": warning,
            "signIn": self.sign_in_href(),
        }))
    }

    // `signInHref()`: where realms are used, the default one is named, or
    // the portal asks which.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn sign_in_href(&self) -> String {
        let registry = &self.shared.deps.registry;
        let id = realm::current_id();
        if id == realm::DEFAULT_ID && registry.active() {
            format!("/portal?realm={id}")
        } else {
            "/portal".to_string()
        }
    }
}

// `wantsPasskey()`: the older form's `key_role` as well.
fn wants_key(asked: &Asked<'_>) -> bool {
    matches!(asked.said("passkey").as_str(), "1" | "true" | "on" | "yes")
        || matches!(asked.said("key_role").as_str(), "primary" | "mfa")
}
