// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A FORGOTTEN PASSWORD: the link asked for (`mail_uses.requestReset()`,
//! `POST /account-api/forgot-password`) and the link spent
//! (`portal/account_reset.ts`).
//!
//! * WHOEVER ASKS LEARNS NOTHING of whether there is such an account. The
//!   answer goes before the account is looked for, so it is one answer in its
//!   time as well as in its words; what came of it is on the audit row.
//! * THE LINK IS CLAIMED BEFORE THE PASSWORD IS WRITTEN and given back
//!   unless the request finishes, so of two requests, at one node or at two,
//!   one sets a password.
//! * IT SIGNS NOBODY IN and gives nobody their account back: one that is
//!   disabled, or inactive, is as it was.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{json, Value as Json};
use sts_cluster::scheduler::Claim;
use sts_core::errors::{self, codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_credentials::credentials::{ResetLink, RESERVED_REFUSAL};
use sts_credentials::Verdict;
use sts_mail::channel::SendRequest;
use sts_mail::uses::MailUses;
use sts_mgmt_api::account::{refuse, Asked, Out};

use super::secrets::{detail, why};
use super::Account;
use crate::family::{asked_of_the_cluster, Shared};

/// The one sentence for every way a reset link can fail.
const REFUSED: &str = "This password reset link is not valid. It may have \
     expired, it may already have been used, or it may never have been \
     issued. Ask for a new one on the \"Forgot your password?\" page where \
     it is offered, or ask whoever manages your account.";
const NOT_OFFERED: &str = "A forgotten password cannot be reset from here. \
     Ask whoever manages your account.";
const DOOR: &str = "password-reset";
const FORM: &str = "the forgot-password form";
const RESET_PATH: &str = "/portal/reset-password";
/// The most of a name that is looked for.
const LONGEST_NAME: usize = 256;

fn refused_link(status: StatusCode, code: ErrorCode, why: &str) -> Out {
    let many = status == StatusCode::TOO_MANY_REQUESTS;
    refuse(
        status.as_u16(),
        code,
        why.to_string(),
        json!({ "view": { "refused": why, "tooMany": many } }),
    )
}

/// The claimed link, given back unless the request finished.
struct Claimed<'a> {
    account: &'a Account,
    claim: Claim,
    spent: bool,
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        if !self.spent {
            let credentials = &self.account.shared.deps.credentials;
            asked_of_the_cluster(credentials.release_link(&self.claim));
        }
    }
}

struct Link<'a> {
    asked: &'a Asked<'a>,
    who: String,
    token: String,
}

impl Account {
    // ----- asking for one --------------------------------------------------

    fn forgot_view(&self) -> Json {
        let needs = needs_recovery_code(&self.shared);
        json!({ "threeFields": needs })
    }

    fn not_offered(&self) -> Out {
        refuse(
            StatusCode::NOT_FOUND.as_u16(),
            codes::STS_MAIL_0033,
            NOT_OFFERED.to_string(),
            json!({ "view": { "notOffered": NOT_OFFERED } }),
        )
    }

    /// `GET /account-api/forgot-password`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn forgot_password(&self) -> Out {
        if !self.shared.deps.mail.offers_reset(&self.shared.deps.mode) {
            return self.not_offered();
        }
        Out::ok(self.forgot_view())
    }

    /// `POST /account-api/forgot-password`: one answer, before the account
    /// is looked for.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn ask_for_reset(&self, asked: &Asked<'_>) -> Out {
        if !self.shared.deps.mail.offers_reset(&self.shared.deps.mode) {
            return self.not_offered();
        }
        let ask = ResetAsk {
            account: asked.said("account").trim().to_string(),
            address: asked.said("address").trim().to_string(),
            code: asked.said("code"),
        };
        let bucket = ask.account.to_lowercase();
        let allowed = self.attempt_for("forgot-password", asked, &bucket);
        if !allowed.ok() {
            let why = detail(&allowed);
            let mut view = self.forgot_view();
            view["tooMany"] = json!(why);
            return refuse(
                StatusCode::TOO_MANY_REQUESTS.as_u16(),
                allowed.code.unwrap_or(codes::STS_HTTP_0017),
                why,
                json!({ "view": view }),
            );
        }
        let mut view = self.forgot_view();
        view["note"] = json!(self.said("", "portalMail.forgot.answer"));
        let shared = self.shared.clone();
        let from = asked.address.to_string();
        // Not part of this request, which is answered without it.
        let work = async move {
            let units = shared.deps.units.clone();
            let of = shared.clone();
            let decided =
                shared.waiting(from, move || request_reset(&of, &ask));
            let ended =
                units.run("a password reset asked for", decided, |d| d.is_ok());
            use sts_core::unit::Ended;
            match ended.await {
                Ended::Committed(Ok(())) => {}
                Ended::Committed(Err(why)) | Ended::RolledBack(Err(why)) => {
                    tracing::error!("portal: a reset link was not made: {why}");
                }
                Ended::RolledBack(Ok(())) => {}
                Ended::Refused(_, why) => {
                    tracing::warn!("portal: a reset link was not made: {why}");
                }
            }
        };
        sts_core::unit::background(
            "the request was answered before the account was looked for",
            realm::run(realm::current(), work),
        );
        Out::ok(json!({ "ok": true, "view": view }))
    }

    // ----- spending one ----------------------------------------------------

    // How often it was tried, counted for the whole cluster.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn attempt_for(
        &self,
        what: &str,
        asked: &Asked<'_>,
        who: &str,
    ) -> Verdict {
        let limits = &self.shared.deps.limits;
        let limit = Default::default();
        asked_of_the_cluster(limits.attempt_shared(
            what,
            asked.address,
            who,
            &limit,
        ))
    }

    fn form_view(&self, link: &Link<'_>) -> Json {
        let rules = self.password_rules(&link.who);
        json!({ "username": link.who, "token": link.token,
                "base": link.asked.base,
                "rules": { "enforced": rules.enforced,
                           "rules": rules.rules } })
    }

    fn note_refused(&self, link: &Link<'_>, code: ErrorCode, row: Json) {
        let mut row = row;
        row["action"] = json!("portal.password-reset.refused");
        row["actor"] = json!(link.who);
        row["outcome"] = json!("failure");
        row["errorCode"] = json!(code.as_str());
        self.record(link.asked, row);
    }

    // What both operations ask first: the limit on guesses, then the link.
    fn reset_link(&self, link: &Link<'_>) -> Result<ResetLink, Out> {
        let allowed = self.attempt_for(DOOR, link.asked, &link.who);
        if !allowed.ok() {
            return Err(refused_link(
                StatusCode::TOO_MANY_REQUESTS,
                allowed.code.unwrap_or(codes::STS_PORTAL_0070),
                &detail(&allowed),
            ));
        }
        let credentials = &self.shared.deps.credentials;
        let checked = credentials.check_password_reset(&link.who, &link.token);
        checked.map_err(|no| {
            let code = no.code.unwrap_or(codes::STS_PORTAL_0071);
            tracing::info!(
                "portal: a password reset link was refused for \"{}\" ({}).",
                link.who,
                no.reason()
            );
            self.note_refused(
                link,
                code,
                json!({ "summary": "a password reset link was refused",
                        "detail": { "reason": no.reason() } }),
            );
            refused_link(StatusCode::BAD_REQUEST, code, REFUSED)
        })
    }

    /// `GET /account-api/reset-password`: the form, for a link that holds.
    /// Nothing is spent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn open_reset(&self, asked: &Asked<'_>) -> Out {
        let link = Link {
            asked,
            who: asked.asked("user").trim().to_string(),
            token: super::link_token(asked),
        };
        match self.reset_link(&link) {
            Ok(_) => Out::ok(self.form_view(&link)),
            Err(out) => out,
        }
    }

    /// `POST /account-api/reset-password`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn spend_reset(&self, asked: &Asked<'_>) -> Out {
        let link = Link {
            asked,
            who: asked.said("user").trim().to_string(),
            token: asked.said("token"),
        };
        self.spent_reset(&link).unwrap_or_else(|out| out)
    }

    fn spent_reset(&self, link: &Link<'_>) -> Result<Out, Out> {
        let deps = &self.shared.deps;
        let (who, asked) = (link.who.as_str(), link.asked);
        let held = self.reset_link(link)?;
        // Before the link is claimed: nobody else's request waits for what
        // another service takes to answer.
        super::screened_new(deps, asked);
        let door = if held.source == "self" {
            DOOR
        } else {
            "admin-reset"
        };
        let _chosen = self.chosen(who);
        self.may_recover(link, door)?;
        let view = self.form_view(link);
        let no = |code: ErrorCode, why: &str| {
            let view = json!({ "view": view.clone() });
            refuse(400, code, why.to_string(), view)
        };
        let password = asked.said("password");
        let wrong = if password.is_empty() {
            "Type a new password, twice."
        } else if password != asked.said("confirm") {
            "The two passwords do not match."
        } else if password == RESERVED_REFUSAL {
            "That password is reserved and is refused at every sign-in, so \
             it cannot be yours."
        } else {
            ""
        };
        if !wrong.is_empty() {
            return Err(no(codes::STS_PORTAL_0072, wrong));
        }
        let mut claimed = self.claimed_reset(link, &held)?;
        let own = json!({ "initiatingEntity": "user" });
        let credentials = &deps.credentials;
        let set = credentials.set_password(who, &password, &own);
        let set = set.unwrap_or_else(|e| {
            Verdict::of(json!({ "ok": false, "errors": [e] }))
        });
        if !set.ok() {
            let code = set.code.unwrap_or(codes::STS_PORTAL_0073);
            let said = why(&set.value, "The password could not be set.");
            return Err(no(code, &said));
        }
        // The recovery before the link is spent (#962): the password would
        // sign in with nothing pending otherwise.
        let rules = &deps.signin.webauthn;
        if credentials.recovery_hold_required(rules, who)
            && !credentials.note_recovery(rules, who, door)
        {
            return Err(self.not_recovered(link, door, &view));
        }
        if !credentials.finish_password_reset(who, &held) {
            // An administrator took the password away again meanwhile: the
            // one just set goes too, and their link is the one that counts.
            credentials.remove_password(who);
            let code = codes::STS_AUTHN_0183;
            self.note_refused(
                link,
                code,
                json!({ "summary": "a password reset link was refused: \
                            another was issued while it was spent",
                        "detail": { "reason": "replaced" } }),
            );
            return Err(refused_link(StatusCode::BAD_REQUEST, code, REFUSED));
        }
        claimed.spent = true;
        credentials.set_password_reset_required(who, false);
        self.reset_done(link);
        let start = self.sign_in_href();
        Ok(Out::ok(json!({ "ok": true,
            "view": { "done": true, "signIn": start } })))
    }

    // The recovery question (#724), before the link is claimed.
    fn may_recover(&self, link: &Link<'_>, door: &str) -> Result<(), Out> {
        let deps = &self.shared.deps;
        let who = link.who.as_str();
        let covered = deps.credentials.holds_passkey(who);
        let refused = deps.signin.webauthn.recovery_refusal(&json!({
            "username": who, "door": door, "at": "door",
            "covered": covered }));
        let Some(refused) = refused else {
            return Ok(());
        };
        let code = refused["code"].as_str().and_then(errors::known);
        let code = code.unwrap_or(codes::STS_AUTHN_0380);
        self.record(
            link.asked,
            json!({ "action": "authn.recovery.refused",
                "errorCode": code.as_str(), "actor": who, "target": who,
                "outcome": "failure",
                "summary": format!("a password reset link of {who} was \
                    refused: the passkey policy does not let it recover this \
                    account"),
                "detail": { "door": door, "reason": refused["reason"] } }),
        );
        let why = refused["why"].as_str().unwrap_or("");
        Err(refused_link(StatusCode::FORBIDDEN, code, why))
    }

    fn claimed_reset(
        &self,
        link: &Link<'_>,
        held: &ResetLink,
    ) -> Result<Claimed<'_>, Out> {
        let credentials = &self.shared.deps.credentials;
        let spend =
            credentials.spend_password_reset(&link.who, &link.token, held);
        match asked_of_the_cluster(spend) {
            Ok(claim) => Ok(Claimed {
                account: self,
                claim,
                spent: false,
            }),
            Err(no) => {
                let code = no.code.unwrap_or(codes::STS_AUTHN_0183);
                self.note_refused(
                    link,
                    code,
                    json!({ "summary": "a link was refused: another request \
                                is spending it or has spent it",
                            "detail": { "reason": no.reason() } }),
                );
                Err(refused_link(StatusCode::BAD_REQUEST, code, REFUSED))
            }
        }
    }

    // The recovery could not be written: the password goes, the link stays.
    fn not_recovered(&self, link: &Link<'_>, door: &str, view: &Json) -> Out {
        let who = link.who.as_str();
        let code = codes::STS_AUTHN_0382;
        let removed = self.shared.deps.credentials.remove_password(who);
        tracing::error!(
            "{}portal: the password of \"{who}\" was not kept, because the \
             recovery could not be recorded. The link can be used again. \
             The password just stored was {}removed.",
            tag(code),
            if removed.ok() { "" } else { "NOT " }
        );
        self.note_refused(
            link,
            code,
            json!({ "target": who,
                "summary": format!("a password reset link of {who} was not \
                    spent: the recovery could not be recorded, and the \
                    password was not kept"),
                "detail": { "door": door,
                    "removed": removed.value["removed"] == json!(true) } }),
        );
        refuse(
            500,
            code,
            "The password was not kept, because the recovery could not be \
             recorded. The link can be used again."
                .to_string(),
            json!({ "view": view }),
        )
    }

    // What follows a password that was kept.
    fn reset_done(&self, link: &Link<'_>) {
        let who = link.who.as_str();
        self.record(
            link.asked,
            json!({ "action": "portal.password-reset", "actor": who,
                "target": who,
                "summary":
                    format!("{who} chose a new password from a reset link") }),
        );
        let limits = &self.shared.deps.limits;
        asked_of_the_cluster(limits.succeeded_shared(
            DOOR,
            link.asked.address,
            who,
        ));
        self.changed(
            who,
            json!({ "credentialType": "password", "changeType": "create",
                "via": "portal",
                "reasonAdmin": format!("{who} set a new password from a \
                    password reset link."),
                "reasonUser": "You chose a new password." }),
        );
        tracing::info!(
            "portal: {who} set a new password from a reset link; the link is \
             spent."
        );
        // Every session ends (#2123): one that somebody opened with the old
        // password must not outlive the new one.
        let options = sts_logout::TerminateOptions {
            actor: who.to_string(),
            by: "a new password set from a password reset link (the portal)"
                .into(),
            channel: "portal".into(),
            initiating_entity: "user".into(),
            ..Default::default()
        };
        let ended = self.shared.deps.logout.terminate(who, &[], &options);
        if let Err(why) = ended {
            tracing::warn!(
                "{}portal: {who} set a new password from a reset link, and \
                 their other sessions could not be ended: {why}",
                tag(codes::STS_PORTAL_0638)
            );
        }
    }
}

// ----- the request itself, after its answer --------------------------------

/// What the forgot-password form was given.
struct ResetAsk {
    account: String,
    address: String,
    code: String,
}

/// `resetNeedsRecoveryCode()`.
fn needs_recovery_code(shared: &Shared) -> bool {
    let settings = &shared.deps.settings;
    settings.value_of("mail.resetRequiresBackupCode").as_bool()
}

/// `requestReset()`: a link mailed to the address of the entry where
/// everything holds; what came of it is for the audit row alone.
fn request_reset(shared: &Arc<Shared>, ask: &ResetAsk) {
    let asked: String = ask.account.chars().take(LONGEST_NAME).collect();
    let (code, said) = match mailed_reset(shared, ask, &asked) {
        Ok(()) => (None, "mailed".to_string()),
        Err((code, why)) => (Some(code), why),
    };
    let mut row = json!({
        "action": "mail.reset-requested", "target": asked,
        "outcome": if code.is_some() { "refused" } else { "success" },
        "protocol": "Mail", "channel": "http",
        "summary": format!("a self-service password reset was asked for \
                            \"{asked}\": {said}"),
        "detail": { "via": FORM } });
    if let Some(code) = code {
        row["errorCode"] = json!(code.as_str());
    }
    shared.deps.audit.audit(&row);
}

type Refused = (ErrorCode, String);

// The account that is meant: by its address only where no recovery code is
// asked for, and then the first that has it.
fn account_of(shared: &Shared, asked: &str, by_address: bool) -> String {
    let found = shared.door.read(|tree, r| {
        let first = (by_address && asked.contains('@'))
            .then(|| tree.people_with_mail(r, asked).into_iter().next())
            .flatten();
        let entry = first.or_else(|| {
            tree.locate(r, asked)
                .filter(|e| tree.is_person_dn(r, &e.dn))
        });
        entry.map(sts_directory::Directory::person_name_of)
    });
    found.flatten().unwrap_or_default()
}

fn mailed_reset(
    shared: &Arc<Shared>,
    ask: &ResetAsk,
    asked: &str,
) -> Result<(), Refused> {
    let deps = &shared.deps;
    let no = |code: ErrorCode, why: &str| Err((code, why.to_string()));
    let needs_code = needs_recovery_code(shared);
    if asked.is_empty() {
        return no(codes::STS_MAIL_0012, "no such account");
    }
    let who = account_of(shared, asked, !needs_code);
    if who.is_empty() {
        return no(codes::STS_MAIL_0012, "no such account");
    }
    let credentials = &deps.credentials;
    if credentials.account_disabled(&who) {
        return no(codes::STS_MAIL_0030, "the account is disabled");
    }
    // Before a recovery code is spent or anything is mailed (#724).
    let rules = &deps.signin.webauthn;
    rules.select(&who, "");
    let refused = rules.recovery_refusal(&json!({ "username": who,
        "door": "forgot-password", "at": "door",
        "covered": credentials.holds_passkey(&who) }));
    sts_credentials::webauthn::policy::clear_selection();
    if let Some(refused) = refused {
        let code = refused["code"].as_str().and_then(errors::known);
        return no(
            code.unwrap_or(codes::STS_AUTHN_0380),
            "the passkey policy lets only an operator recover this account",
        );
    }
    let to = deps.mail.mail.recipient(&who);
    let Some(to) = to.filter(|to| !to.address.is_empty()) else {
        return no(codes::STS_MAIL_0011, "the account has no address");
    };
    let verified = needs_code
        || deps
            .settings
            .value_of("mail.resetRequiresVerifiedAddress")
            .as_bool();
    if verified && !to.verified {
        return no(codes::STS_MAIL_0011, "the address is not verified");
    }
    if needs_code {
        spend_recovery_code(shared, ask, &who, &to.address)?;
    }
    let issued = credentials.issue_password_reset(&who, true);
    if !issued.ok() {
        let why = why(&issued.value, "");
        let said = format!("no link could be issued: {why}");
        return Err((codes::STS_MAIL_0030, said));
    }
    let by = if needs_code {
        "requestedBy.recoveryCode"
    } else {
        "requestedBy.signInScreen"
    };
    let lives = deps.settings.value_of("security.passwordResetTtlMinutes");
    let link = format!(
        "{RESET_PATH}?user={}#token={}",
        sts_mail::uses::encode_component(&who),
        issued.value["token"].as_str().unwrap_or("")
    );
    let sent = deps.mail.mail.send(&SendRequest::from_json(&json!({
        "username": who, "template": "password-reset",
        "values": { "username": who, "requestedBy": MailUses::said(by, None),
                    "expiresMinutes": lives.as_int().to_string() },
        "links": { "link": link }, "via": FORM, "actor": who })));
    if !sent.ok {
        let code = sent.refused.first().map(|one| one.code);
        let why = sent.error.unwrap_or_default();
        return Err((
            code.unwrap_or(codes::STS_MAIL_0001),
            format!("not mailed: {why}"),
        ));
    }
    deps.mail.mail.send_after_commit(sent.queued);
    deps.signin.facts.recovery_activated(&json!({
        "username": who, "initiatingEntity": "user", "via": "portal",
        "mailed": true,
        "reasonAdmin": format!("{who} started account recovery with a \
            self-service password reset link, mailed to the address on \
            their entry."),
        "reasonUser": "You asked for a password reset link." }));
    Ok(())
}

// `mail.resetRequiresBackupCode`: the address the account has, and one of
// its recovery codes, which is spent.
fn spend_recovery_code(
    shared: &Arc<Shared>,
    ask: &ResetAsk,
    who: &str,
    address: &str,
) -> Result<(), Refused> {
    let deps = &shared.deps;
    let no = |code: ErrorCode, why: &str| Err((code, why.to_string()));
    let given = ask.address.to_lowercase();
    if given.is_empty() || given != address.to_lowercase() {
        let why = "the address given is not the account's";
        return no(codes::STS_MAIL_0036, why);
    }
    let credentials = &deps.credentials;
    let left = credentials.backup_code_status(who);
    if left["remaining"].as_i64().unwrap_or(0) < 1 {
        let why = "the account holds no unused recovery code";
        return no(codes::STS_MAIL_0037, why);
    }
    let spent = match credentials.find_backup_code(who, &ask.code) {
        Ok(found) => asked_of_the_cluster(credentials.spend_backup_code(found)),
        Err(refused) => refused,
    };
    if !spent.ok() {
        // The name and the address were right, so whoever owns the address
        // is told that somebody tried, once an hour at most.
        let now = chrono::Utc::now();
        let hour = now.format("%Y-%m-%dT%H");
        let sent = deps.mail.mail.send(&SendRequest::from_json(&json!({
            "username": who, "template": "reset-refused-attempt",
            "values": { "username": who,
                        "when": { "date": now.timestamp_millis() } },
            "dedupKey": format!("reset-refused:{hour}"),
            "via": FORM, "actor": "" })));
        deps.mail.mail.send_after_commit(sent.queued);
        let reason = spent.reason();
        let why = format!("the recovery code is not right ({reason})");
        return Err((codes::STS_MAIL_0035, why));
    }
    deps.signin.facts.recovery_information_changed(&json!({
        "username": who, "initiatingEntity": "user", "via": "portal",
        "reasonAdmin": format!("{who} spent a recovery code on the \
            forgot-password form; {} remain.", spent.value["remaining"]),
        "reasonUser": "You used one of your recovery codes." }));
    Ok(())
}
