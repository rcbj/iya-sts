// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SIGNING IN WITH A WALLET (`oid4vc/vc_signin.ts`), behind `/authn-api`'s
//! wallet operations: a sign-in, a second factor, and the enrolment of a
//! self-issued key from a session somebody holds already.
//!
//! What a transaction is, and who may finish it, is `sts-oid4vc`'s
//! (`vp_answer::admitted()` and `complete()`); what follows, `sts-authn-api`'s
//! (`flow/wallet.rs`). Here is what a page is told, and in which words.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use serde_json::{json, Map, Value as Json};
use sts_authn_api::flow::wallet::{WalletEvidence, WalletRefused};
use sts_authn_api::flow::{Answer, Call, SignIn};
use sts_authn_api::ports::{WalletAsked, WalletOperation, WalletPages};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::sentence::{Param, Sentence};
use sts_core::settings::SettingValue;
use sts_mgmt_api::identity_verifications::Verified;
use sts_oid4vc::js;
use sts_oid4vc::offers::{key_of, random_id};
use sts_oid4vc::ports::{RealmDids as _, Settings as _};
use sts_oid4vc::siop::{NewSubject, Proof};
use sts_oid4vc::vp_answer::{
    admitted, complete, Person, Proved, Refused, Returned, Returning,
    TransactionStore,
};
use sts_oid4vc::vp_request::{
    self, dc_api_request, request_query, wallet_scheme, NewSignIn,
    ResponseType, Transaction, Wallet,
};
use sts_oid4vc::{VcError, VcResult};

use super::person_dids::Turn;
use super::{now_ms, Vc};

/// What the audit log and the sessions page call a sign-in with a
/// credential.
const VIA: &str = "OpenID4VP (a wallet)";
/// And one with a self-issued ID Token.
const VIA_SELF_ISSUED: &str = "SIOPv2 (a self-issued ID)";
/// The cookie that ties a sign-in to the browser that started it.
const BINDING_COOKIE: &str = "sts_wallet_binding";
const WALLET_PATH: &str = "/authn/wallet";
const WAIT_PATH: &str = "/authn/wallet/wait";
/// The portal's page an enrolment was started from.
const ENROL_HOME: &str = "/portal/self-issued";

/// `vc_signin.ts`'s operations.
pub(super) struct SignInDoor {
    pub vc: Weak<Vc>,
    pub signin: Arc<SignIn>,
}

impl WalletPages for SignInDoor {
    fn answer<'a>(
        &'a self,
        act: WalletOperation,
        call: &'a Call,
        asked: &'a WalletAsked,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
        Box::pin(async move {
            let Some(vc) = self.vc.upgrade() else {
                let gone = VcError::new("the Verifier is not running");
                return failed(&gone, true);
            };
            let hides = vc.shared.deps.mode.hides_failure_detail();
            let one = Asked {
                vc,
                signin: &self.signin,
                call,
                asked,
            };
            let done = match act {
                WalletOperation::StartView => one.start_view().await,
                WalletOperation::Start => one.start().await,
                WalletOperation::WaitView => one.wait_view().await,
                WalletOperation::Status => one.status().await,
                WalletOperation::DcApi => one.dc_api().await,
            };
            done.unwrap_or_else(|e| failed(&e, hides))
        })
    }
}

/// `failed()`.
fn failed(e: &VcError, hides: bool) -> Answer {
    let code = e.code.unwrap_or(codes::STS_VC_0067);
    tracing::error!("{}oid4vp-signin: {}", tag(code), e.message);
    let why = if hides {
        said("refusals.wallet.notCompleted")
    } else {
        Sentence::plain(e.message.as_str())
    };
    refusal(500, code, why, None)
}

fn said(key: &str) -> Sentence {
    Sentence::say(key, &[])
}

/// `refuse()`.
fn refusal(
    status: u16,
    code: ErrorCode,
    why: Sentence,
    view: Option<Json>,
) -> Answer {
    let mut body = json!({ "ok": false, "next": "refused", "errors": [] });
    Sentence::put(&[why], &mut body);
    if let Some(view) = view {
        body["view"] = view;
    }
    Answer::json(status, body).marked(code)
}

/// `contextOf()`: what the wallet is asked for.
#[derive(Default)]
struct Context {
    /// The pending sign-in, where there still is one.
    record: Option<Json>,
    /// The second-factor step, or empty.
    mfa: String,
    enrol: bool,
}

impl Context {
    fn enrolment(id: &str) -> Context {
        let record = json!({ "id": id, "protocol": "self-issued enrolment" });
        Context {
            record: (!id.is_empty()).then_some(record),
            mfa: String::new(),
            enrol: true,
        }
    }

    fn member(&self, name: &str) -> String {
        js::or_empty(self.record.as_ref().and_then(|one| one.get(name)))
    }

    /// `backOf()`.
    fn back(&self) -> (String, &'static str) {
        let id = self.member("id");
        if self.enrol {
            (ENROL_HOME.to_string(), "portal")
        } else if id.is_empty() {
            (String::new(), "none")
        } else {
            (format!("/authn/login?authn={}", encoded(&id)), "screen")
        }
    }

    /// `refusedView()`.
    fn refused(&self, heading: &str, more: Json) -> Json {
        let key = format!("refusals.wallet.heading.{heading}");
        let heading = said(&key);
        let (back, kind) = self.back();
        let mut view = json!({ "wallet": "refused",
            "heading": heading.text(), "headingMessage": heading.message(),
            "retry": "", "checks": [], "verdict": "",
            "back": back, "backKind": kind });
        for (name, value) in more.as_object().into_iter().flatten() {
            view[name] = value.clone();
        }
        view
    }

    fn kind(&self, self_issued: bool) -> &'static str {
        match (self.enrol, self_issued) {
            (true, _) => "enrol",
            (_, true) => "selfIssued",
            _ => "wallet",
        }
    }
}

fn encoded(text: &str) -> String {
    sts_credentials::totp::encode_uri_component(text)
}

/// `tagOf()`: what a transaction is called in a log.
fn tag_of(state: &str) -> VcResult<String> {
    let digest = key_of(state)?;
    Ok(format!("#{}", digest.get(..10).unwrap_or("")))
}

/// What `startable()` allows.
struct Startable {
    context: Context,
    self_issued: bool,
    /// Whom a key is enrolled for, or empty.
    enrol: String,
}

/// What a browser that comes back says.
struct Back {
    state: String,
    authn: String,
    mfa: String,
    enrol: bool,
    /// The code the wallet's own browser came back with.
    response_code: Option<String>,
}

/// One request.
struct Asked<'a> {
    vc: Arc<Vc>,
    signin: &'a SignIn,
    call: &'a Call,
    asked: &'a WalletAsked,
}

impl Asked<'_> {
    fn on(&self, key: &str) -> bool {
        let settings = &self.vc.shared.deps.settings;
        settings.value_of(key) == SettingValue::Bool(true)
    }

    fn seconds(&self, key: &str) -> i64 {
        self.vc.shared.deps.settings.number(key)
    }

    /// `personOf()`: who is signed in here now.
    fn person(&self) -> String {
        let session =
            self.signin.sessions.session_of(&self.call.request, false);
        let Some(session) = session else {
            return String::new();
        };
        if session.get("authenticated") == Some(&Json::Bool(false)) {
            return String::new();
        }
        js::or_empty(session.pointer("/user/username"))
    }

    /// Which of this browser's accounts is meant.
    fn hint(&self, username: &str) {
        let hint = json!({ "loginHint": username });
        self.signin.sessions.hint_account(&self.call.request, &hint);
    }

    fn origin(&self) -> VcResult<String> {
        let url = url::Url::parse(&self.call.base)
            .map_err(|e| VcError::new(format!("the base URL: {e}")))?;
        Ok(url.origin().ascii_serialization())
    }

    /// `bindingOf()`.
    fn binding(&self) -> String {
        let cookies = sts_authn::cookie::cookies_of(&self.call.request.cookie);
        let value = js::or_empty(cookies.get(BINDING_COOKIE));
        let fits = (32..=64).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b));
        if fits {
            value
        } else {
            String::new()
        }
    }

    fn context(&self, authn: &str, mfa: &str, enrol: bool) -> Context {
        if enrol {
            return Context::enrolment(authn);
        }
        if !mfa.is_empty() {
            let step = self.signin.mfa_step_for(mfa, "");
            return Context {
                record: step.and_then(|mut one| {
                    Some(one["authn"].take()).filter(|one| one.is_object())
                }),
                mfa: mfa.to_string(),
                enrol: false,
            };
        }
        Context {
            record: self.signin.pending_for(authn),
            ..Context::default()
        }
    }

    /// `languageOf()`.
    fn with_language(&self, mut body: Json, ctx: &Context, who: &str) -> Json {
        body["uiLocales"] = json!(ctx.member("uiLocales"));
        if !who.is_empty() {
            let own = self.signin.facts.preferred_language_of(who);
            if let Some(own) = own.filter(|one| !one.is_null()) {
                body["preferredLanguage"] = own;
            }
        }
        body
    }

    fn redirect(&self, target: &str) -> Answer {
        let location = self.signin.location_of(self.call, target);
        let body = json!({ "ok": true, "next": "redirect",
                           "location": location });
        Answer::json(200, body)
    }

    /// `closed()`.
    fn closed(&self, ctx: &Context) -> Answer {
        tracing::info!("oid4vp-signin: refused because oid4vp.signIn is off.");
        refusal(
            403,
            codes::STS_VC_0052,
            said("refusals.wallet.signInOff"),
            Some(ctx.refused("signInOff", Json::Null)),
        )
    }

    /// `startable()`: whether what was asked may be started, and what it is.
    async fn startable(
        &self,
        query: &Map<String, Json>,
    ) -> VcResult<Result<Startable, Answer>> {
        let named = |name: &str| js::or_empty(query.get(name));
        let self_issued = named("siop") == "1";
        let from_portal = Context::enrolment("");
        let mut enrol = String::new();
        if named("enrol") == "1" {
            let hint = named("login_hint");
            if !hint.is_empty() {
                self.hint(&hint);
            }
            enrol = self.person();
            if !self_issued || enrol.is_empty() || !named("mfa").is_empty() {
                return Ok(Err(refusal(
                    403,
                    codes::STS_VC_0093,
                    said("refusals.wallet.enrolNeedsSession"),
                    Some(
                        from_portal
                            .refused("signInBeforeEnrolling", Json::Null),
                    ),
                )));
            }
        }
        let act = named("did_act");
        if !act.is_empty() {
            let problem = if enrol.is_empty() {
                let why = said("refusals.wallet.didActNeedsEnrolment");
                Some((codes::STS_VC_0093, why))
            } else {
                let (vc, who) = (self.vc.clone(), enrol.clone());
                let may = move || vc.shared.dids.may_act(&who, &act);
                let may = self.vc.blocking(&self.call.request.address, may);
                let may = may.await.map_err(VcError::new)?;
                may.err().map(|no| (no.code, no.error))
            };
            if let Some((code, why)) = problem {
                let more = json!({ "retry": ENROL_HOME });
                let view = from_portal.refused("didActNotStarted", more);
                return Ok(Err(refusal(403, code, why, Some(view))));
            }
        }
        let context = if enrol.is_empty() {
            self.context(&named("authn"), &named("mfa"), false)
        } else {
            from_portal
        };
        if !self.on("oid4vp.signIn")
            || (self_issued && !self.on("oid4vp.signInSelfIssued"))
        {
            return Ok(Err(self.closed(&context)));
        }
        if self_issued && !context.mfa.is_empty() {
            return Ok(Err(refusal(
                400,
                codes::STS_VC_0093,
                said("refusals.wallet.selfIssuedNotSecondFactor"),
                Some(context.refused("notSecondFactor", Json::Null)),
            )));
        }
        if enrol.is_empty() && context.record.is_none() {
            let nobody = Context::default();
            return Ok(Err(refusal(
                400,
                codes::STS_VC_0053,
                said("refusals.wallet.nothingWaiting"),
                Some(nobody.refused("nothingWaiting", Json::Null)),
            )));
        }
        Ok(Ok(Startable {
            context,
            self_issued,
            enrol,
        }))
    }

    /// `startView()`.
    async fn start_view(&self) -> VcResult<Answer> {
        let can = match self.startable(&self.asked.query).await? {
            Ok(can) => can,
            Err(refused) => return Ok(refused),
        };
        let ctx = &can.context;
        let body = json!({ "ok": true,
            "view": { "wallet": "start", "kind": ctx.kind(can.self_issued),
                      "secondFactor": !ctx.mfa.is_empty() },
            "csrf": self.asked.csrf });
        Ok(Answer::json(200, self.with_language(body, ctx, &can.enrol)))
    }

    /// `start()`.
    async fn start(&self) -> VcResult<Answer> {
        let query = &self.asked.body;
        let can = match self.startable(query).await? {
            Ok(can) => can,
            Err(refused) => return Ok(refused),
        };
        let deps = &self.vc.shared.deps;
        let random = self.vc.random();
        let mut ctx = can.context;
        if ctx.enrol {
            ctx = Context::enrolment(&format!(
                "enrol-{}",
                random_id(&random, 18)?
            ));
        }
        let asked = js::or_empty(query.get("wallet"));
        let accepts = deps.mode.accepts_unregistered_addresses();
        let wallet =
            vp_request::wallet_address(&*deps.settings, &asked, accepts);
        let wallet = match wallet {
            Ok(url) => Wallet {
                url,
                named: !asked.trim_end_matches('/').is_empty(),
                cross_device: self.on("oid4vp.signInCrossDevice"),
            },
            Err((code, url)) => {
                let key = "refusals.wallet.walletUrlNotListed";
                let why = Sentence::say(key, &[("url", Param::from(url))]);
                let view = ctx.refused("walletNotRegistered", Json::Null);
                return Ok(refusal(400, code, why, Some(view)));
            }
        };
        let binding = match self.binding() {
            held if held.is_empty() => random_id(&random, 32)?,
            held => held,
        };
        let did_act = js::or_empty(query.get("did_act"));
        let ttl_s = match self.seconds("oid4vp.signInTtlS") {
            seconds if seconds > 0 => seconds,
            _ => 300,
        };
        let authn_id = ctx.member("id");
        let sign_in = NewSignIn {
            authn_id: authn_id.clone(),
            mfa_id: ctx.mfa.clone(),
            binding_digest: key_of(&binding)?,
            complete_path: if ctx.enrol {
                format!("{WAIT_PATH}?enrol=1")
            } else if ctx.mfa.is_empty() {
                WAIT_PATH.to_string()
            } else {
                format!("{WAIT_PATH}?mfa={}", encoded(&ctx.mfa))
            },
            issuer_dids: self.realm_dids().await,
            formats: Vec::new(),
            response_mode: String::new(),
            ttl_ms: ttl_s * 1000,
            enrol: can.enrol.clone(),
            did_act,
            wallet,
        };
        let origin = self.origin()?;
        let made = self
            .vc
            .sign_in_request(&self.call.base, &origin, can.self_issued, sign_in)
            .await;
        let tx = match made {
            Ok(tx) => tx,
            Err(e) => {
                let code = e.code.unwrap_or(codes::STS_VC_0112);
                let key = "refusals.wallet.cannotSignRequest";
                let why = [("reason", Param::from(e.message))];
                let view = ctx.refused("cannotMakeRequest", Json::Null);
                return Ok(refusal(
                    500,
                    code,
                    Sentence::say(key, &why),
                    Some(view),
                ));
            }
        };
        tracing::info!(
            "oid4vp-signin: a wallet sign-in was started for a pending {}{}, \
             transaction {}.",
            if ctx.enrol {
                "enrolment".to_string()
            } else {
                format!("authentication ({})", ctx.member("protocol"))
            },
            if ctx.mfa.is_empty() {
                ""
            } else {
                ", as a second factor"
            },
            tag_of(&tx.state)?
        );
        let mode = &deps.mode;
        let go = format!(
            "{WAIT_PATH}{}authn={}&state={}{}{}",
            if mode.hides_step_ids() { '#' } else { '?' },
            encoded(&authn_id),
            encoded(&tx.state),
            if ctx.mfa.is_empty() {
                String::new()
            } else {
                format!("&mfa={}", encoded(&ctx.mfa))
            },
            if ctx.enrol { "&enrol=1" } else { "" }
        );
        let body = json!({ "ok": true, "next": "wait", "state": tx.state,
                           "go": go });
        let mut answer = Answer::json(200, body);
        answer.cookies.push(format!(
            "{BINDING_COOKIE}={binding}; Path=/; HttpOnly; SameSite=Lax; \
             Max-Age={ttl_s}{}",
            if self.on("global.https") {
                "; Secure"
            } else {
                ""
            }
        ));
        Ok(answer)
    }

    /// The DID this realm issues under, which an `ldp_vc` names. A realm
    /// with none is still asked for the other formats.
    async fn realm_dids(&self) -> Vec<String> {
        match self.vc.own_dids(&self.call.base).await {
            Ok(own) => vec![own.own()],
            Err(e) => {
                tracing::debug!("oid4vp-signin: no DID of its own: {e}");
                Vec::new()
            }
        }
    }

    /// `admitted()`: the transaction, and what it is for, where the browser
    /// that started it asks while there is something left to sign in to.
    fn admitted(
        &self,
        back: &Back,
    ) -> VcResult<Result<(Context, Transaction), Answer>> {
        let ctx = self.context(&back.authn, &back.mfa, back.enrol);
        if !self.on("oid4vp.signIn") {
            return Ok(Err(self.closed(&ctx)));
        }
        let person = self.enrolling(back);
        let binding = self.binding();
        let asked = Returning {
            authn_id: &back.authn,
            mfa_id: &back.mfa,
            binding: &binding,
            response_code: None,
            enrolling: person.as_deref(),
        };
        let store = &*self.vc.stores;
        let tx = match admitted(&back.state, &asked, store, now_ms())? {
            Ok((tx, _)) => tx,
            Err(refused) => {
                let not = self.not_admitted(&refused, &ctx);
                return Ok(Err(not.unwrap_or_else(|| {
                    let view = ctx.refused("nobodySignedIn", Json::Null);
                    refusal(403, refused.code, refused.sentence(), Some(view))
                })));
            }
        };
        if ctx.record.is_none() {
            let nobody = Context::default();
            return Ok(Err(refusal(
                400,
                codes::STS_VC_0053,
                said("refusals.wallet.requestExpired"),
                Some(nobody.refused("nothingToSignInTo", Json::Null)),
            )));
        }
        Ok(Ok((ctx, tx)))
    }

    /// Who is signed in here as the person a key is being enrolled for.
    fn enrolling(&self, back: &Back) -> Option<String> {
        if !back.enrol {
            return None;
        }
        let tx = TransactionStore::get(&*self.vc.stores, &back.state);
        if let Some(sign_in) = tx.and_then(|tx| tx.sign_in) {
            self.hint(&sign_in.enrol);
        }
        Some(self.person())
    }

    /// A refusal that is about the browser or the moment, not about the
    /// answer. `None` for one that is about the answer.
    fn not_admitted(&self, refused: &Refused, ctx: &Context) -> Option<Answer> {
        let key = refused.key.strip_prefix("refusals.wallet.")?;
        let nobody = Context::default();
        let (status, view) = match key {
            "neverStarted" => {
                let id = ctx.member("id");
                let plain = !ctx.enrol && ctx.mfa.is_empty() && !id.is_empty();
                let retry = if plain {
                    format!("{WALLET_PATH}?authn={}", encoded(&id))
                } else {
                    String::new()
                };
                let more = json!({ "retry": retry });
                (400, ctx.refused("noSuchSignIn", more))
            }
            "otherBrowser" => (403, nobody.refused("otherBrowser", Json::Null)),
            "alreadyUsed" => (400, ctx.refused("alreadyUsed", Json::Null)),
            "enrolSignedOut" => {
                let more = json!({ "retry": ENROL_HOME });
                (403, ctx.refused("signedOut", more))
            }
            "responseCodeMismatch" => {
                (403, ctx.refused("responseCodeNotThis", Json::Null))
            }
            "notFinishedTryShortly" => {
                (503, ctx.refused("tryShortly", Json::Null))
            }
            _ => return None,
        };
        Some(refusal(
            status,
            refused.code,
            refused.sentence(),
            Some(view),
        ))
    }

    /// `waitView()`.
    async fn wait_view(&self) -> VcResult<Answer> {
        let state = self.asked.state.clone();
        // The page's address names the transaction alone; what it is for is
        // the transaction's own.
        let known = TransactionStore::get(&*self.vc.stores, &state);
        let known = known.and_then(|tx| tx.sign_in);
        let back = Back {
            state,
            authn: known
                .as_ref()
                .map(|one| one.authn_id.clone())
                .unwrap_or_default(),
            mfa: known
                .as_ref()
                .map(|one| one.mfa_id.clone())
                .unwrap_or_default(),
            enrol: known.is_some_and(|one| !one.enrol.is_empty()),
            response_code: None,
        };
        let (ctx, tx) = match self.admitted(&back)? {
            Ok(found) => found,
            Err(refused) => return Ok(refused),
        };
        let Some(sign_in) = &tx.sign_in else {
            return Err(VcError::new("the transaction signs nobody in"));
        };
        let self_issued = tx.response_type == ResponseType::IdToken;
        let settings = &self.vc.shared.deps.settings;
        let base = &self.call.base;
        let scheme = wallet_scheme(&**settings, tx.response_type);
        let app = format!("{scheme}?{}", request_query(base, &tx, false));
        let wallet = &sign_in.wallet;
        let web = if wallet.url.is_empty() {
            String::new()
        } else {
            format!("{}?{}", wallet.url, request_query(base, &tx, true))
        };
        let (same_device, web) = if wallet.named && !web.is_empty() {
            (web, String::new())
        } else {
            (app.clone(), web)
        };
        let (back_to, back_kind) = ctx.back();
        let poll = match self.seconds("oid4vp.signInPollS") {
            seconds if seconds > 0 => seconds,
            _ => 3,
        };
        let view = json!({
            "wallet": "wait", "state": tx.state,
            "kind": ctx.kind(self_issued),
            "secondFactor": !ctx.mfa.is_empty(),
            "authn": ctx.member("id"), "mfa": ctx.mfa, "enrol": ctx.enrol,
            "dcRequest": dc_api_request(&tx),
            "sameDevice": same_device, "webWallet": web,
            "qr": if wallet.cross_device { app } else { String::new() },
            "expiresIn": seconds_left(&tx), "pollSeconds": poll,
            "protocol": ctx.member("protocol"), "verifier": tx.client_id,
            "back": back_to, "backKind": back_kind,
        });
        let body = json!({ "ok": true, "view": view,
                           "csrf": self.asked.csrf });
        Ok(Answer::json(
            200,
            self.with_language(body, &ctx, &sign_in.enrol),
        ))
    }

    /// What a poll, or the Digital Credentials API's page, says it is.
    fn back(&self) -> Back {
        let named = |name: &str| js::or_empty(self.asked.body.get(name));
        let code = self.asked.body.get("response_code");
        Back {
            state: self.asked.state.clone(),
            authn: named("authn"),
            mfa: named("mfa"),
            enrol: named("enrol") == "1",
            response_code: code.map(|one| js::or_empty(Some(one))),
        }
    }

    /// `status()`.
    async fn status(&self) -> VcResult<Answer> {
        let back = self.back();
        match self.admitted(&back)? {
            Ok((ctx, _)) => self.finish(&back, &ctx).await,
            Err(refused) => Ok(refused),
        }
    }

    /// `dcApi()`.
    async fn dc_api(&self) -> VcResult<Answer> {
        let mut back = self.back();
        // The answer is here, so nobody comes back with a code for it.
        back.response_code = None;
        let (ctx, tx) = match self.admitted(&back)? {
            Ok(found) => found,
            Err(refused) => return Ok(refused),
        };
        let origin = self.origin()?;
        let posted = &self.asked.origin;
        if *posted != origin {
            tracing::warn!(
                "{}oid4vp-signin: a Digital Credentials API answer for {} \
                 was posted from origin \"{posted}\", not \"{origin}\". \
                 Refused.",
                tag(codes::STS_VC_0074),
                tag_of(&tx.state)?
            );
            let key = "refusals.wallet.answerWrongOrigin";
            return Ok(refusal(
                403,
                codes::STS_VC_0074,
                Sentence::say(key, &[("origin", Param::from(origin))]),
                Some(ctx.refused("answerNotFromPage", Json::Null)),
            ));
        }
        let empty = |one: &&Json| match one {
            Json::String(text) => !text.trim().is_empty(),
            other => !other.is_null(),
        };
        let Some(response) = self.asked.body.get("response").filter(empty)
        else {
            return Ok(refusal(
                400,
                codes::STS_VC_0081,
                said("refusals.wallet.dcApiEmpty"),
                None,
            ));
        };
        let at = (self.call.base.as_str(), self.call.prefix.as_str());
        let of = (tx.state.as_str(), origin.as_str());
        if let Err(no) = self.vc.answer_dc_api(at, of, response).await? {
            let status = if no.code == codes::STS_VC_0063 {
                503
            } else {
                400
            };
            return Ok(refusal(
                status,
                no.code,
                Sentence::from(no.description),
                Some(ctx.refused("nobodySignedIn", Json::Null)),
            ));
        }
        self.finish(&back, &ctx).await
    }

    /// `finish()`: what the wallet's answer came to, once.
    async fn finish(&self, back: &Back, ctx: &Context) -> VcResult<Answer> {
        let person = self.enrolling(back);
        let binding = self.binding();
        let asked = Returning {
            authn_id: &back.authn,
            mfa_id: &back.mfa,
            binding: &binding,
            response_code: back.response_code.as_deref(),
            enrolling: person.as_deref(),
        };
        let store = &*self.vc.stores;
        let once = &self.vc.once;
        let done = complete(&back.state, &asked, store, once, now_ms()).await?;
        // Its verdict and its checks are in the transaction still.
        let Some(tx) = TransactionStore::get(store, &back.state) else {
            return Err(VcError::new("the transaction is gone"));
        };
        match done {
            Err(refused) => match self.not_admitted(&refused, ctx) {
                Some(answer) => Ok(answer),
                None => self.nobody(ctx, &tx, &refused),
            },
            Ok(Returned::Wait) => {
                let left = seconds_left(&tx);
                let body = json!({ "ok": true, "next": "wait",
                                   "expiresIn": left });
                Ok(Answer::json(200, body))
            }
            Ok(Returned::Proved(proved)) if proved.did_act().is_empty() => {
                self.enrol(ctx, &tx, proved).await
            }
            Ok(Returned::Proved(proved)) => {
                self.did_act(ctx, &tx, proved).await
            }
            Ok(Returned::SignedIn(one)) => {
                self.sign_in(ctx, &tx, one.person()).await
            }
        }
    }

    /// The wallet answered, and its answer signs nobody in.
    fn nobody(
        &self,
        ctx: &Context,
        tx: &Transaction,
        refused: &Refused,
    ) -> VcResult<Answer> {
        let self_issued = tx.response_type == ResponseType::IdToken;
        let why = refused.sentence();
        if ctx.enrol {
            let who = tx.sign_in.as_ref().map_or("", |one| one.enrol.as_str());
            let failed = Some((refused.code, why.text()));
            self.audit_enrolment(who, "", tx, failed, false)?;
        }
        let retry = if ctx.enrol {
            ENROL_HOME.to_string()
        } else if ctx.mfa.is_empty() {
            format!(
                "{WALLET_PATH}?authn={}{}",
                encoded(&ctx.member("id")),
                if self_issued { "&siop=1" } else { "" }
            )
        } else {
            format!("{WALLET_PATH}?mfa={}", encoded(&ctx.mfa))
        };
        let verdict = tx.verdict.as_ref();
        let verified = verdict.is_some_and(|one| one.ok);
        let checks = match verdict {
            Some(one) => serde_json::to_value(&one.checks)
                .map_err(|e| VcError::new(e.to_string()))?,
            None => json!([]),
        };
        let view = ctx.refused(
            "nobodySignedIn",
            json!({
                "retry": retry,
                "verdict": format!(
                    "{}{}",
                    if self_issued { "selfIssued" } else { "presentation" },
                    if verified { ".verified" } else { ".notVerified" }
                ),
                "checks": checks,
                "reissue": if refused.reissue {
                    super::verifier::REISSUE_PATH
                } else {
                    ""
                },
            }),
        );
        Ok(refusal(403, refused.code, why, Some(view)))
    }

    /// `auditEnrolment()`. A subject nobody proved is empty.
    fn audit_enrolment(
        &self,
        username: &str,
        subject: &str,
        tx: &Transaction,
        failed: Option<(ErrorCode, &str)>,
        again: bool,
    ) -> VcResult<()> {
        let mut detail = json!({ "proof": "wallet",
                                 "transaction": tag_of(&tx.state)? });
        if !subject.is_empty() {
            detail["subject"] = json!(subject);
        }
        if again {
            detail["again"] = json!(true);
        }
        let did = match (failed, again) {
            (Some(_), _) => "could not enrol",
            (None, true) => "proved again",
            (None, false) => "enrolled",
        };
        let shown = if subject.is_empty() {
            "(none verified)"
        } else {
            subject
        };
        let mut row = json!({
            "category": "authentication", "action": "portal.siop.enrol",
            "actor": username, "target": username,
            "outcome": if failed.is_some() { "failure" } else { "success" },
            "summary": format!("{did} the self-issued subject {shown} with \
                                a wallet, from {ENROL_HOME}"),
        });
        if let Some((code, why)) = failed {
            detail["errors"] = json!([why]);
            row["errorCode"] = json!(code.as_str());
        }
        row["detail"] = detail;
        let audit = &self.vc.shared.deps.audit;
        let kept = sts_audit::AuditLog::with_source(
            &self.call.request.address,
            || audit.audit(&row),
        );
        if kept.is_none() {
            tracing::debug!("oid4vp-signin: an audit row was not kept.");
        }
        Ok(())
    }

    /// The key is proved, and is enrolled for the person who asked.
    async fn enrol(
        &self,
        ctx: &Context,
        tx: &Transaction,
        proved: Proved,
    ) -> VcResult<Answer> {
        let username = proved.username().to_string();
        let subject = proved.subject().to_string();
        let vc = self.vc.clone();
        let work = move || {
            let key = proved.key();
            let pinned = [key.thumbprint.clone()];
            let new = NewSubject {
                username: proved.username(),
                subject: proved.subject(),
                label: "enrolled with a wallet",
                by: "self (SIOPv2)",
                proof: Proof::Wallet,
                pinned_keys: &pinned,
                location: Some(proved.location().clone()),
                key_alg: &key.alg,
            };
            let done = vc.shared.dids.enrol(Turn::Wanted, &new);
            done.map(|one| one.again)
        };
        let done = self.vc.blocking(&self.call.request.address, work).await;
        match done.map_err(VcError::new)? {
            Ok(again) => {
                self.audit_enrolment(&username, &subject, tx, None, again)?;
                tracing::info!(
                    "oid4vp-signin: {username} enrolled the self-issued \
                     subject {subject} (transaction {}).",
                    tag_of(&tx.state)?
                );
                Ok(self.redirect(&format!("{ENROL_HOME}?enrolled=1")))
            }
            Err((code, why)) => {
                let code = code
                    .filter(|one| *one == codes::STS_VC_0179)
                    .unwrap_or(codes::STS_VC_0094);
                let failed = Some((code, why.as_str()));
                self.audit_enrolment(&username, &subject, tx, failed, false)?;
                let view = ctx.refused("keyNotEnrolled", Json::Null);
                Ok(refusal(400, code, Sentence::from(why), Some(view)))
            }
        }
    }

    /// The key is proved for an act on a DID published for its person.
    async fn did_act(
        &self,
        ctx: &Context,
        tx: &Transaction,
        proved: Proved,
    ) -> VcResult<Answer> {
        let vc = self.vc.clone();
        let base = vc.shared.dids.base(&self.call.base);
        let transaction = tag_of(&tx.state)?;
        let work = move || {
            let done = vc.shared.dids.finish_wallet_act(
                proved.username(),
                proved.did_act(),
                proved.key(),
                &base,
                &transaction,
                proved.location(),
            );
            done.map(|(done, step)| (done.rid().to_string(), step))
        };
        let done = self.vc.blocking(&self.call.request.address, work).await;
        Ok(match done.map_err(VcError::new)? {
            Ok((rid, step)) => {
                let mut to = format!("{ENROL_HOME}?did={}", encoded(step));
                if !rid.is_empty() {
                    to.push_str(&format!("&rid={}", encoded(&rid)));
                }
                self.redirect(&to)
            }
            Err(no) => {
                let view = ctx.refused("didNotChanged", Json::Null);
                refusal(400, no.code, no.error, Some(view))
            }
        })
    }

    /// The person the answer named is signed in, or is asked for the factor
    /// that is still missing.
    async fn sign_in(
        &self,
        ctx: &Context,
        tx: &Transaction,
        person: &Person,
    ) -> VcResult<Answer> {
        let via_dc_api = tx.sign_in.as_ref().is_some_and(|one| one.via_dc_api);
        let self_issued = tx.response_type == ResponseType::IdToken;
        let wallet = evidence_of(person, ctx, self_issued, via_dc_api);
        let transaction = tag_of(&tx.state)?;
        let who = &person.username;
        let refused = |no: WalletRefused, second: bool| {
            let (view, code) = if no.by_policy && !second {
                let nobody = Context::default();
                (nobody.refused("policyRefused", Json::Null), no.code)
            } else {
                (ctx.refused("nobodySignedIn", Json::Null), no.code)
            };
            refusal(403, code, no.why, Some(view))
        };
        if !ctx.mfa.is_empty() {
            let done =
                self.signin.finish_with_wallet(self.call, &ctx.mfa, &wallet);
            return Ok(match done {
                Ok(answer) => {
                    tracing::info!(
                        "oid4vp-signin: {who} completed a second factor with \
                         a wallet (transaction {transaction})."
                    );
                    answer
                }
                Err(no) => refused(no, true),
            });
        }
        let Some(record) = &ctx.record else {
            return Err(VcError::new("the sign-in is gone"));
        };
        let done = self.signin.sign_in_with_wallet(self.call, record, &wallet);
        let answer = match done {
            Ok(answer) => answer,
            Err(no) => return Ok(refused(no, false)),
        };
        let signed_in = answer.body["next"] != "mfa";
        tracing::info!(
            "oid4vp-signin: {who} {} (transaction {transaction}).",
            if signed_in {
                "signed in with a wallet"
            } else {
                "presented a wallet credential and is asked for a second \
                 factor"
            }
        );
        if signed_in && !self_issued {
            self.verified(person, tx).await;
        }
        Ok(answer)
    }

    /// What a presentation disclosed is an identity verification of its
    /// person. The sign-in stands whether or not it is kept.
    async fn verified(&self, person: &Person, tx: &Transaction) {
        let family = self.vc.shared.verifications.get();
        let Some(family) = family.and_then(Weak::upgrade) else {
            return;
        };
        let claims = tx.verdict.as_ref().map(|one| one.claims.clone());
        let claims = claims.unwrap_or_default();
        let (who, format) = (person.username.clone(), person.format.clone());
        let work = move || {
            let by = Verified::Wallet { format: &format };
            family.record_automatic(&who, &by, &claims);
        };
        let done = self.vc.blocking(&self.call.request.address, work).await;
        if let Err(e) = done {
            tracing::error!(
                "{}identity-assurance: recording a wallet verification for \
                 {} failed and was ignored; the sign-in stands: {e}",
                tag(codes::STS_OAUTH_0623),
                person.username
            );
        }
    }
}

fn seconds_left(tx: &Transaction) -> i64 {
    // Halves away from zero, as `Math.round()` for a time still to come.
    (tx.expires_ms - now_ms()).max(0).saturating_add(500) / 1000
}

/// What the session is recorded as.
fn evidence_of(
    person: &Person,
    ctx: &Context,
    self_issued: bool,
    via_dc_api: bool,
) -> WalletEvidence {
    let Person {
        username, subject, ..
    } = person;
    let or = |text: &str, otherwise: &str| {
        if text.is_empty() {
            otherwise.to_string()
        } else {
            text.to_string()
        }
    };
    let method = if self_issued {
        format!(
            "a self-issued ID Token (SIOPv2) signed by the enrolled key \
             {subject}"
        )
    } else {
        let storage = &person.key_storage;
        format!(
            "a wallet: a {} credential this realm issued, with a fresh \
             holder proof ({}){}",
            or(&person.format, "dc+sd-jwt"),
            or(&person.holder_key, "holder key"),
            if storage.is_empty() {
                String::new()
            } else {
                format!(", key storage attested {storage}")
            }
        )
    };
    let what = if self_issued {
        format!(
            "A self-issued ID Token signed by {subject}, a key enrolled for \
             this person, verified"
        )
    } else {
        format!(
            "A verifiable presentation of a credential this realm issued to \
             {subject} verified, including proof of possession of the key it \
             is bound to"
        )
    };
    let application = ctx.member("application");
    let note = format!(
        "{what}, and a session was started in the browser that asked for \
         it{}. The request it completes is a {} one{}.",
        if via_dc_api {
            ", through the Digital Credentials API"
        } else {
            ""
        },
        or(&ctx.member("protocol"), "unnamed"),
        if application.is_empty() {
            String::new()
        } else {
            format!(" for \"{application}\"")
        }
    );
    let summary = format!(
        "{username} was signed in with a wallet{}",
        if self_issued {
            " (a self-issued ID Token)"
        } else {
            ""
        }
    );
    let mut detail = Map::new();
    let protocol = if self_issued { "SIOPv2" } else { "OpenID4VP" };
    detail.insert("protocol".into(), json!(protocol));
    detail.insert("method".into(), json!(method));
    detail.insert("note".into(), json!(note));
    detail.insert("summary".into(), json!(summary));
    WalletEvidence {
        username: username.clone(),
        amr: person.amr.iter().map(|one| one.to_string()).collect(),
        acr: person.acr.to_string(),
        via: if self_issued { VIA_SELF_ISSUED } else { VIA },
        credential: if self_issued {
            json!({ "kind": "wallet", "id": subject })
        } else {
            json!({ "kind": "wallet" })
        },
        detail,
    }
}
