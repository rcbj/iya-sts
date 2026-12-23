// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/federation/acs/{id}` (`consume()`): a partner's answer, checked. OpenID
//! Connect's and plain OAuth 2.0's are here; one that is an assertion is in
//! `saml_answer.rs`.
//!
//! Everything a partner sends is checked before anybody is looked for, and
//! the signature on a crypto thread.

use axum::http::Method;
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::realm;
use sts_core::time::now_ms_f64;
use sts_federation::providers;
use sts_federation::record::Record;
use sts_federation::relying::asks;
use sts_federation::relying::consumer;
use sts_federation::relying::encryption::decrypt_jwe;
use sts_federation::relying::fapi::{self, Profile};
use sts_federation::relying::flow::Flow;
use sts_federation::relying::id_token::{self, Beside, Keys};
use sts_federation::relying::jwt::{Expected, Rules as JwtRules, Verified};
use sts_federation::relying::oauth::{self, Access, Front, Reading, Sent};
use sts_federation::relying::sign_in::{federated_amr, SignIn, Signer};
use sts_federation::relying::{flow, Refused, Row};
use sts_federation::secrets::{client_secret, client_signing_key};
use sts_registers::js;
use sts_trust::checks::Ask as TrustAsk;

use super::dial::{Dial, Fetched};
use super::fapi::no_proof;
use super::ports::{relationship, Keys as Vault, Rules};
use super::start::{cleared, overlay, served};
use super::stores::NotTaken;
use super::{failed, Step, Turn};

/// An answer that is verified, before anybody is looked for.
struct Answered {
    result: SignIn,
    /// What verified it.
    by: Signer,
}

/// The same, and the DPoP nonce its UserInfo gave.
struct Person {
    answered: Answered,
    nonce: String,
}

impl Turn<'_> {
    // The partner's keys and endpoints are asked for through this.
    // A hot path: no span.
    pub fn dial(&self) -> Dial<'_> {
        Dial {
            deps: self.deps(),
            rt: self.rt,
        }
    }

    /// `consume()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn acs(&mut self) -> Step<Response> {
        if !self.fed.enabled() {
            return Err(Refused::new(
                404,
                codes::STS_FED_0001,
                "Federation is off",
                "federation.enabled is off.",
            ));
        }
        let id = self.arrived.last_segment();
        let found = relationship(&self.fed.shared, &id)
            .filter(|r| r.is_relying() && r.signs_in());
        let Some(record) = found else {
            self.named = id.clone();
            return Err(Refused::new(
                404,
                codes::STS_FED_0002,
                "No such assertion consumer service",
                format!(
                    "There is no service-provider-side relationship called \
                     \"{id}\"."
                ),
            ));
        };
        self.record = Some(record.clone());
        asks::may_answer(&Rules(self.deps()), &record)?;
        self.once_each()?;
        served(&record)?;
        if self.awaits_fragment(&record) {
            return Ok(self.pages().fragment(&record));
        }
        let mut params = self.arrived.params();
        if Profile::of(&record).is_some_and(Profile::signs_answers) {
            params = self.signed_answer(&record, &params)?;
        }
        if matches!(record.protocol(), "saml2" | "saml11" | "wsfed") {
            return self.assertion(&record, &params);
        }
        self.release_cookie(oauth::sent(&params, "state"));
        let record = if record.is_anchored() && record.protocol() == "oidc" {
            self.anchored(&record).map_err(|(code, why)| {
                let what = "The OpenID Provider could not be trusted";
                Refused::new(502, code, what, why)
            })?
        } else {
            record
        };
        self.oauth_answer(record, &params)
    }

    /// `refusedRepeat()`: each parameter has one value.
    // A hot path: no span.
    pub fn once_each(&self) -> Step<()> {
        let refuses = self
            .deps()
            .mode
            .predicate("refusesRepeatedProtocolParameters")
            .unwrap_or(true);
        if let Some(name) = self.arrived.repeated().filter(|_| refuses) {
            let name: String = name.chars().take(64).collect();
            return Err(Refused::new(
                400,
                codes::STS_CORE_0173,
                "A parameter was given more than once",
                format!(
                    "The request gives \"{name}\" more than once, in the \
                     query string, in the body, or in both. The protocol \
                     defines one value of each parameter."
                ),
            ));
        }
        Ok(())
    }

    // `awaitsFragment()`: the browser is here, and what it brought is after
    // the `#` of its address.
    fn awaits_fragment(&self, record: &Record) -> bool {
        let parts = record.parts();
        self.arrived.method != Method::POST
            && self.arrived.raw_query.is_empty()
            && record.protocol() == "oidc"
            && record.text("fedResponseMode") == "fragment"
            && (parts.id_token || parts.token)
    }

    // `releaseFlowCookieAtAnswer()`: the flow's cookie has done its work,
    // whatever becomes of the answer.
    // A hot path: no span.
    pub fn release_cookie(&mut self, handle: &str) {
        let Some(flow) = self.fed.stores.held(handle) else {
            return;
        };
        let name = flow.browser_cookie;
        let brought = self.arrived.cookies();
        if !name.is_empty() && brought.iter().any(|(n, _)| *n == name) {
            self.out.append_cookie(cleared(&name));
        }
    }

    // `consumeOauthResponse()`.
    fn oauth_answer(
        &mut self,
        mut record: Record,
        params: &Sent,
    ) -> Step<Response> {
        let acs = asks::acs_url(&self.arrived.base, &record);
        if let Some(no) = oauth::partner_refusal(params, &acs) {
            return Err(no);
        }
        let state = oauth::sent(params, "state");
        let minutes = self
            .deps()
            .settings
            .value_of("federation.requestTtlMin")
            .as_int();
        let flow = match self.fed.stores.take(self.rt, state) {
            Ok(flow) => flow,
            Err(NotTaken::Unknown) => {
                return Err(oauth::unknown_state(state, minutes))
            }
            Err(NotTaken::Unasked) => return Err(not_now()),
        };
        let cookie = self.arrived.cookie(&flow.browser_cookie);
        if !flow.browser_cookie.is_empty()
            && !flow::same_browser(&cookie, &flow.browser_binding)
        {
            return Err(oauth::other_browser());
        }
        oauth::belongs(&record, &flow)?;
        if providers::adapts(&record, "discourse-connect")
            || providers::adapts(&record, "steam-openid2")
        {
            return self.consumer_answer(&record, &flow, state, params);
        }
        if providers::adapts(&record, "atproto-oauth") {
            return self.atproto_answer(&record, &flow, params);
        }
        if let Some(found) = flow.discovered.as_ref() {
            if record.discovers() {
                overlay(&mut record, found);
            }
        }
        let record = fapi::shaped(&record);
        fapi::names_its_issuer(&record, params)?;
        oauth::issuer_parameter(&record, params)?;
        let front = oauth::front(&record, params)?;
        let answered = if record.protocol() == "oidc" {
            self.oidc(&record, &flow, &front, params)?
        } else {
            self.plain(&record, &flow, &front)?
        };
        self.still_accepted(&record, &answered.by)?;
        let mut result = answered.result;
        result.signer = Some(answered.by);
        result.return_to = flow.return_to.clone();
        result.application = flow.application.clone();
        result.authn_pending = flow.authn_pending.clone();
        result.connect = flow.connect.clone();
        self.complete(&record, &flow, result)
    }

    // The realm's rules for a partner's signature, now.
    // A hot path: no span.
    pub fn jwt_rules(&self) -> JwtRules {
        let settings = &self.deps().settings;
        let number = |key: &str| settings.value_of(key).as_int();
        use sts_oauth::dpop::ProofContext as _;
        JwtRules {
            algorithms: settings
                .value_of("federation.jwtAlgorithms")
                .as_list()
                .to_vec(),
            skew: number("oauth2.clockSkewS"),
            now: (now_ms_f64() / 1000.0).floor() as i64,
            keys: self.deps().oauth.tokens.dpop.key_policy(),
            post_quantum: sts_oauth::jwks::JwksPolicy::from_settings(
                settings,
                &self.deps().mode,
            )
            .post_quantum,
            max_auth_age: number("federation.maxPartnerAuthAgeS"),
        }
    }

    // Whether a key is one this realm signs with: a partner that is this
    // service itself is held to the RFC's floor.
    // A hot path: no span.
    pub fn own_key(
        &self,
    ) -> impl Fn(&sts_crypto::keys::JwsKey) -> bool + Send + 'static {
        let store = self.deps().persistence.clone();
        let here = realm::current_id();
        move |key| {
            let Some(set) = store.key_sets().and_then(|all| all.open(&here))
            else {
                return false;
            };
            let own = sts_store::key_sets::jwks_document(&set, None);
            let (Ok(own), Ok(Some(jwk))) = (own, key.public_jwk()) else {
                return false;
            };
            let mut all = own["keys"].as_array().into_iter().flatten();
            jwk["n"].is_string() && all.any(|one| one["n"] == jwk["n"])
        }
    }

    // Work of the processor's, on a crypto thread.
    // A hot path: no span.
    pub fn computed<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Step<T> {
        let pool = &self.deps().threads.crypto;
        self.rt.block_on(pool.run(work)).map_err(|e| {
            tracing::warn!("federation: a signature was not checked: {e:?}");
            not_now()
        })
    }

    // `verifyIdToken()`.
    fn id_token(
        &self,
        record: &Record,
        flow: &Flow,
        token: &str,
        beside: Beside,
    ) -> Step<Verified> {
        let opened = match token.split('.').count() {
            5 => Some(self.opened(record, token)?),
            _ => None,
        };
        let facts = Rules(self.deps());
        if opened.is_none()
            && beside.front
            && sts_federation::rules::encryption_required(&facts, record)
        {
            return Err(Refused::new(
                401,
                codes::STS_FED_0140,
                "The ID Token is not encrypted",
                "This relationship requires the partner to ENCRYPT the ID \
                 Token it sends through the browser \
                 (response_type=id_token) to the key in this relationship's \
                 JWKS, and this one arrived signed only. Register \
                 id_token_encrypted_response_alg and _enc at the partner — \
                 the values are on the relationship's page. (Product mode \
                 requires encryption; fedAllowUnencrypted accepts \
                 plaintext, and its warning says what that costs.)",
            ));
        }
        let keys = self.keys_for(record, "the ID Token")?;
        let (record, flow) = (record.clone(), flow.clone());
        let token = opened.unwrap_or_else(|| token.to_string());
        let rules = self.jwt_rules();
        let ours = self.own_key();
        self.computed(move || {
            id_token::check(
                &record, &flow, &token, &keys, &beside, &rules, &ours,
            )
        })?
    }

    /// `openIdToken()`: the signed token inside an encrypted one.
    // A hot path: no span.
    pub fn opened(&self, record: &Record, token: &str) -> Step<String> {
        let (record, token) = (record.clone(), token.to_string());
        let inner = self.with_vault(move |vault| {
            decrypt_jwe(vault, &record, &token, now_ms_f64())
        })?;
        let inner = inner.map_err(|(code, why)| {
            let (status, what) = match code {
                codes::STS_FED_0137 => {
                    (500, "There is no key to decrypt the ID Token with")
                }
                codes::STS_FED_0139 => (
                    401,
                    "The ID Token is encrypted with an algorithm this \
                     relationship refuses",
                ),
                _ => (401, "The ID Token could not be decrypted"),
            };
            Refused::new(status, code, what, why)
        })?;
        if inner.split('.').count() == 3 {
            return Ok(inner);
        }
        Err(Refused::new(
            401,
            codes::STS_FED_0141,
            "The encrypted ID Token is not signed",
            "It decrypted, and what was inside is not a signed JWT. OpenID \
             Connect Core section 10.2 makes an encrypted ID Token a NESTED \
             JWT — signed, then encrypted — and an ID Token that is only \
             encrypted proves nothing about who made it: anybody holding \
             this relationship's PUBLIC key can make one.",
        ))
    }

    /// Work on a crypto thread that opens what is sealed in this realm.
    // A hot path: no span.
    pub fn with_vault<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Vault<'_>) -> T + Send + 'static,
    ) -> Step<T> {
        let (fed, one) = (self.fed.clone(), realm::current());
        self.computed(move || {
            realm::run_sync(one, || work(&Vault(&fed.shared.deps)))
        })
    }

    fn keys_for(&self, record: &Record, what: &str) -> Step<Keys> {
        self.dial().keys(record).map_err(|(code, why)| {
            Refused::new(
                500,
                code,
                format!("There is no key to verify {what} with"),
                why,
            )
        })
    }

    /// The secret this service shows a token endpoint: the partner's, or
    /// one it signs for a partner that has it so. '' for none.
    // A hot path: no span.
    pub fn shared_secret(&self, record: &Record) -> Step<String> {
        let vault = Vault(self.deps());
        if !providers::adapts(record, "apple-client-secret") {
            return Ok(client_secret(&vault, record));
        }
        let key = client_signing_key(&vault, record);
        let now = (now_ms_f64() / 1000.0).floor() as i64;
        let made = consumer::apple_client_secret(record, &key, now);
        made.ok()
            .filter(|made| !made.is_empty())
            .ok_or_else(unsigned)
    }

    // `redeemCode()`: the token response.
    fn redeem(
        &self,
        record: &Record,
        flow: &mut Flow,
        code: &str,
    ) -> Step<Sent> {
        let secret = self.shared_secret(record)?;
        let mut asked = oauth::token_request(
            &self.arrived.base,
            record,
            flow,
            code,
            &secret,
        );
        let profile = Profile::of(record);
        if profile.is_none() && record.text("fedTokenAuth") == "private_key_jwt"
        {
            let form = &mut asked.form;
            asked.basic = None;
            form.set("client_id", record.text("fedClientId"));
            form.set("client_assertion_type", fapi::CLIENT_ASSERTION_TYPE);
            form.set("client_assertion", self.realm_assertion(record)?);
        }
        let answer = match profile {
            Some(_) => self.fapi_token(record, flow, &asked.form),
            None => self.dial().token(record, &asked),
        };
        let Some(Json::Object(tokens)) = answer.document() else {
            return Err(not_redeemed(&answer));
        };
        fapi::is_bound(record, tokens)?;
        Ok(tokens.clone())
    }

    // `redeemCode()` and `finishOidc()`, or the front channel's own token.
    fn oidc(
        &self,
        record: &Record,
        flow: &Flow,
        front: &Front,
        params: &Sent,
    ) -> Step<Answered> {
        let mut flow = flow.clone();
        let flow = &mut flow;
        // FAPI 1.0 Advanced reads the ID Token as a signature over the
        // answer, its state too.
        let state = match Profile::of(record) {
            Some(Profile::Advanced) => oauth::sent(params, "state"),
            _ => "",
        };
        let first = match front.id_token.as_str() {
            "" => None,
            token => {
                let beside = Beside {
                    front: true,
                    code: front.code.clone(),
                    access_token: front.access_token.clone(),
                    state: state.to_string(),
                };
                Some(self.id_token(record, flow, token, beside)?)
            }
        };
        let mut access_token = front.access_token.clone();
        let mut token = front.id_token.clone();
        let mut held = None;
        let verified = if front.code.is_empty() {
            first.ok_or_else(|| oauth::no_id_token(record, &Map::default()))?
        } else {
            let tokens = self.redeem(record, flow, &front.code)?;
            token = js::or_empty(tokens.get("id_token"));
            if token.is_empty() {
                return Err(oauth::no_id_token(record, &tokens));
            }
            let sent = js::or_empty(tokens.get("access_token"));
            if !sent.is_empty() {
                access_token = sent;
            }
            let beside = Beside {
                access_token: access_token.clone(),
                ..Beside::default()
            };
            let back = self.id_token(record, flow, &token, beside)?;
            if let Some(first) = &first {
                id_token::same_person(&first.claims, &back.claims)?;
            }
            held = self.refresh_of(record, flow, &tokens, &back.claims);
            back
        };
        let form = consumer::form_source(record, params);
        let mut done = self.person_of(
            record,
            flow,
            verified,
            &token,
            &access_token,
            form,
        )?;
        if let Some(held) = &mut held {
            held.dpop_resource_nonce = done.nonce;
        }
        done.answered.result.partner_refresh = held;
        Ok(done.answered)
    }

    // `completeOidc()`.
    fn person_of(
        &self,
        record: &Record,
        flow: &Flow,
        verified: Verified,
        token: &str,
        access_token: &str,
        form: Option<Json>,
    ) -> Step<Person> {
        let claims = &verified.claims;
        let mut bag = oauth::id_token_bag(claims);
        let asks = !access_token.is_empty()
            && !record.trimmed("fedUserinfoUrl").is_empty()
            && record.asks_userinfo();
        let (mut userinfo, mut nonce) = (None, String::new());
        if asks {
            let said = self.userinfo(record, flow, access_token);
            (userinfo, nonce) =
                said.map_or((None, nonce), |(said, given)| (Some(said), given));
        }
        if let Some(said) = &userinfo {
            oauth::userinfo_is_theirs(claims, said)?;
            for (name, value) in oauth::profile_bag(said) {
                bag.entry(name).or_insert(value);
            }
        }
        // A claim another provider holds is not asked for here.
        let elsewhere = ["_claim_names", "_claim_sources"]
            .map(|name| bag.shift_remove(name).is_some());
        if elsewhere.contains(&true) {
            tracing::warn!(
                "{}federation: {} sent claim sources, and this service does \
                 not ask them yet. The sign-in goes on without those claims.",
                sts_core::log::tag(codes::STS_OAUTH_0683),
                record.id()
            );
        }
        let said = |name: &str| js::or_empty(claims.get(name));
        let amr = match &claims["amr"] {
            Json::Array(all) => all.clone(),
            Json::Null => Vec::new(),
            one => vec![one.clone()],
        };
        let mut sources = Map::new();
        sources.insert("id_token".into(), claims.clone());
        if let Some(said) = userinfo {
            sources.insert("userinfo".into(), said);
        }
        if let Some(form) = form {
            sources.insert("form".into(), form);
        }
        let read = oauth::reading(
            record,
            &sources,
            Reading {
                subject: said("sub"),
                bag,
                amr: federated_amr(&amr),
                acr: said("acr"),
            },
        );
        let issuer = match said("iss") {
            none if none.is_empty() => record.text("fedPeer").to_string(),
            issuer => issuer,
        };
        let ends = !record.trimmed("fedEndSessionUrl").is_empty();
        let answered = Answered {
            result: SignIn {
                subject: read.subject,
                issuer,
                sid: said("sid"),
                id_token: if ends { token.into() } else { String::new() },
                bag: read.bag,
                amr: read.amr,
                acr: read.acr,
                authenticated_at: claims["auth_time"].as_f64().unwrap_or(0.0),
                ..SignIn::default()
            },
            by: Signer::Jwk { jwk: verified.jwk },
        };
        Ok(Person { answered, nonce })
    }

    // The partner's UserInfo, which a sign-in stands without, and the DPoP
    // nonce that came with it.
    fn userinfo(
        &self,
        record: &Record,
        flow: &Flow,
        access_token: &str,
    ) -> Option<(Json, String)> {
        let asked = match Profile::of(record) {
            Some(_) => self.fapi_profile(record, flow, access_token),
            None => self.dial().profile(record, "fedUserinfoUrl", access_token),
        };
        if let Some(said) = self.userinfo_claims(record, &asked) {
            return Some((said, asked.nonce));
        }
        let why = if asked.ok {
            "its answer is neither JSON nor a JWT that verifies against the \
             partner's keys"
        } else {
            &asked.why
        };
        tracing::warn!(
            "federation: UserInfo at {} did not answer for {} ({why}). The \
             sign-in STANDS on the ID Token, which has already verified — \
             what is lost is whatever attributes that endpoint would have \
             added.",
            asked.url,
            record.id()
        );
        self.fell_short(
            record,
            codes::STS_FED_0040,
            format!(
                "the optional UserInfo request for the federation \
                 relationship {} failed ({why}); the sign-in continued on \
                 the verified ID Token without those attributes",
                record.id()
            ),
            &asked,
        );
        None
    }

    /// `userinfoClaims()`: JSON, or a JWT that verifies.
    // A hot path: no span.
    pub fn userinfo_claims(
        &self,
        record: &Record,
        asked: &Fetched,
    ) -> Option<Json> {
        match asked.document() {
            Some(said @ Json::Object(_)) => Some(said.clone()),
            _ if asked.ok => self.signed_userinfo(record, &asked.text),
            _ => None,
        }
    }

    // One that is signed, and may be encrypted to the relationship's key
    // (OpenID Connect Core section 5.3.2).
    fn signed_userinfo(&self, record: &Record, text: &str) -> Option<Json> {
        let mut token = text.trim().to_string();
        if token.split('.').count() == 5 {
            token = self.opened(record, &token).ok()?;
        }
        if token.split('.').count() != 3 {
            return None;
        }
        let keys = self.dial().keys(record).ok()?;
        let (rules, ours) = (self.jwt_rules(), self.own_key());
        let expected = Expected {
            issuers: providers::Issuers::Unnamed,
            audience: String::new(),
            algorithm: record.text("fedUserinfoSignedResponseAlg").into(),
        };
        let checked = self.computed(move || {
            rules.verify(&token, &keys.keys, &expected, &ours)
        });
        let claims = checked.ok()?.ok()?.claims;
        let ours = match claims.get("aud") {
            None => true,
            Some(Json::Array(all)) => {
                all.iter().any(|one| one == record.text("fedClientId"))
            }
            Some(one) => one == record.text("fedClientId"),
        };
        let theirs = claims
            .get("iss")
            .is_none_or(|iss| iss == record.trimmed("fedPeer"));
        (ours && theirs).then_some(claims)
    }

    // A request a sign-in stands without, on the audit log.
    fn fell_short(
        &self,
        record: &Record,
        code: sts_core::errors::ErrorCode,
        summary: String,
        asked: &Fetched,
    ) {
        let cause = asked.code_or(codes::STS_FED_0056);
        self.deps().audit.failure(
            code.as_str(),
            &json!({
                "protocol": "Federation", "channel": "http",
                "target": record.id(), "summary": summary,
                "outcome": "error",
                "detail": { "cause": cause.as_str() },
            }),
        );
    }

    // `finishOauth2()`: a partner that issues no ID Token.
    fn plain(
        &self,
        record: &Record,
        flow: &Flow,
        front: &Front,
    ) -> Step<Answered> {
        let tokens = self.redeem(record, &mut flow.clone(), &front.code)?;
        tracing::warn!(
            "federation: {} is a plain OAuth 2.0 relationship, so this \
             sign-in rests on an ACCESS TOKEN rather than on an ID Token. An \
             access token says a client was authorized, not that this person \
             signed in just now — see federation/CLAUDE.md. It is supported \
             because real deployments do it.",
            record.id()
        );
        let own = |read: Reading, issuer: String, by: Signer| Answered {
            result: SignIn {
                subject: read.subject,
                issuer,
                bag: read.bag,
                amr: read.amr,
                acr: read.acr,
                ..SignIn::default()
            },
            by,
        };
        let peer = record.text("fedPeer").to_string();
        let mut sources = Map::new();
        sources.insert("token".into(), Json::Object(tokens.clone()));
        match oauth::access(record, &tokens)? {
            Access::Signed(token) => {
                let verified = self.access_token(record, token)?;
                let claims = verified.claims;
                sources.insert("access_token".into(), claims.clone());
                let read = oauth::reading(
                    record,
                    &sources,
                    Reading {
                        subject: js::or_empty(claims.get("sub")),
                        bag: oauth::access_token_bag(&claims),
                        amr: federated_amr(&[]),
                        acr: String::new(),
                    },
                );
                if read.subject.is_empty() {
                    return Err(oauth::names_nobody(record, None));
                }
                let issuer = match js::or_empty(claims.get("iss")) {
                    none if none.is_empty() => peer,
                    issuer => issuer,
                };
                Ok(own(read, issuer, Signer::Jwk { jwk: verified.jwk }))
            }
            Access::Ask(token) => {
                let asked = if providers::adapts(record, "query-access-token") {
                    self.dial().profile_by_address(record, &token)
                } else {
                    self.dial().profile(record, "fedUserinfoUrl", &token)
                };
                let Some(profile) = asked.document().cloned() else {
                    return Err(not_said(&asked));
                };
                if let Some(emails) = self.emails(record, &token) {
                    sources.insert("emails".into(), emails);
                }
                sources.insert("userinfo".into(), profile.clone());
                let bag = oauth::profile_bag(&profile);
                let read = oauth::reading(
                    record,
                    &sources,
                    Reading {
                        subject: oauth::profile_subject(record, &profile),
                        bag: bag.clone(),
                        amr: federated_amr(&[]),
                        acr: String::new(),
                    },
                );
                if read.subject.is_empty() {
                    return Err(oauth::names_nobody(record, Some(&bag)));
                }
                Ok(own(read, peer, Signer::None))
            }
        }
    }

    fn access_token(&self, record: &Record, token: String) -> Step<Verified> {
        let keys = self.keys_for(record, "the access token")?;
        let expected = Expected {
            issuers: match record.text("fedPeer") {
                "" => providers::Issuers::Unnamed,
                peer => providers::Issuers::Of(vec![peer.to_string()]),
            },
            audience: String::new(),
            algorithm: String::new(),
        };
        let (rules, ours) = (self.jwt_rules(), self.own_key());
        let sent = token.clone();
        let checked = self.computed(move || {
            rules.verify(&sent, &keys.keys, &expected, &ours)
        })?;
        let verified = checked.map_err(|(code, why)| {
            Refused::new(401, code, "The access token did not verify", why)
        })?;
        oauth::access_token(record, &token, &verified.claims)?;
        Ok(verified)
    }

    // `emailsFor()`: the addresses, where the provider has them apart.
    fn emails(&self, record: &Record, token: &str) -> Option<Json> {
        let profile = providers::profile(record.text("fedProvider"));
        if !providers::reads(profile, "emails")
            || record.trimmed("fedEmailsUrl").is_empty()
        {
            return None;
        }
        let asked = self.dial().profile(record, "fedEmailsUrl", token);
        if let Some(emails) = asked.document() {
            return Some(emails.clone());
        }
        self.fell_short(
            record,
            codes::STS_FED_0176,
            format!(
                "the address request for the federation relationship {} \
                 failed ({}); the sign-in continued without an address",
                record.id(),
                asked.why
            ),
            &asked,
        );
        None
    }

    /// `signerStillAccepted()`: what verified an answer may still be used.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn still_accepted(&self, record: &Record, by: &Signer) -> Step<()> {
        let jwk = match by {
            Signer::None => return Ok(()),
            Signer::Jwk { jwk } => jwk,
            Signer::SharedSecret { fingerprint } => {
                let vault = Vault(self.deps());
                let secret = client_secret(&vault, record);
                if consumer::same_secret(&secret, fingerprint) {
                    return Ok(());
                }
                return Err(Refused::new(
                    401,
                    codes::STS_FED_0235,
                    "The sign-in was refused",
                    "The secret this answer was verified under has been \
                         replaced. Start the federated sign-in again.",
                ));
            }
            Signer::Certificate => return self.certificate_stands(record),
            Signer::Did { did } => {
                let problem = self.did_problem(record, did);
                return problem.map_or(Ok(()), |why| {
                    Err(Refused::new(
                        401,
                        codes::STS_FED_0236,
                        "The sign-in was refused",
                        format!(
                            "Bluesky's answer is no longer believed: \
                                 {why}. Start the federated sign-in again."
                        ),
                    ))
                });
            }
        };
        let door = &self.deps().trust.door;
        let what = "The partner's signing certificate may no longer be used";
        let held = door
            .bare_key(jwk, &TrustAsk::default())
            .map_err(|fault| failed(fault.why))?;
        if !held.ok {
            return Err(Refused::new(
                401,
                held.code.unwrap_or(codes::STS_PKI_0238),
                what,
                format!(
                    "{} The signature verified against it: replace the key, \
                     or switch off the row on /admin/pki/trust.",
                    held.why
                ),
            ));
        }
        let kid = match jwk["kid"].as_str() {
            None | Some("") => "(no kid)",
            Some(kid) => kid,
        };
        let source = format!(
            "the key \"{kid}\" in the relationship \"{}\"'s key set",
            record.id()
        );
        let revocation = door.revocation();
        let asked = revocation.registered_key_verdict_for(jwk, &source);
        let verdict =
            self.rt.block_on(asked).map_err(|fault| failed(fault.why))?;
        if verdict.refused {
            return Err(Refused::new(
                401,
                codes::STS_PKI_0129,
                what,
                format!(
                    "{} The signature verified against it, and a signature \
                     from a withdrawn key is worth nothing: replace the key \
                     with the partner's current one.",
                    verdict.why
                ),
            ));
        }
        Ok(())
    }
}

/// Something of this service's own could not be asked.
#[tracing::instrument(level = "debug")]
pub(super) fn not_now() -> Box<Refused> {
    Refused::new(
        503,
        codes::STS_FED_0042,
        "This service failed while reading the response",
        "Something it has to ask did not answer. Start the sign-in again.",
    )
}

fn unsigned() -> Box<Refused> {
    Refused::new(
        500,
        codes::STS_FED_0185,
        "The client secret could not be signed",
        "This relationship signs its client secret with fedClientSigningKey \
         (the .p8 key), naming fedTeamId and fedKeyId, and one of them is \
         missing, will not open, or is not a P-256 key.",
    )
}

fn not_redeemed(answer: &Fetched) -> Box<Refused> {
    match answer.code {
        Some(codes::STS_FED_0247) => return no_proof(answer.why.clone()),
        Some(code @ codes::STS_FED_0245) => {
            return Refused::new(
                500,
                code,
                "The FAPI request could not be signed",
                answer.why.clone(),
            )
        }
        Some(code @ codes::STS_FED_0252) => {
            return Refused::new(
                500,
                code,
                "The client certificate could not be presented",
                answer.why.clone(),
            )
        }
        _ => {}
    }
    let (error, description) = answer.partner_error();
    let mut out = Refused::new(
        502,
        answer.code_or(codes::STS_FED_0056),
        "The code could not be redeemed",
        format!(
            "The token request to {} failed: {}{}",
            answer.url,
            answer.why,
            if !answer.text.is_empty() && answer.json.is_null() {
                ". It answered with something that is not JSON, which \
                 usually means a proxy in front of the partner rather than \
                 the partner itself."
            } else {
                ""
            }
        ),
    );
    out.error = error;
    out.rows = vec![Row::keyed("errorPages.errorDescription", description)];
    out
}

fn not_said(asked: &Fetched) -> Box<Refused> {
    Refused::new(
        502,
        asked.code_or(codes::STS_FED_0056),
        "The partner would not say who this is",
        format!(
            "The request to {} failed: {}. Unlike the OIDC case, this call \
             is NOT optional here — it is the only thing that names the \
             person, because a plain OAuth 2.0 flow issues no ID Token.",
            asked.url, asked.why
        ),
    )
}
