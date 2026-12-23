// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /federation/login/{id}` (`loginEndpoint()`): a browser sent to a
//! partner.

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::time::now_ms_f64;
use sts_crypto::xmldsig::Placement;
use sts_crypto::{b64, random, secrets};
use sts_federation::record::Record;
use sts_federation::relying::asks;
use sts_federation::relying::consumer;
use sts_federation::relying::fapi::{self, Profile, ProofKey};
use sts_federation::relying::flow::{self, Flow, Started};
use sts_federation::relying::{Refused, Said};
use sts_federation::secrets::client_secret;
use sts_federation::{providers, surface};
use sts_oidfed::relying_party;

use super::client::{unusable, Initiated};
use super::ports::{relationship, Keys, Rules};
use super::wire::Arrived;
use super::{failed, Step, Turn};

/// The flow cookies' names: this, the time it was made, and a random part.
const FLOW_COOKIE: &str = "sts_fed_flow_";

/// What this runtime does not do yet of a relationship: '' for nothing. A
/// relationship that asks for any of it signs nobody in, because leaving it
/// out would ask the partner for less than was configured.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn not_served(record: &Record) -> &'static str {
    if matches!(record.protocol(), "saml2" | "saml11" | "wsfed") {
        return "";
    }
    if !matches!(record.protocol(), "oidc" | "oauth2") {
        return "a partner of this protocol";
    }
    ""
}

/// The refusal of a relationship this runtime cannot use, where it cannot.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn served(record: &Record) -> Result<(), Box<Refused>> {
    let what = not_served(record);
    if what.is_empty() {
        return Ok(());
    }
    Err(Refused::new(
        501,
        codes::STS_FED_0006,
        said("refusals.federation.what.relationshipNotUsable"),
        format!("It asks for {what}, which this service does not do yet."),
    ))
}

// `needsDiscovery()`: where a request is pushed to is nowhere to be read.
fn no_push(
    what: &'static str,
    why: &'static str,
    profile: Profile,
) -> Box<Refused> {
    let named = vec![("profile", json!(profile.id()))];
    let why = Said::Message(why, named);
    Refused::new(502, codes::STS_FED_0243, said(what), why)
}

fn said(key: &'static str) -> Said {
    Said::Message(key, Vec::new())
}

// When a flow cookie was made, from its name; 0 for one of no such shape.
fn made_at(name: &str) -> u64 {
    let width = surface::number("FLOW_COOKIE_TIME_WIDTH") as usize;
    let rest = name.strip_prefix(FLOW_COOKIE).unwrap_or("");
    match rest.get(..width) {
        Some(time) if rest.len() > width => {
            u64::from_str_radix(time, 36).unwrap_or(0)
        }
        _ => 0,
    }
}

fn base36(mut n: u64) -> String {
    let mut out = Vec::new();
    while n > 0 {
        out.push(char::from_digit((n % 36) as u32, 36).unwrap_or('0'));
        n /= 36;
    }
    let width = surface::number("FLOW_COOKIE_TIME_WIDTH") as usize;
    let text: String = out.iter().rev().collect();
    format!("{text:0>width$}")
}

/// `flowCookieClearLine(name)`.
// A hot path: no span.
pub(super) fn cleared(name: &str) -> String {
    format!("{name}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0")
}

/// The flow cookies too many, the oldest first, where one more is made.
// A hot path: no span.
fn too_many(arrived: &Arrived) -> Vec<String> {
    let most = surface::number("MAX_LIVE_FLOW_COOKIES") as usize;
    let mut live: Vec<String> = arrived
        .cookies()
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with(FLOW_COOKIE))
        .collect();
    live.sort_by_key(|name| made_at(name));
    let over = live.len().saturating_sub(most.saturating_sub(1));
    live.truncate(over);
    live
}

impl Turn<'_> {
    /// How long a cookie of a flow is kept, in seconds.
    // A hot path: no span.
    pub fn cookie_age(&self) -> i64 {
        ((self.fed.stores.ttl_ms() / 1000.0).floor() as i64).max(60)
    }

    // `bindFlowToBrowser()`.
    fn bind(&mut self, flow: &mut Flow) -> Step<()> {
        if !self
            .deps()
            .mode
            .predicate("bindsSignInSteps")
            .unwrap_or(true)
        {
            return Ok(());
        }
        for name in too_many(&self.arrived) {
            self.out.append_cookie(cleared(&name));
        }
        let random = |n| random::random_bytes(n).map(|b| b64::encode(&b));
        let value = random(24).map_err(failed)?;
        let name = format!(
            "{FLOW_COOKIE}{}{}",
            base36(now_ms_f64() as u64),
            random(8).map_err(failed)?
        );
        flow.browser_binding =
            secrets::credential_digest(&value).map_err(failed)?;
        self.out.append_cookie(format!(
            "{name}={value}; Path=/; HttpOnly; Secure; SameSite=None; \
             Max-Age={}",
            self.cookie_age()
        ));
        flow.browser_cookie = name;
        Ok(())
    }

    /// `loginEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn login(&mut self) -> Step<Response> {
        self.login_as(None)
    }

    /// The same, for a sign-in the partner may have started.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn login_as(&mut self, started: Option<Initiated>) -> Step<Response> {
        self.surface = true;
        if !self.fed.enabled() {
            return Ok(self.not_here(json!({ "kind": "off" })));
        }
        let id = self.arrived.last_segment();
        let Some(record) = relationship(&self.fed.shared, &id) else {
            let view = json!({ "kind": "noRelationship", "id": id });
            return Ok(self.not_here(view));
        };
        if record.is_relying() {
            // The other side's row is not this sign-in's to write on.
            self.record = Some(record.clone());
        }
        asks::may_start(&Rules(self.deps()), &record)?;
        served(&record)?;
        let mut flow = Flow::begin(&record).map_err(failed)?;
        let to = match (&started, self.arrived.asked("returnTo")) {
            (Some(started), _) => started.return_to.as_str(),
            (None, "") => self.arrived.asked("return_to"),
            (None, to) => to,
        };
        flow.return_to = flow::return_to(to);
        if let Some(started) = &started {
            flow.login_hint = started.login_hint.clone();
        }
        let step = match self.arrived.asked("authn") {
            "" => self.arrived.step(),
            step => step.to_string(),
        };
        if flow::is_step(&step) {
            let waiting = self.deps().signin.pending_for(&step);
            let again = waiting.is_some_and(|one| {
                sts_registers::js::truthy(&one["reauthentication"])
            });
            if again {
                flow.reauth_asked_at = (now_ms_f64() / 1000.0).floor();
            }
            flow.authn_pending = step;
        }
        let most = self
            .deps()
            .settings
            .value_of("federation.maxApplicationLength")
            .as_int();
        flow.application = self
            .arrived
            .asked("application")
            .chars()
            .take(usize::try_from(most).unwrap_or(0))
            .collect();
        self.send(record, flow)
    }

    // A flow of a relationship that may start one, begun.
    fn send(&mut self, mut record: Record, mut flow: Flow) -> Step<Response> {
        self.bind(&mut flow)?;
        if record.is_anchored() && record.protocol() == "oidc" {
            return self.send_anchored(&record, flow);
        }
        let two = Profile::of(&record).filter(|p| p.is_two());
        if let Some(profile) = two.filter(|_| !record.discovers()) {
            return Err(no_push(
                "refusals.federation.what.fapiNeedsDiscovery",
                "refusals.federation.fapiNeedsDiscovery",
                profile,
            ));
        }
        if record.discovers() {
            let issuer = self.found_issuer(&record);
            let found = self
                .dial()
                .discovered(&record, &issuer)
                .map_err(|(code, why)| unusable(code, why))?;
            if record.registers() {
                let base = &self.arrived.base;
                let done = self
                    .fed
                    .ensure_registered(self.rt, base, &record, &found, None);
                record = done.map_err(|no| {
                    let what = "refusals.federation.what.notRegistered";
                    Refused::new(502, no.code, said(what), no.why)
                })?;
            }
            overlay(&mut record, &found);
            flow.discovered = Some(found);
        }
        let atproto = providers::adapts(&record, "atproto-oauth");
        if let Some(profile) = two {
            if record.trimmed("fedParUrl").is_empty() {
                return Err(no_push(
                    "refusals.federation.what.noParEndpoint",
                    "refusals.federation.noParEndpoint",
                    profile,
                ));
            }
        }
        if two.is_some() || atproto {
            let kept = record.clone();
            let key = self.with_vault(move |_| {
                ProofKey::make(&fapi::proof_algorithm(&kept))
            })?;
            flow.fapi_key = Some(key.map_err(failed)?);
        }
        let saml2 = record.protocol() == "saml2";
        if saml2 {
            flow.request_id = asks::request_id().map_err(failed)?;
        }
        let nonce = consumer::takes_nonce(&record);
        let started = flow.start(nonce).map_err(failed)?;
        self.fed.stores.put(&started).map_err(failed)?;
        if saml2 {
            return self.authn_request(&record, &started);
        }
        let Started {
            handle,
            flow,
            nonce,
        } = &started;
        if atproto {
            let to = self.atproto_request(&record, &started)?;
            return Ok(sts_http::redirect_with(StatusCode::FOUND, &to));
        }
        let base = &self.arrived.base;
        let now = sts_core::time::iso_now();
        let to = match record.protocol() {
            "saml11" => asks::saml11(base, &record, handle),
            "wsfed" => asks::wsfed(base, &record, flow, handle, &now),
            _ if providers::adapts(&record, "steam-openid2") => {
                consumer::steam_request(base, &record, handle)
            }
            _ if providers::adapts(&record, "discourse-connect") => {
                let vault = Keys(self.deps());
                let secret = client_secret(&vault, &record);
                consumer::discourse_request(
                    base, &record, handle, nonce, &secret,
                )
                .map_err(failed)?
            }
            _ => String::new(),
        };
        if !to.is_empty() {
            return Ok(sts_http::redirect_with(StatusCode::FOUND, &to));
        }
        let shaped = fapi::shaped(&record);
        let mut asked = asks::authorization(base, &shaped, flow, handle, nonce);
        self.add_request_object(&record, &mut asked)?;
        asks::finish_authorization(&record, &mut asked);
        let to = match two {
            Some(_) => self.pushed(&record, &started, &asked)?,
            None => asked.after(record.text("fedSsoUrl")),
        };
        Ok(sts_http::redirect_with(StatusCode::FOUND, &to))
    }

    /// The OP of a relationship under a Trust Anchor, as its Trust Chain has
    /// it now (`oidfedRp.effectiveRecord()`): when a sign-in starts, and
    /// again when it is answered.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn anchored(&self, record: &Record) -> Result<Record, Untrusted> {
        let door = self.fed.shared.anchored.get().ok_or_else(|| {
            let why = "this service is no entity of a federation".to_string();
            (codes::STS_FED_0148, why)
        })?;
        let base = self.arrived.base.as_str();
        let root = base.strip_suffix(self.arrived.prefix.as_str());
        door.effective(self.rt, root.unwrap_or(base), record)
    }

    // The request to such an OP: signed, under this realm's own Entity
    // Identifier, which registers it there (12.1.1.1).
    fn send_anchored(&self, record: &Record, flow: Flow) -> Step<Response> {
        let record = self.anchored(record).map_err(|(code, why)| {
            let what = said("refusals.federation.what.opNotTrusted");
            Refused::new(502, code, what, why)
        })?;
        let started = flow.start(true).map_err(failed)?;
        self.fed.stores.put(&started).map_err(failed)?;
        let Started {
            handle,
            flow,
            nonce,
        } = &started;
        let base = &self.arrived.base;
        let mut asked = asks::authorization(base, &record, flow, handle, nonce);
        asks::finish_authorization(&record, &mut asked);
        let effective = endpoints_of(&record);
        let now = (now_ms_f64() / 1000.0).floor();
        let claims =
            relying_party::request_claims(&effective, asked.pairs(), now)
                .map_err(failed)?;
        let signed = self
            .sign(
                claims.into_iter().collect(),
                relying_party::RP_ALG,
                relying_party::REQUEST_TYP,
            )
            .map_err(failed)?;
        let to = relying_party::authorization_url(
            &effective,
            asked.pairs(),
            &signed,
        );
        Ok(sts_http::redirect_with(StatusCode::FOUND, &to))
    }

    /// `oidfedRp.clientAssertion()`: who asks a token endpoint, signed with
    /// the key this realm publishes.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn realm_assertion(&self, record: &Record) -> Step<String> {
        let now = (now_ms_f64() / 1000.0).floor();
        let claims =
            relying_party::assertion_claims(&endpoints_of(record), now)
                .map_err(failed)?;
        let claims = claims.into_iter().collect();
        self.sign(claims, relying_party::RP_ALG, "JWT")
            .map_err(failed)
    }

    /// `sendSaml2AuthnRequest()`: by a form where the relationship says so,
    /// and in the address otherwise.
    fn authn_request(
        &self,
        record: &Record,
        started: &Started,
    ) -> Step<Response> {
        let now = sts_core::time::iso_now();
        let base = &self.arrived.base;
        let xml = asks::authn_request(base, record, &started.flow, &now);
        let signs = record.on("fedSignRequest", false);
        if record.text("fedBinding") != "HTTP-POST" {
            if signs {
                tracing::warn!(
                    "federation: {} asks for a signed AuthnRequest and uses \
                     the HTTP Redirect binding, whose signature is over the \
                     QUERY STRING rather than enveloped in the XML. This \
                     service does not build that construction, so the \
                     request goes UNSIGNED. Use HTTP-POST for a signed \
                     request.",
                    record.id()
                );
            }
            let to = asks::redirect_binding(record, &xml, &started.handle)
                .map_err(failed)?;
            return Ok(sts_http::redirect_with(StatusCode::FOUND, &to));
        }
        let xml = if signs {
            let deps = self.deps();
            let (signer, _) = deps.saml.signer("saml").ok_or_else(|| {
                failed("this realm has no key to sign XML with")
            })?;
            let uri = format!("#{}", started.flow.request_id);
            self.computed(move || {
                signer.sign_referenced(&xml, Placement::AfterIssuer, &uri)
            })?
            .map_err(failed)?
        } else {
            xml
        };
        Ok(self.pages().posted(
            record,
            &xml,
            &started.handle,
            &started.flow.application,
        ))
    }
}

/// Why the OP of a relationship under a Trust Anchor is not trusted.
type Untrusted = (ErrorCode, String);

// What `sts_oidfed::relying_party` reads of a relationship.
fn endpoints_of(record: &Record) -> Map<String, Json> {
    ["fedClientId", "fedOpIssuer", "fedSsoUrl", "fedTokenUrl"]
        .into_iter()
        .map(|name| (name.to_string(), json!(record.text(name))))
        .collect()
}

/// The endpoints a partner's document named, over the relationship's own.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn overlay(record: &mut Record, found: &Json) {
    for (name, value) in found.as_object().into_iter().flatten() {
        record.set(name, value.as_str().unwrap_or(""));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flow_cookie_says_when_it_was_made() {
        let at = 1_798_000_000_123;
        let name = format!("{FLOW_COOKIE}{}abcdefgh", base36(at));
        assert_eq!(made_at(&name), at);
        assert_eq!(made_at("sts_fed_flow_short"), 0);
        assert_eq!(made_at("another"), 0);
    }

    #[test]
    fn what_is_not_done_is_refused_and_the_rest_is_served() {
        let of = |more: Json| {
            let mut all = json!({
                "fedId": "p", "fedProtocol": "oidc",
                "fedRole": "service-provider",
            });
            for (name, value) in more.as_object().into_iter().flatten() {
                all[name] = value.clone();
            }
            served(&Record::from_json(&all)).map_err(|no| no.status)
        };
        assert_eq!(of(json!({})), Ok(()));
        assert_eq!(of(json!({ "fedProvider": "tiktok" })), Ok(()));
        assert_eq!(of(json!({ "fedFapi": "2-security" })), Ok(()));
        assert_eq!(of(json!({ "fedFapi": "1-advanced" })), Ok(()));
        assert_eq!(of(json!({ "fedRequestObject": "request" })), Ok(()));
        assert_eq!(of(json!({ "fedProtocol": "another" })), Err(501));
        for more in [
            json!({ "fedTokenAuth": "private_key_jwt" }),
            json!({ "fedTrustAnchor": "https://ta.example" }),
        ] {
            assert_eq!(of(more), Ok(()));
        }
    }
}
