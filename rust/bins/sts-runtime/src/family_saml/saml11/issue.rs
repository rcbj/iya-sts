// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A SAML 1.1 RELYING PARTY IS SENT: the assertion, the Response
//! around it, and either in a form or behind an artifact.

use std::sync::Arc;

use axum::response::Response;
use base64::Engine;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::js;
use sts_credentials::phishing::PhishingResistance;
use sts_http::i18n::Translator;
use sts_http::{error_page, scripts};
use sts_saml::artifact::{row_key, usable_ttl_s};
use sts_saml::assertion::{gen_id, iso_at, Instants};
use sts_saml::model::term;
use sts_saml::saml11::{self, Attribute11, Locality, Options11};
use sts_saml::saml11_profile::{self as wire, PostWords, Response11};
use sts_saml::signing_failure::SigningFailure;

use super::super::issue::{no_store, reading_of};
use super::super::{number_of, text};
use super::{Profile, Said, Saml11, PROTOCOL, RESPONDER_PATH, RP_KIND};
use crate::browser_sso::Visit;
use crate::family_oid4vc::{answer, now_ms};
use crate::saml_claims::{About, SamlClaims};

const CLAIM_NS: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims";
const MS_CLAIM_NS: &str =
    "http://schemas.microsoft.com/ws/2008/06/identity/claims";
const MACE_NS: &str = "urn:mace:shibboleth:1.0:attributeNamespace:uri";
const MACE_PREFIX: &str = "urn:mace:dir:attribute-def:";

/// Where an assertion goes.
pub(super) struct To {
    pub rp: String,
    pub provider: String,
    pub acs: String,
    pub profile: Profile,
    pub target: String,
    /// The endpoint the flow arrived at, an alias of `rp` or ''.
    pub scoped: String,
}

/// What an answer over SOAP says.
#[derive(Default)]
pub(super) struct Reply<'a> {
    pub status: &'a str,
    pub message: String,
    pub assertion: String,
    pub in_response_to: &'a str,
    pub recipient: &'a str,
    pub rp: &'a str,
}

fn username(session: &Json) -> String {
    text(&session["user"]["username"])
}

/// `new Date(authTime * 1000).toISOString()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn authenticated_at(session: &Json) -> String {
    let at = number_of(session.get("authTime"));
    let at = if at.is_finite() { at } else { 0.0 };
    iso_at((at * 1000.0) as i64, 0.0)
}

impl Saml11 {
    /// `attributesFor()`: the claims of a person, those with no value left
    /// out.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn attributes_for(
        &self,
        user: &Json,
        method: &str,
        instant: &str,
    ) -> Vec<Attribute11> {
        let user = self.saml.person_for(user);
        let of = |name: &str| text(&user[name]);
        let row = |namespace: &str, name: String, value: String| Attribute11 {
            name,
            namespace: namespace.to_string(),
            values: vec![value],
        };
        let claim =
            |name: &str, from: &str| row(CLAIM_NS, name.into(), of(from));
        let mace = |name: &str, from: &str| {
            row(MACE_NS, format!("{MACE_PREFIX}{name}"), of(from))
        };
        let mut rows = vec![
            claim("name", "username"),
            claim("givenname", "given_name"),
            claim("surname", "family_name"),
            claim("emailaddress", "email"),
            claim("nameidentifier", "sub"),
            claim("upn", "email"),
            row(MS_CLAIM_NS, "authenticationmethod".into(), method.into()),
            row(MS_CLAIM_NS, "authenticationinstant".into(), instant.into()),
            mace("uid", "username"),
            mace("mail", "email"),
            mace("givenName", "given_name"),
            mace("sn", "family_name"),
            mace("displayName", "name"),
        ];
        rows.retain(|row| row.values.iter().any(|v| !v.is_empty()));
        rows
    }

    /// `settingFor(rp, 'saml11.nameIdFormat')`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn name_id_format(&self, rp: &str) -> String {
        match text(&self.saml.apps().setting_for(rp, "saml11.nameIdFormat")) {
            none if none.is_empty() => {
                term("saml11.nameIdFormat", "unspecified").to_string()
            }
            format => format,
        }
    }

    /// `nameIdValueFor()`.
    #[tracing::instrument(level = "debug", skip(self, session))]
    pub(super) fn name_id_value(&self, format: &str, session: &Json) -> String {
        let is = |name: &str| format == term("saml11.nameIdFormat", name);
        let name = username(session);
        if is("emailAddress") {
            let email = text(&self.saml.person_for(&session["user"])["email"]);
            return if email.is_empty() { name } else { email };
        }
        if is("windowsDomainQualifiedName") {
            return format!("IYASTS\\{name}");
        }
        if is("x509SubjectName") {
            return format!("CN={name}");
        }
        name
    }

    /// `buildSaml11AssertionAsync()`: signed where the relying party's
    /// setting says, with what the realm's claim sets and the relying party's
    /// own add.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn assertion(
        &self,
        mut options: Options11,
        session_id: &str,
    ) -> Result<String, SigningFailure> {
        let claims = SamlClaims(&self.saml.deps().oauth.tokens.custom);
        options.custom = claims.saml11(About {
            subject: &options.subject,
            audience: &options.audience,
            session_id,
            application: "",
        });
        const WHAT: &str = "SAML 1.1 assertion";
        let rp = options.audience.clone();
        let lifetime = js::number(
            &self
                .saml
                .apps()
                .setting_for(&rp, "saml11.assertionLifetimeMin"),
        );
        let at = Instants::at(
            now_ms(),
            lifetime,
            self.saml.number("saml.clockSkewS"),
            gen_id(),
        );
        let code = codes::STS_SAML_0024;
        let key = match self.saml.on(&rp, "saml11.signAssertion") {
            true => Some(self.saml.key("saml11", code, WHAT)?),
            false => None,
        };
        let id = at.id.clone();
        let row = json!({
            "id": id, "subject": options.subject, "audience": rp,
            "expiresAt": now_ms() as f64 + lifetime * 60_000.0,
            "signed": key.is_some(),
        });
        let (xml, _) = self.saml.sign(code, WHAT, move || {
            saml11::build(&at, &options, key.as_ref())
        })?;
        self.saml.note_assertion("1.1", row);
        self.remember(&id, &xml, lifetime);
        Ok(xml)
    }

    // `rememberAssertion()`: for an AssertionIDReference, the oldest going
    // once the realm holds as many as it may.
    fn remember(&self, id: &str, xml: &str, lifetime_min: f64) {
        let skew = self.saml.number("saml.clockSkewS").max(0.0);
        let lifetime = if lifetime_min > 0.0 {
            lifetime_min
        } else {
            60.0
        };
        let until = now_ms() as f64 + (lifetime * 60.0 + skew) * 1000.0;
        let held = &self.saml.stack.assertions11;
        held.set(id, json!({ "xml": xml, "expires": until as i64 }));
        let cap = self.saml.number("saml11.assertionCacheMax").max(0.0);
        let over = held.len().saturating_sub(cap as usize);
        if over > 0 {
            for key in held.keys().into_iter().take(over) {
                held.delete(&key);
            }
        }
    }

    // `buildAssertionFor()`.
    fn assertion_for(
        &self,
        visit: &Visit,
        session: &Json,
        contexts: &[String],
        to: &To,
    ) -> Result<String, SigningFailure> {
        let class =
            PhishingResistance::assertion_uri(session, &json!(contexts));
        let method = if class.is_empty() {
            reading_of(session).saml11
        } else {
            class
        };
        let format = self.name_id_format(&to.rp);
        let instant = authenticated_at(session);
        let address = visit.request.address.as_str();
        let address = address.strip_prefix("::ffff:").unwrap_or(address);
        let options = Options11 {
            subject: username(session),
            audience: to.rp.clone(),
            issuer: to.provider.clone(),
            attributes: self.attributes_for(
                &session["user"],
                &method,
                &instant,
            ),
            authn_instant: instant,
            authn_method: method,
            name_id_value: Some(self.name_id_value(&format, session)),
            name_id_format: format,
            name_qualifier: to.provider.clone(),
            confirmation_method: term(
                "saml11.confirmation",
                match to.profile {
                    Profile::Post => "bearer",
                    Profile::Artifact => "artifact",
                },
            )
            .to_string(),
            do_not_cache: to.profile == Profile::Post
                && self.saml.on("", "saml11.doNotCacheCondition"),
            locality: (!address.is_empty()).then(|| Locality {
                ip_address: address.to_string(),
                ..Locality::default()
            }),
            ..Options11::default()
        };
        self.assertion(options, &text(&session["id"]))
    }

    /// `buildResponse()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn response(
        &self,
        reply: Reply<'_>,
    ) -> Result<String, SigningFailure> {
        const WHAT: &str = "SAML 1.1 Response";
        let code = codes::STS_SAML_0033;
        let key = match self.saml.on(reply.rp, "saml11.signResponse") {
            true => Some(self.saml.key("saml11", code, WHAT)?),
            false => None,
        };
        let said = Response11 {
            id: gen_id(),
            issue_instant: iso_at(now_ms(), 0.0),
            recipient: reply.recipient.to_string(),
            in_response_to: reply.in_response_to.to_string(),
            status: reply.status.to_string(),
            status_message: reply.message,
            assertion: reply.assertion,
        };
        self.saml.sign(code, WHAT, move || {
            wire::build_response(&said, key.as_ref())
        })
    }

    /// `issueSignIn()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn issue(
        self: &Arc<Self>,
        visit: &Visit,
        session: &Json,
        contexts: &[String],
        to: &To,
    ) -> Response {
        self.issued(visit, session, contexts, to)
            .unwrap_or_else(|failure| self.unsigned(visit, &failure))
    }

    fn issued(
        &self,
        visit: &Visit,
        session: &Json,
        contexts: &[String],
        to: &To,
    ) -> Result<Response, SigningFailure> {
        let assertion = self.assertion_for(visit, session, contexts, to)?;
        let sid = text(&session["id"]);
        self.record(json!({
            "identifier": to.rp,
            "kind": RP_KIND,
            "protocol": PROTOCOL,
            "sessionId": sid,
            "user": username(session),
            "note": match to.profile {
                Profile::Post => "was issued a Browser/POST assertion",
                Profile::Artifact => "was issued a Browser/Artifact assertion",
            },
            "fields": {
                "samlEntityId": to.rp,
                "samlAssertionConsumerService": to.acs,
                "samlResponseBinding": to.profile.uri(),
            },
        }));
        let format = self.name_id_format(&to.rp);
        let given = json!({
            "acs": to.acs,
            "providerId": to.provider,
            "profile": to.profile.name(),
            "at": now_ms(),
            "nameId": self.name_id_value(&format, session),
        });
        let sessions = &self.saml.deps().sessions;
        let noted = sessions.note_session_changed(&sid, |held| {
            let there = held
                .entry("saml11RelyingParties")
                .or_insert_with(|| json!({}));
            if !there.is_object() {
                *there = json!({});
            }
            there[to.rp.as_str()] = given;
        });
        if !noted {
            // Ended while this was being answered: nobody is signed in to
            // assert anything about.
            return Ok(self.error(
                visit,
                &Said {
                    status: 400,
                    code: Some(codes::STS_SAML_0031),
                    title: "The sign-in did not complete",
                    detail: "The session ended while this request was being \
                             answered."
                        .to_string(),
                    background: "authnFailed",
                    rp: &to.rp,
                    acs: &to.acs,
                    target: Some(&to.target),
                    ..Said::default()
                },
            ));
        }
        self.deliver(visit, to, assertion, &username(session))
    }

    // `deliver()`.
    fn deliver(
        &self,
        visit: &Visit,
        to: &To,
        assertion: String,
        subject: &str,
    ) -> Result<Response, SigningFailure> {
        if to.profile == Profile::Artifact {
            let made = wire::mint(&to.provider);
            let made =
                made.filter(|one| self.stash(one, to, &assertion, subject));
            let Some(artifact) = made else {
                return Ok(self.store_full(visit, to));
            };
            let mut url = format!(
                "{}{}SAMLart={}",
                to.acs,
                if to.acs.contains('?') { '&' } else { '?' },
                sts_saml::binding::encode_uri_component(&artifact)
            );
            if !to.target.is_empty() {
                url.push_str(&format!(
                    "&TARGET={}",
                    sts_saml::binding::encode_uri_component(&to.target)
                ));
            }
            tracing::info!(
                "saml11: artifact {}… stands for an assertion for {}; it is \
                 resolvable once, at {RESPONDER_PATH}.",
                &artifact[..12],
                to.rp
            );
            return Ok(no_store(self.saml.browser.redirect(visit, 303, &url)));
        }
        let xml = self.response(Reply {
            status: term("saml11.status", "Success"),
            assertion,
            recipient: &to.acs,
            rp: &to.rp,
            ..Reply::default()
        })?;
        let message =
            base64::engine::general_purpose::STANDARD.encode(xml.as_bytes());
        Ok(self
            .saml
            .browser
            .translated(visit, |t| self.post_page(visit, t, to, &message)))
    }

    // `postProfilePage()` and `sendPostProfile()`.
    fn post_page(
        &self,
        visit: &Visit,
        t: &Translator<'_>,
        to: &To,
        message: &str,
    ) -> Response {
        let say = |key: &str, with: &[(&str, &str)]| {
            error_page::html(t, &format!("handoff.{key}"), with)
        };
        let browser = &self.saml.browser;
        let held = browser.held_form(visit, t, &to.acs, "saml11-form");
        let title = error_page::text(t, "handoff.saml11.signingIn.title", &[]);
        let length = message.len().to_string();
        let words = PostWords {
            title: title.clone(),
            sub: say("saml11.signingIn.sub", &[]),
            continue_label: say("common.continueToRp", &[]),
            posting_to: say("common.postingTo", &[("destination", &to.acs)]),
            field_line: say(
                "common.field",
                &[("field", "SAMLResponse"), ("length", &length)],
            ),
            target_line: match to.target.as_str() {
                "" => say("saml11.targetNone", &[]),
                target => say("saml11.targetEchoed", &[("target", target)]),
            },
            autopost_line: match held {
                Some(_) => say("common.leaving.held", &[]),
                None => {
                    say("common.autopost", &[("script", wire::AUTOPOST_PATH)])
                }
            },
        };
        let mut inner = wire::post_profile_page(
            &to.acs,
            message,
            &to.target,
            &words,
            held.as_deref().unwrap_or(""),
        );
        let mut set = scripts::ScriptSet::new();
        if held.is_none() {
            inner.push_str(&set.tag(
                wire::AUTOPOST_PATH,
                &scripts::integrity_of(wire::AUTOPOST_SCRIPT.as_bytes()),
                false,
            ));
        }
        let policy = sts_http::csp::content_security_policy(&[(
            "script-src",
            Some(&set.sources()),
        )]);
        answer(
            200,
            "text/html",
            &[
                ("cache-control", "no-store"),
                ("content-security-policy", &policy),
            ],
            wire::page(&title, &inner, &error_page::html_attributes(t)),
            true,
        )
    }

    // `stashArtifact()`: false where the realm holds as many as it may.
    fn stash(
        &self,
        artifact: &str,
        to: &To,
        assertion: &str,
        subject: &str,
    ) -> bool {
        let ttl = js::number(
            &self.saml.apps().setting_for(&to.rp, "saml11.artifactTtlS"),
        );
        let now = now_ms();
        let held = &self.saml.stack.artifacts11;
        held.in_realm(&sts_core::realm::current_id())
            .retain(|_, one| number_of(one.get("expires")) >= now as f64);
        if held.len() as f64 >= self.saml.number("saml11.maxArtifacts") {
            return false;
        }
        held.set(
            &row_key(artifact),
            json!({
                "expires": now + (usable_ttl_s(ttl) * 1000.0) as i64,
                "assertion": assertion,
                "rpId": to.rp,
                "providerId": to.provider,
                "scopedId": to.scoped,
                "subject": subject,
                "createdAt": now,
            }),
        );
        true
    }

    // `refuseFullArtifactStore()`.
    fn store_full(&self, visit: &Visit, to: &To) -> Response {
        tracing::warn!(
            "{}saml11: no artifact could be issued for \"{}\": the realm \
             already holds saml11.maxArtifacts unresolved artifacts, and a \
             full store refuses rather than forget one.",
            tag(codes::STS_SAML_0110),
            to.rp
        );
        self.error(
            visit,
            &Said {
                status: 503,
                code: Some(codes::STS_SAML_0110),
                title: "Busy — SAML 1.1",
                detail: "This service is holding as many unresolved SAML 1.1 \
                         artifacts as it is configured to \
                         (saml11.maxArtifacts), so it cannot issue another \
                         one until some are resolved or expire. Nothing was \
                         sent to the relying party. Try again shortly."
                    .to_string(),
                rp: &to.rp,
                ..Said::default()
            },
        )
    }
}
