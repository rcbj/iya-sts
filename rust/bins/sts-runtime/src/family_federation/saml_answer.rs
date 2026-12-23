// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! AN ANSWER THAT IS AN ASSERTION (`consumeSamlResponse()` and
//! `consumeWsFedResponse()`): SAML 2.0's, SAML 1.1's and WS-Federation's.
//!
//! **An assertion is good for one sign-in, in every node.** It is claimed in
//! the realm's history of used documents before anybody is signed in with
//! it. One that signed nobody in is let go of again.

use axum::response::Response;
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::time::now_ms_f64;
use sts_crypto::b64;
use sts_federation::record::Record;
use sts_federation::relying::asks;
use sts_federation::relying::assertion::{self, Held, Presented, Verified};
use sts_federation::relying::encryption::Legacy;
use sts_federation::relying::flow::{self, Flow};
use sts_federation::relying::oauth::{sent, Sent};
use sts_federation::relying::sign_in::Signer;
use sts_federation::relying::Refused;
use sts_federation::secrets::pem_of;
use sts_oauth::used_assertions::{ClaimAsk, NotClaimed};
use sts_trust::checks::Ask as TrustAsk;
use sts_trust::material::Cert;
use sts_trust::revocation::registered::Material;

use super::answer::not_now;
use super::ports::Rules;
use super::stores::NotTaken;
use super::{failed, Step, Turn};

/// What an answer brought.
enum Brought {
    Response { xml: String, version: &'static str },
    Wresult(String),
}

impl Turn<'_> {
    /// An answer for a relationship whose partner answers in XML.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn assertion(
        &mut self,
        record: &Record,
        params: &Sent,
    ) -> Step<Response> {
        let handle = self.handle_of(record, params);
        self.release_cookie(&handle);
        let brought = self.brought(record, params)?;
        let verified = self.checked(record, brought)?;
        let flow = self.answers(record, &verified, &handle)?;
        self.still_accepted(record, &Signer::Certificate)?;
        let mut result = verified.result.clone();
        let flow = flow.unwrap_or_default();
        result.return_to = flow.return_to.clone();
        result.application = flow.application.clone();
        result.authn_pending = flow.authn_pending.clone();
        result.connect = flow.connect.clone();
        let used = &self.deps().oauth.used;
        let held = self
            .rt
            .block_on(used.claim(&self.claim_of(record, &verified)))
            .map_err(|no| not_claimed(record, &no))?;
        let done = self.complete(record, &flow, result);
        // The person was let in, or is one step from it: it is used.
        let spent = done.as_ref().is_ok_and(|r| r.status().as_u16() < 400);
        self.rt
            .block_on(self.deps().oauth.used.settle(&held, spent));
        done
    }

    fn handle_of(&self, record: &Record, params: &Sent) -> String {
        let said = |name: &str| sent(params, name).to_string();
        if record.protocol() == "wsfed" {
            return said("wctx");
        }
        let target = || match record.protocol() {
            "saml11" => {
                let base = &self.arrived.base;
                asks::saml11_handle(base, record, &said("TARGET"))
            }
            _ => String::new(),
        };
        [said("RelayState"), target(), said("fedctx")]
            .into_iter()
            .find(|handle| !handle.is_empty())
            .unwrap_or_default()
    }

    fn brought(&self, record: &Record, params: &Sent) -> Step<Brought> {
        let no = |code, what: &str, why: String| {
            Err(Refused::new(400, code, what, why))
        };
        let slo = asks::slo_url(&self.arrived.base, record);
        let nothing = "Nothing arrived";
        if record.protocol() == "wsfed" {
            let wa = sent(params, "wa");
            if !wa.is_empty() && wa != "wsignin1.0" {
                return no(
                    codes::STS_FED_0024,
                    "That is not a sign-in response",
                    format!(
                        "wa={wa}. This endpoint consumes wa=wsignin1.0. A \
                         partner's sign-out is consumed at {slo}. Configure \
                         that address at the partner as this relying \
                         party's sign-out URL."
                    ),
                );
            }
            return match sent(params, "wresult") {
                "" => no(
                    codes::STS_FED_0007,
                    nothing,
                    "The request carried no wresult. That is what a \
                     wsignin1.0 response puts the token in."
                        .to_string(),
                ),
                wresult => Ok(Brought::Wresult(wresult.to_string())),
            };
        }
        let encoded = sent(params, "SAMLResponse");
        if encoded.is_empty() && !sent(params, "SAMLRequest").is_empty() {
            return no(
                codes::STS_FED_0024,
                "That is a sign-out, and this is the sign-in endpoint",
                format!(
                    "A SAMLRequest arrived at the assertion consumer service \
                     for \"{}\". A partner's <LogoutRequest> is consumed at \
                     {slo} — this relationship's SingleLogoutService, \
                     published in its metadata. Configure that address at the partner.",
                    record.id()
                ),
            );
        }
        if encoded.is_empty() {
            return no(
                codes::STS_FED_0007,
                nothing,
                format!(
                    "This is the assertion consumer service for \"{}\" and \
                     the request carried no SAMLResponse. A browser that \
                     reached it by hand will see this; so will a partner \
                     configured to send its answer somewhere else.",
                    record.id()
                ),
            );
        }
        let xml =
            String::from_utf8_lossy(&b64::decode_as_node(encoded)).into_owned();
        let version = match record.protocol() {
            "saml11" => "1.1",
            _ => "2.0",
        };
        Ok(Brought::Response { xml, version })
    }

    // The signature, and all the assertion says of itself.
    fn checked(&self, record: &Record, brought: Brought) -> Step<Verified> {
        let deps = self.deps();
        let number = |key: &str| deps.settings.value_of(key).as_int();
        let is = |name: &str| deps.mode.predicate(name).unwrap_or(false);
        let base = &self.arrived.base;
        let (acs, entity_id) = (
            asks::acs_url(base, record),
            asks::our_entity_id(base, record),
        );
        let policy = crate::saml::xml_policy(&deps.settings, &deps.mode);
        let legacy = Legacy {
            broken_algorithms: is("usesBrokenAlgorithms"),
            legacy_hashes: is("allowsLegacyHashes"),
        };
        let skew_ms = number("oauth2.clockSkewS") * 1000;
        let max_auth_age = number("federation.maxPartnerAuthAgeS");
        let (record, fed) = (record.clone(), self.fed.clone());
        self.with_vault(move |vault| {
            let held = Held {
                facts: &Rules(&fed.shared.deps),
                vault,
                record: &record,
                acs,
                entity_id,
                policy,
                legacy,
                now_ms: now_ms_f64() as i64,
                skew_ms,
                max_auth_age,
            };
            match brought {
                Brought::Response { xml, version } => {
                    held.response(&xml, version)
                }
                Brought::Wresult(xml) => held.wresult(&xml),
            }
        })?
    }

    // The sign-in it answers, taken up.
    fn answers(
        &self,
        record: &Record,
        verified: &Verified,
        handle: &str,
    ) -> Step<Option<Flow>> {
        let flow = match self.fed.stores.take(self.rt, handle) {
            Ok(flow) => Some(flow),
            Err(NotTaken::Unknown) => None,
            Err(NotTaken::Unasked) => return Err(not_now()),
        };
        let same_browser = flow.as_ref().is_none_or(|flow| {
            let cookie = self.arrived.cookie(&flow.browser_cookie);
            flow.browser_cookie.is_empty()
                || flow::same_browser(&cookie, &flow.browser_binding)
        });
        let settings = &self.deps().settings;
        let presented = Presented {
            handle,
            flow: flow.as_ref(),
            same_browser,
            ttl_minutes: settings.value_of("federation.requestTtlMin").as_int(),
        };
        assertion::solicited(record, verified, &presented)?;
        Ok(flow)
    }

    // `claimAssertionOnce()`.
    fn claim_of(&self, record: &Record, verified: &Verified) -> ClaimAsk {
        let skew = self.deps().settings.value_of("oauth2.clockSkewS").as_int();
        let format = match verified.version {
            "1.1" => "saml11",
            _ => "saml",
        };
        ClaimAsk {
            format: format.to_string(),
            use_: "federated-sign-in".to_string(),
            issuer: record.trimmed("fedPeer").to_string(),
            identifier: verified.id.clone(),
            expires_at: verified.until + skew * 1000,
            subject: verified.result.subject.clone(),
            reserve: true,
            ..ClaimAsk::default()
        }
    }

    /// `signerStillAccepted()`, of the relationship's own certificate.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn certificate_stands(&self, record: &Record) -> Step<()> {
        let door = &self.deps().trust.door;
        let what = "The partner's signing certificate may no longer be used";
        let pem = pem_of("CERTIFICATE", record.text("fedSigningCertificate"));
        let ask = TrustAsk {
            named: true,
            ..TrustAsk::default()
        };
        let held = door
            .pinned("federation-partner", &Cert::from(pem.as_str()), &ask)
            .map_err(|fault| failed(fault.why))?;
        if !held.ok {
            return Err(Refused::new(
                401,
                held.code.unwrap_or(codes::STS_PKI_0238),
                what,
                format!(
                    "{} The signature verified against it: replace \
                     fedSigningCertificate, or switch off the row on \
                     /admin/pki/trust.",
                    held.why
                ),
            ));
        }
        let material = Material {
            certificate: Some(Cert::from(pem.as_str())),
            chain: Vec::new(),
            source: format!(
                "fedSigningCertificate on the relationship \"{}\"",
                record.id()
            ),
        };
        let revocation = door.revocation();
        let verdict = self
            .rt
            .block_on(revocation.registered_verdict_for(&material))
            .map_err(|fault| failed(fault.why))?;
        if !verdict.refused {
            return Ok(());
        }
        Err(Refused::new(
            401,
            codes::STS_PKI_0129,
            what,
            format!(
                "{} The signature verified against it, and a signature from \
                 a withdrawn key is worth nothing: replace \
                 fedSigningCertificate with the partner's current one.",
                verdict.why
            ),
        ))
    }
}

fn not_claimed(record: &Record, no: &NotClaimed) -> Box<Refused> {
    if !matches!(no, NotClaimed::Replay(_)) {
        tracing::warn!(
            "{}federation: {}: an assertion was refused because whether it \
             was used before could not be written down: {no:?}",
            tag(codes::STS_FED_0239),
            record.id()
        );
    }
    Refused::new(
        401,
        codes::STS_FED_0239,
        "The sign-in was refused",
        "This assertion has already been used.",
    )
}
