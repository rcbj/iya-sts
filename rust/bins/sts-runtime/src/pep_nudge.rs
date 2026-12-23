// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE WORD TO A REMOTE ENFORCEMENT POINT THAT THERE IS SOMETHING TO PULL
//! (`xacml/xacml_pep_http.ts`, #444). It is signed by the realm, goes over
//! https with the point's certificate verified in every mode, and carries no
//! policy: a point that never hears one converges on its next poll.
//!
//! A difference from Node: where `global.publicBaseUrl` pins nothing the
//! word names the service by the realm's path alone, and not by the address
//! the request that made the change arrived at. The path is what a point
//! compares.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use hyper::Method;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::settings::Settings;
use sts_core::unit;
use sts_crypto::algorithms::{Registry as Algorithms, Surface};
use sts_crypto::signature_policy;
use sts_oauth::token_endpoint::{KeySetSigner, Signer};
use sts_pap::peps::certificates::USE_CASE;
use sts_pap::peps::clusters::Clusters;
use sts_pap::peps::ports::{Nudge, Nudged};
use sts_pdp::js::{self, Object};
use sts_pki::authority::hierarchy::thumbprint_of;
use sts_store::persistence::Persistence;
use sts_threads::crypto::CryptoPool;
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::PEP_NUDGE;
use sts_trust::truststores::Truststores;
use url::Url;

use crate::admin_families::{finish, AdminFamilies};
use crate::family_gate::within;
use crate::outbound::{Ask, Effect, How, OutboundDoor, Pin};
use crate::pep_ports::{locked, permits_of};
use sts_core::unit::outside;

const TYPE: &str = "pep-nudge+jwt";
const EVENT: &str = "policy-repository-changed";
const LIFETIME_S: i64 = 60;
const MAX_BODY: usize = 16 * 1024;
/// What a point can verify (`PEP_VERIFIES`).
const VERIFIED: [&str; 9] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384",
    "ES512",
];
/// Retired on 2026-11-14: a word goes over https, verified, in every mode.
const RETIRED: [&str; 2] = [
    "xacml.pepNotifyAllowHttp",
    "xacml.pepNotifySkipTlsVerification",
];
const CONVERGES: &str = ". The PEP converges on its next poll.";
const PINNED: &str =
    "the PEP's certificate is refused: the certificate chains to this \
     service's Root but was not issued by this realm's Remote PEP listeners \
     (pep-tls) Issuing CA";

/// Sends them, in the ambient realm.
pub(crate) struct Nudger {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    registry: Arc<RealmRegistry>,
    audit: Arc<sts_audit::AuditLog>,
    persistence: Arc<Persistence>,
    crypto: Arc<CryptoPool>,
    outbound: Arc<OutboundDoor>,
    truststores: Arc<Truststores>,
    families: Arc<AdminFamilies>,
    /// The retired settings a line was written about.
    said: Mutex<HashSet<&'static str>>,
}

/// Why an address is not dialled; the code where it has one of its own.
struct Verdict {
    why: String,
    code: Option<ErrorCode>,
}

fn unsent(why: impl Into<String>) -> Nudged {
    Nudged {
        ok: false,
        status: 0,
        why: why.into(),
    }
}

impl Nudger {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn new(
        from: &crate::admin_api::AdminParts,
        families: Arc<AdminFamilies>,
    ) -> Nudger {
        Nudger {
            settings: from.settings.clone(),
            mode: from.mode.clone(),
            registry: from.registry.clone(),
            audit: from.audit.clone(),
            persistence: from.persistence.clone(),
            crypto: from.threads.crypto.clone(),
            outbound: from.trust.outbound.clone(),
            truststores: from.trust.truststores.clone(),
            families,
            said: Mutex::default(),
        }
    }

    fn is_on(&self, key: &str) -> bool {
        self.settings.value_of(key).as_bool()
    }

    fn text(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().to_string()
    }

    // `allowedHosts()`.
    fn allowed_hosts(&self) -> Vec<String> {
        self.text("xacml.pepNotifyAllowedHosts")
            .split(',')
            .map(|one| js::trim(one).to_lowercase())
            .filter(|one| !one.is_empty())
            .collect()
    }

    fn timeout_ms(&self) -> u64 {
        let ms = self.settings.value_of("xacml.pepNotifyTimeoutMs").as_int();
        u64::try_from(ms).unwrap_or(0)
    }

    // `announceRetired()`.
    fn announce_retired(&self) {
        for key in RETIRED {
            if self.is_on(key) && locked(&self.said).insert(key) {
                tracing::warn!(
                    "{}xacml: {key} is on and is IGNORED: it was retired on \
                     2026-11-14, and a nudge is sent over https with the \
                     PEP's certificate verified, in every mode. A PEP whose \
                     notify URL is http converges by polling. Remove the \
                     setting to silence this; said once per process.",
                    tag(codes::STS_XACML_0258)
                );
            }
        }
    }

    // `urlVerdict()`; none for an address that may be dialled.
    fn verdict(&self, raw: &str) -> Option<Verdict> {
        let no = |why: String| Some(Verdict { why, code: None });
        if raw.is_empty() {
            return no("There is no notify URL on this PEP, so it is never \
                       nudged. That is not a fault: the nudge is an \
                       optimisation and the PEP still pulls on its own \
                       interval."
                .into());
        }
        let Ok(url) = Url::parse(raw) else {
            return no("That is not a URL.".into());
        };
        match url.scheme() {
            "https" => {}
            "http" => {
                self.announce_retired();
                return Some(Verdict {
                    why: "This notify URL is plain http, and a nudge is \
                          sent over https only: register the PEP's HTTPS \
                          notify URL, https://<host>:<PEP_HTTPS_PORT>/notify. \
                          Until then it converges by polling."
                        .into(),
                    code: Some(codes::STS_XACML_0259),
                });
            }
            other => {
                return no(format!(
                    "A notify URL is https; this one is \"{other}\"."
                ))
            }
        }
        let host = url.host_str().unwrap_or("").to_lowercase();
        let list = self.allowed_hosts();
        if !list.is_empty() && !list.contains(&host) {
            return no(format!(
                "The host \"{host}\" is not in xacml.pepNotifyAllowedHosts \
                 ({}).",
                list.join(", ")
            ));
        }
        let refused = self.outbound.hosts().list_permits(&host).err()?;
        no(refused.why)
    }

    // `recordUndelivered()`.
    fn undelivered(&self, code: ErrorCode, origin: &str, summary: &str) {
        self.audit.failure(
            code.as_ref(),
            &json!({
                "action": "service.failure", "protocol": "XACML",
                "channel": "http", "target": origin,
                "summary": summary, "outcome": "error",
            }),
        );
    }

    // `pdpIdentity()` and `realmPrefix()`.
    fn identity(&self) -> (String, String) {
        let prefix = self.registry.current_prefix();
        let pinned = self.text("global.publicBaseUrl");
        let pinned = pinned.trim().trim_end_matches('/');
        let pdp = if pinned.is_empty() {
            String::new()
        } else {
            format!("{pinned}{prefix}")
        };
        (pdp, prefix)
    }

    // The first of the realm's JOSE signing list a point can verify, else
    // the realm's default.
    fn algorithm(&self) -> String {
        let policy = signature_policy::installed();
        let table = Algorithms::get();
        let listed = self.settings.value_of("keys.signingAlgorithms");
        let names: Vec<String> = if listed.as_list().is_empty() {
            let mut all = vec!["RS256".to_string()];
            all.extend(table.jose_names(|_| true));
            all
        } else {
            listed.as_list().to_vec()
        };
        let usable: Vec<String> = names
            .into_iter()
            .filter(|alg| {
                table
                    .by_spelling(Surface::Jose, alg)
                    .is_some_and(|row| row.family != "hmac")
                    && policy.sign_cause(Surface::Jose, alg).is_none()
            })
            .collect();
        usable
            .iter()
            .find(|alg| VERIFIED.contains(&alg.as_str()))
            .or(usable.first())
            .cloned()
            .unwrap_or_else(|| "RS256".to_string())
    }

    async fn signed(
        &self,
        pdp: &str,
        prefix: &str,
        pep: &str,
        full: bool,
    ) -> Result<String, String> {
        let sets = self
            .persistence
            .key_sets()
            .ok_or("no key set is held for this realm")?;
        let set = sets.open_or_make(&realm::current_id()).await?;
        let issuer = [pdp, prefix, "/"]
            .into_iter()
            .find(|one| !one.is_empty())
            .unwrap_or("/");
        let now = chrono::Utc::now().timestamp();
        let id = sts_crypto::random::random_token(Some(128))
            .map_err(|e| e.to_string())?;
        let mut claims = Object::new();
        claims.insert("iss".into(), json!(issuer));
        claims.insert("aud".into(), json!(pep));
        claims.insert("iat".into(), json!(now));
        claims.insert("exp".into(), json!(now + LIFETIME_S));
        claims.insert("jti".into(), json!(id));
        claims.insert("event".into(), json!(EVENT));
        if full {
            claims.insert("full".into(), json!(true));
        }
        let signer = KeySetSigner {
            set: Arc::new(set),
            threads: self.crypto.clone(),
        };
        let alg = self.algorithm();
        let jws = signer.sign(&claims, TYPE, &alg).await;
        jws
    }

    // The realm's pep-tls authority, and what a point it certified is held
    // to. An assigned truststore takes the authority's place as an anchor.
    fn trust(&self) -> Result<(Vec<String>, Option<Pin>), String> {
        let chain = self.families.authority().and_then(|authority| {
            authority.describe_issuer(&realm::current_id(), USE_CASE)
        });
        let Some(chain) = chain else {
            return Ok((Vec::new(), None));
        };
        let pem = |one: &Json| js::text(one.get("certificatePem"));
        let issuing = pem(&chain);
        let root = pem(&chain["root"]);
        // An unread authority pins nobody: nothing is sent.
        const UNREAD: &str = "the realm's pep-tls authority does not read";
        let pin = Pin {
            root: thumbprint_of(&root).ok_or(UNREAD)?,
            issuing: thumbprint_of(&issuing).ok_or(UNREAD)?,
            code: codes::STS_XACML_0260,
            why: PINNED,
        };
        let assigned = self
            .truststores
            .names_for(PEP_NUDGE.use_case, None)
            .map_err(|fault| fault.why)?
            .assigned;
        let anchors = if assigned {
            Vec::new()
        } else {
            vec![issuing, pem(&chain["intermediate"]), root]
        };
        Ok((anchors, Some(pin)))
    }

    /// `nudge()`: tells one point, and says what it answered.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) async fn send(
        &self,
        pep: &str,
        url: &str,
        full: bool,
    ) -> Nudged {
        if let Some(open) = unit::held_back("a change nudge to a PEP") {
            return unsent(open);
        }
        if !self.is_on("xacml.pepNotify") {
            return unsent(
                "xacml.pepNotify is off, so nothing was dialled. The PEP \
                 converges on its next poll.",
            );
        }
        if let Some(problem) = self.verdict(url) {
            let summary = if problem.code.is_some() {
                "A change nudge was not sent: the PEP's notify URL is plain \
                 http, and a nudge is sent over https only."
            } else {
                "A change nudge was not sent: the PEP's notify URL is \
                 outside this service's outbound bounds."
            };
            let code = problem.code.unwrap_or(codes::STS_XACML_0066);
            self.undelivered(code, "", summary);
            return unsent(problem.why);
        }
        self.announce_retired();
        let origin = Url::parse(url)
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default();
        let (anchors, pin) = match self.trust() {
            Ok(trust) => trust,
            Err(why) => {
                self.unverifiable(&origin);
                return unsent(why);
            }
        };
        let (pdp, prefix) = self.identity();
        let jws = match self.signed(&pdp, &prefix, pep, full).await {
            Ok(jws) => jws,
            Err(why) => {
                self.undelivered(
                    codes::STS_XACML_0353,
                    &origin,
                    "A change nudge was not sent: the realm could not sign \
                     it.",
                );
                return unsent(format!(
                    "The nudge could not be signed: {why}{CONVERGES}"
                ));
            }
        };
        let mut body = json!({
            "event": EVENT, "at": sts_core::time::iso(chrono::Utc::now()),
            "pdp": pdp,
        });
        if full {
            body["full"] = json!(true);
        }
        body["jws"] = json!(jws);
        let ask = Ask {
            family: &PEP_NUDGE,
            url,
            method: Method::POST,
            headers: vec![("Content-Type", "application/json".to_string())],
            body: body.to_string().into_bytes(),
            agent: "xacml-pdp-notify",
            timeout: Duration::from_millis(self.timeout_ms()),
            cap: MAX_BODY,
            ca: anchors,
            identity: None,
            exemption: Exemption::default(),
            signed_artifact: false,
            effect: Effect::Changes,
        };
        let answered = self.outbound.send_pinned(ask, Vec::new(), pin).await;
        match answered {
            Ok(answer) => self.answered(&origin, &answer),
            Err(none) => self.unanswered(&origin, none),
        }
    }

    fn answered(
        &self,
        origin: &str,
        answer: &crate::outbound::Answer,
    ) -> Nudged {
        let status = answer.status;
        let said = |ok: bool, why: String| Nudged { ok, status, why };
        match status {
            200..=299 => said(true, format!("The PEP answered {status}.")),
            300..=399 => {
                self.undelivered(
                    codes::STS_XACML_0067,
                    origin,
                    "A PEP's notify endpoint answered a nudge with a \
                     redirect, which is not followed.",
                );
                said(
                    false,
                    format!(
                        "The notify endpoint answered {status}. Redirects \
                         are not followed: a nudge posted wherever a \
                         Location said would be this service dialling an \
                         address nobody configured."
                    ),
                )
            }
            _ => {
                self.undelivered(
                    codes::STS_XACML_0068,
                    origin,
                    &format!(
                        "A PEP's notify endpoint answered a nudge with HTTP \
                         {status}."
                    ),
                );
                let text = String::from_utf8_lossy(&answer.body);
                let text: String = js::trim(&text).chars().take(300).collect();
                let more = if text.is_empty() {
                    ".".to_string()
                } else {
                    format!(": {text}")
                };
                said(false, format!("The PEP answered {status}{more}"))
            }
        }
    }

    fn unverifiable(&self, origin: &str) {
        self.undelivered(
            codes::STS_CORE_0104,
            origin,
            "A change nudge was not sent: the CA file \
             xacml.pepNotifyCaFile names cannot be used.",
        );
    }

    fn unanswered(
        &self,
        origin: &str,
        none: crate::outbound::Unanswered,
    ) -> Nudged {
        let why = none.why;
        match none.how {
            How::Host => {
                self.undelivered(
                    codes::STS_XACML_0066,
                    origin,
                    "A change nudge was not sent: the notify URL's host is \
                     outside security.outboundAllowedHosts.",
                );
                return unsent(why);
            }
            How::Build if none.code == Some(codes::STS_CORE_0104) => {
                self.unverifiable(origin);
                return unsent(why);
            }
            How::TimedOut => {
                self.undelivered(
                    codes::STS_XACML_0069,
                    origin,
                    "A PEP's notify endpoint did not answer a nudge within \
                     xacml.pepNotifyTimeoutMs.",
                );
                return unsent(format!(
                    "The nudge could not be delivered: the notify endpoint \
                     did not answer within {}ms{CONVERGES}",
                    self.timeout_ms()
                ));
            }
            _ => {}
        }
        if none.code == Some(codes::STS_XACML_0260) {
            tracing::warn!(
                "{}xacml: a nudge to {origin} was refused before anything \
                 was sent: {why}.",
                tag(codes::STS_XACML_0260)
            );
        }
        self.undelivered(
            codes::STS_XACML_0070,
            origin,
            "A nudge could not be delivered to a PEP's notify endpoint: the \
             connection failed.",
        );
        unsent(format!(
            "The nudge could not be delivered: {why}{CONVERGES}"
        ))
    }

    fn sends(&self) -> bool {
        self.is_on("xacml.pepNotify") && self.is_on("xacml.remotePeps")
    }

    // `dispatchNudge()`: every point of the realm that has an address, or
    // these ones.
    async fn dispatch(
        self: Arc<Self>,
        clusters: Arc<Clusters>,
        what: String,
        only: Option<Vec<String>>,
    ) {
        let at = realm::current_id();
        let permits = permits_of(&self.mode, &self.settings);
        let rows = match clusters.notifiable(&at, permits) {
            Ok(rows) => rows,
            Err(why) => {
                tracing::warn!(
                    "{}xacml: which PEPs to nudge could not be read: {why}",
                    tag(codes::STS_XACML_0065)
                );
                return;
            }
        };
        let rows: Vec<(String, String)> = rows
            .into_iter()
            .filter(|(name, _)| only.as_ref().is_none_or(|o| o.contains(name)))
            .collect();
        if rows.is_empty() {
            return;
        }
        tracing::info!(
            "xacml: {what}; nudging {} registered PEP(s) to pull. The nudge \
             is an optimisation — every one of them would converge on its \
             next poll without it.",
            rows.len()
        );
        let each = rows.iter().map(|(name, url)| async {
            let sent = self.send(name, url, false).await;
            if let Err(why) =
                clusters.registry().record_notify(&at, name, &sent.why)
            {
                tracing::debug!("a nudge's outcome was not kept: {why}");
            }
            sent.ok
        });
        let done = futures_util::future::join_all(each).await;
        let failed = done.iter().filter(|ok| !**ok).count();
        if failed > 0 {
            tracing::warn!(
                "xacml: {failed} of {} nudge(s) were not delivered. Each is \
                 recorded on that PEP's row at /admin/xacml/peps. No policy \
                 change is lost by this: those PEPs converge on their next \
                 poll.",
                done.len()
            );
        }
    }

    /// Tells the points once the operation is committed, all of the realm's
    /// or these.
    #[tracing::instrument(level = "debug", skip(self, clusters))]
    pub(crate) fn after(
        self: &Arc<Self>,
        clusters: &Weak<Clusters>,
        realm: &str,
        only: Option<Vec<String>>,
        what: &str,
    ) {
        let (me, clusters) = (self.clone(), clusters.clone());
        let what = what.to_string();
        let told = within(&self.registry, realm, || {
            if !me.sends() {
                return;
            }
            unit::after_commit(move || {
                let Some(clusters) = clusters.upgrade() else {
                    return;
                };
                let work = me.dispatch(clusters, what, only);
                drop(unit::background(
                    "a nudge says there is something to pull",
                    realm::run(realm::current(), work),
                ));
            });
        });
        if told.is_none() {
            tracing::debug!("a change in no realm nudges nobody");
        }
    }
}

/// The port the points' acts tell through, with the register it reads.
pub(crate) struct Told {
    pub nudger: Arc<Nudger>,
    pub clusters: Weak<Clusters>,
}

impl Nudge for Told {
    fn url_problem(&self, realm: &str, url: &str) -> Option<String> {
        let nudger = &self.nudger;
        within(&nudger.registry, realm, || {
            nudger.verdict(url).map(|problem| problem.why)
        })
        .unwrap_or_else(|| Some("There is no such realm.".to_string()))
    }

    fn described(&self, realm: &str) -> Json {
        let nudger = &self.nudger;
        within(&nudger.registry, realm, || {
            json!({
                "on": nudger.is_on("xacml.pepNotify"),
                "allowedHosts": nudger.allowed_hosts(),
                "transport": {
                    "allowHttp": false, "skipTlsVerification": false,
                    "skipTlsVerificationSet": nudger.is_on(RETIRED[1]),
                    "caFile": nudger.text("xacml.pepNotifyCaFile"),
                },
                "timeoutMs": nudger.timeout_ms(),
            })
        })
        .unwrap_or(Json::Null)
    }

    // What the operation has written is committed first: a point told of it
    // pulls at once.
    fn now(&self, realm: &str, name: &str, url: &str, full: bool) -> Nudged {
        let nudger = &self.nudger;
        within(&nudger.registry, realm, || {
            finish(outside(nudger.send(name, url, full)))
                .unwrap_or_else(|refusal| unsent(refusal.why))
        })
        .unwrap_or_else(|| unsent("There is no such realm."))
    }

    fn later(&self, realm: &str, names: &[String], why: &str) {
        if !names.is_empty() {
            let names = Some(names.to_vec());
            self.nudger.after(&self.clusters, realm, names, why);
        }
    }
}
