// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A REMOTE ENFORCEMENT POINT SAYS OF ITSELF AND PULLS: its
//! registration, its heartbeat, the policies it enforces, its proxy's
//! configuration, its settings, and the certificate of a listener it binds.
//!
//! **THE PULL IS THE CONTRACT.** Each answer carries a token over what was
//! sent, and a point that sends it back is told 304.

use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_pap::peps::pull;
use sts_pap::peps::registry::{
    hostname_of, identity_of, name_from, policy_sent, sync_token, Identity,
    PepRow,
};
use sts_pdp::js;
use sts_pdp::store::Refused as NotWritten;
use tokio::runtime::Handle;

use super::caller::{Caller, Credential};
use super::{
    fail, faulted, told, Arrived, Refused, Speaks, Told, Xacml, REVISION,
};

type Object = Map<String, Json>;

/// The prefixes of the cookies this service sets, which a proxy never sends
/// on (`cookie_wire.servicePrefixes()`).
const COOKIES: [&str; 3] = ["sts_*", "__Host-sts_*", "__Secure-sts_*"];

/// A document a point pulls, with the token it is known by.
pub(super) struct Pulled {
    pub token: String,
    pub body: Json,
    pub revision: Option<u64>,
}

impl Pulled {
    // 304 where the point holds it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn answer(self, sent: &Arrived) -> Response {
        let mut out = if sent.holds(&self.token) {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            let mut out = Response::new(axum::body::Body::empty());
            *out.status_mut() = StatusCode::NOT_MODIFIED;
            *out.headers_mut() = headers;
            out
        } else {
            told(200, &self.body)
        };
        // The token is base64url, which no quoting changes.
        if let Ok(tag) = HeaderValue::from_str(&format!("\"{}\"", self.token)) {
            out.headers_mut().insert(header::ETAG, tag);
        }
        if let Some(revision) = self.revision {
            out.headers_mut().insert(
                HeaderName::from_static(REVISION),
                HeaderValue::from(revision),
            );
        }
        out
    }
}

/// What a registration or a heartbeat the register refused is answered.
fn not_written(refused: &NotWritten) -> Response {
    let (status, error) = match refused.code {
        codes::STS_XACML_0021 => (404, "invalid_request"),
        codes::STS_XACML_0027 => (507, "server_error"),
        _ => (400, "invalid_request"),
    };
    fail(status, refused.code, error, &refused.why)
}

impl Xacml {
    /// The point behind a request that may do this.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn point(
        &self,
        rt: &Handle,
        sent: &Arrived,
        action: &str,
        what: &str,
    ) -> Result<Caller, Refused> {
        self.takes_points(Speaks::Json)?;
        let who = self.pep_identity(rt, sent);
        self.pep_access(sent, &who, action, what, Speaks::Json)?;
        Ok(who)
    }

    /// The point's row with its cluster's documents over its own.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn effective(
        &self,
        name: &str,
    ) -> Result<Option<PepRow>, Refused> {
        if name.is_empty() {
            return Ok(None);
        }
        let here = realm::current_id();
        let read = || {
            let row = self.points.registry.read(&here, name)?;
            row.map(|row| self.points.clusters.effective(&here, row))
                .transpose()
        };
        read().map_err(|fault| faulted(&fault))
    }

    // `embeddedIdentity()`: what kind of point it says it is, refused where
    // its account is bound to another application.
    fn kind_of(
        &self,
        body: &Json,
        kept: Option<&PepRow>,
        name: &str,
    ) -> Result<Identity, Refused> {
        let here = realm::current_id();
        let binding = &self.points.certificates.binding;
        let kind = body["kind"].as_str();
        let is_embedded = match kind {
            Some(kind) => kind == "embedded",
            None => kept.is_some_and(|row| row.kind == "embedded"),
        };
        let bound = if is_embedded {
            binding.of(&here, name).map_err(|fault| faulted(&fault))?
        } else {
            String::new()
        };
        identity_of(body, kept, &bound).map_err(|(status, refused)| {
            let what = if kept.is_some() {
                "a heartbeat"
            } else {
                "a registration"
            };
            tracing::info!(
                "xacml: remote PEP \"{name}\" refused: {}",
                refused.why
            );
            self.audit(json!({
                "action": "xacml.pep.register", "actor": name,
                "protocol": "XACML", "errorCode": refused.code.as_str(),
                "detail": format!(
                    "Remote PEP \"{name}\" was refused ({what}): {}",
                    refused.why),
            }));
            let error = match status {
                403 => "access_denied",
                _ => "invalid_request",
            };
            Box::new(fail(status, refused.code, error, &refused.why))
        })
    }

    // One act on the register. What a point is refused for writes nothing.
    fn write<T>(
        &self,
        act: impl Fn(&str) -> sts_pdp::ports::Asked<Result<T, NotWritten>>,
    ) -> Result<T, Refused> {
        let here = realm::current_id();
        self.shared.door.act(
            |_| match act(&here) {
                Ok(Ok(done)) => Ok(done),
                Ok(Err(refused)) => Err(Box::new(not_written(&refused))),
                Err(fault) => Err(faulted(&fault)),
            },
            || {
                faulted(&sts_pdp::ports::Fault(
                    "the directory was written to all the while".into(),
                ))
            },
        )
    }

    /// `POST /xacml/pep/register`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn register(&self, rt: &Handle, sent: &Arrived) -> Told {
        let asking = "a remote PEP registration";
        let who = self.point(rt, sent, "write", asking)?;
        let body = sent.parsed();
        if !who.is_authenticated && self.is_on("xacml.pepRequireCertificate") {
            return Ok(unproved(sent.over_tls));
        }
        let said = |name: &str| js::text(body.get(name));
        let raw = who.raw_name(&said("name"));
        let kind = self.kind_of(&body, None, &raw)?;
        let name = name_from(&raw);
        let notify = match said("notifyUrl") {
            url if url.is_empty() => said("notify_url"),
            url => url,
        };
        let host = match name.as_str() {
            "" => Ok(String::new()),
            _ => hostname_of(body.get("hostname")),
        };
        let hostname =
            host.map_err(|refused| Box::new(not_written(&refused)))?;
        let row = PepRow {
            name: name.clone(),
            identity: who.dn.clone(),
            certificate_subject: who.subject.clone(),
            thumbprint: who.thumbprint.clone(),
            authenticated: who.is_authenticated,
            notify_url: notify.clone(),
            bias: said("bias"),
            resource: said("resource"),
            version: said("version"),
            description: said("description"),
            hostname,
            kind: kind.kind.clone(),
            registered_application: kind.application.clone(),
            mode: kind.mode.clone(),
            protocol_version: kind.protocol_version,
            ..PepRow::default()
        };
        let registry = &self.points.registry;
        let is_new = self.write(|here| registry.register(here, row.clone()))?;
        self.audit(json!({
            "action": "xacml.pep.register",
            "actor": if who.dn.is_empty() { &name } else { &who.dn },
            "protocol": "XACML",
            "detail": format!(
                "Remote PEP \"{name}\" {}{}{}",
                if is_new { "registered" } else { "re-registered" },
                match kind.kind.as_str() {
                    "embedded" => format!(
                        " as embedded in \"{}\" ({}, protocol {})",
                        kind.application, kind.mode,
                        kind.protocol_version.unwrap_or_default()),
                    _ => String::new(),
                },
                match who.credential {
                    Credential::Token => " on a DPoP-bound access token.",
                    Credential::Certificate => " over mutual TLS.",
                    Credential::None => " with no client certificate.",
                }),
        }));
        let here = realm::current_id();
        let problem = self.points.nudge.url_problem(&here, &notify);
        let base = &sent.base;
        let answer = json!({
            "registered": true, "name": name, "created": is_new,
            "authenticated": who.is_authenticated,
            "verified": who.is_verified(), "verifiedWhy": who.why,
            "identity": who.dn,
            "syncToken": sync_token(self.snapshot()?.as_ref()),
            "policiesUrl": format!("{base}/xacml/pep/policies"),
            "heartbeatUrl": format!("{base}/xacml/pep/heartbeat"),
            "notify": {
                "url": Some(&notify).filter(|url| !url.is_empty()),
                "usable": problem.is_none(),
                "why": problem.unwrap_or_else(|| {
                    "This URL will be nudged when the repository changes."
                        .to_string()
                }),
            },
            "note": format!(
                "THE PULL IS THE CONTRACT. Poll {base}/xacml/pep/policies on \
                 your own interval and pass the syncToken you hold as \
                 ?since= — an unchanged repository answers 304. The nudge is \
                 an optimisation over that interval and never a replacement \
                 for it, so a PEP that is never nudged still converges."),
        });
        Ok(told(if is_new { 201 } else { 200 }, &answer))
    }

    /// `POST /xacml/pep/heartbeat`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn heartbeat(&self, rt: &Handle, sent: &Arrived) -> Told {
        let who = self.point(rt, sent, "write", "a remote PEP heartbeat")?;
        let body = sent.parsed();
        let name = name_from(&who.raw_name(&js::text(body.get("name"))));
        if name.is_empty() {
            return Ok(fail(
                400,
                codes::STS_XACML_0020,
                "invalid_request",
                "A heartbeat says which PEP it is from — by the client \
                 certificate it arrives with, or by `name` when it carries \
                 none.",
            ));
        }
        let here = realm::current_id();
        let registry = &self.points.registry;
        let read = || registry.read(&here, &name).map_err(|f| faulted(&f));
        let kind = self.kind_of(&body, read()?.as_ref(), &name)?;
        let mut says = Object::new();
        for key in [
            "syncToken",
            "policyCount",
            "policyRevision",
            "decisions",
            "allowed",
            "refused",
            "undischargeable",
            "bias",
            "resource",
            "version",
            "hostname",
            "signals",
            "settings",
            "listeners",
        ] {
            if let Some(value) = body.get(key) {
                says.insert(key.to_string(), value.clone());
            }
        }
        if let Some(url) = body.get("notifyUrl").or(body.get("notify_url")) {
            says.insert("notifyUrl".to_string(), url.clone());
        }
        says.insert("kind".into(), json!(kind.kind));
        says.insert("application".into(), json!(kind.application));
        says.insert("mode".into(), json!(kind.mode));
        says.insert("protocolVersion".into(), json!(kind.protocol_version));
        says.insert("policyEvents".into(), json!(kind.policy_events));
        let says = Json::Object(says);
        let token =
            self.write(|here| registry.heartbeat(here, &name, &says))?;
        let current = read()?.is_some_and(|row| row.current);
        Ok(told(
            200,
            &json!({
                "acknowledged": true, "name": name, "syncToken": token,
                "revision": registry.registers().revision(&here),
                "current": current,
                "action": if current {
                    "nothing — your copy is the current one"
                } else {
                    "pull GET /xacml/pep/policies; your copy is not the \
                     current one"
                },
            }),
        ))
    }

    // `notePull()`: the pull is a word from the point too, and the scope it
    // pulls is kept on its row.
    fn note_pull(&self, row: &PepRow, scope: &str) -> Result<(), Refused> {
        let registry = &self.points.registry;
        let was = &row.pull_scope;
        if was == scope {
            // Nothing the directory holds changes.
            let here = realm::current_id();
            let heard = registry.heartbeat(&here, &row.name, &json!({}));
            if let Err(refused) = heard.map_err(|fault| faulted(&fault))? {
                tracing::debug!("a pull was not noted: {}", refused.why);
            }
            return Ok(());
        }
        let says = json!({ "pullScope": scope });
        self.write(|here| registry.heartbeat(here, &row.name, &says))?;
        let before = match was.as_str() {
            "" => String::new(),
            was => format!(" (it pulled {was})"),
        };
        self.audit(json!({
            "action": "xacml.pep.scope", "actor": row.name,
            "target": row.name, "protocol": "XACML",
            "detail": format!(
                "Remote PEP \"{}\" pulls the {scope} policy scope{before}.",
                row.name),
        }));
        Ok(())
    }

    /// `GET /xacml/pep/policies`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pull_policies(&self, rt: &Handle, sent: &Arrived) -> Told {
        let asking = "a remote PEP policy pull";
        let who = self.point(rt, sent, "read", asking)?;
        let revision = self.revision(rt, "GET /xacml/pep/policies")?;
        let name = name_from(&who.raw_name(sent.asked("pep")));
        let here = realm::current_id();
        let row = match name.as_str() {
            "" => None,
            name => {
                let read = self.points.registry.read(&here, name);
                read.map_err(|fault| faulted(&fault))?
            }
        };
        let pulled = match sent.asked("scope") {
            "bound-application" => {
                self.scoped(&name, row.as_ref(), revision)?
            }
            "" | "repository" => {
                if let Some(row) = &row {
                    self.note_pull(row, "repository")?;
                }
                self.whole(revision)?
            }
            _ => {
                return Ok(fail(
                    400,
                    codes::STS_XACML_0346,
                    "invalid_request",
                    "scope is repository (or absent), every enabled policy \
                     but those withheld, or bound-application, a local \
                     embedded PEP's own application's policies.",
                ));
            }
        };
        Ok(pulled.answer(sent))
    }

    // `pepPull()`: every enabled policy but those that decide this
    // service's own questions, and those an application or a role owns.
    fn whole(&self, revision: u64) -> Result<Pulled, Refused> {
        let now = self.snapshot()?;
        let internal = self.points.registry.withheld(&realm::current_id());
        let root = now.root().map(|root| root.name.clone());
        let (kept, sent): (Vec<_>, Vec<_>) = now.rows.iter().partition(|row| {
            row.owned() || internal.contains(&row.name.to_lowercase())
        });
        let withheld: Vec<&str> =
            kept.iter().map(|row| row.name.as_str()).collect();
        let policies: Vec<Json> = sent
            .iter()
            .filter(|row| row.enabled)
            .map(|row| policy_sent(row, root.as_ref() == Some(&row.name)))
            .collect();
        let token = sync_token(&now);
        let mut body = json!({ "syncToken": token, "revision": revision,
                               "root": root });
        if root.is_none() {
            body["rootNote"] = json!(
                "No policy is marked as the root, so a PEP loading this \
                 decides NotApplicable to everything — which its bias then \
                 turns into a refusal or an allowance. That is a real state \
                 and not an error, and it is reported rather than hidden."
            );
        }
        let more = match withheld.is_empty() {
            true => String::new(),
            false => format!(" Withheld here: {}.", withheld.join(", ")),
        };
        body["policies"] = json!(policies);
        body["withheld"] = json!(withheld);
        body["note"] = json!(format!(
            "Every ENABLED policy EXCEPT this service's own. A disabled \
             policy is left out rather than sent with a flag, because a PEP \
             that loaded one would enforce a policy this service does not — \
             and the access-control, role-issuance, risk-response and \
             signal-response documents (by their settings) are left out \
             because they decide THIS service's questions against attributes \
             only this process can supply. Enforced elsewhere they would \
             answer NotApplicable to everything, which a deny-biased PEP \
             turns into a refusal of everything. They are readable at GET \
             /xacml/policies. So is every policy an application owns \
             (xacmlApplication): it decides that application's authorization \
             details, which only this service is asked about.{more}"
        ));
        Ok(Pulled {
            token,
            body,
            revision: Some(revision),
        })
    }

    // `scopedPull()`: the policies of the one application a local embedded
    // point is bound to.
    fn scoped(
        &self,
        name: &str,
        row: Option<&PepRow>,
        revision: u64,
    ) -> Result<Pulled, Refused> {
        let here = realm::current_id();
        let embedded = row.filter(|row| row.kind == "embedded");
        let bound = match embedded {
            None => String::new(),
            Some(_) => {
                let binding = &self.points.certificates.binding;
                binding.of(&here, name).map_err(|f| faulted(&f))?
            }
        };
        let why = match row {
            None => {
                let shown: String = name.chars().take(120).collect();
                Some(format!(
                    "No remote PEP is registered as \"{shown}\". The pull \
                     scoped to an application is a registered local embedded \
                     PEP's; register first."
                ))
            }
            Some(row) if row.kind != "embedded" => Some(format!(
                "\"{name}\" registered as a container, which pulls the \
                 repository (no scope)."
            )),
            Some(row) if row.mode != "local" => {
                let mode = match row.mode.as_str() {
                    "" => "no",
                    mode => mode,
                };
                Some(format!(
                    "\"{name}\" registered in {mode} mode, which asks this \
                     service for every decision and holds no policy."
                ))
            }
            Some(row)
                if bound.is_empty() || bound != row.registered_application =>
            {
                let to = match bound.as_str() {
                    "" => "no application".to_string(),
                    bound => format!("\"{bound}\""),
                };
                Some(format!(
                    "\"{name}\" registered for \"{}\" and its entry is bound \
                     to {to}; it registers again for the application it is \
                     bound to.",
                    row.registered_application
                ))
            }
            Some(row) => {
                self.note_pull(row, "bound-application")?;
                None
            }
        };
        if let Some(why) = why {
            tracing::info!("xacml: a scoped policy pull was refused: {why}");
            let code = codes::STS_XACML_0345;
            return Err(Box::new(fail(403, code, "access_denied", &why)));
        }
        let pulled = self
            .points
            .registry
            .bound_pull(&here, &bound)
            .map_err(|fault| faulted(&fault))?;
        self.note_pulled(name, &bound, &pulled.token);
        let mut body = json!({
            "syncToken": pulled.token, "revision": revision,
            "scope": "bound-application", "application": bound,
            "source": pulled.source, "root": pulled.root,
        });
        if pulled.root.is_none() {
            body["rootNote"] = json!(
                "The application decides with no policy of its own and this \
                 realm has no root policy, so a PEP loading this decides \
                 NotApplicable to everything, which its bias turns into a \
                 refusal."
            );
        }
        let which = match pulled.source {
            "application" => {
                "The application's own policy, as the root, and every \
                 policy it references, transitively."
            }
            _ => {
                "The application enforces no fine-grained authorization of \
                 its own, so this is the realm root and every policy it \
                 references, transitively."
            }
        };
        body["policies"] = json!(pulled.policies);
        body["withheld"] = json!(pulled.withheld);
        body["note"] = json!(format!(
            "{which} Never another application's policy, and never the \
             access or issuance policy."
        ));
        Ok(Pulled {
            token: pulled.token,
            body,
            revision: Some(revision),
        })
    }

    // `realmFacts()`: what a proxy signs people in and validates with.
    fn realm_facts(&self, rt: &Handle, base: &str) -> Object {
        let d = &self.shared.deps;
        let issuer = crate::saml::issuer_of(&d.settings, base);
        let facts = json!({
            "issuer": issuer,
            "jwksUri": format!("{base}/oauth2/jwks"),
            "authorizationEndpoint": format!("{base}/oauth2/authorize"),
            "tokenEndpoint": format!("{base}/oauth2/token"),
            "endSessionEndpoint": format!("{base}/oauth2/logout"),
            "samlIssuer": issuer,
            "signingCertificates": self.signing_certificates(rt),
            "tlsCaChain": d.saml.listener_pem(),
            "clients": {},
            "serviceCookiePrefixes": COOKIES,
        });
        facts.as_object().cloned().unwrap_or_default()
    }

    /// `xmlSigningCertificates()` of the realm.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn signing_certificates(&self, rt: &Handle) -> Vec<String> {
        let saml = &self.shared.deps.saml;
        rt.block_on(saml.certified());
        let signer = saml.signer("saml2");
        signer
            .map(|(_, all)| all.into_iter().map(|one| one.cert_pem).collect())
            .unwrap_or_default()
    }

    /// `GET /xacml/pep/proxy`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pull_proxy(&self, rt: &Handle, sent: &Arrived) -> Told {
        let asking = "a remote PEP proxy configuration pull";
        let who = self.point(rt, sent, "read", asking)?;
        let name = name_from(&who.raw_name(sent.asked("name")));
        let row = self.effective(&name)?;
        let (token, body) = pull::proxy(
            self.points.registry.registers(),
            &realm::current_id(),
            row.as_ref(),
            &name,
            &sent.base,
            self.realm_facts(rt, &sent.base),
        )
        .map_err(|fault| faulted(&fault))?;
        let pulled = Pulled {
            token,
            body,
            revision: None,
        };
        Ok(pulled.answer(sent))
    }

    /// `GET /xacml/pep/settings`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pull_settings(&self, rt: &Handle, sent: &Arrived) -> Told {
        let asking = "a remote PEP settings pull";
        let who = self.point(rt, sent, "read", asking)?;
        let name = name_from(&who.raw_name(sent.asked("name")));
        let row = self.effective(&name)?;
        let permits = self.points.clusters.permits(&realm::current_id());
        let (token, body) = pull::settings(row.as_ref(), &name, permits);
        let pulled = Pulled {
            token,
            body,
            revision: None,
        };
        Ok(pulled.answer(sent))
    }

    /// `POST /xacml/pep/listener-certificate`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn listener_certificate(
        &self,
        rt: &Handle,
        sent: &Arrived,
    ) -> Told {
        let asking = "a remote PEP listener certificate";
        let who = self.point(rt, sent, "write", asking)?;
        let body = sent.parsed();
        let name = name_from(&who.raw_name(&js::text(body.get("name"))));
        let here = realm::current_id();
        let row = self.effective(&name)?;
        let permits = self.points.clusters.permits(&here);
        let certificates = &self.points.certificates;
        let issued = certificates.issue_for_listener(
            &here,
            (&name, row.as_ref()),
            &body,
            permits,
        );
        Ok(match issued {
            Ok(Ok(answer)) => told(200, &answer),
            Ok(Err((status, refused))) => {
                let error = match status {
                    500.. => "server_error",
                    _ => "invalid_request",
                };
                fail(status, refused.code, error, &refused.why)
            }
            Err(fault) => {
                tracing::error!(
                    "{}xacml: a listener certificate could not be issued: \
                     {fault}",
                    tag(codes::STS_XACML_0255)
                );
                fail(
                    500,
                    codes::STS_XACML_0255,
                    "server_error",
                    "The certificate could not be issued.",
                )
            }
        })
    }
}

/// A registration that proved nothing, where the realm asks for a proof.
fn unproved(over_tls: bool) -> Response {
    if !over_tls {
        return fail(
            401,
            codes::STS_XACML_0017,
            "invalid_client",
            "This registration arrived on a PLAIN HTTP connection, which \
             cannot carry a client certificate at all — so there is nothing \
             a better client could have sent. Either turn on global.https \
             (STS_HTTPS) so the main listener asks for one, or turn off \
             xacml.pepRequireCertificate, in which case the registration is \
             accepted and marked UNAUTHENTICATED on its own row rather than \
             being quietly indistinguishable from one that proved something. \
             Note that registering is not what lets a PEP ENFORCE — an \
             unregistered PEP that can pull still decides — but the PULL \
             itself needs a verified certificate holding REMOTE_PEPS, so a \
             plain-HTTP deployment needs xacml.enforceAccess off as well.",
        );
    }
    fail(
        401,
        codes::STS_XACML_0018,
        "invalid_client",
        "A remote Policy Enforcement Point registers over mutual TLS and \
         this connection carried no client certificate \
         (xacml.pepRequireCertificate). The certificate does not have to \
         chain to anything — what is proved is that the same key completed \
         the handshake, which is RFC 8705 section 3's argument and it holds \
         here unchanged. Note that registering is not what lets a PEP \
         enforce: what a registration buys is a row on /admin/xacml/peps and \
         an address for the change nudge. You will need a certificate for \
         the PULL regardless, since GET /xacml/pep/policies requires the \
         REMOTE_PEPS role.",
    )
}
