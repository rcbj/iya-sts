// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A REMOTE POINT'S REVERSE PROXY HAS VALIDATED HERE (`validationDoor()`
//! of `xacml/xacml.ts` and the five doors of `xacml/xacml_pep_proxy.ts`): an
//! access token, a password, a SAML assertion and a session, each answered
//! yes or no; and the identity a proxied request goes on with, issued for
//! the evidence the point holds.
//!
//! **A TICKET IS HELD BY ITS DIGEST**: what a point was handed for a
//! password it had validated names the person for two minutes, to that point
//! and no other.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::DateTime;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm;
use sts_credentials::credentials::VerifyOptions;
use sts_credentials::limits::Limit;
use sts_crypto::xmldsig;
use sts_oauth::token_endpoint::proxied::Proxied;
use sts_pap::peps::proxy::{
    self as configured, IDENTITY_CLAIMS, MAX_IDENTITY_HEADERS,
};
use sts_pap::peps::registry::{name_from, PepRow};
use sts_pap::peps::resolve;
use sts_pdp::issuance::Kind;
use sts_pdp::js;
use sts_xml::dom::{Document, NodeId};
use tokio::runtime::Handle;

use super::{fail, told, with, Arrived, Speaks, Told, Xacml};

type Object = Map<String, Json>;

const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const MOST_XML: usize = 262_144;
const MOST_TEXT: usize = 1024;
const TICKET_S: f64 = 120.0;
const MOST_TICKETS: usize = 10_000;
const BASIC_DOOR: &str = "xacml-pep-basic";
const EVIDENCE: [&str; 3] = ["access_token", "saml_assertion", "ticket"];
/// The attribute an assertion says the person's name in.
const UID: [&str; 2] = ["urn:oid:0.9.2342.19200300.100.1.1", "uid"];

/// `DoorAnswer`.
#[derive(Debug)]
struct Door {
    status: u16,
    code: Option<ErrorCode>,
    /// Whom it was about.
    actor: String,
    reason: String,
    body: Json,
}

impl Door {
    fn ok(actor: &str, reason: impl Into<String>, body: Json) -> Door {
        Door {
            status: 200,
            code: None,
            actor: actor.to_string(),
            reason: reason.into(),
            body,
        }
    }

    // A request that is not one of this door's.
    fn malformed(code: ErrorCode, why: &str) -> Door {
        Door {
            status: 400,
            code: Some(code),
            actor: String::new(),
            reason: String::new(),
            body: json!({ "error": "invalid_request",
                          "error_description": why }),
        }
    }

    // An answer of no.
    fn invalid(
        code: ErrorCode,
        actor: &str,
        reason: impl Into<String>,
    ) -> Door {
        Door {
            code: Some(code),
            ..Door::ok(actor, reason, json!({ "valid": false }))
        }
    }

    // `identityRefusal()`.
    fn refused(status: u16, code: ErrorCode, why: String, actor: &str) -> Door {
        let error = match status {
            403 => "access_denied",
            _ => "invalid_request",
        };
        Door {
            status,
            code: Some(code),
            actor: actor.to_string(),
            body: json!({ "error": error, "error_description": why }),
            reason: why,
        }
    }
}

/// Who the evidence is about.
#[derive(Debug, Default)]
struct Subject {
    username: String,
    sub: String,
    mechanism: &'static str,
    amr: Vec<String>,
    acr: String,
    auth_time: f64,
}

/// A route a point's proxy sends a request on to, with who asks for it.
struct Route<'a> {
    route: &'a Json,
    fields: Object,
    pep: &'a str,
    base: &'a str,
}

impl Route<'_> {
    fn application(&self) -> &str {
        self.route["application"].as_str().unwrap_or("")
    }

    fn values(&self, name: &str) -> Vec<String> {
        let held = js::strings(self.fields.get(name));
        held.iter()
            .map(|one| js::trim(one).to_string())
            .filter(|one| !one.is_empty())
            .collect()
    }

    fn first(&self, name: &str) -> String {
        self.values(name).into_iter().next().unwrap_or_default()
    }

    fn client_id(&self) -> String {
        match self.first("oauthClientId") {
            id if id.is_empty() => self.application().to_string(),
            id => id,
        }
    }

    fn audiences(&self) -> Vec<String> {
        let mut out = Vec::new();
        for name in ["oauthAudience", "oauthPermissionBaseUri"] {
            for one in self.values(name) {
                if !out.contains(&one) {
                    out.push(one);
                }
            }
        }
        out
    }
}

/// `member()`: a string of a body that is given, no longer than `most` and
/// without a NUL.
fn member<'a>(body: &'a Json, key: &str, most: usize) -> &'a str {
    body.get(key)
        .and_then(Json::as_str)
        .filter(|v| js::length(v) <= most && !v.contains('\0'))
        .unwrap_or("")
}

fn has_stray(of: &Json, known: &[&str]) -> bool {
    of.as_object()
        .is_none_or(|of| of.keys().any(|key| !known.contains(&key.as_str())))
}

fn now_ms() -> f64 {
    sts_core::time::now_ms_f64()
}

fn now_s() -> f64 {
    (now_ms() / 1000.0).floor()
}

/// `Date.parse()` of an instant a SAML document writes.
fn instant(text: &str) -> Option<f64> {
    let read = DateTime::parse_from_rfc3339(text).ok()?;
    Some(read.timestamp_millis() as f64)
}

/// An assertion's elements.
struct Xml<'a>(&'a Document);

impl Xml<'_> {
    fn is(&self, id: NodeId, local: &str, ns: &str) -> bool {
        self.0
            .element(id)
            .is_some_and(|e| e.local == local && e.ns.as_deref() == Some(ns))
    }

    fn all(&self, of: Option<NodeId>, local: &str, ns: &str) -> Vec<NodeId> {
        let below = of.map(|of| self.0.child_elements(of));
        below
            .unwrap_or_default()
            .into_iter()
            .filter(|one| self.is(*one, local, ns))
            .collect()
    }

    fn first(&self, of: Option<NodeId>, local: &str) -> Option<NodeId> {
        self.all(of, local, SAML).into_iter().next()
    }

    fn text(&self, of: Option<NodeId>) -> String {
        let text = of.map(|of| self.0.text(of)).unwrap_or_default();
        js::trim(&text).to_string()
    }

    fn attr(&self, of: Option<NodeId>, name: &str) -> String {
        of.and_then(|of| self.0.element(of))
            .and_then(|e| e.attr(name))
            .unwrap_or("")
            .to_string()
    }

    // `usernameOf()`.
    fn username(&self, root: NodeId) -> String {
        self.all(Some(root), "AttributeStatement", SAML)
            .into_iter()
            .flat_map(|one| self.all(Some(one), "Attribute", SAML))
            .filter(|one| UID.contains(&self.attr(Some(*one), "Name").as_str()))
            .map(|one| self.text(self.first(Some(one), "AttributeValue")))
            .find(|name| !name.is_empty())
            .unwrap_or_default()
    }
}

type Ask = fn(&Xacml, &Handle, &Arrived, &Json, &str) -> Result<Door, String>;

impl Xacml {
    // `validationDoor()`: asked how often first, then whether the point may
    // ask at all.
    fn validates(
        &self,
        rt: &Handle,
        sent: &Arrived,
        what: &str,
        ask: Ask,
    ) -> Told {
        self.takes_points(Speaks::Json)?;
        let who = self.pep_identity(rt, sent);
        if let Some(full) = self.too_often(rt, "xacml-pep-validate", sent, &who)
        {
            let retry = full["retryAfterS"].as_f64().unwrap_or(1.0).max(1.0);
            let out = told(
                429,
                &json!({
                    "error": "too_many_requests",
                    "error_description": format!(
                        "Too many validation calls from this remote PEP. {} \
                         The limit is xacml.pipMaxPerWindow per \
                         security.rateLimitWindowS, the PIP's.",
                        full["detail"].as_str().unwrap_or("")),
                    "retryAfterS": js::json_number(retry),
                }),
            );
            let out = sts_http::mark(out, codes::STS_XACML_0215);
            return Ok(with(out, "retry-after", &retry.to_string()));
        }
        let asking = format!("a remote PEP {what} validation");
        self.pep_access(sent, &who, "read", &asking, Speaks::Json)?;
        let body = sent.parsed();
        let pep = name_from(&who.raw_name(&js::text(body.get("name"))));
        let answer = match ask(self, rt, sent, &body, &pep) {
            Ok(answer) => answer,
            Err(why) => {
                tracing::error!(
                    "{}xacml: the remote PEP {what} validation failed: {why}",
                    tag(codes::STS_XACML_0216)
                );
                return Ok(fail(
                    500,
                    codes::STS_XACML_0216,
                    "server_error",
                    "The validation failed.",
                ));
            }
        };
        let about = match answer.actor.as_str() {
            "" => "a credential".to_string(),
            actor => format!("\"{actor}\""),
        };
        let reason = match answer.reason.as_str() {
            "" => format!("HTTP {}", answer.status),
            reason => reason.to_string(),
        };
        let mut row = json!({
            "action": "xacml.pep.validate",
            "actor": if who.dn.is_empty() { &pep } else { &who.dn },
            "protocol": "XACML",
            "detail": format!(
                "Remote PEP \"{pep}\" asked {what} about {about}: {reason}."),
        });
        if let Some(code) = answer.code {
            row["errorCode"] = json!(code.as_str());
        }
        self.audit(row);
        let mut out = told(answer.status, &answer.body);
        if let Some(code) = answer.code {
            out = sts_http::mark(out, code);
        }
        let retry = &answer.body["retryAfterS"];
        if answer.status == 429 && !retry.is_null() {
            out = with(out, "retry-after", &retry.to_string());
        }
        Ok(out)
    }

    /// `POST /xacml/pep/introspect`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn introspect(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.validates(rt, sent, "introspect", |me, _, _, body, _| {
            let token = member(body, "token", 16_384);
            if token.is_empty() {
                return Ok(Door::malformed(
                    codes::STS_XACML_0207,
                    "An introspection is { \"token\" }: one non-empty string \
                     of at most 16384 characters.",
                ));
            }
            let read = me.introspected(token);
            if read["active"] != json!(true) {
                let body = json!({ "active": false });
                return Ok(Door::ok("", "inactive", body));
            }
            let mut answer = json!({ "active": true });
            for key in [
                "sub",
                "username",
                "scope",
                "client_id",
                "aud",
                "iss",
                "exp",
                "iat",
                "token_type",
                "cnf",
            ] {
                if let Some(value) = read.get(key).filter(|v| !v.is_null()) {
                    answer[key] = value.clone();
                }
            }
            let actor = match js::text(read.get("username")) {
                name if name.is_empty() => js::text(read.get("sub")),
                name => name,
            };
            Ok(Door::ok(&actor, "active", answer))
        })
    }

    fn introspected(&self, token: &str) -> Json {
        self.shared.deps.oauth.tokens.introspection_of(token)
    }

    /// `POST /xacml/pep/basic`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn basic(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.validates(rt, sent, "basic", Xacml::password)
    }

    fn password(
        &self,
        rt: &Handle,
        sent: &Arrived,
        body: &Json,
        pep: &str,
    ) -> Result<Door, String> {
        let username = member(body, "username", 256);
        let password = body["password"]
            .as_str()
            .filter(|secret| js::length(secret) <= 1024);
        let (false, Some(password)) = (username.is_empty(), password) else {
            return Ok(Door::malformed(
                codes::STS_XACML_0204,
                "A Basic validation is { \"username\", \"password\" }: two \
                 strings, the username non-empty and at most 256 characters, \
                 the password at most 1024.",
            ));
        };
        let d = &self.shared.deps;
        // A mode that cannot be told is the one that checks.
        let counts = d.mode.predicate("verifiesCredentials").unwrap_or(true);
        let limit = Limit::default();
        let (door, from) = (BASIC_DOOR, sent.address.as_str());
        let blocked = counts
            .then(|| d.limits.blocked(door, from, username, &limit))
            .flatten();
        if let Some(blocked) = blocked {
            let retry = blocked.value["retryAfterS"].as_f64().unwrap_or(1.0);
            return Ok(Door {
                status: 429,
                code: Some(codes::STS_XACML_0205),
                actor: username.to_string(),
                reason: "too many failed attempts".to_string(),
                body: json!({
                    "error": "too_many_requests",
                    "error_description": "This account's sign-ins are \
                        refused for now: too many failed attempts.",
                    "retryAfterS": js::json_number(retry.max(1.0)),
                }),
            });
        }
        let options = VerifyOptions {
            via: Some("a remote PEP's HTTP Basic".to_string()),
            door: Some("xacml-pep".to_string()),
            ..VerifyOptions::default()
        };
        let credentials = d.credentials.clone();
        let (who, secret) = (username.to_string(), password.to_string());
        // scrypt belongs on a crypto thread.
        let work = d
            .threads
            .crypto
            .run(move || credentials.verify(&who, &secret, &options));
        let checked = rt.block_on(work).map_err(|e| e.to_string())?;
        if checked.value["ok"] != json!(true) {
            if counts {
                let counted = d.limits.attempt(door, from, username, &limit);
                tracing::debug!(ok = %counted.value["ok"], "a guess counted");
            }
            let reason = match checked.reason() {
                "" => "refused",
                reason => reason,
            };
            let code = checked.code.unwrap_or(codes::STS_XACML_0206);
            return Ok(Door::invalid(code, username, reason));
        }
        if counts {
            d.limits.succeeded(door, from, username, true);
        }
        let sub = self.subject_for(username);
        let mut answer = json!({ "valid": true, "username": username });
        if !sub.is_empty() {
            answer["sub"] = json!(sub);
        }
        answer["ticket"] = json!(self.ticket(pep, username, &sub)?);
        Ok(Door::ok(username, "valid", answer))
    }

    fn subject_for(&self, username: &str) -> String {
        use sts_authn::ports::People as _;
        self.shared.deps.people.subject_for_name(username)
    }

    // `issueTicket()`.
    fn ticket(
        &self,
        pep: &str,
        username: &str,
        sub: &str,
    ) -> Result<String, String> {
        let now = now_s();
        let over = (self.tickets.len() + 1).saturating_sub(MOST_TICKETS);
        if over > 0 {
            let mut held = self.tickets.entries();
            let ends = |row: &Json| row["exp"].as_f64().unwrap_or(0.0);
            held.sort_by(|a, b| ends(&a.1).total_cmp(&ends(&b.1)));
            // Every one that has ended, and as many more as leave room.
            for (at, (key, row)) in held.iter().enumerate() {
                if at < over || ends(row) <= now {
                    self.tickets.evict(key);
                }
            }
        }
        let ticket = sts_crypto::random::random_token(Some(256))
            .map_err(|e| e.to_string())?;
        let key = sts_crypto::secrets::credential_digest(&ticket)
            .map_err(|e| e.to_string())?;
        self.tickets.set(
            &key,
            json!({
                "pep": pep, "username": username, "sub": sub,
                "mechanism": "basic", "amr": ["pwd"],
                "at": js::json_number(now),
                "exp": js::json_number(now + TICKET_S),
            }),
        );
        Ok(ticket)
    }

    /// `POST /xacml/pep/saml`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn saml(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.validates(rt, sent, "saml", |me, rt, sent, body, _| {
            Ok(me.assertion(rt, body, &sent.base))
        })
    }

    // `PepProxy.saml()`: an assertion this realm signed, for the audience.
    fn assertion(&self, rt: &Handle, body: &Json, base: &str) -> Door {
        let no = |code, why: String| Door::invalid(code, "", why);
        let encoded = member(body, "assertion", MOST_XML * 2);
        let audience = member(body, "audience", MOST_TEXT);
        let is_base64 = |c: char| {
            c.is_ascii_alphanumeric() || "+/=".contains(c) || js::is_space(c)
        };
        if encoded.is_empty()
            || audience.is_empty()
            || !encoded.chars().all(is_base64)
        {
            return Door::malformed(
                codes::STS_XACML_0208,
                "A SAML validation is { \"assertion\", \"audience\" }: the \
                 assertion the base64 of its XML, the audience the route's.",
            );
        }
        let xml = sts_crypto::b64::decode_as_node(encoded);
        let xml = String::from_utf8_lossy(&xml).into_owned();
        if xml.is_empty() || js::length(&xml) > MOST_XML {
            return Door::malformed(
                codes::STS_XACML_0208,
                "The assertion is empty or larger than 262144 bytes.",
            );
        }
        let doc = match Document::parse(&xml) {
            Ok(doc) => doc,
            Err(why) => {
                tracing::debug!("an assertion that does not parse: {why}");
                return no(codes::STS_XACML_0208, "not XML".into());
            }
        };
        let read = Xml(&doc);
        let Some(root) = doc.document_element() else {
            return no(codes::STS_XACML_0208, "not XML".into());
        };
        if doc
            .element(root)
            .is_some_and(|e| e.local == "EncryptedAssertion")
        {
            return no(
                codes::STS_XACML_0209,
                "an EncryptedAssertion, which neither the PEP nor this \
                 service holds the service provider's key to"
                    .into(),
            );
        }
        if !read.is(root, "Assertion", SAML) {
            return no(
                codes::STS_XACML_0208,
                "the root element is not a SAML 2.0 Assertion".into(),
            );
        }
        let root_of = Some(root);
        let id = read.attr(root_of, "ID");
        if id.is_empty() || read.all(root_of, "Signature", DSIG).is_empty() {
            return no(
                codes::STS_XACML_0210,
                "the assertion is not signed at its root".into(),
            );
        }
        let d = &self.shared.deps;
        let policy = crate::saml::xml_policy(&d.settings, &d.mode);
        let is_ours = |certificate: &String| {
            let verdict = xmldsig::verify_xml_signature(
                &xml,
                &xmldsig::VerifyOptions {
                    element: "Assertion",
                    cert_pem: Some(certificate),
                    public_key_pem: None,
                    nested: false,
                    rfc_rsa_floor: true,
                    policy: policy.clone(),
                },
            );
            verdict.ok && verdict.reference_uri == format!("#{id}")
        };
        if !self.signing_certificates(rt).iter().any(is_ours) {
            return no(
                codes::STS_XACML_0210,
                "the signature does not verify against this realm's XML \
                 signing certificates"
                    .into(),
            );
        }
        let issuer = read.text(read.first(root_of, "Issuer"));
        let expected = crate::saml::issuer_of(&d.settings, base);
        if issuer.is_empty() || issuer != expected {
            return no(
                codes::STS_XACML_0211,
                format!(
                    "the issuer \"{issuer}\" is not this realm's \
                     (\"{expected}\")"
                ),
            );
        }
        let conditions = read.first(root_of, "Conditions");
        let skew = self.value("oauth2.clockSkewS").as_f64().unwrap_or(0.0);
        let skew = skew.max(0.0) * 1000.0;
        let now = now_ms();
        let ends_text = read.attr(conditions, "NotOnOrAfter");
        let begins = instant(&read.attr(conditions, "NotBefore"));
        let is_current = instant(&ends_text).is_some_and(|ends| {
            now < ends + skew && begins.is_none_or(|from| now + skew >= from)
        });
        if !is_current {
            return no(
                codes::STS_XACML_0212,
                "the assertion is outside its Conditions (NotBefore / \
                 NotOnOrAfter, with oauth2.clockSkewS), or names no \
                 NotOnOrAfter"
                    .into(),
            );
        }
        let named: Vec<Vec<String>> = read
            .all(conditions, "AudienceRestriction", SAML)
            .into_iter()
            .map(|one| {
                let all = read.all(Some(one), "Audience", SAML);
                all.into_iter().map(|a| read.text(Some(a))).collect()
            })
            .collect();
        let is_for = |one: &Vec<String>| one.iter().any(|a| a == audience);
        if named.is_empty() || !named.iter().all(is_for) {
            let all = match named.concat().join(", ") {
                all if all.is_empty() => "none".to_string(),
                all => all,
            };
            return no(
                codes::STS_XACML_0213,
                format!(
                    "the assertion is not for the audience \"{audience}\" \
                     (it names {all})"
                ),
            );
        }
        let subject = read.first(root_of, "Subject");
        let name_id = read.text(read.first(subject, "NameID"));
        let statement = read.first(root_of, "AuthnStatement");
        let username = match read.username(root) {
            name if name.is_empty() => name_id.clone(),
            name => name,
        };
        let answer = json!({
            "valid": true, "subject": name_id, "username": username,
            "issuer": issuer, "notOnOrAfter": ends_text,
            "sessionIndex": read.attr(statement, "SessionIndex"),
        });
        Door::ok(&username, "valid", answer)
    }

    /// `POST /xacml/pep/session`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn session(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.validates(rt, sent, "session", |me, _, _, body, _| {
            let sid = member(body, "sid", 512);
            if sid.is_empty() {
                return Ok(Door::malformed(
                    codes::STS_XACML_0214,
                    "A session check is { \"sid\" }: the sid of the ID Token \
                     the proxy signed the person in with.",
                ));
            }
            let sessions = &me.shared.deps.sessions;
            if !sessions.session_is_live(sid, None) {
                return Ok(Door::ok("", "ended", json!({ "live": false })));
            }
            let held = sessions.session_by_id(sid).unwrap_or_default();
            let said = |name: &str| js::text(held["user"].get(name));
            let username = said("username");
            let mut answer = json!({ "live": true });
            for (key, value) in [("sub", said("sub")), ("username", username)] {
                if !value.is_empty() {
                    answer[key] = json!(value);
                }
            }
            let (name, username) = (said("name"), said("username"));
            if !name.is_empty() && name != username {
                answer["name"] = json!(name);
            }
            Ok(Door::ok(&username, "live", answer))
        })
    }

    /// `POST /xacml/pep/identity`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn identity(&self, rt: &Handle, sent: &Arrived) -> Told {
        self.validates(rt, sent, "identity", Xacml::identified)
    }

    fn identified(
        &self,
        rt: &Handle,
        sent: &Arrived,
        body: &Json,
        pep: &str,
    ) -> Result<Door, String> {
        let id = member(body, "route", 64);
        let evidence = &body["evidence"];
        let kind = evidence["kind"].as_str().unwrap_or("");
        let value = evidence["value"].as_str().unwrap_or("");
        let claims = body.get("claims");
        let bad_claims = claims.is_some_and(|claims| {
            claims.as_array().is_none_or(|all| {
                all.len() > MAX_IDENTITY_HEADERS
                    || all.iter().any(|one| {
                        !one.as_str()
                            .is_some_and(|c| IDENTITY_CLAIMS.contains(&c))
                    })
            })
        });
        if has_stray(body, &["route", "evidence", "claims", "name"])
            || id.is_empty()
            || has_stray(evidence, &["kind", "value"])
            || !EVIDENCE.contains(&kind)
            || value.is_empty()
            || js::length(value) > MOST_XML * 2
            || bad_claims
        {
            return Ok(Door::refused(
                400,
                codes::STS_XACML_0229,
                format!(
                    "An identity request is {{ \"route\", \"evidence\": {{ \
                     \"kind\", \"value\" }}, \"claims\"? }}: the kind one of \
                     {}, claims a list of {}.",
                    EVIDENCE.join(", "),
                    IDENTITY_CLAIMS.join(", ")
                ),
                "",
            ));
        }
        let row = self.effective(pep).map_err(|_| "no register to read")?;
        let here = realm::current_id();
        let document = self.document(row.as_ref());
        let route = document.as_ref().and_then(|doc| {
            let mut all = configured::routes(doc).iter();
            all.find(|one| one["id"] == json!(id))
        });
        let (Some(document), Some(route)) = (
            document.as_ref(),
            route.filter(|route| !configured::is_public(route)),
        ) else {
            return Ok(Door::refused(
                403,
                codes::STS_XACML_0230,
                format!(
                    "Route \"{id}\" is not a non-public route of this PEP's \
                     proxy configuration."
                ),
                "",
            ));
        };
        let registers = self.points.registry.registers();
        let resolved = resolve::route(registers, &here, route, document)
            .map_err(|fault| fault.0)?;
        if let Err(refused) = resolved {
            return Ok(Door::refused(
                422,
                codes::STS_XACML_0233,
                format!("Route \"{id}\" is not usable: {}", refused.why),
                "",
            ));
        }
        let application = route["application"].as_str().unwrap_or("");
        let fields = registers.fields(&here, application);
        let route = Route {
            route,
            fields: fields.map_err(|f| f.0)?.unwrap_or_default(),
            pep,
            base: &sent.base,
        };
        let subject = match self.subject_of(rt, kind, value, &route)? {
            Ok(subject) => subject,
            Err(refused) => return Ok(*refused),
        };
        self.goes_on(rt, id, &route, &subject, claims)
    }

    // The stored configuration, where it validates.
    fn document(&self, row: Option<&PepRow>) -> Option<Json> {
        let row = row?;
        let owner = match row.cluster.as_deref() {
            Some(cluster) => sts_pap::peps::clusters::owner_of(cluster),
            None => row.name.clone(),
        };
        let permits = self.points.clusters.permits(&realm::current_id());
        match configured::stored(&row.proxy, &owner, permits) {
            Ok(document) => document,
            Err(why) => {
                tracing::debug!("a proxy that is not valid: {}", why.why);
                None
            }
        }
    }

    // What the request goes on with, in the route's own way.
    fn goes_on(
        &self,
        rt: &Handle,
        id: &str,
        route: &Route<'_>,
        subject: &Subject,
        claims: Option<&Json>,
    ) -> Result<Door, String> {
        let who = subject.username.as_str();
        let identity = &route.route["identity"];
        let how = identity["mode"].as_str().unwrap_or("");
        let named: Vec<&str> = identity["headers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|one| one["claim"].as_str())
            .collect();
        let asked: Option<Vec<&str>> = claims
            .and_then(Json::as_array)
            .map(|all| all.iter().filter_map(Json::as_str).collect());
        let is_named = |all: &Vec<&str>| {
            how == "headers" && all.iter().all(|one| named.contains(one))
        };
        if !asked.as_ref().is_none_or(is_named) {
            let all = match named.is_empty() {
                true => "none".to_string(),
                false => named.join(", "),
            };
            return Ok(Door::refused(
                400,
                codes::STS_XACML_0229,
                format!(
                    "`claims` narrows a headers route to claims its headers \
                     name ({all})."
                ),
                who,
            ));
        }
        if how == "headers" {
            let wanted = asked.unwrap_or(named);
            let told = self.claims_for(subject, &wanted);
            let mechanism = subject.mechanism;
            return Ok(Door::ok(
                who,
                format!("claims for route {id} by {mechanism}"),
                json!({ "claims": told }),
            ));
        }
        if subject.sub.is_empty() {
            return Ok(Door::refused(
                422,
                codes::STS_XACML_0233,
                "The directory holds no entry for the person the evidence \
                 names, so nothing is issued about them."
                    .to_string(),
                who,
            ));
        }
        if how == "jwt" {
            return Ok(self.token_for(rt, id, route, subject));
        }
        Ok(self.response_for(rt, id, route, subject))
    }

    // `subjectOf()`: whom the evidence is about, where it is evidence for
    // this route at this point.
    fn subject_of(
        &self,
        rt: &Handle,
        kind: &str,
        value: &str,
        route: &Route<'_>,
    ) -> Result<Result<Subject, Box<Door>>, String> {
        let no = |status, code, why: String| {
            Ok(Err(Box::new(Door::refused(status, code, why, ""))))
        };
        match kind {
            "ticket" => {
                let key = sts_crypto::secrets::credential_digest(value)
                    .map_err(|e| e.to_string())?;
                let row = self.tickets.get(&key).filter(|row| {
                    row["pep"].as_str() == Some(route.pep)
                        && row["exp"].as_f64().unwrap_or(0.0) * 1000.0
                            > now_ms()
                });
                let Some(row) = row else {
                    return no(
                        403,
                        codes::STS_XACML_0232,
                        "The ticket is not one this service handed this PEP, \
                         or it has expired (120 s): validate the Basic \
                         credential again."
                            .into(),
                    );
                };
                Ok(Ok(Subject {
                    username: js::text(row.get("username")),
                    sub: js::text(row.get("sub")),
                    mechanism: "basic",
                    amr: vec!["pwd".to_string()],
                    acr: String::new(),
                    auth_time: row["at"].as_f64().unwrap_or(0.0),
                }))
            }
            "access_token" => {
                let read = self.introspected(value);
                let client = js::text(read.get("client_id"));
                let is_its_own = client == route.client_id();
                let audiences = route.audiences();
                let is_for = js::strings(read.get("aud"))
                    .iter()
                    .any(|one| audiences.contains(one));
                let username = js::text(read.get("username"));
                let is_active = read["active"] == json!(true);
                if !is_active || username.is_empty() || !(is_its_own || is_for)
                {
                    let why = if !is_active {
                        "The access token is not an active token of this \
                         realm."
                            .to_string()
                    } else if username.is_empty() {
                        "The access token is about no person.".to_string()
                    } else {
                        format!(
                            "The access token was issued neither to nor for \
                             the route's application \"{}\".",
                            route.application()
                        )
                    };
                    return no(403, codes::STS_XACML_0231, why);
                }
                let when = |name: &str| {
                    js::finite(read.get(name)).filter(|n| *n != 0.0)
                };
                let is_session =
                    is_its_own && configured::takes(route.route, "session");
                Ok(Ok(Subject {
                    username,
                    sub: js::text(read.get("sub")),
                    mechanism: if is_session { "session" } else { "oauth2" },
                    amr: self.shared.deps.oauth.tokens.authentication_of(value),
                    acr: js::text(read.get("acr")),
                    auth_time: when("auth_time")
                        .or(when("iat"))
                        .unwrap_or_default(),
                }))
            }
            _ => {
                let audience = route.first("samlEntityId");
                if audience.is_empty() {
                    return no(
                        422,
                        codes::STS_XACML_0233,
                        format!(
                            "The route's application \"{}\" has no SAML \
                             entity ID (samlEntityId), so no assertion is \
                             addressed to it.",
                            route.application()
                        ),
                    );
                }
                let asked = json!({ "assertion": value,
                                    "audience": audience });
                let checked = self.assertion(rt, &asked, route.base);
                if checked.body["valid"] != json!(true) {
                    let reason = match checked.reason.as_str() {
                        "" => "refused",
                        reason => reason,
                    };
                    return no(
                        403,
                        codes::STS_XACML_0231,
                        format!(
                            "The SAML assertion does not validate: {reason}."
                        ),
                    );
                }
                let username = js::text(checked.body.get("username"));
                Ok(Ok(Subject {
                    sub: self.subject_for(&username),
                    username,
                    mechanism: "saml2",
                    auth_time: now_s(),
                    ..Subject::default()
                }))
            }
        }
    }

    // `claimsFor()`.
    fn claims_for(&self, subject: &Subject, wanted: &[&str]) -> Object {
        let who = &subject.username;
        let person = self.saml.person_for(&self.user_for(who));
        let or = |mine: &str, name: &str| match mine {
            "" => person[name].clone(),
            mine => json!(mine),
        };
        let mut out = Object::new();
        for claim in wanted {
            let value = match *claim {
                "sub" => or(&subject.sub, "sub"),
                "username" => match js::text(person.get("username")) {
                    name if name.is_empty() => json!(who),
                    name => json!(name),
                },
                "groups" => {
                    json!(self.shared.registers.roles.groups_of(who))
                }
                "mechanism" => json!(subject.mechanism),
                "acr" => json!(subject.acr),
                "amr" if subject.amr.is_empty() => Json::Null,
                "amr" => json!(subject.amr),
                other => person[other].clone(),
            };
            let value = match value {
                Json::Null => continue,
                Json::Array(_) => json!(js::strings(Some(&value))),
                one => match js::string(Some(&one)) {
                    text if text.is_empty() => continue,
                    text => json!(text),
                },
            };
            out.insert((*claim).to_string(), value);
        }
        out
    }

    fn user_for(&self, username: &str) -> Json {
        use sts_authn::ports::People as _;
        self.shared.deps.people.user_for(username)
    }

    // `sessionFor()`: what the issuance policy and an assertion read of the
    // sign-in. It is no session of this service's.
    fn session_for(&self, subject: &Subject) -> Result<Json, String> {
        let at = js::json_number(subject.auth_time);
        let named = format!("{}|{at}", subject.username);
        let id = sts_crypto::secrets::credential_digest(&named)
            .map_err(|e| e.to_string())?;
        let id: String = id.chars().take(24).collect();
        Ok(json!({
            "id": format!("pep-{id}"),
            "user": self.user_for(&subject.username),
            "authenticated": true,
            "authTime": match subject.auth_time {
                0.0 => js::json_number(now_s()),
                _ => at,
            },
            "amr": subject.amr, "acr": subject.acr,
            "via": subject.mechanism,
        }))
    }

    // `issueToken()`.
    fn token_for(
        &self,
        rt: &Handle,
        id: &str,
        route: &Route<'_>,
        subject: &Subject,
    ) -> Door {
        let who = subject.username.as_str();
        let failed = |why: String| {
            let why = format!("No access token could be issued: {why}");
            Door::refused(422, codes::STS_XACML_0235, why, who)
        };
        let session = match self.session_for(subject) {
            Ok(session) => session,
            Err(why) => return failed(why),
        };
        let client = route.client_id();
        let answer = self.shared.issuance.check(
            Kind::AccessToken,
            &json!({
                "application": client,
                "client": client,
                "grantType": "urn:sts:xacml-pep:identity",
                "subject": { "kind": "user",
                             "name": session["user"]["username"],
                             "authenticated": true },
                "claims": null, "session": session,
            }),
        );
        if !answer.allowed {
            return Door::refused(
                403,
                codes::STS_XACML_0234,
                format!(
                    "The issuance policy refused an access token for this \
                     person: {}",
                    answer.why.text()
                ),
                who,
            );
        }
        let of = Proxied {
            user: session["user"].clone(),
            client_id: client,
            audiences: route.audiences(),
            auth_time: subject.auth_time,
            amr: subject.amr.clone(),
        };
        let tokens = &self.shared.deps.oauth.tokens;
        match rt.block_on(tokens.proxied_token(route.base, &of)) {
            Ok((token, ends)) => Door::ok(
                who,
                format!("issued an access token for route {id}"),
                json!({
                    "accessToken": token, "tokenType": "Bearer",
                    "expiresIn":
                        js::json_number((ends - now_s()).max(0.0)),
                }),
            ),
            Err(answer) => {
                let said = match &answer.body {
                    sts_oauth::answer::Body::Json(body) => {
                        js::text(body.get("error_description"))
                    }
                    _ => String::new(),
                };
                failed(said)
            }
        }
    }

    fn response_for(
        &self,
        rt: &Handle,
        id: &str,
        route: &Route<'_>,
        subject: &Subject,
    ) -> Door {
        let who = subject.username.as_str();
        let failed = |why: String| {
            let why = format!("No assertion could be issued: {why}");
            Door::refused(422, codes::STS_XACML_0235, why, who)
        };
        let session = match self.session_for(subject) {
            Ok(session) => session,
            Err(why) => return failed(why),
        };
        let sp = route.first("samlEntityId");
        let acs = route.first("samlAssertionConsumerService");
        let answer = self.shared.issuance.check(
            Kind::SamlAssertion,
            &json!({
                "application": sp,
                "protocolFamilies": ["saml2"],
                "subject": { "kind": "user",
                             "name": session["user"]["username"],
                             "authenticated": true },
                "claims": null, "session": session,
            }),
        );
        if !answer.allowed {
            return Door::refused(
                403,
                codes::STS_XACML_0234,
                format!(
                    "The issuance policy refused an assertion for this \
                     person: {}",
                    answer.why.text()
                ),
                who,
            );
        }
        rt.block_on(self.saml.stack.certified());
        match self.saml.proxied_response(route.base, &session, &sp, &acs) {
            Ok((xml, ends)) => Door::ok(
                who,
                format!("issued a SAML Response for route {id}"),
                json!({
                    "samlResponse": STANDARD.encode(xml.as_bytes()),
                    "acsUrl": acs, "notOnOrAfter": ends,
                }),
            ),
            Err(why) => failed(why),
        }
    }
}
