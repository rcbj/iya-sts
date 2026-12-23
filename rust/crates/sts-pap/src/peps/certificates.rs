// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A POINT'S CERTIFICATES (`xacml/xacml_pep_tls.ts`,
//! `xacml/xacml_pep_credential.ts`): of its HTTPS listeners, from the
//! realm's `pep-tls` Issuing CA, and of the key it signs in with. A key made
//! here is in the one answer that made it and is kept nowhere.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js;
use sts_pdp::ports::{Asked, Journal};
use sts_pdp::store::Refused;
use url::{Host, Url};

use super::acts::{Acted, Rejected};
use super::binding::{Binding, REMOTE_PEP_ROLE};
use super::listeners::is_ip;
use super::ports::{ListenerLeaf, PepAuthority, PepKeys};
use super::registry::PepRow;

/// The use case whose Issuing CA the points' listeners have theirs from.
pub const USE_CASE: &str = "pep-tls";
const PEP_CLIENT_ID: &str = "sts-remote-pep";
const MAX_REQUEST: usize = 32_768;

/// `listFrom()`.
fn list_from(value: Option<&Json>) -> Vec<String> {
    let parts = match value {
        Some(Json::Array(list)) => {
            list.iter().map(|one| js::text(Some(one))).collect()
        }
        other => js::text(other)
            .split(|c: char| c == ',' || js::is_space(c))
            .map(str::to_string)
            .collect::<Vec<_>>(),
    };
    parts
        .iter()
        .map(|one| js::trim(one).to_string())
        .filter(|one| !one.is_empty())
        .collect()
}

fn is_dns_name(text: &str) -> bool {
    let label = |one: &str| {
        (1..=63).contains(&one.len())
            && one.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !one.starts_with('-')
            && !one.ends_with('-')
    };
    text.len() <= 253 && text.split('.').all(label)
}

/// `derivedNames()`: the DNS names and the IP addresses a registered point
/// is reached at.
#[tracing::instrument(level = "debug", skip_all)]
pub fn derived_names(row: &PepRow) -> (Vec<String>, Vec<String>) {
    let mut names: Vec<String> = Vec::new();
    let mut addresses = Vec::new();
    let mut add = |one: &str| {
        if !names.iter().any(|had| had.eq_ignore_ascii_case(one)) {
            names.push(one.to_string());
        }
    };
    if is_dns_name(&row.name) {
        add(&row.name);
    }
    if is_dns_name(&row.hostname) && !is_ip(&row.hostname) {
        add(&row.hostname);
    }
    let url = Url::parse(&row.notify_url).ok();
    match url.as_ref().and_then(Url::host) {
        Some(Host::Domain(name)) if is_dns_name(name) => add(name),
        Some(Host::Domain(_)) | None => {}
        Some(address) => addresses.push(
            address
                .to_string()
                .trim_matches(|c| c == '[' || c == ']')
                .to_string(),
        ),
    }
    (names, addresses)
}

fn joined(issued: &Json) -> String {
    let mut all = js::strings(issued.get("dnsNames"));
    all.extend(js::strings(issued.get("ipAddresses")));
    all.join(", ")
}

/// The certificates.
pub struct Certificates {
    pub authority: Arc<dyn PepAuthority>,
    pub keys: Arc<dyn PepKeys>,
    pub binding: Arc<Binding>,
    pub journal: Arc<dyn Journal>,
}

impl Certificates {
    fn audit(&self, realm: &str, action: &str, detail: String) {
        let row = json!({ "action": action, "actor": "",
                          "protocol": "XACML", "detail": detail });
        self.journal
            .audit(realm, row.as_object().cloned().unwrap_or_default());
    }

    /// `issue()`: a pair for the point's own listener, whose private key is
    /// in this answer alone.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn issue(&self, realm: &str, body: &Json) -> Asked<Acted> {
        let name = js::text(body.get("name"));
        let name = js::trim(&name);
        if name.is_empty() {
            return Ok(Err(Rejected::new(
                codes::STS_XACML_0038,
                "Which registered PEP? Send `name`.",
            )));
        }
        let Some(row) = self.binding.registry.read(realm, name)? else {
            return Ok(Err(Rejected::new(
                codes::STS_XACML_0071,
                format!(
                    "No Policy Enforcement Point is registered as \"{name}\" \
                     in this realm, so there is no realm to issue its \
                     listener certificate from. A certificate comes from \
                     the Issuing CA of the realm a PEP REGISTERED to: \
                     register it first (it does so on its own once it can \
                     reach /xacml/pep/register), then issue here."
                ),
            )));
        };
        let (mut dns_names, mut ip_addresses) = derived_names(&row);
        dns_names.extend(list_from(body.get("dnsNames")));
        ip_addresses.extend(list_from(body.get("ipAddresses")));
        let key_alg = js::text(body.get("keyAlg"));
        let leaf = ListenerLeaf {
            slot: name.to_string(),
            label: format!("remote PEP {name}"),
            common_name: name.to_string(),
            dns_names,
            ip_addresses,
            key_alg: (!key_alg.is_empty()).then_some(key_alg),
            days: js::number(body.get("days")).map(|n| n as i64),
            public_key_pem: None,
        };
        let issued = match self.authority.issue_listener(realm, &leaf) {
            Ok(issued) => issued,
            Err(refused) => return Ok(Err(refused.into())),
        };
        let names = joined(&issued);
        let serial = js::text(issued.get("serialHex"));
        let replaced = js::text(issued.get("replacedSerialHex"));
        let (audited, told) = if replaced.is_empty() {
            (String::new(), String::new())
        } else {
            (
                format!(
                    "; the certificate it replaces (serial {replaced}) is \
                     superseded"
                ),
                format!(
                    " The certificate this replaces (serial {replaced}) is \
                     on its issuer's revocation list as superseded."
                ),
            )
        };
        self.audit(
            realm,
            "xacml.pep.certificate",
            format!(
                "Issued an HTTPS listener certificate to remote PEP \
                 \"{name}\" (serial {serial}, names {names}, expires \
                 {}){audited}.",
                js::text(issued.get("notAfter"))
            ),
        );
        let mut out = json!({
            "ok": true, "pep": name, "realm": issued["scope"],
            "what": format!(
                "Issued an HTTPS listener certificate to \"{name}\" from \
                 the Remote PEP listeners Issuing CA of the realm it \
                 registered to, naming {names}. THE PRIVATE KEY IS IN THIS \
                 REPLY AND NOWHERE ELSE: this service keeps the certificate \
                 and not the key, so the pair must be saved now. Write \
                 `fullChainPem` and `privateKeyPem` to the two files the \
                 container reads (PEP_HTTPS_CERT and PEP_HTTPS_KEY); it \
                 picks up a pair written after it started.{told}"
            ),
        });
        for key in [
            "serialHex",
            "subject",
            "notBefore",
            "notAfter",
            "thumbprint",
            "dnsNames",
            "ipAddresses",
            "replacedSerialHex",
            "certificatePem",
            "chainPem",
            "fullChainPem",
            "anchorPem",
            "privateKeyPem",
        ] {
            out[key] = issued[key].clone();
        }
        Ok(Ok(out))
    }

    // `PepCredential.issue()`.
    fn certify(&self, realm: &str, body: &Json) -> Asked<Acted> {
        let refuse = |code, why: String| Ok(Err(Rejected::new(code, why)));
        let name = js::text(body.get("name"));
        let name = js::trim(&name).to_string();
        let csr = body.get("csr").and_then(Json::as_str).unwrap_or("");
        if js::length(csr) > MAX_REQUEST {
            return refuse(
                codes::STS_XACML_0354,
                "The certificate request is longer than 32768 characters, \
                 which no PKCS #10 request for one key is."
                    .into(),
            );
        }
        if name.is_empty() {
            return refuse(
                codes::STS_XACML_0298,
                "Which remote PEP? Send `name` (or `pep`): the username of \
                 its entry under this realm's ou=users."
                    .into(),
            );
        }
        let account = self.binding.accounts.locate(realm, &name)?;
        let Some(account) = account.filter(|a| a.person) else {
            return refuse(
                codes::STS_XACML_0298,
                format!(
                    "There is nobody called \"{name}\" in this realm's \
                     ou=users. A remote PEP's key is certified for the \
                     entry it authenticates as: create it (a service \
                     account in the remote PEPs group) first."
                ),
            );
        };
        if !account.service_account {
            return refuse(
                codes::STS_XACML_0299,
                format!(
                    "\"{name}\" is not a service account. A remote PEP's \
                     identity is one, and its key names it \
                     urn:sts:sa:{name}. Putting the entry in the remote \
                     PEPs group makes it one; so does /admin/users' \
                     Service account tab."
                ),
            );
        }
        if !self.binding.holds_role(realm, &account)? {
            return refuse(
                codes::STS_XACML_0301,
                format!(
                    "\"{name}\" does not hold {REMOTE_PEP_ROLE}: it is not \
                     a member of the group roles.remotePepGroup names \
                     (\"{}\"). A key for it would authenticate an entry \
                     every PEP door refuses. Add it to the group first.",
                    self.binding.group(realm)
                ),
            );
        }
        let replace = body.get("revokePrevious").is_some_and(|v| {
            ["true", "on"].contains(&js::string(Some(v)).as_str())
        });
        let label = js::text(body.get("label"));
        let label = match js::trim(&label) {
            "" => "remote PEP",
            label => label,
        };
        let days = js::number(body.get("days"))
            .filter(|n| n.is_finite() && *n > 0.0)
            .map(|n| n.floor() as i64);
        let made = self.keys.certify(realm, &name, csr, label, days, replace);
        let issued = match made {
            Ok(issued) => issued,
            Err((refused, revoked)) => {
                let mut rejected = Rejected::from(refused);
                rejected.more.insert("revoked".into(), json!(revoked));
                return Ok(Err(rejected));
            }
        };
        let revoked = js::strings(issued.get("replaced"));
        let failed = js::strings(issued.get("notReplaced"));
        let text = |key: &str| js::text(issued.get(key));
        let (alg, urn, kid) = (text("keyAlg"), text("subjectUri"), text("kid"));
        let also = |list: &[String], said: &str| {
            if list.is_empty() {
                String::new()
            } else {
                format!(" {said}: {}.", list.join(", "))
            }
        };
        self.audit(
            realm,
            "xacml.pep.credential",
            format!(
                "Certified the {alg} key in remote PEP \"{name}\"'s own \
                 certificate request as its RFC 7523 assertion key ({urn}, \
                 kid {kid}, serial {}, expires {}). The private key was \
                 never here.{}{}",
                text("serialHex"),
                text("notAfter"),
                also(&revoked, "Revoked its other key(s)"),
                also(&failed, "Could not revoke"),
            ),
        );
        let others = match (revoked.len(), replace) {
            (0, true) => String::new(),
            (0, false) => " Any key it held before still works; revoke it \
                           once the PEP runs on this one."
                .to_string(),
            (n, _) => format!(" Its {n} other key(s) are revoked."),
        };
        let what = format!(
            "Certified the {alg} key in \"{name}\"'s certificate request \
             from this realm's Issuing CA as {urn} and registered it as its \
             RFC 7523 assertion key (kid {kid}, valid until {}). THIS \
             SERVICE NEVER HAD THE PRIVATE KEY: start the PEP with \
             PEP_ASSERTION_KEY naming the key file you made the request \
             with, PEP_NAME={name} and PEP_CLIENT_ID={PEP_CLIENT_ID}.{others}",
            text("notAfter")
        );
        if !failed.is_empty() {
            let mut rejected = Rejected::new(
                codes::STS_XACML_0302,
                format!(
                    "{what} Revoking its other key(s) {} failed, so they \
                     still work: revoke them on /admin/users.",
                    failed.join(", ")
                ),
            );
            rejected.more.insert("pep".into(), json!(name));
            rejected.more.insert("kid".into(), json!(kid));
            rejected.more.insert("revoked".into(), json!(revoked));
            return Ok(Err(rejected));
        }
        let mut out = json!({
            "ok": true, "what": what, "pep": name, "realm": realm,
            "urn": urn, "revoked": revoked,
            "environment": {
                "PEP_NAME": name,
                "PEP_CLIENT_ID": PEP_CLIENT_ID,
                "PEP_ASSERTION_KEY": "<the path of the private key you \
                    generated the request with>",
            },
        });
        for key in [
            "kid",
            "keyAlg",
            "jwsAlg",
            "serialHex",
            "subject",
            "notBefore",
            "notAfter",
            "certificatePem",
            "chainPem",
            "fullChainPem",
        ] {
            out[key] = issued[key].clone();
        }
        Ok(Ok(out))
    }

    /// `issueCredential()`: the point's key, and its application where one
    /// is named.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub fn issue_credential(&self, realm: &str, body: &Json) -> Asked<Acted> {
        let application = js::text(body.get("application"));
        let application = js::trim(&application);
        if application.is_empty() {
            return self.certify(realm, body);
        }
        let name = js::text(body.get("name"));
        let name = js::trim(&name);
        if let Err(refused) = self.binding.eligible(realm, name)? {
            return Ok(Err(refused.into()));
        }
        let problem = self.binding.application_problem(realm, application)?;
        if let Some(refused) = problem {
            return Ok(Err(refused.into()));
        }
        let mut issued = match self.certify(realm, body)? {
            Ok(issued) => issued,
            Err(rejected) => return Ok(Err(rejected)),
        };
        let what = js::text(issued.get("what"));
        Ok(match self.binding.set(realm, name, application)? {
            Ok(bound) => {
                issued["application"] = json!(application);
                issued["what"] =
                    json!(format!("{what} {}", js::text(bound.get("what"))));
                Ok(issued)
            }
            Err(refused) => {
                let mut rejected = Rejected::new(
                    codes::STS_XACML_0337,
                    format!("{what} {}", refused.why),
                );
                rejected.more =
                    Box::new(issued.as_object().cloned().unwrap_or_default());
                Err(rejected)
            }
        })
    }
}

/// So that a register's refusal answers as an act's.
impl From<Refused> for Rejected {
    fn from(refused: Refused) -> Rejected {
        Rejected::new(refused.code, refused.why)
    }
}
