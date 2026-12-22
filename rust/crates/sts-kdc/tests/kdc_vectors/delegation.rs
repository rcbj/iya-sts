// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Who may act for whom, the evidence check and PA-S4U-X509-USER against
//! Node's.

use serde_json::{json, Value as Json};
use sts_kdc::delegation::{
    user_from_certificate, verify_evidence, Asked, CertificateIdentity,
    Decision, Delegation, DelegationPolicy, Mechanism, PartyFacts,
    PolicyQuestion, S4uX509User, ServiceEntry,
};
use sts_kdc::trusts::Trusts;
use sts_kerberos::messages::{EncTicketPart, PrincipalName};

use super::rules::{records, strings, Product, Table};
use super::{attempt_of, bytes, js, key, list, to_hex, vectors, Tally};

/// The register and the facts the vectors were made over.
pub struct Entries<'a> {
    pub v: &'a Json,
    pub certificate: Option<CertificateIdentity>,
}

/// A directory value as a list, single or not.
fn many(v: &Json) -> Vec<String> {
    match v {
        Json::String(s) => vec![s.clone()],
        v => strings(v),
    }
}

impl DelegationPolicy for Entries<'_> {
    fn service(&self, principal: &str) -> Result<Option<ServiceEntry>, String> {
        if principal.starts_with("HTTP/broken") {
            return Err("the register is away".to_string());
        }
        if let Some(id) = self.v["listed"][principal].as_str() {
            return Ok(self.application(id));
        }
        Ok(self
            .application(principal)
            .filter(|_| principal.contains('/')))
    }
    fn application(&self, identifier: &str) -> Option<ServiceEntry> {
        let fields = self.v["entries"].get(identifier)?.get("fields")?;
        Some(ServiceEntry {
            identifier: identifier.to_string(),
            trusted_for_delegation: many(&fields["krb5TrustedForDelegation"])
                .first()
                .cloned(),
            allowed_to_delegate_to: many(&fields["appAllowedToDelegateTo"]),
            allowed_to_act_on_behalf_of: many(
                &fields["appAllowedToActOnBehalfOf"],
            ),
        })
    }
    fn party_facts(&self, name: &str) -> PartyFacts {
        let facts = &self.v["facts"][name];
        PartyFacts {
            delegates_to: strings(&facts["delegatesTo"]),
            accepts: strings(&facts["accepts"]),
        }
    }
    fn subject_protected(&self, name: &str) -> bool {
        ["alice", "web-app", "carol@PARTNER.COM"].contains(&name)
    }
    fn decide(&self, question: &PolicyQuestion) -> Decision {
        Decision {
            allowed: true,
            why: question.actor.clone(),
            ..Decision::default()
        }
    }
    fn certificate(&self, _der: &[u8]) -> Option<CertificateIdentity> {
        self.certificate.clone()
    }
}

/// The question in the shape Node hands its policy.
pub fn shown(q: &PolicyQuestion) -> Json {
    let mut out = json!({
        "protocol": "Kerberos", "targetKind": "audience",
        "requested": q.requested(), "actor": q.actor, "subject": q.subject,
        "source": q.source.iter().collect::<Vec<_>>(),
        "targets": [q.target], "mechanism": q.mechanism, "rbcd": q.rbcd,
    });
    if let Some(a) = &q.across {
        out["trust"] = json!({ "partner": a.trust.partner,
            "type": a.trust.r#type, "direction": a.trust.direction,
            "attributes": a.trust.attributes, "enabled": a.trust.enabled });
        out["localRealm"] = json!(a.local_realm);
        out["subjectRealm"] = json!(a.subject_realm);
        out["actorRealm"] = json!(a.actor_realm);
        out["targetRealm"] = json!(a.target_realm);
        out["foreignSource"] = json!(a.foreign_source);
        out["subjectSids"] = json!(a.subject_sids);
    }
    out
}

#[test]
fn the_parties_and_the_question_are_nodes() {
    let Some(v) = vectors("delegation") else {
        return;
    };
    let mut t = Tally::default();
    let ours = v["realm"].as_str().unwrap();
    let (rows, settings, mode) =
        (records(&v["trusts"]), Table(json!({})), Product(false));
    let trusts = Trusts::read("default", &rows, &settings, &mode);
    let entries = Entries {
        v: &v,
        certificate: None,
    };
    let d = Delegation {
        policy: &entries,
        trusts: &trusts,
        our_realm: ours,
    };
    for row in list(&v["parties"]) {
        let name = strings(&row["name"]);
        let realm = row["realm"].as_str().unwrap();
        t.check(
            &format!("party {name:?}@{realm}"),
            json!({ "name": name, "realm": realm,
                    "id": d.service_id(&name, realm),
                    "guarded": d.is_protected(&name, realm),
                    "trusted": d.trusted_for_delegation(&name, realm) }),
            row,
        );
    }
    for row in list(&v["relations"]) {
        let got = d.relationship(
            &strings(&row["front"]),
            &strings(&row["back"]),
            ours,
            row["frontRealm"].as_str().unwrap_or(ours),
        );
        t.check(
            &format!("{} for {}", row["front"], row["back"]),
            js(&got),
            &row["got"],
        );
    }
    for row in list(&v["questions"]) {
        let a = &row["asked"];
        let (requester, subject, target) = (
            strings(&a["requester"]),
            strings(&a["subject"]),
            strings(&a["target"]),
        );
        let sids = strings(&a["subjectSids"]);
        let asked = Asked {
            mechanism: match a["mechanism"].as_str().unwrap() {
                "self" => Mechanism::S4U2Self,
                "proxy" => Mechanism::S4U2Proxy,
                _ => Mechanism::Forwarded,
            },
            requester: &requester,
            subject: &subject,
            target: &target,
            realm: ours,
            rbcd: a["rbcd"] == true,
            subject_realm: a["subjectRealm"].as_str(),
            requester_realm: a["requesterRealm"].as_str(),
            target_realm: a["targetRealm"].as_str(),
            trust_partner: a["trustPartner"].as_str(),
            subject_sids: &sids,
        };
        let question = d.question(&asked);
        t.check(&format!("question {a}"), shown(&question), &row["got"]);
        assert_eq!(d.decide(&asked).why, question.actor);
    }
    t.finish("delegation");
}

#[test]
fn an_evidence_ticket_is_judged_as_node_does() {
    let Some(v) = vectors("delegation") else {
        return;
    };
    let mut t = Tally::default();
    for (i, row) in list(&v["evidence"]).iter().enumerate() {
        let part = EncTicketPart::read(&bytes(&row["part"])).unwrap();
        let got =
            verify_evidence(&part, &key(&row["key"]), row["across"].as_str());
        t.check(
            &format!("evidence {i}"),
            json!({ "ok": got.is_ok(),
                    "why": got.err().unwrap_or_default() }),
            &row["got"],
        );
    }
    t.finish("evidence tickets");
}

#[test]
fn a_user_named_by_certificate_is_read_and_answered_as_node_does() {
    let Some(v) = vectors("delegation") else {
        return;
    };
    let mut t = Tally::default();
    for (i, row) in list(&v["x509"]).iter().enumerate() {
        let key = key(&row["key"]);
        let got = S4uX509User::read(&bytes(&row["wire"])).and_then(|p| {
            let valid = p.verify(&key)?;
            let reply = p.reply(&key)?;
            assert_eq!(reply.r#type, 130);
            let other =
                p.with_user(&PrincipalName::new(1, &["x", "y"]), "OTHER");
            Ok(js(&json!({ "read": js(&p), "valid": valid,
                "reply": to_hex(&reply.value),
                "other": attempt_of(other.map(|o| js(&o))) })))
        });
        t.check(
            &format!("PA-S4U-X509-USER {i}"),
            attempt_of(got),
            &row["got"],
        );
    }
    for row in list(&v["certificates"]) {
        let given = &row["identity"];
        let text = |k: &str| given[k].as_str().unwrap_or("").to_string();
        let entries = Entries {
            v: &v,
            certificate: given.as_object().map(|_| CertificateIdentity {
                accepted: given["accepted"] == true,
                kind: text("kind"),
                username: text("username"),
                realm: text("realm"),
                why: text("why"),
            }),
        };
        let got = user_from_certificate(&entries, &[48, 0], "default");
        t.check(
            &format!("certificate {given}"),
            json!({ "ok": got.is_ok(),
                    "username": got.clone().unwrap_or_default(),
                    "why": got.err().unwrap_or_default() }),
            &row["got"],
        );
    }
    t.finish("PA-S4U-X509-USER");
}
