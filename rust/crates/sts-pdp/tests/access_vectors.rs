// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::unwrap_used)] // a test file

//! The access policy as a caller asks it who holds the document and the
//! subject's roles already (`access::decide`).
//!
//! The first test holds every access question of `xacml-node.json`
//! (`tests/tools/xacml-vectors.js`) to Node's request, decision and
//! sentence; with `STS_WRITE_VECTORS=1` it writes `xacml-access-rust.json`,
//! which `tests/rust_crypto_vectors.js` holds to Node's PDP. The others are
//! `tests/access_policy.js`'s claims and need no vectors: ownership is a
//! CONSTRAINT and not an alternative, the ownerless surfaces are plain
//! RBAC, and each kind of refusal has its own code.

mod vectors;

use std::sync::Arc;

use serde_json::{json, Value};
use sts_core::errors::codes;
use sts_pdp::access::{build_request, decide};
use sts_pdp::answer::Answer;
use sts_pdp::builtin::{BuiltIn, BuiltInPolicies};
use sts_pdp::js::strings;
use sts_pdp::vocabulary::issuance::{OWNER, REQUIRED_ROLE};
use sts_xacml::datatypes::DataTypes;
use sts_xacml::model::category;
use sts_xacml::pdp::{AttributeResolver, EvaluationOptions};
use sts_xacml::policy::{Designator, PolicyNode};
use sts_xacml::value::Value as Typed;
use sts_xacml::xml::{parse_policy, parse_policy_unchecked};

use vectors::{request_json, rows, text, Differences};

fn built_in() -> Arc<PolicyNode> {
    let kind = BuiltIn::Access;
    BuiltInPolicies::new()
        .policy(kind, kind.template())
        .unwrap()
}

/// The PIP's answers, as the question gives them.
struct Pip<'a>(&'a Value);

impl AttributeResolver for Pip<'_> {
    fn resolve(&self, designator: &Designator) -> Vec<Typed> {
        let all = self.0.as_array().into_iter().flatten();
        all.filter(|row| {
            row["category"] == designator.category
                && row["attributeId"] == designator.attribute_id
                && row["dataType"] == designator.data_type
        })
        .flat_map(|row| strings(row.get("values")))
        .filter_map(|lexical| {
            let types = DataTypes::standard();
            types.parse(&designator.data_type, &lexical).ok()
        })
        .collect()
    }
}

#[test]
fn every_access_question_is_answered_as_node_answers_it() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!("skipped: STS_CRYPTO_VECTORS is not set");
        return;
    };
    let dir = std::path::Path::new(&dir);
    let file = std::fs::read_to_string(dir.join("xacml-node.json")).unwrap();
    let node: Value = serde_json::from_str(&file).unwrap();
    assert_eq!(text(&node["access"]["name"]), BuiltIn::Access.template());
    let policy = built_in();
    let mut d = Differences::default();
    let mut out = Vec::new();
    for (i, row) in rows(&node["access"]["rows"]).iter().enumerate() {
        let asked = &row["asked"];
        let held = strings(row.get("held"));
        let required = strings(row.get("required"));
        let request = request_json(&build_request(asked, &held, &required));
        d.check(&format!("access {i} request"), &request, &row["request"]);
        let pip = Pip(&asked["pip"]);
        let options = EvaluationOptions {
            resolver: Some(&pip),
            ..EvaluationOptions::default()
        };
        let answer = decide(&policy, asked, &held, &required, &options);
        let ours = json!({ "allowed": answer.allowed,
            "decision": answer.decision, "why": answer.why.text() });
        let nodes = json!({ "allowed": row["allowed"],
            "decision": row["decision"], "why": row["why"] });
        d.check(&format!("access {i}"), &ours, &nodes);
        out.push(json!({ "row": i, "request": request,
            "allowed": answer.allowed, "decision": answer.decision,
            "why": answer.why.text() }));
    }
    if std::env::var("STS_WRITE_VECTORS").as_deref() == Ok("1") {
        let document = BuiltIn::Access.document("access-control");
        let written = json!({ "access": out, "document": document });
        let to = dir.join("xacml-access-rust.json");
        std::fs::write(to, written.to_string()).unwrap();
    }
    d.done(50);
}

fn q(
    resource: &str,
    action: &str,
    owner: Option<&str>,
    subject: &str,
    authenticated: bool,
) -> Value {
    json!({ "resource": resource, "action": action, "owner": owner,
            "subject": { "name": subject, "authenticated": authenticated } })
}

fn ask(
    policy: &PolicyNode,
    asked: &Value,
    held: &[&str],
    required: &[&str],
) -> Answer {
    let all = |list: &[&str]| -> Vec<String> {
        list.iter().map(|x| x.to_string()).collect()
    };
    let options = EvaluationOptions::default();
    decide(policy, asked, &all(held), &all(required), &options)
}

#[test]
fn ownership_is_a_constraint_and_roles_are_rbac() {
    let policy = built_in();
    // THE REGRESSION: the portal requires no role, and that must not admit
    // somebody else.
    for action in ["manage-own", "read"] {
        let mine = q("portal", action, Some("alice"), "alice", true);
        let own = ask(&policy, &mine, &[], &[]);
        assert!(own.allowed, "{action}: {}", own.why);
        let theirs = q("portal", action, Some("alice"), "bob", true);
        let other = ask(&policy, &theirs, &[], &[]);
        assert!(!other.allowed, "{action}: bob reached alice's account");
        assert_eq!(other.code, Some(codes::STS_XACML_0044));
        let why = other.why.text();
        assert!(why.contains("owned by \"alice\""), "{why}");
    }
    // Holding a role does not get round the owner.
    let admin = q("portal", "read", Some("alice"), "carol", true);
    assert!(!ask(&policy, &admin, &["ADMIN_WRITE"], &[]).allowed);
    // The console: RBAC.
    let required = ["ADMIN_READ", "ADMIN_WRITE"];
    let console = q("admin-console", "read", None, "alice", true);
    let reader = ask(&policy, &console, &["ADMIN_READ"], &required);
    assert!(reader.allowed, "{}", reader.why);
    let nobody = ask(&policy, &console, &["EVERYBODY"], &required);
    assert!(!nobody.allowed);
    assert_eq!(nobody.decision, "Deny");
    let why = nobody.why.text();
    let says = "They hold EVERYBODY; it requires ADMIN_READ or ADMIN_WRITE.";
    assert!(why.contains(says), "{why}");
    // A surface nobody narrowed admits anybody who signed in, and nobody
    // who did not.
    let bob = q("scim", "write", None, "bob", true);
    assert!(ask(&policy, &bob, &[], &[]).allowed);
    let anonymous = q("scim", "write", None, "anonymous", false);
    let anonymous = ask(&policy, &anonymous, &[], &[]);
    assert!(!anonymous.allowed);
    let why = anonymous.why.text();
    assert!(why.contains("(who did not authenticate)"), "{why}");
    let nameless = q("scim", "write", None, "", false);
    let why = ask(&policy, &nameless, &[], &[]).why.text();
    assert!(why.contains("an unauthenticated caller"), "{why}");
}

#[test]
fn a_refusal_that_is_no_denial_has_its_own_code() {
    let asked = q("scim", "read", None, "alice", true);
    // An ownerless surface sends no owner, and nothing required no role.
    let request = build_request(&asked, &["A".to_string()], &[]);
    let resource = request
        .categories
        .iter()
        .find(|c| c.category == category::RESOURCE)
        .unwrap();
    for id in [OWNER, REQUIRED_ROLE] {
        let mut of_id =
            resource.attributes.iter().filter(|a| a.attribute_id == id);
        assert!(of_id.all(|a| a.values.is_empty()), "{id} sent empty");
    }
    // A document that cannot be evaluated is a fault, not a decision: the
    // 1.0 namespace for any-of names a function nothing implements. Under
    // the built-in deny-unless-permit that is a Deny; an override combining
    // otherwise is where an Indeterminate reaches the caller.
    let document = BuiltIn::Access.document("broken");
    let broken = document.replace(
        "urn:oasis:names:tc:xacml:3.0:function:any-of\"",
        "urn:oasis:names:tc:xacml:1.0:function:any-of\"",
    );
    assert_ne!(broken, document);
    let denies = parse_policy_unchecked(&broken).unwrap();
    let answer = ask(&denies, &asked, &[], &[]);
    assert_eq!(answer.code, Some(codes::STS_XACML_0044));
    let combining = "rule-combining-algorithm:";
    let broken = broken.replace(
        &format!("{combining}deny-unless-permit"),
        &format!("{combining}permit-overrides"),
    );
    let faulty = parse_policy_unchecked(&broken).unwrap();
    let answer = ask(&faulty, &asked, &[], &[]);
    assert!(!answer.allowed);
    assert_eq!(answer.decision, "Indeterminate");
    assert_eq!(answer.code, Some(codes::STS_XACML_0045));
    // An override that answers nothing is a refusal too.
    let silent = parse_policy(&format!(
        "<Policy xmlns=\"{}\" PolicyId=\"silent\" Version=\"1.0\" \
         RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:\
         {combining}deny-overrides\"><Target/></Policy>",
        sts_xacml::model::NS_XACML
    ))
    .unwrap();
    let answer = ask(&silent, &asked, &[], &[]);
    assert!(!answer.allowed);
    assert_eq!(answer.decision, "NotApplicable");
    assert_eq!(answer.code, Some(codes::STS_XACML_0046));
}
