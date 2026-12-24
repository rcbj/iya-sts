// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE DOCUMENT A RESOURCE OWNER SHARES BY (`uma/uma_owner_policy.ts`): an
//! XACML policy of their own, `deny-unless-permit`, whose every share is a
//! Rule of one shape.
//!
//! **THE POLICY IS THE RECORD.** No table of shares is kept beside it: a
//! rule is a share when writing the share it reads as gives the same rule,
//! and is the owner's own work otherwise, shown as text and never edited
//! here.

use std::sync::LazyLock;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_pap::templates::build as b;
use sts_pap::{templates, tree};
use sts_xacml::builder::vocabulary as v;
use sts_xacml::model::{attribute, category, rule_alg, types, Effect};
use sts_xacml::policy::{Expression, Policy, PolicyNode, Rule};
use sts_xacml::xml;

use crate::claims::is_claim_name;
use crate::js;
use crate::verdict::APPROVAL_OBLIGATION;

/// The rule every document starts with: the owner reaches what is theirs.
pub const SELF_RULE: &str = "owner-self";
const SHARE_PREFIX: &str = "share:";
const TEMPLATE: &str = "uma-owner-default";
const FIRST_VERSION: &str = "1.0";

/// Who a share is with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// A person, by their subject.
    Person(String),
    /// A group, by its name in the directory.
    Group(String),
    /// Anybody signed in to the realm.
    Realm,
    /// Anybody of whom a claim says this.
    Claim { claim: String, value: String },
}

/// One share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub id: String,
    pub resource: String,
    pub scopes: Vec<String>,
    pub recipient: Recipient,
    /// When it ends, an `xs:dateTime`, or `""`.
    pub expires: String,
    /// The authentication level it needs, or `""`.
    pub acr: String,
    /// The owner is asked each time.
    pub ask_me: bool,
}

/// What is refused about a share, for whoever asked for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub code: ErrorCode,
    pub why: String,
}

fn refuse<T>(code: ErrorCode, why: &str) -> Result<T, Refused> {
    Err(Refused {
        code,
        why: why.to_string(),
    })
}

/// The names a share may be given by, as this realm resolves them.
pub trait Names {
    /// The subject of the person of this username, or `""`.
    fn person(&self, name: &str) -> String;
    /// The name in the directory of the group of this name, or `""`.
    fn group(&self, name: &str) -> String;
}

impl Share {
    /// `UmaOwnerPolicy.describe()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn describe(&self) -> String {
        let who = match &self.recipient {
            Recipient::Person(sub) => format!("the person {sub}"),
            Recipient::Group(dn) => format!("members of the group {dn}"),
            Recipient::Claim { claim, value } => {
                format!("anyone whose claim {claim} is {value}")
            }
            Recipient::Realm => "anyone signed in to this realm".to_string(),
        };
        let with = |before: &str, value: &str| match value {
            "" => String::new(),
            value => format!("{before}{value}"),
        };
        format!(
            "A share of the resource {} ({}) with {who}{}{}{}.",
            self.resource,
            self.scopes.join(", "),
            with(", until ", &self.expires),
            with(", at authentication level ", &self.acr),
            if self.ask_me {
                ", asking the owner each time"
            } else {
                ""
            }
        )
    }

    fn tree(&self) -> Json {
        let subject = b::SUBJECT;
        let who = match &self.recipient {
            Recipient::Person(sub) => {
                b::holds(subject, attribute::SUBJECT_ID, sub)
            }
            Recipient::Group(dn) => {
                b::holds(subject, v::UMA_REQUESTING_PARTY_GROUP, dn)
            }
            Recipient::Claim { claim, value } => {
                let id = format!("{}{claim}", v::UMA_CLAIM_PREFIX);
                b::holds(subject, &id, value)
            }
            Recipient::Realm => {
                b::is_boolean(subject, v::UMA_REQUESTING_PARTY_KNOWN, true)
            }
        };
        let mut parts = vec![who];
        if !self.expires.is_empty() {
            let now = b::designator(
                b::ENVIRONMENT,
                attribute::CURRENT_DATETIME,
                types::DATETIME,
            );
            parts.push(b::f1(
                "dateTime-less-than",
                vec![
                    b::f1("dateTime-one-and-only", vec![now]),
                    b::value(types::DATETIME, &self.expires),
                ],
            ));
        }
        if !self.acr.is_empty() {
            parts.push(b::holds(subject, v::ACR, &self.acr));
        }
        let condition = if parts.len() == 1 {
            parts.remove(0)
        } else {
            b::and(parts)
        };
        let mut rule = b::rule(
            format!("{SHARE_PREFIX}{}", self.id),
            "Permit",
            self.describe(),
            condition,
        );
        let scopes = self.scopes.iter();
        rule["target"] = b::target_of(vec![
            vec![b::matching(
                b::RESOURCE,
                attribute::RESOURCE_ID,
                &self.resource,
            )],
            scopes
                .map(|one| b::matching(b::ACTION, attribute::ACTION_ID, one))
                .collect(),
        ]);
        if self.ask_me {
            rule["obligations"] =
                json!([b::obligation(APPROVAL_OBLIGATION, "Permit", &[])]);
        }
        rule
    }

    /// `ruleFor()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn rule(&self) -> Result<Rule, String> {
        let alone = b::policy(
            "urn:sts:uma:compare",
            String::new(),
            rule_alg::DENY_UNLESS_PERMIT,
            vec![self.tree()],
        );
        match tree::from_json(&alone)? {
            PolicyNode::Policy(mut policy) if policy.rules.len() == 1 => {
                Ok(policy.rules.remove(0))
            }
            _ => Err("a share is one rule".to_string()),
        }
    }

    /// `specOf()`: the share a rule is, or `None` for a rule that is not
    /// exactly what the share it reads as is written as.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(rule: &Rule) -> Option<Share> {
        let share = Share::shape_of(rule)?;
        let again = share.rule().ok()?;
        (alone(again) == alone(rule.clone())).then_some(share)
    }

    fn shape_of(rule: &Rule) -> Option<Share> {
        let id = rule.id.strip_prefix(SHARE_PREFIX)?;
        if rule.effect != Effect::Permit {
            return None;
        }
        let matched = |at: usize| -> Option<Vec<String>> {
            let any = rule.target.as_ref()?.any_of.get(at)?;
            let all = any.all_of.iter();
            all.map(|one| lexical(&one.matches.first()?.value))
                .collect()
        };
        let resource = matched(0)?.first()?.clone();
        let scopes = matched(1)?;
        let condition = rule.condition.as_ref()?;
        let parts = match condition {
            Expression::Apply(a) if a.function_id.ends_with(":and") => {
                a.args.as_slice()
            }
            one => std::slice::from_ref(one),
        };
        let mut recipient = None;
        let (mut expires, mut acr) = (String::new(), String::new());
        for (at, part) in parts.iter().enumerate() {
            let Expression::Apply(part) = part else {
                return None;
            };
            let function = part.function_id.as_str();
            if function.ends_with(":string-is-in") {
                let value = lexical(part.args.first()?)?;
                let Expression::Designator(of) = part.args.get(1)? else {
                    return None;
                };
                let named = of.attribute_id.as_str();
                if named == v::ACR && at > 0 {
                    acr = value;
                } else if named == attribute::SUBJECT_ID {
                    recipient = Some(Recipient::Person(value));
                } else if named == v::UMA_REQUESTING_PARTY_GROUP {
                    recipient = Some(Recipient::Group(value));
                } else if let Some(claim) =
                    named.strip_prefix(v::UMA_CLAIM_PREFIX)
                {
                    let claim = claim.to_string();
                    recipient = Some(Recipient::Claim { claim, value });
                }
            } else if function.ends_with(":any-of") {
                recipient = Some(Recipient::Realm);
            } else if function.ends_with(":dateTime-less-than") {
                expires = lexical(part.args.get(1)?)?;
            }
        }
        Some(Share {
            id: id.to_string(),
            resource,
            scopes,
            recipient: recipient?,
            expires,
            acr,
            ask_me: rule
                .obligations
                .iter()
                .any(|one| one.id == APPROVAL_OBLIGATION),
        })
    }

    /// `withLabel()`: the share as a page draws it. `label` is what a
    /// person's subject is shown as.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self, label: impl Fn(&str) -> String) -> Json {
        let or_itself = |label: String, value: &str| match label.as_str() {
            "" => value.to_string(),
            _ => label,
        };
        let recipient = match &self.recipient {
            Recipient::Person(sub) => json!({
                "kind": "person", "value": sub,
                "label": or_itself(label(sub), sub),
            }),
            Recipient::Group(dn) => json!({
                "kind": "group", "value": dn,
                "label": or_itself(common_name(dn), dn),
            }),
            Recipient::Claim { claim, value } => json!({
                "kind": "claim", "value": value, "claim": claim,
            }),
            Recipient::Realm => json!({ "kind": "realm", "value": "" }),
        };
        json!({
            "id": self.id, "resourceId": self.resource,
            "scopes": self.scopes, "recipient": recipient,
            "expires": self.expires, "acr": self.acr, "askMe": self.ask_me,
        })
    }

    /// `readShare()`: the share a form asks for. `registered` is the
    /// resource's scopes where it is the owner's, and `None` otherwise.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn read(
        given: &Json,
        owner: &str,
        registered: Option<Vec<String>>,
        names: &dyn Names,
        (id, now_ms): (String, i64),
    ) -> Result<Share, Refused> {
        let Some(registered) = registered else {
            return refuse(
                codes::STS_UMA_0300,
                "That is not one of your registered resources.",
            );
        };
        let asked = js::list(given.get("scopes"));
        if asked.is_empty() || asked.iter().any(|s| !registered.contains(s)) {
            return refuse(
                codes::STS_UMA_0301,
                "Choose at least one of the scopes the resource was \
                 registered with.",
            );
        }
        let scopes = registered.into_iter().filter(|s| asked.contains(s));
        let recipient = recipient_of(given, owner, names)?;
        let expires = expiry_of(given, now_ms)?;
        let acr = js::member(given, "acr").trim().to_string();
        let is_word =
            acr.len() <= 128 && acr.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if !is_word {
            return refuse(
                codes::STS_UMA_0305,
                "The authentication level is one printable word.",
            );
        }
        let ask_me = js::member(given, "askMe");
        Ok(Share {
            id,
            resource: js::member(given, "resource"),
            scopes: scopes.collect(),
            recipient,
            expires,
            acr,
            ask_me: ["true", "on", "1", "yes"].contains(&ask_me.as_str()),
        })
    }
}

fn recipient_of(
    given: &Json,
    owner: &str,
    names: &dyn Names,
) -> Result<Recipient, Refused> {
    let value = js::member(given, "recipient").trim().to_string();
    let unless_empty = |value: &str, find: &dyn Fn(&str) -> String| {
        if value.is_empty() {
            String::new()
        } else {
            find(value)
        }
    };
    match js::member(given, "recipientKind").as_str() {
        "person" => {
            let subject = unless_empty(&value, &|name| names.person(name));
            if subject.is_empty() {
                return refuse(
                    codes::STS_UMA_0302,
                    "There is nobody of that username in this realm.",
                );
            }
            if subject == owner {
                return refuse(
                    codes::STS_UMA_0302,
                    "You already reach your own resources.",
                );
            }
            Ok(Recipient::Person(subject))
        }
        "group" => match unless_empty(&value, &|name| names.group(name)) {
            dn if dn.is_empty() => refuse(
                codes::STS_UMA_0303,
                "There is no group of that name in this realm.",
            ),
            dn => Ok(Recipient::Group(dn)),
        },
        "realm" => Ok(Recipient::Realm),
        "claim" => {
            let claim = js::member(given, "claim").trim().to_string();
            let is_value =
                js::is_printable(&value) && js::length(&value) <= 256;
            if !is_claim_name(&claim) || !is_value {
                return refuse(
                    codes::STS_UMA_0304,
                    "A share by claim names the claim (letters, digits, _ . \
                     : -) and the value it must have.",
                );
            }
            Ok(Recipient::Claim { claim, value })
        }
        _ => refuse(codes::STS_UMA_0302, "Choose who the share is with."),
    }
}

// An instant as a form sends one: a date, which ends with its day, or a
// date and time, UTC where it names no offset.
fn instant(text: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::{DateTime, NaiveDate, NaiveDateTime};
    if text.len() == 10 {
        let day = NaiveDate::parse_from_str(text, "%Y-%m-%d").ok()?;
        return Some(day.and_hms_opt(23, 59, 59)?.and_utc());
    }
    if let Ok(at) = DateTime::parse_from_rfc3339(text) {
        return Some(at.to_utc());
    }
    ["%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S%.f"]
        .iter()
        .find_map(|form| NaiveDateTime::parse_from_str(text, form).ok())
        .map(|at| at.and_utc())
}

fn expiry_of(given: &Json, now_ms: i64) -> Result<String, Refused> {
    let said = js::member(given, "expires");
    if said.is_empty() {
        return Ok(String::new());
    }
    match instant(&said).filter(|at| at.timestamp_millis() > now_ms) {
        Some(at) => Ok(date_time(at.timestamp())),
        None => refuse(
            codes::STS_UMA_0305,
            "The expiry must be a date in the future.",
        ),
    }
}

/// An instant in seconds as the documents spell one.
/// A hot path, one format: no span.
pub fn date_time(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|at| at.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

fn common_name(dn: &str) -> String {
    let first = dn.split(',').next().unwrap_or("");
    match first.split_once('=') {
        Some((kind, name)) if kind.eq_ignore_ascii_case("cn") => {
            name.to_string()
        }
        _ => String::new(),
    }
}

fn lexical(one: &Expression) -> Option<String> {
    match one {
        Expression::Value(value) => Some(value.lexical.clone()),
        _ => None,
    }
}

// A rule by itself, as it is written.
fn alone(rule: Rule) -> String {
    xml::write_policy(&around(rule, "urn:sts:uma:compare"))
}

// A policy of nothing but this rule.
fn around(rule: Rule, id: &str) -> PolicyNode {
    PolicyNode::Policy(Policy {
        id: id.to_string(),
        rules: vec![rule],
        ..empty()
    })
}

fn empty() -> Policy {
    static EMPTY: LazyLock<Policy> = LazyLock::new(|| Policy {
        id: String::new(),
        description: String::new(),
        version: FIRST_VERSION.to_string(),
        combining_alg_id: rule_alg::DENY_UNLESS_PERMIT.to_string(),
        xpath_version: None,
        target: None,
        variables: Default::default(),
        rules: Vec::new(),
        combiner_parameters: Vec::new(),
        rule_combiner_parameters: Vec::new(),
        obligations: Vec::new(),
        advice: Vec::new(),
        max_delegation_depth: None,
    });
    EMPTY.clone()
}

/// One rule as ALFA, for the page that shows a rule nobody's form wrote.
#[tracing::instrument(level = "debug", skip_all)]
pub fn rule_alfa(rule: &Rule) -> String {
    sts_pap::alfa::write(&around(rule.clone(), "custom"))
}

/// An owner's document as it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub document: String,
    pub version: String,
    pub rules: usize,
}

/// `documentOf()` where none is stored: the owner alone.
#[tracing::instrument(level = "debug", skip_all)]
pub fn starting(owner: &str) -> Result<PolicyNode, String> {
    templates::build(TEMPLATE, &json!({ "owner": owner }), "uma-owner")
}

/// The id every owner's document has. A hot path: no span.
pub fn policy_id(owner: &str) -> String {
    templates::uma_owner_policy_id(owner)
}

// `nextVersion()`.
fn next_version(version: &str) -> String {
    let version = if version.is_empty() {
        FIRST_VERSION
    } else {
        version
    };
    let (major, minor) = version.rsplit_once('.').unwrap_or(("1", version));
    format!("{major}.{}", minor.parse::<u64>().map_or(1, |n| n + 1))
}

/// `countRules()`. A hot path: no span.
pub fn count_rules(node: &PolicyNode) -> usize {
    match node {
        PolicyNode::Policy(policy) => policy.rules.len(),
        PolicyNode::PolicySet(set) => {
            set.children.iter().map(count_rules).sum()
        }
        _ => 0,
    }
}

/// `write()`: the document a policy is stored as, under the owner's id and
/// the next version after `version`. An `Err` where what is written does not
/// read back, and nothing is kept of it.
#[tracing::instrument(level = "debug", skip(policy))]
pub fn written(
    owner: &str,
    mut policy: PolicyNode,
    version: &str,
) -> Result<Written, String> {
    let next = next_version(version);
    let id = policy_id(owner);
    match &mut policy {
        PolicyNode::Policy(p) => {
            p.id = id;
            p.version = next.clone();
        }
        PolicyNode::PolicySet(s) => {
            s.id = id;
            s.version = next.clone();
        }
        _ => return Err("A document is a policy or a policy set.".to_string()),
    }
    let document = xml::write_policy(&policy);
    xml::parse_policy(&document).map_err(|e| e.message)?;
    Ok(Written {
        document,
        version: next,
        rules: count_rules(&policy),
    })
}

/// The shares and the owner's own rules, in the document's order.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sorted(policy: &Policy) -> (Vec<Share>, Vec<&Rule>) {
    let (mut shares, mut custom) = (Vec::new(), Vec::new());
    for rule in policy.rules.iter().filter(|rule| rule.id != SELF_RULE) {
        match Share::of(rule) {
            Some(share) => shares.push(share),
            None => custom.push(rule),
        }
    }
    (shares, custom)
}

/// The share of this id, taken out of the document.
#[tracing::instrument(level = "debug", skip(policy))]
pub fn withdrawn(policy: &mut Policy, id: &str) -> Option<Share> {
    let wanted = format!("{SHARE_PREFIX}{id}");
    let rule = policy.rules.iter().find(|rule| rule.id == wanted)?;
    let share = Share::of(rule)?;
    policy.rules.retain(|rule| rule.id != wanted);
    Some(share)
}

/// Where an approval goes: right after the owner's own rule, so before the
/// share that asks each time, whose obligation it answers.
/// A hot path of one comparison: no span.
pub fn approval_place(policy: &Policy) -> usize {
    usize::from(policy.rules.first().is_some_and(|r| r.id == SELF_RULE))
}

/// The category a requesting party's facts are in.
pub const PARTY: &str = category::ACCESS_SUBJECT;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn share(recipient: Recipient) -> Share {
        Share {
            id: "a1".to_string(),
            resource: "photo".to_string(),
            scopes: vec!["view".to_string(), "print".to_string()],
            recipient,
            expires: String::new(),
            acr: String::new(),
            ask_me: false,
        }
    }

    fn every_kind() -> Vec<Share> {
        let mut all = vec![
            share(Recipient::Person("urn:uuid:1".to_string())),
            share(Recipient::Group("cn=staff,ou=groups".to_string())),
            share(Recipient::Realm),
            share(Recipient::Claim {
                claim: "email".to_string(),
                value: "a \"<b>\"".to_string(),
            }),
        ];
        for mut one in all.clone() {
            one.expires = "2030-01-02T03:04:05Z".to_string();
            one.acr = "phr".to_string();
            one.ask_me = true;
            all.push(one);
        }
        all
    }

    #[test]
    fn a_share_is_read_back_from_the_document_it_was_written_in() {
        for one in every_kind() {
            let PolicyNode::Policy(mut policy) = starting("me").unwrap() else {
                unreachable!()
            };
            policy.rules.push(one.rule().unwrap());
            let kept =
                written("me", PolicyNode::Policy(policy), "1.4").unwrap();
            assert_eq!((kept.version.as_str(), kept.rules), ("1.5", 2));
            let PolicyNode::Policy(read) =
                xml::parse_policy(&kept.document).unwrap()
            else {
                unreachable!()
            };
            let (shares, custom) = sorted(&read);
            assert_eq!(shares, [one]);
            assert!(custom.is_empty());
        }
    }

    #[test]
    fn a_rule_somebody_changed_is_no_share() {
        let mut rule = share(Recipient::Realm).rule().unwrap();
        rule.description.push('!');
        assert_eq!(Share::of(&rule), None);
        let mut rule = share(Recipient::Realm).rule().unwrap();
        rule.effect = Effect::Deny;
        assert_eq!(Share::of(&rule), None);
    }

    struct Known;

    impl Names for Known {
        fn person(&self, name: &str) -> String {
            match name {
                "me" | "ann" => format!("urn:uuid:{name}"),
                _ => String::new(),
            }
        }
        fn group(&self, name: &str) -> String {
            match name {
                "staff" => "cn=staff,ou=groups".to_string(),
                _ => String::new(),
            }
        }
    }

    fn form(kind: &str, who: &str, more: &[(&str, &str)]) -> Json {
        let mut out = json!({ "resource": "photo", "scopes": ["view"],
                              "recipientKind": kind, "recipient": who });
        for (name, value) in more {
            out[*name] = json!(value);
        }
        out
    }

    fn asked(form: &Json) -> Result<Share, Refused> {
        let held = Some(vec!["print".to_string(), "view".to_string()]);
        let now = 1_900_000_000_000; // 2030-03-17
        Share::read(form, "urn:uuid:me", held, &Known, ("i".into(), now))
    }

    #[test]
    fn a_form_is_a_share_or_says_what_is_wrong_with_it() {
        let code = |form: Json| asked(&form).unwrap_err().code;
        assert_eq!(code(form("", "", &[])), codes::STS_UMA_0302);
        assert_eq!(code(form("person", "", &[])), codes::STS_UMA_0302);
        assert_eq!(code(form("person", "bob", &[])), codes::STS_UMA_0302);
        assert_eq!(code(form("person", "me", &[])), codes::STS_UMA_0302);
        assert_eq!(code(form("group", "none", &[])), codes::STS_UMA_0303);
        assert_eq!(code(form("claim", "x", &[])), codes::STS_UMA_0304);
        let named = |name| form("claim", "x", &[("claim", name)]);
        assert_eq!(code(named("a b")), codes::STS_UMA_0304);
        for bad in ["2030-03-16", "soon", "2030-02-31"] {
            let one = form("realm", "", &[("expires", bad)]);
            assert_eq!(code(one), codes::STS_UMA_0305);
        }
        let spaced = form("realm", "", &[("acr", "a b")]);
        assert_eq!(code(spaced), codes::STS_UMA_0305);
        let mut scopes = form("realm", "", &[]);
        scopes["scopes"] = json!(["view", "delete"]);
        assert_eq!(code(scopes), codes::STS_UMA_0301);
        let more = [("expires", "2030-03-18"), ("askMe", "on")];
        let good = asked(&form("person", " ann ", &more)).unwrap();
        assert_eq!(good.recipient, Recipient::Person("urn:uuid:ann".into()));
        assert_eq!(good.expires, "2030-03-18T23:59:59Z");
        assert!(good.ask_me);
    }

    #[test]
    fn a_day_the_calendar_does_not_have_ends_no_share() {
        for no_day in [
            "2030-02-31",
            "2030-04-31",
            "2031-02-29",
            "2030-02-31T10:00:00Z",
            "2030-02-31T10:00",
        ] {
            let one = form("realm", "", &[("expires", no_day)]);
            let refused = asked(&one).unwrap_err();
            assert_eq!(refused.code, codes::STS_UMA_0305, "{no_day}");
            assert_eq!(
                refused.why, "The expiry must be a date in the future.",
                "{no_day}"
            );
        }
        let leap = form("realm", "", &[("expires", "2032-02-29")]);
        assert_eq!(asked(&leap).unwrap().expires, "2032-02-29T23:59:59Z");
    }

    #[test]
    fn versions_count_up() {
        for (was, next) in [
            ("1.0", "1.1"),
            ("", "1.1"),
            ("7", "1.8"),
            ("2.3.9", "2.3.10"),
        ] {
            assert_eq!(next_version(was), next);
        }
    }
}
