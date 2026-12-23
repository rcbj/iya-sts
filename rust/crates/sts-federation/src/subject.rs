// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO A PARTNER'S SUBJECT IS HERE (`subjectDecision()` in
//! `federation/federation_sp.ts`, #109). A partner's name for somebody is
//! never this directory's: the link decides first, then the relationship's
//! policy, then the rules that hold whatever was decided — an administrator,
//! a group, a domain, a pattern — and last how many people it may create.
//!
//! What it reads comes through [`People`], and it writes nothing: the
//! decision is acted on in the unit it was made in, where the entry and the
//! link are checked again as they are written.

use sts_core::errors::{codes, ErrorCode};
use sts_registers::applications::record::iso_string;
use sts_registers::js;

use crate::links::{self, Asserted};
use crate::map::Incoming;
use crate::pattern;
use crate::record::Record;
use crate::rules::{self, Facts, SubjectPolicy};

/// A person, as the decision reads one (`federationPerson()`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Person {
    pub username: String,
    pub dn: String,
    pub mail: Vec<String>,
    /// The groups they are in: the name and the DN.
    pub groups: Vec<(String, String)>,
}

/// A partner's block on a person (`federation_blocks.ts`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Block {
    pub username: String,
    pub event: String,
    pub at_ms: i64,
}

/// What the decision reads of the realm.
pub trait People {
    /// `federatedPerson(name)`.
    fn person(&self, name: &str) -> Option<Person>;
    /// `peopleLinkedBy(value)`: their names.
    fn linked_by(&self, link: &str) -> Vec<String>;
    /// `plannedPersonDn(name)`.
    fn planned_dn(&self, name: &str) -> String;
    /// `provisionedCount(fedId)`.
    fn provisioned(&self, id: &str) -> usize;
    /// `FederationBlocks.blockOf(fedId, username)`.
    fn block(&self, id: &str, username: &str) -> Option<Block>;
    /// `administratorRole(username)`: what makes them one; '' for nobody.
    fn administrator_role(&self, username: &str) -> String;
}

/// How the person was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// By the link.
    Linked,
    /// By the name, where the policy lets names match.
    Matched,
    /// By the name, and they have to sign in here before the link is made.
    Confirm,
    /// They signed in here, and the link is made with this sign-in.
    Confirmed,
    /// Not here yet.
    Created,
}

impl How {
    /// As it is recorded. A hot path; no span.
    pub fn id(self) -> &'static str {
        match self {
            How::Linked => "linked",
            How::Matched => "matched",
            How::Confirm => "confirm",
            How::Confirmed => "confirmed",
            How::Created => "created",
        }
    }
}

/// Who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub policy: SubjectPolicy,
    pub how: How,
    pub username: String,
    /// The link to write; '' where there can be none.
    pub link: String,
    pub subject: String,
    pub issuer: String,
    /// An entry is to be created for them.
    pub create: bool,
}

/// Nobody: which rule refused, and what the page says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub rule: &'static str,
    pub what: &'static str,
    pub why: String,
}

fn refused<T>(
    code: ErrorCode,
    rule: &'static str,
    what: &'static str,
    why: impl Into<String>,
) -> Result<T, Refusal> {
    Err(Refusal {
        code,
        rule,
        what,
        why: why.into(),
    })
}

/// `autocreateOn(record)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn creates_people(facts: &dyn Facts, record: &Record) -> bool {
    record.on(
        "fedAutocreateUsers",
        facts.mode("defaultsFederatedAutocreate"),
    )
}

/// `subjectDecision(record, result, mapped)`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn decide(
    facts: &dyn Facts,
    people: &dyn People,
    record: &Record,
    asserted: &Asserted,
    incoming: &Incoming,
) -> Result<Decision, Refusal> {
    let policy = SubjectPolicy::of(record);
    if policy == SubjectPolicy::AnyExisting
        && !facts.mode("matchesFederatedNames")
    {
        return refused(
            codes::STS_FED_0094,
            "policy",
            "This relationship matches names, which product mode refuses",
            "Its fedSubjectPolicy is any-existing: it would sign in \
             whichever local person has the name the partner sent. Product \
             mode refuses that — OpenID Connect Core section 5.7 makes the \
             issuer and the subject, not a name, the identifier a relying \
             party may rely on. Set the relationship to \
             link-at-first-sign-in, pre-linked or jit-namespaced.",
        );
    }
    let stable = links::stable_subject(record, asserted);
    let creates = creates_people(facts, record);
    let holders = if stable.link.is_empty() {
        Vec::new()
    } else {
        people.linked_by(&stable.link)
    };
    let (target, how, create) = match holders.as_slice() {
        [one] => (one.clone(), How::Linked, false),
        [] => unlinked(people, record, policy, &stable, incoming, creates)?,
        several => {
            return refused(
                codes::STS_FED_0097,
                "link",
                "The partner's subject is linked to more than one person",
                format!(
                    "The link {} is carried by {}. A link names one person; \
                     remove it from all but one of them (the console's \
                     person page, POST /admin-api/users/federation-unlink or \
                     SCIM).",
                    stable.link,
                    several.join(", ")
                ),
            )
        }
    };
    let person = people.person(&target);
    let username = match &person {
        Some(found) => found.username.clone(),
        None => target,
    };
    if let Some(stopped) = people.block(record.id(), &username) {
        return refused(
            codes::STS_FED_0156,
            "blocked",
            "The partner has stopped vouching for this person",
            format!(
                "A verified {} event from this partner's Shared Signals (at \
                 {}) blocks its sign-ins of {}. Its account-enabled lifts \
                 that, and so can an administrator on the relationship's \
                 page. Signing in here another way is unaffected.",
                if stopped.event.is_empty() {
                    "account-disabled"
                } else {
                    &stopped.event
                },
                iso_string(stopped.at_ms),
                stopped.username
            ),
        );
    }
    rules_hold(people, record, incoming, &username, person.as_ref())?;
    let create = person.is_none() && create;
    if create {
        let cap = rules::provision_cap(facts, record);
        if cap > 0.0 && people.provisioned(record.id()) as f64 >= cap {
            return refused(
                codes::STS_FED_0090,
                "cap",
                "This person has not been provisioned",
                format!(
                    "This relationship may create {cap} people \
                     (fedProvisionCap), and it already has that many. A \
                     person already linked still signs in. Raise the cap, or \
                     create and link this person here."
                ),
            );
        }
    }
    Ok(Decision {
        policy,
        how,
        username,
        link: stable.link,
        subject: stable.subject,
        issuer: stable.issuer,
        create,
    })
}

/// Nobody carries the link: what the policy makes of that.
fn unlinked(
    people: &dyn People,
    record: &Record,
    policy: SubjectPolicy,
    stable: &links::Stable,
    incoming: &Incoming,
    creates: bool,
) -> Result<(String, How, bool), Refusal> {
    if stable.link.is_empty() && policy != SubjectPolicy::AnyExisting {
        return refused(
            codes::STS_FED_0096,
            "subject",
            "The partner sent no identifier this service can link",
            format!("The assertion verified, but {}.", stable.why),
        );
    }
    if policy == SubjectPolicy::PreLinked {
        return refused(
            codes::STS_FED_0091,
            "pre-linked",
            "This person is not linked to the partner",
            format!(
                "This relationship signs in only people linked to the \
                 partner beforehand (fedSubjectPolicy pre-linked), and \
                 nobody here carries a link for {} from {}. An administrator \
                 links them on their /admin/users page, through POST \
                 /admin-api/users/federation-link, or through SCIM.",
                stable.subject, stable.issuer
            ),
        );
    }
    let name = &incoming.who.username;
    let named = people.person(name);
    match (policy, named) {
        (SubjectPolicy::AnyExisting, Some(_)) => {
            return Ok((name.clone(), How::Matched, false))
        }
        (SubjectPolicy::AnyExisting, None) => {
            return Ok((name.clone(), How::Created, creates))
        }
        (SubjectPolicy::LinkAtFirstSignIn, Some(person)) => {
            return Ok((person.username, How::Confirm, false))
        }
        _ => {}
    }
    let namespaced = links::provisioned_name(record.id(), &stable.subject);
    if links::subject_local_name(&stable.subject).is_empty()
        || !links::name_fits_directory(&namespaced)
    {
        return refused(
            codes::STS_FED_0090,
            "namespace",
            "This person has not been provisioned",
            format!(
                "A new entry for this subject would be called {namespaced}, \
                 and that name cannot be a directory entry here: it is \
                 empty, or it carries a character RFC 4514 reserves in a DN. \
                 The person has to be created here first and linked to the \
                 partner's subject."
            ),
        );
    }
    if people.person(&namespaced).is_some() {
        return refused(
            codes::STS_FED_0098,
            "namespace",
            "The name for this person is already taken",
            format!(
                "A new entry for this subject would be called {namespaced}, \
                 and an entry of that name already exists without a link to \
                 it. Link that entry to the subject, or remove it."
            ),
        );
    }
    Ok((namespaced, How::Created, creates))
}

fn outside<T>(rule: &'static str, why: String) -> Result<T, Refusal> {
    refused(
        codes::STS_FED_0092,
        rule,
        "This person is outside what the partner may assert",
        why,
    )
}

/// `subjectRules(record, mapped, target, person)`.
fn rules_hold(
    people: &dyn People,
    record: &Record,
    incoming: &Incoming,
    target: &str,
    person: Option<&Person>,
) -> Result<(), Refusal> {
    if let Some(found) = person {
        let holds = if record.on("fedMayAssertAdministrators", false) {
            String::new()
        } else {
            people.administrator_role(&found.username)
        };
        if !holds.is_empty() {
            return refused(
                codes::STS_FED_0093,
                "administrator",
                "A partner may not sign in an administrator",
                format!(
                    "{} holds {holds}, and this relationship does not allow \
                     its partner to sign in a console administrator \
                     (fedMayAssertAdministrators is off, the default). That \
                     holds whatever else is true, a valid link included: a \
                     partner's signing key must not be a key to this \
                     console. Sign in here instead.",
                    found.username
                ),
            );
        }
    }
    let groups: Vec<&str> = record
        .list("fedSubjectGroup")
        .iter()
        .map(|one| js::trim(one))
        .filter(|one| !one.is_empty())
        .collect();
    let member = |found: &Person| {
        found.groups.iter().any(|(cn, dn)| {
            groups.iter().any(|wanted| {
                wanted.to_lowercase() == cn.to_lowercase()
                    || dn_key(wanted) == dn_key(dn)
            })
        })
    };
    if !groups.is_empty() && !person.is_some_and(member) {
        let (who, end) = match person {
            Some(found) => (format!("{} is in none of", found.username), "."),
            None => (
                "A new entry would be in none of".to_string(),
                ", so this relationship creates nobody.",
            ),
        };
        return outside(
            "group",
            format!(
                "{who} the groups this relationship requires \
                 (fedSubjectGroup: {}){end}",
                groups.join(", ")
            ),
        );
    }
    let domains: Vec<String> = record
        .list("fedSubjectDomain")
        .iter()
        .map(|one| js::trim(one).trim_start_matches('@').to_lowercase())
        .filter(|one| !one.is_empty())
        .collect();
    if !domains.is_empty() {
        let sent = incoming.sent_mail();
        let local = person
            .and_then(|found| found.mail.first())
            .cloned()
            .unwrap_or_default();
        let sent_ok = !sent.is_empty() && domains.contains(&domain_of(&sent));
        let local_ok = local.is_empty() || domains.contains(&domain_of(&local));
        if !sent_ok || !local_ok {
            let which = if sent_ok {
                format!("The local entry's address is {local}, and")
            } else if sent.is_empty() {
                "The partner sent no mail address, and".to_string()
            } else {
                format!("The partner sent the address {sent}, and")
            };
            return outside(
                "domain",
                format!(
                    "{which} this relationship admits only {} \
                     (fedSubjectDomain).",
                    domains.join(", ")
                ),
            );
        }
    }
    let wanted = record.text("fedSubjectPattern");
    if !wanted.is_empty() {
        let dn = match person {
            Some(found) => found.dn.clone(),
            None => people.planned_dn(target),
        };
        if !pattern::matches(wanted, &dn) {
            return outside(
                "pattern",
                format!(
                    "The entry {}is {}, which does not match this \
                     relationship's fedSubjectPattern as a whole.",
                    if person.is_some() {
                        ""
                    } else {
                        "this sign-in would create "
                    },
                    if dn.is_empty() { "(nowhere)" } else { &dn }
                ),
            );
        }
    }
    Ok(())
}

/// `dnKey(dn)`: in lower case, with no space around a comma or an equals
/// sign. A hot path; no span.
fn dn_key(dn: &str) -> String {
    let mut out = String::new();
    let lower = js::trim(dn).to_lowercase();
    let mut after = false;
    for c in lower.chars() {
        if matches!(c, ',' | '=') {
            out.truncate(out.trim_end_matches(js::is_space).len());
            after = true;
        } else if after && js::is_space(c) {
            continue;
        } else {
            after = false;
        }
        out.push(c);
    }
    out
}

/// `domainOf(address)`. A hot path; no span.
pub fn domain_of(address: &str) -> String {
    let at = address.rfind('@').map_or(0, |at| at + 1);
    js::trim(&address[at..]).to_lowercase()
}
