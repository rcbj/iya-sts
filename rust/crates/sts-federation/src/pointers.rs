// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH APPLICATIONS SIGN PEOPLE IN THROUGH WHICH PARTNER, as the two
//! registers say it (`federation.js`): an application's own entry names
//! partners (`appFederationRelationship`), or a relationship this service is
//! the identity provider of names the application and sends its people on to
//! another partner. A name in either is text that somebody wrote, so whether
//! it can be used is asked when it is used.

use serde_json::{json, Value as Json};
use sts_registers::js;

use crate::record::Record;
use crate::rules::{self, Facts};

/// `appFederationRelationship` of an application: every id it names. An
/// entry may hold one value or a list.
#[tracing::instrument(level = "debug", skip_all)]
pub fn named_by(application: &Json) -> Vec<String> {
    let all =
        js::strings(application["fields"].get("appFederationRelationship"));
    let mut all: Vec<String> =
        all.iter().map(|one| js::trim(one).to_string()).collect();
    all.retain(|one| !one.is_empty());
    all
}

/// `identityProviderFor(application)`: the relationship in use that names an
/// application, the first where there are several.
#[tracing::instrument(level = "debug", skip(all))]
pub fn identity_provider_for<'a>(
    all: &'a [Record],
    application: &str,
) -> Option<&'a Record> {
    let wanted = js::trim(application);
    if wanted.is_empty() {
        return None;
    }
    let mut found = all.iter().filter(|one| {
        one.is_asserting()
            && one.enabled()
            && one.trimmed("fedApplication") == wanted
    });
    let first = found.next();
    let more: Vec<&str> = found.map(Record::id).collect();
    if let (Some(first), false) = (first, more.is_empty()) {
        tracing::warn!(
            "federation: {} and {} are enabled identity-provider-side \
             relationships that name the application \"{wanted}\". The FIRST \
             is used and the rest are ignored, which is a configuration to \
             fix.",
            first.id(),
            more.join(", ")
        );
    }
    first
}

/// What makes an application one of a relationship's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Through {
    /// Its own entry.
    Entry,
    /// The relationship that sends its people on.
    Broker(String),
}

fn sends_on_to(record: &Record, id: &str) -> bool {
    record.trimmed("fedAuthnMechanism") == "federation"
        && record.trimmed("fedAuthnRelationship") == id
}

/// `applicationConfiguredFor(application, relationship)`. `entry` is the
/// application as its register has it.
#[tracing::instrument(level = "debug", skip(all, entry))]
pub fn configured_for(
    all: &[Record],
    entry: Option<&Json>,
    application: &str,
    relationship: &str,
) -> Option<Through> {
    let wanted = js::trim(relationship);
    if wanted.is_empty() || js::trim(application).is_empty() {
        return None;
    }
    if entry.is_some_and(|one| named_by(one).iter().any(|id| id == wanted)) {
        return Some(Through::Entry);
    }
    identity_provider_for(all, application)
        .filter(|broker| sends_on_to(broker, wanted))
        .map(|broker| Through::Broker(broker.id().to_string()))
}

/// `applicationsUsing(relationship)`: every application configured for it,
/// each once, whether or not anybody has signed in.
#[tracing::instrument(level = "debug", skip(all, applications))]
pub fn applications_using(
    all: &[Record],
    applications: &[Json],
    relationship: &str,
) -> Vec<(String, Through)> {
    let wanted = js::trim(relationship);
    let mut out: Vec<(String, Through)> = Vec::new();
    if wanted.is_empty() {
        return out;
    }
    let mut add = |name: &str, how: Through| {
        let name = js::trim(name);
        if !name.is_empty() && !out.iter().any(|(held, _)| held == name) {
            out.push((name.to_string(), how));
        }
    };
    for one in applications {
        if named_by(one).iter().any(|id| id == wanted) {
            add(&js::or_empty(one.get("identifier")), Through::Entry);
        }
    }
    for one in all.iter().filter(|r| r.is_asserting() && r.enabled()) {
        if sends_on_to(one, wanted) {
            let how = Through::Broker(one.id().to_string());
            add(one.text("fedApplication"), how);
        }
    }
    out
}

/// A partner somebody named, and why it cannot be used where it cannot.
#[derive(Debug, Clone)]
pub struct Named {
    pub id: String,
    pub found: Result<Record, String>,
}

impl Named {
    /// The row as a sign-in's screen has it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn row(&self) -> Json {
        match &self.found {
            Ok(record) => json!({ "id": self.id, "problem": "",
                                  "option": rules::option(record) }),
            Err(why) => json!({ "id": self.id, "problem": why,
                                "option": Json::Null }),
        }
    }
}

/// `usableServiceProviders(ids, subject)`: each partner named, once, in the
/// order they are named. One that cannot be used is kept with the reason: a
/// list that silently loses one looks like a shorter list.
#[tracing::instrument(level = "debug", skip(facts, get))]
pub fn usable_partners(
    facts: &dyn Facts,
    ids: &[String],
    subject: &str,
    get: &dyn Fn(&str) -> Option<Record>,
) -> Vec<Named> {
    let mut out: Vec<Named> = Vec::new();
    for id in ids.iter().map(|one| js::trim(one)) {
        if id.is_empty() || out.iter().any(|one| one.id == id) {
            continue;
        }
        let found = get(id);
        out.push(Named {
            id: id.to_string(),
            found: rules::usable_partner(facts, id, found.as_ref(), subject),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(more: Json) -> Record {
        Record::from_json(&more)
    }

    fn broker(id: &str, app: &str, on: &str, enabled: &str) -> Record {
        record(json!({
            "fedId": id, "fedRole": "identity-provider",
            "fedEnabled": enabled, "fedApplication": app,
            "fedAuthnMechanism": "federation", "fedAuthnRelationship": on,
        }))
    }

    #[test]
    fn an_application_is_a_partners_by_its_entry_or_by_a_broker() {
        let all = [
            broker("off", "b", "p", "FALSE"),
            broker("one", " b ", "p", "TRUE"),
            broker("two", "b", "q", "TRUE"),
            broker("own", "a", "p", "TRUE"),
        ];
        let entry = |id: &str, names: Json| {
            json!({ "identifier": id,
                    "fields": { "appFederationRelationship": names } })
        };
        let apps = [
            entry("a", json!([" p ", "q"])),
            entry("c", json!("p")),
            entry("d", json!([])),
        ];
        let of = |app: &str, id: &str| {
            let held = apps.iter().find(|one| one["identifier"] == app);
            configured_for(&all, held, app, id)
        };
        assert_eq!(of("a", "p"), Some(Through::Entry));
        assert_eq!(of("c", "p"), Some(Through::Entry));
        assert_eq!(of("b", "p"), Some(Through::Broker("one".into())));
        // The first is the one that is used.
        assert_eq!(of("b", "q"), None);
        for (app, id) in [("d", "p"), ("", "p"), ("a", ""), ("x", "p")] {
            assert_eq!(of(app, id), None, "{app} {id}");
        }
        let using = applications_using(&all, &apps, "p");
        let names: Vec<&str> = using.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["a", "c", "b"]);
        assert_eq!(using[0].1, Through::Entry);
        assert!(applications_using(&all, &apps, "").is_empty());
    }
}
