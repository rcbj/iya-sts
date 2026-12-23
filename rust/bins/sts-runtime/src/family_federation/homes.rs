// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT THE SIGN-IN ASKS OF THE REGISTER: whether a partner signs this
//! application's people in, which one a domain is of, and which ones the
//! screen may offer (`federationFor()`, `mechanismFor()` and
//! `homeRealmFor()` of `authn/authn.ts`, over `federation.js`).
//!
//! Each question is asked when somebody signs in, and never when an entry is
//! written: a relationship named on one can be disabled or deleted
//! afterwards, through any door.

use serde_json::{json, Value as Json};
use sts_authn::home_realms::{Broker, HomeRealms};
use sts_federation::pointers::{self, Named};
use sts_federation::record::{bool_of, Record};
use sts_federation::rules;
use sts_registers::js;
use sts_registers::js::locale_compare;

use super::ports::{record_of, relationships, Rules};
use super::Federation;

// The record's `federation` member. A relationship is named by its id: what
// it holds is read where it is used.
fn home_of(ids: &[String], all: &[Named], auto: bool) -> Json {
    let rows: Vec<Json> = all.iter().map(Named::row).collect();
    let usable: Vec<&Json> =
        rows.iter().filter(|row| !row["option"].is_null()).collect();
    let problems: Vec<&str> = all
        .iter()
        .filter_map(|one| one.found.as_ref().err().map(String::as_str))
        .collect();
    // Exactly one, or neither: a choice is the person's to make.
    let only = match usable.as_slice() {
        [one] => Some(js::or_empty(one.get("id"))),
        _ => None,
    };
    let id = only.clone().or_else(|| match ids {
        [one] => Some(one.clone()),
        _ => None,
    });
    json!({
        "ids": ids,
        "options": rows,
        "usable": usable,
        "id": id.unwrap_or_default(),
        "relationship": only.map(|id| json!({ "fedId": id })),
        "auto": auto,
        "problem": problems.first().copied().unwrap_or(""),
        "problems": problems,
    })
}

impl Federation {
    // `list()`: by id.
    fn listed(&self) -> Vec<Record> {
        let all = relationships(&self.shared);
        let mut all: Vec<Record> = all.iter().map(record_of).collect();
        all.sort_by(|a, b| locale_compare(a.id(), b.id()));
        all
    }

    fn named(&self, all: &[Record], ids: &[String], who: &str) -> Vec<Named> {
        let facts = Rules(&self.shared.deps);
        let get = |id: &str| all.iter().find(|one| one.id() == id).cloned();
        pointers::usable_partners(&facts, ids, who, &get)
    }
}

impl HomeRealms for Federation {
    #[tracing::instrument(level = "debug", skip(self))]
    fn broker_for(&self, application: &str) -> Option<Broker> {
        self.shared.door.refresh();
        let all = self.listed();
        let facts = Rules(&self.shared.deps);
        let get = |id: &str| all.iter().find(|one| one.id() == id).cloned();
        let found = pointers::identity_provider_for(&all, application)?;
        let broker = rules::authentication_for(&facts, found, &get)?;
        let onward = broker.relationship.map(|one| {
            let id = broker.onward.clone();
            home_of(
                std::slice::from_ref(&id),
                &[Named {
                    id: id.clone(),
                    found: Ok(one),
                }],
                true,
            )
        });
        Some(Broker {
            via: broker.via,
            mechanism: broker.mechanism,
            onward,
            problem: broker.problem,
        })
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn partners_of(&self, application: &str) -> Option<Json> {
        self.shared.door.refresh();
        let entry = self.shared.registers.apps.get(js::trim(application))?;
        let ids = pointers::named_by(&entry);
        if ids.is_empty() {
            return None;
        }
        let auto = entry["fields"].get("appFederationAutoRedirect");
        let auto = js::strings(auto).first().cloned().unwrap_or_default();
        let all = self.named(&self.listed(), &ids, "This application");
        Some(home_of(&ids, &all, bool_of(&auto, true)))
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn home_realm(&self, domain: &str) -> Option<String> {
        let wanted = js::trim(domain).to_lowercase();
        if wanted.is_empty() {
            return None;
        }
        self.shared.door.refresh();
        let all = self.listed();
        let is = |one: &&Record| {
            let mut domains = one.list("fedHomeRealmDomain").iter();
            domains.any(|held| held.to_lowercase() == wanted)
        };
        let ids: Vec<String> = all
            .iter()
            .filter(is)
            .map(|one| one.id().to_string())
            .collect();
        let mut usable = self.named(&all, &ids, "A domain_hint");
        usable.retain(|one| one.found.is_ok());
        // Two of them is no answer: this service does not pick one.
        match usable.as_slice() {
            [one] => Some(one.id.clone()),
            _ => None,
        }
    }

    #[tracing::instrument(level = "debug", skip(self))]
    fn offered(&self) -> Vec<Json> {
        self.shared.door.refresh();
        let facts = Rules(&self.shared.deps);
        let all = self.listed();
        let mut all: Vec<&Record> = all.iter().collect();
        all.retain(|one| {
            one.is_relying() && one.signs_in() && rules::usable(&facts, one)
        });
        all.into_iter().map(rules::option).collect()
    }
}
