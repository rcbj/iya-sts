// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY SIGN AN ASSERTION IN THIS REALM (`issuerEntry()` of the two
//! grants, `common/person_assertions.js`): an application that declares the
//! issuer, a person who holds a signing key pair, or an application whose
//! client_id or identifier it is — in that order, so a person cannot take
//! an issuer an operator gave an application.
//!
//! A person's key pair counts while it is valid: not expired, not marked
//! withdrawn on the entry, and not on its issuer's revocation list. No
//! private key is read here.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_authn::ports::People;
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_directory::{Directory, Field, LiveIndex};
use sts_oauth::assertion_grant::{AssertionIssuers, Party, Person, Profile};
use sts_oauth::client_auth::AuthRefusal;
use sts_registers::applications::ApplicationRegistry;
use sts_store::model::StoredEntry;

use crate::trust::Trust;

pub struct RealmIssuers {
    pub applications: Arc<ApplicationRegistry>,
    pub index: Arc<LiveIndex>,
    pub registry: Arc<RealmRegistry>,
    pub people: Arc<dyn People>,
    pub trust: Arc<Trust>,
    pub mode: Arc<Mode>,
}

/// Where a profile's facts are held.
struct Held {
    /// On an application.
    declares: &'static str,
    /// On a person, as the directory folds them.
    issuer: &'static str,
    keys: &'static str,
    /// The index's prefix for the profile.
    prefix: &'static str,
}

fn held(profile: Profile) -> Held {
    match profile {
        Profile::Jwt => Held {
            declares: "oauthAssertionIssuer",
            issuer: "stsassertionissuer",
            keys: "stsassertionkeypair",
            prefix: "jwt:",
        },
        Profile::Saml => Held {
            declares: "oauthSamlAssertionIssuer",
            issuer: "stssamlassertionissuer",
            keys: "stssamlassertionkeypair",
            prefix: "saml:",
        },
    }
}

fn values(entry: &StoredEntry, name: &str) -> Vec<String> {
    entry.attributes.get(name).cloned().unwrap_or_default()
}

impl RealmIssuers {
    /// The people of this realm filed under a value, by DN.
    fn people_under(&self, field: Field, value: &str) -> Vec<StoredEntry> {
        let current = realm::current();
        let users = format!(",ou=users,{}", self.registry.base_dn_of(&current))
            .to_lowercase();
        let mut found = self.index.holding(&current.id, field, value);
        found.retain(|(key, _)| key.ends_with(&users));
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found.into_iter().map(|(_, entry)| entry).collect()
    }

    /// `keysOf()`, the valid ones, newest first.
    fn valid_keys(&self, entry: &StoredEntry, attribute: &str) -> Vec<Json> {
        let now = chrono::Utc::now();
        let mut keys: Vec<Json> = values(entry, attribute)
            .iter()
            .filter_map(|text| {
                serde_json::from_str::<Json>(text)
                    .inspect_err(|e| {
                        tracing::warn!(
                            "person_assertions: a key pair record on {} is \
                             not JSON and is ignored: {e}",
                            entry.dn
                        );
                    })
                    .ok()
            })
            .filter(|one| !text(one, "id").is_empty())
            .filter(|one| self.is_valid(one, now))
            .collect();
        keys.sort_by_key(|one| std::cmp::Reverse(text(one, "createdAt")));
        keys
    }

    /// `stateOf(record).state === 'valid'`. An expiry that cannot be read
    /// is one that has passed.
    fn is_valid(&self, one: &Json, now: chrono::DateTime<chrono::Utc>) -> bool {
        if !text(one, "withdrawnAt").is_empty()
            || one["withdrawnAt"].is_number()
        {
            return false;
        }
        let until = &one["notAfter"];
        let lives = match until {
            Json::Null => true,
            Json::String(at) if at.is_empty() => true,
            Json::String(at) => chrono::DateTime::parse_from_rfc3339(at)
                .is_ok_and(|until| until > now),
            Json::Number(at) => at
                .as_f64()
                .is_some_and(|until| until > now.timestamp_millis() as f64),
            _ => false,
        };
        let (ca, serial) = (text(one, "caId"), text(one, "serialHex"));
        lives
            && (ca.is_empty()
                || serial.is_empty()
                || self.trust.withdrawn_here(&ca, &serial).is_none())
    }

    fn person_of(&self, profile: Profile, entry: &StoredEntry) -> Person {
        let at = held(profile);
        let username = Directory::person_name_of(entry);
        let mut issuers = values(entry, at.issuer);
        if issuers.is_empty() {
            issuers.push(username.clone());
        }
        let keys = self.valid_keys(entry, at.keys);
        let mut person = Person {
            username,
            issuers,
            ..Person::default()
        };
        match profile {
            Profile::Jwt => {
                let jwks: Vec<&Json> = keys
                    .iter()
                    .map(|one| &one["jwk"])
                    .filter(|jwk| jwk.is_object())
                    .collect();
                person.jwks = if jwks.is_empty() {
                    Json::Null
                } else {
                    json!({ "keys": jwks })
                };
            }
            Profile::Saml => {
                person.certificates = keys
                    .iter()
                    .map(|one| {
                        (text(one, "certificatePem"), text(one, "chainPem"))
                    })
                    .collect();
            }
        }
        person
    }

    /// `personAssertions.issuerFor()`: whoever declares the issuer, else
    /// whose username it is and who declares none. Somebody with no valid
    /// key pair is no issuer.
    fn person_issuing(&self, profile: Profile, issuer: &str) -> Option<Party> {
        let at = held(profile);
        let holds = |person: &Person| {
            person.jwks.is_object() || !person.certificates.is_empty()
        };
        let named = format!("{}{issuer}", at.prefix);
        let declared = self
            .people_under(Field::AssertionIssuer, &named)
            .iter()
            .map(|entry| self.person_of(profile, entry))
            .find(holds);
        if let Some(person) = declared {
            return Some(Party::Person {
                person,
                declared: true,
            });
        }
        self.people_under(Field::Name, &issuer.trim().to_lowercase())
            .iter()
            .filter(|entry| values(entry, at.issuer).is_empty())
            .map(|entry| self.person_of(profile, entry))
            .find(|person| person.username == issuer && holds(person))
            .map(|person| Party::Person {
                person,
                declared: false,
            })
    }
}

fn text(one: &Json, name: &str) -> String {
    one[name].as_str().unwrap_or_default().to_string()
}

fn application(row: &Json, declared: bool) -> Party {
    Party::Application {
        identifier: text(row, "identifier"),
        fields: row["fields"].clone(),
        declared,
    }
}

impl AssertionIssuers for RealmIssuers {
    fn issuer(
        &self,
        profile: Profile,
        issuer: &str,
    ) -> Result<Option<Party>, AuthRefusal> {
        if issuer.is_empty() {
            return Ok(None);
        }
        let declares = held(profile).declares;
        if let Some(row) = self.applications.declaring(declares, issuer) {
            return Ok(Some(application(&row, true)));
        }
        if let Some(person) = self.person_issuing(profile, issuer) {
            return Ok(Some(person));
        }
        Ok(self
            .applications
            .for_client_id(issuer)
            .or_else(|| self.applications.get(issuer))
            .map(|row| application(&row, false)))
    }

    fn person(
        &self,
        profile: Profile,
        username: &str,
    ) -> Result<Person, AuthRefusal> {
        Ok(self
            .people_under(Field::Name, &username.trim().to_lowercase())
            .iter()
            .map(|entry| self.person_of(profile, entry))
            .find(|person| person.username == username)
            .unwrap_or_else(|| Person {
                username: username.to_string(),
                issuers: vec![username.to_string()],
                ..Person::default()
            }))
    }

    /// In product only a REGISTERED one: an entry development's sighting
    /// filed is not an application registered in this realm.
    fn relying_party(&self, audience: &str) -> String {
        let applications = &self.applications;
        applications
            .for_audience(audience)
            .or_else(|| applications.for_client_id(audience))
            .or_else(|| applications.for_applies_to(audience))
            .or_else(|| applications.get(audience))
            .filter(|row| {
                self.mode.issues_to_unregistered_applications()
                    || !text(row, "registeredBy").is_empty()
            })
            .map(|row| text(&row, "identifier"))
            .unwrap_or_default()
    }

    fn consumer_services(&self, client_id: &str) -> Vec<String> {
        let row = self
            .applications
            .for_client_id(client_id)
            .or_else(|| self.applications.get(client_id));
        let held = row
            .map(|row| row["fields"]["samlAssertionConsumerService"].clone());
        match held {
            Some(Json::String(one)) if !one.is_empty() => vec![one],
            Some(Json::Array(all)) => all
                .iter()
                .filter_map(Json::as_str)
                .filter(|one| !one.is_empty())
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        }
    }

    fn is_self(&self, person: &Person, subject: &str) -> bool {
        if subject == person.username
            || person.issuers.iter().any(|one| one == subject)
        {
            return true;
        }
        // Their own subject, or an alias an earlier one left.
        subject.to_lowercase().starts_with("urn:uuid:")
            && self.people.name_for_subject(subject) == person.username
    }
}
