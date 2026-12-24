// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `vc_issued.ts`: the credentials a realm issued for a person on an
//! access token it verified, which are the only ones a wallet may sign in
//! with. A row holds a digest of the credential and never the credential.
//!
//! A row is keyed by what a wallet presents: `jws:` and the digest of the
//! issuer-signed part, or, for an `ldp_vc`, `ldp:` with the holder's key
//! and the person, since a derived proof shares no bytes with what was
//! issued. Node keeps two more stores that index the rows by person and by
//! `notification_id`; here they are looked for among the rows, so that two
//! issuances for one person write no row in common.

use serde::{Deserialize, Serialize};
use sts_crypto::jws_alg::Hash;

use crate::configs::Format;
use crate::offers::key_of;
use crate::status::name_of;
use crate::status_codec::status;
use crate::vp_answer::Disowned;
use crate::{js, VcResult};

/// How many credentials one holder's row remembers (`MAX_PER_ROW`).
const MAX_PER_ROW: usize = 64;

/// One credential a row stands for (`Issued`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IssuedCredential {
    pub artifact_key: String,
    /// Its status-list index, or empty.
    pub status_key: String,
    pub issued_at: i64,
    pub valid_from: String,
    pub valid_until: String,
    pub expires_at: i64,
    pub key_storage: Vec<String>,
    pub user_authentication: Vec<String>,
    pub notification_id: String,
    pub wallet_event: String,
    pub wallet_event_at: i64,
    pub removed_at: i64,
    pub removed_via: String,
    pub holder_did: String,
    pub holder_alg: String,
    pub channel: String,
}

/// A row of the register.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IssuedRow {
    pub key: String,
    /// `jws` or `holder`.
    pub kind: String,
    pub subject: String,
    /// The thumbprint of the holder's key.
    pub jkt: String,
    pub format: String,
    pub config_id: String,
    pub credentials: Vec<IssuedCredential>,
    /// 0 for one that does not end.
    pub expires_at: i64,
    pub issued_at: i64,
    pub disowned_at: i64,
    pub disowned_via: String,
}

/// `vc_issued.credentials`: this realm's rows.
pub trait IssuedStore: Send + Sync {
    fn get(&self, key: &str) -> Option<IssuedRow>;
    fn put(&self, row: IssuedRow);
    fn remove(&self, key: &str);
    fn all(&self) -> Vec<IssuedRow>;
    /// Makes room for one more under
    /// `oid4vp.signInRegisterMaxEntries`: the oldest row goes, which fails
    /// closed.
    fn make_room(&self);
}

/// What else decides whether a credential still stands.
pub trait Withdrawn: Send + Sync {
    /// `artifactRevokedByKey()`: when, as text, and by what.
    fn artifact(&self, artifact_key: &str) -> Option<(String, String)>;
    /// `statusOf()`.
    fn status_of(&self, status_key: &str) -> u64;
    /// `changeOf()`: the last change of a status: what to, when, by what.
    fn status_change(&self, status_key: &str) -> Option<(u64, i64, String)>;
    /// `setStatus(key, INVALID, via)`.
    fn invalidate(&self, status_key: &str, via: &str);
}

/// A credential to remember.
pub struct NewIssued<'a> {
    pub credential: &'a str,
    pub format: Format,
    pub config_id: &'a str,
    /// The person it may sign in; with none, nothing is remembered.
    pub subject: &'a str,
    pub jkt: &'a str,
    pub about: IssuedCredential,
}

/// `VcIssued`, over the ambient realm's rows.
pub struct Issued<'a> {
    pub store: &'a dyn IssuedStore,
    pub withdrawn: &'a dyn Withdrawn,
    pub now_ms: i64,
}

fn instant(ms: i64) -> String {
    if ms > 0 {
        js::iso(ms)
    } else {
        String::new()
    }
}

fn or_unstated(via: &str) -> &str {
    if via.is_empty() {
        "unstated"
    } else {
        via
    }
}

fn holder_key(jkt: &str, subject: &str) -> String {
    let digest = Hash::Sha256.digest(subject.as_bytes());
    format!("ldp:{}:{}", jkt, sts_crypto::b64::encode(&digest))
}

impl Issued<'_> {
    /// `record()`: the key of the row, or `None` where nothing was kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn record(&self, new: NewIssued<'_>) -> VcResult<Option<String>> {
        if [new.subject, new.jkt, new.credential].contains(&"") {
            return Ok(None);
        }
        let holder = new.format == Format::LdpVc;
        let key = if holder {
            holder_key(new.jkt, new.subject)
        } else {
            let signed = new.credential.split('~').next().unwrap_or("");
            format!("jws:{}", key_of(signed)?)
        };
        let held = self.store.get(&key);
        if held.is_none() {
            self.store.make_room();
        }
        let before = held.filter(|_| holder);
        let mut row = before.unwrap_or_else(|| IssuedRow {
            issued_at: self.now_ms,
            ..IssuedRow::default()
        });
        row.credentials.push(IssuedCredential {
            issued_at: self.now_ms,
            ..new.about
        });
        let over = row.credentials.len().saturating_sub(MAX_PER_ROW);
        row.credentials.drain(..over);
        let ends = row.credentials.iter().map(|one| one.expires_at);
        let forever = ends.clone().any(|at| at == 0);
        self.store.put(IssuedRow {
            key: key.clone(),
            kind: if holder { "holder" } else { "jws" }.to_string(),
            subject: new.subject.to_string(),
            jkt: new.jkt.to_string(),
            format: new.format.as_str().to_string(),
            config_id: new.config_id.to_string(),
            expires_at: if forever { 0 } else { ends.max().unwrap_or(0) },
            ..row
        });
        Ok(Some(key))
    }

    fn lives(&self, row: &IssuedRow) -> bool {
        row.expires_at == 0 || row.expires_at > self.now_ms
    }

    /// `lookup()`, by the digest of the issuer-signed part.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn lookup(&self, credential_digest: &str) -> Option<IssuedRow> {
        let row = self.store.get(&format!("jws:{}", credential_digest));
        row.filter(|row| self.lives(row))
    }

    /// `lookupHolder()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn lookup_holder(&self, jkt: &str) -> Vec<IssuedRow> {
        let mut rows = self.store.all();
        rows.retain(|row| {
            row.kind == "holder" && row.jkt == jkt && self.lives(row)
        });
        rows
    }

    fn fact(
        &self,
        row: &IssuedRow,
        one: &IssuedCredential,
    ) -> Option<Disowned> {
        let because = |reason: String| {
            Some(Disowned {
                reason,
                reissue: true,
            })
        };
        let at = |text: String| match text.as_str() {
            "" => String::new(),
            text => format!(" at {}", text),
        };
        if row.disowned_at != 0 && one.issued_at <= row.disowned_at {
            return because(format!(
                "a global sign-out ({}) disowned the credentials issued to \
                 this wallet for this person before {}",
                or_unstated(&row.disowned_via),
                instant(row.disowned_at)
            ));
        }
        if one.removed_at != 0 {
            return because(format!(
                "its holder removed it ({}){}",
                or_unstated(&one.removed_via),
                at(instant(one.removed_at))
            ));
        }
        if !one.artifact_key.is_empty() {
            if let Some((when, via)) =
                self.withdrawn.artifact(&one.artifact_key)
            {
                return because(format!(
                    "it was revoked in this service's issued register \
                     ({}){}",
                    or_unstated(&via),
                    at(when)
                ));
            }
        }
        if one.status_key.is_empty() {
            return None;
        }
        let value = self.withdrawn.status_of(&one.status_key);
        if value == status::VALID {
            return None;
        }
        let change = self.withdrawn.status_change(&one.status_key);
        let change = change.filter(|(to, _, _)| *to == value);
        let mut reason = format!("its status list entry says {}", named(value));
        if let Some((_, when, via)) = change {
            reason.push_str(&format!(" ({})", or_unstated(&via)));
            let when = instant(when);
            if !when.is_empty() {
                reason.push_str(&format!(" since {}", when));
            }
        }
        Some(Disowned {
            reason,
            reissue: value != status::SUSPENDED,
        })
    }

    /// `disownedFact()`: why none of these may be accepted, if one may not.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn disowned(
        &self,
        row: &IssuedRow,
        candidates: &[IssuedCredential],
    ) -> Option<Disowned> {
        candidates.iter().find_map(|one| self.fact(row, one))
    }

    /// `rowsForSubject()`: the rows that may still sign a person in.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn rows_for(&self, subject: &str) -> Vec<IssuedRow> {
        let mut rows = self.standing();
        rows.retain(|row| row.subject == subject);
        rows
    }

    /// `rowsForSubject(null)`: everybody's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn standing(&self) -> Vec<IssuedRow> {
        let mut rows = self.store.all();
        rows.retain(|row| {
            let newest = row.credentials.last();
            self.lives(row)
                && newest.is_none_or(|one| self.fact(row, one).is_none())
        });
        rows
    }

    /// `disown()`: a sign-out everywhere ends what a row can do. Answers
    /// whether there was one.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn disown(&self, key: &str, via: &str) -> bool {
        let Some(mut row) = self.store.get(key) else {
            return false;
        };
        row.disowned_at = self.now_ms;
        row.disowned_via = or_unstated(via).to_string();
        let ended: Vec<String> = row
            .credentials
            .iter()
            .filter(|one| one.issued_at <= self.now_ms)
            .map(|one| one.status_key.clone())
            .filter(|key| !key.is_empty())
            .collect();
        self.store.put(row);
        for key in ended {
            self.withdrawn.invalidate(&key, or_unstated(via));
        }
        true
    }

    /// `noteWalletEvent()`: what a wallet said became of the credentials
    /// one response delivered. It disowns nothing.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn note_wallet_event(&self, notification_id: &str, event: &str) {
        if notification_id.is_empty() {
            return;
        }
        for mut row in self.store.all() {
            let mut named = false;
            for one in &mut row.credentials {
                if one.notification_id == notification_id {
                    one.wallet_event = event.to_string();
                    one.wallet_event_at = self.now_ms;
                    named = true;
                }
            }
            if named {
                self.store.put(row);
            }
        }
    }
}

fn named(value: u64) -> String {
    match value {
        status::INVALID | status::SUSPENDED => name_of(value),
        other => format!("status {}", other),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Shelf(Mutex<BTreeMap<String, IssuedRow>>);

    impl IssuedStore for Shelf {
        fn get(&self, key: &str) -> Option<IssuedRow> {
            self.0.lock().unwrap().get(key).cloned()
        }
        fn put(&self, row: IssuedRow) {
            self.0.lock().unwrap().insert(row.key.clone(), row);
        }
        fn remove(&self, key: &str) {
            self.0.lock().unwrap().remove(key);
        }
        fn all(&self) -> Vec<IssuedRow> {
            self.0.lock().unwrap().values().cloned().collect()
        }
        fn make_room(&self) {}
    }

    #[derive(Default)]
    struct Statuses(Mutex<BTreeMap<String, u64>>);

    impl Withdrawn for Statuses {
        fn artifact(&self, key: &str) -> Option<(String, String)> {
            (key == "gone").then(|| (String::new(), "console".to_string()))
        }
        fn status_of(&self, key: &str) -> u64 {
            self.0.lock().unwrap().get(key).copied().unwrap_or(0)
        }
        fn status_change(&self, _: &str) -> Option<(u64, i64, String)> {
            Some((1, 1_800_000_000_000, "logout".to_string()))
        }
        fn invalidate(&self, key: &str, _: &str) {
            self.0.lock().unwrap().insert(key.to_string(), 1);
        }
    }

    fn new<'a>(format: Format, credential: &'a str) -> NewIssued<'a> {
        NewIssued {
            credential,
            format,
            config_id: "one",
            subject: "urn:uuid:1",
            jkt: "thumb",
            about: IssuedCredential {
                status_key: "7".to_string(),
                expires_at: 1_900_000_000_000,
                notification_id: "n".to_string(),
                ..IssuedCredential::default()
            },
        }
    }

    #[test]
    fn a_row_answers_until_it_is_disowned() {
        let (store, withdrawn) = (Shelf::default(), Statuses::default());
        let register = Issued {
            store: &store,
            withdrawn: &withdrawn,
            now_ms: 1_800_000_000_000,
        };
        let key = register.record(new(Format::SdJwtVc, "a.b.c~d~")).unwrap();
        let digest = key_of("a.b.c").unwrap();
        let row = register.lookup(&digest).unwrap();
        assert_eq!(Some(&row.key), key.as_ref());
        assert!(!serde_json::to_string(&row).unwrap().contains("a.b.c"));
        assert_eq!(register.rows_for("urn:uuid:1").len(), 1);
        assert!(register.rows_for("urn:uuid:2").is_empty());
        register.note_wallet_event("n", "credential_accepted");
        let row = register.lookup(&digest).unwrap();
        assert_eq!(row.credentials[0].wallet_event, "credential_accepted");
        assert_eq!(register.disowned(&row, &row.credentials), None);

        withdrawn.invalidate("7", "");
        let why = register.disowned(&row, &row.credentials).unwrap();
        assert_eq!(
            why.reason,
            "its status list entry says INVALID (logout) since \
             2027-01-15T08:00:00.000Z"
        );
        assert!(register.disown(&row.key, "logout"));
        assert!(!register.disown("jws:other", "logout"));
        let row = register.lookup(&digest).unwrap();
        let why = register.disowned(&row, &row.credentials).unwrap();
        assert!(why.reason.starts_with("a global sign-out (logout)"));
        assert!(register.rows_for("urn:uuid:1").is_empty());
    }

    #[test]
    fn an_ldp_credential_is_found_by_its_holders_key() {
        let (store, withdrawn) = (Shelf::default(), Statuses::default());
        let register = Issued {
            store: &store,
            withdrawn: &withdrawn,
            now_ms: 5,
        };
        for _ in 0..70 {
            register.record(new(Format::LdpVc, "{}")).unwrap();
        }
        let rows = register.lookup_holder("thumb");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].credentials.len(), MAX_PER_ROW);
        let nobody = NewIssued {
            subject: "",
            ..new(Format::LdpVc, "{}")
        };
        assert_eq!(register.record(nobody).unwrap(), None);
    }
}
