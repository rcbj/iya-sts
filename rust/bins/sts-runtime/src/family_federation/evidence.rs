// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHICH CLIENT CERTIFICATE A RELATIONSHIP HOLDS AND PRESENTS, WRITTEN DOWN
//! (`federation_client_certificate.ts`, #2615): each write of it by its one
//! writer, a write of it by anybody else, and a presentation that is not the
//! one this process made last. It is evidence for an operator who reads the
//! log, and decides nothing.
//!
//! Node also names the frames that asked; what is said here is who, by name.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::realm;
use sts_directory::EntryExt;
use sts_store::live_directory::EntryWrite;

/// The attribute, as an entry keeps it.
const HELD_AS: &str = "fedclientcertificate";
/// The most relationships whose last presentation is remembered.
const MOST: usize = 1024;

/// What this process has seen of them.
#[derive(Default)]
pub(super) struct Evidence {
    // realm: each by its realm and relationship.
    presented: Mutex<VecDeque<((String, String), String)>>,
    // realm: rows being written, while they are.
    writing: Mutex<Vec<String>>,
}

/// `clientCertificateEvidence()`: a row in words, without its key.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn of_row(row: &Json) -> String {
    if !row.is_object() {
        return "none".to_string();
    }
    let said = |value: &Json| match value {
        Json::String(text) if !text.is_empty() => text.clone(),
        Json::Number(number) => number.to_string(),
        _ => "?".to_string(),
    };
    let at = &row["issuedIn"];
    let from = if at["realm"].is_string() {
        format!(
            "issued in \"{}\" for {} by {} (pid {}) at {}",
            said(&at["realm"]),
            said(&at["relationship"]),
            said(&at["caller"]),
            said(&at["pid"]),
            said(&at["at"])
        )
    } else {
        "with no record of where it was issued".to_string()
    };
    format!(
        "serial {}, x5t#S256 {}, subject \"{}\", issuer \"{}\", notBefore \
         {}, {from}",
        said(&row["serialHex"]),
        said(&row["x5tS256"]),
        said(&row["subject"]),
        said(&row["issuer"]),
        said(&row["notBefore"])
    )
}

// A stored value in words: one that is no row is not repeated.
fn of_value(value: &str) -> String {
    if value.is_empty() {
        return "none".to_string();
    }
    match serde_json::from_str::<Json>(value) {
        Ok(row) if row.is_object() => of_row(&row),
        _ => format!("a value that is no row ({} bytes)", value.len()),
    }
}

/// While it lives, a write of this row is its one writer's.
pub(super) struct Writing<'a> {
    of: &'a Evidence,
    row: String,
}

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        let mut all = self
            .of
            .writing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = all.iter().position(|one| *one == self.row) {
            all.swap_remove(at);
        }
    }
}

impl Evidence {
    /// Says that the one writer is about to write this row.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn writing(&self, row: &str) -> Writing<'_> {
        let mut all =
            self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        all.push(row.to_string());
        Writing {
            of: self,
            row: row.to_string(),
        }
    }

    /// `noteFederationCertificateOverwrite()`: a write by anybody else of an
    /// entry that was there.
    // A hot path: every write of a directory. No span.
    pub(super) fn overwritten(&self, writes: &[EntryWrite]) {
        for write in writes {
            let Some((held, holds)) = self.by_another(write) else {
                continue;
            };
            tracing::warn!(
                "{}directory: {}'s fedClientCertificate was {} by a write \
                 that is not its one writer's. It held {}; it holds {}.",
                tag(codes::STS_LDAP_0305),
                write.key,
                if holds.is_empty() {
                    "removed"
                } else {
                    "replaced"
                },
                of_value(held),
                of_value(holds)
            );
        }
    }

    // What the entry held and holds, where somebody else changed it. A hot
    // path: every write of a directory asks.
    fn by_another<'a>(
        &self,
        write: &'a EntryWrite,
    ) -> Option<(&'a str, &'a str)> {
        let (before, after) =
            (write.before.as_deref()?, write.after.as_deref()?);
        let held = before.first(HELD_AS).unwrap_or("");
        let holds = after.first(HELD_AS).unwrap_or("");
        if held == holds {
            return None;
        }
        let all = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        (!all.iter().any(|one| one == holds)).then_some((held, holds))
    }

    /// `notePresented()`: said once for each change, or a request at a time
    /// would drown it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn presenting(&self, id: &str, row: &Json) {
        let here = realm::current_id();
        let serial = row["serialHex"].as_str().unwrap_or("").to_string();
        let Some(before) = self.noted(&here, id, &serial) else {
            return;
        };
        let before = match before.as_deref() {
            None => " (the first presentation this process has seen)".into(),
            Some("") => "; it presented serial none before".to_string(),
            Some(one) => format!("; it presented serial {one} before"),
        };
        let said = format!(
            "federation: {id} in \"{here}\" presents its TLS client \
             certificate {}{before}.",
            of_row(row)
        );
        let at = &row["issuedIn"];
        let foreign = at.is_object()
            && (at["realm"] != json!(here) || at["relationship"] != json!(id));
        if foreign {
            tracing::warn!(
                "{}{said} The row was issued for another realm or \
                 relationship, so it was copied.",
                tag(codes::STS_FED_0258)
            );
        } else {
            tracing::info!("{said}");
        }
    }

    // What was presented before, where this is another; `None` for the same.
    fn noted(
        &self,
        realm_id: &str,
        id: &str,
        serial: &str,
    ) -> Option<Option<String>> {
        let mut all = self
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let is = |of: &(String, String)| of.0 == realm_id && of.1 == id;
        let before = all
            .iter()
            .position(|(of, _)| is(of))
            .and_then(|at| all.remove(at))
            .map(|(_, serial)| serial);
        let same = before.as_deref() == Some(serial);
        let of = (realm_id.to_string(), id.to_string());
        all.push_back((of, serial.to_string()));
        if all.len() > MOST {
            all.pop_front();
        }
        (!same).then_some(before)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_presentation_is_said_once_until_it_changes() {
        let seen = Evidence::default();
        assert_eq!(seen.noted("a", "r", "01"), Some(None));
        assert_eq!(seen.noted("a", "r", "01"), None);
        // Another realm's relationship of the same name is another.
        assert_eq!(seen.noted("b", "r", "01"), Some(None));
        assert_eq!(seen.noted("a", "r", "02"), Some(Some("01".into())));
        for n in 0..MOST {
            seen.noted("c", &n.to_string(), "01");
        }
        assert_eq!(seen.presented.lock().unwrap().len(), MOST);
        assert_eq!(seen.noted("a", "r", "02"), Some(None));
    }

    #[test]
    fn a_row_is_the_writers_only_while_it_writes() {
        let seen = Evidence::default();
        let first = seen.writing("x");
        let again = seen.writing("x");
        drop(first);
        assert_eq!(seen.writing.lock().unwrap().len(), 1);
        drop(again);
        assert!(seen.writing.lock().unwrap().is_empty());
    }

    fn write(before: Option<&str>, after: Option<&str>) -> EntryWrite {
        let entry = |held: &str| {
            let mut one = sts_directory::Entry::default();
            if !held.is_empty() {
                one.attributes.insert(HELD_AS.into(), vec![held.into()]);
            }
            std::sync::Arc::new(one)
        };
        EntryWrite {
            key: "fedid=r".into(),
            before: before.map(entry),
            after: after.map(entry),
        }
    }

    #[test]
    fn only_somebody_elses_change_of_it_is_named() {
        let seen = Evidence::default();
        let ours = seen.writing("new");
        let told = |before, after| {
            let one = write(before, after);
            let found = seen.by_another(&one);
            found.map(|(a, b)| (a.to_string(), b.to_string()))
        };
        assert_eq!(told(Some("old"), Some("new")), None);
        assert_eq!(told(Some(""), Some("new")), None);
        assert_eq!(told(Some("old"), Some("old")), None);
        let pair = |a: &str, b: &str| Some((a.to_string(), b.to_string()));
        assert_eq!(told(Some("old"), Some("")), pair("old", ""));
        assert_eq!(told(Some("old"), Some("else")), pair("old", "else"));
        // An entry made or gone is no change of its certificate.
        assert_eq!(told(None, Some("else")), None);
        assert_eq!(told(Some("old"), None), None);
        drop(ours);
        assert_eq!(told(Some("old"), Some("new")), pair("old", "new"));
    }

    #[test]
    fn no_key_is_in_what_is_said() {
        let row = json!({ "serialHex": "01", "privateKey": "SECRET",
                          "issuedIn": { "realm": "a", "relationship": "r",
                                        "caller": "me", "pid": 7 } });
        let said = of_value(&row.to_string());
        assert!(said.starts_with("serial 01, x5t#S256 ?"), "{said}");
        assert!(said.contains("issued in \"a\" for r by me (pid 7) at ?"));
        assert!(!said.contains("SECRET"));
        assert_eq!(of_value("SECRET"), "a value that is no row (6 bytes)");
        assert_eq!(of_value(""), "none");
    }
}
