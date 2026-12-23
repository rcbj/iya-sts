// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO MAY CALL THE SPIFFE BROKER API (`spiffe/spiffe_auth.ts`'s
//! `parseBrokers()`): the setting `spiffe.brokers`, one
//! `<SPIFFE ID>=<reference types>` for each broker. An entry that does not
//! parse is reported with its problem and authorizes nothing.

use serde_json::{json, Value as Json};

use crate::id::SpiffeId;
use crate::js;

/// `BROKER_REFERENCE_TYPES`.
pub const REFERENCE_TYPES: [&str; 3] = ["pid", "k8s", "*"];

/// One entry of the setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broker {
    pub id: String,
    pub types: Vec<String>,
    /// Why it authorizes nothing, or ''.
    pub problem: String,
    pub raw: String,
}

impl Broker {
    // A hot path, every call to the Broker API: no span.
    fn parse(entry: &str) -> Broker {
        let (id, types) = entry.split_once('=').unwrap_or((entry, ""));
        let types: Vec<String> = types
            .split(',')
            .map(|one| js::trim(one).to_lowercase())
            .filter(|one| !one.is_empty())
            .collect();
        let parsed = SpiffeId::parse(id);
        let problem = match &parsed {
            Err(why) => format!("not a SPIFFE ID: {why}"),
            Ok(_) if types.is_empty() => {
                "no reference type is allowed (list pid, k8s or *)".into()
            }
            Ok(_) if types.iter().any(|t| !known(t)) => {
                "a reference type is not one of pid, k8s and *".into()
            }
            Ok(_) => String::new(),
        };
        Broker {
            id: parsed.map_or_else(|_| id.to_string(), |id| id.id),
            types: if problem.is_empty() { types } else { vec![] },
            problem,
            raw: entry.to_string(),
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn to_json(&self) -> Json {
        json!({ "id": self.id, "types": self.types,
                "problem": self.problem, "raw": self.raw })
    }
}

fn known(kind: &str) -> bool {
    REFERENCE_TYPES.contains(&kind)
}

/// `parseBrokers(raw)`.
// A hot path, every call to the Broker API: no span.
pub fn parse(raw: &str) -> Vec<Broker> {
    raw.split(js::is_space)
        .filter(|entry| !entry.is_empty())
        .map(Broker::parse)
        .collect()
}

/// `serializeBrokers(list)`: an entry that did not parse stays as it was
/// typed.
#[tracing::instrument(level = "debug", skip_all)]
pub fn serialize(list: &[Broker]) -> String {
    let texts: Vec<String> = list
        .iter()
        .map(|one| {
            if one.problem.is_empty() || one.raw.is_empty() {
                format!("{}={}", one.id, one.types.join(","))
            } else {
                one.raw.clone()
            }
        })
        .collect();
    texts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_that_does_not_parse_authorizes_nothing_and_is_kept() {
        let raw = "spiffe://a.example/b=PID,k8s nonsense=pid \
                   spiffe://a.example/c spiffe://a.example/d=pid,x";
        let all = parse(raw);
        let types: Vec<&[String]> = all.iter().map(|b| &b.types[..]).collect();
        assert_eq!(types[0], ["pid", "k8s"]);
        assert!(types[1..].iter().all(|t| t.is_empty()));
        assert!(all[1].problem.starts_with("not a SPIFFE ID: "));
        assert_eq!(all[1].id, "nonsense");
        assert_eq!(serialize(&all), raw.replace("PID", "pid"));
    }
}
