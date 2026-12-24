// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S ROWS (`report/sources.ts`): one for `users`, and one for each
//! credential they hold for `credentialHolders` (#1002, #1011).
//!
//! **NO SECRET REACHES A ROW.** A stored value that is one is asked what
//! kind it is, how many there are and when it was made, and no more: the
//! password's row names the scheme it is hashed with, an app's secret and an
//! enrollment key are counted.
//!
//! Every row of a source is made here, so nothing below carries a span.

use serde_json::{json, Map, Value as Json};
use sts_credentials::js::number_or;
use sts_directory::entry::{Attributes, EntryExt};
use sts_directory::Entry;

use crate::js::{self, date_parse, member};
use crate::projections::ldap_time;
use crate::rows::Row;

/// A way to sign in, sign or enroll, and where a person's entry keeps it.
pub struct Mechanism {
    pub id: &'static str,
    /// The attribute, in lower case; '' for what the register of issued
    /// credentials keeps instead.
    pub attribute: &'static str,
    role: &'static str,
}

impl Mechanism {
    /// Whether its rows say if a key still stands.
    // A hot path: no span.
    pub fn is_signer(&self) -> bool {
        self.role == "signer"
    }
}

const fn kept(
    id: &'static str,
    attribute: &'static str,
    role: &'static str,
) -> Mechanism {
    Mechanism {
        id,
        attribute,
        role,
    }
}

/// `MECHANISM_TABLE`. A passkey has no role (#1135).
pub const MECHANISMS: [Mechanism; 13] = [
    kept("passkey", "stswebauthncredential", ""),
    kept("totp", "ststotpcredential", "mfa"),
    kept("emailFactor", "stsmailfactor", "mfa"),
    kept("certificate", "stsenrolledcertificate", "primary"),
    kept("kerberos", "stskrb5keys", "primary"),
    kept("password", "userpassword", "primary"),
    kept("recoveryCodes", "stsbackupcodes", "recovery"),
    kept("jwtSigningKey", "stsassertionkeypair", "signer"),
    kept("samlSigningKey", "stssamlassertionkeypair", "signer"),
    kept("acmeAccountKey", "stsacmeeabkey", "enrollment"),
    kept("scepChallenge", "stsscepchallenge", "enrollment"),
    kept("selfIssued", "stsselfissuedsubject", "primary"),
    kept("verifiableCredential", "", "primary"),
];

/// A copy of a credential this realm issued to somebody's wallet.
#[derive(Debug, Clone, Default)]
pub struct Issued {
    pub config_id: String,
    pub format: String,
    pub algorithm: String,
    pub channel: String,
    pub issued_at: i64,
    pub wallet_event_at: i64,
}

/// What a row asks of somebody else.
pub trait Facts {
    /// The algorithm and lane of a stored passkey (`keyAlgorithm()`).
    fn passkey_algorithm(&self, key: &Json) -> (String, String);
    /// The algorithm of the key a DID spells, or ''.
    fn did_algorithm(&self, did: &str) -> String;
    /// A certificate's key algorithm and when it begins, '' and `None` for
    /// one that cannot be read.
    fn certificate(&self, pem: &str) -> (String, Option<i64>);
    /// Whether a stored signing key pair stands: not revoked, not expired.
    fn is_valid(&self, pair: &Json) -> bool;
    /// The copies issued to a subject and not removed.
    fn issued(&self, subject: &str) -> Vec<Issued>;
}

fn filled<'a>(entry: &'a Entry, name: &str) -> Vec<&'a str> {
    let all = entry.values(name).iter().map(String::as_str);
    all.filter(|one| !one.is_empty()).collect()
}

fn first<'a>(entry: &'a Entry, name: &str) -> &'a str {
    entry.first(name).unwrap_or("")
}

/// The keys among stored passkey values (`keysOfValues()`).
fn passkeys(entry: &Entry) -> Vec<Json> {
    let said = |key: &Json, name: &str| match &key[name] {
        Json::Null => false,
        Json::String(text) => !text.is_empty(),
        _ => true,
    };
    entry
        .values("stswebauthncredential")
        .iter()
        .filter_map(|value| serde_json::from_str::<Json>(value).ok())
        .filter(|key| said(key, "credentialId") && said(key, "publicKeyJwk"))
        .collect()
}

/// `reportUserRow()`: a person, with the names of the groups that list them.
// A hot path: no span.
pub fn user(entry: &Entry, groups: &[String]) -> Row {
    let locked = !first(entry, "pwdaccountlockedtime").is_empty();
    // Every passkey counts (#1135); recovery codes are no factor.
    let factors = passkeys(entry).len()
        + usize::from(!first(entry, "ststotpcredential").is_empty())
        + usize::from(!first(entry, "stsmailfactor").is_empty());
    let mut row = Row::new();
    let mut put = |name: &str, value: Json| row.insert(name.into(), value);
    put("username", json!(first(entry, "uid")));
    put("status", json!(if locked { "locked" } else { "active" }));
    put("createdAt", ldap_time(first(entry, "createtimestamp")));
    put("modifiedAt", ldap_time(first(entry, "modifytimestamp")));
    put("entryUuid", json!(first(entry, "entryuuid")));
    put("mail", json!(first(entry, "mail")));
    put("displayName", json!(shown_name(entry)));
    put("memberOf", json!(groups.join(", ")));
    put(
        "hasPassword",
        json!(!first(entry, "userpassword").is_empty()),
    );
    put("factors", json!(factors));
    put(
        "methodsUsed",
        json!(filled(entry, "authnmethod").join(", ")),
    );
    put(
        "mfaLastAuthTime",
        ldap_time(first(entry, "mfalastauthtime")),
    );
    row
}

fn shown_name(entry: &Entry) -> &str {
    match first(entry, "displayname") {
        "" => first(entry, "cn"),
        name => name,
    }
}

/// `reportKeyLane()`.
fn lane(algorithm: &str) -> &'static str {
    let upper = algorithm.to_uppercase();
    let is_pq = ["ML-DSA", "SLH-DSA", "ML-KEM"]
        .iter()
        .any(|name| upper.contains(name));
    match (algorithm.is_empty(), is_pq) {
        (true, _) => "",
        (_, true) => "pqc",
        _ => "primary",
    }
}

/// `reportMinIso()` and `reportMaxIso()`, of instants above 0.
fn earliest(all: impl IntoIterator<Item = f64>) -> Json {
    let all = all.into_iter().filter(|at| *at > 0.0);
    js::iso_or_null(all.reduce(f64::min))
}

fn latest(all: impl IntoIterator<Item = f64>) -> Json {
    let all = all.into_iter().filter(|at| *at > 0.0);
    js::iso_or_null(all.reduce(f64::max))
}

fn at(value: &Json) -> f64 {
    number_or(Some(value), 0.0)
}

fn parsed(value: &Json) -> f64 {
    let text = value.as_str().unwrap_or("");
    date_parse(text).map_or(0.0, |at| at as f64)
}

/// The stored values as the records they are; what is no record is an empty
/// one, a credential with nothing to read.
fn records(values: &[&str]) -> Vec<Json> {
    values
        .iter()
        .map(|value| {
            serde_json::from_str::<Json>(value)
                .ok()
                .filter(|one| one.is_object() || one.is_array())
                .unwrap_or_else(|| json!({}))
        })
        .collect()
}

/// What a row of one credential says beside what it says of the person.
struct Held {
    count: Json,
    id: String,
    algorithm: String,
    lane: String,
    channel: String,
    format: String,
    enrolled: Json,
    used: Json,
}

impl Held {
    fn of(count: usize, id: String) -> Held {
        Held {
            count: json!(count),
            id,
            algorithm: String::new(),
            lane: String::new(),
            channel: String::new(),
            format: String::new(),
            enrolled: Json::Null,
            used: Json::Null,
        }
    }
}

/// The first member that says something.
fn either(one: &Json, names: &[&str]) -> String {
    let said = |name: &&str| match &one[*name] {
        Json::Bool(false) => None,
        Json::Number(n) if n.as_f64() == Some(0.0) => None,
        _ => Some(member(one, name)).filter(|text| !text.is_empty()),
    };
    names.iter().find_map(said).unwrap_or_default()
}

/// `reportHolderRows()`: a row for each credential of one mechanism.
// A hot path: no span.
pub fn holder(
    entry: &Entry,
    mechanism: &Mechanism,
    groups: &[String],
    facts: &dyn Facts,
) -> Vec<Row> {
    let held = if mechanism.attribute.is_empty() {
        issued(entry, facts)
    } else {
        stored(entry, mechanism, facts)
    };
    if held.is_empty() {
        return Vec::new();
    }
    let common = json!({
        "username": first(entry, "uid"),
        "displayName": shown_name(entry),
        "mechanism": mechanism.id,
        "role": mechanism.role,
        "methodsUsed": filled(entry, "authnmethod").join(", "),
        "mfaLastAuthTime": ldap_time(first(entry, "mfalastauthtime")),
        "memberOf": groups.join(", "),
        "mail": first(entry, "mail"),
        "entryUuid": first(entry, "entryuuid"),
    });
    let common = common.as_object().cloned().unwrap_or_else(Map::new);
    held.into_iter()
        .map(|one| {
            let mut row = common.clone();
            let own = [
                ("credentials", one.count),
                ("credentialId", json!(one.id)),
                ("algorithm", json!(one.algorithm)),
                ("lane", json!(one.lane)),
                ("channel", json!(one.channel)),
                ("format", json!(one.format)),
                ("enrolledAt", one.enrolled),
                ("lastUsedAt", one.used),
            ];
            row.extend(own.map(|(name, value)| (name.to_string(), value)));
            row
        })
        .collect()
}

/// `reportIssuedRowsFor()` (#1021): the copies alike in type, format,
/// algorithm and channel are one row, and `credentials` how many they are.
fn issued(entry: &Entry, facts: &dyn Facts) -> Vec<Held> {
    let copies = facts.issued(&format!("urn:uuid:{}", entry.entry_uuid()));
    let kind = |one: &Issued| {
        [
            one.config_id.clone(),
            one.format.clone(),
            one.algorithm.clone(),
            one.channel.clone(),
        ]
    };
    let mut alike: Vec<Vec<&Issued>> = Vec::new();
    for copy in &copies {
        match alike.iter_mut().find(|held| kind(held[0]) == kind(copy)) {
            Some(held) => held.push(copy),
            None => alike.push(vec![copy]),
        }
    }
    let each = alike.into_iter().map(|held| Held {
        algorithm: held[0].algorithm.clone(),
        lane: lane(&held[0].algorithm).into(),
        channel: held[0].channel.clone(),
        format: held[0].format.clone(),
        enrolled: earliest(held.iter().map(|one| one.issued_at as f64)),
        used: latest(held.iter().map(|one| one.wallet_event_at as f64)),
        ..Held::of(held.len(), held[0].config_id.clone())
    });
    each.collect()
}

fn stored(
    entry: &Entry,
    mechanism: &Mechanism,
    facts: &dyn Facts,
) -> Vec<Held> {
    let values = filled(entry, mechanism.attribute);
    let count = values.len();
    let each = |make: &dyn Fn(usize, &Json) -> Held| -> Vec<Held> {
        let all = records(&values);
        all.iter()
            .enumerate()
            .map(|(i, one)| make(i, one))
            .collect()
    };
    match mechanism.id {
        "passkey" => {
            let keys = passkeys(entry);
            let made = keys.iter().map(|key| {
                let (algorithm, lane) = facts.passkey_algorithm(key);
                Held {
                    algorithm,
                    lane,
                    enrolled: earliest([at(&key["enrolledAt"])]),
                    used: latest([at(&key["lastUsedAt"])]),
                    ..Held::of(keys.len(), member(key, "credentialId"))
                }
            });
            made.collect()
        }
        "selfIssued" => each(&|_, one| {
            let subject = member(one, "subject");
            let algorithm = match facts.did_algorithm(&subject) {
                none if none.is_empty() => member(one, "keyAlg"),
                spelled => spelled,
            };
            let channel = match member(&one["location"], "kind") {
                none if none.is_empty() && one["proof"] == "admin" => {
                    "admin".to_string()
                }
                kind => kind,
            };
            let when = either(one, &["provedAt", "enrolledAt"]);
            Held {
                lane: lane(&algorithm).into(),
                algorithm,
                channel,
                enrolled: earliest([parsed(&json!(when))]),
                ..Held::of(count, subject)
            }
        }),
        "jwtSigningKey" | "samlSigningKey" => {
            let mut pairs = records(&values);
            pairs.retain(|one| {
                !member(one, "id").is_empty() && facts.is_valid(one)
            });
            let format = match mechanism.id {
                "jwtSigningKey" => "RFC 7523",
                _ => "RFC 7522",
            };
            let made = pairs.iter().map(|one| {
                let pem = member(one, "certificatePem");
                let (algorithm, begins) = facts.certificate(&pem);
                let source = member(one, "source");
                Held {
                    lane: lane(&algorithm).into(),
                    algorithm,
                    channel: if source.is_empty() {
                        "issued".into()
                    } else {
                        source
                    },
                    format: format.into(),
                    enrolled: js::iso_or_null(begins.map(|at| at as f64)),
                    ..Held::of(pairs.len(), member(one, "id"))
                }
            });
            made.collect()
        }
        "acmeAccountKey" | "scepChallenge" => each(&|_, one| {
            let acme = mechanism.id == "acmeAccountKey";
            Held {
                algorithm: if acme { "HS256".into() } else { String::new() },
                channel: if acme { "acme" } else { "scep" }.into(),
                format: member(one, "profile"),
                enrolled: earliest([parsed(&one["createdAt"])]),
                used: latest([parsed(&one["usedAt"])]),
                ..Held::of(count, member(one, if acme { "kid" } else { "id" }))
            }
        }),
        "certificate" => each(&|_, one| {
            let algorithm = member(one, "keyAlg");
            Held {
                lane: lane(&algorithm).into(),
                algorithm,
                channel: member(one, "family"),
                format: member(one, "profile"),
                enrolled: earliest([parsed(&one["issuedAt"])]),
                ..Held::of(count, member(one, "serialHex"))
            }
        }),
        "recoveryCodes" => each(&|i, set| recovery_codes(i, set)),
        "password" => {
            let changed = ldap_time(first(entry, "pwdchangedtime"));
            let made = values.iter().enumerate().map(|(i, value)| Held {
                algorithm: scheme_of(value).into(),
                enrolled: changed.clone(),
                ..Held::of(count, (i + 1).to_string())
            });
            made.collect()
        }
        // An app, an address, a set of Kerberos keys: what the value says.
        _ => each(&|i, one| {
            let names = ["id", "credentialId", "serial", "kvno"];
            let id = match either(one, &names) {
                none if none.is_empty() => (i + 1).to_string(),
                id => id,
            };
            Held {
                algorithm: either(one, &["algorithm", "enctype"]),
                enrolled: earliest([at(&one["enrolledAt"])]),
                used: latest([at(&one["lastUsedAt"])]),
                ..Held::of(count, id)
            }
        }),
    }
}

/// The set of a person's recovery codes (#1024): how many are left, and how
/// they are hashed. A sealed set says its own count.
fn recovery_codes(i: usize, set: &Json) -> Held {
    let codes = set["codes"].as_array().filter(|all| !all.is_empty());
    let is_sealed = ["vault", "sealed"]
        .iter()
        .any(|name| !either(set, &[*name]).is_empty());
    let (count, algorithm) = match codes {
        Some(codes) => {
            let unused = codes.iter().filter(|one| {
                one.is_object() && either(one, &["usedAt"]).is_empty()
            });
            let hashed = codes.iter().any(|one| {
                let hash = one["hash"].as_str().unwrap_or("");
                hash.starts_with("$scrypt$")
            });
            let how = if hashed { "scrypt" } else { "plain" };
            (json!(unused.count()), how)
        }
        None => {
            let left = number_or(set.get("remaining"), 0.0);
            // A whole number is written without a point.
            let left = if left.fract() == 0.0 {
                json!(left as i64)
            } else {
                json!(left)
            };
            (left, if is_sealed { "scrypt" } else { "" })
        }
    };
    let id = match either(set, &["generatedAt"]) {
        none if none.is_empty() => (i + 1).to_string(),
        id => id,
    };
    Held {
        count,
        algorithm: algorithm.into(),
        enrolled: earliest([at(&set["generatedAt"])]),
        used: latest([at(&set["lastUsedAt"])]),
        ..Held::of(0, id)
    }
}

/// The scheme a stored password names: `$scrypt$…`, `{SSHA}…`.
fn scheme_of(value: &str) -> &str {
    let plain = |text: &str| {
        let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        !text.is_empty() && text.bytes().all(ok)
    };
    if let Some((scheme, _)) = value
        .strip_prefix('$')
        .and_then(|rest| rest.split_once('$'))
    {
        return if plain(scheme) { scheme } else { "" };
    }
    let braced = value.strip_prefix('{').and_then(|r| r.split_once('}'));
    braced.map_or("", |(scheme, _)| scheme)
}

/// Whether a person holds a mechanism.
// A hot path: no span.
pub fn holds(attributes: &Attributes, mechanism: &Mechanism) -> bool {
    let held = attributes.get(mechanism.attribute);
    held.is_some_and(|all| all.iter().any(|one| !one.is_empty()))
}
