// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REALM'S KERBEROS TRUSTS ON `/admin-api`
//! (`admin_actions.ts`' `kerberosTrustsAction()`, `admin_views.ts`'
//! `kerberosTrustsJson()`, and the register half of `krb5_trusts.ts`).
//!
//! AN ACT ON TWO REALMS IS ONE ACT. Pairing, and a rotation of both sides,
//! check both records before either is written and write them in one act of
//! the door, so two realms never hold different keys of one trust. Node
//! writes one after the other and takes the first back.
//!
//! No answer carries a key, but for one a caller asked to have generated,
//! which is shown once (`shown`).

use std::sync::Arc;

use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm as ambient;
use sts_directory::Directory;
use sts_directory::EntryExt as _;
use sts_kdc::ports::KdcMode as _;
use sts_kdc::trusts::Boundary;
use sts_kerberos::crypto::etype_name;
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::setup::Answered;
use sts_store::keystore::DataKeys;

use super::basics::{KdcRules, TRUST_KEYS_LABEL};
use super::trust_record::{
    self as record, text, Checked, Kept, Problem, Realms,
};
use super::KerberosFamily;
use crate::admin_api::LiveDir;
use crate::family_saml::admin::{acted, no, page_of, said};

/// The container of a realm's trusts.
const OU: &str = "kerberosTrusts";
/// The most trusts a realm holds.
const MAX_RECORDS: usize = 256;
/// `trustType`: a partner with a SID is a Windows domain, any other is MIT's.
const TYPE_UPLEVEL: &str = "2";
const TYPE_MIT: &str = "3";
/// The acts, in the order Node says them.
const ACTIONS: [&str; 7] = [
    "add",
    "update",
    "enable",
    "disable",
    "rotate-key",
    "remove",
    "pair",
];

type Done<T = Json> = Result<T, Vec<Problem>>;

fn wrong<T>(code: ErrorCode, why: impl Into<String>) -> Done<T> {
    Err(vec![(code, why.into())])
}

/// One trust realm's records.
struct Book<'a> {
    family: &'a KerberosFamily,
    id: String,
}

/// A record as the directory holds it, its keys opened.
struct Read {
    dn: String,
    kept: Kept,
}

/// A trust's direction, by its number ([MS-ADTS] 6.1.6.7.12).
const WAYS: [&str; 4] = ["none", "inbound", "outbound", "bidirectional"];

impl Realms for Book<'_> {
    fn ours(&self) -> String {
        self.answers(&self.id)
    }
    fn id(&self) -> String {
        self.id.clone()
    }
    fn exists(&self, id: &str) -> bool {
        self.family.shared.deps.registry.get(id).is_some()
    }
    fn answers(&self, id: &str) -> String {
        let contexts = &self.family.principals.contexts;
        match contexts.enabled_in(id) {
            true => contexts.name_of(id),
            false => String::new(),
        }
    }
    fn domain_sid(&self, id: &str) -> String {
        let parts = &self.family.shared.deps;
        parts.registry.get(id).map_or_else(String::new, |realm| {
            ambient::run_sync(realm, || {
                let sid = parts.settings.value_of("krb5.domainSid");
                sid.as_str().to_string()
            })
        })
    }
    // Asked with this book's own realm ambient.
    fn permits(&self, etype: i64) -> bool {
        KdcRules(self.family.shared.deps.mode.clone()).permits(etype)
    }
}

impl<'a> Book<'a> {
    fn open(&self, stored: &sts_directory::Entry) -> Option<Read> {
        let first = |name: &str| {
            stored.values(name).first().cloned().unwrap_or_default()
        };
        let sealed = first("stskrb5trustkeys");
        let plain = if sts_crypto::secrets::is_encrypted_with_kek(&sealed) {
            let keys = self.family.shared.deps.persistence.data_keys();
            keys.open(&sealed, TRUST_KEYS_LABEL)?
        } else if sealed.is_empty() {
            "{}".to_string()
        } else {
            sealed
        };
        let record: Json =
            serde_json::from_str(&first("stskrb5trustdata")).ok()?;
        let secrets: Json = serde_json::from_str(&plain).ok()?;
        (!text(record.get("partnerRealm")).is_empty()).then(|| Read {
            dn: stored.dn.clone(),
            kept: Kept { record, secrets },
        })
    }

    /// Every record that opens, by its partner. The KDC says which does not
    /// (`STS-KRB-0224`).
    fn all(&self, tree: &Directory) -> Vec<Read> {
        let Some(r) = LiveDir::realm_index(tree, &self.id) else {
            return Vec::new();
        };
        let mut out: Vec<Read> = tree
            .in_container(r, OU)
            .into_iter()
            .filter_map(|stored| self.open(stored))
            .collect();
        out.sort_by_key(|one| text(one.kept.record.get("partnerRealm")));
        out
    }

    fn one(&self, tree: &Directory, partner: &str) -> Option<Read> {
        self.all(tree)
            .into_iter()
            .find(|one| one.kept.record["partnerRealm"] == json!(partner))
    }

    fn held(&self, tree: &Directory, partner: &str) -> Done<Read> {
        match self.one(tree, partner) {
            Some(read) => Ok(read),
            None => wrong(
                codes::STS_KRB_0215,
                format!("this realm holds no trust with {partner}"),
            ),
        }
    }

    fn validate(&self, given: &Json, was: Option<&Kept>) -> Done<Checked> {
        self.inside(|| record::validate(given, was, self))
    }

    // `realms.run()`: what a mode or a setting says is this realm's.
    fn inside<T>(&self, work: impl FnOnce() -> T) -> T {
        match self.family.shared.deps.registry.get(&self.id) {
            Some(realm) => ambient::run_sync(realm, work),
            None => work(),
        }
    }

    // `seal()`: `None` is a key-encryption key this process lacks.
    fn seal(&self, secrets: &Json) -> Option<String> {
        let parts = &self.family.shared.deps;
        let plain = secrets.to_string();
        self.inside(|| {
            if !DataKeys::persists(&parts.settings, &parts.mode) {
                return Some(plain);
            }
            let keys = parts.persistence.data_keys();
            keys.seal(&plain, TRUST_KEYS_LABEL, &self.id)
                .filter(|sealed| !sealed.is_empty())
        })
    }

    /// `store()`: the record and its keys in one entry, so neither is ever
    /// another generation than the other.
    fn store(&self, tree: &mut Directory, kept: &Kept) -> Done<()> {
        let unwritten =
            |why: &str| wrong(codes::STS_KRB_0223, format!("the {why}"));
        let Some(sealed) = self.seal(&kept.secrets) else {
            return unwritten(
                "trust keys could not be sealed (no key-encryption key), so \
                 the record was not written",
            );
        };
        let full = "directory did not write the record (it may be full)";
        let Some(r) = LiveDir::realm_index(tree, &self.id) else {
            return unwritten(full);
        };
        let partner = text(kept.record.get("partnerRealm"));
        let sid = text(kept.record.get("partnerSid"));
        let one = |name: &str, value: String| (name.to_string(), vec![value]);
        let mut entry = vec![
            (
                "objectClass".to_string(),
                vec!["top".to_string(), "stsKrb5Trust".to_string()],
            ),
            one("cn", partner.clone()),
            one("trustPartner", partner.to_lowercase()),
            one("flatName", text(kept.record.get("netbiosName"))),
            one(
                "trustDirection",
                record::direction(&kept.record).to_string(),
            ),
            one("trustAttributes", record::mask(&kept.record).to_string()),
            one(
                "trustType",
                if sid.is_empty() {
                    TYPE_MIT
                } else {
                    TYPE_UPLEVEL
                }
                .into(),
            ),
            one("stsKrb5TrustData", kept.record.to_string()),
            one("stsKrb5TrustKeys", sealed),
        ];
        if !sid.is_empty() {
            entry.push(one("securityIdentifier", sid));
        }
        // A realm name needs no escaping in a DN: `is_realm()` allows
        // letters, digits, hyphens and dots.
        let under = format!("ou={OU},{}", tree.realms()[r].base);
        let dn = format!("cn={partner},{under}");
        let before = tree
            .get(r, &sts_ldap::service_dn::normalize_dn(Some(&dn)))
            .map(|e| (e.dn.clone(), e.origin.clone(), e.created_at.clone()));
        if before.is_none() && tree.full().is_some() {
            return unwritten(full);
        }
        let has_container = tree
            .get(r, &sts_ldap::service_dn::normalize_dn(Some(&under)))
            .is_some();
        let mut put = |dn: &str, all: &[(String, Vec<String>)], origin| {
            tree.put_entry(r, dn, all, origin, None).map_err(|e| {
                tracing::error!("krb5: {dn} was not written: {}", e.message);
                vec![(codes::STS_KRB_0223, format!("the {full}"))]
            })
        };
        let made = "kerberos trusts";
        if before.is_none() {
            let container = [
                (
                    "objectClass".to_string(),
                    vec!["top".into(), "organizationalUnit".into()],
                ),
                one("ou", OU.to_string()),
            ];
            if !has_container {
                put(&under, &container, Some(made))?;
            }
        }
        let (dn, origin, created) =
            before.unwrap_or((dn, Some(made.to_string()), None));
        put(&dn, &entry, origin.as_deref())?;
        if let Some(created) = created {
            tree.restamp_created(r, &dn, &created);
        }
        Ok(())
    }

    /// `viewOf()`: each key described, and none carried.
    fn view(&self, kept: &Kept) -> Json {
        let r = &kept.record;
        let ours = self.ours();
        let partner = text(r.get("partnerRealm"));
        let list = |name: &str| match &r[name] {
            Json::Array(all) => json!(all),
            _ => json!([]),
        };
        let named: Vec<String> =
            serde_json::from_value(list("attributes")).unwrap_or_default();
        let key = |side: &Json| match side.is_null() {
            true => json!({ "held": false }),
            false => json!({ "held": true, "kvno": side["kvno"],
                             "source": side["source"],
                             "setAt": side["setAt"] }),
        };
        let mut incoming = key(&r["incoming"]);
        incoming["principal"] = json!(format!("krbtgt/{ours}@{partner}"));
        incoming["previous"] = self.previous(&r["previousIncoming"]);
        let mut outgoing = key(&r["outgoing"]);
        outgoing["principal"] = json!(format!("krbtgt/{partner}@{ours}"));
        let direction = record::direction(r);
        let claims = match text(r.get("claimsTransformation")) {
            none if none.is_empty() => "drop-all".to_string(),
            said => said,
        };
        json!({
            "partnerRealm": partner, "netbiosName": r["netbiosName"],
            "partnerSid": text(r.get("partnerSid")), "type": r["type"],
            "partnerTrustRealm": text(r.get("partnerTrustRealm")),
            "direction": WAYS[direction],
            "trustDirection": direction,
            "trustAttributes": record::mask(r),
            "attributes": list("attributes"), "suffixes": list("suffixes"),
            "enctypes": list("enctypes"),
            "forestTrustInfo": r["forestTrustInfo"],
            "claimsTransformation": claims,
            "boundary": Boundary::of(&named).as_str(),
            "incoming": incoming, "outgoing": outgoing,
            "enabled": r["enabled"] != json!(false),
            "createdAt": r["createdAt"], "updatedAt": r["updatedAt"],
        })
    }

    fn number(&self, key: &str) -> i64 {
        let settings = &self.family.shared.deps.settings;
        self.inside(|| super::realm::whole(&settings.value_of(key)))
    }

    /// `graceSeconds()`.
    fn grace(&self) -> i64 {
        match self.number("krb5.trustKeyGraceSeconds") {
            set if set > 0 => set,
            _ => {
                self.number("krb5.ticketLifetimeSeconds")
                    + self.number("krb5.clockSkew")
            }
        }
    }

    // `previousView()`: the key a rotation replaced, while it is accepted.
    fn previous(&self, side: &Json) -> Json {
        let retired = side["retiredAt"]
            .as_str()
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok());
        let until = retired.and_then(|at| {
            let grace = chrono::Duration::try_seconds(self.grace())?;
            at.to_utc().checked_add_signed(grace)
        });
        match until.filter(|until| *until > chrono::Utc::now()) {
            Some(until) => json!({
                "kvno": side["kvno"], "source": side["source"],
                "retiredAt": side["retiredAt"],
                "acceptedUntil": until
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            }),
            None => Json::Null,
        }
    }

    // `asGiven()`: a held key as the other realm's record is given it.
    fn given(kept: &Kept, side: &str) -> Json {
        let (key, secret) = (&kept.record[side], &kept.secrets[side]);
        if key.is_null() || secret.is_null() {
            return Json::Null;
        }
        let mut out = match &secret["password"] {
            Json::String(password) => json!({ "password": password }),
            _ => json!({ "keys": secret["keys"] }),
        };
        out["kvno"] = key["kvno"].clone();
        out
    }
}

/// `trustInput()`: a form's shapes, or a caller's, as a record's fields.
/// `existing` is the record an update changes.
fn input_of(asked: &Json, existing: Option<&Kept>) -> Json {
    let mut out = Map::new();
    for name in [
        "partnerRealm",
        "netbiosName",
        "partnerSid",
        "type",
        "partnerTrustRealm",
        "claimsTransformation",
    ] {
        if let Some(value) = asked.get(name).filter(|v| **v != json!("")) {
            let value = match value {
                Json::Null => "null".to_string(),
                value => text(Some(value)).trim().to_string(),
            };
            out.insert(name.into(), json!(value));
        }
    }
    for name in ["attributes", "suffixes", "enctypes"] {
        if let Some(list) = list_of(asked.get(name)) {
            out.insert(name.into(), json!(list));
        }
    }
    // A form always posts its checkboxes, so none ticked is an empty list.
    if asked.get("attributesShown").is_some()
        && asked.get("attributes").is_none()
    {
        out.insert("attributes".into(), json!([]));
    }
    if let Some(enabled) = asked.get("enabled") {
        let off = matches!(enabled, Json::Bool(false))
            || enabled.as_str() == Some("false");
        out.insert("enabled".into(), json!(!off));
    }
    if let Some(info) = forest_of(asked) {
        out.insert("forestTrustInfo".into(), info);
    }
    // THE KEYS. A side the direction names and the record does not hold
    // takes the key source; a side it does not name is dropped; a side
    // already held is kept, since its key changes through rotate-key.
    let direction = asked.get("direction").map(|d| text(Some(d)));
    let fresh = match source_of(asked).as_str() {
        "password" => json!({ "password": text(asked.get("password")) }),
        _ => json!({ "generate": true }),
    };
    let wanted: &[&str] = match (direction.as_deref(), existing) {
        (None, Some(_)) => return Json::Object(out),
        (Some("inbound"), _) => &["incoming"],
        (Some("outbound"), _) => &["outgoing"],
        _ => &record::SIDES,
    };
    for side in record::SIDES {
        let held = existing.is_some_and(|k| !k.record[side].is_null());
        if !wanted.contains(&side) {
            if held || existing.is_none() {
                out.insert(side.into(), Json::Null);
            }
        } else if !held {
            out.insert(side.into(), fresh.clone());
        }
    }
    Json::Object(out)
}

// The key source named, or the one a password alone is.
fn source_of(asked: &Json) -> String {
    let named = text(asked.get("keySource"));
    let password = asked["password"].as_str().unwrap_or("");
    match named.is_empty() && !password.is_empty() {
        true => "password".to_string(),
        false => named,
    }
}

fn list_of(value: Option<&Json>) -> Option<Vec<String>> {
    match value {
        None | Some(Json::Null) => None,
        Some(Json::Array(all)) => {
            Some(all.iter().map(|one| text(Some(one))).collect())
        }
        given => Some(
            text(given)
                .split([',', '\n'])
                .map(|one| one.trim().to_string())
                .filter(|one| !one.is_empty())
                .collect(),
        ),
    }
}

// The forest trust information, as JSON or as the form's two boxes of
// lines. `Some(null)` clears it.
fn forest_of(asked: &Json) -> Option<Json> {
    let lines = |name: &str| -> Vec<Vec<String>> {
        text(asked.get(name))
            .lines()
            .map(|line| line.split_whitespace().map(String::from).collect())
            .filter(|parts: &Vec<String>| !parts.is_empty())
            .collect()
    };
    let info = match asked.get("forestTrustInfo") {
        Some(info) => info.clone(),
        None => {
            asked.get("forestDomains").or(asked.get("forestNames"))?;
            let at = |parts: &[String], i: usize| {
                parts.get(i).cloned().unwrap_or_default()
            };
            let domains: Vec<Json> = lines("forestDomains")
                .iter()
                .map(|p| {
                    json!({ "sid": at(p, 0), "dnsName": at(p, 1),
                            "netbiosName": at(p, 2),
                            "sidEnabled": at(p, 3) != "disabled" })
                })
                .collect();
            let names: Vec<Json> = lines("forestNames")
                .iter()
                .map(|p| {
                    json!({ "name": at(p, 0),
                            "enabled": at(p, 1) != "disabled" })
                })
                .collect();
            json!({ "domains": domains, "topLevelNames": names })
        }
    };
    let none = |name: &str| info[name].as_array().is_none_or(Vec::is_empty);
    let empty = info == json!("")
        || (info.is_object() && none("domains") && none("topLevelNames"));
    Some(if empty { Json::Null } else { info })
}

/// The realm's desk: what a request does with its trusts.
pub(super) struct TrustDesk<'a> {
    family: &'a KerberosFamily,
    asked: &'a Asked<'a>,
    here: Book<'a>,
}

impl<'a> TrustDesk<'a> {
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn new(
        family: &'a KerberosFamily,
        asked: &'a Asked<'a>,
    ) -> TrustDesk<'a> {
        let here = Book {
            family,
            id: ambient::current_id(),
        };
        TrustDesk {
            family,
            asked,
            here,
        }
    }

    // Another trust realm of this process by its id.
    fn other(&self, id: &str) -> Option<Book<'a>> {
        self.here.exists(id).then(|| Book {
            family: self.family,
            id: id.to_string(),
        })
    }

    fn passwords_allowed(&self) -> bool {
        let settings = &self.family.shared.deps.settings;
        settings.value_of("krb5.allowPasswordTrustKeys").as_bool()
    }

    // `passwordRefusal()`, asked before a record is checked at all.
    fn no_password(&self, given: &Json) -> Done<()> {
        let asked = given["password"].is_string()
            || record::SIDES
                .iter()
                .any(|side| given[*side]["password"].is_string());
        if !asked || self.passwords_allowed() {
            return Ok(());
        }
        wrong(
            codes::STS_KRB_0270,
            "a trust key derived from a shared password is not allowed here \
             (krb5.allowPasswordTrustKeys is off): give no key source, or \
             generate, for a generated key, or turn the setting on for a \
             partner that can only take a password",
        )
    }

    // One act on the records, worked out again where somebody wrote
    // meanwhile. A generated key is made anew then, so what is shown is
    // what was stored.
    fn write(&self, work: impl Fn(&mut Directory) -> Done<Json>) -> Done<Json> {
        self.family.shared.door.act_in_turn(
            |dir: &Arc<LiveDir>| work(&mut dir.tree()),
            || {
                vec![(
                    codes::STS_KRB_0223,
                    "the directory did not write the record (it was being \
                     changed by other requests); try again"
                        .to_string(),
                )]
            },
        )
    }

    fn stored(
        &self,
        tree: &mut Directory,
        book: &Book<'_>,
        checked: &Checked,
    ) -> Done<Json> {
        book.store(tree, &checked.kept)?;
        Ok(json!({ "ok": true, "trust": book.view(&checked.kept),
                   "shown": checked.shown }))
    }

    fn add(&self, input: &Json) -> Done {
        let partner = text(input.get("partnerRealm")).trim().to_string();
        self.write(|tree| {
            if !partner.is_empty() && self.here.one(tree, &partner).is_some() {
                return wrong(
                    codes::STS_KRB_0215,
                    format!(
                        "this realm already holds a trust with {partner}; \
                         update it instead"
                    ),
                );
            }
            let held = LiveDir::realm_index(tree, &self.here.id)
                .map_or(0, |r| tree.in_container(r, OU).len());
            if held >= MAX_RECORDS {
                return wrong(
                    codes::STS_KRB_0215,
                    format!(
                        "this realm already holds {MAX_RECORDS} trusts, the \
                         most it may"
                    ),
                );
            }
            self.no_password(input)?;
            let checked = self.here.validate(input, None)?;
            self.stored(tree, &self.here, &checked)
        })
    }

    fn update(&self, partner: &str, input: impl Fn(&Kept) -> Json) -> Done {
        self.write(|tree| {
            let was = self.here.held(tree, partner)?;
            let input = input(&was.kept);
            self.no_password(&input)?;
            let checked = self.here.validate(&input, Some(&was.kept))?;
            self.stored(tree, &self.here, &checked)
        })
    }

    fn remove(&self, partner: &str) -> Done {
        self.write(|tree| {
            let was = self.here.held(tree, partner)?;
            let r = LiveDir::realm_index(tree, &self.here.id);
            let gone = r
                .and_then(|r| tree.remove_entry(r, &was.dn, "kerberos trusts"));
            match gone {
                Some(_) => Ok(json!({ "ok": true })),
                None => wrong(
                    codes::STS_KRB_0215,
                    format!("this realm holds no trust with {partner}"),
                ),
            }
        })
    }

    // A key both records are given: a password, or one generated once.
    fn shared_key(given: &Json, kvno: i64, etypes: &[i64]) -> Done {
        if let Json::String(password) = &given["password"] {
            return Ok(json!({ "password": password, "kvno": kvno }));
        }
        let keys = record::random_keys(etypes)
            .or_else(|why| wrong(codes::STS_KRB_0222, why))?;
        Ok(json!({ "keys": keys, "kvno": kvno }))
    }

    /// `pair()`: both records at once, or neither.
    fn pair(&self, other_id: &str, given: &Json) -> Done {
        let there = self.other(other_id).filter(|b| b.id != self.here.id);
        let there = there.filter(|book| !book.ours().is_empty());
        let Some(there) = there else {
            return wrong(
                codes::STS_KRB_0216,
                format!(
                    "pair names another trust realm in this process whose \
                     Kerberos is on, and \"{other_id}\" is not one"
                ),
            );
        };
        self.no_password(given)?;
        let etypes: Vec<i64> = match given["enctypes"].as_array() {
            Some(all) => all
                .iter()
                .filter_map(|v| text(Some(v)).trim().parse().ok())
                .collect(),
            None => record::DEFAULT_ENCTYPES.to_vec(),
        };
        let asked_for = match given["enctypes"].is_array() {
            true => given["enctypes"].clone(),
            false => json!(etypes),
        };
        let (ours, theirs) = (self.here.ours(), there.ours());
        let direction = text(given.get("direction"));
        self.write(|tree| {
            let key = |unless: &str| match direction == unless {
                true => Ok(Json::Null),
                false => Self::shared_key(given, 1, &etypes),
            };
            let (outgoing, incoming) = (key("incoming")?, key("outgoing")?);
            let side = |partner: &str, realm: &str, suffixes: &str| {
                let mut out = json!({
                    "enctypes": asked_for, "enabled": true,
                    "type": "trust-realm", "partnerRealm": partner,
                    "partnerTrustRealm": realm,
                });
                for (name, from) in
                    [("attributes", "attributes"), ("suffixes", suffixes)]
                {
                    if let Some(value) = given.get(from) {
                        out[name] = value.clone();
                    }
                }
                out
            };
            let mut mine = side(&theirs, &there.id, "suffixes");
            mine["outgoing"] = outgoing.clone();
            mine["incoming"] = incoming.clone();
            let mut other = side(&ours, &self.here.id, "partnerSuffixes");
            other["outgoing"] = incoming.clone();
            other["incoming"] = outgoing.clone();
            let mut errors = Vec::new();
            let mut checked = Vec::new();
            for (book, partner, input) in
                [(&self.here, &theirs, &mine), (&there, &ours, &other)]
            {
                let held = book.one(tree, partner).is_some();
                let done = match held {
                    true => wrong(codes::STS_KRB_0215, {
                        let who = match book.id == self.here.id {
                            true => "this realm".to_string(),
                            false => format!("realm \"{}\"", book.id),
                        };
                        format!("{who} already holds a trust with {partner}")
                    }),
                    false => book.validate(input, None),
                };
                match done {
                    Ok(one) => checked.push(one),
                    Err(mut why) => errors.append(&mut why),
                }
            }
            let ([mine, other], true) = (
                <[Checked; 2]>::try_from(checked)
                    .map_err(|_| errors.clone())?,
                errors.is_empty(),
            ) else {
                return Err(errors);
            };
            self.here.store(tree, &mine.kept)?;
            there.store(tree, &other.kept)?;
            let mut shown = Map::new();
            for (name, key) in
                [("outgoing", &outgoing), ("incoming", &incoming)]
            {
                if !key["keys"].is_null() {
                    shown.insert(name.into(), key["keys"].clone());
                }
            }
            Ok(json!({ "ok": true, "here": self.here.view(&mine.kept),
                       "there": there.view(&other.kept),
                       "shown": shown_or_null(shown) }))
        })
    }

    /// `rotateKey()`: the next version of the keys held, on both records
    /// where `mirror` says so. The incoming key it replaces is accepted for
    /// the grace.
    fn rotate(&self, partner: &str, given: &Json) -> Done {
        self.write(|tree| {
            let was = self.here.held(tree, partner)?.kept;
            let r = &was.record;
            let side = match text(given.get("side")) {
                none if none.is_empty() => "both".to_string(),
                side => side,
            };
            let no = |why: String| wrong(codes::STS_KRB_0241, why);
            if !matches!(side.as_str(), "both" | "incoming" | "outgoing") {
                return no("side is both, incoming or outgoing".into());
            }
            let sides: Vec<&str> = record::SIDES
                .into_iter()
                .filter(|one| side == "both" || side == *one)
                .filter(|one| !r[*one].is_null())
                .collect();
            if sides.is_empty() {
                let which = match side.as_str() {
                    "both" => String::new(),
                    side => format!("{side} "),
                };
                return no(format!(
                    "the trust with {partner} holds no {which}key to rotate"
                ));
            }
            self.no_password(given)?;
            let mirror = matches!(&given["mirror"], Json::Bool(true))
                || given["mirror"].as_str() == Some("true");
            let other = self.other(&text(r.get("partnerTrustRealm")));
            let other = match (mirror, other) {
                (false, _) => None,
                (true, Some(o)) if r["type"] == json!("trust-realm") => Some(o),
                _ => {
                    return no("only a trust with another trust realm of this \
                               service can be rotated on both sides at once \
                               (mirror)"
                        .into())
                }
            };
            let etypes: Vec<i64> =
                serde_json::from_value(r["enctypes"].clone())
                    .unwrap_or_default();
            // ONE KEY PER SIDE, made once and given to both records.
            let mut asked = Map::new();
            for one in &sides {
                let kvno = r[*one]["kvno"].as_i64().unwrap_or(0) + 1;
                let key = Self::shared_key(given, kvno, &etypes)?;
                asked.insert(one.to_string(), key);
            }
            let asked = Json::Object(asked);
            let mut mine = self.here.validate(&asked, Some(&was))?;
            if !asked["incoming"].is_null() {
                record::retire(&mut mine, &was);
            }
            let mirrored = match &other {
                None => None,
                Some(there) => Some((there, self.turned(tree, there, &asked)?)),
            };
            self.here.store(tree, &mine.kept)?;
            let mut there_view = Json::Null;
            if let Some((there, checked)) = &mirrored {
                there.store(tree, &checked.kept)?;
                there_view = there.view(&checked.kept);
            }
            let shown = sides
                .iter()
                .filter(|one| !asked[**one]["keys"].is_null())
                .map(|one| (one.to_string(), asked[*one]["keys"].clone()))
                .collect();
            Ok(json!({ "ok": true, "trust": self.here.view(&mine.kept),
                       "there": there_view, "rotated": sides,
                       "shown": shown_or_null(shown) }))
        })
    }

    // The other realm's record with the same new keys, its sides the other
    // way round.
    fn turned(
        &self,
        tree: &Directory,
        there: &Book<'_>,
        asked: &Json,
    ) -> Done<Checked> {
        let ours = self.here.ours();
        let Some(theirs) = there.one(tree, &ours) else {
            return wrong(
                codes::STS_KRB_0241,
                format!(
                    "realm \"{}\" holds no trust with {ours} to rotate; pair \
                     the two first",
                    there.id
                ),
            );
        };
        let mut swapped = Map::new();
        for (from, to) in [("outgoing", "incoming"), ("incoming", "outgoing")] {
            if !asked[from].is_null() && !theirs.kept.record[to].is_null() {
                swapped.insert(to.into(), asked[from].clone());
            }
        }
        let swapped = Json::Object(swapped);
        let mut out = there.validate(&swapped, Some(&theirs.kept))?;
        if !swapped["incoming"].is_null() {
            record::retire(&mut out, &theirs.kept);
        }
        Ok(out)
    }

    /// `mirror()`: the matching record on the other trust realm, for one
    /// held here.
    fn mirror(&self, partner: &str) -> Done {
        self.write(|tree| {
            let mine = self.here.held(tree, partner)?.kept;
            let r = &mine.record;
            let there = self
                .other(&text(r.get("partnerTrustRealm")))
                .filter(|_| r["type"] == json!("trust-realm"));
            let Some(there) = there else {
                return wrong(
                    codes::STS_KRB_0241,
                    "only a trust with another trust realm of this service \
                     can be paired from here; an external partner's \
                     administrator writes their side",
                );
            };
            let ours = self.here.ours();
            let mut input = json!({
                "incoming": Book::given(&mine, "outgoing"),
                "outgoing": Book::given(&mine, "incoming"),
            });
            let theirs = there.one(tree, &ours);
            if theirs.is_none() {
                input["partnerRealm"] = json!(ours);
                input["type"] = json!("trust-realm");
                input["partnerTrustRealm"] = json!(self.here.id);
                input["enabled"] = json!(r["enabled"] != json!(false));
                for name in ["attributes", "enctypes", "claimsTransformation"] {
                    input[name] = r[name].clone();
                }
            }
            let was = theirs.as_ref().map(|one| &one.kept);
            let checked = there.validate(&input, was)?;
            there.store(tree, &checked.kept)?;
            Ok(json!({ "ok": true, "here": self.here.view(&mine),
                       "there": there.view(&checked.kept),
                       "created": theirs.is_none(), "otherRealm": there.id }))
        })
    }

    /// `kerberosTrustsAction()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act(&self) -> Answered {
        let (action, body) = (self.asked.action, self.asked.body);
        let otherwise = codes::STS_ADMIN_0859;
        let refuse = |why: String| acted(no(otherwise, why), otherwise);
        if !ACTIONS.contains(&action) {
            return refuse(format!(
                "Unknown action \"{action}\". There are {}: {}.",
                sts_registers::js::number_word(ACTIONS.len()),
                ACTIONS.join(", ")
            ));
        }
        let partner = said(body, "partnerRealm").trim().to_string();
        let other = said(body, "otherRealm");
        let named = !partner.is_empty()
            && self
                .family
                .shared
                .door
                .dir()
                .with(|tree| self.here.one(tree, &partner).is_some());
        let both = action == "pair" && !other.is_empty();
        if action != "add" && !both && !named {
            let which = match partner.is_empty() {
                true => "none unnamed".to_string(),
                false => format!("none with {partner}"),
            };
            return refuse(format!(
                "{action} names a trust by partnerRealm, and this realm \
                 holds {which}."
            ));
        }
        if action == "remove" && said(body, "confirm") != partner {
            let code = codes::STS_ADMIN_0860;
            let why = format!(
                "Removing a trust takes its keys with it, so it is confirmed \
                 by typing the partner realm, {partner}, into confirm."
            );
            return acted(no(code, why), code);
        }
        let (done, detail) = match action {
            "add" => (
                self.add(&input_of(body, None)),
                format!("added a trust with {partner}"),
            ),
            "update" => {
                let done = self.update(&partner, |was| {
                    let mut input = input_of(body, Some(was));
                    if let Some(all) = input.as_object_mut() {
                        all.remove("partnerRealm");
                    }
                    input
                });
                (done, format!("changed the trust with {partner}"))
            }
            "enable" | "disable" => {
                let on = action == "enable";
                let done = self.update(&partner, |_| json!({ "enabled": on }));
                (done, format!("{action}d the trust with {partner}"))
            }
            "rotate-key" => {
                let mut given = json!({
                    "side": body["side"], "mirror": body["mirror"],
                });
                if source_of(body) == "password" {
                    given["password"] = json!(said(body, "password"));
                }
                let done = self.rotate(&partner, &given);
                let detail = done.as_ref().map_or(String::new(), |done| {
                    let rotated: Vec<&str> = done["rotated"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Json::as_str)
                        .collect();
                    let on = match done["there"].is_null() {
                        true => "",
                        false => ", on both realms",
                    };
                    format!(
                        "rotated the {} key(s) of the trust with {partner}{on}",
                        rotated.join(" and ")
                    )
                });
                (done, detail)
            }
            "remove" => (
                self.remove(&partner),
                format!("removed the trust with {partner}"),
            ),
            _ if both => (
                self.pair(&other, &pair_input(body)),
                format!("paired this realm with trust realm {other}"),
            ),
            _ => {
                let done = self.mirror(&partner);
                let detail = done.as_ref().map_or(String::new(), |done| {
                    let what = match done["created"] == json!(true) {
                        true => "wrote",
                        false => "matched the keys of",
                    };
                    format!(
                        "{what} the record for this realm in trust realm {}, \
                         pairing the trust with {partner}",
                        said(done, "otherRealm")
                    )
                });
                (done, detail)
            }
        };
        self.answer(action, &partner, &other, (done, detail))
    }

    fn answer(
        &self,
        action: &str,
        partner: &str,
        other: &str,
        (done, detail): (Done, String),
    ) -> Answered {
        let mut body = match done {
            Ok(body) => body,
            Err(errors) => {
                let code =
                    errors.first().map_or(codes::STS_ADMIN_0859, |one| one.0);
                let errors: Vec<String> =
                    errors.into_iter().map(|(_, why)| why).collect();
                return Answered {
                    status: 400,
                    body: json!({ "ok": false, "errors": errors }),
                    code: Some(code),
                };
            }
        };
        let actor = self.asked.caller.map_or("admin-api", |c| c.name.as_str());
        let target = if partner.is_empty() { other } else { partner };
        // The trust and the act, never a key or a password.
        self.family.shared.deps.audit.audit(&json!({
            "action": format!("krb5.trust.{action}"), "actor": actor,
            "target": target, "protocol": "Kerberos", "channel": "http",
            "detail": format!("{detail} (via api)"),
        }));
        body["trustRealm"] = json!(self.here.id);
        body["action"] = json!(action);
        Answered::ok(body)
    }

    // `health()`: what an administrator should know about one trust.
    fn health(&self, tree: &Directory, view: &Json) -> Vec<Json> {
        let mut out = Vec::new();
        let mut say = |kind: &str, level: &str, params: Json, text: &str| {
            let mut one = json!({ "kind": kind, "level": level,
                                  "text": text });
            if !params.is_null() {
                one["params"] = params;
            }
            out.push(one);
        };
        if view["enabled"] == json!(false) {
            say(
                "disabled",
                "bad",
                Json::Null,
                "Disabled: it refers nobody and accepts nothing; its keys \
                 are kept.",
            );
        }
        let attributes = view["attributes"].as_array().into_iter().flatten();
        if !attributes.into_iter().any(|a| *a == json!("quarantined")) {
            if self.product() && self.flag("krb5.requireSidFilteringInProduct")
            {
                say(
                    "unfilteredRefused",
                    "bad",
                    Json::Null,
                    &format!(
                        "Not quarantined, and this realm is in product mode \
                         with krb5.requireSidFilteringInProduct on: the trust \
                         is not used ({}).",
                        codes::STS_KRB_0229.as_str()
                    ),
                );
            } else {
                say(
                    "unfiltered",
                    "warn",
                    Json::Null,
                    "Not quarantined: SIDs of domains other than the \
                     partner's cross it as its boundary allows, and product \
                     mode will not use it while \
                     krb5.requireSidFilteringInProduct is on.",
                );
            }
        }
        if view["incoming"]["held"] == json!(true) {
            let kvno = &view["incoming"]["kvno"];
            say(
                "incomingHeld",
                "ok",
                json!({ "kvno": kvno.to_string() }),
                &format!(
                    "Incoming key held (kvno {kvno}): the partner's tickets \
                     are accepted."
                ),
            );
        } else {
            say(
                "incomingMissing",
                "warn",
                Json::Null,
                "No incoming key: no ticket from the partner is accepted \
                 (outbound only).",
            );
        }
        if view["outgoing"]["held"] != json!(true) {
            say(
                "outgoingMissing",
                "warn",
                Json::Null,
                "No outgoing key: nobody is referred to the partner (inbound \
                 only).",
            );
        }
        let suffixes: Vec<&str> = view["suffixes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Json::as_str)
            .collect();
        if suffixes.is_empty() {
            say(
                "unrouted",
                "warn",
                Json::Null,
                "Routes no DNS suffix: a service name is never referred to \
                 the partner, only a realm named outright.",
            );
        } else {
            let suffixes = suffixes.join(", ");
            say(
                "routed",
                "ok",
                json!({ "suffixes": suffixes }),
                &format!("Routes {suffixes}."),
            );
        }
        let realm = said(view, "partnerTrustRealm");
        if view["type"] == json!("trust-realm") && !realm.is_empty() {
            let theirs = self
                .other(&realm)
                .and_then(|book| book.one(tree, &self.here.ours()));
            let named = json!({ "realm": realm });
            match theirs {
                Some(_) => say(
                    "paired",
                    "ok",
                    named,
                    &format!(
                        "Trust realm \"{realm}\" holds the matching record."
                    ),
                ),
                None => say(
                    "unpaired",
                    "warn",
                    named,
                    &format!(
                        "Trust realm \"{realm}\" holds no record for this \
                         realm: Pair writes it."
                    ),
                ),
            }
        }
        out
    }

    fn flag(&self, key: &str) -> bool {
        self.family.shared.deps.settings.value_of(key).as_bool()
    }

    fn product(&self) -> bool {
        let mode = self.family.shared.deps.mode.clone();
        KdcRules(mode).requires_sid_filtering_on_trusts()
    }

    fn decorated(&self, tree: &Directory, mut view: Json) -> Json {
        let changed = record::SIDES
            .iter()
            .filter_map(|side| view[*side]["setAt"].as_str())
            .max()
            .map(str::to_string);
        view["health"] = json!(self.health(tree, &view));
        view["enctypeNames"] = named(&view["enctypes"]);
        view["lastKeyChangeAt"] = json!(changed);
        view
    }

    /// `kerberosTrustsJson()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn page(&self) -> Json {
        let parts = &self.family.shared.deps;
        let contexts = &self.family.principals.contexts;
        let ctx = self.family.principals.realm(&self.here.id);
        let on = contexts.enabled_in(&self.here.id);
        let wanted = match self.asked.query.get("trust") {
            Some(Json::Array(all)) => text(all.first()),
            other => text(other),
        };
        let wanted = wanted.trim();
        // The copy is as old as its last use: it has what this process wrote,
        // and not what a unit of work committed since.
        self.family.shared.door.refresh();
        // Decorated after the page is cut: a record's health reads the other
        // realm's.
        let (total, shown, paging, one) =
            self.family.shared.door.dir().with(|tree| {
                let all: Vec<Json> = match on {
                    true => self.here.all(tree),
                    false => Vec::new(),
                }
                .iter()
                .map(|read| self.here.view(&read.kept))
                .collect();
                let (shown, paging, _) =
                    page_of(self.asked, "trusts", "trusts", &all);
                let shown: Vec<Json> = shown
                    .into_iter()
                    .map(|view| self.decorated(tree, view))
                    .collect();
                let one = all
                    .iter()
                    .find(|v| v["partnerRealm"] == json!(wanted))
                    .map(|v| self.decorated(tree, v.clone()));
                (all.len(), shown, paging, one)
            });
        let others: Vec<Json> = parts
            .registry
            .list()
            .iter()
            .filter(|r| r.id != self.here.id && contexts.enabled_in(&r.id))
            .map(|r| {
                json!({ "id": r.id,
                        "kerberosRealm": contexts.name_of(&r.id) })
            })
            .collect();
        let sources: &[&str] = match self.passwords_allowed() {
            true => &["password", "generate"],
            false => &["generate"],
        };
        let known: Vec<&str> = record::ATTRIBUTE_BITS
            .iter()
            .map(|(name, _)| *name)
            .collect();
        let contradictions: Vec<Json> = record::CONTRADICTIONS
            .iter()
            .map(|[a, b, why]| json!({ "a": a, "b": b, "why": why }))
            .collect();
        let requires: Vec<Json> = record::REQUIRES
            .iter()
            .map(|[a, needs, why]| {
                json!({ "attribute": a, "needs": needs, "why": why })
            })
            .collect();
        let unknown = if one.is_none() { wanted } else { "" };
        json!({
            "realm": ctx.kerberos.realm, "trustRealm": self.here.id,
            "kerberos": super::admin::realm_state(self.family, &ctx),
            "trusts": shown, "total": total, "trustsPaging": paging,
            "trust": one, "unknownTrust": unknown,
            "product": self.product(),
            "form": {
                "attributes": known,
                "defaultAttributes": record::DEFAULT_ATTRIBUTES,
                "contradictions": contradictions, "requires": requires,
                "types": record::TYPES,
                "directions": ["bidirectional", "inbound", "outbound"],
                "keySources": sources,
                "enctypes": named(&json!(ctx.kerberos.etypes)),
                "defaultEnctypes": record::DEFAULT_ENCTYPES,
                "claimsTransformations": record::CLAIMS_TRANSFORMATIONS,
                "minPasswordLength": record::MIN_PASSWORD_LENGTH,
                "trustRealms": others,
            },
            "settings": {
                "crossRealmClassicDelegation":
                    self.flag("krb5.crossRealmClassicDelegation"),
                "requireSidFilteringInProduct":
                    self.flag("krb5.requireSidFilteringInProduct"),
                "maxReferralHops": self.here.number("krb5.maxReferralHops"),
                "trustKeyGraceSeconds":
                    self.here.number("krb5.trustKeyGraceSeconds"),
                "graceSeconds": self.here.grace(),
            },
            "actions": ACTIONS,
        })
    }
}

// What `pair` is given for the two records it writes.
fn pair_input(body: &Json) -> Json {
    let input = input_of(body, None);
    let mut out = json!({
        "direction": match said(body, "direction").as_str() {
            "inbound" => "incoming",
            "outbound" => "outgoing",
            _ => "both",
        },
    });
    if source_of(body) == "password" {
        out["password"] = json!(said(body, "password"));
    }
    for name in ["attributes", "enctypes", "suffixes"] {
        if let Some(value) = input.get(name) {
            out[name] = value.clone();
        }
    }
    if let Some(suffixes) = list_of(body.get("partnerSuffixes")) {
        out["partnerSuffixes"] = json!(suffixes);
    }
    out
}

fn shown_or_null(shown: Map<String, Json>) -> Json {
    match shown.is_empty() {
        true => Json::Null,
        false => Json::Object(shown),
    }
}

/// The enctypes by number and name.
fn named(etypes: &Json) -> Json {
    let all = etypes.as_array().into_iter().flatten();
    all.filter_map(Json::as_i64)
        .map(|id| json!({ "id": id, "name": etype_name(id) }))
        .collect()
}
