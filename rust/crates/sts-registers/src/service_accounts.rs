// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! SERVICE ACCOUNTS (`common/service_accounts.ts`, #221): a person entry
//! with a flag, who owns it, and where its password is pushed.
//!
//! ONCE A SERVICE ACCOUNT, ALWAYS ONE. The flag is never cleared; the owners
//! are never all taken away once there was one; and nobody takes themselves
//! off the owners, nor the only group they own the account through.
//!
//! The rotation of the password, and what a remote PEP's identity becomes,
//! are not here: nothing in this runtime rotates one yet.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use serde_json::{json, Value};
use sts_core::errors::{codes, ErrorCode};

use crate::applications::secrets::js_number;
use crate::js;
use crate::port::{Marked, PolicyRefusal, ServiceAccounts};

/// The most owners an account names; more are a group.
pub const MAX_OWNERS: usize = 25;
const MAX_SECRET_NAME: usize = 512;
/// The largest time a date can be, in milliseconds.
const MAX_TIME_MS: f64 = 8.64e15;
/// How much of what was sent a refusal repeats.
const SHOWN: usize = 128;
const SHOWN_NAME: usize = 64;

/// What the flag and its facts are written as.
pub const ATTRIBUTES: [&str; 13] = [
    "stsServiceAccount",
    "stsServiceAccountOwner",
    "stsSecretDestination",
    "stsSecretName",
    "stsPasswordRotatedAt",
    "stsPreviousPassword",
    "stsPreviousPasswordExpires",
    "stsRotationFailures",
    "stsRotationLastError",
    "stsRotationLastAttempt",
    "stsOwnerProtected",
    "stsServiceAccountPolicy",
    "stsRotationTarget",
];

/// An entry, as [`ServiceAccountDirectory::read`] finds it; the values are
/// [`ATTRIBUTES`]' alone, by their names in lower case.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Held {
    pub person: bool,
    pub dn: String,
    pub username: String,
    pub values: BTreeMap<String, Vec<String>>,
}

impl Held {
    fn all(&self, name: &str) -> &[String] {
        let held = self.values.get(&name.to_lowercase());
        held.map(Vec::as_slice).unwrap_or_default()
    }

    fn one(&self, name: &str) -> &str {
        self.all(name).first().map_or("", String::as_str)
    }

    fn flagged(&self) -> bool {
        self.person && typed_true(self.one("stsServiceAccount"))
    }

    fn owners(&self) -> Vec<String> {
        let held = self.all("stsServiceAccountOwner").iter();
        held.map(|one| js::trim(one).to_string())
            .filter(|one| !one.is_empty())
            .collect()
    }
}

/// An owner, resolved: `kind` is `person`, `group` or '' for neither.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Owner {
    pub kind: &'static str,
    pub dn: String,
    pub name: String,
}

/// What of the realm's directory a service account is kept in.
pub trait ServiceAccountDirectory: Send + Sync {
    /// The entry a username, a DN or a subject names.
    fn read(&self, key: &str) -> Option<Held>;
    /// Each of [`ATTRIBUTES`] named here written whole, an empty list
    /// cleared, and the auxiliary class kept with the flag. False where the
    /// DN is nobody's or the write was refused.
    fn write(&self, dn: &str, changes: &[(&str, Vec<String>)]) -> bool;
    /// The realm's service accounts, by username.
    fn names(&self) -> Vec<String>;
    /// The person or the group a DN, a username, a subject or a group's
    /// name is.
    fn resolve_owner(&self, value: &str) -> Owner;
    /// The service accounts any of these DNs owns, by username.
    fn owned_by(&self, dns: &[String]) -> Vec<String>;
}

/// The realm's service-account policy, as far as a write asks it.
pub trait ServiceAccountRules: Send + Sync {
    /// `writeRefusal(attributes)`.
    fn write_refusal(&self, attributes: &Value) -> Option<PolicyRefusal>;
    /// `requiresOwner(profileForReference(reference, holder))`.
    fn requires_owner(&self, reference: &str, holder: &str) -> bool;
    /// `allowsDoor('browser', profileForReference(reference, holder))`.
    fn allows_browser(&self, reference: &str, holder: &str) -> bool;
}

/// Whether a DN is a push destination of the realm; `None` where nothing in
/// this process can say, which refuses.
pub trait Destinations: Send + Sync {
    fn is_one(&self, dn: &str) -> Option<bool>;
}

/// Who a caller is as an owner: their DN, and every DN that makes something
/// theirs (`ownership.identityOf()`).
pub type WhoOwns = Arc<dyn Fn(&str) -> (String, Vec<String>) + Send + Sync>;

/// What the register is made of.
pub struct ServiceAccountDeps {
    pub directory: Arc<dyn ServiceAccountDirectory>,
    pub rules: Arc<dyn ServiceAccountRules>,
    pub destinations: Arc<dyn Destinations>,
}

/// The register.
pub struct ServiceAccountRegister {
    deps: ServiceAccountDeps,
    // The ownership register asks this one what a person owns, so it is
    // made first and told who a caller is afterwards.
    who_owns: OnceLock<WhoOwns>,
}

/// The owners checked, and the destination with the secret's name there.
struct Checked {
    owners: Vec<Owner>,
    destination: String,
    secret_name: String,
}

fn typed_true(value: &str) -> bool {
    value.eq_ignore_ascii_case("TRUE")
}

fn no(code: ErrorCode, why: String) -> Marked {
    Marked {
        value: json!({ "ok": false, "errors": [why] }),
        code: Some(code),
    }
}

// Whether a body's member says yes.
fn says_yes(value: Option<&Value>) -> bool {
    let text = js::unless_null(value);
    let text = js::trim(&text).to_lowercase();
    ["true", "on", "1", "yes"].contains(&text.as_str())
}

// A DN as it is compared.
fn dn_key(dn: &str) -> String {
    let parts: Vec<&str> = js::trim(dn).split(',').map(js::trim).collect();
    parts.join(",").to_lowercase()
}

// `body.owners`: one, a list, or a text of one to a line.
fn owners_given(body: &Value) -> Vec<String> {
    let given = match body.get("owners") {
        None | Some(Value::Null) => return Vec::new(),
        Some(Value::Array(all)) => all.clone(),
        Some(one) => vec![one.clone()],
    };
    given
        .iter()
        .flat_map(|one| {
            let text = js::unless_null(Some(one));
            text.lines()
                .map(|line| js::trim(line).to_string())
                .collect::<Vec<_>>()
        })
        .filter(|line| !line.is_empty())
        .collect()
}

// A number as JSON writes it: no fraction where there is none.
fn whole(n: f64) -> Value {
    if n.fract() == 0.0 {
        json!(n as i64)
    } else {
        json!(n)
    }
}

fn count_from(value: &str) -> Value {
    let n = js_number(value);
    whole(if n.is_finite() { n } else { 0.0 })
}

fn time_from(value: &str) -> Value {
    let n = js_number(value);
    let dated = n.is_finite() && n.abs() <= MAX_TIME_MS;
    whole(if dated { n } else { 0.0 })
}

impl ServiceAccountRegister {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(deps: ServiceAccountDeps) -> ServiceAccountRegister {
        ServiceAccountRegister {
            deps,
            who_owns: OnceLock::new(),
        }
    }

    /// Says who a caller is, once the ownership register is made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn callers_are(&self, who: WhoOwns) {
        if self.who_owns.set(who).is_err() {
            tracing::debug!("service_accounts: the callers were known.");
        }
    }

    fn read(&self, username: &str) -> Option<Held> {
        let name = js::trim(username);
        if name.is_empty() {
            return None;
        }
        self.deps.directory.read(name)
    }

    fn facts(&self, held: &Held) -> Value {
        // One that names nobody now is kept, with no kind, so the page can
        // say so and a save can take it off.
        let owners: Vec<Value> = held
            .owners()
            .into_iter()
            .map(|dn| {
                let owner = self.deps.directory.resolve_owner(&dn);
                if owner.kind.is_empty() {
                    json!({ "dn": dn, "kind": "", "name": "" })
                } else {
                    json!({ "dn": owner.dn, "kind": owner.kind,
                            "name": owner.name })
                }
            })
            .collect();
        let policy = held.one("stsServiceAccountPolicy");
        let target = js::trim(held.one("stsRotationTarget")).to_lowercase();
        let target = if target == "database-login" {
            target
        } else {
            String::new()
        };
        json!({
            "username": held.username, "dn": held.dn, "serviceAccount": true,
            "owners": owners,
            "destination": held.one("stsSecretDestination"),
            "secretName": held.one("stsSecretName"),
            "rotatedAt": held.one("stsPasswordRotatedAt"),
            "previousPasswordExpires":
                time_from(held.one("stsPreviousPasswordExpires")),
            "rotation": {
                "failures": count_from(held.one("stsRotationFailures")),
                "lastError": held.one("stsRotationLastError"),
                "lastAttempt": time_from(held.one("stsRotationLastAttempt")),
            },
            "ownerProtected": typed_true(held.one("stsOwnerProtected")),
            "policy": js::trim(policy).to_lowercase(), "target": target,
        })
    }

    // The owners, the destination and the secret's name, before anything
    // is written. `own` is the account's DN, '' while there is none.
    fn checked(&self, body: &Value, own: &str) -> Result<Checked, Marked> {
        let mut owners: Vec<Owner> = Vec::new();
        for given in owners_given(body) {
            let owner = self.deps.directory.resolve_owner(&given);
            if owner.kind.is_empty() {
                return Err(no(
                    codes::STS_SVCACCT_0024,
                    format!(
                        "\"{}\" is neither a person nor a group in this \
                         realm, so it cannot own a service account.",
                        js::slice_utf16(&given, SHOWN)
                    ),
                ));
            }
            if owner.dn.to_lowercase() == own.to_lowercase() {
                return Err(no(
                    codes::STS_SVCACCT_0025,
                    "A service account cannot own itself: the owner is who \
                     answers for it."
                        .into(),
                ));
            }
            let key = dn_key(&owner.dn);
            if !owners.iter().any(|one| dn_key(&one.dn) == key) {
                owners.push(owner);
            }
        }
        if owners.len() > MAX_OWNERS {
            return Err(no(
                codes::STS_SVCACCT_0031,
                format!(
                    "A service account may name at most {MAX_OWNERS} \
                     owners, and {} were given. Make a group of them and \
                     name the group.",
                    owners.len()
                ),
            ));
        }
        // The policy is the one the caller is about to write, else the one
        // on the entry, whether or not it is an account yet.
        let reference = match body.get("policy") {
            None | Some(Value::Null) => self
                .read(own)
                .map(|held| held.one("stsServiceAccountPolicy").to_string())
                .unwrap_or_default(),
            Some(named) => js::string(named),
        };
        if owners.is_empty() && self.deps.rules.requires_owner(&reference, own)
        {
            return Err(no(
                codes::STS_SVCACCT_0023,
                "This realm's service-account policy requires an owner — a \
                 person or a group answerable for the account. Name at \
                 least one in `owners`."
                    .into(),
            ));
        }
        let (destination, secret_name) = self.pushed_to(body)?;
        Ok(Checked {
            owners,
            destination,
            secret_name,
        })
    }

    fn pushed_to(&self, body: &Value) -> Result<(String, String), Marked> {
        let said =
            |name: &str| js::trim(&js::unless_null(body.get(name))).to_string();
        let (destination, name) = (said("destination"), said("secretName"));
        if destination.is_empty() != name.is_empty() {
            return Err(no(
                codes::STS_SVCACCT_0026,
                "A push destination and the secret's name there go together: \
                 name both, or neither."
                    .into(),
            ));
        }
        if name.encode_utf16().count() > MAX_SECRET_NAME
            || name.chars().any(|c| c.is_control() || js::is_space(c))
        {
            return Err(no(
                codes::STS_SVCACCT_0028,
                format!(
                    "The secret's name must be at most {MAX_SECRET_NAME} \
                     characters with no spaces or control characters."
                ),
            ));
        }
        if destination.is_empty() {
            return Ok((destination, name));
        }
        let shown = js::slice_utf16(&destination, SHOWN);
        match self.deps.destinations.is_one(&destination) {
            Some(true) => Ok((destination, name)),
            None => Err(no(
                codes::STS_SVCACCT_0029,
                format!(
                    "The push destination register is not loaded in this \
                     process, so \"{shown}\" cannot be checked."
                ),
            )),
            Some(false) => Err(no(
                codes::STS_SVCACCT_0029,
                format!(
                    "\"{shown}\" is not a push destination in this realm. A \
                     destination is an application entry registered under \
                     Directory → Secret destinations."
                ),
            )),
        }
    }

    /// `ownerChangeRefusal(before, after, caller)`: rules 2 and 3 of the
    /// head of this file.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owner_change_refusal(
        &self,
        before: &[String],
        after: &[String],
        caller: &str,
    ) -> Option<Marked> {
        let keys = |all: &[String]| -> Vec<String> {
            let folded = all.iter().map(|dn| dn_key(dn));
            folded.filter(|key| !key.is_empty()).collect()
        };
        let (was, now) = (keys(before), keys(after));
        if !was.is_empty() && now.is_empty() {
            return Some(no(
                codes::STS_SVCACCT_0061,
                "A service account always keeps at least one owner once it \
                 has one: this change would take away the last. Add another \
                 owner first, then remove this one."
                    .into(),
            ));
        }
        let who = js::trim(caller);
        if who.is_empty() {
            return None;
        }
        let (dn, through) = match self.who_owns.get() {
            Some(asked) => asked(who),
            None => (String::new(), Vec::new()),
        };
        let mut own = keys(&[dn]);
        if who.find('=').is_some_and(|at| at > 0) {
            own.push(dn_key(who));
        }
        let gone = |key: &&String| !now.contains(key);
        if was.iter().filter(gone).any(|key| own.contains(key)) {
            return Some(no(
                codes::STS_SVCACCT_0062,
                "An owner cannot remove themselves from a service account's \
                 owners. Another administrator may."
                    .into(),
            ));
        }
        let mut mine = keys(&through);
        mine.extend(own);
        let owns = |all: &[String]| all.iter().any(|key| mine.contains(key));
        if owns(&was) && !owns(&now) {
            return Some(no(
                codes::STS_SVCACCT_0063,
                "This would take off the only group through which you own \
                 this service account, and an owner cannot remove \
                 themselves. Another administrator may."
                    .into(),
            ));
        }
        None
    }

    fn unwritten(dn: &str) -> Marked {
        no(
            codes::STS_SVCACCT_0027,
            format!("The directory would not write {dn}."),
        )
    }

    /// `set(username, given, { caller })`: `{ ok, account, changed,
    /// username }`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    fn changed_by(&self, username: &str, body: &Value, caller: &str) -> Marked {
        let Some(held) = self.read(username) else {
            return no(
                codes::STS_SVCACCT_0021,
                format!(
                    "There is nobody called \"{}\" in this realm's directory.",
                    js::slice_utf16(username, SHOWN_NAME)
                ),
            );
        };
        if !held.person {
            return no(
                codes::STS_SVCACCT_0022,
                format!(
                    "{} is not a person entry. A service account is a person \
                     entry with a flag; an application is already a \
                     non-human identity of its own kind.",
                    held.dn
                ),
            );
        }
        let was = held.flagged();
        let wanted = says_yes(body.get("serviceAccount"));
        if was && !wanted {
            return no(
                codes::STS_SVCACCT_0060,
                format!(
                    "{} is a service account, and a service account cannot \
                     be made an ordinary person again. Delete the entry to \
                     end the account.",
                    held.username
                ),
            );
        }
        if !wanted {
            let clear: Vec<(&str, Vec<String>)> =
                ATTRIBUTES.iter().map(|name| (*name, Vec::new())).collect();
            if !self.deps.directory.write(&held.dn, &clear) {
                return Self::unwritten(&held.dn);
            }
            return Marked::plain(json!({ "ok": true, "account": null,
                "changed": false, "username": held.username }));
        }
        let before = if was { held.owners() } else { Vec::new() };
        if !before.is_empty() && owners_given(body).is_empty() {
            // Before the policy's own question, whose refusal would stand
            // in for this one.
            if let Some(none) = self.owner_change_refusal(&before, &[], caller)
            {
                return none;
            }
        }
        let checked = match self.checked(body, &held.dn) {
            Ok(checked) => checked,
            Err(refused) => return refused,
        };
        let owners: Vec<String> =
            checked.owners.into_iter().map(|one| one.dn).collect();
        if was {
            let refusal = self.owner_change_refusal(&before, &owners, caller);
            if let Some(refusal) = refusal {
                return refusal;
            }
        }
        let one = |value: String| {
            if value.is_empty() {
                Vec::new()
            } else {
                vec![value]
            }
        };
        let changes = [
            ("stsServiceAccount", vec!["TRUE".to_string()]),
            ("stsServiceAccountOwner", owners.clone()),
            ("stsSecretDestination", one(checked.destination)),
            ("stsSecretName", one(checked.secret_name)),
        ];
        if !self.deps.directory.write(&held.dn, &changes) {
            return Self::unwritten(&held.dn);
        }
        tracing::info!(
            "service_accounts: {} is {} a service account, owned by {}.",
            held.username,
            if was { "still" } else { "now" },
            if owners.is_empty() {
                "nobody".to_string()
            } else {
                owners.join("; ")
            }
        );
        Marked::plain(json!({ "ok": true, "account": self.of(&held.dn),
            "changed": !was, "username": held.username }))
    }

    fn not_one(username: &str) -> Marked {
        no(
            codes::STS_SVCACCT_0033,
            format!(
                "\"{}\" is not a service account in this realm, so it has no \
                 owners or destination to change.",
                js::slice_utf16(username, SHOWN_NAME)
            ),
        )
    }

    // The account as it stands, with these owners and this destination.
    fn rewritten(
        &self,
        facts: &Value,
        change: Value,
        caller: &str,
    ) -> Result<Marked, Marked> {
        let mut body = json!({ "serviceAccount": true,
            "owners": dns_of(facts), "destination": facts["destination"],
            "secretName": facts["secretName"] });
        for (name, value) in change.as_object().into_iter().flatten() {
            body[name] = value.clone();
        }
        let dn = js::unless_null(facts.get("dn"));
        let done = self.changed_by(&dn, &body, caller);
        if done.value["ok"] == json!(true) {
            Ok(done)
        } else {
            Err(done)
        }
    }

    /// `addOwner(username, owner, { caller })`.
    #[tracing::instrument(level = "debug", skip(self))]
    fn add_owner(&self, username: &str, owner: &str, caller: &str) -> Marked {
        let facts = self.of(username);
        if facts.is_null() {
            return Self::not_one(username);
        }
        let before = dns_of(&facts);
        let mut owners = before.clone();
        owners.push(owner.to_string());
        let change = json!({ "owners": owners });
        match self.rewritten(&facts, change, caller) {
            Ok(mut done) => {
                let after = dns_of(&done.value["account"]).len();
                done.value["changed"] = json!(after != before.len());
                done
            }
            Err(refused) => refused,
        }
    }

    /// `removeOwner(username, owner, { caller })`: by its DN.
    #[tracing::instrument(level = "debug", skip(self))]
    fn remove_owner(
        &self,
        username: &str,
        owner: &str,
        caller: &str,
    ) -> Marked {
        let facts = self.of(username);
        if facts.is_null() {
            return Self::not_one(username);
        }
        let before = dns_of(&facts);
        let wanted = dn_key(owner);
        let kept: Vec<&String> =
            before.iter().filter(|dn| dn_key(dn) != wanted).collect();
        if kept.len() == before.len() {
            return no(
                codes::STS_SVCACCT_0032,
                format!(
                    "\"{}\" is not one of {}'s owners.",
                    js::slice_utf16(owner, SHOWN),
                    js::unless_null(facts.get("username"))
                ),
            );
        }
        match self.rewritten(&facts, json!({ "owners": kept }), caller) {
            Ok(mut done) => {
                done.value["changed"] = json!(true);
                done
            }
            Err(refused) => refused,
        }
    }

    /// `setDestination(username, destination, secretName)`.
    #[tracing::instrument(level = "debug", skip(self))]
    fn pushed_to_now(
        &self,
        username: &str,
        destination: &str,
        secret_name: &str,
    ) -> Marked {
        let facts = self.of(username);
        if facts.is_null() {
            return Self::not_one(username);
        }
        let change = json!({ "destination": js::trim(destination),
                             "secretName": js::trim(secret_name) });
        match self.rewritten(&facts, change, "") {
            Ok(mut done) => {
                let now = &done.value["account"];
                let changed = now["destination"] != facts["destination"]
                    || now["secretName"] != facts["secretName"];
                done.value["changed"] = json!(changed);
                done
            }
            Err(refused) => refused,
        }
    }

    /// `names()`: the realm's service accounts, by username.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn names(&self) -> Vec<String> {
        self.deps.directory.names()
    }

    /// `policyReference(username)`: the profile the account names, or ''.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn policy_reference(&self, username: &str) -> String {
        let held = self.read(username).filter(Held::flagged);
        held.map(|h| js::trim(h.one("stsServiceAccountPolicy")).to_lowercase())
            .unwrap_or_default()
    }
}

fn dns_of(facts: &Value) -> Vec<String> {
    let owners = facts["owners"].as_array().into_iter().flatten();
    owners.map(|one| js::unless_null(one.get("dn"))).collect()
}

impl ServiceAccounts for ServiceAccountRegister {
    fn write_refusal(&self, fields: &Value) -> Option<PolicyRefusal> {
        self.deps.rules.write_refusal(fields)
    }

    fn check(&self, body: &Value, existing: &str) -> Marked {
        match self.checked(body, existing) {
            Ok(checked) => {
                let owners: Vec<Value> = checked
                    .owners
                    .iter()
                    .map(|one| {
                        json!({ "dn": one.dn, "kind": one.kind,
                                "name": one.name })
                    })
                    .collect();
                Marked::plain(json!({ "ok": true, "owners": owners,
                    "destination": checked.destination,
                    "secretName": checked.secret_name }))
            }
            Err(refused) => refused,
        }
    }

    fn set(&self, username: &str, change: &Value) -> Value {
        self.changed_by(username, change, "").value
    }

    fn set_by(&self, username: &str, change: &Value, caller: &str) -> Marked {
        self.changed_by(username, change, caller)
    }

    fn change_owner(
        &self,
        username: &str,
        owner: &str,
        add: bool,
        caller: &str,
    ) -> Marked {
        if add {
            self.add_owner(username, owner, caller)
        } else {
            self.remove_owner(username, owner, caller)
        }
    }

    fn set_destination(
        &self,
        username: &str,
        destination: &str,
        secret_name: &str,
    ) -> Marked {
        self.pushed_to_now(username, destination, secret_name)
    }

    fn refuses_browser(&self, username: &str) -> bool {
        self.read(username)
            .filter(Held::flagged)
            .is_some_and(|held| {
                let named = held.one("stsServiceAccountPolicy");
                !self.deps.rules.allows_browser(named, &held.username)
            })
    }

    fn list(&self) -> Vec<Value> {
        let mut names = self.deps.directory.names();
        names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        let all = names.iter().map(|name| self.of(name));
        all.filter(|facts| !facts.is_null()).collect()
    }

    fn of(&self, name: &str) -> Value {
        match self.read(name).filter(Held::flagged) {
            Some(held) => self.facts(&held),
            None => Value::Null,
        }
    }

    fn set_owner_protected(&self, name: &str, flag: bool) -> Marked {
        let facts = self.of(name);
        if facts.is_null() {
            return Self::not_one(name);
        }
        let username = facts["username"].clone();
        if facts["ownerProtected"] == json!(flag) {
            return Marked::plain(json!({ "ok": true, "account": facts,
                "changed": false, "username": username }));
        }
        let dn = js::unless_null(facts.get("dn"));
        let value = if flag {
            vec!["TRUE".into()]
        } else {
            Vec::new()
        };
        let change = [("stsOwnerProtected", value)];
        if !self.deps.directory.write(&dn, &change) {
            return Self::unwritten(&dn);
        }
        Marked::plain(json!({ "ok": true, "account": self.of(&dn),
            "changed": true, "username": username }))
    }

    fn owned_by_any(&self, dns: &[String]) -> bool {
        !self.deps.directory.owned_by(dns).is_empty()
    }

    fn owned_by(&self, dns: &[String]) -> Vec<Value> {
        let names = self.deps.directory.owned_by(dns);
        let all = names.iter().map(|name| self.of(name));
        all.filter(|facts| !facts.is_null()).collect()
    }

    fn is_service_account_name(&self, name: &str) -> bool {
        self.read(name).is_some_and(|held| held.flagged())
    }
}
