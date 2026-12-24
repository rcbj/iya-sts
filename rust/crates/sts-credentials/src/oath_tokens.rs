// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! PRE-PROVISIONED OATH TOKENS: THE INVENTORY (`common/oath_tokens.ts`,
//! #1955 P4). Every HOTP or TOTP key of a vendor's seed file
//! ([`crate::pskc`]), kept UNASSIGNED by `<vendor>/<serial>/<key id>` until
//! an administrator assigns it by its serial, or the person who was handed
//! it claims it with that serial and a code it shows now.
//!
//! Either way the secret becomes the person's credential of the token's
//! kind, the hardware token register records it with the evidence
//! `pskc-import`, and the row here keeps the description and DROPS the
//! secret: the person's entry holds it now, and nothing else should.
//!
//! **An assignment is taken once.** Two administrators, or an administrator
//! and a claim, on one node or two, must not put one secret on two people:
//! the token is reserved in the claim store before anything is installed,
//! and the row is read again under the reservation.
//!
//! **The person's entry is the master of an assigned token** (#2051), and
//! this row its index, by the register's own rule: the entry first, and a
//! row whose entry was not written says so and is written again by the job.
//!
//! **A wrong serial and a wrong code are one refusal**, so that a claim
//! cannot be used to learn which serials are in stock.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm_store::RealmMap;

use crate::credentials::Credentials;
use crate::hardware_tokens::{
    project, vendor_slug, Attested, Evidence, HardwareTokens, Holders, Loss,
    OnToken, Page, Recorder, Retire, StillLive, MOST_ROWS,
};
use crate::hotp::Hotp;
use crate::js;
use crate::ports::{AccountSignals, Environment, Keystore};
use crate::pskc::{Given, Protection, Seed, Seeds, Skipped};
use crate::totp::Totp;
use crate::Verdict;

/// The attribute of a person's entry that holds their assigned tokens.
pub const ATTRIBUTE: &str = "stsOathToken";
/// The store's handle.
pub const HANDLE: &str = "oath_tokens.inventory";
/// The claim a token is reserved under, and for how long: well past any
/// assignment, and the row says `assigned` from then on.
pub const ASSIGN_SCOPE: &str = "oath_tokens.assign";
pub const ASSIGN_TTL_MS: f64 = 86_400_000.0;

/// The credential types CAEP names a token's credential by.
const TOTP_CREDENTIAL_TYPE: &str = "app";
const HOTP_CREDENTIAL_TYPE: &str = "urn:iya:sts:credential-type:hotp-token";
const SECRET_LABEL: &str = "oath-token-secret";
const MOST_TEXT: usize = 128;

/// A refusal: its code and the sentence.
#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub code: ErrorCode,
    pub why: String,
}

// A hot path: a constructor.
pub(crate) fn refused(code: ErrorCode, why: impl Into<String>) -> Refused {
    Refused {
        code,
        why: why.into(),
    }
}

/// Why a token was not reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotTaken {
    /// Another assignment has it.
    Held,
    /// The claim store could not be asked.
    Unknown,
}

/// What a port answers later.
pub type Later<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The reservation of a token in the cluster's claim store. One whose
/// request is not committed is given back by whoever implements this.
pub trait Reserve: Send + Sync {
    fn take<'a>(&'a self, key: &'a str) -> Later<'a, Result<Json, NotTaken>>;
    fn release<'a>(&'a self, handle: &'a Json) -> Later<'a, ()>;
}

/// Who acts, and through which door.
#[derive(Debug, Clone, Default)]
pub struct Actor {
    pub name: String,
    pub via: String,
}

/// What an import did.
#[derive(Debug, Clone, Default)]
pub struct Imported {
    pub protection: &'static str,
    pub tokens: Vec<Json>,
    pub skipped: Vec<Json>,
}

/// What a claimed code spends: the next HOTP counter, or the TOTP step.
#[derive(Debug, Clone, Copy, Default)]
struct Spent {
    counter: Option<f64>,
    step: Option<f64>,
}

// A hot path: every field of every key of an import.
fn text(value: &str) -> String {
    let clean: String = value.chars().filter(|c| !c.is_control()).collect();
    clean.trim().chars().take(MOST_TEXT).collect()
}

// A hot path: every row of a list.
pub(crate) fn held(row: &Json, name: &str) -> String {
    js::string_or_empty(row.get(name))
}

/// `keyOf()`: `<vendor>/<serial>/<key id>`.
#[tracing::instrument(level = "trace")]
pub fn key_of(vendor: &str, serial: &str, key_id: &str) -> String {
    let or = |value: String, instead: &str| match value.is_empty() {
        true => instead.to_string(),
        false => value,
    };
    format!(
        "{}/{}/{}",
        or(vendor_slug(vendor), "unknown"),
        text(serial),
        or(text(key_id).replace('/', "-"), "1")
    )
}

/// `entryValueOf()`: what the entry of its holder says of a token, never
/// its secret.
#[tracing::instrument(level = "trace", skip(row))]
pub fn entry_value_of(key: &str, row: &Json) -> Json {
    let mut value = json!({ "key": key });
    for name in [
        "kind",
        "vendor",
        "serial",
        "model",
        "keyId",
        "issuer",
        "status",
        "importedAt",
        "assignedAt",
        "assignedBy",
        "assignedVia",
        "retiredAt",
    ] {
        value[name] = json!(held(row, name));
    }
    value
}

/// What the inventory is built over.
pub struct Parts {
    pub env: Arc<dyn Environment>,
    /// The entries, read and written at [`ATTRIBUTE`].
    pub holders: Arc<dyn Holders>,
    pub recorder: Arc<dyn Recorder>,
    pub keystore: Arc<dyn Keystore>,
    pub signals: Arc<dyn AccountSignals>,
    pub credentials: Arc<Credentials>,
    pub reserve: Arc<dyn Reserve>,
    pub inventory: RealmMap<Json>,
}

/// The inventory.
pub struct OathTokens {
    p: Parts,
}

impl OathTokens {
    // A hot path: it runs once.
    pub fn new(parts: Parts) -> OathTokens {
        OathTokens { p: parts }
    }

    fn holder_of(&self, username: &str) -> String {
        self.p
            .holders
            .id_of(username)
            .unwrap_or_else(|e| {
                tracing::debug!("Caught in holder_of(): {e}");
                None
            })
            .unwrap_or_default()
    }

    fn name_of(&self, holder: &str) -> String {
        if holder.is_empty() {
            return String::new();
        }
        self.p
            .holders
            .name_of(holder)
            .unwrap_or_else(|e| {
                tracing::debug!("Caught in name_of(): {e}");
                None
            })
            .unwrap_or_default()
    }

    fn audit(
        &self,
        action: &str,
        actor: &str,
        target: &str,
        summary: String,
        detail: Json,
        code: Option<ErrorCode>,
    ) {
        let mut row = json!({
            "action": action, "actor": actor, "target": target,
            "outcome": if code.is_some() { "failure" } else { "success" },
            "summary": summary, "detail": detail,
        });
        if let Some(code) = code {
            row["errorCode"] = json!(code.as_str());
        }
        self.p.recorder.record(&row);
    }

    /// What a token's sealed secret is bound to: the realm and the token,
    /// so that one copied onto another row does not open there.
    fn binding(&self, key: &str) -> String {
        let realm = self.p.env.realm_id();
        let realm = if realm.is_empty() { "default" } else { &realm };
        format!("oath-token|{realm}|{key}")
    }

    /// `sealSecret()`: sealed where the key outlives the process, and as it
    /// is where it does not, by the rule a TOTP secret on an entry has.
    fn sealed(&self, secret: &str, key: &str) -> Option<(String, bool)> {
        if !self.p.keystore.persists() {
            return Some((secret.to_string(), false));
        }
        let binding = self.binding(key);
        self.p
            .keystore
            .seal_bound(secret, SECRET_LABEL, "cell", Some(&binding))
            .map(|sealed| (sealed, true))
    }

    fn opened(&self, key: &str, row: &Json) -> Option<String> {
        let secret = held(row, "secret");
        if secret.is_empty() || row["sealed"] != json!(true) {
            return Some(secret).filter(|one| !one.is_empty());
        }
        let bindings = [self.binding(key)];
        self.p
            .keystore
            .open_bound(&secret, SECRET_LABEL, &bindings)
            .filter(|one| !one.is_empty())
    }

    /// `importPskc()`: every HOTP and TOTP key of a seed file as an
    /// unassigned token. The audit row names how the file was protected,
    /// and never what opened it. It may take as long as the file's password
    /// derivation does, so the caller runs it off the request's thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn import(
        &self,
        source: &str,
        given: Given<'_>,
        actor: &Actor,
    ) -> Result<Imported, Refused> {
        let mut protection = None;
        let plain_refused = self.p.env.predicate("refusesPlaintextSeedFiles");
        let read = Seeds::parse(source).and_then(|seeds| {
            protection = Some(seeds.protection);
            let keys = seeds.open(given, plain_refused)?;
            Ok((keys, seeds.skipped))
        });
        let (keys, skipped) = match read {
            Ok(read) => read,
            Err(no) => {
                let (what, mut detail) =
                    ("A PSKC seed file ", json!({ "via": actor.via }));
                let how = match protection {
                    None => "was refused",
                    Some(one) => {
                        detail["protection"] = json!(one.as_str());
                        "did not open"
                    }
                };
                self.audit(
                    "oath-token.import",
                    &actor.name,
                    "",
                    format!("{what}{how}"),
                    detail,
                    Some(no.code),
                );
                return Err(refused(no.code, no.why));
            }
        };
        let protection = protection.map_or("", Protection::as_str);
        self.keep(keys, skipped, protection, actor)
    }

    fn keep(
        &self,
        keys: Vec<Seed>,
        skipped: Vec<Skipped>,
        protection: &'static str,
        actor: &Actor,
    ) -> Result<Imported, Refused> {
        let mut out = Imported {
            protection,
            tokens: Vec::new(),
            skipped: skipped
                .into_iter()
                .map(|one| {
                    json!({ "index": one.index, "serial": one.serial,
                            "keyId": one.key_id, "why": one.refusal.why })
                })
                .collect(),
        };
        let now = sts_core::time::iso_now();
        for one in keys {
            let key = key_of(&one.vendor, &one.serial, &one.key_id);
            if self.p.inventory.get(&key).is_some() {
                out.skipped.push(json!({
                    "index": one.index, "serial": one.serial,
                    "keyId": one.key_id,
                    "why": format!(
                        "Token {key} is already in this realm's inventory."
                    ),
                }));
                continue;
            }
            let secret = Totp::base32_encode(&one.secret);
            let Some((secret, sealed)) = self.sealed(&secret, &key) else {
                return Err(self.unsealed(&key, out.tokens.len(), actor));
            };
            let row = json!({
                "key": key, "vendor": text(&one.vendor),
                "serial": text(&one.serial), "model": text(&one.model),
                "issueNo": text(&one.issue_no), "keyId": text(&one.key_id),
                "issuer": text(&one.issuer), "kind": one.kind,
                "digits": one.digits, "algorithm": one.algorithm,
                "counter": one.counter, "period": one.period,
                "secret": secret, "sealed": sealed,
                "status": "unassigned", "holder": "",
                "importedAt": now, "importedBy": text(&actor.name),
                "protection": protection,
                "assignedAt": "", "assignedBy": "", "assignedVia": "",
                "retiredAt": "",
            });
            out.tokens.push(self.view(&key, &row));
            self.p.inventory.set(&key, row);
        }
        let (made, left) = (out.tokens.len(), out.skipped.len());
        let keys: Vec<&Json> = out.tokens.iter().map(|t| &t["key"]).collect();
        self.audit(
            "oath-token.import",
            &actor.name,
            "",
            format!(
                "A PSKC seed file was imported: {made} token(s), {left} \
                 skipped"
            ),
            json!({ "via": actor.via, "protection": protection,
                    "imported": keys, "skipped": left }),
            None,
        );
        tracing::info!(
            "oath tokens: a PSKC seed file was imported: {made} token(s), \
             {left} skipped."
        );
        Ok(out)
    }

    fn unsealed(&self, key: &str, made: usize, actor: &Actor) -> Refused {
        let code = codes::STS_OATH_0046;
        tracing::error!(
            "{}oath tokens: the secret of {key} could not be sealed, so the \
             import stopped.",
            tag(code)
        );
        self.audit(
            "oath-token.import",
            &actor.name,
            "",
            "A PSKC import stopped: a secret could not be sealed".into(),
            json!({ "via": actor.via, "imported": made }),
            Some(code),
        );
        refused(
            code,
            format!(
                "A token's secret could not be encrypted, so the import \
                 stopped after {made} token(s)."
            ),
        )
    }

    /// `assign()`: an administrator gives an unassigned token to a person.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn assign(
        &self,
        key: &str,
        username: &str,
        actor: &Actor,
    ) -> Result<Json, Refused> {
        self.give(key, username, actor, None).await
    }

    fn unassigned(&self, key: &str) -> Result<Json, Refused> {
        let row = self.p.inventory.get(key).ok_or_else(|| nowhere(key))?;
        let status = held(&row, "status");
        if status == "unassigned" {
            return Ok(row);
        }
        let mut whose = String::new();
        if status == "assigned" {
            let name = self.name_of(&held(&row, "holder"));
            let name = if name.is_empty() { "somebody" } else { &name };
            whose = format!(" to {name}");
        }
        Err(refused(
            codes::STS_OATH_0041,
            format!(
                "Token {key} is {status}{whose}, so it cannot be assigned."
            ),
        ))
    }

    /// The one writer of a person's imported credential. `spent` is what a
    /// claim's code used up.
    async fn give(
        &self,
        key: &str,
        username: &str,
        actor: &Actor,
        spent: Option<Spent>,
    ) -> Result<Json, Refused> {
        let username = username.trim();
        let row = self.unassigned(key)?;
        let holder = self.holder_of(username);
        if holder.is_empty() {
            return Err(refused(
                codes::STS_OATH_0042,
                format!(
                    "There is nobody called \"{}\" in this realm's \
                     directory.",
                    text(username)
                ),
            ));
        }
        let credentials = &self.p.credentials;
        let (offered, mechanism) = match held(&row, "kind").as_str() {
            "totp" => {
                (credentials.totp().offered(), "authenticator apps (totp)")
            }
            _ => (credentials.hotp().offered(), "one-time code tokens (hotp)"),
        };
        if !offered {
            return Err(refused(
                codes::STS_OATH_0044,
                format!(
                    "The authentication policy has {mechanism} off, so this \
                     token cannot be given to anybody."
                ),
            ));
        }
        let Some(secret) = self.opened(key, &row) else {
            tracing::error!(
                "{}oath tokens: the secret of {key} will not open under this \
                 process's key-encryption key.",
                tag(codes::STS_OATH_0045)
            );
            return Err(refused(
                codes::STS_OATH_0045,
                "The token's secret cannot be read by this service, so it \
                 cannot be assigned.",
            ));
        };
        let taken =
            self.p.reserve.take(key).await.map_err(|why| match why {
                NotTaken::Unknown => refused(
                    codes::STS_OATH_0006,
                    "The token could not be reserved just now. Try again.",
                ),
                NotTaken::Held => refused(
                    codes::STS_OATH_0041,
                    format!(
                    "Token {key} is being assigned to somebody else, so it \
                     cannot be assigned."
                ),
                ),
            })?;
        let fresh = self.p.inventory.get(key);
        if !fresh.is_some_and(|one| held(&one, "status") == "unassigned") {
            return Err(refused(
                codes::STS_OATH_0041,
                format!(
                    "Token {key} was assigned by another request just now, \
                     so it cannot be assigned."
                ),
            ));
        }
        let mut token = row.clone();
        token["secret"] = json!(secret);
        // A claim's code must be the one that is spent: a store already past
        // it means another request spent it.
        token["claim"] = json!(spent.is_some());
        let spent = spent.unwrap_or_default();
        if let Some(counter) = spent.counter {
            token["counter"] = js::num(counter);
        }
        token["lastCounter"] = js::num(spent.step.unwrap_or(0.0));
        let installed =
            credentials.install_imported_oath(username, &token).await;
        if !installed.ok() {
            // Unassigned still, so it can be given again.
            self.p.reserve.release(&taken).await;
            return Err(not_installed(&installed));
        }
        Ok(self.assigned(key, row, username, &holder, actor))
    }

    /// The register told, the row written without its secret, the act
    /// recorded.
    fn assigned(
        &self,
        key: &str,
        row: Json,
        username: &str,
        holder: &str,
        actor: &Actor,
    ) -> Json {
        let mut next = row;
        for (name, value) in [
            ("status", "assigned".to_string()),
            ("holder", holder.to_string()),
            ("secret", String::new()),
            ("assignedAt", sts_core::time::iso_now()),
            ("assignedBy", text(&actor.name)),
            ("assignedVia", text(&actor.via)),
        ] {
            next[name] = json!(value);
        }
        next["sealed"] = json!(false);
        self.put(key, next.clone());
        let how = if actor.via == "claim" {
            "claimed by"
        } else {
            "assigned to"
        };
        self.audit(
            "oath-token.assign",
            &actor.name,
            username,
            format!("OATH token {key} was {how} {username}"),
            json!({ "key": key, "kind": next["kind"], "via": actor.via }),
            None,
        );
        tracing::info!("oath tokens: {key} was {how} {username}.");
        self.view(key, &next)
    }

    /// What the hardware token register records of an assigned token. The
    /// credential stands without it, as one enrolled from a QR code does: it
    /// earns no `hwk`.
    #[tracing::instrument(level = "debug", skip(self, register))]
    pub fn register_with(
        &self,
        register: &HardwareTokens,
        key: &str,
        username: &str,
        actor: &Actor,
    ) {
        let Some(row) = self.p.inventory.get(key) else {
            return;
        };
        let or = |name: &str, instead: &str| match held(&row, name) {
            one if one.is_empty() => instead.to_string(),
            one => one,
        };
        let totp = held(&row, "kind") == "totp";
        let recorded = register.record_attested(&Attested {
            username: username.into(),
            vendor: or("vendor", "unknown"),
            serial: held(&row, "serial"),
            model: held(&row, "model"),
            credential: OnToken {
                kind: if totp { "totp" } else { "hotp" },
                reference: key.into(),
                label: format!(
                    "{} key {}",
                    if totp { "TOTP" } else { "HOTP" },
                    or("keyId", "1")
                ),
                ..OnToken::default()
            },
            evidence: Evidence {
                source: "pskc-import",
                key_id: held(&row, "keyId"),
                detail: format!("imported {}", held(&row, "importedAt")),
                ..Evidence::default()
            },
            actor: actor.name.clone(),
            via: actor.via.clone(),
            ..Attested::default()
        });
        if let Err(no) = recorded {
            tracing::warn!(
                "{}oath tokens: token {key} was assigned to {username} and \
                 the hardware token register did not record it ({}).",
                tag(no.code),
                no.why
            );
        }
    }

    /// `claim()`: the person who holds a token takes it, by its serial and
    /// a code it shows now, which is spent. A device may carry two keys, so
    /// every unassigned one of that serial is tried.
    #[tracing::instrument(level = "debug", skip(self, code))]
    pub async fn claim(
        &self,
        username: &str,
        serial: &str,
        code: &Json,
    ) -> Result<Json, Refused> {
        let username = username.trim();
        let serial: String = text(serial).split_whitespace().collect();
        let none = || {
            refused(
                codes::STS_OATH_0043,
                "No token waiting to be claimed has that serial and shows \
                 that code. Check the serial on the token, and press it (or \
                 wait) for a new code.",
            )
        };
        if serial.is_empty() || username.is_empty() {
            return Err(none());
        }
        let waiting = self.rows(|row| {
            held(row, "serial") == serial && held(row, "status") == "unassigned"
        });
        for (key, mut row) in waiting {
            let Some(secret) = self.opened(&key, &row) else {
                continue;
            };
            row["secret"] = json!(secret);
            let Some(spent) = self.matches(&row, code) else {
                continue;
            };
            let actor = Actor {
                name: username.into(),
                via: "claim".into(),
            };
            return self.give(&key, username, &actor, Some(spent)).await;
        }
        self.audit(
            "oath-token.claim",
            username,
            username,
            "A claim of an OATH token was refused".into(),
            json!({ "serial": serial }),
            Some(codes::STS_OATH_0043),
        );
        Err(none())
    }

    fn matches(&self, row: &Json, code: &Json) -> Option<Spent> {
        let totp = held(row, "kind") == "totp";
        let (hotps, totps): (&Hotp, &Totp) =
            (self.p.credentials.hotp(), self.p.credentials.totp());
        let verdict = if totp {
            totps.verify(row, code, None, None)
        } else {
            hotps.verify(row, code, None)
        };
        let verdict = verdict
            .map_err(|e| tracing::debug!("Caught in matches(): {e}"))
            .ok()
            .filter(Verdict::ok)?;
        let said = |name: &str| Some(js::number(&verdict.value[name]));
        Some(if totp {
            Spent {
                step: said("counter"),
                counter: None,
            }
        } else {
            Spent {
                counter: said("next"),
                step: None,
            }
        })
    }

    /// `remove()`: a token imported by mistake, or one retired. An assigned
    /// one is retired first, by reporting its hardware token lost.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, key: &str, actor: &Actor) -> Result<(), Refused> {
        let row = self.p.inventory.get(key).ok_or_else(|| nowhere(key))?;
        if held(&row, "status") == "assigned" {
            return Err(refused(
                codes::STS_OATH_0049,
                format!(
                    "Token {key} is assigned. Report its hardware token \
                     lost to retire it."
                ),
            ));
        }
        self.p.inventory.delete(key);
        self.audit(
            "oath-token.remove",
            &actor.name,
            "",
            format!("OATH token {key} was removed from the inventory"),
            json!({ "key": key, "via": actor.via }),
            None,
        );
        Ok(())
    }

    /// Every row a list or a claim asks for. The inventory is what
    /// administrators imported, and is held whole.
    fn rows(&self, wanted: impl Fn(&Json) -> bool) -> Vec<(String, Json)> {
        let mut out: Vec<(String, Json)> = self
            .p
            .inventory
            .entries()
            .into_iter()
            .filter(|(_, row)| wanted(row))
            .collect();
        out.sort_by(|a, b| {
            let at = |one: &(String, Json)| held(&one.1, "importedAt");
            at(b).cmp(&at(a)).then_with(|| a.0.cmp(&b.0))
        });
        out
    }

    /// `list()`: a page. `q` is a serial, or a username whose tokens they
    /// are.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list(
        &self,
        q: &str,
        status: &str,
        offset: usize,
        limit: usize,
    ) -> Page {
        let q = text(q);
        let holder = match q.is_empty() {
            true => String::new(),
            false => self.holder_of(&q),
        };
        let known = ["unassigned", "assigned", "retired"].contains(&status);
        let rows = self.rows(|row| {
            let named = q.is_empty()
                || held(row, "serial") == q
                || !holder.is_empty() && held(row, "holder") == holder;
            named && (!known || held(row, "status") == status)
        });
        Page {
            total: rows.len(),
            tokens: rows
                .iter()
                .skip(offset)
                .take(limit.clamp(1, MOST_ROWS))
                .map(|(key, row)| self.view(key, row))
                .collect(),
        }
    }

    /// `view()`: what a page draws, never the secret.
    fn view(&self, key: &str, row: &Json) -> Json {
        let totp = held(row, "kind") == "totp";
        json!({
            "key": key, "kind": held(row, "kind"),
            "vendor": held(row, "vendor"), "serial": held(row, "serial"),
            "model": held(row, "model"), "keyId": held(row, "keyId"),
            "issuer": held(row, "issuer"), "digits": row["digits"],
            "algorithm": held(row, "algorithm"),
            "period": if totp { row["period"].clone() } else { json!(0) },
            "status": held(row, "status"),
            "holder": self.name_of(&held(row, "holder")),
            "importedAt": held(row, "importedAt"),
            "importedBy": held(row, "importedBy"),
            "protection": held(row, "protection"),
            "assignedAt": held(row, "assignedAt"),
            "assignedVia": held(row, "assignedVia"),
            "retiredAt": held(row, "retiredAt"),
        })
    }

    /// THE ENTRY FIRST, THEN THE INDEX. Answers whether the entry has it.
    fn put(&self, key: &str, mut row: Json) -> bool {
        let holder = held(&row, "holder");
        let written = holder.is_empty()
            || project(
                self.p.holders.as_ref(),
                &holder,
                ("key", key),
                Some(entry_value_of(key, &row)),
            )
            .map_err(|e| {
                tracing::warn!(
                    "{}oath tokens: {ATTRIBUTE} of {holder} could not be \
                         written for {key} ({e}); the row is marked pending \
                         and the entries job writes it again.",
                    tag(codes::STS_HWTOKEN_0015)
                );
            })
            .is_ok();
        if let Some(row) = row.as_object_mut() {
            if written {
                row.remove("entrySync");
            } else {
                row.insert("entrySync".into(), json!("pending"));
            }
        }
        if self.p.inventory.get(key).as_ref() != Some(&row) {
            self.p.inventory.set(key, row);
        }
        written
    }

    /// What `syncEntries()` has to look at: the rows whose entry was not
    /// written, or every one with a holder.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owing(&self, every: bool) -> Vec<String> {
        let mut rows = self.p.inventory.entries();
        rows.retain(|(_, row)| {
            !held(row, "holder").is_empty()
                && (every || held(row, "entrySync") == "pending")
        });
        rows.into_iter().map(|(key, _)| key).collect()
    }

    /// `syncEntries()` of one row, as it is now: whether nothing of it is
    /// owed any more.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sync_one(&self, key: &str) -> bool {
        self.p.inventory.rely_on(key);
        let row = self.p.inventory.get(key);
        let row = row.filter(|row| !held(row, "holder").is_empty());
        row.is_none_or(|row| self.put(key, row))
    }

    /// `retire()`: the lost-key act for one token. Its credential leaves
    /// the person's entry only where it is still that token's: whoever
    /// replaced it since keeps the replacement.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn retire(
        &self,
        kind: &str,
        key: &str,
        loss: &Loss,
    ) -> Result<(), StillLive> {
        let who = &loss.username;
        let credentials = &self.p.credentials;
        let totp = kind == "totp";
        let status = if totp {
            credentials.totp_of(who)
        } else {
            credentials.hotp_status_of(who)
        };
        let mine = status.is_some_and(|one| {
            held(&one, "token") == key && !js::truthy(&one["unusable"])
        });
        let removed = match (mine, totp) {
            (false, _) => None,
            (true, true) => Some(credentials.remove_totp(who)),
            (true, false) => Some(credentials.remove_hotp(who, Some(key))),
        };
        let refusal = removed.as_ref().filter(|one| !one.ok());
        if refusal.is_none() && removed.is_some() {
            self.told_retired(totp, key, loss);
        }
        if let Some(mut row) = self.p.inventory.get(key) {
            row["status"] = json!("retired");
            row["secret"] = json!("");
            row["sealed"] = json!(false);
            row["retiredAt"] = json!(sts_core::time::iso_now());
            self.put(key, row);
        }
        match refusal {
            None => Ok(()),
            Some(no) => Err(StillLive {
                code: codes::STS_OATH_0047,
                why: not_installed(no).why,
            }),
        }
    }

    fn told_retired(&self, totp: bool, key: &str, loss: &Loss) {
        let by = match loss.actor.as_str() {
            "" => "someone",
            one => one,
        };
        self.p.signals.credential_changed(&json!({
            "username": loss.username,
            "credentialType": credential_type(totp),
            "changeType": "delete",
            "initiatingEntity": if loss.by_admin { "admin" } else { "user" },
            "via": loss.via,
            "reasonAdmin": format!(
                "Token {key} of {} was reported lost by {by}, and its \
                 credential was retired.", loss.username),
            "reasonUser": "A token of yours was reported lost, and its \
                           credential was removed.",
        }));
    }
}

/// The credential type CAEP names an OATH token by.
#[tracing::instrument(level = "trace")]
pub fn credential_type(totp: bool) -> &'static str {
    if totp {
        TOTP_CREDENTIAL_TYPE
    } else {
        HOTP_CREDENTIAL_TYPE
    }
}

fn nowhere(key: &str) -> Refused {
    refused(
        codes::STS_OATH_0040,
        format!("No token \"{}\" is in this realm's inventory.", text(key)),
    )
}

/// A credential's refusal, as this inventory answers it.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn not_installed(verdict: &Verdict) -> Refused {
    refused(
        verdict.code.unwrap_or(codes::STS_OATH_0040),
        verdict.value["errors"][0].as_str().unwrap_or("not removed"),
    )
}

/// The lost-key retirer of one kind.
pub struct Retirer {
    pub tokens: Arc<OathTokens>,
    pub totp: bool,
}

impl Retire for Retirer {
    fn label(&self) -> &'static str {
        if self.totp {
            "TOTP token secret"
        } else {
            "HOTP token secret"
        }
    }

    fn retire(
        &self,
        _token: &Json,
        credential: &Json,
        loss: &Loss,
    ) -> Result<u64, StillLive> {
        let kind = if self.totp { "totp" } else { "hotp" };
        self.tokens.retire(kind, &held(credential, "ref"), loss)?;
        Ok(0)
    }
}
