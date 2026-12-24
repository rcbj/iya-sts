// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A PERSON'S KERBEROS KEYS, WRITTEN (`krb5_person_keys.ts`'s
//! `observePassword()`, `derive()` and `restamp()`).
//!
//! **WHEN.** A password is only ever in hand while somebody sets it or signs
//! in with it, so that is when the keys are derived: after the act is
//! committed, off the request, and one at a time for a person. Until then
//! the KDC answers that the person has no keys.
//!
//! **FOR WHICH PASSWORD.** Everything is read again where it is written, in
//! one step on the entry: keys are stored only beside the password hash they
//! were derived for, and only if nobody cleared them since the act.

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::sync::{Arc, Weak};

use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm as ambient;
use sts_core::unit::{self, Ended};
use sts_kdc::ports::Secret;
use sts_kerberos::crypto::{etype_name, Enctype};
use tokio::sync::mpsc;

use super::keys::{is_person_name, number, stamp_of, RECORD_VERSION};
use super::realm::Context;
use super::register::PersonEntry;
use super::KerberosFamily;
use crate::account_events::Change;

/// `account_signals.KERBEROS_KEY_CREDENTIAL_TYPE`.
const CREDENTIAL_TYPE: &str = "urn:iya:sts:credential-type:kerberos-key";
/// How many people's keys are derived at once. A person is always the same
/// lane's, which is what keeps their derivations in order.
const LANES: usize = 4;
/// How often a derivation is made again whose write lost to another one.
const TRIES: usize = 4;
/// Why what empties a lane is nobody's part of an act.
const DERIVES: &str = "each person's keys are an act of their own, after the \
    password's is committed";

/// Who did it, and through which door (`ActContext`).
#[derive(Clone, Debug, Default)]
pub(super) struct Actor {
    pub name: String,
    pub via: String,
}

/// What the password observer is told, and what the keys were then.
pub(super) struct Act {
    pub name: String,
    pub password: Secret<String>,
    /// `set`, `verified` or `rehash`.
    pub event: String,
    pub hash: String,
    pub previous_hash: String,
    /// A service account's overlap, in which its old password still works.
    pub hold_ms: i64,
    pub initiator: String,
    pub at_ms: i64,
    pub seen: Seen,
}

/// The keys as they were at the act (`observedKeys()`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Seen {
    generation: i64,
    had_keys: bool,
}

/// What became of a derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Derived {
    /// At this version.
    Now(i64),
    /// Not, and why: `current`, `superseded`, `restamped`, `no-password`.
    Not(&'static str),
    /// Somebody wrote to the entry between the read and the write.
    Lost,
}

type Queued = (Arc<ambient::Realm>, Box<Act>);

/// The queue of derivations.
pub(super) struct Lanes(Vec<mpsc::UnboundedSender<Queued>>);

impl Lanes {
    /// Starts what empties them. The family is held weakly: it holds these.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn start(family: &Weak<KerberosFamily>) -> Lanes {
        let lane = || {
            let (sender, mut queue) = mpsc::unbounded_channel::<Queued>();
            let family = family.clone();
            // For as long as the service runs: nobody waits for its end.
            drop(unit::background(DERIVES, async move {
                while let Some((realm, act)) = queue.recv().await {
                    let Some(family) = family.upgrade() else {
                        return;
                    };
                    let work = family.derive_whole(Arc::new(*act));
                    ambient::run(realm, work).await;
                }
            }));
            sender
        };
        Lanes((0..LANES).map(|_| lane()).collect())
    }

    fn give(&self, realm: Arc<ambient::Realm>, name: &str, act: Box<Act>) {
        let mut of = DefaultHasher::new();
        (&realm.id, name).hash(&mut of);
        let lane = (of.finish() % self.0.len() as u64) as usize;
        if self.0[lane].send((realm, act)).is_err() {
            tracing::error!(
                "{}krb5-keys: nothing derives Kerberos keys any more; the \
                 next verified sign-in after a restart derives {name}'s.",
                tag(codes::STS_KRB_0107)
            );
        }
    }
}

/// `parseInfo()`. A hot path of the people's list, so it carries no span.
pub(super) fn info_of(text: &str) -> Json {
    serde_json::from_str(text).unwrap_or(Json::Null)
}

/// `infoIsTombstone()`: what a clear leaves, which is no key.
/// A hot path of the people's list, so it carries no span.
pub(super) fn is_tombstone(info: &Json) -> bool {
    info.is_object()
        && info["kvno"].is_null()
        && !info["clearGeneration"].is_null()
}

/// `clearGenerationOf()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn generation(info: &str) -> i64 {
    number(&info_of(info)["clearGeneration"])
        .unwrap_or(0)
        .max(0)
}

/// `observedKeys()`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn seen_in(entry: Option<&PersonEntry>) -> Seen {
    entry.map_or_else(Seen::default, |e| Seen {
        generation: generation(&e.info),
        had_keys: !e.keys.is_empty(),
    })
}

// `clearedSince()`.
fn cleared_since(seen: Seen, entry: &PersonEntry) -> bool {
    generation(&entry.info) != seen.generation
        || (seen.had_keys && entry.keys.is_empty())
}

/// An instant as the records write it.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn iso(ms: i64) -> String {
    sts_kdc::ndr::iso_ms(ms)
}

/// The kvnos of a `previous` list.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn kvnos_of(kept: &[Json]) -> Vec<i64> {
    kept.iter().filter_map(|one| number(&one["kvno"])).collect()
}

/// `2, 1`.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn listed(all: &[i64]) -> String {
    let all: Vec<String> = all.iter().map(i64::to_string).collect();
    all.join(", ")
}

struct Made {
    keys: Map<String, Json>,
    iterations: Map<String, Json>,
}

impl KerberosFamily {
    /// `productKdc()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn product_kdc(&self) -> bool {
        !self.shared.deps.mode.auto_creates()
    }

    // Whether this realm's KDC keeps people's keys.
    fn keeps_person_keys(&self, ctx: &Context) -> bool {
        let settings = &self.shared.deps.settings;
        self.product_kdc()
            && ctx.kerberos.active
            && settings.value_of("krb5.personKeys").as_bool()
    }

    /// `observePassword()`: a password was just set, verified or hashed
    /// anew. What follows waits for the act to be committed, so a set that
    /// is rolled back derives nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn observe(&self, name: &str, password: &str, told: &Json) {
        let realm = ambient::current();
        let ctx = self.principals.contexts.of(&realm.id);
        if !self.keeps_person_keys(&ctx) || !is_person_name(name) {
            return;
        }
        let Some(lanes) = self.lanes.get().cloned() else {
            tracing::debug!("krb5-keys: a password before the start");
            return;
        };
        let said = |key: &str| told[key].as_str().unwrap_or("").to_string();
        let event = Some(said("event")).filter(|e| !e.is_empty());
        let act = Act {
            name: name.to_string(),
            password: Secret(password.to_string()),
            event: event.unwrap_or_else(|| "verified".to_string()),
            hash: said("hash"),
            previous_hash: said("previousHash"),
            hold_ms: number(&told["retainPreviousMs"]).unwrap_or(0),
            initiator: said("initiatingEntity"),
            at_ms: number(&told["atMs"]).unwrap_or(0),
            seen: seen_in(self.keys.person(name).as_ref()),
        };
        sts_core::unit::after_commit(move || {
            let name = act.name.clone();
            lanes.give(realm, &name, Box::new(act));
        });
    }

    // One derivation, in a unit of its own, off the request's threads. One
    // whose write lost is worked out again over what the winner wrote.
    async fn derive_whole(self: Arc<Self>, act: Arc<Act>) {
        let deps = &self.shared.deps;
        for _ in 0..TRIES {
            let (family, told) = (self.clone(), act.clone());
            let work = deps.threads.crypto.run(move || family.derive(&told));
            let ended = deps
                .units
                .run("krb5 person keys", work, |out| {
                    matches!(out, Ok(Ok(Derived::Now(_) | Derived::Not(_))))
                })
                .await;
            let out = match ended {
                Ended::Committed(out) | Ended::RolledBack(out) => out,
                Ended::Refused(_, why) => {
                    tracing::info!(
                        "krb5-keys: the Kerberos keys of {} were not \
                         stored ({why:?}); they are derived again.",
                        act.name
                    );
                    continue;
                }
            };
            match out {
                Ok(Ok(Derived::Lost)) => continue,
                Ok(Ok(done)) => {
                    tracing::debug!("krb5-keys: {}: {done:?}", act.name);
                }
                Ok(Err((code, what, why))) => {
                    self.not_derived(&act, code, what, &why);
                }
                Err(why) => self.not_derived(
                    &act,
                    codes::STS_KRB_0107,
                    "could not be derived",
                    &format!("{why:?}"),
                ),
            }
            return;
        }
        self.not_derived(
            &act,
            codes::STS_KRB_0109,
            "could not be written to the directory",
            "other requests kept changing the entry",
        );
    }

    fn not_derived(&self, act: &Act, code: ErrorCode, what: &str, why: &str) {
        let name = &act.name;
        let ctx = self.principals.contexts.of(&ambient::current_id());
        tracing::error!(
            "{}krb5-keys: the Kerberos keys for {name} {what} ({why}). The \
             next verified sign-in derives them.",
            tag(code)
        );
        self.shared.deps.audit.failure(
            code.as_str(),
            &json!({
                "action": "service.failure", "protocol": "Kerberos",
                "channel": "internal", "outcome": "error",
                "target": format!("{name}@{}", ctx.kerberos.realm),
                "summary": format!(
                    "Kerberos keys for {name} {what} after a password was \
                     {}; the act itself was unaffected",
                    act.event
                ),
            }),
        );
    }

    // `wantedIterations()`: RFC 3962's enctypes keep their default, which
    // their oldest clients use whatever the KDC says.
    fn count_for(&self, etype: &Enctype) -> i64 {
        if etype.rfc == "RFC 8009" {
            self.wanted(etype)
        } else {
            i64::from(etype.default_iterations)
        }
    }

    // `iterationsCurrent()`. A key above the count is kept while the count
    // is only held down because the cluster's versions are not known.
    fn counts_current(&self, record: &Json, wanted: &[i64]) -> bool {
        let settings = &self.shared.deps.settings;
        let set = settings.value_of("krb5.s2kIterations").as_int();
        wanted.iter().all(|etype| {
            let Some(found) =
                Enctype::find(*etype).filter(|e| e.default_iterations > 0)
            else {
                return true;
            };
            let usual = i64::from(found.default_iterations);
            let had = number(&record["iterations"][etype.to_string()])
                .filter(|count| *count > 0)
                .unwrap_or(usual);
            let new = self.count_for(found);
            let held_down = self.shared.deps.clustered
                && found.rfc == "RFC 8009"
                && set > 0
                && new == usual;
            had == new || (held_down && had > new)
        })
    }

    /// `derive()`. CPU work, much of it in product: on the crypto pool only.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn derive(
        &self,
        act: &Act,
    ) -> Result<Derived, (ErrorCode, &'static str, String)> {
        let (keys, name) = (&self.keys, act.name.as_str());
        let Some(current) =
            keys.person(name).filter(|e| !e.password_hash.is_empty())
        else {
            return Ok(Derived::Not("no-password"));
        };
        // BOUND TO THE HASH THE PASSWORD WAS CHECKED AGAINST, never to the
        // one there now: a password set while this waited would otherwise
        // get the old one's keys under its own stamp.
        if (!act.hash.is_empty() && act.hash != current.password_hash)
            || cleared_since(act.seen, &current)
        {
            return Ok(Derived::Not("superseded"));
        }
        let ctx = self.principals.contexts.of(&ambient::current_id());
        let realm = &ctx.kerberos.realm;
        let wanted = keys.offered(&ctx);
        let stamp = stamp_of(&current.password_hash);
        let salt = sts_kdc::principals::user_salt(realm, name);
        let record = keys.record(&current.keys);
        let info = info_of(&current.info);
        let named = record.as_ref().filter(|r| r["name"] == json!(name));
        let whole = named.filter(|r| {
            self.counts_current(r, &wanted)
                && wanted
                    .iter()
                    .all(|etype| r["keys"][etype.to_string()].is_string())
        });
        let rehash = act.event == "rehash";
        // A REHASH RE-STAMPS THE KEYS AND DERIVES NOTHING: another hash of
        // the same password gives the same keys.
        if let Some(record) = whole.filter(|r| {
            rehash
                && !act.previous_hash.is_empty()
                && r["salt"] == json!(salt)
                && r["stamp"] == json!(stamp_of(&act.previous_hash))
        }) {
            return self.restamp(&current, record.clone(), &stamp);
        }
        // CURRENT is every enctype wanted and none besides: a realm that
        // became product derives again without its RC4 key.
        let current_already = whole.is_some_and(|r| {
            let mut held = r["keys"].as_object().into_iter().flatten();
            r["stamp"] == json!(stamp)
                && held.all(|(etype, _)| {
                    etype.parse().is_ok_and(|e: i64| wanted.contains(&e))
                })
        });
        if act.event != "set" && current_already {
            return Ok(Derived::Not("current"));
        }
        // THE KVNO: the same keys keep theirs, a new password's or a new
        // iteration count's take the next, and a first key the realm's.
        let stamped =
            record.as_ref().is_some_and(|r| r["stamp"] == json!(stamp));
        let same_keys = record.as_ref().is_some_and(|r| {
            self.counts_current(r, &wanted)
                && (stamped || (rehash && named.is_some()))
        });
        let was = match &record {
            Some(record) => number(&record["kvno"]),
            None => number(&info["kvno"]).filter(|kvno| *kvno != 0),
        };
        let kvno = match was {
            Some(was) if same_keys => was,
            Some(was) => was + 1,
            None => ctx.kerberos.kvno,
        };
        let made = self
            .string_to_key(&act.password.0, &wanted, &salt)
            .map_err(|why| {
                (codes::STS_KRB_0107, "could not be derived", why)
            })?;
        // WHAT IS ON THE ENTRY NOW: the derivation took its time, and an
        // operator's drop or clear, or a newer password, may have landed.
        let Some(again) = keys.person(name).filter(|again| {
            again.password_hash == current.password_hash
                && !cleared_since(act.seen, again)
        }) else {
            return Ok(Derived::Not("superseded"));
        };
        let at = sts_core::time::now_ms_f64() as i64;
        let ttl = keys.ttl_seconds(false);
        let outgoing = keys
            .record(&again.keys)
            .filter(|record| record["name"] == json!(name));
        let previous =
            keys.retire(outgoing.as_ref(), kvno, at, ttl, act.hold_ms);
        let sealed = keys.seal(&json!({
            "v": RECORD_VERSION, "name": name, "realm": realm,
            "kvno": kvno, "salt": salt, "stamp": stamp,
            "derivedAt": iso(at), "keys": made.keys,
            "iterations": made.iterations, "previous": previous,
        }));
        let Some((value, sealed)) = sealed else {
            return Err(unsealed());
        };
        let mut public = json!({
            "kvno": kvno, "etypes": wanted, "derivedAt": iso(at),
            "iterations": made.iterations, "sealed": sealed,
            "event": act.event, "stamp": stamp,
            "retained": keys.retained_info(&json!(previous), at, ttl),
        });
        // The mark of an exported keytab and the clear generation are
        // carried on; this write replaces the rest whole.
        let before = info_of(&again.info);
        let exported = Some(&before["keytab"])
            .filter(|mark| !mark["kvno"].is_null())
            .cloned();
        if let Some(mark) = &exported {
            public["keytab"] = mark.clone();
        }
        if act.seen.generation > 0 {
            public["clearGeneration"] = json!(act.seen.generation);
        }
        let text = public.to_string();
        if !self
            .register
            .write_person(&again, Some(&value), Some(&text))
        {
            return Ok(Derived::Lost);
        }
        self.say_derived(act, &ctx, &wanted, kvno, &previous, sealed);
        let old = exported.and_then(|mark| number(&mark["kvno"]));
        let outgoing = outgoing.and_then(|one| number(&one["kvno"]));
        if let Some(old) = old.filter(|o| Some(*o) == outgoing && *o < kvno) {
            self.say_superseded(act, realm, old, kvno);
        }
        let cause = Some((act.initiator.clone(), act.at_ms));
        if was.is_none() {
            let why = format!(
                "derived from the password just {} (kvno {kvno})",
                act.event
            );
            self.signal(name, "create", None, &why, cause);
        } else if !stamped && !rehash {
            let why = format!("derived from a new password (kvno {kvno})");
            self.signal(name, "update", None, &why, cause);
        }
        Ok(Derived::Now(kvno))
    }

    fn string_to_key(
        &self,
        password: &str,
        wanted: &[i64],
        salt: &str,
    ) -> Result<Made, String> {
        let mut made = Made {
            keys: Map::new(),
            iterations: Map::new(),
        };
        for etype in wanted {
            let found = Enctype::by_id(*etype).map_err(|e| e.to_string())?;
            let count = self.count_for(found);
            let params = u32::try_from(count)
                .ok()
                .filter(|count| *count > 0)
                .map(u32::to_be_bytes);
            let key = found
                .string_to_key(
                    password,
                    salt.as_bytes(),
                    params.as_ref().map(<[u8; 4]>::as_slice),
                )
                .map_err(|e| e.to_string())?;
            let engine = base64::engine::general_purpose::STANDARD;
            made.keys
                .insert(etype.to_string(), json!(engine.encode(key)));
            if count > 0 {
                made.iterations.insert(etype.to_string(), json!(count));
            }
        }
        Ok(made)
    }

    fn restamp(
        &self,
        entry: &PersonEntry,
        mut record: Json,
        stamp: &str,
    ) -> Result<Derived, (ErrorCode, &'static str, String)> {
        record["stamp"] = json!(stamp);
        let Some((value, sealed)) = self.keys.seal(&record) else {
            return Err(unsealed());
        };
        let mut info = info_of(&entry.info);
        if !info.is_object() {
            info = json!({});
        }
        info["kvno"] = record["kvno"].clone();
        info["sealed"] = json!(sealed);
        info["event"] = json!("rehash");
        info["stamp"] = json!(stamp);
        let text = info.to_string();
        if self.register.write_person(entry, Some(&value), Some(&text)) {
            Ok(Derived::Not("restamped"))
        } else {
            Ok(Derived::Lost)
        }
    }

    fn say_derived(
        &self,
        act: &Act,
        ctx: &Context,
        etypes: &[i64],
        kvno: i64,
        previous: &[Json],
        sealed: bool,
    ) {
        let (name, realm) = (&act.name, &ctx.kerberos.realm);
        let names: Vec<String> =
            etypes.iter().map(|e| etype_name(*e)).collect();
        let how = match act.event.as_str() {
            "set" => "set",
            "rehash" => "rehashed",
            _ => "verified",
        };
        let kept = kvnos_of(previous);
        self.shared.deps.audit.audit(&json!({
            "action": "krb5.keys.derived", "actor": name,
            "protocol": "Kerberos", "channel": "internal",
            "target": format!("{name}@{realm}"),
            "summary": format!(
                "Kerberos keys for {name} were derived from the password \
                 just {how} (kvno {kvno}, {})",
                names.join(", ")
            ),
            "detail": { "kvno": kvno, "etypes": etypes, "event": act.event,
                        "sealed": sealed, "retainedKvnos": kept },
        }));
        let keeping = if kept.is_empty() {
            String::new()
        } else {
            format!(
                "; keeping previous kvno {} for tickets already issued \
                 under it",
                listed(&kept)
            )
        };
        tracing::info!(
            "krb5-keys: {name}@{realm} now has Kerberos keys at kvno {kvno}, \
             derived from the password just {how}{keeping}."
        );
    }

    fn say_superseded(&self, act: &Act, realm: &str, old: i64, kvno: i64) {
        let name = &act.name;
        let code = codes::STS_KRB_0265;
        tracing::warn!(
            "{}krb5-keys: {name}'s Kerberos keys moved to kvno {kvno}, so \
             the keytab they exported at kvno {old} no longer signs in. They \
             export a new one from /portal/kerberos.",
            tag(code)
        );
        self.shared.deps.audit.audit(&json!({
            "action": "krb5.keytab.superseded", "actor": name,
            "protocol": "Kerberos", "channel": "internal",
            "target": format!("{name}@{realm}"), "outcome": "success",
            "errorCode": code.as_str(),
            "summary": format!(
                "The keytab {name} exported at kvno {old} was superseded by \
                 kvno {kvno}; it no longer signs in"
            ),
            "detail": { "exportedKvno": old, "kvno": kvno,
                        "event": act.event },
        }));
    }

    /// `signalKeys()`: CAEP's `credential-change` for a person's Kerberos
    /// keys. `cause` is the password act a derivation follows from, whose
    /// initiator and instant the event carries.
    #[tracing::instrument(level = "debug", skip_all, fields(change = change))]
    pub(super) fn signal(
        &self,
        name: &str,
        change: &str,
        by: Option<&Actor>,
        why: &str,
        cause: Option<(String, i64)>,
    ) {
        let ctx = self.principals.contexts.of(&ambient::current_id());
        let (stated, at_ms) = cause.unwrap_or_default();
        let initiating = match by {
            Some(actor) if actor.name == name => "user",
            Some(_) => "admin",
            None if ["user", "admin", "policy"].contains(&stated.as_str()) => {
                &stated
            }
            None => "system",
        };
        let (admin, user) = match change {
            "create" => ("created", "created."),
            "update" => ("replaced", "replaced."),
            "revoke" => {
                ("rotated: their previous versions were dropped", "rotated.")
            }
            _ => ("cleared", "cleared."),
        };
        let via = by.map(|a| a.via.as_str()).filter(|via| !via.is_empty());
        let mut event = json!({
            "username": name, "credentialType": CREDENTIAL_TYPE,
            "changeType": change, "initiatingEntity": initiating,
            "friendlyName": format!("{name}@{}", ctx.kerberos.realm),
            "via": via.unwrap_or("Kerberos"),
            "reasonAdmin":
                format!("The Kerberos keys of {name} were {admin} ({why})."),
            "reasonUser":
                format!("The Kerberos keys of your account were {user}"),
        });
        if by.is_none() && at_ms > 0 {
            event["eventTimestamp"] = json!(at_ms / 1000);
        }
        self.shared.deps.signals.say(Change::Credential(event));
    }
}

fn unsealed() -> (ErrorCode, &'static str, String) {
    (
        codes::STS_KRB_0108,
        "could not be sealed and were not stored",
        "no key-encryption key; in the clear they would be \
         password-equivalent in every directory dump"
            .to_string(),
    )
}

/// What the credential module tells when a password is in hand.
pub(super) struct Hearing(pub Weak<KerberosFamily>);

impl sts_authn_api::wiring::PasswordHeard for Hearing {
    fn heard(&self, name: &str, password: &str, facts: &Json) {
        if let Some(family) = self.0.upgrade() {
            family.observe(name, password, facts);
        }
    }
}
