// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `common/breached_passwords.ts` (#62 P6, #3040): a password screened
//! against the bundled list of common ones and then against Pwned
//! Passwords, in product mode with `risk.breachCheck` on (NIST SP 800-63B
//! section 3.1.1.2).
//!
//! BY K-ANONYMITY: the first five characters of the password's SHA-1 leave
//! this process, and nothing else about it does. What comes back is every
//! breached digest that starts with them, kept for
//! `risk.breachCacheMinutes`.
//!
//! A door SCREENS first ([`BreachedPasswords::screen`], which may wait for
//! the service) and sets the password after, on a thread that may not; the
//! rules in between read what the screen found
//! ([`BreachedPasswords::verdict`]). A door that did not screen is told
//! apart from a service that did not answer: the first is a defect in the
//! door, the second an outage, which `risk.breachCheckFailClosed` alone
//! makes a refusal.
//!
//! What is kept is kept under the address it was asked at, which a realm may
//! set for itself: one realm's service answers for no other realm.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use serde_json::{json, Value as Json};
use sts_cache::{
    clip_key, digest_key, BoundedMap, CacheRegistry, Counter, Descriptor,
    Policy, Row, Scope,
};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_credentials::common_passwords::listed;
use sts_credentials::ports::Breach;
use sts_crypto::content_hash::pwned_password_digest;

use crate::wiring::Environment;

const RANGES: &str = "passwords.breach-ranges";
const VERDICTS: &str = "passwords.breach-verdicts";

/// `CommonProperties.VERDICT_MS`: the time between a door screening a
/// password and the same request setting it.
const VERDICT_MS: i64 = 5 * 60 * 1000;

/// `CommonProperties.MAX_VERDICTS`.
const MAX_VERDICTS: usize = 1000;

/// How much of the digest is asked with.
const PREFIX: usize = 5;

/// What is waited for: the text of a range's answer, or why there is none.
pub type RangeAnswer<'a> =
    Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;

/// The one request this module makes, by the runtime's way out.
pub trait RangeApi: Send + Sync {
    /// `GET url`, given up after `timeout_ms`.
    fn range<'a>(&'a self, url: &'a str, timeout_ms: u64) -> RangeAnswer<'a>;
}

struct Range {
    at: i64,
    counts: HashMap<String, u64>,
}

struct Held {
    at: i64,
    breach: Breach,
}

#[derive(Default)]
struct Tally {
    screened: AtomicU64,
    breached: AtomicU64,
    unanswered: AtomicU64,
    from_cache: AtomicU64,
}

/// The screen of one process.
pub struct BreachedPasswords {
    env: Arc<Environment>,
    api: OnceLock<Arc<dyn RangeApi>>,
    // Of the whole process, as the service's answers are.
    ranges: Mutex<BoundedMap<String, Range>>,
    verdicts: Mutex<BoundedMap<String, Held>>,
    counts: (Counter, Counter),
    tally: Tally,
    since: i64,
    now: fn() -> i64,
}

fn locked<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

fn clock() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// The suffixes of one answer and how often each was seen. A padded answer
// lists decoys with a count of zero.
fn counts_in(answer: &str) -> HashMap<String, u64> {
    answer
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(suffix, count)| {
            (
                suffix.trim().to_uppercase(),
                count.trim().parse().unwrap_or(0),
            )
        })
        .filter(|(suffix, _)| !suffix.is_empty())
        .collect()
}

impl BreachedPasswords {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(env: Arc<Environment>) -> BreachedPasswords {
        BreachedPasswords::at(env, clock)
    }

    fn at(env: Arc<Environment>, now: fn() -> i64) -> BreachedPasswords {
        let counts = (Counter::detached(), Counter::detached());
        BreachedPasswords {
            env,
            api: OnceLock::new(),
            ranges: Mutex::new(BoundedMap::new(
                RANGES,
                Policy::EvictOldest,
                counts.0.clone(),
            )),
            verdicts: Mutex::new(BoundedMap::new(
                VERDICTS,
                Policy::EvictOldest,
                counts.1.clone(),
            )),
            counts,
            tally: Tally::default(),
            since: now(),
            now,
        }
    }

    /// The way out, which is built after the sign-in. Until it is here the
    /// service does not answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn asked_through(&self, api: Arc<dyn RangeApi>) {
        if self.api.set(api).is_err() {
            tracing::debug!("the breached-password service was already wired");
        }
    }

    /// `enabled()`.
    // Hot path: two lookups.
    pub fn enabled(&self) -> bool {
        self.env.predicate("verifiesCredentials")
            && self.env.setting("risk.breachCheck") == json!("on")
    }

    fn number(&self, key: &str) -> i64 {
        self.env.setting(key).as_i64().unwrap_or(0)
    }

    fn base(&self) -> String {
        self.env
            .setting("risk.breachApiUrl")
            .as_str()
            .unwrap_or("")
            .to_string()
    }

    fn range_ttl_ms(&self) -> i64 {
        self.number("risk.breachCacheMinutes") * 60_000
    }

    /// `screen(password)`: whether it is a breached one, waiting for the
    /// service where nothing here can say. The verdict is kept for
    /// [`Self::verdict`].
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn screen(&self, password: &str) -> bool {
        if password.is_empty() || !self.enabled() {
            return false;
        }
        let digest = pwned_password_digest(password);
        let base = self.base();
        let breach = if listed(password) {
            Breach::Breached
        } else {
            self.asked(&base, &digest).await
        };
        let count = match breach {
            Breach::Unanswered | Breach::Unscreened => &self.tally.unanswered,
            Breach::Breached | Breach::Clean => &self.tally.screened,
        };
        count.fetch_add(1, Ordering::Relaxed);
        let breached = matches!(breach, Breach::Breached);
        if breached {
            self.tally.breached.fetch_add(1, Ordering::Relaxed);
        }
        let at = (self.now)();
        let mut verdicts = locked(&self.verdicts);
        let key = format!("{base} {digest}");
        // The newest again, so that what goes first is the oldest.
        verdicts.remove(&key);
        verdicts.insert(key, Held { at, breach }, MAX_VERDICTS, None);
        breached
    }

    async fn asked(&self, base: &str, digest: &str) -> Breach {
        let (prefix, suffix) = digest.split_at(PREFIX);
        let url = format!("{base}{prefix}");
        let verdict = |counts: &HashMap<String, u64>| {
            if counts.get(suffix).is_some_and(|seen| *seen > 0) {
                Breach::Breached
            } else {
                Breach::Clean
            }
        };
        let ttl = self.range_ttl_ms();
        let held = {
            let ranges = locked(&self.ranges);
            ranges
                .peek(&url)
                .filter(|r| (self.now)() - r.at <= ttl)
                .map(|r| verdict(&r.counts))
        };
        if let Some(held) = held {
            self.counts.0.hit();
            self.tally.from_cache.fetch_add(1, Ordering::Relaxed);
            return held;
        }
        self.counts.0.miss();
        let timeout = self.number("risk.breachTimeoutMs");
        let answer = match self.api.get() {
            Some(api) => {
                let timeout = u64::try_from(timeout).unwrap_or(0).max(1);
                api.range(&url, timeout).await
            }
            None => Err("this process has no way out yet".to_string()),
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(why) => {
                let closed = self.env.setting("risk.breachCheckFailClosed")
                    == json!(true);
                tracing::warn!(
                    "{}breached passwords: the range API at {} did not answer \
                     ({}); the password {}",
                    tag(codes::STS_AUTHN_0224),
                    base,
                    why,
                    if closed {
                        "is refused (risk.breachCheckFailClosed)."
                    } else {
                        "is set unscreened."
                    }
                );
                return Breach::Unanswered;
            }
        };
        let counts = counts_in(&answer);
        let found = verdict(&counts);
        let most = usize::try_from(self.number("risk.breachCacheSize"))
            .unwrap_or(1)
            .max(1);
        let at = (self.now)();
        let mut ranges = locked(&self.ranges);
        ranges.remove(&url);
        ranges.insert(url, Range { at, counts }, most, None);
        found
    }

    /// `breachVerdictOf(password)`: the list's answer, or what the door's
    /// screen found.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn verdict(&self, password: &str) -> Breach {
        if listed(password) {
            return Breach::Breached;
        }
        let key =
            format!("{} {}", self.base(), pwned_password_digest(password));
        let verdicts = locked(&self.verdicts);
        let held = verdicts
            .peek(&key)
            .filter(|row| (self.now)() - row.at <= VERDICT_MS)
            .map(|row| row.breach);
        match held {
            Some(breach) => {
                self.counts.1.hit();
                breach
            }
            None => {
                self.counts.1.miss();
                Breach::Unscreened
            }
        }
    }

    /// `metrics()`, for Monitoring > Risk Scoring.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn metrics(&self) -> Json {
        let of = |count: &AtomicU64| count.load(Ordering::Relaxed);
        json!({ "enabled": self.enabled(), "since": self.since,
                "screened": of(&self.tally.screened),
                "breached": of(&self.tally.breached),
                "unanswered": of(&self.tally.unanswered),
                "fromCache": of(&self.tally.from_cache) })
    }

    /// Puts both caches on the registry, whose job ejects what is past.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register_caches(self: &Arc<Self>, registry: &CacheRegistry) {
        registry.register_counted(
            Arc::new(Ranges(self.clone())),
            self.counts.0.clone(),
        );
        registry.register_counted(
            Arc::new(Verdicts(self.clone())),
            self.counts.1.clone(),
        );
    }
}

struct Ranges(Arc<BreachedPasswords>);

impl Descriptor for Ranges {
    fn name(&self) -> &str {
        RANGES
    }
    fn title(&self) -> &str {
        "Breached-password ranges"
    }
    fn description(&self) -> &str {
        "Pwned Passwords range answers, by the five-character SHA-1 prefix \
         asked for (#62 P6): which password digests under it are known to be \
         breached, and how often."
    }
    fn owner(&self) -> &str {
        "common/breached_passwords.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Process
    }
    fn max_entries(&self) -> usize {
        usize::try_from(self.0.number("risk.breachCacheSize")).unwrap_or(1)
    }
    fn bound(&self) -> String {
        "Enforced: risk.breachCacheSize prefixes; full, the oldest is \
         dropped and asked again when next needed."
            .to_string()
    }
    fn lifetime(&self) -> String {
        "risk.breachCacheMinutes after it was fetched.".to_string()
    }
    fn settings(&self) -> Vec<String> {
        vec![
            "risk.breachCacheMinutes".to_string(),
            "risk.breachCacheSize".to_string(),
        ]
    }
    fn hit_meaning(&self) -> String {
        "a prefix already asked, so no request was made".to_string()
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let ttl = self.0.range_ttl_ms();
        let ranges = locked(&self.0.ranges);
        Ok(ranges
            .iter()
            .map(|(url, range)| {
                let from = url.len().saturating_sub(PREFIX);
                let prefix = url.get(from..).unwrap_or(url);
                Row {
                    basis: format!("{} suffix(es)", range.counts.len()),
                    ..Row::timed(
                        None,
                        clip_key(prefix, 0),
                        Some(range.at + ttl),
                        now,
                    )
                }
            })
            .collect())
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        let ttl = self.0.range_ttl_ms();
        Ok(locked(&self.0.ranges).eject(|_, range| now - range.at > ttl))
    }
}

struct Verdicts(Arc<BreachedPasswords>);

impl Descriptor for Verdicts {
    fn name(&self) -> &str {
        VERDICTS
    }
    fn title(&self) -> &str {
        "Breached-password verdicts"
    }
    fn description(&self) -> &str {
        "Whether a password a door just screened is breached, for the \
         synchronous password rules to read in the same request (#62 P6). \
         Keyed by a digest of the password, never the password."
    }
    fn owner(&self) -> &str {
        "common/breached_passwords.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Process
    }
    fn max_entries(&self) -> usize {
        MAX_VERDICTS
    }
    fn bound(&self) -> String {
        format!(
            "Enforced: {MAX_VERDICTS} verdicts; full, the oldest is dropped."
        )
    }
    fn lifetime(&self) -> String {
        "five minutes after the password was screened.".to_string()
    }
    fn hit_meaning(&self) -> String {
        "a verdict found for a password being set".to_string()
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let verdicts = locked(&self.0.verdicts);
        Ok(verdicts
            .iter()
            .map(|(key, row)| Row {
                basis: match row.breach {
                    Breach::Breached => "breached",
                    Breach::Unanswered => "unanswered",
                    Breach::Clean | Breach::Unscreened => "not found",
                }
                .to_string(),
                ..Row::timed(
                    None,
                    digest_key(key),
                    Some(row.at + VERDICT_MS),
                    now,
                )
            })
            .collect())
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        Ok(locked(&self.0.verdicts).eject(|_, row| now - row.at > VERDICT_MS))
    }
}
