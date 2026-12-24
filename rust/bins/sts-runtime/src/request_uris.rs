// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CONTENT OF A REGISTERED `request_uri` (RFC 9101 section 5.2),
//! `contentOf()` and what it calls in `request_object.ts`.
//!
//! Matching the registration says that the REQUEST cannot choose the
//! address, not that nobody did: dynamic registration takes one from
//! whoever registers. So it goes through the outbound door, whose rules
//! about addresses, private ones and redirects are every other fetch's.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use hyper::Method;
use sts_cache::{clip_key, CacheRegistry, Counter, Descriptor, Row, Scope};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm_lifecycle::{ForgetsRealm, RealmLifecycle};
use sts_core::settings::Settings;
use sts_oauth::par::Refusal;
use sts_oauth::token_endpoint::Awaited;
use sts_registers::applications::checks::oauth::request_uri_problem;
use sts_registers::applications::ApplicationRegistry;
use sts_trust::outbound::hosts::Exemption;
use sts_trust::outbound::policy::FEDERATION;

use crate::outbound::{Ask, Effect, How, OutboundDoor, Unanswered};

/// `MAX_CACHED_REQUEST_URIS`, per realm.
const MAX_CACHED: usize = 256;
const MEDIA_TYPE: &str = "application/oauth-authz-req+jwt";

struct Copy {
    content: String,
    at: i64,
    until: i64,
}

/// A realm as it was made: one made again under the id is another.
type Instance = (String, Option<i64>);

/// `requestUriCache`, by the realm and by the WHOLE address: the fragment is
/// what names a version of the content. Held by this process alone, since a
/// stale copy brought back by a restart is what it must not hand out. A copy
/// is the realm's the fetch began in, so that one that ends after the realm
/// was removed is not found by a realm made again under the name.
struct Copies {
    settings: Arc<Settings>,
    // realm: forgotten with it (`ForgetsRealm`).
    held: Mutex<HashMap<(Instance, String), Copy>>,
}

impl ForgetsRealm for Copies {
    #[tracing::instrument(level = "debug", skip(self))]
    fn forget_realm(&self, id: &str) {
        self.lock().retain(|((realm, _), _), _| realm != id);
    }
}

fn here() -> Instance {
    let realm = sts_core::realm::current();
    (realm.id.clone(), realm.created_at)
}

impl Copies {
    fn lock(&self) -> MutexGuard<'_, HashMap<(Instance, String), Copy>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn seconds(&self) -> i64 {
        self.settings.value_of("oauth2.requestUriCacheS").as_int()
    }

    fn found(&self, here: &Instance, uri: &str, now: i64) -> Option<String> {
        let held = self.lock();
        let one = held.get(&(here.clone(), uri.to_string()))?;
        (one.until > now).then(|| one.content.clone())
    }

    fn keep(&self, here: Instance, uri: &str, content: &str, now: i64) {
        let mut held = self.lock();
        let mine = || held.iter().filter(|((of, _), _)| *of == here);
        let is_full = mine().count() >= MAX_CACHED;
        let oldest = mine().min_by_key(|(_, one)| one.at);
        if let Some(key) =
            oldest.map(|(key, _)| key.clone()).filter(|_| is_full)
        {
            held.remove(&key);
        }
        held.insert(
            (here, uri.to_string()),
            Copy {
                content: content.to_string(),
                at: now,
                until: now + self.seconds() * 1000,
            },
        );
    }
}

impl Descriptor for Copies {
    fn name(&self) -> &str {
        "oauth2.request-uri"
    }
    fn title(&self) -> &str {
        "Fetched request objects"
    }
    fn description(&self) -> &str {
        "The content of a registered RFC 9101 request_uri, kept so a client \
         that sends the same URI again is not fetched again (OpenID Connect \
         Core section 6.2). Off unless oauth2.requestUriCacheS is set."
    }
    fn owner(&self) -> &str {
        "oauth-oidc/request_object.ts"
    }
    fn scope(&self) -> Scope {
        Scope::Realm
    }
    fn max_entries(&self) -> usize {
        MAX_CACHED
    }
    fn bound(&self) -> String {
        format!(
            "Enforced: {MAX_CACHED} fetched request objects per realm, the \
             oldest dropped and fetched again when next used."
        )
    }
    fn lifetime(&self) -> String {
        match self.seconds() {
            0 => "Off: oauth2.requestUriCacheS is 0, so nothing is kept."
                .to_string(),
            seconds => format!(
                "oauth2.requestUriCacheS ({seconds} s) after the fetch, per \
                 realm; the oldest goes first when full."
            ),
        }
    }
    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let held = self.lock();
        let rows = held.iter().map(|(((realm, _), uri), held)| {
            Row::timed(
                Some(realm.clone()),
                clip_key(uri, 0),
                Some(held.until),
                now,
            )
        });
        Ok(rows.collect())
    }
    fn ejects(&self) -> bool {
        true
    }
    fn eject(&self, now: i64) -> Result<usize, String> {
        let mut held = self.lock();
        let before = held.len();
        held.retain(|_, one| one.until > now);
        Ok(before - held.len())
    }
    fn settings(&self) -> Vec<String> {
        vec!["oauth2.requestUriCacheS".into()]
    }
}

/// Fetches what clients registered.
pub struct RequestUris {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    outbound: Arc<OutboundDoor>,
    applications: Arc<ApplicationRegistry>,
    copies: Arc<Copies>,
    looked: Counter,
}

fn refused(code: ErrorCode, why: String) -> Refusal {
    (code, "invalid_request_uri", why)
}

/// `fragmentProblem()`, OpenID Connect Core section 6.2: a fragment of the
/// shape of a SHA-256 names the content it was written for.
fn fragment_problem(uri: &str, content: &str) -> Option<String> {
    let fragment = uri.split_once('#')?.1;
    let shaped = fragment.len() == 43
        && fragment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !shaped {
        return None;
    }
    let digest = sts_crypto::b64::encode(
        &sts_crypto::jws_alg::Hash::Sha256.digest(content.as_bytes()),
    );
    (digest != fragment).then(|| {
        format!(
            "the request_uri's fragment is \"{fragment}\", which is the \
             SHA-256 of a different request object: what it answers with now \
             hashes to \"{digest}\" (OpenID Connect Core section 6.2). The \
             content has changed since the URI was written, so it is not used."
        )
    })
}

impl RequestUris {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        mode: Arc<Mode>,
        outbound: Arc<OutboundDoor>,
        applications: Arc<ApplicationRegistry>,
        caches: &CacheRegistry,
        lifecycle: &RealmLifecycle,
    ) -> RequestUris {
        let copies = Arc::new(Copies {
            settings: settings.clone(),
            held: Mutex::default(),
        });
        lifecycle.forgotten_by(&copies);
        RequestUris {
            looked: caches.register(copies.clone()),
            settings,
            mode,
            outbound,
            applications,
            copies,
        }
    }

    /// What stopped the fetch, in one sentence.
    fn unanswered(&self, url: &str, cap: usize, one: Unanswered) -> Refusal {
        let why = one.why.trim_end_matches('.');
        let not_fetched = |code| {
            refused(
                code,
                format!("the request_uri \"{url}\" was not fetched: {why}."),
            )
        };
        let failed = |rest: String| {
            refused(
                codes::STS_OAUTH_0347,
                format!("the request_uri \"{url}\" {rest}."),
            )
        };
        match one.how {
            How::Off | How::Url | How::Host | How::InUnit => {
                not_fetched(codes::STS_OAUTH_1004)
            }
            How::Build => {
                not_fetched(one.code.unwrap_or(codes::STS_OAUTH_0347))
            }
            How::TimedOut => failed(format!(
                "gave no answer in time (oauth2.requestUriTimeoutMs): {why}"
            )),
            How::TooLarge => failed(format!(
                "answered with more than {cap} bytes \
                 (oauth2.requestUriMaxBytes)"
            )),
            How::Peer | How::Network => {
                failed(format!("could not be fetched: {why}"))
            }
        }
    }

    // `fetchRequestUri()` and `dialRequestUri()`.
    async fn fetch(&self, uri: &str) -> Result<String, Refusal> {
        let target = uri.split('#').next().unwrap_or_default();
        if let Some(problem) = request_uri_problem(&self.applications, target) {
            return Err(refused(
                codes::STS_OAUTH_0346,
                format!(
                    "the registered request_uri cannot be fetched: {problem}."
                ),
            ));
        }
        let number = |key: &str| {
            u64::try_from(self.settings.value_of(key).as_int()).unwrap_or(0)
        };
        let cap = usize::try_from(number("oauth2.requestUriMaxBytes"))
            .unwrap_or(usize::MAX);
        let answer = self
            .outbound
            .send(Ask {
                family: &FEDERATION,
                url: target,
                method: Method::GET,
                headers: vec![(
                    "accept",
                    format!("{MEDIA_TYPE}, application/jwt;q=0.9"),
                )],
                body: Vec::new(),
                agent: "request-uri",
                timeout: Duration::from_millis(number(
                    "oauth2.requestUriTimeoutMs",
                )),
                cap,
                ca: Vec::new(),
                identity: None,
                exemption: Exemption::default(),
                // Plain http is judged above, by the mode's own rule for a
                // request_uri; what comes back is a signed object.
                signed_artifact: true,
                effect: Effect::Asks,
            })
            .await
            .map_err(|one| self.unanswered(target, cap, one))?;
        if answer.status != 200 {
            return Err(refused(
                codes::STS_OAUTH_0347,
                format!(
                    "the request_uri \"{target}\" answered HTTP {}{}, where \
                     a request object was expected.",
                    answer.status,
                    if (300..400).contains(&answer.status) {
                        " — a redirect, which is not followed (RFC 9101 \
                         section 10.4)"
                    } else {
                        ""
                    }
                ),
            ));
        }
        let kind = answer
            .header("content-type")
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if kind != MEDIA_TYPE && kind != "application/jwt" {
            let named = if kind.is_empty() { "(none)" } else { &kind };
            if !self.mode.accepts_loose_request_uris() {
                return Err(refused(
                    codes::STS_OAUTH_0348,
                    format!(
                        "the request_uri \"{target}\" answered with the \
                         media type \"{named}\", and a request object is \
                         {MEDIA_TYPE} (RFC 9101 section 5.2) or \
                         application/jwt. Product mode refuses anything else."
                    ),
                ));
            }
            tracing::warn!(
                "request_object: the registered request_uri {target} \
                 answered \"{named}\" rather than {MEDIA_TYPE}, which \
                 development mode accepts."
            );
        }
        match String::from_utf8(answer.body) {
            Ok(content) => Ok(content.trim().to_string()),
            Err(e) => Err(refused(
                codes::STS_OAUTH_0347,
                format!("the request_uri \"{target}\" could not be read: {e}."),
            )),
        }
    }

    async fn content_of(&self, uri: &str) -> Result<String, Refusal> {
        let keeps = self.copies.seconds() > 0;
        let now = sts_core::time::now_ms_f64() as i64;
        let here = here();
        if keeps {
            if let Some(content) = self.copies.found(&here, uri, now) {
                self.looked.hit();
                return Ok(content);
            }
            self.looked.miss();
        }
        let content = self.fetch(uri).await?;
        if self
            .settings
            .value_of("oauth2.requestUriFragmentCheck")
            .as_bool()
        {
            if let Some(problem) = fragment_problem(uri, &content) {
                return Err(refused(codes::STS_OAUTH_0349, problem));
            }
        }
        if keeps {
            self.copies.keep(here, uri, &content, now);
        }
        Ok(content)
    }
}

impl sts_oauth::request_object::RequestUris for RequestUris {
    fn content<'a>(
        &'a self,
        uri: &'a str,
    ) -> Awaited<'a, Result<String, Refusal>> {
        Box::pin(self.content_of(uri))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn a_fragment_names_the_content_it_was_written_for() {
        let digest = sts_crypto::b64::encode(
            &sts_crypto::jws_alg::Hash::Sha256.digest(b"one"),
        );
        let at = |fragment: &str| format!("https://rp.example/ro#{fragment}");
        assert_eq!(fragment_problem(&at(&digest), "one"), None);
        assert!(fragment_problem(&at(&digest), "two").is_some());
        // A cache signal of the client's own is no digest.
        assert_eq!(fragment_problem(&at("v2"), "two"), None);
        assert_eq!(fragment_problem("https://rp.example/ro", "two"), None);
    }

    fn copies() -> Arc<Copies> {
        let settings = Settings::new(
            serde_json::json!({ "oauth2": { "requestUriCacheS": 60 } }),
            Default::default(),
        );
        Arc::new(Copies {
            settings: Arc::new(settings),
            held: Mutex::default(),
        })
    }

    #[test]
    fn a_realm_made_again_finds_no_copy_of_the_one_before() {
        let lifecycle = crate::devices::tests_lifecycle();
        let copies = copies();
        lifecycle.forgotten_by(&copies);
        let make = || {
            let none = serde_json::Map::new();
            let made = lifecycle.create("acme", "", "", "", &none, false);
            let made = made.unwrap();
            (made.id.clone(), made.created_at)
        };
        let uri = "https://client.example/request.jwt#1";
        let old = make();
        copies.keep(old.clone(), uri, "one", 0);
        assert!(copies.found(&old, uri, 1).is_some());
        lifecycle.remove("acme").unwrap();
        assert!(copies.lock().is_empty());
        // A fetch that was on its way when the realm went.
        std::thread::sleep(Duration::from_millis(2));
        let new = make();
        assert_ne!(old, new);
        copies.keep(old, uri, "late", 0);
        assert!(copies.found(&new, uri, 1).is_none());
    }

    #[test]
    fn the_oldest_makes_room() {
        let copies = copies();
        let here = ("default".to_string(), None);
        for n in 0..=MAX_CACHED {
            copies.keep(here.clone(), &format!("u{n}"), "", n as i64);
        }
        assert_eq!(copies.lock().len(), MAX_CACHED);
        assert!(copies.found(&here, "u0", 1).is_none());
    }
}
