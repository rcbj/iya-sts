// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A CERTIFICATE'S ISSUERS HAVE SINCE TAKEN BACK
//! (`common/revocation_status.js`): this service's own registers for a
//! certificate it signed, and for anybody else's the CRL and the OCSP
//! responder that certificate names.
//!
//! | Module | What it ports |
//! |---|---|
//! | [`policy`] | off, soft-fail or hard-fail, and the settings of a fetch |
//! | [`verdict`] | the answer, and what the policy makes of it |
//! | `question` | one question: the walk up the chain, and each foreign link |
//! | `lists` | the CRL route: points, signers, scopes, deltas |
//! | `responders` | the OCSP route |
//! | `fetch` | an address vetted, dialled, bounded |
//! | [`ldap_url`] | the one search that names one entry |
//! | [`registered`] | a certificate a party registered, and its issuers |
//! | [`presented`] | the chains of full handshakes, for resumed ones |
//! | `report` | the caches as the registry and a page see them |
//!
//! Reading a certificate, a list or a response and verifying its signature
//! is `sts-pki`'s `status`; the anchor of a path is the door's. NOTHING IS
//! DIALLED for a chain that did not verify: an address in it is one a
//! stranger wrote.
//!
//! WHERE NODE THROWS, this answers [`Fault`]: a truststore this question
//! needed could not be read, and the caller refuses.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use sts_core::errors::codes;
use sts_core::log::tag;
use sts_pki::status::Held;

use crate::checks::Checks;
use crate::locked;
use crate::paths::Paths;
use crate::ports::{ChainStore, Clock, NamedFiles, Nonces, Outbound};
use crate::rules::Rules;
use crate::truststores::Truststores;
use crate::Fault;

mod caches;
mod fetch;
pub mod ldap_url;
mod lists;
pub mod policy;
pub mod presented;
mod question;
pub mod registered;
mod report;
mod responders;
pub mod verdict;

pub(crate) use caches::Counted;
pub use policy::{InternalHostsWriteRule, Policy};
pub use question::{names_source, IssuerMissing, Missing, Options, Presented};
pub use verdict::{Link, Status, Verdict};

use caches::Flights;
use fetch::PemFile;
use lists::ListEntry;
use responders::AnswerEntry;

/// How deep a chain, and a chain of issuers, is followed.
pub(crate) const MAX_DEPTH: usize = 8;
const PARSE_MEMO_ENTRIES: usize = 8192;
const REFUSED_HOSTS_HELD: usize = 256;
const WARNED_NOT_DIALLED_MAX: usize = 256;

/// An answer, a reason there is none, or a fault that throws in Node.
type Attempt<T> = Result<Result<T, String>, Fault>;

/// A failure remembered (`failures`).
#[derive(Debug, Clone)]
struct Failure {
    until_ms: i64,
    why: String,
}

/// The issuer certificates one caIssuers address answered with.
#[derive(Clone)]
struct Fetched {
    certs: Vec<Arc<Held>>,
    expires_ms: i64,
}

/// What the engine asks of the rest of the service.
pub struct Sources {
    pub rules: Arc<Rules>,
    pub truststores: Arc<Truststores>,
    pub checks: Arc<Checks>,
    pub paths: Arc<Paths>,
    pub outbound: Arc<dyn Outbound>,
    pub files: Arc<dyn NamedFiles>,
    pub chains: Arc<dyn ChainStore>,
    pub clock: Arc<dyn Clock>,
    pub nonces: Arc<dyn Nonces>,
    /// The service's version, for the `User-Agent` (`version.js`).
    pub version: String,
}

/// The engine: one for the process, whatever realm asks.
pub struct Revocation {
    rules: Arc<Rules>,
    truststores: Arc<Truststores>,
    checks: Arc<Checks>,
    paths: Arc<Paths>,
    outbound: Arc<dyn Outbound>,
    files: Arc<dyn NamedFiles>,
    chains: Arc<dyn ChainStore>,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn Nonces>,
    version: String,
    lists: Counted<Arc<ListEntry>>,
    answers: Counted<Arc<AnswerEntry>>,
    issuers: Counted<Fetched>,
    failures: Counted<Failure>,
    /// This service's own authorities, parsed once per PEM.
    tiers: Counted<Option<Arc<Held>>>,
    presented: Counted<()>,
    // realm: holds nothing of a realm.
    pem_files: Mutex<HashMap<String, Arc<PemFile>>>,
    pem_reads: Counted<()>,
    list_flights: Flights<Attempt<lists::GotList>>,
    issuer_flights: Flights<Attempt<Vec<Arc<Held>>>>,
    answer_flights: Flights<Attempt<responders::GotAnswer>>,
    refused_hosts: Mutex<Vec<String>>,
    // realm: only which log lines were said.
    warned: Mutex<HashSet<String>>,
}

impl Revocation {
    // Hot path: a constructor.
    pub fn new(from: Sources) -> Revocation {
        Revocation {
            rules: from.rules,
            truststores: from.truststores,
            checks: from.checks,
            paths: from.paths,
            outbound: from.outbound,
            files: from.files,
            chains: from.chains,
            clock: from.clock,
            nonces: from.nonces,
            version: from.version,
            lists: Counted::new("revocation.crl"),
            answers: Counted::new("revocation.ocsp"),
            issuers: Counted::new("revocation.ca-certificates"),
            failures: Counted::new("revocation.failures"),
            tiers: Counted::new("revocation.parsed-tiers"),
            presented: Counted::new("revocation.presented-chains"),
            pem_files: Mutex::new(HashMap::new()),
            pem_reads: Counted::new("revocation.pem-files"),
            list_flights: Flights::new(),
            issuer_flights: Flights::new(),
            answer_flights: Flights::new(),
            refused_hosts: Mutex::new(Vec::new()),
            warned: Mutex::new(HashSet::new()),
        }
    }

    /// `policy()`, in the ambient realm.
    // Hot path: asked several times a verdict.
    pub fn policy(&self) -> Policy {
        policy::policy(&self.rules)
    }

    fn now(&self) -> i64 {
        self.clock.now_ms()
    }

    /// `failedRecently()`: why, where the address failed and may not be
    /// asked again yet.
    fn failed_recently(&self, key: &str, counted: bool) -> Option<String> {
        let now = self.now();
        let gone = |f: &Failure| f.until_ms <= now;
        let held = if counted {
            self.failures.live(key, gone)
        } else {
            self.failures.peek_live(key, gone)
        };
        held.map(|f| {
            format!("{} (remembered for pki.revocationFailureRetryS)", f.why)
        })
    }

    /// `rememberFailure()`.
    fn remember_failure(&self, key: &str, why: &str) {
        if let Some(ms) = self.failure_memory_ms() {
            self.failures.put(
                key,
                Failure {
                    until_ms: self.now().saturating_add(ms),
                    why: why.to_string(),
                },
                self.cache_limit(),
            );
        }
    }

    /// `parsedTier()`: one of this service's own certificates. The whole
    /// memo goes when it is full.
    fn tier(&self, pem: &str) -> Option<Arc<Held>> {
        if pem.is_empty() {
            return None;
        }
        if let Some(held) = self.tiers.live(pem, |_| false) {
            return held;
        }
        let read = Held::from_pem(pem);
        if self.tiers.len() >= PARSE_MEMO_ENTRIES {
            self.tiers.clear();
        }
        self.tiers.put(pem, read.clone(), PARSE_MEMO_ENTRIES);
        read
    }

    /// `heldAuthorityKey()`: changes whenever an authority of this service
    /// does, for a cache keyed on them.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn held_authority_key(&self) -> String {
        question::authority_tiers(&*self.paths.own)
            .iter()
            .map(|one| {
                let text = |key: &str| {
                    one.tier[key].as_str().filter(|t| !t.is_empty())
                };
                format!(
                    "{}/{}={}",
                    one.scope,
                    one.ca,
                    text("thumbprint")
                        .or_else(|| text("serialHex"))
                        .unwrap_or("")
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    /// `forgetUnheldTiers()`: called when a realm is removed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn forget_unheld_tiers(&self) -> usize {
        let held: HashSet<String> = question::authority_tiers(&*self.paths.own)
            .iter()
            .filter_map(|one| one.tier["certificatePem"].as_str())
            .map(str::to_string)
            .collect();
        self.tiers.retain(|pem| held.contains(pem))
    }

    /// `warnNotDialled()`: said once per address, up to a bound.
    fn warn_not_dialled(&self, subject: &str, addresses: &[String]) {
        for address in addresses {
            {
                let mut warned = locked(&self.warned);
                if warned.contains(address)
                    || warned.len() >= WARNED_NOT_DIALLED_MAX
                {
                    continue;
                }
                warned.insert(address.clone());
            }
            tracing::warn!(
                "{}revocation: \"{}\" names a revocation address this service is configured not to dial: {}. Its status cannot be established, so hard-fail refuses it. (Said once per address per process.)",
                tag(codes::STS_PKI_0188),
                subject.replace('\n', ", "),
                address
            );
        }
    }

    /// `noteRefusedHost()`: said once while it stays refused.
    fn note_refused_host(&self, host: &str, why: Option<&str>) {
        let key = host.to_lowercase();
        {
            let mut held = locked(&self.refused_hosts);
            let at = held.iter().position(|h| *h == key);
            match (why, at) {
                (None, Some(i)) => {
                    held.remove(i);
                    return;
                }
                (None, None) | (Some(_), Some(_)) => return,
                (Some(_), None) => {
                    held.push(key);
                    if held.len() > REFUSED_HOSTS_HELD {
                        held.remove(0);
                    }
                }
            }
        }
        tracing::warn!(
            "{}revocation: \"{}\" is not dialled: {} Said once while it stays refused.",
            tag(codes::STS_PKI_0326),
            host,
            why.unwrap_or("")
        );
    }

    /// `resetCache()`, for a test. What other nodes hold is theirs.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reset(&self) {
        self.lists.clear();
        self.answers.clear();
        self.issuers.clear();
        self.failures.clear();
        self.tiers.clear();
        locked(&self.pem_files).clear();
    }
}
