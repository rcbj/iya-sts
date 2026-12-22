// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The engine's caches as the registry (`/admin/caches`) and the
//! revocation page see them (`registerCaches()`, `cacheReport()`). The
//! registry's own per-process job ejects what has expired; no timer is
//! started here.
//!
//! A descriptor's methods are asked while a page is drawn and are a hot
//! path of nothing; they are one-line accessors and carry no span.

use std::sync::Arc;

use serde::Serialize;
use sts_cache::{clip_key, CacheRegistry, Counter, Descriptor, Row, Scope};

use super::lists::ListRow;
use super::presented::PRESENTED_CHAIN_ENTRIES;
use super::responders::AnswerRow;
use super::{Revocation, PARSE_MEMO_ENTRIES};
use crate::locked;

/// `cacheReport()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheReport {
    pub lists: Vec<ListRow>,
    pub ocsp_responses: Vec<AnswerRow>,
    pub failures: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Lists,
    Answers,
    Issuers,
    Failures,
    Tiers,
    Presented,
    PemFiles,
}

const ALL: [Which; 7] = [
    Which::Lists,
    Which::Answers,
    Which::Issuers,
    Which::Failures,
    Which::Tiers,
    Which::Presented,
    Which::PemFiles,
];

struct Cache {
    engine: Arc<Revocation>,
    which: Which,
}

const PEM_FILE_SETTINGS: [&str; 3] = [
    "pki.revocationCrlIssuersFile",
    "pki.revocationLdapCaFile",
    "pki.revocationHttpsCaFile",
];

impl Which {
    fn text(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Which::Lists => (
                "revocation.crl",
                "Certificate revocation lists",
                "CRLs fetched to check a presented certificate, parsed and \
                 verified, keyed by distribution point URL and the \
                 fingerprints of the signers they were verified against.",
            ),
            Which::Answers => (
                "revocation.ocsp",
                "OCSP responses",
                "OCSP answers about one certificate each, keyed by responder \
                 URL, issuer fingerprint and serial number.",
            ),
            Which::Issuers => (
                "revocation.ca-certificates",
                "Fetched issuer certificates",
                "Certificates fetched from an Authority Information Access \
                 caIssuers URL or an LDAP cACertificate attribute, to build \
                 a path for a revocation check. Never trusted for being \
                 fetched.",
            ),
            Which::Failures => (
                "revocation.failures",
                "Failed revocation fetches",
                "A negative cache: a CRL, OCSP or certificate fetch that \
                 failed is not tried again until its retry window has \
                 passed, and the remembered failure is the answer \
                 meanwhile. A hit is a failure reused.",
            ),
            Which::Tiers => (
                "revocation.parsed-tiers",
                "Parsed trust-anchor certificates",
                "This service's own CA certificates, parsed once per PEM \
                 for the revocation register walk. Keyed by the PEM itself; \
                 a replaced CA has a different PEM and a fresh entry.",
            ),
            Which::Presented => (
                "revocation.presented-chains",
                "Client certificate chains, for resumed sessions",
                "The path a verified client certificate built on a full TLS \
                 handshake, keyed by the leaf, handed back when that session \
                 is RESUMED — a resumed session carries the leaf alone, and \
                 without this the revocation walk refuses a certificate that \
                 verified.",
            ),
            Which::PemFiles => (
                "revocation.pem-files",
                "Trust files read from disk",
                "The PEM files named by revocation settings, read once and \
                 kept until the file's modification time changes.",
            ),
        }
    }
}

impl Cache {
    fn setting(&self, key: &str) -> String {
        self.engine.setting_text(key)
    }
}

impl Descriptor for Cache {
    fn name(&self) -> &str {
        self.which.text().0
    }

    fn title(&self) -> &str {
        self.which.text().1
    }

    fn description(&self) -> &str {
        self.which.text().2
    }

    fn owner(&self) -> &str {
        "common/revocation_status.js"
    }

    fn scope(&self) -> Scope {
        Scope::Process
    }

    fn max_entries(&self) -> usize {
        match self.which {
            Which::Tiers => PARSE_MEMO_ENTRIES,
            Which::Presented => PRESENTED_CHAIN_ENTRIES,
            Which::PemFiles => PEM_FILE_SETTINGS.len(),
            _ => self.engine.cache_limit(),
        }
    }

    fn bound(&self) -> String {
        match self.which {
            Which::Lists | Which::Issuers => {
                "Enforced: pki.revocationCrlCacheEntries, the oldest write \
                 dropped and fetched again when next needed."
                    .to_string()
            }
            Which::Answers => {
                "Enforced: pki.revocationCrlCacheEntries, the oldest write \
                 dropped and asked again when next needed."
                    .to_string()
            }
            Which::Failures => {
                "Enforced: pki.revocationCrlCacheEntries, the oldest \
                 dropped; a dropped failure only means the address may be \
                 asked again sooner."
                    .to_string()
            }
            Which::Tiers => format!(
                "Enforced: {} parses; when full the whole memo is emptied and rebuilt as it is used.",
                PARSE_MEMO_ENTRIES
            ),
            Which::Presented => format!(
                "Enforced: {} leaves; the oldest is forgotten first.",
                PRESENTED_CHAIN_ENTRIES
            ),
            Which::PemFiles => format!(
                "Structural: one entry per setting that names a file ({}).",
                PEM_FILE_SETTINGS.join(", ")
            ),
        }
    }

    fn lifetime(&self) -> String {
        match self.which {
            Which::Lists | Which::Issuers => format!(
                "Until the earlier of the list's nextUpdate and pki.revocationCrlMaxAgeS ({} s) after it was fetched; the oldest write goes first when full.",
                self.setting("pki.revocationCrlMaxAgeS")
            ),
            Which::Answers => format!(
                "Until the earlier of the answer's nextUpdate and pki.revocationOcspMaxAgeS ({} s); the oldest write goes first when full.",
                self.setting("pki.revocationOcspMaxAgeS")
            ),
            Which::Failures => format!(
                "pki.revocationFailureRetryS ({} s) after the failure; zero remembers nothing.",
                self.setting("pki.revocationFailureRetryS")
            ),
            Which::Tiers => "No expiry: keyed by content. When full the \
                             whole memo is emptied at once."
                .to_string(),
            Which::Presented => {
                "Shared by every node and replicated (#406): an hour, or the \
                 main port's session lifetime and a minute when longer, \
                 renewed by the leaf's next full handshake; the oldest \
                 dropped when full."
                    .to_string()
            }
            Which::PemFiles => {
                "Until the named file changes on disk, or the setting names \
                 another file. One entry per setting."
                    .to_string()
            }
        }
    }

    fn entries(&self, now: i64) -> Result<Vec<Row>, String> {
        let e = &self.engine;
        let timed = |key: &str, until: i64| {
            Row::timed(None, clip_key(key, 0), Some(until), now)
        };
        let keyed = |key: String, until: Option<i64>, valid: bool| Row {
            realm: None,
            key,
            valid_until: until,
            valid,
            basis: "content-keyed".to_string(),
        };
        Ok(match self.which {
            Which::Lists => e.lists.rows(|k, v| timed(k, v.expires_ms)),
            Which::Answers => e.answers.rows(|k, v| timed(k, v.expires_ms)),
            Which::Issuers => e.issuers.rows(|k, v| timed(k, v.expires_ms)),
            Which::Failures => e.failures.rows(|k, v| timed(k, v.until_ms)),
            Which::Tiers => e.tiers.rows(|pem, cert| {
                let key = match cert {
                    Some(c) => format!(
                        "{} ({}…)",
                        c.subject_line(),
                        c.fingerprint256.get(..23).unwrap_or("")
                    ),
                    None => {
                        format!("unparsable PEM of {} characters", pem.len())
                    }
                };
                keyed(key, None, true)
            }),
            Which::Presented => e
                .chains
                .entries()
                .into_iter()
                .map(|(key, row)| {
                    keyed(
                        format!(
                            "leaf sha256 {}… ({} above it)",
                            key.get(..16).unwrap_or(&key),
                            row.chain.len()
                        ),
                        Some(row.until),
                        row.until > now,
                    )
                })
                .collect(),
            Which::PemFiles => {
                let held: Vec<_> = locked(&e.pem_files)
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                held.into_iter()
                    .map(|(setting, file)| Row {
                        basis: "file modification time".to_string(),
                        ..keyed(
                            format!("{} → {}", setting, file.file),
                            None,
                            file.file == e.setting_text(&setting)
                                && e.files.modified_ms(&file.file)
                                    == Ok(file.modified_ms),
                        )
                    })
                    .collect()
            }
        })
    }

    fn ejects(&self) -> bool {
        matches!(
            self.which,
            Which::Lists | Which::Answers | Which::Issuers | Which::Failures
        )
    }

    fn eject(&self, now: i64) -> Result<usize, String> {
        let e = &self.engine;
        Ok(match self.which {
            Which::Lists => e.lists.eject(|v| v.expires_ms <= now),
            Which::Answers => e.answers.eject(|v| v.expires_ms <= now),
            Which::Issuers => e.issuers.eject(|v| v.expires_ms <= now),
            Which::Failures => e.failures.eject(|v| v.until_ms <= now),
            _ => 0,
        })
    }

    fn settings(&self) -> Vec<String> {
        let entries = "pki.revocationCrlCacheEntries";
        let named: &[&str] = match self.which {
            Which::Lists | Which::Issuers => {
                &[entries, "pki.revocationCrlMaxAgeS"]
            }
            Which::Answers => &[entries, "pki.revocationOcspMaxAgeS"],
            Which::Failures => &["pki.revocationFailureRetryS", entries],
            _ => &[],
        };
        named.iter().map(|s| (*s).to_string()).collect()
    }

    fn persisted(&self) -> bool {
        self.which == Which::Presented
    }
}

impl Revocation {
    /// `registerCaches()`: every cache on the registry, which ejects and
    /// reports them. Called once, by the wiring.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn register_caches(self: &Arc<Self>, registry: &CacheRegistry) {
        for which in ALL {
            let counter: Counter = registry.register(Arc::new(Cache {
                engine: self.clone(),
                which,
            }));
            match which {
                Which::Lists => self.lists.counted_by(counter),
                Which::Answers => self.answers.counted_by(counter),
                Which::Issuers => self.issuers.counted_by(counter),
                Which::Failures => self.failures.counted_by(counter),
                Which::Tiers => self.tiers.counted_by(counter),
                Which::Presented => self.presented.counted_by(counter),
                Which::PemFiles => self.pem_reads.counted_by(counter),
            }
        }
    }

    /// `cacheReport()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cache_report(&self) -> CacheReport {
        CacheReport {
            lists: self.lists.rows(|key, entry| entry.row(key)),
            ocsp_responses: self.answers.rows(|_, entry| entry.row()),
            failures: self.failures.len(),
        }
    }
}
