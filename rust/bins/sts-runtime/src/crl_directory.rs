// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REVOCATION LISTS IN THE DIRECTORY (`common/pki_revocation.js`'s
//! `publishAll()`, `publishScopeSoon()` and `keepDirectoryCurrent()`, and
//! `ldap/ldap_server.js`'s `publishCrl()`).
//!
//! Every certificate this service issues names three addresses for its
//! issuer's list, and one of them is `ldap://`. HTTP signs a list when it is
//! asked; a directory has nothing to compute with and answers what somebody
//! wrote. So the list is an entry, `cn=<ca>,ou=crl,<base>`, and three things
//! write it:
//!
//! * the START, once the service listens;
//! * a change to an authority's row, a revocation among them, a moment after
//!   it ([`CrlDirectory::follow`]);
//! * the job `pki.crl-directory-refresh`, at half of a list's lifetime, so
//!   that no entry is ever past its `nextUpdate`.
//!
//! The first two leave a list alone that would be signed the same now. The
//! row is the truth and the entry a copy of it: a list that cannot be
//! written stops no revocation, and is written by the next of the three.
//!
//! THE NUMBER of a list is agreed in the store ([`CrlNumbers`]) where
//! several nodes sign for one authority, for this copy and for HTTP alike.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use serde_json::json;
use sts_core::counters::{Advance, Counters};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::settings::Settings;
use sts_core::unit::{Ended, Units};
use sts_directory::entry::EntryExt;
use sts_directory::Directory;
use sts_pki::authority::catalog::{scope_id, PROCESS_SCOPE, SERVICE_SCOPE};
use sts_pki::authority::hierarchy::Refusal;
use sts_pki::authority::Authority;
use sts_threads::crypto::CryptoPool;
use tokio::sync::Notify;

use sts_cluster::schedule::{JobSpec, Schedule};

use crate::admin_api::{AdminStack, LiveDir};

/// The attribute, with the option the address in a certificate asks for: a
/// search for it does not answer an entry that is written without.
const LIST: &str = "certificateRevocationList;binary";
/// One build of a branch saves its row several times.
const SETTLE: Duration = Duration::from_millis(50);
/// How often another node may take the number first.
const TRIES: usize = 8;

/// THE SCOPES WHOSE ROWS WERE SAVED HERE and whose lists have not been
/// looked at since. A row that another node saved is that node's to publish.
#[derive(Default)]
pub struct Saved {
    // realm: emptied at the next look, which publishes nothing for a realm
    // whose authorities or directory are gone.
    scopes: Mutex<BTreeSet<String>>,
    told: Notify,
}

impl Saved {
    // A hot path (every certificate issued saves its scope's row): no span.
    pub fn note(&self, scope: &str) {
        self.keep(scope);
        self.told.notify_one();
    }

    /// Looked at again with the next that is saved.
    fn keep(&self, scope: &str) {
        let mut scopes =
            self.scopes.lock().unwrap_or_else(PoisonError::into_inner);
        scopes.insert(scope.to_string());
    }

    fn take(&self) -> Vec<String> {
        let mut scopes =
            self.scopes.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *scopes).into_iter().collect()
    }

    /// Waits for one, and a moment longer for what is saved with it.
    async fn any(&self) {
        self.told.notified().await;
        tokio::time::sleep(SETTLE).await;
    }
}

/// `agreedCrlNumber()`: a number no node has signed a list of this
/// authority with.
pub struct CrlNumbers(Arc<dyn Counters>);

impl CrlNumbers {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(counters: Arc<dyn Counters>) -> CrlNumbers {
        CrlNumbers(counters)
    }

    /// Refused where the store cannot say: a number another node may have
    /// used is what the number is there to rule out.
    #[tracing::instrument(level = "debug", skip(self, authority))]
    pub async fn agreed(
        &self,
        authority: &Authority,
        scope: &str,
        ca: &str,
    ) -> Result<i64, Refusal> {
        let (key, mut wanted) = authority.crl_number_wanted(scope, ca);
        let mut why = "eight attempts were overtaken by other nodes".into();
        for _ in 0..TRIES {
            match self.0.advance("pki.crlNumber", &key, wanted, "").await {
                Advance::Ok => return Ok(wanted),
                Advance::Behind(highest) => {
                    wanted = wanted.max(highest + 1);
                }
                Advance::Unproved(because) => {
                    why = because;
                    break;
                }
            }
        }
        tracing::error!(
            "{}pki_revocation: the \"{ca}\" CRL in \"{scope}\" was not \
             signed; its number could not be advanced in the store: {why}",
            tag(codes::STS_PKI_0185)
        );
        Err(Refusal::new(
            codes::STS_PKI_0185,
            "That CRL was not signed: the store that keeps CRL numbers going \
             up across this service's nodes could not be asked, and a list \
             whose number another node may already have used is the ambiguity \
             the number exists to remove.",
        ))
    }
}

/// How many lists were written, and how many were as they would be now.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Published {
    pub written: usize,
    pub kept: usize,
}

/// One authority's list, by its scope and its name there.
struct Of<'a> {
    scope: &'a str,
    ca: &'a str,
}

/// What publishes them.
pub struct CrlDirectory {
    pub admin: Arc<AdminStack>,
    pub units: Arc<Units>,
    pub settings: Arc<Settings>,
    pub crypto: Arc<CryptoPool>,
    pub numbers: Arc<CrlNumbers>,
    pub saved: Arc<Saved>,
    /// Filled when the hierarchy is opened.
    pub authority: OnceLock<Arc<Authority>>,
}

impl CrlDirectory {
    fn on(&self) -> bool {
        self.settings
            .value_of("pki.publishCrlToDirectory")
            .as_bool()
    }

    /// `keepDirectoryCurrent()`: the job.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn job(self: Arc<Self>) -> JobSpec {
        let every = self.clone();
        let mut job = JobSpec::new(
            "pki.crl-directory-refresh",
            "CRL directory refresh",
            "Signs every authority's CRL again and writes it into the \
             directory, at the ldap:// address every certificate names, so \
             no directory copy is ever past its nextUpdate.",
            "common/pki_revocation.js",
            Schedule::Every(Arc::new(move || {
                let lifetime = every
                    .authority
                    .get()
                    .map_or(0, |a| a.config().crl_lifetime_ms());
                (lifetime / 2).max(60_000) as f64
            })),
        );
        let asked = self.clone();
        job.off = Some(Arc::new(move |_realm: &str| {
            Ok(match asked.on() {
                true => String::new(),
                false => "pki.publishCrlToDirectory is off".to_string(),
            })
        }));
        job.run = Some(Arc::new(move |ctx| {
            let this = self.clone();
            Box::pin(async move {
                let scopes = this.known();
                let done = this
                    .publish_lists(&scopes, false, &*ctx.still_owner)
                    .await?;
                Ok(json!({ "published": done.written,
                           "scopes": scopes.len() }))
            })
        }));
        job
    }

    fn known(&self) -> Vec<String> {
        self.authority
            .get()
            .map(|a| a.known_scopes())
            .unwrap_or_default()
    }

    /// `publishStartupCrls()`, and then `publishScopeSoon()` for as long as
    /// the service runs.
    // A hot path in no sense, and a span that never ends: none.
    pub async fn follow(self: Arc<Self>) {
        let first = self.publish_or_say(&self.known()).await;
        if first != Published::default() {
            tracing::info!(
                "pki: {} certificate revocation list(s) were published into \
                 the directory, one per authority, at the `ldap://` address \
                 every certificate this service issues names; {} the \
                 directory already held, current and as they would be signed \
                 now, were left as they were (#639).",
                first.written,
                first.kept
            );
        }
        loop {
            self.saved.any().await;
            self.publish_or_say(&self.saved.take()).await;
        }
    }

    async fn publish_or_say(&self, scopes: &[String]) -> Published {
        match self.publish_lists(scopes, true, &|| true).await {
            Ok(done) => done,
            Err(why) => {
                tracing::debug!("pki: {why}");
                for scope in scopes {
                    self.saved.keep(scope);
                }
                Published::default()
            }
        }
    }

    /// `publishAll()`: the Root's list and those of these scopes. A list
    /// that could not be published stops none of the others; the answer is
    /// an error if there was one.
    #[tracing::instrument(level = "debug", skip(self, still_owner))]
    pub async fn publish_lists(
        &self,
        scopes: &[String],
        unless_current: bool,
        still_owner: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<Published, String> {
        let mut done = Published::default();
        let Some(authority) = self.authority.get().filter(|_| self.on()) else {
            return Ok(done);
        };
        // The Root is in the answer for any scope, and for none.
        let branches: Vec<String> = scopes
            .iter()
            .filter(|s| *s != SERVICE_SCOPE)
            .cloned()
            .collect();
        let mut failed = 0;
        for one in authority.authorities(&branches) {
            if !still_owner() {
                return Err("this node no longer owns the run".to_string());
            }
            let of = Of {
                scope: &one.scope,
                ca: &one.ca,
            };
            match self.publish_one(authority, &of, unless_current).await {
                Ok(Some(true)) => done.written += 1,
                Ok(Some(false)) => done.kept += 1,
                Ok(None) => {}
                Err(why) => {
                    failed += 1;
                    tracing::error!(
                        "{}pki_revocation: the \"{}\" CRL of \"{}\" could \
                         not be published into the directory: {why}. It is \
                         still served over HTTP.",
                        tag(codes::STS_PKI_0064),
                        one.ca,
                        one.scope
                    );
                }
            }
        }
        match failed {
            0 => Ok(done),
            n => Err(format!("{n} CRL(s) could not be published")),
        }
    }

    /// Whether one was written; `None` where the directory has no such
    /// realm.
    async fn publish_one(
        &self,
        authority: &Arc<Authority>,
        of: &Of<'_>,
        unless_current: bool,
    ) -> Result<Option<bool>, String> {
        let dn = authority.crl_dn(of.scope, of.ca);
        let realm = realm_of(of.scope);
        if unless_current {
            let held = {
                let _one = self.admin.serial.lock().await;
                self.admin.dir.reload();
                self.admin.dir.with(|t| held(t, &realm, &dn))
            };
            if let Some(list) = held {
                let a = authority.clone();
                let (scope, ca) = (of.scope.to_string(), of.ca.to_string());
                let current = self
                    .crypto
                    .run(move || {
                        a.crl_is_current(&scope, &ca, &list, Utc::now())
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                if current {
                    return Ok(Some(false));
                }
            }
        }
        let number = self
            .numbers
            .agreed(authority, of.scope, of.ca)
            .await
            .map_err(|r| r.sentence())?;
        let a = authority.clone();
        let (scope, ca) = (of.scope.to_string(), of.ca.to_string());
        let list = self
            .crypto
            .run(move || a.build_crl_numbered(&scope, &ca, Utc::now(), number))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|r| r.sentence())?;
        let _one = self.admin.serial.lock().await;
        self.admin.dir.reload();
        let write =
            async { self.admin.act(|t| put(t, &realm, &dn, of, &list.der)) };
        match self
            .units
            .run("pki.crl-directory", write, |put| put.is_ok())
            .await
        {
            Ended::Committed(Ok(there)) => Ok(there.then_some(true)),
            Ended::Committed(Err(why)) | Ended::RolledBack(Err(why)) => {
                Err(why)
            }
            Ended::RolledBack(Ok(_)) => Err("it was put back".to_string()),
            Ended::Refused(_, why) => Err(why.to_string()),
        }
    }
}

/// `scopeIdToRealm()`: the Root and the process branch belong to no realm,
/// and their lists are in the default one's tree.
fn realm_of(scope: &str) -> String {
    match scope {
        SERVICE_SCOPE | PROCESS_SCOPE => scope_id(""),
        _ => scope_id(scope),
    }
}

fn held(tree: &Directory, realm: &str, dn: &str) -> Option<Vec<u8>> {
    let r = LiveDir::realm_index(tree, realm)?;
    let entry = tree.get(r, dn)?;
    let value = entry.first(&LIST.to_lowercase())?;
    STANDARD.decode(value).ok()
}

/// `writeCrlEntry()`: the entry, and the containers above it that are not
/// there yet. False where the directory does not hold the realm.
fn put(
    tree: &mut Directory,
    realm: &str,
    dn: &str,
    of: &Of<'_>,
    list: &[u8],
) -> Result<bool, String> {
    let Some(r) = LiveDir::realm_index(tree, realm) else {
        return Ok(false);
    };
    let base = tree.realms()[r].base.clone();
    let one =
        |name: &str, value: &str| (name.to_string(), vec![value.to_string()]);
    let classes = |name: &str| {
        (
            "objectClass".to_string(),
            vec!["top".to_string(), name.to_string()],
        )
    };
    // Outermost first: `ou=crl`, and `ou=service` or `ou=process` in it.
    let mut above: Vec<&str> = Vec::new();
    let mut rest = dn;
    while let Some((_, parent)) = rest.split_once(',') {
        if parent.eq_ignore_ascii_case(&base) || !parent.starts_with("ou=") {
            break;
        }
        above.insert(0, parent);
        rest = parent;
    }
    for container in above {
        if tree.get(r, container).is_some() {
            continue;
        }
        let ou = container
            .trim_start_matches("ou=")
            .split(',')
            .next()
            .unwrap_or("");
        let about = if ou == "crl" {
            "Certificate revocation lists published by this service's own \
             certificate authorities (RFC 4523). Each entry carries a signed \
             DER CRL in certificateRevocationList;binary, and the ldap:// \
             distribution point in every certificate this service issues \
             names one of them."
                .to_string()
        } else {
            format!(
                "The CRLs of the \"{ou}\" branch, which belongs to no realm \
                 and so lives beneath the default realm's ou=crl. A \
                 container of its own, because its authorities share ids \
                 (`intermediate`) with the default realm's own."
            )
        };
        let unit = [
            classes("organizationalUnit"),
            one("ou", ou),
            one("description", &about),
        ];
        tree.put_entry(r, container, &unit, Some("pki"), None)
            .map_err(|e| e.message)?;
    }
    let about = format!(
        "The CRL signed by the \"{}\" certificate authority of the \"{}\" \
         scope. Republished on every revocation, whenever the authority's \
         branch changes, and at half of pki.crlLifetimeMinutes so the copy \
         here is never past its nextUpdate; the register in the keystore row \
         is the truth and this is a cache of what it currently signs.",
        of.ca, of.scope
    );
    let entry = [
        classes("cRLDistributionPoint"),
        one("cn", of.ca),
        one(LIST, &STANDARD.encode(list)),
        one("description", &about),
    ];
    tree.put_entry(r, dn, &entry, Some("pki"), None)
        .map(|_| true)
        .map_err(|e| e.message)
}

#[cfg(test)]
#[path = "crl_directory_tests.rs"]
mod tests;
