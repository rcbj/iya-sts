// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CLIENT TRUSTSTORE: the anchors every listener in this process
//! verifies a CLIENT certificate against (`tls_server.js`'s `anchors`,
//! `addAnchors()`, `removeAnchor()`, `listAnchors()`, `loadAnchorsFile()`
//! and `secureContextOptions()`' `ca`).
//!
//! It starts EMPTY but for `tls.trustAnchorsFile`, which is read at start
//! and is FATAL when it cannot be read (`STS-TLS-0019`) or holds no
//! certificate (`STS-TLS-0020`). The runtime door
//! (`POST /admin-api/tls/trust/{add,remove}`, phase 4's) adds and removes
//! one array every listener shares. A listener's OWN anchors file (#429)
//! replaces the service's FILE anchors for it, and the service Root is
//! added where its `trustIssuedClientCertificates` says so (on by default):
//! a person's certificate from `/portal/signing-key` completes the
//! handshake, and `common/tls_client_certificates.js` decides whether it is
//! an identity (phase 5).
//!
//! **THE PIN.** In Node a request worker's copy changed nothing a handshake
//! read, so both doors are pinned to the front process
//! (`request_pool.js`'s `NEVER_DISPATCHED`). The Rust runtime is ONE
//! process: the truststore is held by the process that holds the sockets,
//! which is the guarantee the pin bought.
//!
//! **A RUNTIME ANCHOR IS KEPT** in the store the runtime gives it
//! ([`AnchorStore`], `ou=trustAnchors`), and what is in force is rebuilt
//! from it at start and after another node changed it
//! ([`Truststore::reload`]). An administrator's act writes the store and
//! changes what is in force only once that is committed: [`Truststore::
//! propose`] then [`Truststore::accept`], [`Truststore::withdraw`] then
//! [`Truststore::drop_anchor`]. An anchor of the FILE is never stored: the
//! file brings it back.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_pki::listener::{
    describe_anchor, shares_subject, split_pem_certificates, AnchorFacts,
};

/// At most this many anchors (`MAX_ANCHORS`).
pub const MAX_ANCHORS: usize = 32;

/// Where an anchor came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    File,
    Runtime,
}

/// One anchor.
#[derive(Debug, Clone)]
pub struct Anchor {
    pub pem: String,
    pub facts: AnchorFacts,
    pub source: Source,
    pub added_at: String,
    /// Whether the store holds it: what [`Truststore::reload`] tells an
    /// anchor another node removed by, from one the store never had.
    pub stored: bool,
    /// Why the admission rule would refuse it now. It is kept: nothing is
    /// taken away silently.
    pub unadmittable: String,
}

/// A code and a sentence.
pub type Problem = (ErrorCode, String);

/// A runtime anchor as the store holds it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredAnchor {
    /// The SHA-256 of the DER, upper-case hex.
    pub fingerprint: String,
    pub pem: String,
    pub added_at: String,
}

/// `setTrustAnchorStore()`'s store.
pub trait AnchorStore: Send + Sync {
    fn list(&self) -> Result<Vec<StoredAnchor>, String>;
    /// `false`: the store is full, and the anchor lasts until a restart.
    fn write(
        &self,
        fingerprint: &str,
        pem: &str,
        added_by: &str,
    ) -> Result<bool, String>;
    fn remove(&self, fingerprint: &str) -> Result<bool, String>;
}

/// What the truststore asks of the service around it.
pub trait Surroundings: Send + Sync {
    /// What the listeners verify a client with beside these anchors: this
    /// service's own authorities and each listener's own file.
    fn also_trusted(&self) -> Vec<String>;
    /// Why a certificate may not be an anchor, given what is held;
    /// nothing where the rule is not in force.
    fn admission_problem(&self, pem: &str, held: &[String]) -> Option<Problem>;
}

/// What an add or a remove did, or why it did nothing.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub changed: usize,
    pub duplicates: usize,
    pub total: usize,
    /// The anchors it was about.
    pub moved: Vec<Anchor>,
    /// What an administrator should know of an add that was done.
    pub warning: String,
    pub refusal: Option<Problem>,
}

/// The truststore. One per process.
#[derive(Default)]
pub struct Truststore {
    anchors: Mutex<Vec<Anchor>>,
    loaded: AtomicUsize,
    store: OnceLock<Arc<dyn AnchorStore>>,
    around: OnceLock<Arc<dyn Surroundings>>,
}

/// Why the anchors file stops the service.
#[derive(Debug, Clone)]
pub struct FileProblem {
    pub code: ErrorCode,
    pub message: String,
}

fn normalised(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_ascii_uppercase()
}

/// `sameSubjectAnchor()`: another certificate an issuer's name may find in
/// place of this one, the lowest fingerprint among several, so the answer is
/// the same after a restart.
fn shadowed_by(anchor: &Anchor, beside: &[Vec<u8>]) -> Option<String> {
    beside
        .iter()
        .filter(|der| **der != anchor.facts.der)
        .filter(|der| shares_subject(&anchor.facts.der, der))
        .map(|der| sts_pki::listener::fingerprint_colon_hex(der))
        .min()
}

/// `recordSubjectCollision()`: logged, and worded for the add's answer.
fn collision_warning(
    anchor: &Anchor,
    beside: &[Vec<u8>],
    at: &str,
) -> Option<String> {
    let other = shadowed_by(anchor, beside)?;
    let warning = format!(
        "The subject of {} ({}) is shared by {other}. OpenSSL looks an issuer \
         up by that name and may check a certificate against either, so a \
         certificate one of them issued may not verify while both are \
         installed. Presenting either certificate itself is recognised by its \
         fingerprint.",
        anchor.facts.fingerprint256, anchor.facts.subject
    );
    tracing::warn!("{}tls: {at}: {warning}", tag(codes::STS_TLS_0064));
    Some(warning)
}

/// Every certificate of a listener's OWN anchors file, or none where it
/// cannot be read (`listenerFileAnchors()`); the startup check makes an
/// empty answer fatal (`STS-TLS-0045`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn listener_file_anchors(file: &str) -> Vec<String> {
    match std::fs::read_to_string(file) {
        Ok(text) => split_pem_certificates(&text)
            .into_iter()
            .take(MAX_ANCHORS)
            .collect(),
        Err(e) => {
            tracing::debug!("tls: {} could not be read: {}", file, e);
            Vec::new()
        }
    }
}

impl Truststore {
    fn held(&self) -> std::sync::MutexGuard<'_, Vec<Anchor>> {
        self.anchors.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `loadAnchorsFile()`: `tls.trustAnchorsFile`, read at start.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn load_file(&self, file: &str) -> Result<usize, FileProblem> {
        let file = file.trim();
        if file.is_empty() {
            return Ok(0);
        }
        let text = std::fs::read_to_string(file).map_err(|e| FileProblem {
            code: codes::STS_TLS_0019,
            message: format!(
                "tls: NOT STARTING. tls.trustAnchorsFile (STS_TLS_TRUST_ANCHORS_FILE) is \"{}\" and it could \
                 not be read: {}.",
                file,
                e.to_string().trim_end_matches('.')
            ),
        })?;
        let found = split_pem_certificates(&text);
        if found.is_empty() {
            return Err(FileProblem {
                code: codes::STS_TLS_0020,
                message: format!(
                    "tls: NOT STARTING. tls.trustAnchorsFile is \"{}\" and it holds no -----BEGIN \
                     CERTIFICATE----- block, so the client truststore would be empty while configured to \
                     be filled.",
                    file
                ),
            });
        }
        let joined = found.into_iter().take(MAX_ANCHORS).collect::<String>();
        let loaded = self.add(&joined, false, Source::File).changed;
        self.loaded.store(loaded, Ordering::Relaxed);
        Ok(loaded)
    }

    /// `addAnchors(text, { strict, source })`, in force at once and stored
    /// nowhere: the file's loader, and the tests. Strict refuses the whole
    /// bundle when one block cannot be read.
    #[tracing::instrument(level = "debug", skip(self, text))]
    pub fn add(&self, text: &str, strict: bool, source: Source) -> Outcome {
        let result = self.worked_out(text, strict, source);
        self.accept(result.moved.clone());
        result
    }

    /// The gated doors' add: strict, and WRITTEN DOWN. What is in force
    /// does not change until [`Truststore::accept`] is given `moved`.
    #[tracing::instrument(level = "debug", skip(self, text))]
    pub fn propose(&self, text: &str, added_by: &str) -> Outcome {
        let mut result = self.worked_out(text, true, Source::Runtime);
        let (Some(store), false) = (self.store.get(), result.moved.is_empty())
        else {
            return result;
        };
        let also = self.also_trusted();
        let mut warnings = Vec::new();
        for one in &mut result.moved {
            let print = normalised(&one.facts.fingerprint256);
            one.stored = match store.write(&print, &one.pem, added_by) {
                Ok(written) => written,
                Err(why) => {
                    tracing::error!(
                        "{}tls: trust anchor {} could not be written to the \
                         directory, so it will not survive a restart: {why}",
                        tag(codes::STS_TLS_0028),
                        one.facts.fingerprint256
                    );
                    false
                }
            };
        }
        let mut beside: Vec<Vec<u8>> = self
            .held()
            .iter()
            .map(|one| one.facts.der.clone())
            .collect();
        beside.extend(result.moved.iter().map(|one| one.facts.der.clone()));
        beside.extend(also);
        for one in &result.moved {
            warnings.extend(collision_warning(one, &beside, "a runtime add"));
        }
        result.warning = warnings.join(" ");
        result
    }

    /// Puts what [`Truststore::propose`] answered in force.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn accept(&self, moved: Vec<Anchor>) {
        let mut anchors = self.held();
        for one in moved {
            let print = &one.facts.fingerprint256;
            if anchors.iter().any(|a| &a.facts.fingerprint256 == print) {
                continue;
            }
            tracing::info!(
                "tls: trusting client certificates issued by {} ({print})",
                one.facts.subject
            );
            anchors.push(one);
        }
    }

    fn also_trusted(&self) -> Vec<Vec<u8>> {
        self.around
            .get()
            .map(|around| around.also_trusted())
            .unwrap_or_default()
            .iter()
            .filter_map(|pem| describe_anchor(pem).ok())
            .map(|facts| facts.der)
            .collect()
    }

    fn admission_problem(&self, pem: &str, held: &[String]) -> Option<Problem> {
        self.around.get()?.admission_problem(pem, held)
    }

    fn worked_out(&self, text: &str, strict: bool, source: Source) -> Outcome {
        let found = split_pem_certificates(text);
        let (held, held_pems): (Vec<String>, Vec<String>) = self
            .held()
            .iter()
            .map(|a| (a.facts.fingerprint256.clone(), a.pem.clone()))
            .unzip();
        let refused = |code: ErrorCode, why: String| Outcome {
            total: held.len(),
            refusal: Some((code, why)),
            ..Outcome::default()
        };
        if found.is_empty() {
            return refused(
                codes::STS_TLS_0012,
                "No PEM certificate was found in the body. Send one or more \
                 -----BEGIN CERTIFICATE----- blocks, as raw text or as the \
                 `certificates` field of a form or JSON body."
                    .to_string(),
            );
        }
        let described: Vec<(String, Option<AnchorFacts>)> = found
            .into_iter()
            .map(|pem| {
                let facts = describe_anchor(&pem).ok();
                (pem, facts)
            })
            .collect();
        let unreadable = described.iter().filter(|(_, f)| f.is_none()).count();
        if strict && unreadable > 0 {
            return refused(
                codes::STS_TLS_0013,
                format!(
                    "{unreadable} of the {} certificate(s) sent could not be \
                     read by OpenSSL, which is what the listeners verify \
                     against — so none was added. A block OpenSSL cannot \
                     parse is not an anchor it will use, and putting one in \
                     the truststore makes the next setSecureContext() on \
                     every listener throw.",
                    described.len()
                ),
            );
        }
        if strict {
            // THE ADMISSION RULE (#1360), all or nothing as well.
            let problems: Vec<Problem> = described
                .iter()
                .filter_map(|(pem, _)| {
                    let beside: Vec<String> = held_pems
                        .iter()
                        .chain(described.iter().map(|(other, _)| other))
                        .filter(|other| *other != pem)
                        .cloned()
                        .collect();
                    self.admission_problem(pem, &beside)
                })
                .collect();
            if let Some((code, _)) = problems.first() {
                let why: Vec<&str> =
                    problems.iter().map(|(_, why)| why.as_str()).collect();
                return refused(
                    *code,
                    format!("{}. So none was added.", why.join("; ")),
                );
            }
        }
        let mut out = Outcome::default();
        for (pem, facts) in described {
            // Not strict: a block OpenSSL cannot read is not an anchor it
            // would use, so it is left out rather than poisoning the context.
            let Some(facts) = facts else {
                continue;
            };
            let print = &facts.fingerprint256;
            if held.contains(print)
                || out.moved.iter().any(|a| &a.facts.fingerprint256 == print)
            {
                out.duplicates += 1;
                continue;
            }
            if held.len() + out.moved.len() >= MAX_ANCHORS {
                out.refusal = Some((
                    codes::STS_TLS_0014,
                    format!(
                        "This truststore holds at most {MAX_ANCHORS} anchors; \
                         {} were added before it filled up. Remove one first \
                         — POST /admin-api/tls/trust/remove, or the row \
                         button on /admin/tls/trust.",
                        out.moved.len()
                    ),
                ));
                break;
            }
            out.moved.push(Anchor {
                pem,
                facts,
                source,
                added_at: chrono::Utc::now()
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                stored: false,
                unadmittable: String::new(),
            });
        }
        out.changed = out.moved.len();
        out.total = held.len() + out.moved.len();
        out
    }

    /// `removeAnchor(fingerprint)`: one anchor, by its SHA-256 fingerprint
    /// in either spelling, out of force at once. The gated door withdraws.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, fingerprint: &str) -> Outcome {
        let result = self.withdraw(fingerprint);
        for one in &result.moved {
            self.drop_anchor(&one.facts.fingerprint256);
        }
        result
    }

    /// Takes an anchor out of the STORE. It is in force until
    /// [`Truststore::drop_anchor`].
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn withdraw(&self, fingerprint: &str) -> Outcome {
        let wanted = normalised(fingerprint);
        let (total, gone) = {
            let anchors = self.held();
            let gone = anchors
                .iter()
                .find(|a| normalised(&a.facts.fingerprint256) == wanted);
            (anchors.len(), gone.cloned())
        };
        let refused = |code: ErrorCode, why: String| Outcome {
            total,
            refusal: Some((code, why)),
            ..Outcome::default()
        };
        if wanted.len() != 64 {
            return refused(
                codes::STS_TLS_0015,
                "Name the anchor by its SHA-256 fingerprint in `fingerprint` \
                 — 64 hex digits, with or without the colons `openssl x509 \
                 -fingerprint -sha256` prints. Nothing was removed."
                    .to_string(),
            );
        }
        let Some(gone) = gone else {
            return refused(
                codes::STS_TLS_0016,
                format!(
                    "This truststore holds no anchor with the SHA-256 \
                     fingerprint {fingerprint}. Nothing was removed."
                ),
            );
        };
        if let (true, Some(store)) = (gone.stored, self.store.get()) {
            if let Err(why) = store.remove(&wanted) {
                tracing::error!(
                    "{}tls: trust anchor {} could not be removed from the \
                     directory, so it will COME BACK at the next start: {why}",
                    tag(codes::STS_TLS_0029),
                    gone.facts.fingerprint256
                );
            }
        }
        Outcome {
            changed: 1,
            total: total - 1,
            moved: vec![gone],
            ..Outcome::default()
        }
    }

    /// Takes an anchor out of force.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn drop_anchor(&self, fingerprint: &str) {
        let wanted = normalised(fingerprint);
        let mut anchors = self.held();
        let before = anchors.len();
        anchors.retain(|a| normalised(&a.facts.fingerprint256) != wanted);
        if anchors.len() < before {
            tracing::info!(
                "tls: no longer trusting client certificates issued by the \
                 anchor {fingerprint}. {} anchor(s) remain.",
                anchors.len()
            );
        }
    }

    /// `setTrustAnchorStore()`, with what the truststore asks the service.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn kept_in(
        &self,
        store: Arc<dyn AnchorStore>,
        around: Arc<dyn Surroundings>,
    ) {
        if self.store.set(store).is_err() || self.around.set(around).is_err() {
            tracing::debug!("tls: the truststore had its store already");
        }
    }

    /// Whether a runtime anchor is written down at all.
    // Hot path: an accessor.
    pub fn is_kept(&self) -> bool {
        self.store.get().is_some()
    }

    /// How many anchors `tls.trustAnchorsFile` gave.
    // Hot path: an accessor.
    pub fn loaded(&self) -> usize {
        self.loaded.load(Ordering::Relaxed)
    }

    /// `reloadStoredAnchors()`: a stored anchor this truststore lacks is
    /// added, and one the store no longer has is removed: another node
    /// removed it, and keeping it would trust a CA the operator took away.
    /// The file's anchors and one that was never stored are left alone. It
    /// writes nothing. Answers whether anything changed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn reload(&self) -> bool {
        let Some(store) = self.store.get() else {
            return false;
        };
        let rows = match store.list() {
            Ok(rows) => rows,
            Err(why) => {
                // Not evidence that anything was removed.
                tracing::error!(
                    "{}tls: the stored trust anchors could not be read; the \
                     truststore is unchanged: {why}",
                    tag(codes::STS_TLS_0030)
                );
                return false;
            }
        };
        let mut restored = Vec::new();
        let removed = {
            let mut anchors = self.held();
            let before = anchors.len();
            anchors.retain(|a| {
                let print = normalised(&a.facts.fingerprint256);
                !a.stored
                    || rows.iter().any(|r| normalised(&r.fingerprint) == print)
            });
            let removed = before - anchors.len();
            for row in rows {
                let Ok(facts) = describe_anchor(&row.pem) else {
                    continue;
                };
                let print = &facts.fingerprint256;
                if anchors.len() >= MAX_ANCHORS
                    || anchors.iter().any(|a| &a.facts.fingerprint256 == print)
                {
                    continue;
                }
                let anchor = Anchor {
                    pem: row.pem,
                    facts,
                    source: Source::Runtime,
                    added_at: row.added_at,
                    stored: true,
                    unadmittable: String::new(),
                };
                restored.push(anchor.clone());
                anchors.push(anchor);
            }
            removed
        };
        if restored.is_empty() && removed == 0 {
            return false;
        }
        self.judge(&restored);
        tracing::info!(
            "tls: the client truststore was brought in line with \
             ou=trustAnchors: {} anchor(s) restored, {removed} removed, {} in \
             force.",
            restored.len(),
            self.held().len()
        );
        true
    }

    /// KEPT AND REPORTED (#1360): an anchor stored before the rule, or
    /// before this mode. An operator removes it.
    fn judge(&self, restored: &[Anchor]) {
        let mut beside: Vec<Vec<u8>> = self
            .held()
            .iter()
            .map(|one| one.facts.der.clone())
            .collect();
        beside.extend(self.also_trusted());
        for one in restored {
            let pems: Vec<String> = self
                .held()
                .iter()
                .map(|a| a.pem.clone())
                .filter(|pem| *pem != one.pem)
                .collect();
            if let Some((_, why)) = self.admission_problem(&one.pem, &pems) {
                tracing::warn!(
                    "{}tls: a stored trust anchor is one the admission rule \
                     refuses, and it is kept: {why}",
                    tag(codes::STS_TLS_0056)
                );
                let print = &one.facts.fingerprint256;
                for held in self.held().iter_mut() {
                    if &held.facts.fingerprint256 == print {
                        held.unadmittable.clone_from(&why);
                    }
                }
            }
            if collision_warning(one, &beside, "a stored anchor restored")
                .is_some()
            {
                tracing::debug!("tls: a restored anchor shares its subject");
            }
        }
    }

    /// Every anchor, each with the fingerprint of another certificate the
    /// listeners trust that shares its subject.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list_with_collisions(&self) -> Vec<(Anchor, Option<String>)> {
        let anchors = self.list();
        let mut beside: Vec<Vec<u8>> =
            anchors.iter().map(|one| one.facts.der.clone()).collect();
        beside.extend(self.also_trusted());
        anchors
            .into_iter()
            .map(|one| {
                let other = shadowed_by(&one, &beside);
                (one, other)
            })
            .collect()
    }

    /// Every anchor, for the truststore page and its API twin.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn list(&self) -> Vec<Anchor> {
        self.held().clone()
    }

    /// `secureContextOptions(policy).ca`: the runtime anchors (and the
    /// service's file anchors, unless the listener names its own file),
    /// the listener's own file, and this service's own authorities, the Root
    /// first, where `trust_issued`.
    #[tracing::instrument(level = "debug", skip(self, issued))]
    pub fn ca_for(
        &self,
        own_file: &str,
        trust_issued: bool,
        issued: &[String],
    ) -> Vec<String> {
        let mut out: Vec<String> = self
            .held()
            .iter()
            .filter(|a| own_file.is_empty() || a.source != Source::File)
            .map(|a| a.pem.clone())
            .collect();
        if !own_file.is_empty() {
            out.extend(listener_file_anchors(own_file));
        }
        // `issuedClientCertificateAnchor()`: read live, not added twice if
        // somebody POSTed it.
        if trust_issued {
            let body = |p: &str| {
                p.lines()
                    .filter(|l| !l.starts_with("-----"))
                    .collect::<String>()
            };
            let mut there: std::collections::HashSet<String> =
                out.iter().map(|p| body(p)).collect();
            for one in issued {
                if there.insert(body(one)) {
                    out.push(one.clone());
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;
    use sts_pki::listener::{bootstrap, ListenerIdentity};

    fn pem() -> String {
        bootstrap(
            &ListenerIdentity {
                hostnames: vec!["a.example".into()],
                ips: vec![],
                organisation: "t".into(),
                rsa_bits: 2048,
                self_signed_years: 1,
            },
            "rsa",
        )
        .unwrap()
        .cert_pem
    }

    #[test]
    fn add_list_remove() {
        let t = Truststore::default();
        let p = pem();
        assert_eq!(t.add(&p, true, Source::Runtime).changed, 1);
        assert_eq!(t.add(&p, true, Source::Runtime).duplicates, 1);
        let fp = t.list()[0].facts.fingerprint256.replace(':', "");
        assert_eq!(t.remove(&fp).changed, 1);
        assert_eq!(t.remove(&fp).refusal.unwrap().0, codes::STS_TLS_0016);
        assert_eq!(t.remove("abc").refusal.unwrap().0, codes::STS_TLS_0015);
        assert_eq!(
            t.add("nothing", true, Source::Runtime).refusal.unwrap().0,
            codes::STS_TLS_0012
        );
    }

    #[test]
    fn the_root_is_added_once_where_trusted() {
        let t = Truststore::default();
        let root = pem();
        let (issued, tier) = ([root.clone()], pem());
        assert_eq!(t.ca_for("", true, &issued).len(), 1);
        assert!(t.ca_for("", false, &issued).is_empty());
        t.add(&root, true, Source::Runtime);
        assert_eq!(t.ca_for("", true, &issued).len(), 1);
        let issued = [root, tier.clone(), tier];
        assert_eq!(t.ca_for("", true, &issued).len(), 2);
    }

    /// A store in memory, which another node may write.
    #[derive(Default)]
    struct Kept(Mutex<Vec<StoredAnchor>>);

    impl AnchorStore for Kept {
        fn list(&self) -> Result<Vec<StoredAnchor>, String> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn write(
            &self,
            print: &str,
            pem: &str,
            _: &str,
        ) -> Result<bool, String> {
            self.0.lock().unwrap().push(StoredAnchor {
                fingerprint: print.into(),
                pem: pem.into(),
                ..StoredAnchor::default()
            });
            Ok(true)
        }
        fn remove(&self, print: &str) -> Result<bool, String> {
            self.0.lock().unwrap().retain(|r| r.fingerprint != print);
            Ok(true)
        }
    }

    struct Nothing;

    impl Surroundings for Nothing {
        fn also_trusted(&self) -> Vec<String> {
            Vec::new()
        }
        fn admission_problem(&self, _: &str, _: &[String]) -> Option<Problem> {
            None
        }
    }

    #[test]
    fn what_is_in_force_follows_the_store_and_only_after_the_commit() {
        let store = Arc::new(Kept::default());
        let (one, two) = (Truststore::default(), Truststore::default());
        for node in [&one, &two] {
            node.kept_in(store.clone(), Arc::new(Nothing));
        }
        let from_file = pem();
        one.add(&from_file, false, Source::File);
        let added = one.propose(&pem(), "an-admin");
        assert_eq!((added.changed, added.total), (1, 2));
        assert!(added.moved[0].stored);
        // Written, and verifying nobody until it is committed.
        assert_eq!(one.list().len(), 1);
        one.accept(added.moved.clone());
        assert_eq!(one.list().len(), 2);
        // The other node hears of it, and of its removal.
        assert!(two.reload());
        assert_eq!(two.list().len(), 1);
        assert!(!two.reload());
        let print = &added.moved[0].facts.fingerprint256;
        assert_eq!(two.withdraw(print).total, 0);
        assert_eq!(two.list().len(), 1);
        two.drop_anchor(print);
        assert!(two.list().is_empty());
        assert!(one.reload());
        assert_eq!(one.list().len(), 1);
        assert_eq!(one.list()[0].source, Source::File);
    }

    #[test]
    fn an_anchor_is_not_said_to_share_its_subject_with_itself() {
        let t = Truststore::default();
        let (one, two) = (pem(), pem());
        t.add(&one, true, Source::Runtime);
        assert_eq!(t.list_with_collisions()[0].1, None);
        // The same name, and a key identifier each: a rollover.
        t.add(&two, true, Source::Runtime);
        assert_eq!(t.list_with_collisions().len(), 2);
    }

    #[test]
    fn an_unreadable_file_is_fatal() {
        let t = Truststore::default();
        assert_eq!(
            t.load_file("/nonexistent/anchors.pem").err().unwrap().code,
            codes::STS_TLS_0019
        );
    }
}
