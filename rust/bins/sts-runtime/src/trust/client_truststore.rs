// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE CLIENT TRUSTSTORE'S DURABLE HALF, and the listeners' following of it
//! (`tls_server.js`'s `setTrustAnchorStore()` and `reloadStoredAnchors()`,
//! `ldap_server.js`'s `allTrustAnchors()` and its two writers).
//!
//! The store is `ou=trustAnchors` in the DEFAULT realm's directory: it
//! persists in every store mode and reaches every node, so an anchor added
//! at one is in force at each. What the listeners verify with is rebuilt
//! from it, here and at a node that made no change, when the directory's
//! change log names the container: [`Listeners::follow_directory`]. The
//! named truststores (#2118) are in the same log, because the `tls-client`
//! use case may be assigned one.

use std::sync::Arc;

use sts_core::realm;
use sts_pki::path::anchors::{
    anchor_problem_sync, AnchorOptions, CertificateInput,
};
use sts_tls::truststore::{AnchorStore, Problem, StoredAnchor, Surroundings};

use super::{classes, escape_dn_value, first, one, Trust, TrustDirectory};

/// The container's name, in a directory key.
pub(super) const ANCHORS: &str = "ou=trustanchors,";

const ABOUT: &str = "The client-certificate TRUSTSTORE's runtime anchors: \
    one stsTrustAnchor entry per CA certificate added at /admin/tls/trust \
    or POST /admin-api/tls/trust/add, restored into every TLS listener at \
    start and whenever another process changes this container. An entry \
    here decides whose client certificate this service will VERIFY, so \
    writing one is an administrative act. Anchors from tls.trustAnchorsFile \
    are not stored here.";

impl TrustDirectory {
    fn anchors_dn(&self) -> String {
        let base = self.base(realm::DEFAULT_ID).unwrap_or_default();
        format!("ou=trustAnchors,{base}")
    }

    fn anchor_dn(&self, fingerprint: &str) -> String {
        let name = escape_dn_value(Some(fingerprint));
        format!("cn={name},{}", self.anchors_dn())
    }
}

impl AnchorStore for TrustDirectory {
    fn list(&self) -> Result<Vec<StoredAnchor>, String> {
        Ok(self
            .beneath(realm::DEFAULT_ID, &self.anchors_dn())
            .iter()
            .map(|entry| StoredAnchor {
                fingerprint: first(entry, "ststrustanchorfingerprint"),
                pem: first(entry, "ststrustanchorcertificate"),
                added_at: entry.created_at.clone().unwrap_or_default(),
            })
            .filter(|row| !row.pem.is_empty())
            .collect())
    }

    fn write(
        &self,
        fingerprint: &str,
        pem: &str,
        added_by: &str,
    ) -> Result<bool, String> {
        let attributes = vec![
            classes("stsTrustAnchor"),
            one("cn", fingerprint),
            one("stsTrustAnchorFingerprint", fingerprint),
            one("stsTrustAnchorCertificate", pem),
            one("stsTrustAnchorAddedBy", added_by),
        ];
        TrustDirectory::write(
            self,
            realm::DEFAULT_ID,
            (&self.anchors_dn(), ABOUT),
            &self.anchor_dn(fingerprint),
            &attributes,
        )
        .map_err(|fault| fault.to_string())
    }

    fn remove(&self, fingerprint: &str) -> Result<bool, String> {
        let dn = self.anchor_dn(fingerprint);
        Ok(TrustDirectory::remove(self, realm::DEFAULT_ID, Some(dn)))
    }
}

/// What the client truststore asks of the rest of the service.
struct Around {
    rules: Arc<sts_trust::rules::Rules>,
    /// What the listeners verify with beside the truststore's own rows.
    in_use: Box<dyn Fn() -> Vec<String> + Send + Sync>,
    root: Box<dyn Fn() -> Option<String> + Send + Sync>,
}

impl Surroundings for Around {
    fn also_trusted(&self) -> Vec<String> {
        (self.in_use)()
    }

    /// `admissionProblemOf()`: the admission rule of paranoid PKI mode
    /// (#1360), and nothing where it is not in force.
    fn admission_problem(&self, pem: &str, held: &[String]) -> Option<Problem> {
        if !self
            .rules
            .applies("anchor-admission", Some(realm::DEFAULT_ID))
        {
            return None;
        }
        let root = (self.root)();
        let held_anchors = held
            .iter()
            .chain(root.iter())
            .map(|one| CertificateInput::Pem(one))
            .collect();
        let options = AnchorOptions {
            held_anchors,
            ..AnchorOptions::default()
        };
        anchor_problem_sync(CertificateInput::Pem(pem), &options)
            .map(|problem| (problem.code, problem.why))
    }
}

impl Trust {
    /// Gives the client truststore its store and what surrounds it, once
    /// the listeners exist and the directory is open, and restores what is
    /// stored.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn keep_client_anchors(
        &self,
        held: &sts_tls::truststore::Truststore,
        in_use: Box<dyn Fn() -> Vec<String> + Send + Sync>,
    ) {
        let own = self.authority.clone();
        held.kept_in(
            self.directory.clone(),
            Arc::new(Around {
                rules: self.rules.clone(),
                in_use,
                root: Box::new(move || {
                    let root = own.0.get()?.service_root()?;
                    root["certificatePem"].as_str().map(str::to_string)
                }),
            }),
        );
        held.reload();
    }

    /// Whether the directory changed what a listener verifies a client with
    /// since change `seen`, and the change it was read at.
    // Hot path: asked after every write of the directory.
    pub fn client_anchors_moved(&self, seen: u64) -> (bool, u64) {
        let live = &self.directory.live;
        let now = live.changes();
        let moved = match live.changed_since(seen) {
            // Further behind than the log reaches: read again.
            None => true,
            Some(changed) => changed.iter().any(|(id, key)| {
                id == realm::DEFAULT_ID
                    && (key.is_empty()
                        || key.contains(ANCHORS)
                        || key.contains(super::STORES))
            }),
        };
        (moved, now)
    }

    /// Told of every write of the directory; one task waits on it.
    // Hot path: an accessor.
    pub fn directory_changed(&self) -> Arc<tokio::sync::Notify> {
        self.directory.live.written()
    }
}
