// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! CERTIFICATE TRUST IN THE RUNTIME (#444 phase 4): `sts-trust`'s ports
//! filled with the runtime's own directory, stores, audit log, client
//! truststore and certificate authority, and the outbound door it fetches
//! revocation through. A shared service rather than a protocol family: every
//! family asks [`Trust::door`], so it is built before all of them.
//!
//! WHAT IS NOT HERE YET REFUSES. No SPIFFE bundle is held, so a trust domain
//! has no authority; no key is known as this service's own, so none is let
//! under a peer's floor; and until the certificate authority is made, no
//! certificate chains to it.

// What the families ask of it, some of which no caller reaches yet.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

use indexmap::IndexSet;
use serde_json::{json, Value as Json};
use sts_core::errors::{codes, known, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_lifecycle::RealmLifecycle;
use sts_core::realm_store::{
    expiry_field, Merge, RealmMap, Reason, Retain, SharedMap, StoreHandles,
    StoreSpec,
};
use sts_core::settings::Settings;
use sts_directory::{Directory, LiveIndex};
use sts_enroll::ports::CertificateRefused;
use sts_ldap::service_dn::{escape_dn_value, normalize_dn};
use sts_pki::authority::Authority;
use sts_store::model::StoredEntry;
use sts_store::persistence::{LiveDirectory, MemoryDirectory, Persistence};
use sts_store::shadow::EntryLookup;
use sts_trust::checks::{Ask, Checks};
use sts_trust::door::{Door, Parts};
use sts_trust::files::ConfinedFiles;
use sts_trust::outbound::hosts::{HostListRule, Hosts};
use sts_trust::outbound::policy::Policy;
use sts_trust::outbound::profiles::{ProfilesRule, TlsProfiles};
use sts_trust::paths::Paths;
use sts_trust::pins::Pins;
use sts_trust::ports::{
    Assignments, AuditSink, BoxFuture, CertificateRow, ChainStore,
    ClientTruststore, Counts, DoorStore, HeldKeys, LastRefusal, OwnAuthorities,
    PinMail, PresentedRow, RandomNonces, SignerDirectory, SignerRow,
    SpiffeBundle, SpiffeBundles, StoreRow, SystemClock, TruststoreDirectory,
};
use sts_trust::realm_chain::RealmChains;
use sts_trust::revocation::policy::InternalHostsWriteRule;
use sts_trust::revocation::{Revocation, Sources as RevocationSources};
use sts_trust::rules::{ParanoidWriteRule, Rules};
use sts_trust::signers::SignerTruststore;
use sts_trust::truststores::{Sources, Truststores};
use sts_trust::Fault;

mod client_truststore;
mod clients;
pub(crate) mod pin_sources;
pub(crate) mod sign_in;
mod signers;

pub(crate) use clients::{common_name_of, slot_holder, Identity};
pub(crate) use signers::{alone, hex_of, NamedBy, SignedBy, StoredOn, Unknown};

use crate::outbound::{
    LibraryBuilds, OutboundDoor, Parts as OutboundParts, RootStore,
    SystemResolver,
};

fn held<T>(lock: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// The directory.
// ---------------------------------------------------------------------------

/// The keys of the trust entries of each realm, so a truststore is listed
/// without reading the people around it. It follows the directory's change
/// log, as `LiveIndex` does.
#[derive(Default)]
struct Keys {
    seen: u64,
    realms: HashMap<String, IndexSet<String>>,
}

const STORES: &str = "ou=truststores,";
const SIGNERS: &str = "ou=signertrustanchors,";

fn is_trust_key(key: &str) -> bool {
    key.contains(STORES)
        || key.contains(SIGNERS)
        || key.contains(client_truststore::ANCHORS)
}

/// Whether it is one name, whose own commas are escaped.
fn is_one_rdn(text: &str) -> bool {
    let mut escaped = false;
    !text.chars().any(|c| {
        let ends = c == ',' && !escaped;
        escaped = c == '\\' && !escaped;
        ends
    })
}

/// `ou=truststores` and `ou=signerTrustAnchors` over the live directory
/// (`ldap_server.js`'s truststore functions).
struct TrustDirectory {
    live: Arc<MemoryDirectory>,
    index: Arc<LiveIndex>,
    persistence: Arc<Persistence>,
    registry: Arc<RealmRegistry>,
    settings: Arc<Settings>,
    keys: Mutex<Keys>,
}

fn first(entry: &StoredEntry, name: &str) -> String {
    entry
        .attributes
        .get(name)
        .and_then(|values| values.first())
        .cloned()
        .unwrap_or_default()
}

fn has_class(entry: &StoredEntry, wanted: &str) -> bool {
    entry
        .attributes
        .get("objectclass")
        .is_some_and(|all| all.iter().any(|c| c.eq_ignore_ascii_case(wanted)))
}

fn kind_of(entry: &StoredEntry, name: &str, otherwise: &str) -> String {
    let kind = first(entry, name);
    if kind.is_empty() {
        otherwise.to_string()
    } else {
        kind
    }
}

type Attributes = Vec<(String, Vec<String>)>;

fn one(name: &str, value: &str) -> (String, Vec<String>) {
    (name.to_string(), vec![value.to_string()])
}

fn classes(own: &str) -> (String, Vec<String>) {
    let all = ["top", own].map(str::to_string).to_vec();
    ("objectClass".to_string(), all)
}

/// The containers, made on the first write.
const STORES_ABOUT: &str = "NAMED TRUSTSTORES (#2118): one stsTruststore \
    entry per truststore an administrator created, its certificates beneath \
    it as stsSignerTrustAnchor entries, and cn=assignments, which says which \
    truststores each use case of this realm trusts. The default realm's are \
    service-wide. Writing here decides whose certificates this service \
    believes, so it is an administrative act. common/truststores.ts owns \
    what an entry is.";
const SIGNERS_ABOUT: &str = "The SIGNER TRUSTSTORE: the certificate \
    authorities, and the intermediates under them, a third party's \
    certificate may chain to when it is relied on for anything but a TLS \
    handshake. One stsSignerTrustAnchor entry per certificate added at \
    /admin/pki/trust or POST /admin-api/pki/trust/add. An entry here decides \
    whose signature this realm believes, so writing one is an administrative \
    act. common/signer_truststore.ts owns what an entry is.";

impl TrustDirectory {
    /// The base of a realm that exists.
    fn base(&self, realm: &str) -> Option<String> {
        if realm == realm::DEFAULT_ID {
            let domain = self.settings.value_of("global.domain");
            return Some(realm::base_dn_of_domain(domain.as_str()));
        }
        self.registry
            .get(realm)
            .map(|one| self.registry.base_dn_of(&one))
    }

    fn stores_dn(&self, realm: &str) -> Option<String> {
        self.base(realm)
            .map(|base| format!("ou=truststores,{base}"))
    }

    fn signers_dn(&self, realm: &str) -> Option<String> {
        self.base(realm)
            .map(|base| format!("ou=signerTrustAnchors,{base}"))
    }

    fn store_dn(&self, realm: &str, name: &str) -> Option<String> {
        self.stores_dn(realm)
            .map(|dn| format!("cn={},{dn}", escape_dn_value(Some(name))))
    }

    fn at(&self, realm: &str, dn: &str) -> Option<StoredEntry> {
        self.live.entry_at(realm, &normalize_dn(Some(dn)))
    }

    /// The entries directly beneath a DN, in the order they were made.
    fn beneath(&self, realm: &str, dn: &str) -> Vec<StoredEntry> {
        let parent = format!(",{}", normalize_dn(Some(dn)));
        let keys: Vec<String> = {
            let mut kept = held(&self.keys);
            // Read before the changes are, so a write that lands meanwhile
            // is filed again rather than missed.
            let now = self.live.changes();
            if kept.seen != now {
                match self.live.changed_since(kept.seen) {
                    Some(changed) => {
                        for (id, key) in changed {
                            if !is_trust_key(&key) {
                                continue;
                            }
                            let there = self.live.entry_at(&id, &key).is_some();
                            if let Some(own) = kept.realms.get_mut(&id) {
                                if there {
                                    own.insert(key);
                                } else {
                                    own.shift_remove(&key);
                                }
                            }
                        }
                    }
                    None => kept.realms.clear(),
                }
                kept.seen = now;
            }
            let own =
                kept.realms.entry(realm.to_string()).or_insert_with(|| {
                    self.live
                        .realm_entries(realm)
                        .into_keys()
                        .filter(|key| is_trust_key(key))
                        .collect()
                });
            own.iter()
                .filter(|key| key.strip_suffix(&parent).is_some_and(is_one_rdn))
                .cloned()
                .collect()
        };
        keys.iter()
            .filter_map(|key| self.live.entry_at(realm, key))
            .collect()
    }

    fn full(&self) -> bool {
        let max = self.settings.value_of("ldap.maxEntries").as_int();
        let held: usize = self
            .registry
            .list()
            .iter()
            .map(|one| self.index.count(&one.id))
            .sum();
        i64::try_from(held).unwrap_or(i64::MAX) >= max
    }

    /// `putEntry()`: the entry whole, with the operational attributes the
    /// directory gives it, over the one there now.
    fn put(
        &self,
        realm: &str,
        dn: &str,
        attributes: &Attributes,
        origin: &str,
    ) -> Result<(), Fault> {
        let base = self.base(realm).unwrap_or_default();
        let key = normalize_dn(Some(dn));
        loop {
            let was = self.live.entry_at(realm, &key);
            let mut tree = Directory::new(&base);
            tree.restore(realm::DEFAULT_ID, was.clone().into_iter().collect());
            tree.put_entry(0, dn, attributes, Some(origin), None)
                .map_err(|e| Fault::new(e.message))?;
            let entry = tree.get(0, dn).cloned();
            // Another write of this entry since it was read: worked out
            // again over what is there now.
            if self.live.swap_entry(realm, &key, was.as_ref(), entry) {
                self.persistence.directory_changed(Some(&key));
                return Ok(());
            }
        }
    }

    /// An entry under a container that is made with it; `false` where the
    /// directory is full.
    fn write(
        &self,
        realm: &str,
        (container, about): (&str, &str),
        dn: &str,
        attributes: &Attributes,
    ) -> Result<bool, Fault> {
        if self.at(realm, dn).is_none() && self.full() {
            return Ok(false);
        }
        if self.at(realm, container).is_none() {
            let name = container
                .split_once('=')
                .and_then(|(_, rest)| rest.split_once(','))
                .map_or("", |(name, _)| name);
            self.put(
                realm,
                container,
                &vec![
                    classes("organizationalUnit"),
                    one("ou", name),
                    one("description", about),
                ],
                "seed",
            )?;
        }
        self.put(realm, dn, attributes, "truststore")?;
        Ok(true)
    }

    fn remove(&self, realm: &str, dn: Option<String>) -> bool {
        let Some(dn) = dn else {
            return false;
        };
        let key = normalize_dn(Some(&dn));
        let mut gone = false;
        self.live.update_entry(realm, &key, &mut |there| {
            gone = there.is_some();
            there.map(|_| None)
        });
        if gone {
            self.persistence.directory_changed(Some(&key));
        }
        gone
    }
}

fn anchor_attributes(row: &CertificateRow) -> Attributes {
    vec![
        classes("stsSignerTrustAnchor"),
        one("cn", &row.fingerprint),
        one("stsTrustAnchorFingerprint", &row.fingerprint),
        one("stsTrustAnchorCertificate", &row.pem),
        one("stsTrustAnchorAddedBy", &row.added_by),
        one("stsSignerTrustAnchorKind", &row.kind),
    ]
}

impl TruststoreDirectory for TrustDirectory {
    fn list_stores(&self, realm: &str) -> Result<Vec<StoreRow>, Fault> {
        let Some(dn) = self.stores_dn(realm) else {
            return Ok(Vec::new());
        };
        Ok(self
            .beneath(realm, &dn)
            .iter()
            .filter(|entry| has_class(entry, "stsTruststore"))
            .map(|entry| StoreRow {
                name: first(entry, "cn"),
                kind: kind_of(entry, "ststruststorekind", "x509"),
                description: first(entry, "description"),
                added_by: first(entry, "ststrustanchoraddedby"),
                party: first(entry, "ststruststoreparty"),
                jwks: first(entry, "ststruststorejwks"),
                jwks_uri: first(entry, "ststruststorejwksuri"),
                ssh_keys: first(entry, "ststruststoresshkeys"),
                document: first(entry, "ststruststoredocument"),
            })
            .filter(|row| !row.name.is_empty())
            .collect())
    }

    fn put_store(&self, realm: &str, row: &StoreRow) -> Result<bool, Fault> {
        let (Some(container), Some(dn)) =
            (self.stores_dn(realm), self.store_dn(realm, &row.name))
        else {
            return Ok(false);
        };
        let kind = if row.kind.is_empty() {
            "x509"
        } else {
            &row.kind
        };
        let mut attributes = vec![
            classes("stsTruststore"),
            one("cn", &row.name),
            one("stsTruststoreKind", kind),
            one("stsTrustAnchorAddedBy", &row.added_by),
        ];
        for (name, value) in [
            ("description", &row.description),
            ("stsTruststoreParty", &row.party),
            ("stsTruststoreJwks", &row.jwks),
            ("stsTruststoreJwksUri", &row.jwks_uri),
            ("stsTruststoreSshKeys", &row.ssh_keys),
            ("stsTruststoreDocument", &row.document),
        ] {
            if !value.is_empty() {
                attributes.push(one(name, value));
            }
        }
        self.write(realm, (&container, STORES_ABOUT), &dn, &attributes)
    }

    fn remove_store(&self, realm: &str, name: &str) -> Result<bool, Fault> {
        Ok(self.remove(realm, self.store_dn(realm, name)))
    }

    fn list_certs(
        &self,
        realm: &str,
        name: &str,
    ) -> Result<Vec<CertificateRow>, Fault> {
        let Some(dn) = self
            .store_dn(realm, name)
            .filter(|dn| self.at(realm, dn).is_some())
        else {
            return Ok(Vec::new());
        };
        Ok(self
            .beneath(realm, &dn)
            .iter()
            .filter(|entry| has_class(entry, "stsSignerTrustAnchor"))
            .map(|entry| CertificateRow {
                fingerprint: first(entry, "ststrustanchorfingerprint"),
                pem: first(entry, "ststrustanchorcertificate"),
                kind: kind_of(entry, "stssignertrustanchorkind", "anchor"),
                added_by: first(entry, "ststrustanchoraddedby"),
            })
            .filter(|row| !row.pem.is_empty())
            .collect())
    }

    fn put_cert(
        &self,
        realm: &str,
        name: &str,
        row: &CertificateRow,
    ) -> Result<bool, Fault> {
        // Its truststore must be there: a certificate is never what makes
        // one.
        let Some(parent) = self
            .store_dn(realm, name)
            .filter(|dn| self.at(realm, dn).is_some())
        else {
            return Ok(false);
        };
        let dn =
            format!("cn={},{parent}", escape_dn_value(Some(&row.fingerprint)));
        let attributes = anchor_attributes(row);
        self.write(realm, (&parent, ""), &dn, &attributes)
    }

    fn remove_cert(
        &self,
        realm: &str,
        name: &str,
        fingerprint: &str,
    ) -> Result<bool, Fault> {
        let dn = self.store_dn(realm, name).map(|parent| {
            format!("cn={},{parent}", escape_dn_value(Some(fingerprint)))
        });
        Ok(self.remove(realm, dn))
    }

    fn read_assignments(&self, realm: &str) -> Result<Assignments, Fault> {
        let entry = self
            .stores_dn(realm)
            .and_then(|dn| self.at(realm, &format!("cn=assignments,{dn}")));
        let mut out = Assignments::new();
        let values = entry
            .as_ref()
            .and_then(|entry| entry.attributes.get("ststruststoreassignment"));
        for value in values.into_iter().flatten() {
            let Some((use_case, names)) = value.split_once(' ') else {
                continue;
            };
            let names: Vec<String> = names
                .split(',')
                .map(|name| name.trim().to_string())
                .filter(|name| !name.is_empty())
                .collect();
            if !use_case.is_empty() && !names.is_empty() {
                out.insert(use_case.to_string(), names);
            }
        }
        Ok(out)
    }

    fn write_assignments(
        &self,
        realm: &str,
        wanted: &Assignments,
    ) -> Result<bool, Fault> {
        let Some(container) = self.stores_dn(realm) else {
            return Ok(false);
        };
        let dn = format!("cn=assignments,{container}");
        let values: Vec<String> = wanted
            .iter()
            .filter(|(_, names)| !names.is_empty())
            .map(|(use_case, names)| format!("{use_case} {}", names.join(",")))
            .collect();
        if values.is_empty() {
            self.remove(realm, Some(dn));
            return Ok(true);
        }
        let attributes = vec![
            classes("stsTruststoreAssignments"),
            one("cn", "assignments"),
            ("stsTruststoreAssignment".to_string(), values),
        ];
        self.write(realm, (&container, STORES_ABOUT), &dn, &attributes)
    }
}

impl SignerDirectory for TrustDirectory {
    fn list(&self, realm: &str) -> Result<Vec<SignerRow>, Fault> {
        let Some(dn) = self.signers_dn(realm) else {
            return Ok(Vec::new());
        };
        Ok(self
            .beneath(realm, &dn)
            .iter()
            .map(|entry| SignerRow {
                fingerprint: first(entry, "ststrustanchorfingerprint"),
                pem: first(entry, "ststrustanchorcertificate"),
                kind: kind_of(entry, "stssignertrustanchorkind", "anchor"),
                purposes: entry
                    .attributes
                    .get("stssignertrustanchorpurpose")
                    .cloned()
                    .unwrap_or_default(),
                added_by: first(entry, "ststrustanchoraddedby"),
                added_at: entry.created_at.clone().unwrap_or_default(),
                source: "runtime".to_string(),
            })
            .filter(|row| !row.pem.is_empty())
            .collect())
    }

    fn put(&self, realm: &str, row: &SignerRow) -> Result<bool, Fault> {
        let Some(container) = self.signers_dn(realm) else {
            return Ok(false);
        };
        let dn = format!(
            "cn={},{container}",
            escape_dn_value(Some(&row.fingerprint))
        );
        let mut attributes = anchor_attributes(&CertificateRow {
            fingerprint: row.fingerprint.clone(),
            pem: row.pem.clone(),
            kind: row.kind.clone(),
            added_by: row.added_by.clone(),
        });
        if !row.purposes.is_empty() {
            attributes.push((
                "stsSignerTrustAnchorPurpose".to_string(),
                row.purposes.clone(),
            ));
        }
        self.write(realm, (&container, SIGNERS_ABOUT), &dn, &attributes)
    }

    fn remove(&self, realm: &str, fingerprint: &str) -> Result<bool, Fault> {
        let dn = self.signers_dn(realm).map(|parent| {
            format!("cn={},{parent}", escape_dn_value(Some(fingerprint)))
        });
        Ok(TrustDirectory::remove(self, realm, dn))
    }
}

// ---------------------------------------------------------------------------
// What is written down.
// ---------------------------------------------------------------------------

const COUNTS: &str = "pki.door.counts";

/// `pki.door.counts` and `pki.pins.lastAudit`, under Node's handles.
struct TrustRows {
    counts: RealmMap<Json>,
    audits: RealmMap<Json>,
    persistence: Weak<Persistence>,
    /// A count is read, added to and written by one request at a time.
    counting: Mutex<()>,
}

fn counts_of(row: &Json) -> Counts {
    let whole = |name: &str| row.get(name).and_then(Json::as_u64).unwrap_or(0);
    Counts {
        assessed: whole("assessed"),
        refused: whole("refused"),
        last_refusal: row.get("lastRefusal").and_then(|last| {
            Some(LastRefusal {
                code: known(last.get("code")?.as_str()?)?,
                why: last.get("why")?.as_str()?.to_string(),
                at: last.get("at")?.as_i64()?,
            })
        }),
    }
}

impl DoorStore for TrustRows {
    fn count(&self, realm: &str, purpose: &str, refusal: Option<LastRefusal>) {
        let _one = held(&self.counting);
        let rows = self.counts.in_realm(realm);
        let mut row = rows
            .get(purpose)
            .as_ref()
            .map(counts_of)
            .unwrap_or_default();
        row.assessed += 1;
        if let Some(refusal) = refusal {
            row.refused += 1;
            row.last_refusal = Some(refusal);
        }
        rows.set(purpose, json!(row));
    }

    fn counts(&self, realm: &str, purpose: &str) -> Vec<Counts> {
        let others = self
            .persistence
            .upgrade()
            .and_then(|p| p.minted())
            .map(|minted| {
                minted.fan_in().remote_rows(COUNTS, Some(realm), purpose)
            })
            .unwrap_or_default();
        self.counts
            .in_realm(realm)
            .get(purpose)
            .iter()
            .chain(&others)
            .map(counts_of)
            .collect()
    }

    fn last_audit(&self, realm: &str) -> Option<Json> {
        self.audits.in_realm(realm).get("last")
    }

    fn set_last_audit(&self, realm: &str, audit: Json) {
        self.audits.in_realm(realm).set("last", audit);
    }
}

/// `tls.presentedChains`, one map for the service.
struct TrustChains {
    rows: SharedMap<PresentedRow>,
    persistence: Weak<Persistence>,
    /// A row is decided on and written by one handshake at a time.
    deciding: Mutex<()>,
}

/// Between two pulls a handshake waits for.
const PULL_PAUSE: Duration = Duration::from_millis(50);

impl ChainStore for TrustChains {
    fn get(&self, key: &str) -> Option<PresentedRow> {
        self.rows.get(key)
    }

    fn update(
        &self,
        key: &str,
        max: usize,
        update: &mut dyn FnMut(Option<&PresentedRow>) -> Option<PresentedRow>,
    ) {
        let _one = held(&self.deciding);
        let was = self.rows.get(key);
        let Some(row) = update(was.as_ref()) else {
            return;
        };
        // A row held is replaced and never taken out first, so nobody reads
        // it as missing in between. Every row lives as long as the next, so
        // the one that ends first was written first.
        if was.is_none() && self.rows.len() >= max {
            let surplus = self.rows.len() + 1 - max;
            let mut rows = self.rows.entries();
            rows.sort_by_key(|(_, row)| row.until);
            for (old, _) in rows.into_iter().take(surplus) {
                self.rows.delete(&old);
            }
        }
        self.rows.set(key, row);
    }

    fn entries(&self) -> Vec<(String, PresentedRow)> {
        self.rows.entries()
    }

    fn next_pull(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Some(p) = self.persistence.upgrade() {
                // A pull that fails is said by the store.
                p.sync_now().await;
            }
            tokio::time::sleep(PULL_PAUSE).await;
        })
    }
}

/// `audit.failure(code, row)`.
struct TrustAudit(Arc<sts_audit::AuditLog>);

impl AuditSink for TrustAudit {
    fn failure(&self, code: ErrorCode, row: Json) {
        if self.0.failure(code.as_str(), &row).is_none() {
            tracing::debug!("audit: a certificate refusal made no row");
        }
    }
}

// ---------------------------------------------------------------------------
// What the rest of the runtime fills in, or has not yet.
// ---------------------------------------------------------------------------

/// The certificate authority, which is made once the store is open. Until
/// then nothing is this service's own.
#[derive(Default)]
struct OwnAuthority(OnceLock<Arc<Authority>>);

impl OwnAuthorities for OwnAuthority {
    fn rows(&self) -> Vec<(String, Json)> {
        self.0
            .get()
            .map(|own| OwnAuthorities::rows(own.as_ref()))
            .unwrap_or_default()
    }

    fn row(&self, scope: &str) -> Option<Json> {
        OwnAuthorities::row(self.0.get()?.as_ref(), scope)
    }

    fn trust_anchors(&self, scope: &str) -> Vec<String> {
        self.0
            .get()
            .map(|own| OwnAuthorities::trust_anchors(own.as_ref(), scope))
            .unwrap_or_default()
    }

    fn revoked(&self, scope: &str, ca: &str, serial: &str) -> Option<Json> {
        OwnAuthorities::revoked(self.0.get()?.as_ref(), scope, ca, serial)
    }
}

/// The listeners' client truststore, which `main.rs` reads before anything
/// is built.
#[derive(Default)]
struct ClientAnchors(OnceLock<Arc<sts_tls::truststore::Truststore>>);

impl ClientTruststore for ClientAnchors {
    fn anchor_pems(&self) -> Vec<String> {
        self.0
            .get()
            .map(|held| held.list().into_iter().map(|a| a.pem).collect())
            .unwrap_or_default()
    }
}

/// The SPIFFE family's bundles, once its authority is made. Until then no
/// bundle is held, so a trust domain has no authority.
#[derive(Default)]
struct HeldBundles(OnceLock<Arc<dyn SpiffeBundles>>);

impl SpiffeBundles for HeldBundles {
    fn trust_domain(&self, realm: &str) -> String {
        self.0
            .get()
            .map(|held| held.trust_domain(realm))
            .unwrap_or_default()
    }

    fn bundle(&self, realm: &str, trust_domain: &str) -> SpiffeBundle {
        self.0
            .get()
            .map(|held| held.bundle(realm, trust_domain))
            .unwrap_or_default()
    }

    fn federated(&self, realm: &str) -> Vec<String> {
        self.0
            .get()
            .map(|held| held.federated(realm))
            .unwrap_or_default()
    }
}

/// What no part of this runtime answers yet.
struct NotYet;

/// The signing keys of every realm of this process.
struct RealmKeySets(Weak<Persistence>);

impl HeldKeys for RealmKeySets {
    fn holds_signing_key(&self, pem: &str) -> bool {
        self.0
            .upgrade()
            .and_then(|store| store.key_sets())
            .is_some_and(|sets| sets.holds_signing_key(pem))
    }
}

impl PinMail for NotYet {
    fn pin_status(&self, changes: &str, _dedup_key: &str) {
        // The audit logged each change; this is only the mail about them.
        tracing::debug!(
            "pki: no mail is sent about {} pinned certificate(s): this \
             runtime sends none yet",
            changes.lines().count()
        );
    }
}

// ---------------------------------------------------------------------------
// The service.
// ---------------------------------------------------------------------------

/// What it is built over.
pub struct TrustParts<'a> {
    pub settings: &'a Arc<Settings>,
    pub mode: &'a Arc<Mode>,
    pub registry: &'a Arc<RealmRegistry>,
    pub lifecycle: &'a Arc<RealmLifecycle>,
    pub handles: &'a Arc<StoreHandles>,
    pub live: &'a Arc<MemoryDirectory>,
    pub index: &'a Arc<LiveIndex>,
    pub persistence: &'a Arc<Persistence>,
    pub audit: &'a Arc<sts_audit::AuditLog>,
    pub caches: &'a Arc<sts_cache::CacheRegistry>,
    pub version: &'a str,
}

/// Certificate trust, and the way out.
pub struct Trust {
    pub door: Arc<Door>,
    pub outbound: Arc<OutboundDoor>,
    /// Whether the full checks hold for a purpose.
    pub rules: Arc<Rules>,
    pub pins: Arc<Pins>,
    pub truststores: Arc<Truststores>,
    /// The files a setting names, confined to `security.fileRoots`.
    pub files: Arc<ConfinedFiles>,
    directory: Arc<TrustDirectory>,
    authority: Arc<OwnAuthority>,
    client: Arc<ClientAnchors>,
    bundles: Arc<HeldBundles>,
    enrolled: OnceLock<Arc<sts_enroll::wiring::Families>>,
    registry: Arc<RealmRegistry>,
    mode: Arc<Mode>,
    /// Told of every row of the certificate authority that is written.
    authorities: Arc<tokio::sync::Notify>,
}

impl Trust {
    /// Declares its stores, so it is called before the store opens; adds its
    /// write rules and its caches. Nothing is dialled.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(from: &TrustParts<'_>) -> Trust {
        let clock = Arc::new(SystemClock);
        let rules = Arc::new(Rules::new(
            from.settings.clone(),
            from.mode.clone(),
            from.registry.clone(),
        ));
        let directory = Arc::new(TrustDirectory {
            live: from.live.clone(),
            index: from.index.clone(),
            persistence: from.persistence.clone(),
            registry: from.registry.clone(),
            settings: from.settings.clone(),
            keys: Mutex::default(),
        });
        let files = Arc::new(ConfinedFiles::new(
            from.settings.clone(),
            from.mode.clone(),
        ));
        let roots = Arc::new(RootStore::default());
        let own = Arc::new(OwnAuthority::default());
        let client = Arc::new(ClientAnchors::default());
        let bundles = Arc::new(HeldBundles::default());
        let not_yet = Arc::new(NotYet);
        let signers = Arc::new(SignerTruststore::new(
            rules.clone(),
            clock.clone(),
            Some(directory.clone()),
        ));
        let truststores = Arc::new(Truststores::new(Sources {
            rules: rules.clone(),
            clock: clock.clone(),
            directory: Some(directory.clone()),
            own: own.clone(),
            signers,
            client: client.clone(),
            spiffe: bundles.clone(),
            system: roots.clone(),
            files: files.clone(),
        }));
        let outbound =
            Self::outbound(from, &rules, &truststores, &roots, &files);
        let checks = Arc::new(Checks {
            rules: rules.clone(),
            keys: Arc::new(RealmKeySets(Arc::downgrade(from.persistence))),
            store: Arc::new(Self::rows(from)),
            audit: Arc::new(TrustAudit(from.audit.clone())),
            clock: clock.clone(),
        });
        let paths = Arc::new(Paths {
            rules: rules.clone(),
            truststores: truststores.clone(),
            own: own.clone(),
            clock: clock.clone(),
        });
        let revocation = Arc::new(Revocation::new(RevocationSources {
            rules: rules.clone(),
            truststores: truststores.clone(),
            checks: checks.clone(),
            paths: paths.clone(),
            outbound: outbound.clone(),
            files: files.clone(),
            chains: Arc::new(TrustChains {
                rows: SharedMap::new(
                    from.handles,
                    StoreSpec {
                        retain: Retain::Age,
                        expires_at: Some(expiry_field(Some("until"), 1.0)),
                        independent: Some(Reason::new(
                            "what a handshake presented is a fact whatever \
                             becomes of a request made over it",
                        )),
                        ..StoreSpec::persisted("tls.presentedChains")
                    },
                ),
                persistence: Arc::downgrade(from.persistence),
                deciding: Mutex::default(),
            }),
            clock: clock.clone(),
            nonces: Arc::new(RandomNonces),
            version: from.version.to_string(),
        }));
        let chains = Arc::new(RealmChains {
            rules: rules.clone(),
            own: own.clone(),
            revocation: revocation.clone(),
            clock: clock.clone(),
        });
        let door = Arc::new(Door::new(Parts {
            rules: rules.clone(),
            truststores: truststores.clone(),
            checks,
            paths,
            revocation: revocation.clone(),
            chains,
            client: client.clone(),
            system: roots,
            clock,
        }));
        outbound.assessed_by(&door);
        revocation.register_caches(from.caches);
        door.register_caches(from.caches);
        from.settings
            .add_write_rule(Arc::new(ParanoidWriteRule(rules.clone())));
        from.settings
            .add_write_rule(Arc::new(InternalHostsWriteRule));
        from.settings.add_write_rule(Arc::new(HostListRule));
        sts_trust::write_rules::KeySettingRules::install(from.settings);
        from.settings.add_write_rule(Arc::new(ProfilesRule {
            settings: from.settings.clone(),
            builds: Arc::new(LibraryBuilds),
        }));
        Trust {
            pins: Arc::new(Pins::new(door.clone(), not_yet)),
            door,
            outbound,
            rules,
            truststores,
            directory: directory.clone(),
            authority: own,
            client,
            bundles,
            files,
            enrolled: OnceLock::new(),
            registry: from.registry.clone(),
            mode: from.mode.clone(),
            authorities: Arc::default(),
        }
    }

    fn rows(from: &TrustParts<'_>) -> TrustRows {
        TrustRows {
            counts: RealmMap::new(
                from.lifecycle,
                from.handles,
                StoreSpec {
                    merge: Merge::Own,
                    observation: true,
                    independent: Some(Reason::new(
                        "a certificate refused was refused, and the request \
                         it was counted in is the one undone",
                    )),
                    ..StoreSpec::persisted(COUNTS)
                },
            ),
            audits: RealmMap::new(
                from.lifecycle,
                from.handles,
                StoreSpec::persisted("pki.pins.lastAudit"),
            ),
            persistence: Arc::downgrade(from.persistence),
            counting: Mutex::default(),
        }
    }

    fn outbound(
        from: &TrustParts<'_>,
        rules: &Arc<Rules>,
        truststores: &Arc<Truststores>,
        roots: &Arc<RootStore>,
        files: &Arc<ConfinedFiles>,
    ) -> Arc<OutboundDoor> {
        let resolver = Arc::new(SystemResolver);
        Arc::new(OutboundDoor::new(OutboundParts {
            settings: from.settings.clone(),
            mode: from.mode.clone(),
            hosts: Hosts::new(
                from.settings.clone(),
                from.mode.clone(),
                resolver.clone(),
            ),
            policy: Policy::new(rules.clone(), truststores.clone()),
            profiles: Arc::new(TlsProfiles::new(
                from.settings.clone(),
                from.mode.clone(),
                Arc::new(LibraryBuilds),
            )),
            roots: roots.clone(),
            files: files.clone(),
            resolver,
            version: from.version.to_string(),
        }))
    }

    /// Whether this realm's authority withdrew a certificate it issued: the
    /// row of its revocation list.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn withdrawn_here(&self, ca: &str, serial: &str) -> Option<Json> {
        self.authority
            .revoked(&sts_core::realm::current_id(), ca, serial)
    }

    /// The certificate authority, once it is made.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn certificates_of(&self, authority: Arc<Authority>) {
        if self.authority.0.set(authority).is_err() {
            tracing::debug!("trust: the authority was already given");
        }
    }

    /// The truststore the listeners verify a client with.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn clients_of(&self, held: Arc<sts_tls::truststore::Truststore>) {
        pin_sources::of_clients(&self.pins, &held);
        if self.client.0.set(held).is_err() {
            tracing::debug!("trust: the client truststore was already given");
        }
    }

    /// The SPIFFE bundles a `spiffe:` truststore is a view of.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn bundles_of(&self, held: Arc<dyn SpiffeBundles>) {
        if self.bundles.0.set(held).is_err() {
            tracing::debug!("trust: the SPIFFE bundles were already given");
        }
    }

    /// Its periodic work.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn jobs(&self) -> Vec<sts_cluster::schedule::JobSpec> {
        vec![self.pins.job()]
    }
}

/// A certificate a relying party registered, for SAML's signature check and
/// WS-Federation's encryption.
impl sts_saml::sp_signature::PinnedDoor for Trust {
    fn pinned(
        &self,
        purpose: &str,
        cert_pem: &str,
    ) -> Result<(), (ErrorCode, String)> {
        let ask = Ask {
            named: true,
            ..Ask::default()
        };
        let verdict = self
            .door
            .pinned(purpose, &cert_pem.into(), &ask)
            .map_err(|fault| (codes::STS_PKI_0238, fault.why))?;
        if verdict.ok {
            return Ok(());
        }
        Err((verdict.code.unwrap_or(codes::STS_PKI_0238), verdict.why))
    }
}

/// A certificate presented to ACME, EST or SCEP.
impl sts_enroll::ports::CertificateFields for Trust {
    fn credential(
        &self,
        der: &[u8],
        scep: bool,
    ) -> Result<(), CertificateRefused> {
        let ask = Ask {
            variant: if scep { "scep" } else { "" }.to_string(),
            ..Ask::default()
        };
        let verdict = self.door.realm_leaf(
            "enrollment-credential",
            None,
            &der.into(),
            &[],
            &ask,
        );
        if verdict.ok {
            return Ok(());
        }
        let code = verdict.code.unwrap_or(codes::STS_PKI_0238);
        Err((code, verdict.why))
    }

    fn signer(&self, der: &[u8]) -> Result<(), CertificateRefused> {
        let ask = Ask {
            variant: "scep".to_string(),
            may_be_ca: true,
            ..Ask::default()
        };
        let held = self.door.fields("enrollment-credential", &der.into(), &ask);
        if held.ok {
            return Ok(());
        }
        Err((held.code.unwrap_or(codes::STS_PKI_0238), held.why))
    }
}

#[cfg(test)]
mod trust_tests;
