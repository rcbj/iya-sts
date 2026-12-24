// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO A TLS CLIENT CERTIFICATE IS, for RFC 8705's client authentication
//! (`mtls.js`'s `peerCertificate()`, `peerVerified()` and
//! `issuedIdentityOf()`, over `tls_client_certificates.js`'s
//! `identityOf()`, `checkCertificate()` and `stillHeld()`).
//!
//! Presented, verified and an identity are three questions. A certificate
//! binds a token by being presented; it is verified by a path to an anchor
//! of the client truststore that is not refused on revocation; and one THIS
//! SERVICE issued, whose every key pair chains to one Root, is an identity
//! only where a realm's own TLS client or enrollment authority signed it,
//! for clientAuth, naming one person or application of that realm.
//!
//! A PERSON'S IS NOT RESOLVED FURTHER: which account holds a renamed
//! person's certificate now is asked by the certificate sign-in
//! (`sign_in.rs`), and client authentication refuses a person's whoever they
//! are.

use std::sync::Arc;

use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_enroll::core::trust::{extended_key_usages, san_uris};
use sts_enroll::core::{normal_serial, Core};
use sts_enroll::holder_certificates::Kind;
use sts_enroll::wiring::Families;
use sts_oauth::client_auth::{
    CertificateDoor, IssuedIdentity, PeerCertificate,
};
use sts_pki::authority::catalog::{PROCESS_SCOPE, SERVICE_SCOPE};
use sts_pki::path::entry::Entry;
use sts_pki::x509::read::Certificate;
use sts_tls::{ConnectionFacts, TlsFacts};
use sts_trust::checks::Ask;
use sts_trust::door::Material;
use sts_trust::names;
use sts_trust::ports::OwnAuthorities;
use sts_trust::revocation::presented::{Handshake, Pending};
use sts_trust::revocation::{Options, Presented};

use super::Trust;
use crate::listener::ClientHold;

pub(super) const TLS_CLIENT: &str = "tls-client";
pub(super) const MESSAGE_SIGNING: &str = "message-signing";
/// `IDENTITY_USE_CASES`: whose leaves are client identities.
const IDENTITY_USE_CASES: [&str; 4] = [TLS_CLIENT, "acme", "est", "scep"];
/// `CLIENT_ISSUER_USE_CASES`: whose leaves a client may hold.
const CLIENT_ISSUERS: [&str; 5] = [TLS_CLIENT, "est", "acme", "scep", "spiffe"];
const CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
const PERSON: [&str; 2] = ["urn:sts:person:", "urn:sts:sa:"];
const APPLICATION: &str = "urn:sts:application:";

/// `identityOf()`'s answer about a certificate one of this service's own
/// authorities signed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Identity {
    pub scope: String,
    pub authority: String,
    pub serial: String,
    pub kind: &'static str,
    /// The name in the certificate, which its record is kept under.
    pub name: String,
    /// Why it is nobody's; empty for an identity.
    pub why: String,
}

/// The holder a register slot names, `person:alice:0123456789ab`
/// (`slotHolder()`).
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn slot_holder(slot: &str) -> Option<(&str, &str)> {
    let (rest, mark) = slot.rsplit_once(':')?;
    let (kind, id) = rest.split_once(':')?;
    let marked = mark.len() == 12
        && mark
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (marked && !id.is_empty() && matches!(kind, "person" | "application"))
        .then_some((kind, id))
}

#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn common_name(leaf: &Entry) -> String {
    names::parse_dn(&names::subject_of(leaf))
        .into_iter()
        .flatten()
        .flatten()
        .find(|ava| ava.kind.eq_ignore_ascii_case("CN"))
        .map(|ava| ava.value)
        .unwrap_or_default()
}

/// The first common name of a certificate's subject, empty where it has
/// none or cannot be read.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn common_name_of(der: &[u8]) -> String {
    Entry::from_der(der).map_or(String::new(), |leaf| common_name(&leaf))
}

/// The people and the applications a certificate names.
#[tracing::instrument(level = "debug", skip_all)]
pub(super) fn holders_of(cert: &Certificate) -> Vec<(&'static str, String)> {
    let named = |uri: &str, prefix: &str| {
        uri.strip_prefix(prefix)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
    };
    san_uris(cert)
        .iter()
        .filter_map(|uri| {
            PERSON
                .iter()
                .find_map(|prefix| named(uri, prefix))
                .map(|name| ("person", name))
                .or_else(|| {
                    named(uri, APPLICATION).map(|name| ("application", name))
                })
        })
        .collect()
}

impl Trust {
    /// What tells of a change to this service's authorities.
    // Hot path: an accessor.
    pub fn authorities_changed(&self) -> Arc<tokio::sync::Notify> {
        self.authorities.clone()
    }

    /// `trustAnchorPem()` and `issuerPems()`: the Root, then every realm's
    /// Intermediate and client Issuing CAs. That trusts nothing the Root
    /// does not, and a client holding only its leaf is named its issuer and
    /// verifies. Empty until there is a Root.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn client_issuers(&self) -> Vec<String> {
        let Some(own) = self.authority.0.get() else {
            return Vec::new();
        };
        let Some(root) = own.root_pem().filter(|pem| !pem.is_empty()) else {
            return Vec::new();
        };
        let mut out = vec![root];
        let mut add = |tier: Option<&Json>| {
            if let Some(pem) = tier
                .and_then(|t| t.get("certificatePem"))
                .and_then(Json::as_str)
                .filter(|pem| !pem.is_empty())
            {
                if !out.iter().any(|held| held == pem) {
                    out.push(pem.to_string());
                }
            }
        };
        for realm in self.registry.list() {
            let Some(row) = own.raw_row_for(&realm.id) else {
                continue;
            };
            if !row.get("intermediate").is_some_and(Json::is_object) {
                continue;
            }
            add(row.get("intermediate"));
            for one in CLIENT_ISSUERS {
                add(row.get("issuing").and_then(|i| i.get(one)));
            }
        }
        out
    }

    /// `assignedClientCa()`: what an administrator assigned the `tls-client`
    /// use case (#2118), in place of the client truststore and the Root;
    /// `None` where nothing is. An assignment that cannot be read leaves a
    /// listener the truststore it has, wherever an unknown is refused.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn assigned_client_ca(&self) -> Result<Option<Vec<String>>, String> {
        let read = || -> Result<Option<Vec<String>>, sts_trust::Fault> {
            if !self.truststores.names_for(TLS_CLIENT, None)?.assigned {
                return Ok(None);
            }
            let mut got = self.truststores.resolve(
                TLS_CLIENT,
                &sts_trust::truststores::Ask {
                    expand_system: true,
                    ..Default::default()
                },
            )?;
            got.anchors.append(&mut got.intermediates);
            Ok(Some(got.anchors))
        };
        match read() {
            Ok(found) => Ok(found),
            Err(fault) if self.mode.refuses_unknown_revocation_status() => {
                Err(format!(
                    "what the tls-client use case trusts could not be read: \
                     {fault}"
                ))
            }
            Err(fault) => {
                tracing::warn!(
                    "tls: what the tls-client use case trusts could not be \
                     read, so the listeners trust the client truststore: \
                     {fault}"
                );
                Ok(None)
            }
        }
    }

    /// The enrollment records, once the enrollment core is made. Until then
    /// no enrolled certificate is held by anybody.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn enrolled_by(&self, all: Arc<Families>) {
        if self.enrolled.set(all).is_err() {
            tracing::debug!("trust: the enrollment core was already given");
        }
    }

    /// The enrollment core, once it is made.
    // A hot path (an accessor), so it carries no span.
    pub(crate) fn enrollment(&self) -> Option<&Arc<Core>> {
        self.enrolled.get().map(|all| &all.core)
    }

    /// The three servers, and the keys and certificates people and
    /// applications hold, once they are made.
    // A hot path (an accessor), so it carries no span.
    pub(crate) fn families(&self) -> Option<&Arc<Families>> {
        self.enrolled.get()
    }

    /// Whose certificate one is that this service's own authority signed;
    /// `None` for another authority's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn identity_of(
        &self,
        presented: &Presented,
    ) -> Option<Identity> {
        let links = self.door.revocation().issuers_of(presented);
        if !links.iter().any(|link| link.source == "register") {
            return None;
        }
        let first = links.first()?;
        let signed_by = first
            .authority
            .as_ref()
            .filter(|_| first.source == "register");
        let mut out = Identity {
            serial: first.serial_hex.clone(),
            ..Identity::default()
        };
        if let Some(by) = signed_by {
            out.scope.clone_from(&by.scope);
            out.authority.clone_from(&by.ca);
        }
        let of_a_realm = signed_by.is_some()
            && out.scope != SERVICE_SCOPE
            && out.scope != PROCESS_SCOPE;
        let read = Certificate::from_der(&presented.leaf).ok();
        let holders = read.as_ref().map(holders_of).unwrap_or_default();
        out.why = if !of_a_realm
            || !IDENTITY_USE_CASES.contains(&out.authority.as_str())
        {
            "the certificate chains to this service's own Root, but it was \
             not issued by a realm's TLS client or enrollment Issuing CA. \
             Every key pair this service issues chains to that Root, so the \
             Root alone vouches for nothing"
                .to_string()
        } else if !read.as_ref().is_some_and(|cert| {
            extended_key_usages(cert).iter().any(|e| e == CLIENT_AUTH)
        }) {
            format!(
                "the certificate was issued by the \"{}\" authority and does \
                 not carry clientAuth in its extended key usage",
                out.authority
            )
        } else if holders.len() != 1 {
            "the certificate does not name exactly one person or \
             application in a urn:sts:person:, urn:sts:sa: or \
             urn:sts:application: subjectAltName, so there is no one entry \
             it could be the identity of"
                .to_string()
        } else if out.authority == TLS_CLIENT
            && Entry::from_der(&presented.leaf).map(|leaf| common_name(&leaf))
                != Some(holders[0].1.clone())
        {
            "the certificate's common name and its subjectAltName do not \
             name the same holder"
                .to_string()
        } else if self.registry.get(&out.scope).is_none() {
            format!(
                "the certificate was issued in the \"{}\" realm, which no \
                 longer exists",
                out.scope
            )
        } else {
            String::new()
        };
        if out.why.is_empty() {
            (out.kind, out.name) = holders.into_iter().next()?;
        }
        Some(out)
    }

    /// `stillHeld()`: whether the holder's record still lists it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn still_held(&self, who: &Identity) -> bool {
        let serial = normal_serial(&who.serial);
        // `SLOTTED_USE_CASES`.
        if [TLS_CLIENT, MESSAGE_SIGNING].contains(&who.authority.as_str()) {
            return self.authority.0.get().is_some_and(|own| {
                own.certificates_for(&who.scope, &who.authority).iter().any(
                    |row| {
                        let text = |name: &str| {
                            row.get(name).and_then(Json::as_str).unwrap_or("")
                        };
                        slot_holder(text("slot"))
                            == Some((who.kind, who.name.as_str()))
                            && normal_serial(text("serialHex")) == serial
                    },
                )
            });
        }
        // The caller has seen that the certificate's realm is this one.
        self.enrolled
            .get()
            .and_then(|all| {
                all.core.find_enrolled(&who.serial, Some(&who.authority))
            })
            .is_some_and(|found| {
                found.entry.kind == who.kind && found.entry.id == who.name
            })
    }

    fn issued_identity(&self, presented: &Presented) -> IssuedIdentity {
        let Some(who) = presented
            .verified
            .then(|| self.identity_of(presented))
            .flatten()
        else {
            return IssuedIdentity::default();
        };
        let here = sts_core::realm::current_id();
        let why = if who.why.is_empty() && who.scope != here {
            format!(
                "the certificate is a TLS client certificate issued in the \
                 \"{}\" realm and this request is in \"{here}\"; a realm's \
                 authority vouches for that realm's people and nobody else's",
                who.scope
            )
        } else {
            who.why.clone()
        };
        let accepted = why.is_empty();
        IssuedIdentity {
            issued_here: true,
            accepted,
            kind: who.kind.to_string(),
            username: who.name.clone(),
            serial_hex: who.serial.clone(),
            why,
            held: accepted && self.still_held(&who),
        }
    }

    /// Why a verified certificate's revocation status refuses it, where it
    /// does. A question that FAILS refuses wherever a status that cannot be
    /// learned does.
    async fn refused_on_revocation(
        &self,
        presented: &Presented,
    ) -> Option<(ErrorCode, String, String)> {
        let revocation = self.door.revocation();
        match revocation.verdict_for(presented, &Options::default()).await {
            Ok(verdict) => verdict.refused.then(|| {
                (
                    verdict.code.unwrap_or(codes::STS_PKI_0118),
                    verdict.policy,
                    verdict.why,
                )
            }),
            Err(fault) => {
                tracing::error!(
                    "{}revocation: a client certificate's status could not \
                     be asked for: {fault}",
                    tag(codes::STS_PKI_0121)
                );
                self.mode.refuses_unknown_revocation_status().then(|| {
                    (
                        codes::STS_PKI_0121,
                        revocation.policy().effective.to_string(),
                        "its status could not be asked for".to_string(),
                    )
                })
            }
        }
    }

    /// `certificateCaller()`: a certificate an entry here holds, read as a
    /// verified handshake with it would be, by what this service knows
    /// itself: nothing is dialled.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn held_by_an_entry(
        self: &Arc<Self>,
        der: &[u8],
    ) -> Option<PeerCertificate> {
        let entry = Entry::from_der(der)?;
        let presented = self.door.presented(&Handshake {
            leaf: der.to_vec(),
            chain: Vec::new(),
            authorized: true,
            resumed: false,
        })?;
        let status = self.door.revocation().local_verdict_for(&presented);
        let revocation_refused = status.refused.then(|| {
            let code = status.code.unwrap_or(codes::STS_PKI_0118);
            (code, status.policy, status.why)
        });
        let issued = self.issued_identity(&presented);
        let gated = issued.issued_here && !issued.accepted;
        Some(PeerCertificate {
            der: der.to_vec(),
            self_issued: entry.facts().self_issued,
            verified: !gated && revocation_refused.is_none(),
            error: String::new(),
            subject: names::subject_of(&entry),
            issued: Some(issued),
            revocation_refused,
            door: Some(self.clone()),
        })
    }

    /// `activeFor()`: the TLS client certificates this realm issued to a
    /// holder and that are good now, as PEM.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(crate) fn active_for(&self, kind: Kind, holder: &str) -> Vec<String> {
        let Some(all) = self.enrolled.get() else {
            return Vec::new();
        };
        let held = all.tls_client.list(kind, holder);
        let good = held.iter().filter(|one| one["state"] == "valid");
        good.filter_map(|one| one["certificatePem"].as_str())
            .map(str::to_string)
            .collect()
    }

    /// The client certificate a request's connection was made with, `None`
    /// where it presented none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn client_of(
        self: &Arc<Self>,
        connection: Option<ConnectionFacts>,
    ) -> Option<PeerCertificate> {
        let tls = connection?.tls?;
        let (leaf, _) = tls.leaf_and_path()?;
        let presented = self.door.presented(&handshake_of(&tls)?)?;
        let revocation_refused = self.refused_on_revocation(&presented).await;
        let issued = self.issued_identity(&presented);
        let gated = issued.issued_here && !issued.accepted;
        let entry = Entry::from_der(leaf);
        Some(PeerCertificate {
            der: leaf.clone(),
            self_issued: entry.as_ref().is_some_and(|e| e.facts().self_issued),
            verified: tls.authorized && !gated && revocation_refused.is_none(),
            error: tls.authorization_error.unwrap_or_default(),
            subject: entry.as_ref().map(names::subject_of).unwrap_or_default(),
            issued: Some(issued),
            revocation_refused,
            door: Some(self.clone()),
        })
    }
}

/// What was presented, with the path it verified by where that is known: a
/// client may send its leaf alone.
// Hot path (every request on a connection with a certificate): no span.
pub(super) fn handshake_of(tls: &TlsFacts) -> Option<Handshake> {
    let (leaf, chain) = tls.leaf_and_path()?;
    Some(Handshake {
        leaf: leaf.clone(),
        chain: chain.to_vec(),
        authorized: tls.authorized,
        resumed: tls.resumed,
    })
}

impl Trust {
    /// `trust.holdPeer('tls-client', …)`: the rule a verified chain breaks.
    /// A check that could not be made is a refusal while the full checks
    /// are in force, and OpenSSL's answer stands where they are not.
    fn rule_broken(
        &self,
        seen: &Handshake,
        in_force: bool,
        at: &str,
    ) -> Option<(ErrorCode, String)> {
        let mut peer = vec![seen.leaf.clone()];
        peer.extend(seen.chain.iter().cloned());
        let ask = Ask {
            realm: Some(sts_core::realm::DEFAULT_ID.to_string()),
            ..Ask::default()
        };
        match self.door.hold_peer(TLS_CLIENT, &peer, &ask) {
            Ok(held) if held.ok => None,
            Ok(held) => {
                Some((held.code.unwrap_or(codes::STS_PKI_0198), held.why))
            }
            Err(fault) => {
                tracing::error!(
                    "{}tls: the path rules could not be asked of a client \
                     chain on {at}: {fault}",
                    tag(codes::STS_PKI_0198)
                );
                in_force.then(|| {
                    let why = "the checks could not be made".to_string();
                    (codes::STS_PKI_0198, why)
                })
            }
        }
    }
}

#[async_trait::async_trait]
impl ClientHold for Trust {
    // A RESUMED SESSION HANDS OVER THE LEAF ALONE, with OpenSSL's verdict
    // of the full handshake, so its Intermediates cannot be asked again.
    // Each full handshake therefore writes its verdict down for its leaf,
    // on a row every node pulls, and a resumption is verified only once
    // this node holds a good one: replication decides how long a good
    // session waits, never whether a refused one is trusted.
    async fn hold(&self, tls: &mut TlsFacts, at: &str) {
        if !tls.authorized {
            return;
        }
        let Some(seen) = handshake_of(tls) else {
            return;
        };
        let default = Some(sts_core::realm::DEFAULT_ID);
        let in_force = self.rules.applies(TLS_CLIENT, default);
        let product = !self.mode.uses_broken_algorithms();
        let revocation = self.door.revocation();
        if let Some((code, why)) = self.rule_broken(&seen, in_force, at) {
            tracing::warn!(
                "{}tls: a client certificate chain on {at} verified with \
                 OpenSSL and {}, so it is treated as unverified: {why}.",
                tag(code),
                if code == codes::STS_PKI_0198 {
                    "breaks RFC 5280"
                } else {
                    "is refused for its use"
                }
            );
            if in_force && !seen.resumed {
                revocation.remember_hold(&seen.leaf, false);
            }
            tls.authorized = false;
            tls.authorization_error =
                Some(format!("ERR_STS_PATH_RULES: {why}"));
            return;
        }
        let guard = revocation.remembered_guard_verdict(&seen.leaf);
        if !seen.resumed {
            // The chain with the verdict, for a node it resumes at.
            if revocation.from_handshake(&seen).is_none() {
                tracing::debug!("tls: no chain to remember on {at}");
            }
            if product || guard == Some(false) {
                revocation.remember_guard_verdict(&seen.leaf, true);
            }
            if in_force {
                revocation.remember_hold(&seen.leaf, true);
            }
            return;
        }
        let wait = Pending {
            hold: in_force,
            guard: !in_force && (product || guard == Some(false)),
            verdict_only: false,
        };
        if !revocation.await_resumed(&seen, wait).await {
            tracing::debug!("tls: a resumed session's record did not arrive");
        }
        // Under the full checks a hold that passed was written only for a
        // handshake both guards had passed; a guard's refusal stands alone.
        let mut settled = revocation.settle_resumed(&seen.leaf, wait);
        if settled.is_ok()
            && revocation.remembered_guard_verdict(&seen.leaf) == Some(false)
        {
            let guard = Pending {
                guard: true,
                ..Pending::default()
            };
            settled = revocation.settle_resumed(&seen.leaf, guard);
        }
        if let Err(why) = settled {
            tls.authorized = false;
            tls.authorization_error = Some(why);
        }
    }

    fn refused_by_guard(&self, tls: &TlsFacts) {
        if !tls.authorized || tls.resumed {
            return;
        }
        if let Some(leaf) = tls.peer_chain.first() {
            self.door.revocation().remember_guard_verdict(leaf, false);
        }
    }
}

impl std::fmt::Debug for Trust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Trust")
    }
}

impl CertificateDoor for Trust {
    fn matches(
        &self,
        member: &str,
        registered: &str,
        der: &[u8],
    ) -> (bool, Vec<String>) {
        let found = names::matches(member, registered, der);
        (found.ok, found.presented)
    }

    fn registered(&self, der: &[u8]) -> Result<(), (ErrorCode, String)> {
        let material = Material {
            pinned: true,
            ..Material::of(der, Vec::new())
        };
        let verdict = self
            .door
            .assess_now("tls-client-self-signed", &material, &Ask::default())
            .map_err(|fault| (codes::STS_PKI_0238, fault.why))?;
        if verdict.ok {
            return Ok(());
        }
        Err((verdict.code.unwrap_or(codes::STS_PKI_0238), verdict.why))
    }
}

#[cfg(test)]
mod tests {
    use super::slot_holder;

    #[test]
    fn a_slot_names_its_holder() {
        assert_eq!(
            slot_holder("application:urn:a:b:0123456789ab"),
            Some(("application", "urn:a:b"))
        );
        assert_eq!(
            slot_holder("person:alice:00ff00ff00ff"),
            Some(("person", "alice"))
        );
        for slot in [
            "",
            "person:alice",
            "person::0123456789ab",
            "person:alice:0123456789AB",
            "person:alice:0123456789abc",
            "device:x:0123456789ab",
        ] {
            assert_eq!(slot_holder(slot), None, "{slot}");
        }
    }
}
