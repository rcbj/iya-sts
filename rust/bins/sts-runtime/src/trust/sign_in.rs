// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHOM THE CERTIFICATE OF A CONNECTION SIGNS IN (`tls_server.js`'s
//! `checkedSocket()`, `certificateRefusal()` and `certificatePeer()`, over
//! `tls_client_certificates.js`'s `identityOf()` with `stored: true`).
//!
//! A certificate one of a realm's own authorities issued is its holder's, by
//! the name they go by now; one from outside is the one entry of the realm
//! asked that stores it, and nothing is read off its names.

use sts_core::log::tag;
use sts_core::realm;
use sts_pki::path::entry::Entry;
use sts_tls::TlsFacts;
use sts_trust::names;
use sts_trust::revocation::verdict::{Status, Verdict};
use sts_trust::revocation::{Options, Presented};

use super::clients::handshake_of;
use super::signers::{hex_of, Unknown};
use super::*;
use sts_crypto::jws_alg::Hash;
use sts_enroll::core::trust::san_uris;
use sts_pki::x509::read::Certificate;

/// Who a verified certificate is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Holder {
    One(Held),
    /// Issued here, and nobody's.
    NotOne {
        why: String,
        code: Option<ErrorCode>,
    },
    /// From outside, and stored on no entry or on several.
    NotStored {
        twice: bool,
        why: String,
    },
}

/// The one entry it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    /// `person` or `application`.
    pub kind: &'static str,
    pub name: String,
    /// The realm it is a certificate of.
    pub realm: String,
    /// The entry that stores it, for one from outside.
    pub stored_on: Option<String>,
}

/// What the entries of the ambient realm say of a person.
pub(crate) trait HolderNames {
    /// The present name of a subject, where there is one.
    fn name_of(&self, subject: &str) -> Option<String>;
    fn is_service_account(&self, name: &str) -> bool;
}

/// The certificate a connection was made with, that verified.
#[derive(Debug, Clone)]
pub(crate) struct Peer {
    pub der: Vec<u8>,
    /// Its subject as RFC 4514 writes it.
    pub subject: String,
    /// `serialNumber` and `fingerprint256`, as Node writes them.
    pub serial: String,
    pub fingerprint: String,
    pub issuer: String,
    pub not_before_ms: Option<i64>,
    presented: Presented,
}

fn spelled(serial: &[u8]) -> String {
    let from = serial.iter().position(|b| *b != 0);
    let digits = from.map_or(&[0u8][..], |from| &serial[from..]);
    digits.iter().map(|b| format!("{b:02X}")).collect()
}

impl Peer {
    /// What it says of its holder that a claim can say
    /// (`certificateFacts()`).
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn claims(&self) -> serde_json::Map<String, Json> {
        let mut out = serde_json::Map::new();
        let named: Vec<names::Ava> = names::parse_dn(&self.subject)
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        let first = |kinds: &[&str]| {
            let is = |ava: &&names::Ava| {
                kinds.iter().any(|one| ava.kind.eq_ignore_ascii_case(one))
            };
            named.iter().find(is).map(|ava| ava.value.clone())
        };
        let mut put = |claim: &str, value: Option<String>| {
            if let Some(value) = value.filter(|one| !one.is_empty()) {
                out.insert(claim.to_string(), json!(value));
            }
        };
        put("name", first(&["CN"]));
        put("given_name", first(&["GN", "givenName", "2.5.4.42"]));
        put("family_name", first(&["SN", "surname", "2.5.4.4"]));
        let own = || {
            let member = "tls_client_auth_san_email";
            let found = names::matches(member, "", &self.der);
            found.presented.into_iter().next()
        };
        put("email", first(&["emailAddress", "E"]).or_else(own));
        out
    }
}

impl Trust {
    /// `None` where none was presented, or it did not verify.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn verified_peer(&self, tls: &TlsFacts) -> Option<Peer> {
        if !tls.authorized {
            return None;
        }
        let seen = handshake_of(tls)?;
        let presented = self.door.presented(&seen)?;
        let entry = Entry::from_der(&seen.leaf);
        let read = Certificate::from_der(&seen.leaf).ok();
        let digest = hex_of(Hash::Sha256, &seen.leaf).to_uppercase();
        let pairs: Vec<&str> = (0..digest.len())
            .step_by(2)
            .filter_map(|at| digest.get(at..at + 2))
            .collect();
        Some(Peer {
            subject: entry.as_ref().map(names::subject_of).unwrap_or_default(),
            issuer: entry.as_ref().map(names::issuer_of).unwrap_or_default(),
            serial: read.map(|c| spelled(&c.serial)).unwrap_or_default(),
            fingerprint: pairs.join(":"),
            not_before_ms: entry.as_ref().map(|e| e.facts().not_before_ms),
            der: seen.leaf,
            presented,
        })
    }

    /// `checkedSocket()`: `None` where the question itself failed.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn revocation_of(&self, peer: &Peer) -> Option<Verdict> {
        let revocation = self.door.revocation();
        match revocation
            .verdict_for(&peer.presented, &Options::default())
            .await
        {
            Ok(verdict) => Some(verdict),
            Err(fault) => {
                tracing::error!(
                    "{}tls: the revocation check rejected, which it must not \
                     do; treated as not consulted: {fault}",
                    tag(codes::STS_PKI_0121)
                );
                None
            }
        }
    }

    /// Whether this node knows already that it is refused. Nothing is
    /// dialled: it is for an offer, and the act asks in full.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn known_refused(&self, peer: &Peer) -> bool {
        let default = Some(realm::DEFAULT_ID);
        self.rules.applies(super::clients::TLS_CLIENT, default)
            && self
                .door
                .revocation()
                .local_verdict_for(&peer.presented)
                .refused
    }

    /// `revocationRefusal()`: why a status that is not known to be good
    /// signs nobody in, where `certSignIn.requireRevocation` asks for one.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn unverified_status(
        &self,
        verdict: Option<&Verdict>,
    ) -> Option<String> {
        let asked = self
            .directory
            .settings
            .value_of("certSignIn.requireRevocation");
        let required = asked.as_str() == "on"
            || self.mode.refuses_unknown_revocation_status();
        let is_answered = verdict
            .is_some_and(|one| one.refused || one.status == Status::Good);
        if !required || is_answered {
            return None;
        }
        let why = match verdict {
            Some(one) if one.status == Status::Unchecked => {
                "revocation was not consulted (pki.revocationCheck is off)"
                    .to_string()
            }
            Some(one) if one.status == Status::Unknown => {
                format!("the status could not be established: {}", one.why)
            }
            _ => "no revocation verdict was reached for it".to_string(),
        };
        Some(format!(
            "a certificate sign-in here requires a verified revocation \
             status (certSignIn.requireRevocation), and {why}"
        ))
    }

    /// `issuedIdentityOf(socket, { stored: true })`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) fn holder_of(
        &self,
        peer: &Peer,
        entries: &dyn HolderNames,
    ) -> Holder {
        let nobody = |why: String| Holder::NotOne { why, code: None };
        let Some(who) = self.identity_of(&peer.presented) else {
            return match self.stored_on(&peer.der) {
                Ok(held) => Holder::One(Held {
                    kind: held.kind,
                    name: held.name,
                    realm: realm::current_id(),
                    stored_on: Some(held.dn),
                }),
                Err(Unknown::Twice(why)) => {
                    Holder::NotStored { twice: true, why }
                }
                Err(Unknown::Nowhere(why)) => {
                    Holder::NotStored { twice: false, why }
                }
            };
        };
        if !who.why.is_empty() {
            return nobody(who.why);
        }
        let Some(own) = self.registry.get(&who.scope) else {
            return nobody(format!(
                "the certificate was issued in the \"{}\" realm, which no \
                 longer exists",
                who.scope
            ));
        };
        realm::run_sync(own, || {
            let name = match self
                .current_holder(&who, |subject| entries.name_of(subject))
            {
                Ok(name) => name,
                Err(why) => return nobody(why),
            };
            if who.kind == "person"
                && names_service_account(&peer.der)
                && !entries.is_service_account(&name)
            {
                let why = format!(
                    "the certificate names \"{name}\" as a service account \
                     (urn:sts:sa:{name}), and in the \"{}\" realm that entry \
                     is not one",
                    who.scope
                );
                tracing::warn!(
                    "{}tls_client_certificates: refused serial {}: {why}.",
                    tag(codes::STS_TLS_0063),
                    who.serial
                );
                let code = Some(codes::STS_TLS_0063);
                return Holder::NotOne { why, code };
            }
            Holder::One(Held {
                kind: who.kind,
                name,
                realm: who.scope.clone(),
                stored_on: None,
            })
        })
    }
}

fn names_service_account(der: &[u8]) -> bool {
    Certificate::from_der(der).is_ok_and(|leaf| {
        san_uris(&leaf)
            .iter()
            .any(|uri| uri.starts_with("urn:sts:sa:"))
    })
}

#[cfg(test)]
mod tests {
    use super::spelled;

    #[test]
    fn a_serial_number_is_written_as_node_writes_it() {
        assert_eq!(spelled(&[0, 0x8f, 0x01]), "8F01");
        assert_eq!(spelled(&[0x0a, 0x00]), "0A00");
        assert_eq!(spelled(&[0]), "00");
        assert_eq!(spelled(&[]), "00");
    }
}
