// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE REALM'S SIGNATURE POLICY, READ FROM ITS SETTINGS (#1368) — the half
//! of `common/signature_policy.ts` the chokepoints of this crate ask:
//! `acceptCause()` and `signCause()`.
//!
//! **THE JOSE CHOKEPOINT ASKS THE INSTALLED POLICY, NOT A CALLER'S.**
//! `crypto.js` requires `signature_policy.ts` itself, so no verifier can
//! forget to ask it, and until this module existed every verifier of the
//! Rust service did: [`crate::jws::verify_compact`] and
//! [`crate::jws::verify_jws`] asked a policy that accepts everything, and
//! `keys.acceptedSigningAlgorithms` refused nothing. The runtime calls
//! [`install`] once while it is built, and from then on every JWS
//! verification in the process is asked of the ambient realm, whichever
//! crate makes it. A process that installs nothing (a tool, the remote PEP,
//! a unit test) has no realm and no settings, and accepts what its caller
//! listed.
//!
//! The settings are read at each question, never copied: the realm is
//! ambient and an operator's change is in force at once.

use std::sync::{Arc, PoisonError, RwLock};

use openssl::pkey::{PKey, Public};
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::settings::Settings;

use crate::algorithms::{
    AcceptAll, Cause, Registry, Row, SignaturePolicy, Surface,
};
use crate::keys::{KeyPolicy, PEER_RSA_RFC_BITS};
use crate::xmldsig::GrandfatheredKeys;

static INSTALLED: RwLock<Option<Arc<dyn SignaturePolicy>>> = RwLock::new(None);

/// Installs the policy every JWS verification asks. The composition root's,
/// at boot; a second call replaces the first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn install(policy: Arc<dyn SignaturePolicy>) {
    *INSTALLED.write().unwrap_or_else(PoisonError::into_inner) = Some(policy);
}

/// The installed policy, or the one that refuses nothing.
// No span: asked for every signature checked, as Node's is a hot path.
pub fn installed() -> Arc<dyn SignaturePolicy> {
    INSTALLED
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| Arc::new(AcceptAll))
}

/// `LISTS`: a surface's list settings, and the code each refuses with.
struct Lists {
    sign: Option<(&'static str, ErrorCode)>,
    accept: (&'static str, ErrorCode),
}

fn lists_of(surface: Surface) -> Option<Lists> {
    let (sign, accept) = match surface {
        Surface::Jose => (
            Some(("keys.signingAlgorithms", codes::STS_KEYS_0166)),
            ("keys.acceptedSigningAlgorithms", codes::STS_KEYS_0179),
        ),
        Surface::Httpsig => (
            None,
            (
                "oauth2.httpSignatureAcceptedAlgorithms",
                codes::STS_KEYS_0180,
            ),
        ),
        Surface::Cose => (
            Some(("cose.algorithms", codes::STS_KEYS_0186)),
            ("cose.acceptedAlgorithms", codes::STS_KEYS_0181),
        ),
        Surface::Xml => (
            Some(("saml.signatureAlgorithms", codes::STS_KEYS_0187)),
            ("saml.acceptedSignatureAlgorithms", codes::STS_KEYS_0182),
        ),
        Surface::Di => (
            Some(("vc.cryptosuites", codes::STS_KEYS_0188)),
            ("vc.acceptedCryptosuites", codes::STS_KEYS_0184),
        ),
        Surface::X509 => (
            None,
            ("pki.acceptedSignatureAlgorithms", codes::STS_KEYS_0185),
        ),
        Surface::Cms | Surface::Tls | Surface::Dkim => return None,
    };
    Some(Lists { sign, accept })
}

/// `PQC_ONLY_SURFACES`: what `keys.pqcOnly` narrows.
fn pqc_only_narrows(surface: Surface) -> bool {
    matches!(
        surface,
        Surface::Jose | Surface::Cose | Surface::Xml | Surface::Di
    )
}

/// [`SignaturePolicy`] over the settings of the ambient realm.
pub struct RealmSignaturePolicy {
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    grandfathered: Option<GrandfatheredKeys>,
}

impl RealmSignaturePolicy {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<Settings>,
        mode: Arc<Mode>,
    ) -> RealmSignaturePolicy {
        RealmSignaturePolicy {
            settings,
            mode,
            grandfathered: None,
        }
    }

    /// The realm's record of the RSA keys it knew before the floors.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn with_grandfathered(
        mut self,
        record: GrandfatheredKeys,
    ) -> RealmSignaturePolicy {
        self.grandfathered = Some(record);
        self
    }

    /// `parsed()`: a csv setting as a list, which is a string where it came
    /// from the environment.
    fn list(&self, key: &str) -> Vec<String> {
        let value = self.settings.value_of(key);
        let raw: Vec<String> = if value.as_list().is_empty() {
            value.as_str().split(',').map(str::to_string).collect()
        } else {
            value.as_list().to_vec()
        };
        raw.iter()
            .map(|one| one.trim())
            .filter(|one| !one.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// `joseSignList()`: RS256 always in it, which OpenID Connect Discovery
    /// requires; `None` where nothing is configured.
    fn jose_sign_list(&self) -> Option<Vec<String>> {
        let mut list = self.list("keys.signingAlgorithms");
        if list.is_empty() {
            return None;
        }
        if !list.iter().any(|id| id == "RS256") {
            list.push("RS256".to_string());
        }
        Some(list)
    }

    /// `postQuantumOn()`: on unless switched off.
    fn post_quantum_on(&self) -> bool {
        self.settings.value_of("keys.postQuantumSigning").as_bool()
    }

    fn pqc_only(&self) -> bool {
        self.settings.value_of("keys.pqcOnly").as_bool()
    }

    /// `signIds()`: the configured sign list. Under `keys.pqcOnly` a list
    /// naming nothing post-quantum is not a list.
    fn sign_ids(&self, surface: Surface) -> Option<Vec<String>> {
        let (key, _) = lists_of(surface)?.sign?;
        let list = if surface == Surface::Jose {
            self.jose_sign_list()?
        } else {
            self.list(key)
        };
        if list.is_empty() {
            return None;
        }
        if self.pqc_only()
            && pqc_only_narrows(surface)
            && !list.iter().any(|id| {
                Registry::get().by_id(id).is_some_and(Row::is_post_quantum)
            })
        {
            return None;
        }
        Some(list)
    }

    /// `refusesUnapprovedCurve()`: ES256K, in product, where no list names
    /// it.
    fn refuses_unapproved_curve(
        &self,
        surface: Surface,
        id: &str,
        accepted: &[String],
    ) -> bool {
        if id != "ES256K"
            || !accepted.is_empty()
            || !self.mode.omits_unapproved_signing_curves()
        {
            return false;
        }
        !(surface == Surface::Jose
            && self
                .jose_sign_list()
                .is_some_and(|l| l.iter().any(|one| one == "ES256K")))
    }

    /// `refusesWeak()` (#2584): a weak row, in product, where the accept
    /// list does not name it. SHA-1's rows are left to their own settings.
    fn refuses_weak(&self, row: &Row, accepted: &[String]) -> bool {
        row.weak
            && !row.sha1
            && !accepted.contains(&row.id)
            && !self.mode.uses_broken_algorithms()
    }
}

/// `xmlCompositeCause()`: no XML surface of this service makes or reads a
/// composite, so none is ever enabled (#2696).
fn xml_composite_cause(id: &str) -> Cause {
    Cause {
        code: codes::STS_KEYS_0296,
        message: format!(
            "{} is a composite whose XML identifier is provisional, and it \
             is enabled per XML surface (wstrust, saml2, saml11 or wsfed \
             .xmlComposites); this is none of them.",
            id
        ),
    }
}

fn is_composite(row: &Row) -> bool {
    row.pqc.as_deref() == Some("composite")
}

// No spans below: asked for every signature made or checked, as Node's
// answers are a hot path.
impl SignaturePolicy for RealmSignaturePolicy {
    /// `acceptCause(surface, alg)`.
    fn accept_cause(&self, surface: Surface, alg: &str) -> Option<Cause> {
        let row = Registry::get().by_spelling(surface, alg)?;
        if surface == Surface::Xml && is_composite(row) {
            return Some(xml_composite_cause(&row.id));
        }
        if row.is_post_quantum() && !self.post_quantum_on() {
            if surface == Surface::Jose {
                return Some(Cause {
                    code: codes::STS_KEYS_0157,
                    message: format!(
                        "this JWS is signed with \"{}\", a post-quantum \
                         algorithm this realm does not accept \
                         (keys.postQuantumSigning is off).",
                        alg
                    ),
                });
            }
            if surface == Surface::Httpsig {
                return Some(Cause {
                    code: codes::STS_KEYS_0176,
                    message: format!(
                        "The signature algorithm {} is post-quantum, and \
                         this realm does not accept one \
                         (keys.postQuantumSigning is off).",
                        alg
                    ),
                });
            }
        }
        let (setting, code) = lists_of(surface)?.accept;
        let accepted = self.list(setting);
        if !accepted.is_empty() && !accepted.contains(&row.id) {
            return Some(Cause {
                code,
                message: format!(
                    "this signature is in {}, which {} does not list.",
                    row.id, setting
                ),
            });
        }
        if self.refuses_unapproved_curve(surface, &row.id, &accepted) {
            return Some(Cause {
                code,
                message: format!(
                    "this signature is in {}: secp256k1 is not an approved \
                     curve, and in product mode a signature on it is \
                     accepted only where {} lists it.",
                    row.id, setting
                ),
            });
        }
        if self.refuses_weak(row, &accepted) {
            return Some(Cause {
                code: codes::STS_KEYS_0275,
                message: format!(
                    "this signature is in {}, a weak algorithm, and in \
                     product mode a weak algorithm is accepted only where \
                     {} lists it.",
                    row.id, setting
                ),
            });
        }
        None
    }

    /// `signListNames(surface, alg)`.
    fn sign_list_names(&self, surface: Surface, alg: &str) -> bool {
        let Some((setting, _)) = lists_of(surface).and_then(|l| l.sign) else {
            return false;
        };
        let registry = Registry::get();
        let row = registry
            .by_spelling(surface, alg)
            .or_else(|| registry.by_id(alg));
        let id = row.map_or(alg, |row| row.id.as_str());
        self.list(setting).iter().any(|one| one == id)
    }

    /// `mode.usesBrokenAlgorithms()`, for both size floors.
    fn key_policy(&self) -> Option<KeyPolicy> {
        Some(if self.mode.uses_broken_algorithms() {
            KeyPolicy::LENIENT
        } else {
            KeyPolicy::STRICT
        })
    }

    /// `keys.peerRsaMinBits` in the ambient realm.
    fn peer_rsa_floor(&self) -> u32 {
        u32::try_from(self.settings.value_of("keys.peerRsaMinBits").as_int())
            .unwrap_or(PEER_RSA_RFC_BITS)
    }

    /// `peerRsaGrandfathered()`: the record is
    /// `common/xml_rsa_grandfathered.js`'s, and a policy built with no
    /// reader of it honours nothing, which refuses rather than admits.
    fn rsa_grandfathered(&self, key: &PKey<Public>) -> bool {
        let honoured = self
            .settings
            .value_of("keys.peerRsaHonourGrandfathered")
            .as_bool();
        let Some(reader) = self.grandfathered.as_ref().filter(|_| honoured)
        else {
            return false;
        };
        let bits = key.rsa().map_or(0, |rsa| rsa.size() * 8);
        (reader.0)(&crate::xmldsig::rsa_thumbprint(key), bits)
    }

    /// `signCause(surface, alg)`, with no context: an ID Token's RS256 under
    /// `keys.pqcOnly` is not said here.
    fn sign_cause(&self, surface: Surface, alg: &str) -> Option<Cause> {
        self.sign_cause_chosen(surface, alg, None)
    }

    /// `signCause(surface, alg, { chosenBy })`.
    fn sign_cause_chosen(
        &self,
        surface: Surface,
        alg: &str,
        chosen_by: Option<&str>,
    ) -> Option<Cause> {
        if alg == "none" {
            return None;
        }
        let registry = Registry::get();
        let row = registry
            .by_spelling(surface, alg)
            .or_else(|| registry.by_id(alg));
        if let (Surface::Xml, Some(row)) = (surface, row) {
            if is_composite(row) {
                return Some(xml_composite_cause(&row.id));
            }
        }
        let post_quantum = row.is_some_and(Row::is_post_quantum);
        let refuse = |code, why: String| {
            Some(Cause {
                code,
                message: format!(
                    "this realm does not sign with {}: {}",
                    alg, why
                ),
            })
        };
        if surface == Surface::Httpsig {
            return if post_quantum && !self.post_quantum_on() {
                refuse(
                    codes::STS_KEYS_0177,
                    "keys.postQuantumSigning is off.".to_string(),
                )
            } else {
                None
            };
        }
        let sign = lists_of(surface).and_then(|l| l.sign);
        let ids = self.sign_ids(surface);
        if let (Some((setting, code)), Some(ids)) = (sign, &ids) {
            let id = row.map_or(alg, |r| r.id.as_str());
            if !ids.iter().any(|one| one == id) {
                return refuse(code, format!("{} does not list it.", setting));
            }
        }
        // A hybrid COSE signature's identifier is provisional (#2635), so
        // only a list that names it signs with one, or another setting an
        // administrator chose it in (#2686). A list that names other
        // algorithms still refuses it, above.
        if surface == Surface::Cose && row.is_some_and(is_composite) {
            if !self.post_quantum_on() {
                return refuse(
                    codes::STS_KEYS_0282,
                    "keys.postQuantumSigning is off.".to_string(),
                );
            }
            if ids.is_none() && chosen_by.is_none() {
                return refuse(
                    codes::STS_KEYS_0186,
                    "its COSE identifier is provisional, so it is signed \
                     with only where cose.algorithms lists it."
                        .to_string(),
                );
            }
        }
        if surface == Surface::Jose
            && alg == "ES256K"
            && self.jose_sign_list().is_none()
            && self.mode.omits_unapproved_signing_curves()
        {
            return refuse(
                codes::STS_KEYS_0166,
                "secp256k1 is not an approved curve, and in product mode it \
                 is used only where keys.signingAlgorithms lists it."
                    .to_string(),
            );
        }
        let row = row?;
        if !post_quantum && self.pqc_only() && pqc_only_narrows(surface) {
            return refuse(
                codes::STS_KEYS_0191,
                "keys.pqcOnly is on.".to_string(),
            );
        }
        if surface == Surface::Jose {
            if row.family == "okp"
                && !self.settings.value_of("keys.eddsaSigning").as_bool()
            {
                return refuse(
                    codes::STS_KEYS_0165,
                    "keys.eddsaSigning is off, so it publishes no EdDSA key \
                     to verify the signature with."
                        .to_string(),
                );
            }
            if post_quantum && !self.post_quantum_on() {
                return refuse(
                    codes::STS_KEYS_0158,
                    "keys.postQuantumSigning is off, so it publishes no \
                     post-quantum key to verify the signature with."
                        .to_string(),
                );
            }
        }
        None
    }
}
