// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT EVIDENCE IS JUDGED BY: certificate trust and the one outbound door
//! as `sts-spiffe` asks for them. Everything is asked in the ambient realm,
//! which is the realm of the socket the caller reached.
//!
//! Nothing here decides: a truststore that cannot be read, a door that
//! refuses and a table that is not in this runtime all come back as "not
//! trusted" or as the reason there is no answer.

use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use hyper::Method;
use serde_json::Value as Json;
use sts_core::errors::codes;
use sts_core::realm_store::partition_id;
use sts_core::settings::Settings;
use sts_pki::listener::split_pem_certificates;
use sts_pki::x509::keys::{der_to_pem, pem_to_der};
use sts_spiffe::authority::bundle::FederationTrust;
use sts_spiffe::authority::SpiffeAuthority;
use sts_spiffe::ports::{
    Deployment, LocalApi, LocalRefusal, Outbound, OutboundAnswer, OutboundAsk,
    PathAsk, SshAuthorities, Trust,
};
use sts_trust::checks::Ask;
use sts_trust::files::ConfinedFiles;
use sts_trust::material::Cert;
use sts_trust::outbound::hosts::{Exemption, Resolver};
use sts_trust::outbound::policy::{Family, FEDERATION};
use sts_trust::ports::{NamedFiles, SpiffeBundle, SpiffeBundles};
use url::Url;

use super::ports::ambient;
use crate::outbound::{self, SystemResolver, Unanswered};

const ATTESTATION: &str = "spiffe-attestation";
const SVID: &str = "spiffe-svid";

/// `fetchHttpChallenge()`'s own bounds.
const CHALLENGE_WAIT: Duration = Duration::from_secs(10);
const CHALLENGE_CAP: usize = 64;

/// A request to a node's kubelet: the federation family's, with a switch of
/// its own for verification (SPIRE's `skip_kubelet_verification`).
static KUBELET: Family = Family {
    what: "the k8s workload attestor's kubelet request",
    sends: "federation.outbound",
    allow_http: "federation.outboundAllowHttp",
    skip_verification: "spiffe.k8sSkipKubeletVerification",
    use_case: "outbound-federation",
    loopback_http: false,
    http_refused: codes::STS_FED_0112,
    skip_ignored: codes::STS_SPIFFE_0116,
};

fn certs(ders: &[Vec<u8>]) -> Vec<Cert> {
    ders.iter().cloned().map(Cert::Der).collect()
}

/// `truststores.trustsSpiffeDomain()`. An assignment that cannot be read
/// may be one that leaves the domain out, so it trusts nobody.
#[tracing::instrument(level = "debug", skip(trust))]
pub(super) fn trusts_domain(
    trust: &crate::trust::Trust,
    use_case: &str,
    trust_domain: &str,
    realm: &str,
) -> bool {
    let realm = Some(partition_id(realm));
    trust
        .truststores
        .trusts_spiffe_domain(use_case, trust_domain, realm)
        .unwrap_or_else(|e| {
            tracing::warn!(
                "spiffe: what {use_case} is assigned cannot be read, so \
                 {trust_domain} is not trusted: {}",
                e.why
            );
            false
        })
}

/// What the realm says of a foreign trust domain.
pub struct Foreign(pub Arc<crate::trust::Trust>);

impl FederationTrust for Foreign {
    fn trusts(&self, realm: &str, trust_domain: &str) -> bool {
        trusts_domain(&self.0, "spiffe-jwt-svid", trust_domain, realm)
    }

    fn authority_problem(&self, realm: &str, x5c: &Json) -> Option<String> {
        let held = self.0.door.fields(
            SVID,
            &Cert::from(x5c.as_str().unwrap_or_default()),
            &Ask {
                realm: Some(partition_id(realm).to_string()),
                variant: "federated-authority".into(),
                field_role: Some("anchor".into()),
                ..Ask::default()
            },
        );
        (!held.ok).then_some(held.why)
    }
}

/// `truststores.ts`'s `spiffeBundle()` and `spiffeDomains()`: the bundles a
/// `spiffe:` truststore is a view of. Weak, since the authority itself asks
/// certificate trust.
pub struct Bundles(pub Weak<SpiffeAuthority>);

impl Bundles {
    fn read<T: Default>(
        &self,
        read: impl FnOnce(&SpiffeAuthority) -> Result<T, String>,
    ) -> T {
        let Some(authority) = self.0.upgrade() else {
            return T::default();
        };
        read(&authority).unwrap_or_else(|why| {
            tracing::warn!("spiffe: a bundle cannot be read: {why}");
            T::default()
        })
    }
}

/// `sts-spiffe`'s name for a realm: '' for the default one.
fn named(realm: &str) -> &str {
    if realm == sts_core::realm::DEFAULT_ID {
        ""
    } else {
        realm
    }
}

impl SpiffeBundles for Bundles {
    fn trust_domain(&self, realm: &str) -> String {
        self.read(|authority| authority.trust_domain(named(realm)))
    }

    fn bundle(&self, realm: &str, trust_domain: &str) -> SpiffeBundle {
        let realm = named(realm);
        self.read(|authority| {
            if authority.trust_domain(realm)? == trust_domain {
                let state = authority.state(realm)?;
                let rows = |member: &str| {
                    state[member].as_array().cloned().unwrap_or_default()
                };
                return Ok(SpiffeBundle {
                    own: true,
                    pems: rows("x509Authorities")
                        .iter()
                        .filter_map(|one| one["certificatePem"].as_str())
                        .filter(|pem| !pem.is_empty())
                        .map(str::to_string)
                        .collect(),
                    jwt_keys: rows("jwtAuthorities"),
                });
            }
            let Some(held) = authority.federated_bundle(realm, trust_domain)?
            else {
                return Ok(SpiffeBundle::default());
            };
            let keys = held.document["keys"].as_array();
            Ok(SpiffeBundle {
                own: false,
                pems: held
                    .certificates()
                    .map(|der| der_to_pem(&der, "CERTIFICATE"))
                    .collect(),
                jwt_keys: keys
                    .into_iter()
                    .flatten()
                    .filter(|key| key["use"] == "jwt-svid")
                    .cloned()
                    .collect(),
            })
        })
    }

    fn federated(&self, realm: &str) -> Vec<String> {
        self.read(|authority| {
            let held = authority.federated_bundles(named(realm))?;
            Ok(held.into_iter().map(|one| one.trust_domain).collect())
        })
    }
}

/// What a node attestor may trust, fetch and read.
pub struct Evidence {
    pub trust: Arc<crate::trust::Trust>,
    pub settings: Arc<Settings>,
    pub files: ConfinedFiles,
    pub authority: Arc<SpiffeAuthority>,
}

#[async_trait]
impl Trust for Evidence {
    fn configured_pems(&self, use_case: &str) -> Vec<String> {
        self.trust
            .truststores
            .configured_pems(use_case, None)
            .unwrap_or_else(|e| {
                tracing::warn!("spiffe: nothing for {use_case}: {}", e.why);
                Vec::new()
            })
    }

    fn anchors_available(&self, configured: usize) -> bool {
        configured > 0
            || self
                .trust
                .door
                .anchors_available(ATTESTATION, &[], &Ask::default())
                .unwrap_or_else(|e| {
                    tracing::warn!("spiffe: no anchor is read: {}", e.why);
                    false
                })
    }

    async fn path(
        &self,
        leaf: &[u8],
        intermediates: &[Vec<u8>],
        anchors: &[Vec<u8>],
        ask: PathAsk,
    ) -> Result<Vec<Vec<u8>>, String> {
        let critical = ask.allow_critical.iter();
        let ask = Ask {
            variant: ask.variant.to_string(),
            allow_critical: critical.map(ToString::to_string).collect(),
            ..Ask::default()
        };
        let answer = self
            .trust
            .door
            .path(
                ATTESTATION,
                &Cert::from(leaf),
                &certs(intermediates),
                &certs(anchors),
                &ask,
            )
            .await
            .map_err(|e| e.why)?;
        if answer.ok {
            Ok(answer.chain)
        } else {
            Err(answer.reason)
        }
    }

    fn ssh_authorities(&self) -> SshAuthorities {
        match self
            .trust
            .truststores
            .ssh_authorities("spiffe-sshpop", None)
        {
            Ok(held) => SshAuthorities {
                assigned: held.assigned,
                keys: held.keys,
            },
            Err(e) => {
                tracing::warn!("spiffe: no SSH authority is read: {}", e.why);
                SshAuthorities::default()
            }
        }
    }

    fn bundle_anchors(&self) -> Result<Vec<Vec<u8>>, String> {
        let anchors = self.authority.trust_anchors(&ambient())?;
        let ders = anchors.iter().map(|one| {
            pem_to_der(&one.certificate_pem).map_err(|e| e.to_string())
        });
        ders.collect()
    }

    /// `pki_cloud_anchors.json`'s AWS half is not in this runtime, and
    /// neither is an AWS client.
    fn aws_iid_certificate(
        &self,
        _region: &str,
        _rsa2048: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        Err("this runtime holds no AWS certificate yet".into())
    }

    fn azure_imds_roots(&self) -> Vec<Vec<u8>> {
        sts_trust::shipped::azure_roots()
    }
}

impl Evidence {
    /// `exchange()`'s verdict: a redirect is not followed, and only a
    /// success is an answer.
    fn success(
        answered: Result<outbound::Answer, Unanswered>,
    ) -> Result<outbound::Answer, String> {
        let answer = answered.map_err(|e| {
            if let Some(code) = e.code {
                let code = sts_core::log::tag(code);
                tracing::warn!("{code}spiffe: no answer: {}", e.why);
            }
            e.why
        })?;
        match answer.status {
            200..300 => Ok(answer),
            300..400 => Err(format!(
                "it answered {} redirecting to \"{}\", and a redirect is not \
                 followed",
                answer.status,
                match answer.header("location") {
                    "" => "(no Location)",
                    to => to,
                }
            )),
            status => Err(format!("it answered {status}")),
        }
    }
}

#[async_trait]
impl LocalApi for Evidence {
    async fn get(
        &self,
        socket: &str,
        path: &str,
    ) -> Result<Vec<u8>, LocalRefusal> {
        let answered = self.trust.outbound.get_local(socket, path).await;
        let status = answered.as_ref().map_or(0, |answer| answer.status);
        let answer = Self::success(answered).map_err(|why| LocalRefusal {
            refused: (400..500).contains(&status),
            why,
        })?;
        Ok(answer.body)
    }
}

#[async_trait]
impl Outbound for Evidence {
    async fn request(
        &self,
        url: &str,
        ask: OutboundAsk,
    ) -> Result<OutboundAnswer, String> {
        let method = match ask.method {
            "" => Method::GET,
            name => Method::from_bytes(name.as_bytes())
                .map_err(|e| e.to_string())?,
        };
        let mut headers = ask.headers;
        if !headers.iter().any(|(name, _)| *name == "Accept") {
            headers.push(("Accept", "application/json".into()));
        }
        let wait = self
            .settings
            .value_of("federation.outboundTimeoutMs")
            .as_int();
        let cap = self
            .settings
            .value_of("federation.maxResponseBytes")
            .as_int();
        let door = &self.trust.outbound;
        let kubelet =
            ask.kubelet && !door.policy().skips_verification(&FEDERATION);
        let asked = outbound::Ask {
            // A document, a challenge or a token review: nothing changes there.
            effect: outbound::Effect::Asks,
            family: if kubelet { &KUBELET } else { &FEDERATION },
            url,
            method,
            headers,
            body: ask.body.unwrap_or_default().into_bytes(),
            agent: "federation",
            timeout: Duration::from_millis(wait.max(1).unsigned_abs()),
            cap: usize::try_from(cap).unwrap_or(0),
            ca: Vec::new(),
            identity: ask.identity.map(|(certificate_pem, key_pem)| {
                outbound::Identity {
                    certificate_pem,
                    key_pem,
                }
            }),
            exemption: Exemption::default(),
            // Of the two that may be plain http, one is signed and the
            // other does not leave this host.
            signed_artifact: ask.signed_artifact || ask.loopback_http,
        };
        let own = split_pem_certificates(&ask.ca);
        let answered = if ask.chain_only {
            door.send_to_any_name(asked, own).await
        } else if ask.ca.is_empty() {
            door.send(asked).await
        } else {
            door.send_trusting_only(asked, own).await
        };
        let answer = Self::success(answered)?;
        Ok(OutboundAnswer {
            expires: answer.header("expires").to_string(),
            body: answer.body,
        })
    }

    async fn http_challenge(
        &self,
        host: &str,
        port: u16,
        path: &str,
    ) -> Result<Vec<u8>, String> {
        let url = format!("http://{host}:{port}{path}");
        // THE HOST A PATTERN ALLOWED IS THE HOST THAT IS DIALLED. Node hands
        // the name to the socket as it is; here it goes through a URL, whose
        // grammar can find another host in it (`one#.example`).
        let same = Url::parse(&url).is_ok_and(|read| {
            read.host_str() == Some(host.to_ascii_lowercase().as_str())
                && read.port_or_known_default() == Some(port)
                && read.path() == path
        });
        if !same {
            return Err(format!("\"{host}\" is not a host name"));
        }
        let asked = outbound::Ask {
            // A document, a challenge or a token review: nothing changes there.
            effect: outbound::Effect::Asks,
            family: &FEDERATION,
            url: &url,
            method: Method::GET,
            headers: vec![("Accept", "*/*".into())],
            body: Vec::new(),
            agent: "federation",
            timeout: CHALLENGE_WAIT,
            cap: CHALLENGE_CAP,
            ca: Vec::new(),
            identity: None,
            exemption: Exemption::default(),
            // Plain http is the method's own, and nothing is believed of
            // the answer but that it is the nonce that was sent.
            signed_artifact: true,
        };
        let answered = self.trust.outbound.send(asked).await;
        Self::success(answered).map(|answer| answer.body)
    }

    async fn lookup(&self, host: &str) -> Result<Vec<String>, String> {
        let found = SystemResolver.lookup(host).await?;
        Ok(found.iter().map(ToString::to_string).collect())
    }
}

impl Deployment for Evidence {
    fn env(&self, name: &str) -> String {
        std::env::var(name).unwrap_or_default()
    }

    fn read_named_file(&self, path: &str) -> Result<String, String> {
        self.files.read(path).map_err(|e| e.message())
    }

    fn assigned_ca(&self, use_case: &str) -> Option<String> {
        let chosen = match self.trust.truststores.names_for(use_case, None) {
            Ok(chosen) => chosen,
            Err(e) => {
                tracing::warn!("spiffe: {use_case} is not read: {}", e.why);
                return None;
            }
        };
        if !chosen.assigned {
            return None;
        }
        match self.trust.outbound.policy().anchors(use_case, &[]) {
            Ok(anchors) => Some(anchors.pems.join("\n")),
            Err(refused) => {
                tracing::warn!(
                    "{}spiffe: {use_case} cannot be used: {}",
                    sts_core::log::tag(refused.code),
                    refused.why
                );
                None
            }
        }
    }
}
