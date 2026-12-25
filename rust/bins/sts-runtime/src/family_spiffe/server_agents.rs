// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `spire.api.server.agent.v1.Agent`: attestation, agents and join tokens
//! (`spiffe_api.ts`'s `buildAgentHandlers()`). **An attestation is verified
//! or refused**; an attestor that needs something this runtime does not
//! have yet refuses.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sts_cluster::scheduler::{release_unless_committed, ClaimRefused};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::unit;
use sts_spiffe::attest::aws_iid::AwsIid;
use sts_spiffe::attest::azure_imds::AzureImds;
use sts_spiffe::attest::gcp_iit::GcpIit;
use sts_spiffe::attest::http_challenge::HttpChallenge;
use sts_spiffe::attest::join_token::{JoinToken, TokenAsk};
use sts_spiffe::attest::k8s_psat::K8sPsat;
use sts_spiffe::attest::sshpop::Sshpop;
use sts_spiffe::attest::tpm_devid::TpmDevid;
use sts_spiffe::attest::x509pop::X509pop;
use sts_spiffe::attest::{
    challenge_timeout_ms, Attested, Context, NodeAttestation, NodeAttestor,
};
use sts_spiffe::authority::svid::{SvidAsk, X509Svid};
use sts_spiffe::proto::spire::api::server::agent::v1 as wire;
use sts_spiffe::proto::spire::api::types;
use sts_spiffe::registry::{Agent, Attestation, Recorded};
use sts_trust::files::ConfinedFiles;
use tonic::{Code, Request, Streaming};
use wire::attest_agent_request::Step as Asked;
use wire::attest_agent_response::{Result as Admitted, Step as Told};

use super::calls::{Answers, Call, Challenge, Fault, Method, Talk};
use super::evidence::Evidence;
use super::server_api::{Answer, ServerApi};
use super::wire::{
    agent_to_proto, count, id_from_proto, page, svid_to_proto, AgentFilter,
};
use super::{Failed, Spiffe};

const PARAMS: &str = "spire.api.server.agent.v1.AgentX509SVIDParams";

macro_rules! filter_of {
    ($filter:expr) => {
        $filter.map(|f| AgentFilter {
            by_attestation_type: f.by_attestation_type,
            by_selector_match: f.by_selector_match,
            by_banned: f.by_banned,
            by_can_reattest: f.by_can_reattest,
            by_expires_before: f.by_expires_before,
        })
    };
}

fn no_agent(message: String) -> Fault {
    Fault::new(Code::NotFound, codes::STS_SPIFFE_0050, message)
}

fn banned(message: String) -> Fault {
    Fault::new(Code::PermissionDenied, codes::STS_SPIFFE_0052, message)
}

fn banned_here(id: &str) -> Fault {
    banned(format!(
        "The agent {id} is banned on this server. Unban it from \
         /admin/spiffe/agents or with the management API."
    ))
}

/// The first 32 digits of the SHA-256 of an SVID's certificate.
fn svid_hash(svid: &X509Svid) -> String {
    let leaf = svid.chain_der.first().map(Vec::as_slice);
    let digest =
        sts_crypto::jws_alg::Hash::Sha256.digest(leaf.unwrap_or_default());
    sts_pki::der::hex(&digest)[..32].to_string()
}

/// Whether an agent already recorded may attest with this evidence.
fn may_attest(
    held: Option<Agent>,
    id: &str,
    kind: &str,
    again: bool,
) -> Result<(), Fault> {
    match held {
        Some(agent) if agent.banned => Err(banned_here(id)),
        Some(_) if !again => Err(Fault::new(
            Code::PermissionDenied,
            codes::STS_SPIFFE_0083,
            format!(
                "The agent {id} has already attested, and {kind} evidence \
                 is not re-attestable. Delete the agent from \
                 /admin/spiffe/agents to let it attest again."
            ),
        )),
        _ => Ok(()),
    }
}

/// The claim an agent is attested under by evidence that attests it once.
const ATTESTING: &str = "spiffe.agent-attest";
/// How long it stands where nobody gives it back.
const ATTESTING_MS: f64 = 120_000.0;

impl Spiffe {
    /// EVIDENCE THAT ATTESTS AN AGENT ONCE DOES SO AT ONE NODE. Each node
    /// asks its own copy of the register whether the agent is there, so the
    /// agent is claimed first, and the register read as whoever had the
    /// claim before left it. The claim is given back once the agent is
    /// stored or is known not to be; from then on the register answers.
    async fn attest_alone<T>(
        self: &Arc<Self>,
        id: &str,
        work: impl Future<Output = Result<T, Fault>>,
    ) -> Result<T, Fault> {
        let deps = &self.shared.deps;
        let realm = sts_core::realm::current_id();
        let asked = deps.claims.claim(ATTESTING, id, &realm, ATTESTING_MS);
        let claim = match asked.await {
            Ok(claim) => claim,
            Err(ClaimRefused::Held) => {
                return Err(Fault::new(
                    Code::PermissionDenied,
                    codes::STS_SPIFFE_0083,
                    format!(
                        "The agent {id} is being attested by another call, \
                         and this evidence attests it once."
                    ),
                ))
            }
            Err(ClaimRefused::Store(why)) => {
                tracing::error!(
                    "{}spiffe: whether an agent is being attested elsewhere \
                     could not be asked ({why}); the attestation is refused.",
                    tag(codes::STS_SPIFFE_0075)
                );
                return Err(Fault::new(
                    Code::Unavailable,
                    codes::STS_SPIFFE_0075,
                    "This server could not check the evidence just now. \
                     Retry.",
                ));
            }
        };
        if deps.persistence.sync_now().await.is_none() {
            tracing::debug!("spiffe: no other node to have heard from.");
        }
        if unit::inside() {
            release_unless_committed(&deps.claims, &claim);
            let claims = deps.claims.clone();
            unit::after_commit(move || {
                drop(unit::background(
                    "an attested agent's claim",
                    async move {
                        claims.release(&claim.handle).await;
                    },
                ));
            });
            return work.await;
        }
        let done = work.await;
        // Where the store did not take it the claim runs out by itself.
        match deps.persistence.settle_writes().await {
            Ok(()) => deps.claims.release(&claim.handle).await,
            Err(e) => tracing::debug!("spiffe: an agent's claim stays: {e}"),
        }
        done
    }

    fn agents_kept(
        &self,
        filter: Option<AgentFilter>,
    ) -> Result<Vec<Agent>, String> {
        let mut rows = self.registry().all_agents()?;
        filter.unwrap_or_default().keep(&mut rows);
        Ok(rows)
    }

    /// `nodeAttestation()`: every attestor of the build, made once: one may
    /// keep what it fetched for as long as the answer said.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn node_attestation(
        &self,
    ) -> Result<&NodeAttestation<'static>, String> {
        if let Some(made) = self.attestors.get() {
            return Ok(made);
        }
        let made = self.make_attestors()?;
        Ok(self.attestors.get_or_init(|| made))
    }

    /// What proves a node or a workload, as this runtime has it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn evidence(&self) -> Result<Arc<Evidence>, String> {
        Ok(Arc::new(Evidence {
            trust: self.shared.deps.trust.clone(),
            settings: self.settings.clone(),
            files: ConfinedFiles::new(self.settings.clone(), self.mode.clone()),
            authority: self.authority()?.clone(),
        }))
    }

    fn make_attestors(&self) -> Result<NodeAttestation<'static>, String> {
        let service = self.service.clone();
        let evidence = self.evidence()?;
        let all: Vec<Box<dyn NodeAttestor>> = vec![
            Box::new(JoinToken {
                tokens: Arc::new(self.stores.clone()),
                claims: self.claims.clone(),
                clock: service.clone(),
            }),
            Box::new(X509pop {
                settings: service.clone(),
                random: service.clone(),
                trust: evidence.clone(),
            }),
            Box::new(Sshpop {
                settings: service.clone(),
                random: service.clone(),
                clock: service.clone(),
                trust: evidence.clone(),
            }),
            Box::new(HttpChallenge {
                settings: service.clone(),
                random: service.clone(),
                outbound: evidence.clone(),
            }),
            Box::new(K8sPsat {
                settings: service.clone(),
                deployment: evidence.clone(),
                outbound: evidence.clone(),
            }),
            Box::new(TpmDevid {
                random: service.clone(),
                trust: evidence.clone(),
            }),
            Box::new(AwsIid::new(
                service.clone(),
                service.clone(),
                evidence.clone(),
                None,
            )),
            Box::new(GcpIit::new(
                service.clone(),
                service.clone(),
                evidence.clone(),
                evidence.clone(),
                None,
            )),
            Box::new(AzureImds::new(
                service.clone(),
                service,
                evidence.clone(),
                evidence,
                None,
            )),
        ];
        let mut table = NodeAttestation::default();
        for one in all {
            table.register(one)?;
        }
        Ok(table)
    }

    /// An agent's SVID over the key of its request.
    async fn sign_agent(
        self: &Arc<Self>,
        id: &str,
        csr: Vec<u8>,
    ) -> Result<X509Svid, Fault> {
        let ask = SvidAsk {
            ttl: self.number("spiffe.agentSvidTtl"),
            ..SvidAsk::default()
        };
        let id = id.to_string();
        let signed = self
            .on_crypto(move |authority, realm| async move {
                authority.sign_csr(&realm, &csr, &id, &ask).await
            })
            .await?;
        Ok(signed)
    }

    /// What follows a verified attestation: the agent's SVID is signed and
    /// the agent recorded.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn admit(
        self: &Arc<Self>,
        kind: &str,
        csr: Vec<u8>,
        verified: &Attested,
    ) -> Result<X509Svid, Fault> {
        let (id, again) = (verified.agent_id.clone(), verified.can_reattest);
        let kind = kind.to_string();
        let look = {
            let (id, kind) = (id.clone(), kind.clone());
            move |me: &Spiffe| {
                may_attest(me.registry().agent(&id)?, &id, &kind, again)
            }
        };
        self.book(look.clone()).await?;
        let svid = self.sign_agent(&id, csr).await?;
        let record = Attestation {
            attestation_type: kind,
            selectors: verified.selectors.clone(),
            can_reattest: again,
            svid_hash: svid_hash(&svid),
            expires_at: svid.expires_at,
        };
        let of = id.clone();
        let recorded = self.change(move |me| {
            let _one = me.directory.alone();
            // Looked at again: another attestation of the same agent may
            // have been recorded while this one was being signed.
            look(me)?;
            match me.registry().record_attestation(&id, &record)? {
                Recorded::Banned(_) => {
                    Err(banned(format!("The agent {id} is banned.")))
                }
                Recorded::Agent { .. } => Ok(()),
            }
        });
        match again {
            true => recorded.await?,
            false => self.attest_alone(&of, recorded).await?,
        }
        Ok(svid)
    }
}

/// The address a caller connected from, without its port.
fn address_of(peer: &str) -> &str {
    match peer.rsplit_once(':') {
        Some((ip, port))
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            ip
        }
        _ => peer,
    }
}

/// `Agent.AttestAgent`, for one message of its stream.
async fn attest(
    method: Method,
    call: Call,
    message: wire::AttestAgentRequest,
    talk: Talk<wire::AttestAgentRequest, wire::AttestAgentResponse>,
) -> Result<Option<wire::AttestAgentResponse>, Fault> {
    let me = call.spiffe.clone();
    me.ready().await?;
    let params = match message.step {
        Some(Asked::ChallengeResponse(_)) => {
            return Err(Fault::field(
                "spire.api.server.agent.v1.AttestAgentRequest",
                "challenge_response",
                "unexpected",
                None,
                "",
            ))
        }
        Some(Asked::Params(params)) => params,
        None => Default::default(),
    };
    let data = params.data.unwrap_or_default();
    let kind = data.r#type.trim().to_string();
    if kind.is_empty() {
        let of = "spire.api.types.AttestationData";
        return Err(Fault::field(of, "type", "empty", None, ""));
    }
    let table = me.node_attestation()?;
    if table.attestor_for(&*me.service, &kind).is_none() {
        let mut accepted = table.enabled(&*me.service).join(", ");
        if accepted.is_empty() {
            accepted = "no node attestor".into();
        }
        return Err(Fault::new(
            Code::FailedPrecondition,
            codes::STS_SPIFFE_0078,
            format!(
                "could not find node attestor type \"{kind}\": this realm \
                 accepts {accepted} (spiffe.nodeAttestors). An attestation \
                 type this server cannot verify is refused rather than \
                 taken on trust."
            ),
        ));
    }
    let csr = params.params.unwrap_or_default().csr;
    if csr.is_empty() {
        let method = Some("AttestAgent");
        return Err(Fault::field(PARAMS, "csr", "empty", method, ""));
    }
    let limit = challenge_timeout_ms(&*me.service).max(0).unsigned_abs();
    let conversation = Challenge {
        talk,
        kind: kind.clone(),
        limit: Duration::from_millis(limit),
        wrap: |bytes| wire::AttestAgentResponse {
            step: Some(Told::Challenge(bytes)),
        },
        read: |message: wire::AttestAgentRequest| match message.step {
            Some(Asked::ChallengeResponse(bytes)) => Some(bytes),
            _ => None,
        },
    };
    let (trust_domain, _) = me.domain()?;
    let client_ip = address_of(&call.caller.peer).to_string();
    let (of, held) = (kind.clone(), me.clone());
    let verified = me
        .poll_on_crypto(async move {
            let attestor = held
                .node_attestation()?
                .attestor_for(&*held.service, &of)
                .ok_or_else(|| {
                    Fault::from(format!("the {of} attestor is gone"))
                })?;
            let context = Context {
                payload: &data.payload,
                trust_domain: &trust_domain,
                client_ip: &client_ip,
                conversation: &conversation,
            };
            attestor.attest(&context).await.map_err(Fault::from)
        })
        .await
        .map_err(Failed::Pool)??;
    let admit = Box::pin(me.admit(&kind, csr, &verified));
    let svid = match method.as_unit(admit).await {
        Ok(svid) => svid,
        Err(fault) => {
            // In no unit the agent is held, and stored a little later: it
            // was attested by this evidence.
            let is_undone = me.shared.deps.units.on()
                || fault.code != Some(codes::STS_SPIFFE_0159);
            if let Some(evidence) = verified.evidence.filter(|_| is_undone) {
                evidence.release().await;
            }
            return Err(fault);
        }
    };
    if let Some(evidence) = &verified.evidence {
        // Not given back where it cannot be marked spent: the agent it
        // attested exists.
        evidence.commit().await?;
    }
    me.record_identity(&verified.agent_id, &verified.method, &verified.note);
    Ok(Some(wire::AttestAgentResponse {
        step: Some(Told::Result(Admitted {
            svid: Some(svid_to_proto(svid, String::new())),
            reattestable: verified.can_reattest,
        })),
    }))
}

async fn renew(
    call: Call,
    ask: wire::RenewAgentRequest,
) -> Result<wire::RenewAgentResponse, Fault> {
    let (me, who) = (call.spiffe, call.caller);
    me.ready().await?;
    let csr = ask.params.unwrap_or_default().csr;
    if csr.is_empty() {
        let method = Some("RenewAgent");
        return Err(Fault::field(PARAMS, "csr", "empty", method, ""));
    }
    if !who.authenticated || !who.entities.agent {
        return Err(Fault::new(
            Code::Unimplemented,
            codes::STS_SPIFFE_0058,
            format!(
                "RenewAgent renews the agent on the CONNECTION, and this \
                 connection has no agent on it: {}. With nothing to \
                 identify a caller by, answering would mean renewing \
                 whichever agent the caller named — a way for anybody to \
                 obtain any agent's identity. Present the agent's \
                 X509-SVID, or call AttestAgent again, which is not \
                 refused, re-issues, and records the attestation.",
                who.describe()
            ),
        ));
    }
    let id = who.spiffe_id.clone();
    let of = id.clone();
    let agent = me.book(move |me| Ok(me.registry().agent(&of)?)).await?;
    let agent = agent.ok_or_else(|| {
        no_agent(format!(
            "The agent {id} is no longer recorded on this server — it was \
             deleted between this connection being made and this call. Call \
             AttestAgent to come back."
        ))
    })?;
    if agent.banned {
        return Err(banned_here(&id));
    }
    let svid = me.sign_agent(&id, csr).await?;
    let record = Attestation {
        attestation_type: agent.attestation_type,
        selectors: agent.selectors,
        can_reattest: agent.can_reattest,
        svid_hash: svid_hash(&svid),
        expires_at: svid.expires_at,
    };
    let of = id.clone();
    me.change(move |me| {
        let _one = me.directory.alone();
        match me.registry().record_attestation(&of, &record)? {
            // Banned while this was being signed.
            Recorded::Banned(_) => Err(banned_here(&of)),
            Recorded::Agent { .. } => Ok(()),
        }
    })
    .await?;
    me.audit.audit(&json!({
        "action": "spiffe.agent.attest", "actor": id,
        "protocol": "SPIRE Server API", "channel": "grpc", "target": id,
        "summary": "An agent renewed its own SVID",
        "detail": {
            "serial": svid.serial_hex, "expiresAt": svid.expires_at,
        },
    }));
    Ok(wire::RenewAgentResponse {
        svid: Some(svid_to_proto(svid, String::new())),
    })
}

#[tonic::async_trait]
impl wire::agent_server::Agent for ServerApi {
    type AttestAgentStream = Answers<wire::AttestAgentResponse>;

    async fn count_agents(
        &self,
        request: Request<wire::CountAgentsRequest>,
    ) -> Answer<wire::CountAgentsResponse> {
        self.ask("Agent.CountAgents", request, |me, _, ask| {
            let rows = me.agents_kept(filter_of!(ask.filter))?;
            Ok(wire::CountAgentsResponse {
                count: count(rows.len()),
            })
        })
        .await
    }

    async fn list_agents(
        &self,
        request: Request<wire::ListAgentsRequest>,
    ) -> Answer<wire::ListAgentsResponse> {
        self.ask("Agent.ListAgents", request, |me, _, ask| {
            let rows = me.agents_kept(filter_of!(ask.filter))?;
            let cap = me.number("spiffe.maxPageSize");
            let (rows, next_page_token) =
                page(rows, ask.page_size, &ask.page_token, cap);
            let mask = ask.output_mask.as_ref();
            Ok(wire::ListAgentsResponse {
                agents: rows
                    .iter()
                    .map(|agent| agent_to_proto(agent, mask))
                    .collect(),
                next_page_token,
            })
        })
        .await
    }

    async fn get_agent(
        &self,
        request: Request<wire::GetAgentRequest>,
    ) -> Answer<types::Agent> {
        self.ask("Agent.GetAgent", request, |me, _, ask| {
            let id = id_from_proto(ask.id.as_ref());
            let agent = me.registry().agent(&id)?.ok_or_else(|| {
                let id = if id.is_empty() { "(no id given)" } else { &id };
                no_agent(format!("No agent has attested here as {id}."))
            })?;
            Ok(agent_to_proto(&agent, ask.output_mask.as_ref()))
        })
        .await
    }

    async fn delete_agent(
        &self,
        request: Request<wire::DeleteAgentRequest>,
    ) -> Answer<()> {
        self.tell("Agent.DeleteAgent", request, |me, _, ask| {
            let id = id_from_proto(ask.id.as_ref());
            let _one = me.directory.alone();
            me.registry()
                .delete_agent(&id, "")
                .map_err(|refused| no_agent(refused.errors.join(" ")))
        })
        .await
    }

    async fn ban_agent(
        &self,
        request: Request<wire::BanAgentRequest>,
    ) -> Answer<()> {
        self.tell("Agent.BanAgent", request, |me, _, ask| {
            let id = id_from_proto(ask.id.as_ref());
            let _one = me.directory.alone();
            me.registry()
                .set_agent_banned(&id, true, "")
                .map_err(|refused| no_agent(refused.errors.join(" ")))?;
            Ok(())
        })
        .await
    }

    async fn attest_agent(
        &self,
        request: Request<Streaming<wire::AttestAgentRequest>>,
    ) -> Answer<Self::AttestAgentStream> {
        let method = self.method("Agent.AttestAgent");
        let of = method.clone();
        method
            .bidi(request, move |call, message, talk| {
                attest(of.clone(), call, message, talk)
            })
            .await
    }

    async fn renew_agent(
        &self,
        request: Request<wire::RenewAgentRequest>,
    ) -> Answer<wire::RenewAgentResponse> {
        self.method("Agent.RenewAgent").unary(request, renew).await
    }

    async fn create_join_token(
        &self,
        request: Request<wire::CreateJoinTokenRequest>,
    ) -> Answer<types::JoinToken> {
        self.tell("Agent.CreateJoinToken", request, |me, _, ask| {
            let (domain, _) = me.domain()?;
            let _one = me.directory.alone();
            let asked = TokenAsk {
                ttl: ask.ttl.into(),
                token: ask.token.trim().to_string(),
                agent_id: id_from_proto(ask.agent_id.as_ref()),
                actor: String::new(),
                channel: "grpc",
            };
            let made = me.join_tokens().issue(&domain, &asked)?;
            Ok(types::JoinToken {
                value: made.token,
                expires_at: made.expires_at,
            })
        })
        .await
    }

    async fn post_status(
        &self,
        request: Request<wire::PostStatusRequest>,
    ) -> Answer<wire::PostStatusResponse> {
        self.ask("Agent.PostStatus", request, |_, _, ask| {
            tracing::debug!(
                "spiffe: an agent posted its status. version={}, bundle \
                 serial={}.",
                ask.agent_version,
                ask.current_bundle_serial
            );
            Ok(wire::PostStatusResponse {})
        })
        .await
    }
}
