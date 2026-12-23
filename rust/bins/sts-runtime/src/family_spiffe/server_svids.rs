// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `spire.api.server.svid.v1.SVID` and `spire.api.server.debug.v1.Debug`
//! (`spiffe_api.ts`'s `buildSvidHandlers()` and `buildDebugHandlers()`).

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_spiffe::authority::svid::{
    spiffe_id_from_csr, JwtSvid, SvidAsk, X509Svid,
};
use sts_spiffe::id::SpiffeId;
use sts_spiffe::proto::spire::api::server::debug::v1 as debug;
use sts_spiffe::proto::spire::api::server::svid::v1 as wire;
use sts_spiffe::proto::spire::api::types;
use sts_spiffe::registry::Registration;
use tonic::{Code, Request};

use super::caller::Caller;
use super::calls::{Call, Fault};
use super::ports::ambient;
use super::server_api::{Answer, ServerApi};
use super::server_entries::no_entry;
use super::wire::{
    count, id_from_proto, id_to_proto, ok_status, seconds_of, small,
    svid_to_proto,
};
use super::workload_api::no_wit;
use super::{Failed, Spiffe};

/// `notBeneath()`.
fn not_beneath(who: &Caller, entry: &Registration) -> String {
    let caller = if who.spiffe_id.is_empty() {
        "this caller"
    } else {
        &who.spiffe_id
    };
    format!(
        "Registration entry {} ({}) is not beneath {caller}, so this agent \
         may not be issued its identity. GetAuthorizedEntries lists the \
         entries it may.",
        entry.id, entry.spiffe_id
    )
}

/// What an entry id names, for the agent that asks.
enum Named {
    Nothing,
    /// An entry that is not beneath the agent.
    Foreign(Registration),
    Here(Registration),
}

impl Spiffe {
    /// `recordSvid()`: an SVID in the register of what was issued. `until`
    /// is in seconds, as an SVID states it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn record_svid(&self, kind: &str, mut row: Json, until: i64) {
        row["expiresAt"] = json!(until.saturating_mul(1000));
        let kind = format!("SVID ({kind})");
        let key = self.shared.deps.artifacts.record(&kind, row);
        tracing::debug!("spiffe: {kind} recorded as {key}.");
    }

    /// `auditSvid()`.
    fn audit_svid(&self, summary: String, subject: &str) {
        self.audit.audit(&json!({
            "action": "spiffe.svid.issue", "actor": "",
            "protocol": "SPIRE Server API", "channel": "grpc",
            "target": subject, "summary": summary, "detail": {},
        }));
    }

    async fn named(
        self: &Arc<Self>,
        who: &Arc<Caller>,
        id: &str,
    ) -> Result<Named, Fault> {
        let (who, id) = (who.clone(), id.to_string());
        self.book(move |me| {
            let Some(entry) = me.registry().entry(&id)? else {
                return Ok(Named::Nothing);
            };
            let beneath = me.entries_of(&who)?;
            Ok(if beneath.iter().any(|one| one.id == entry.id) {
                Named::Here(entry)
            } else {
                Named::Foreign(entry)
            })
        })
        .await
    }

    async fn mint(
        self: &Arc<Self>,
        id: &str,
        audiences: Vec<String>,
        ask: SvidAsk,
    ) -> Result<JwtSvid, Fault> {
        let id = id.to_string();
        let minted = self
            .on_crypto(move |authority, realm| async move {
                authority.mint_jwt(&realm, &id, &audiences, &ask).await
            })
            .await?;
        Ok(minted)
    }

    async fn sign(
        self: &Arc<Self>,
        id: &str,
        csr: Vec<u8>,
        ask: SvidAsk,
    ) -> Result<X509Svid, Failed> {
        let id = id.to_string();
        self.on_crypto(move |authority, realm| async move {
            authority.sign_csr(&realm, &csr, &id, &ask).await
        })
        .await
    }

    /// One item of `BatchNewX509SVID`.
    async fn new_x509(
        self: &Arc<Self>,
        who: &Arc<Caller>,
        params: wire::NewX509svidParams,
    ) -> Result<(Option<types::Status>, Option<types::X509svid>), Fault> {
        let id = params.entry_id;
        let refuse = |code, status, why, id: &str| {
            Ok((self.refused_item(code, status, why, id), None))
        };
        let entry = match self.named(who, &id).await? {
            Named::Nothing => {
                let why = format!("No registration entry has the id {id}.");
                let code = codes::STS_SPIFFE_0046;
                return refuse(code, Code::NotFound, why, &id);
            }
            Named::Foreign(entry) => {
                let why = not_beneath(who, &entry);
                let code = codes::STS_SPIFFE_0077;
                return refuse(code, Code::PermissionDenied, why, &entry.id);
            }
            Named::Here(entry) => entry,
        };
        if params.csr.is_empty() {
            let why = format!(
                "Entry {} was given no certificate signing request.",
                entry.id
            );
            let code = codes::STS_SPIFFE_0053;
            return refuse(code, Code::InvalidArgument, why, &entry.id);
        }
        let ask = SvidAsk {
            ttl: entry.x509_svid_ttl,
            dns_names: entry.dns_names.clone(),
            hint: entry.hint.clone(),
            ..SvidAsk::default()
        };
        match self.sign(&entry.spiffe_id, params.csr, ask).await {
            Ok(svid) => {
                self.note_issued(&entry.id).await?;
                let row = json!({ "subject": entry.spiffe_id,
                    "entryId": entry.id, "audience": "",
                    "serial": svid.serial_hex, "hint": entry.hint });
                self.record_svid("X.509", row, svid.expires_at);
                Ok((ok_status(), Some(svid_to_proto(svid, entry.hint))))
            }
            // A thread was not to be had: no fault of this item.
            Err(busy @ Failed::Pool(_)) => Err(busy.into()),
            Err(Failed::Work(why)) => refuse(
                codes::STS_SPIFFE_0066,
                Code::InvalidArgument,
                why,
                &entry.id,
            ),
        }
    }
}

fn jwt_to_proto(id: &str, minted: JwtSvid, hint: String) -> types::Jwtsvid {
    types::Jwtsvid {
        token: minted.token,
        id: id_to_proto(id),
        expires_at: minted.expires_at,
        issued_at: minted.issued_at,
        hint,
    }
}

fn audiences(asked: Vec<String>) -> Vec<String> {
    asked.into_iter().filter(|a| !a.is_empty()).collect()
}

async fn mint_x509(
    call: Call,
    ask: wire::MintX509svidRequest,
) -> Result<wire::MintX509svidResponse, Fault> {
    let me = &call.spiffe;
    me.ready().await?;
    if ask.csr.is_empty() {
        let of = "spire.api.server.svid.v1.MintX509SVIDRequest";
        return Err(Fault::field(of, "csr", "empty", None, ""));
    }
    let wanted = spiffe_id_from_csr(&ask.csr).ok_or_else(|| {
        Fault::new(
            Code::InvalidArgument,
            codes::STS_SPIFFE_0064,
            "That certificate signing request carries no SPIFFE ID in a URI \
             subjectAltName, so there is nothing to mint. This is the one \
             method here that reads the identity out of the CSR: there is \
             no registration entry to take it from.",
        )
    })?;
    let with = SvidAsk {
        ttl: ask.ttl.into(),
        ..SvidAsk::default()
    };
    let svid = me.sign(&wanted, ask.csr, with).await?;
    let row = json!({ "subject": wanted, "entryId": "", "audience": "",
                      "serial": svid.serial_hex, "hint": "" });
    me.record_svid("X.509", row, svid.expires_at);
    me.audit_svid(format!("An X509-SVID was minted for {wanted}"), &wanted);
    Ok(wire::MintX509svidResponse {
        svid: Some(svid_to_proto(svid, String::new())),
    })
}

async fn mint_jwt(
    call: Call,
    ask: wire::MintJwtsvidRequest,
) -> Result<wire::MintJwtsvidResponse, Fault> {
    let me = &call.spiffe;
    me.ready().await?;
    let of = "spire.api.server.svid.v1.MintJWTSVIDRequest";
    let id = id_from_proto(ask.id.as_ref());
    if id.is_empty() {
        return Err(Fault::field(of, "id", "empty", None, ""));
    }
    let audiences = audiences(ask.audience);
    if audiences.is_empty() {
        return Err(Fault::field(of, "audience", "empty", None, ""));
    }
    let with = SvidAsk {
        ttl: ask.ttl.into(),
        ..SvidAsk::default()
    };
    let to = audiences.join(" ");
    let minted = me.mint(&id, audiences, with).await?;
    let row = json!({ "subject": id, "entryId": "", "audience": to,
                      "serial": "", "hint": "" });
    me.record_svid("JWT", row, minted.expires_at);
    me.audit_svid(format!("A JWT-SVID was minted for {id}"), &id);
    Ok(wire::MintJwtsvidResponse {
        svid: Some(jwt_to_proto(&id, minted, String::new())),
    })
}

async fn new_jwt(
    call: Call,
    ask: wire::NewJwtsvidRequest,
) -> Result<wire::NewJwtsvidResponse, Fault> {
    let me = &call.spiffe;
    me.ready().await?;
    let entry = match me.named(&call.caller, &ask.entry_id).await? {
        Named::Nothing => return Err(no_entry(&ask.entry_id)),
        Named::Foreign(entry) => {
            return Err(Fault::new(
                Code::PermissionDenied,
                codes::STS_SPIFFE_0077,
                not_beneath(&call.caller, &entry),
            ))
        }
        Named::Here(entry) => entry,
    };
    let audiences = audiences(ask.audience);
    if audiences.is_empty() {
        let of = "spire.api.server.svid.v1.NewJWTSVIDRequest";
        return Err(Fault::field(of, "audience", "empty", None, ""));
    }
    let with = SvidAsk {
        ttl: entry.jwt_svid_ttl,
        hint: entry.hint.clone(),
        ..SvidAsk::default()
    };
    let to = audiences.join(" ");
    let minted = me.mint(&entry.spiffe_id, audiences, with).await?;
    let row = json!({ "subject": entry.spiffe_id, "entryId": entry.id,
                      "audience": to, "serial": "", "hint": entry.hint });
    me.record_svid("JWT", row, minted.expires_at);
    me.note_issued(&entry.id).await?;
    me.audit_svid(
        format!("A JWT-SVID was issued from entry {}", entry.id),
        &entry.spiffe_id,
    );
    Ok(wire::NewJwtsvidResponse {
        svid: Some(jwt_to_proto(&entry.spiffe_id, minted, entry.hint)),
    })
}

#[tonic::async_trait]
impl wire::svid_server::Svid for ServerApi {
    async fn mint_x509svid(
        &self,
        request: Request<wire::MintX509svidRequest>,
    ) -> Answer<wire::MintX509svidResponse> {
        self.method("SVID.MintX509SVID")
            .unary(request, mint_x509)
            .await
    }

    async fn mint_jwtsvid(
        &self,
        request: Request<wire::MintJwtsvidRequest>,
    ) -> Answer<wire::MintJwtsvidResponse> {
        self.method("SVID.MintJWTSVID")
            .unary(request, mint_jwt)
            .await
    }

    async fn mint_witsvid(
        &self,
        request: Request<wire::MintWitsvidRequest>,
    ) -> Answer<wire::MintWitsvidResponse> {
        let why = "This service issues no WIT-SVIDs; see GET /spiffe for \
                   why. X509-SVIDs and JWT-SVIDs are fully implemented.";
        self.never("SVID.MintWITSVID", request, no_wit(why)).await
    }

    async fn batch_new_x509svid(
        &self,
        request: Request<wire::BatchNewX509svidRequest>,
    ) -> Answer<wire::BatchNewX509svidResponse> {
        use wire::batch_new_x509svid_response::Result as Row;
        self.method("SVID.BatchNewX509SVID")
            .unary(request, |call, ask| async move {
                let me = &call.spiffe;
                me.ready().await?;
                let mut results = Vec::new();
                for params in ask.params {
                    let (status, svid) =
                        me.new_x509(&call.caller, params).await?;
                    results.push(Row { status, svid });
                }
                me.audit_svid(
                    format!(
                        "{} X509-SVID(s) were issued from registration \
                         entries",
                        results.len()
                    ),
                    "",
                );
                Ok(wire::BatchNewX509svidResponse { results })
            })
            .await
    }

    async fn new_jwtsvid(
        &self,
        request: Request<wire::NewJwtsvidRequest>,
    ) -> Answer<wire::NewJwtsvidResponse> {
        self.method("SVID.NewJWTSVID").unary(request, new_jwt).await
    }

    async fn batch_new_witsvid(
        &self,
        request: Request<wire::BatchNewWitsvidRequest>,
    ) -> Answer<wire::BatchNewWitsvidResponse> {
        let why = "This service issues no WIT-SVIDs; see GET /spiffe for \
                   why.";
        self.never("SVID.BatchNewWITSVID", request, no_wit(why))
            .await
    }

    async fn new_downstream_x509ca(
        &self,
        request: Request<wire::NewDownstreamX509caRequest>,
    ) -> Answer<wire::NewDownstreamX509caResponse> {
        self.method("SVID.NewDownstreamX509CA")
            .unary(request, |call, ask| async move {
                let me = &call.spiffe;
                let ttl = ask.preferred_ttl.into();
                let made = me
                    .on_crypto(move |authority, realm| async move {
                        authority.downstream_ca(&realm, ttl).await
                    })
                    .await?;
                me.audit_svid("A downstream X.509 CA was issued".into(), "");
                Ok(wire::NewDownstreamX509caResponse {
                    ca_cert_chain: made.chain_der,
                    x509_authorities: me.anchors_der()?,
                })
            })
            .await
    }
}

#[tonic::async_trait]
impl debug::debug_server::Debug for ServerApi {
    async fn get_info(
        &self,
        request: Request<debug::GetInfoRequest>,
    ) -> Answer<debug::GetInfoResponse> {
        self.method("Debug.GetInfo")
            .unary(request, |call, _| async move {
                call.spiffe.ready().await?;
                call.spiffe.book(info).await
            })
            .await
    }
}

fn info(me: &Spiffe) -> Result<debug::GetInfoResponse, Fault> {
    let (domain, authority) = me.domain()?;
    let state = authority.state(&ambient())?;
    let now = chrono::Utc::now().timestamp_millis();
    let chain = state["x509Authorities"].as_array().and_then(|a| a.first());
    let cert = |active: &serde_json::Value| {
        let server = SpiffeId::server(&domain).map(|id| id.id);
        debug::get_info_response::Cert {
            id: id_to_proto(&server.unwrap_or_default()),
            expires_at: seconds_of(active["notAfter"].as_str().unwrap_or("")),
            subject: active["subject"].as_str().unwrap_or("").into(),
        }
    };
    let registry = me.registry();
    let federated = authority.federated_bundles(&ambient())?;
    Ok(debug::GetInfoResponse {
        svid_chain: chain.map(cert).into_iter().collect(),
        uptime: small((now - me.started_ms).div_euclid(1000)),
        agents_count: count(registry.all_agents()?.len()),
        federated_bundles_count: count(federated.len()),
        entries_count: count(registry.all_entries()?.len()),
    })
}
