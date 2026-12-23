// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE WORKLOAD API (`spiffe/spiffe_workload.ts`): SVIDs and bundles for
//! whoever asks, narrowed to the registration entries the caller's selectors
//! match. **It authenticates nobody**, as its specification requires.
//!
//! What the Broker API answers for a workload it refers to is built by the
//! same functions here.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use prost_types::value::Kind;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_spiffe::authority::svid::SvidAsk;
use sts_spiffe::id::{trust_domain_id, SpiffeId};
use sts_spiffe::proto::workload as wire;
use sts_spiffe::proto::workload::spiffe_workload_api_server as service;
use sts_spiffe::registry::{selectors_match, Registration, Selector};
use tonic::{Code, Request, Response, Status};

use super::caller::{Caller, Surface};
use super::calls::{Again, Answers, Call, Fault, Method, Next};
use super::ports::ambient;
use super::Spiffe;

/// `WIT_MESSAGE`.
const WIT_MESSAGE: &str = "This service does not issue WIT-SVIDs. The \
     methods are on the service because they are in the SPIFFE project's own \
     workloadapi.proto, and `wit-svid` is a `use` value the bundle \
     specification names — but the Workload Identity Token's own format is \
     not settled in a specification this service could implement against. \
     Minting something JWS-shaped and calling it a WIT-SVID would be \
     inventing a credential format, which is the one thing this service must \
     not do: code written against the invention would work here and \
     interoperate with nothing. X509-SVIDs and JWT-SVIDs are fully \
     implemented.";

/// Bundles by trust domain id.
pub type Bundles = HashMap<String, Vec<u8>>;

/// The X509-SVIDs of one answer, whichever API sends them.
pub struct Issued {
    pub svids: Vec<wire::X509svid>,
    pub federated_bundles: Bundles,
    /// The shortest remaining life among them, in seconds; 0 for none.
    pub shortest: i64,
}

impl Spiffe {
    /// `rotationPeriod(lifetimeSeconds)`: half a life, and never nothing.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) fn rotation_period(&self, lifetime: i64) -> Duration {
        let lifetime = if lifetime > 0 {
            lifetime
        } else {
            self.number("spiffe.svidTtl")
        };
        Duration::from_secs((lifetime / 2).max(1).unsigned_abs())
    }

    fn own_domain(&self) -> Result<String, String> {
        self.authority()?.trust_domain(&ambient())
    }

    /// Which entries a caller's selectors narrow to, or every live one where
    /// workloads are not attested.
    fn narrows(&self, caller: &Caller) -> bool {
        caller.brokered
            || self.mode.value_in_force("spiffe.attestWorkloads").as_bool()
    }

    /// [`Spiffe::entitled_entries`] on a blocking thread. AN ENTRY INVENTED
    /// THERE IS NOBODY'S UNIT OF WORK: the next caller is given the same one
    /// at once, and it is not theirs to lose when this call fails.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn entitled(
        self: &Arc<Self>,
        caller: &Arc<Caller>,
    ) -> Result<Vec<Registration>, Fault> {
        const WHY: &str = "the entry any workload nobody registered is given";
        let who = caller.clone();
        let look = move |me: &Spiffe| me.entitled_entries(&who);
        if caller.brokered || !self.on("spiffe.autoCreateEntries") {
            return self.book(look).await;
        }
        let me = self.clone();
        let look = async move { me.change(look).await };
        let look = sts_core::realm::run(sts_core::realm::current(), look);
        let done = sts_core::unit::background(WHY, look).await;
        done.unwrap_or_else(|e| Err(e.to_string().into()))
    }

    /// `entitledEntries(caller)`.
    #[tracing::instrument(level = "debug", skip_all)]
    fn entitled_entries(
        &self,
        caller: &Caller,
    ) -> Result<Vec<Registration>, Fault> {
        // An entry may be invented below, and two callers that match
        // nothing invent one between them.
        let _one = self.directory.alone();
        let registry = self.registry();
        let narrow = self.narrows(caller);
        let mut rows = registry.all_entries()?;
        rows.retain(|entry| {
            !entry.expired
                && (!narrow
                    || selectors_match(&entry.selectors, &caller.selectors))
                && registry.answers_workloads(entry)
                && !(caller.brokered && (entry.admin || entry.downstream))
        });
        if caller.brokered {
            let mut seen = HashSet::new();
            rows.retain(|entry| {
                entry.hint.is_empty() || seen.insert(entry.hint.clone())
            });
            return Ok(rows);
        }
        if !rows.is_empty() {
            return Ok(rows);
        }
        let asked = self.on("spiffe.autoCreateEntries");
        if !asked || !self.may("autoCreates") {
            tracing::info!(
                "spiffe: a workload asked for an SVID, no registration \
                 entry {}{} — so it is refused PERMISSION_DENIED (SPIFFE \
                 Workload API sections 5.2.1 and 6.2.1). Register it on \
                 /admin/spiffe/entries or through the SPIRE Server API.",
                if narrow {
                    "matched its selectors"
                } else {
                    "exists"
                },
                if asked {
                    ", and this realm is in product mode (global.mode), \
                     which never invents one whatever \
                     spiffe.autoCreateEntries says"
                } else {
                    ", and spiffe.autoCreateEntries is off"
                }
            );
            return Ok(Vec::new());
        }
        let domain = self.own_domain()?;
        // Where it connected from is not who it is.
        let selectors: Vec<Selector> = caller
            .selectors
            .iter()
            .filter(|s| s.kind != "peer")
            .cloned()
            .collect();
        let invented = Registration {
            spiffe_id: SpiffeId::make(&domain, "/workload")?.id,
            parent_id: SpiffeId::server(&domain)?.id,
            selectors,
            ..Registration::default()
        };
        match registry.create_entry(&invented, "auto", &domain, "") {
            Ok(entry) => Ok(vec![entry]),
            Err(refused) => {
                tracing::warn!(
                    "spiffe: an entry could not be invented for an unmatched \
                     workload: {}",
                    refused.errors.join("; ")
                );
                Ok(Vec::new())
            }
        }
    }

    /// `entitledToAny(caller)`.
    fn entitled_to_any(&self, caller: &Caller) -> Result<bool, String> {
        let registry = self.registry();
        let narrow = self.narrows(caller);
        let matched = registry.all_entries()?.iter().any(|entry| {
            !entry.expired
                && (!narrow
                    || selectors_match(&entry.selectors, &caller.selectors))
                && registry.answers_workloads(entry)
        });
        Ok(matched
            || (self.on("spiffe.autoCreateEntries") && self.may("autoCreates")))
    }

    fn audit_issued(
        &self,
        caller: &Caller,
        kind: &str,
        ids: &[&str],
        mut detail: Json,
    ) {
        let selectors: Vec<String> =
            caller.selectors.iter().map(Selector::text).collect();
        detail["count"] = json!(ids.len());
        detail["selectors"] = json!(selectors.join(" "));
        let (actor, protocol, over) = if caller.brokered {
            (
                caller.broker_id.as_str(),
                Surface::Broker.protocol(),
                "Broker API, for a referenced workload",
            )
        } else {
            ("", Surface::Workload.protocol(), "Workload API")
        };
        self.audit.audit(&json!({
            "action": "spiffe.svid.issue", "actor": actor,
            "protocol": protocol, "channel": "grpc",
            "target": if let [one] = ids { one } else { "" },
            "summary": format!(
                "{} {kind}-SVID(s) were issued over the {over}", ids.len()
            ),
            "detail": detail,
        }));
    }

    /// `federatedBundlesFor(entries)`.
    fn bundles_for(&self, entries: &[Registration]) -> Result<Bundles, String> {
        let (realm, authority) = (ambient(), self.authority()?);
        let wanted: BTreeSet<&String> =
            entries.iter().flat_map(|e| &e.federates_with).collect();
        let mut out = Bundles::new();
        for name in wanted {
            match authority.federated_x509_bundle_der(&realm, name)? {
                Some(der) if !der.is_empty() => {
                    out.insert(trust_domain_id(name), der);
                }
                _ => tracing::debug!(
                    "spiffe: {name} is named by an entry and no bundle for \
                     it is held here, so nothing is sent for it."
                ),
            }
        }
        Ok(out)
    }

    /// `buildX509Response(caller)`: an SVID for each entry, its key made on
    /// a crypto thread.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn issue_x509(
        self: &Arc<Self>,
        caller: &Arc<Caller>,
    ) -> Result<Issued, Fault> {
        self.ready().await?;
        let entries = self.entitled(caller).await?;
        let bundle = self.x509_bundle().await?;
        let (mut svids, mut shortest) = (Vec::new(), 0);
        for entry in &entries {
            let ask = SvidAsk {
                ttl: entry.x509_svid_ttl,
                dns_names: entry.dns_names.clone(),
                hint: entry.hint.clone(),
                ..SvidAsk::default()
            };
            let id = entry.spiffe_id.clone();
            let svid = self
                .on_crypto(move |authority, realm| async move {
                    authority.mint_x509(&realm, &id, &ask).await
                })
                .await?;
            self.note_issued(&entry.id).await?;
            let row = json!({ "subject": svid.spiffe_id, "entryId": entry.id,
                "audience": "", "serial": svid.serial_hex,
                "hint": entry.hint });
            self.record_svid("X.509", row, svid.expires_at);
            let left = svid.expires_at - chrono::Utc::now().timestamp();
            if left > 0 && (shortest == 0 || left < shortest) {
                shortest = left;
            }
            svids.push(wire::X509svid {
                spiffe_id: svid.spiffe_id,
                x509_svid: svid.chain_der.concat(),
                x509_svid_key: svid.key.map(|k| k.der).unwrap_or_default(),
                bundle: bundle.clone(),
                hint: entry.hint.clone(),
            });
        }
        let ids: Vec<&str> =
            svids.iter().map(|s| s.spiffe_id.as_str()).collect();
        let detail = json!({ "ids": ids.join(" ") });
        self.audit_issued(caller, "X509", &ids, detail);
        Ok(Issued {
            federated_bundles: self.bundles_for(&entries)?,
            svids,
            shortest,
        })
    }

    /// `registry.noteSvidIssued(id)`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub(super) async fn note_issued(
        self: &Arc<Self>,
        id: &str,
    ) -> Result<(), Fault> {
        let id = id.to_string();
        self.book(move |me| {
            let _one = me.directory.alone();
            Ok(me.registry().note_svid_issued(&id)?)
        })
        .await
    }

    async fn x509_bundle(&self) -> Result<Vec<u8>, String> {
        self.authority()?.x509_bundle_der(&ambient()).await
    }

    /// `issueJwtSvids(entries, audiences, caller)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn issue_jwt(
        self: &Arc<Self>,
        entries: Vec<Registration>,
        audiences: Vec<String>,
        caller: &Caller,
    ) -> Result<Vec<wire::Jwtsvid>, Fault> {
        let audience = audiences.join(" ");
        let mut svids = Vec::new();
        for entry in entries {
            let ask = SvidAsk {
                ttl: entry.jwt_svid_ttl,
                hint: entry.hint.clone(),
                ..SvidAsk::default()
            };
            let (id, to) = (entry.spiffe_id.clone(), audiences.clone());
            let minted = self
                .on_crypto(move |authority, realm| async move {
                    authority.mint_jwt(&realm, &id, &to, &ask).await
                })
                .await?;
            self.note_issued(&entry.id).await?;
            let row = json!({ "subject": entry.spiffe_id,
                "entryId": entry.id, "audience": audience, "serial": "",
                "hint": entry.hint });
            self.record_svid("JWT", row, minted.expires_at);
            svids.push(wire::Jwtsvid {
                spiffe_id: entry.spiffe_id,
                svid: minted.token,
                hint: entry.hint,
            });
        }
        let ids: Vec<&str> =
            svids.iter().map(|s| s.spiffe_id.as_str()).collect();
        let detail = json!({ "audience": audience });
        self.audit_issued(caller, "JWT", &ids, detail);
        Ok(svids)
    }

    /// `buildX509BundlesResponse()`: every federated trust domain's anchors
    /// and this one's.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn x509_bundles(&self) -> Result<Bundles, String> {
        let (realm, authority) = (ambient(), self.authority()?);
        let mut out = Bundles::new();
        for held in authority.federated_bundles(&realm)? {
            let der: Vec<u8> = held.certificates().collect::<Vec<_>>().concat();
            if !der.is_empty() {
                out.insert(trust_domain_id(&held.trust_domain), der);
            }
        }
        // Its own last: nobody else's bundle stands in for it.
        let own = trust_domain_id(&authority.trust_domain(&realm)?);
        out.insert(own, self.x509_bundle().await?);
        Ok(out)
    }

    /// `buildJwtBundlesResponse()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) async fn jwt_bundles(&self) -> Result<Bundles, String> {
        let (realm, authority) = (ambient(), self.authority()?);
        let mut out = Bundles::new();
        for held in authority.federated_bundles(&realm)? {
            out.insert(
                trust_domain_id(&held.trust_domain),
                jwt_keys(&held.document),
            );
        }
        let own = trust_domain_id(&authority.trust_domain(&realm)?);
        out.insert(own, jwt_keys(&authority.bundle(&realm).await?));
        Ok(out)
    }
}

/// `jwtBundleFor(document)`: its JWT keys, as a JWK Set.
fn jwt_keys(document: &Json) -> Vec<u8> {
    let keys = document["keys"].as_array().cloned().unwrap_or_default();
    let keys: Vec<Json> = keys
        .into_iter()
        .filter(|key| key["use"] == "jwt-svid")
        .collect();
    json!({ "keys": keys }).to_string().into_bytes()
}

/// `structFrom(value)`.
fn struct_of(value: &Json) -> prost_types::Struct {
    let members = value.as_object().into_iter().flatten();
    prost_types::Struct {
        fields: members.map(|(k, v)| (k.clone(), value_of(v))).collect(),
    }
}

fn value_of(value: &Json) -> prost_types::Value {
    let kind = match value {
        Json::Null => Kind::NullValue(0),
        Json::Bool(b) => Kind::BoolValue(*b),
        Json::Number(n) => match n.as_f64() {
            Some(n) => Kind::NumberValue(n),
            None => Kind::StringValue(n.to_string()),
        },
        Json::String(s) => Kind::StringValue(s.clone()),
        Json::Array(list) => Kind::ListValue(prost_types::ListValue {
            values: list.iter().map(value_of).collect(),
        }),
        Json::Object(_) => Kind::StructValue(struct_of(value)),
    };
    prost_types::Value { kind: Some(kind) }
}

/// The audiences a caller named, trimmed, the empty ones left out.
#[tracing::instrument(level = "debug", skip_all)]
pub fn audiences_of(asked: &[String]) -> Vec<String> {
    let all = asked.iter().map(|a| a.trim().to_string());
    all.filter(|a| !a.is_empty()).collect()
}

fn not_entitled(method: &str, what: &str) -> Fault {
    Fault::new(
        Code::PermissionDenied,
        codes::STS_SPIFFE_0146,
        format!(
            "no identity issued: {method} — the caller is not entitled to \
             {what} (no registration entry matches it). Register one on \
             /admin/spiffe/entries or through the SPIRE Server API."
        ),
    )
}

/// The Workload API of whichever realm the call runs in.
pub struct WorkloadApi(pub Arc<Spiffe>);

impl WorkloadApi {
    fn method(&self, name: &'static str) -> Method {
        Method {
            spiffe: self.0.clone(),
            surface: Surface::Workload,
            name,
        }
    }
}

fn x509_answer(issued: Issued) -> wire::X509svidResponse {
    wire::X509svidResponse {
        svids: issued.svids,
        crl: Vec::new(),
        federated_bundles: issued.federated_bundles,
    }
}

/// The two bundle streams, which differ in what they build.
async fn bundles_stream<A, W>(
    call: Call,
    name: &'static str,
    what: &'static str,
    build: impl Fn(Arc<Spiffe>) -> W + Clone + Send + Sync + 'static,
) -> Result<(A, Again<A>), Fault>
where
    A: Send + 'static,
    W: std::future::Future<Output = Result<A, String>> + Send + 'static,
{
    call.spiffe.ready().await?;
    let entitled = |call: Call| async move {
        let caller = call.caller.clone();
        let look = move |me: &Spiffe| Ok(me.entitled_to_any(&caller)?);
        call.spiffe.book(look).await
    };
    if !entitled(call.clone()).await? {
        return Err(not_entitled(name, what));
    }
    let first = build(call.spiffe.clone()).await?;
    let me = call.spiffe.clone();
    let again = Again {
        period: Box::new(move || me.rotation_period(0)),
        build: Box::new(move || {
            let (call, build) = (call.clone(), build.clone());
            Box::pin(async move {
                if !entitled(call.clone()).await? {
                    return Ok(Next::End(not_entitled(name, what)));
                }
                Ok(Next::Message(build(call.spiffe).await?))
            })
        }),
    };
    Ok((first, again))
}

#[tonic::async_trait]
impl service::SpiffeWorkloadApi for WorkloadApi {
    type FetchX509SVIDStream = Answers<wire::X509svidResponse>;
    type FetchX509BundlesStream = Answers<wire::X509BundlesResponse>;
    type FetchJWTBundlesStream = Answers<wire::JwtBundlesResponse>;
    type FetchWITSVIDStream = Answers<wire::WitsvidResponse>;
    type FetchWITBundlesStream = Answers<wire::WitBundlesResponse>;

    #[tracing::instrument(level = "debug", skip_all)]
    async fn fetch_x509svid(
        &self,
        request: Request<wire::X509svidRequest>,
    ) -> Result<Response<Self::FetchX509SVIDStream>, Status> {
        const NAME: &str = "FetchX509SVID";
        const WHAT: &str = "any X509-SVID";
        let run = |call: Call, _| async move {
            let first = call.spiffe.issue_x509(&call.caller).await?;
            if first.svids.is_empty() {
                return Err(not_entitled(NAME, WHAT));
            }
            let life = Arc::new(AtomicI64::new(first.shortest));
            let (me, left) = (call.spiffe.clone(), life.clone());
            let again = Again {
                period: Box::new(move || {
                    me.rotation_period(left.load(Ordering::Relaxed))
                }),
                build: Box::new(move || {
                    let (call, life) = (call.clone(), life.clone());
                    Box::pin(async move {
                        let next = call.spiffe.issue_x509(&call.caller).await?;
                        life.store(next.shortest, Ordering::Relaxed);
                        if next.svids.is_empty() {
                            return Ok(Next::End(not_entitled(NAME, WHAT)));
                        }
                        Ok(Next::Message(x509_answer(next)))
                    })
                }),
            };
            Ok((x509_answer(first), again))
        };
        self.method(NAME).server_stream(request, run).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn fetch_x509_bundles(
        &self,
        request: Request<wire::X509BundlesRequest>,
    ) -> Result<Response<Self::FetchX509BundlesStream>, Status> {
        let method = self.method("FetchX509Bundles");
        let run = |call, _| {
            let build = |me: Arc<Spiffe>| async move {
                Ok(wire::X509BundlesResponse {
                    crl: Vec::new(),
                    bundles: me.x509_bundles().await?,
                })
            };
            bundles_stream(call, "FetchX509Bundles", "any X.509 bundle", build)
        };
        method.server_stream(request, run).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn fetch_jwtsvid(
        &self,
        request: Request<wire::JwtsvidRequest>,
    ) -> Result<Response<wire::JwtsvidResponse>, Status> {
        let run = |call: Call, ask: wire::JwtsvidRequest| async move {
            const MESSAGE: &str = "JWTSVIDRequest";
            call.spiffe.ready().await?;
            let audiences = audiences_of(&ask.audience);
            if audiences.is_empty() {
                return Err(Fault::field(
                    MESSAGE, "audience", "empty", None, "",
                ));
            }
            let wanted = ask.spiffe_id.trim().to_string();
            let mut entries = call.spiffe.entitled(&call.caller).await?;
            if !wanted.is_empty() {
                let id = SpiffeId::parse(&wanted).map_err(|why| {
                    Fault::field(MESSAGE, "spiffe_id", "malformed", None, &why)
                })?;
                entries.retain(|entry| entry.spiffe_id == id.id);
            }
            if entries.is_empty() {
                let what = if wanted.is_empty() {
                    "any JWT-SVID"
                } else {
                    &wanted
                };
                return Err(not_entitled("FetchJWTSVID", what));
            }
            let svids = call
                .spiffe
                .issue_jwt(entries, audiences, &call.caller)
                .await?;
            Ok(wire::JwtsvidResponse { svids })
        };
        self.method("FetchJWTSVID").unary(request, run).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn fetch_jwt_bundles(
        &self,
        request: Request<wire::JwtBundlesRequest>,
    ) -> Result<Response<Self::FetchJWTBundlesStream>, Status> {
        let method = self.method("FetchJWTBundles");
        let run = |call, _| {
            let build = |me: Arc<Spiffe>| async move {
                Ok(wire::JwtBundlesResponse {
                    bundles: me.jwt_bundles().await?,
                })
            };
            bundles_stream(call, "FetchJWTBundles", "any JWT bundle", build)
        };
        method.server_stream(request, run).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn validate_jwtsvid(
        &self,
        request: Request<wire::ValidateJwtsvidRequest>,
    ) -> Result<Response<wire::ValidateJwtsvidResponse>, Status> {
        let run = |call: Call, ask: wire::ValidateJwtsvidRequest| async move {
            let me = &call.spiffe;
            let audience = ask.audience.clone();
            let checked = me
                .on_crypto(move |authority, realm| async move {
                    Ok(authority
                        .validate_jwt(&realm, &ask.svid, &ask.audience)
                        .await)
                })
                .await?;
            let (target, how, detail, code) = match &checked {
                Ok(held) => (
                    held.spiffe_id.as_str(),
                    "validated",
                    json!({ "audience": audience }),
                    "",
                ),
                Err(r) => (
                    "",
                    "refused",
                    json!({ "refused": r.reason }),
                    r.code.unwrap_or(codes::STS_SPIFFE_0037).as_str(),
                ),
            };
            me.audit.audit(&json!({
                "action": "spiffe.svid.validate", "actor": "",
                "protocol": Surface::Workload.protocol(),
                "channel": "grpc", "target": target,
                "summary": format!(
                    "A JWT-SVID was {how} at the Workload API"
                ),
                "detail": detail, "errorCode": code,
            }));
            let held = checked.map_err(|r| Fault {
                status: Code::InvalidArgument,
                // On the row above, as Node has it; the call's own row
                // names none.
                code: None,
                message: r.reason,
                details: Vec::new(),
            })?;
            me.record_identity(
                &held.spiffe_id,
                "JWT-SVID (validated)",
                "a JWT-SVID naming this identity was presented at \
                 ValidateJWTSVID and verified against this trust domain's \
                 JWT authorities",
            );
            Ok(wire::ValidateJwtsvidResponse {
                spiffe_id: held.spiffe_id,
                claims: Some(struct_of(&held.claims)),
            })
        };
        self.method("ValidateJWTSVID").unary(request, run).await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn fetch_witsvid(
        &self,
        request: Request<wire::WitsvidRequest>,
    ) -> Result<Response<Self::FetchWITSVIDStream>, Status> {
        self.method("FetchWITSVID")
            .server_stream(request, |_, _| async { Err(no_wit(WIT_MESSAGE)) })
            .await
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn fetch_wit_bundles(
        &self,
        request: Request<wire::WitBundlesRequest>,
    ) -> Result<Response<Self::FetchWITBundlesStream>, Status> {
        self.method("FetchWITBundles")
            .server_stream(request, |_, _| async { Err(no_wit(WIT_MESSAGE)) })
            .await
    }
}

/// UNIMPLEMENTED, for everything about WIT-SVIDs.
#[tracing::instrument(level = "debug", skip_all)]
pub fn no_wit(message: &str) -> Fault {
    Fault::new(Code::Unimplemented, codes::STS_SPIFFE_0029, message)
}
