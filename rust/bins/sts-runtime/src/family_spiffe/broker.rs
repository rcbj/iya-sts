// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE BROKER API (`spiffe/spiffe_broker.ts`): what a workload is entitled
//! to, given to a broker this realm names that REFERS to it. The workload is
//! attested here: a process by its pid, and a pod by what this node's
//! kubelet says of it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use prost::Message;
use sts_core::errors::{codes, ErrorCode};
use sts_spiffe::id::SpiffeId;
use sts_spiffe::proto::broker as wire;
use sts_spiffe::proto::workload;
use sts_spiffe::registry::Selector;
use sts_spiffe::workload_k8s::{PodReference, Resolved};
use tonic::{Code, Request, Response, Status};

use super::caller::{Caller, Surface};
use super::calls::{code_of, Again, Answers, Call, Fault, Method, Next};
use super::peer::Observed;
use super::workload_api::{audiences_of, Bundles, Issued};
use super::Spiffe;

const PID: &str = "type.googleapis.com/spiffe.broker.WorkloadPIDReference";
const K8S: &str = "type.googleapis.com/spiffe.broker.KubernetesObjectReference";
const ERROR_INFO: &str = "type.googleapis.com/google.rpc.ErrorInfo";

/// `google.rpc.Status`.
#[derive(Clone, PartialEq, prost::Message)]
struct RpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
    #[prost(message, repeated, tag = "3")]
    details: Vec<prost_types::Any>,
}

/// `google.rpc.ErrorInfo`.
#[derive(Clone, PartialEq, prost::Message)]
struct ErrorInfo {
    #[prost(string, tag = "1")]
    reason: String,
    #[prost(string, tag = "2")]
    domain: String,
    #[prost(map = "string, string", tag = "3")]
    metadata: HashMap<String, String>,
}

/// `refusal()`: a reason goes to the broker as an `ErrorInfo`.
fn refuse(
    code: ErrorCode,
    status: Code,
    message: impl Into<String>,
    reason: &str,
    named: Option<(&str, String)>,
) -> Fault {
    let mut fault = Fault::new(status, code, message);
    if reason.is_empty() {
        return fault;
    }
    let info = ErrorInfo {
        reason: reason.to_string(),
        domain: "spiffe.io".into(),
        metadata: named
            .map(|(what, id)| (what.to_string(), id))
            .into_iter()
            .collect(),
    };
    fault.details = RpcStatus {
        code: status as i32,
        message: fault.message.clone(),
        details: vec![prost_types::Any {
            type_url: ERROR_INFO.into(),
            value: info.encode_to_vec(),
        }],
    }
    .encode_to_vec();
    fault
}

fn no_reference() -> Fault {
    let of = "spiffe.broker.WorkloadReference";
    let found = sts_spiffe::model::refusal(of, "reference", "empty", None, "");
    match found {
        Ok(r) => {
            let reason = r.error_info.and_then(|i| i.as_str());
            let status = code_of(r.status);
            refuse(r.code, status, r.message, reason.unwrap_or(""), None)
        }
        Err(why) => why.into(),
    }
}

fn invalid(why: impl Into<String>) -> Fault {
    refuse(
        codes::STS_SPIFFE_0136,
        Code::InvalidArgument,
        why,
        "WORKLOAD_REFERENCE_INVALID",
        None,
    )
}

fn not_attested(why: &str) -> Fault {
    refuse(
        codes::STS_SPIFFE_0139,
        Code::Unavailable,
        format!("workload attestation failed: {why}"),
        "",
        None,
    )
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, b)| match at {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// What a reference names.
enum Named {
    Process(i32),
    Pod(PodReference),
}

/// `decodeReference()`.
fn decode(any: &prost_types::Any) -> Result<Named, Fault> {
    if any.type_url == PID {
        let named = wire::WorkloadPidReference::decode(&*any.value);
        let named = named.map_err(|e| {
            invalid(format!("unable to unmarshal the reference: {e}"))
        })?;
        if named.pid <= 0 {
            return Err(invalid(
                "the process id of a WorkloadPIDReference MUST be a positive \
                 integer",
            ));
        }
        return Ok(Named::Process(named.pid));
    }
    if any.type_url != K8S {
        return Err(invalid(format!(
            "unsupported reference type: {}",
            any.type_url
        )));
    }
    let object =
        wire::KubernetesObjectReference::decode(&*any.value).map_err(|e| {
            tracing::debug!("spiffe: an object reference: {e}");
            invalid("unable to unmarshal object reference")
        })?;
    let missing = |what: &str| Err(invalid(format!("object reference {what}")));
    let Some(kind) = &object.r#type else {
        return missing("is missing type");
    };
    if kind.plural.is_empty() {
        return missing("type is missing plural");
    }
    if kind.group.is_empty() {
        return missing("type is missing group");
    }
    if object.key.is_none() && object.uid.is_empty() {
        return missing("is missing key and UID");
    }
    if object.key.as_ref().is_some_and(|key| key.name.is_empty()) {
        return missing("key is missing name");
    }
    let key = object.key.unwrap_or_default();
    if kind.plural != "pods" || kind.group != "core" {
        return Err(invalid(format!(
            "only pods (plural \"pods\", group \"core\") are resolved here; \
             {}.{} needs the Kubernetes API server, which this service does \
             not ask",
            kind.plural, kind.group
        )));
    }
    if !key.name.is_empty() && key.namespace.is_empty() {
        return Err(invalid(
            "namespace is required when name is set for a namespaced \
             resource",
        ));
    }
    if !object.uid.is_empty() && !is_uuid(&object.uid) {
        return Err(invalid(
            "the uid MUST be a valid UUID string as assigned by Kubernetes",
        ));
    }
    Ok(Named::Pod(PodReference {
        uid: object.uid,
        namespace: key.namespace,
        name: key.name,
    }))
}

/// Who was referred to, as it was found.
enum Workload {
    Process(Observed),
    /// By its UID: a pod of the same name may be another one.
    Pod(String),
}

impl std::fmt::Display for Workload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Workload::Process(process) => write!(f, "pid {}", process.pid),
            Workload::Pod(uid) => write!(f, "pod {uid}"),
        }
    }
}

/// A workload a broker referred to, attested.
struct Referenced {
    workload: Workload,
    /// Whom an SVID is issued for: the broker, on this workload's behalf.
    caller: Arc<Caller>,
}

impl Referenced {
    fn not_entitled(&self) -> Fault {
        refuse(
            codes::STS_SPIFFE_0138,
            Code::PermissionDenied,
            format!(
                "no identity issued: the referenced {} is not entitled to an \
                 SVID",
                self.workload
            ),
            "WORKLOAD_NOT_ENTITLED",
            None,
        )
    }

    /// `resend()`: a stream ends when the workload it is for does. A
    /// kubelet that cannot be read is not proof that a pod has gone, and is
    /// asked again at the next rotation.
    async fn stopped(&self, me: &Spiffe) -> Option<Fault> {
        let why = match &self.workload {
            Workload::Process(process) => process.changed()?.to_string(),
            Workload::Pod(uid) => {
                let of = PodReference {
                    uid: uid.clone(),
                    ..PodReference::default()
                };
                match me.attest_pod(&of).await {
                    Ok(Resolved::Pod { .. }) => return None,
                    Ok(Resolved::NotHere(why)) => why,
                    Err(why) => {
                        tracing::debug!("spiffe: is pod {uid} here? {why}");
                        return None;
                    }
                }
            }
        };
        Some(refuse(
            codes::STS_SPIFFE_0137,
            Code::NotFound,
            format!("the referenced {} has stopped: {why}", self.workload),
            "WORKLOAD_NOT_FOUND",
            None,
        ))
    }
}

/// `referenced(call)`: whom the request refers to, once the broker may use
/// that type of reference.
async fn referenced(
    call: &Call,
    reference: Option<wire::WorkloadReference>,
) -> Result<Arc<Referenced>, Fault> {
    let any = reference.and_then(|r| r.reference).unwrap_or_default();
    if any.type_url.is_empty() {
        return Err(no_reference());
    }
    let kind = match any.type_url.as_str() {
        PID => "pid",
        K8S => "k8s",
        _ => "",
    };
    let broker = &call.caller;
    let allowed = |name: &str| broker.broker_types.iter().any(|t| t == name);
    if !allowed("*") && (kind.is_empty() || !allowed(kind)) {
        return Err(refuse(
            codes::STS_SPIFFE_0135,
            Code::PermissionDenied,
            format!(
                "broker \"{}\" is not allowed to use reference type \"{}\"",
                broker.broker_id, any.type_url
            ),
            "",
            None,
        ));
    }
    let (workload, selectors) = match decode(&any)? {
        Named::Process(pid) => process(&call.spiffe, pid).await?,
        Named::Pod(of) => pod(&call.spiffe, of).await?,
    };
    let caller = Arc::new(Caller {
        brokered: true,
        broker_id: broker.broker_id.clone(),
        selectors,
        ..Caller::default()
    });
    Ok(Arc::new(Referenced { workload, caller }))
}

fn not_found(why: String, named: Option<(&str, String)>) -> Fault {
    refuse(
        codes::STS_SPIFFE_0137,
        Code::NotFound,
        why,
        "WORKLOAD_NOT_FOUND",
        named,
    )
}

/// `resolve()` for a process.
async fn process(
    me: &Arc<Spiffe>,
    pid: i32,
) -> Result<(Workload, Vec<Selector>), Fault> {
    let gone = |why: String| {
        let why = format!("the referenced process {pid} {why}");
        not_found(why, Some(("pid", pid.to_string())))
    };
    let seen = match Observed::referenced(pid, &me.proc_root()) {
        Ok(Some(seen)) => seen,
        Ok(None) => return Err(gone("does not exist".into())),
        Err(why) => return Err(not_attested(&why)),
    };
    let attested = me.attest(seen).await;
    let (process, selectors) = attested.map_err(|e| not_attested(&e))?;
    let selectors = selectors.map_err(|e| not_attested(&e))?;
    if let Some(changed) = process.changed() {
        return Err(gone(format!("is gone: {changed}")));
    }
    Ok((Workload::Process(process), selectors))
}

/// `resolve()` for a pod.
async fn pod(
    me: &Arc<Spiffe>,
    of: PodReference,
) -> Result<(Workload, Vec<Selector>), Fault> {
    match me.attest_pod(&of).await {
        Ok(Resolved::Pod { uid, values }) => {
            let of_k8s = |value| Selector::new("k8s", value);
            let selectors = values.into_iter().map(of_k8s).collect();
            Ok((Workload::Pod(uid), selectors))
        }
        Ok(Resolved::NotHere(why)) => {
            let named = (!of.uid.is_empty()).then_some(("uid", of.uid));
            Err(not_found(why, named))
        }
        Err(why) => Err(not_attested(&why)),
    }
}

/// `uniqueHints(svids)`: the first of each hint.
fn unique_hints<T>(svids: &mut Vec<T>, hint: impl Fn(&T) -> &str) {
    let mut seen = std::collections::HashSet::new();
    svids.retain(|one| {
        let hint = hint(one);
        hint.is_empty() || seen.insert(hint.to_string())
    });
}

fn x509_answer(
    mut issued: Issued,
    of: &Referenced,
) -> Result<wire::SubscribeToX509svidResponse, Fault> {
    unique_hints(&mut issued.svids, |one| &one.hint);
    if issued.svids.is_empty() {
        return Err(of.not_entitled());
    }
    let svid = |one: workload::X509svid| wire::X509svid {
        spiffe_id: one.spiffe_id,
        x509_svid: one.x509_svid,
        x509_svid_key: one.x509_svid_key,
        bundle: one.bundle,
        hint: one.hint,
    };
    Ok(wire::SubscribeToX509svidResponse {
        svids: issued.svids.into_iter().map(svid).collect(),
        crl: Vec::new(),
        federated_bundles: issued.federated_bundles,
    })
}

async fn x509_svids(
    call: Call,
    ask: wire::SubscribeToX509svidRequest,
) -> Result<
    (
        wire::SubscribeToX509svidResponse,
        Again<wire::SubscribeToX509svidResponse>,
    ),
    Fault,
> {
    let me = call.spiffe.clone();
    me.ready().await?;
    let of = referenced(&call, ask.reference).await?;
    let first = me.issue_x509(&of.caller).await?;
    let life = Arc::new(AtomicI64::new(first.shortest));
    let first = x509_answer(first, &of)?;
    let (spiffe, left) = (me.clone(), life.clone());
    let again = Again {
        period: Box::new(move || {
            spiffe.rotation_period(left.load(Ordering::Relaxed))
        }),
        build: Box::new(move || {
            let (me, of, life) = (me.clone(), of.clone(), life.clone());
            Box::pin(async move {
                if let Some(stopped) = of.stopped(&me).await {
                    return Ok(Next::End(stopped));
                }
                let next = me.issue_x509(&of.caller).await?;
                life.store(next.shortest, Ordering::Relaxed);
                Ok(match x509_answer(next, &of) {
                    Ok(answer) => Next::Message(answer),
                    Err(refused) => Next::End(refused),
                })
            })
        }),
    };
    Ok((first, again))
}

/// The two bundle streams, which differ in what they build.
async fn bundles<A, W>(
    call: Call,
    reference: Option<wire::WorkloadReference>,
    build: impl Fn(Arc<Spiffe>) -> W + Clone + Send + Sync + 'static,
    answer: fn(Bundles) -> A,
) -> Result<(A, Again<A>), Fault>
where
    A: Send + 'static,
    W: std::future::Future<Output = Result<Bundles, String>> + Send + 'static,
{
    let me = call.spiffe.clone();
    me.ready().await?;
    let of = referenced(&call, reference).await?;
    let first = answer(build(me.clone()).await?);
    let spiffe = me.clone();
    let again = Again {
        period: Box::new(move || spiffe.rotation_period(0)),
        build: Box::new(move || {
            let (me, of, build) = (me.clone(), of.clone(), build.clone());
            Box::pin(async move {
                if let Some(stopped) = of.stopped(&me).await {
                    return Ok(Next::End(stopped));
                }
                Ok(Next::Message(answer(build(me).await?)))
            })
        }),
    };
    Ok((first, again))
}

async fn jwt_svids(
    call: Call,
    ask: wire::FetchJwtsvidRequest,
) -> Result<wire::FetchJwtsvidResponse, Fault> {
    const MESSAGE: &str = "spiffe.broker.FetchJWTSVIDRequest";
    let me = call.spiffe.clone();
    me.ready().await?;
    let audiences = audiences_of(&ask.audience);
    if audiences.is_empty() {
        return Err(Fault::field(MESSAGE, "audience", "empty", None, ""));
    }
    let wanted = match ask.spiffe_id.trim() {
        "" => None,
        id => Some(SpiffeId::parse(id).map_err(|why| {
            Fault::field(MESSAGE, "spiffe_id", "malformed", None, &why)
        })?),
    };
    let of = referenced(&call, ask.reference).await?;
    let mut entries = me.entitled(&of.caller).await?;
    if let Some(id) = &wanted {
        entries.retain(|entry| entry.spiffe_id == id.id);
    }
    if entries.is_empty() {
        return Err(of.not_entitled());
    }
    let mut svids = me.issue_jwt(entries, audiences, &of.caller).await?;
    unique_hints(&mut svids, |one| &one.hint);
    let svid = |one: workload::Jwtsvid| wire::Jwtsvid {
        spiffe_id: one.spiffe_id,
        svid: one.svid,
        hint: one.hint,
    };
    Ok(wire::FetchJwtsvidResponse {
        svids: svids.into_iter().map(svid).collect(),
    })
}

/// The Broker API of whichever realm the call runs in.
pub struct BrokerApi(pub Arc<Spiffe>);

impl BrokerApi {
    fn method(&self, name: &'static str) -> Method {
        Method {
            spiffe: self.0.clone(),
            surface: Surface::Broker,
            name,
        }
    }
}

#[tonic::async_trait]
impl wire::api_server::Api for BrokerApi {
    type SubscribeToX509SVIDStream = Answers<wire::SubscribeToX509svidResponse>;
    type SubscribeToX509BundlesStream =
        Answers<wire::SubscribeToX509BundlesResponse>;
    type SubscribeToJWTBundlesStream =
        Answers<wire::SubscribeToJwtBundlesResponse>;

    async fn subscribe_to_x509svid(
        &self,
        request: Request<wire::SubscribeToX509svidRequest>,
    ) -> Result<Response<Self::SubscribeToX509SVIDStream>, Status> {
        self.method("SubscribeToX509SVID")
            .server_stream(request, x509_svids)
            .await
    }

    async fn subscribe_to_x509_bundles(
        &self,
        request: Request<wire::SubscribeToX509BundlesRequest>,
    ) -> Result<Response<Self::SubscribeToX509BundlesStream>, Status> {
        let run = |call, ask: wire::SubscribeToX509BundlesRequest| {
            let build =
                |me: Arc<Spiffe>| async move { me.x509_bundles().await };
            bundles(call, ask.reference, build, |bundles| {
                wire::SubscribeToX509BundlesResponse {
                    crl: Vec::new(),
                    bundles,
                }
            })
        };
        let method = self.method("SubscribeToX509Bundles");
        method.server_stream(request, run).await
    }

    async fn fetch_jwtsvid(
        &self,
        request: Request<wire::FetchJwtsvidRequest>,
    ) -> Result<Response<wire::FetchJwtsvidResponse>, Status> {
        self.method("FetchJWTSVID").unary(request, jwt_svids).await
    }

    async fn subscribe_to_jwt_bundles(
        &self,
        request: Request<wire::SubscribeToJwtBundlesRequest>,
    ) -> Result<Response<Self::SubscribeToJWTBundlesStream>, Status> {
        let run = |call, ask: wire::SubscribeToJwtBundlesRequest| {
            let build = |me: Arc<Spiffe>| async move { me.jwt_bundles().await };
            bundles(call, ask.reference, build, |bundles| {
                wire::SubscribeToJwtBundlesResponse { bundles }
            })
        };
        let method = self.method("SubscribeToJWTBundles");
        method.server_stream(request, run).await
    }
}
