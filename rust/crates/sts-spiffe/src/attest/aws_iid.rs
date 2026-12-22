// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `aws_iid` (`spiffe/spiffe_attestor_aws_iid.ts`): an EC2 instance identity
//! document signed by AWS for its region, for a running instance that passes
//! the block device check and, where the realm asks, belongs to its
//! organization and its EKS clusters.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::raw_sig::{
    public_key_from_spki, verify_pkcs7_signed_data, verify_raw_signature,
    RawFamily, RawHash, RawScheme,
};
use sts_pki::foreign::node_base64;
use sts_pki::x509::Certificate;

use super::{
    agent_from, object, quoted, selectors, template_of, Attested, Context,
    NodeAttestor, Refusal, Status,
};
use crate::js;
use crate::ports::{list, on, text, Clock, Settings, Trust};

/// How far apart the root device and the first network interface may have
/// been attached: further, and the disk was moved here from elsewhere.
const MAX_ATTACH_SECONDS: i64 = 60;
const ORG_DEFAULT_TTL_SECONDS: f64 = 180.0;
const ORG_MIN_TTL_SECONDS: f64 = 60.0;
const EKS_TTL_SECONDS: f64 = 30.0;
const REFRESH_RETRIES: u32 = 5;

/// Where a call is made and as whom.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AwsCall {
    pub region: String,
    /// The role to assume, session name `spire-server`; '' for the ambient
    /// credentials.
    pub role_arn: String,
    /// `spiffe.awsIidEndpoint`; '' for AWS's own.
    pub endpoint: String,
}

/// A network interface attached to an instance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interface {
    pub device_index: i64,
    /// Milliseconds since the epoch, `None` where AWS did not say.
    pub attached_ms: Option<i64>,
}

/// A block device of an instance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockDevice {
    pub device_name: String,
    /// Whether it is an EBS volume.
    pub ebs: bool,
    pub attached_ms: Option<i64>,
}

/// An EC2 instance, what is read of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Instance {
    pub tags: Vec<(String, String)>,
    /// Security groups: id and name.
    pub security_groups: Vec<(String, String)>,
    /// The instance profile's ARN, or ''.
    pub profile_arn: String,
    pub root_device_type: String,
    pub root_device_name: String,
    /// The interfaces that have an attachment.
    pub interfaces: Vec<Interface>,
    pub block_devices: Vec<BlockDevice>,
}

/// An account of an organization.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    pub status: String,
}

/// AWS, as `aws_iid` asks it. Each method answers every page.
#[async_trait]
pub trait AwsApi: Send + Sync {
    /// `DescribeInstances` for one id, filtered to `pending` and `running`:
    /// the instances of each reservation.
    async fn describe_instance(
        &self,
        at: &AwsCall,
        instance_id: &str,
    ) -> Result<Vec<Vec<Instance>>, String>;
    /// `ListAccounts` of the organization the role is in.
    async fn accounts(&self, at: &AwsCall) -> Result<Vec<Account>, String>;
    /// The ids of the instances in every auto scaling group of every node
    /// group of these EKS clusters.
    async fn eks_instances(
        &self,
        at: &AwsCall,
        clusters: &[String],
    ) -> Result<HashSet<String>, String>;
    /// `GetInstanceProfile`: the ARNs of its roles.
    async fn instance_profile_roles(
        &self,
        at: &AwsCall,
        name: &str,
    ) -> Result<Vec<String>, String>;
}

struct Members {
    ids: HashSet<String>,
    until_ms: i64,
    retries: u32,
}

/// A set of members, read again when it is old and, a few times, when it
/// does not hold who is asked about.
#[derive(Default)]
struct MemberCache(Mutex<BTreeMap<String, Members>>);

impl MemberCache {
    async fn holds<F>(
        &self,
        key: &str,
        id: &str,
        ttl_seconds: f64,
        now: i64,
        load: impl FnOnce() -> F,
    ) -> Result<bool, String>
    where
        F: Future<Output = Result<HashSet<String>, String>>,
    {
        let lock = || self.0.lock().unwrap_or_else(PoisonError::into_inner);
        {
            let mut held = lock();
            // What is old is read again, so nothing old is kept.
            held.retain(|_, entry| entry.until_ms >= now);
            if let Some(entry) = held.get_mut(key) {
                if entry.ids.contains(id) {
                    return Ok(true);
                }
                if entry.retries == 0 {
                    return Ok(false);
                }
                entry.retries -= 1;
            }
        }
        let ids = load().await?;
        let found = ids.contains(id);
        let mut held = lock();
        match held.get_mut(key) {
            Some(entry) => entry.ids = ids,
            None => {
                let entry = Members {
                    ids,
                    until_ms: now + (ttl_seconds * 1000.0) as i64,
                    retries: REFRESH_RETRIES,
                };
                held.insert(key.to_string(), entry);
            }
        }
        Ok(found)
    }
}

/// `spiffe.awsIidVerifyOrganization`, read.
struct Organization {
    accounts: Option<HashSet<String>>,
    management_account: String,
    role: String,
    region: String,
    ttl_seconds: f64,
    /// The configuration itself: what the cache is keyed by.
    text: String,
}

/// `orgConfig()`.
fn organization(
    settings: &dyn Settings,
) -> Result<Option<Organization>, String> {
    let raw = text(settings, "spiffe.awsIidVerifyOrganization");
    let raw = js::trim(&raw);
    if raw.is_empty() {
        return Ok(None);
    }
    let parsed: Json = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let said = |member: &str| js::text_or_empty(&parsed[member]);
    let (management_account, role) =
        (said("managementAccountId"), said("assumeOrgRole"));
    let accounts = match parsed["accountList"].as_array() {
        Some(list) => {
            if !management_account.is_empty() || !role.is_empty() {
                return Err("accountList is mutually exclusive with \
                            managementAccountId and assumeOrgRole"
                    .into());
            }
            let ids: HashSet<String> =
                list.iter().map(|id| js::string(Some(id))).collect();
            let whole = |id: &&String| {
                id.len() != 12 || !id.bytes().all(|b| b.is_ascii_digit())
            };
            if let Some(id) = ids.iter().find(whole) {
                return Err(format!(
                    "invalid account id \"{id}\" in accountList, expected a \
                     12-digit AWS account id"
                ));
            }
            Some(ids)
        }
        None if management_account.is_empty() || role.is_empty() => {
            return Err("managementAccountId and assumeOrgRole are both \
                        required, or accountList instead"
                .into())
        }
        None => None,
    };
    let ttl_seconds = match parsed.get("orgAccountMapTtl") {
        None => ORG_DEFAULT_TTL_SECONDS,
        some => js::number(some),
    };
    if ttl_seconds.is_nan() || ttl_seconds < ORG_MIN_TTL_SECONDS {
        return Err(format!(
            "orgAccountMapTtl must be at least {ORG_MIN_TTL_SECONDS} seconds"
        ));
    }
    let region = match parsed.get("managementAccountRegion") {
        None => "us-west-2".to_string(),
        some => js::string(some),
    };
    Ok(Some(Organization {
        accounts,
        management_account,
        role,
        region,
        ttl_seconds,
        text: raw.to_string(),
    }))
}

/// `blockDeviceProblem()`.
fn block_device_problem(instance: &Instance) -> Option<String> {
    let Some(interface) =
        instance.interfaces.iter().find(|one| one.device_index == 0)
    else {
        return Some(
            "the EC2 instance network interface with device index 0 is \
             inaccessible"
                .into(),
        );
    };
    if instance.root_device_type == "instance-store" {
        return None;
    }
    let root = instance
        .block_devices
        .iter()
        .find(|one| one.device_name == instance.root_device_name)
        .filter(|one| one.ebs);
    let Some(root) = root else {
        return Some(format!(
            "failed to locate the root device block mapping with name \"{}\"",
            instance.root_device_name
        ));
    };
    let (Some(a), Some(b)) = (interface.attached_ms, root.attached_ms) else {
        return Some(
            "failed checking the disparity device attach times: AWS did not \
             say when the root BlockDeviceMapping and NetworkInterface[0] \
             were attached"
                .into(),
        );
    };
    let apart = (a.div_euclid(1000) - b.div_euclid(1000)).abs();
    (apart > MAX_ATTACH_SECONDS).then(|| {
        format!(
            "failed checking the disparity device attach times, root \
             BlockDeviceMapping and NetworkInterface[0] attach times differ \
             by {apart} seconds"
        )
    })
}

/// The name in an instance profile's ARN.
fn profile_name(arn: &str) -> Option<&str> {
    let resource = arn.splitn(6, ':').nth(5)?;
    let at = resource.find("instance-profile")?;
    let rest = resource[at + "instance-profile".len()..]
        .strip_prefix(['/', ':'])
        .filter(|rest| !rest.is_empty())?;
    rest.rsplit('/').next()
}

/// `AwsIidAttestor`.
pub struct AwsIid {
    settings: Arc<dyn Settings>,
    clock: Arc<dyn Clock>,
    trust: Arc<dyn Trust>,
    api: Option<Arc<dyn AwsApi>>,
    organizations: MemberCache,
    clusters: MemberCache,
}

/// The identity document, once its signature was believed.
struct Document {
    account: String,
    region: String,
    instance: String,
    image: String,
    zone: String,
}

impl AwsIid {
    /// The attestor; `api` is `None` in a build with no AWS client.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<dyn Settings>,
        clock: Arc<dyn Clock>,
        trust: Arc<dyn Trust>,
        api: Option<Arc<dyn AwsApi>>,
    ) -> AwsIid {
        AwsIid {
            settings,
            clock,
            trust,
            api,
            organizations: MemberCache::default(),
            clusters: MemberCache::default(),
        }
    }

    /// The document of a payload, signed by AWS's certificate for the
    /// region it names.
    ///
    /// CPU work: one RSA verification.
    fn document(&self, payload: &[u8]) -> Result<Document, Refusal> {
        let bad = |code, why: String| {
            Refusal::new(code, Status::InvalidArgument, why)
        };
        let internal = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0099, Status::Internal, why)
        };
        let read = object(payload).and_then(|data| {
            let said = js::text_or_empty(&data["document"]);
            object(said.as_bytes()).map(|doc| (data, said, doc))
        });
        let Some((data, said, doc)) = read else {
            return Err(bad(
                codes::STS_SPIFFE_0086,
                "failed to unmarshal the attestation data or the IID".into(),
            ));
        };
        let rsa2048 = js::truthy(&data["rsa2048"]);
        let signature = js::text_or_empty(
            &data[if rsa2048 { "rsa2048" } else { "signature" }],
        );
        if signature.is_empty() {
            return Err(bad(
                codes::STS_SPIFFE_0086,
                "instance identity cryptographic signature is required".into(),
            ));
        }
        let region = js::text_or_empty(&doc["region"]);
        let named = quoted(&doc["region"]);
        let certificate = self
            .trust
            .aws_iid_certificate(&region, rsa2048)
            .map_err(|why| {
                internal(format!(
                    "the AWS CA certificate for region \"{named}\" is \
                     refused: {why}"
                ))
            })?
            .ok_or_else(|| {
                internal(format!(
                    "failed to load the AWS CA certificate for region \
                     \"{named}\": unsupported region"
                ))
            })?;
        let signature = node_base64(&signature);
        let refused = if rsa2048 {
            match verify_pkcs7_signed_data(
                &signature,
                std::slice::from_ref(&certificate),
            ) {
                // The certificate AWS signs with is the one the region is
                // pinned to, not one the message brought along.
                Ok(signed) if signed.signer_der != certificate => Some(
                    "failed verification of instance identity cryptographic \
                     signature: it was not made with the region's AWS \
                     certificate"
                        .to_string(),
                ),
                Ok(signed) if signed.content != said.as_bytes() => Some(
                    "instance identity document does not match the verified \
                     PKCS7 content"
                        .to_string(),
                ),
                Ok(_) => None,
                Err(why) => Some(format!(
                    "failed verification of instance identity cryptographic \
                     signature: {why}"
                )),
            }
        } else {
            let holds = Certificate::from_der(&certificate).is_ok_and(|cert| {
                verify_raw_signature(
                    &RawScheme::new(RawFamily::RsaPkcs1, Some(RawHash::Sha256)),
                    &public_key_from_spki(&cert.spki),
                    said.as_bytes(),
                    &signature,
                )
            });
            (!holds).then(|| {
                "failed to verify the cryptographic signature".to_string()
            })
        };
        if let Some(why) = refused {
            return Err(bad(codes::STS_SPIFFE_0107, why));
        }
        Ok(Document {
            account: js::text_or_empty(&doc["accountId"]),
            region,
            instance: js::text_or_empty(&doc["instanceId"]),
            image: js::text_or_empty(&doc["imageId"]),
            zone: js::text_or_empty(&doc["availabilityZone"]),
        })
    }

    /// Whether the account is one of the organization's, and active.
    async fn in_organization(
        &self,
        api: &dyn AwsApi,
        org: &Organization,
        partition: &str,
        endpoint: &str,
        account: &str,
    ) -> Result<bool, String> {
        if let Some(accounts) = &org.accounts {
            return Ok(accounts.contains(account));
        }
        let at = AwsCall {
            region: org.region.clone(),
            role_arn: format!(
                "arn:{partition}:iam::{}:role/{}",
                org.management_account, org.role
            ),
            endpoint: endpoint.to_string(),
        };
        let key = json!([org.text, at.role_arn, endpoint]).to_string();
        let now = self.clock.now_ms();
        self.organizations
            .holds(&key, account, org.ttl_seconds, now, || async {
                let accounts = api.accounts(&at).await?;
                Ok(accounts
                    .into_iter()
                    .filter(|one| one.status == "ACTIVE")
                    .map(|one| one.id)
                    .filter(|id| !id.is_empty())
                    .collect())
            })
            .await
    }

    async fn check_members(
        &self,
        api: &dyn AwsApi,
        org: Option<&Organization>,
        partition: &str,
        at: &AwsCall,
        doc: &Document,
    ) -> Result<(), Refusal> {
        let internal =
            |code, why: String| Refusal::new(code, Status::Internal, why);
        if let Some(org) = org {
            let account = &doc.account;
            let member = self
                .in_organization(api, org, partition, &at.endpoint, account)
                .await
                .map_err(|why| {
                    internal(
                        codes::STS_SPIFFE_0099,
                        format!(
                            "failed aws ec2 attestation, issue while \
                             verifying if nodes account id: {account} belong \
                             to org: {why}"
                        ),
                    )
                })?;
            if !member {
                return Err(internal(
                    codes::STS_SPIFFE_0108,
                    format!(
                        "failed aws ec2 attestation, nodes account id: \
                         {account} is not part of configured organization or \
                         doesn't have ACTIVE status"
                    ),
                ));
            }
        }
        let clusters = list(&*self.settings, "spiffe.awsIidEksClusterNames");
        if clusters.is_empty() {
            return Ok(());
        }
        let id = &doc.instance;
        let key =
            json!([doc.account, at.region, at.role_arn, at.endpoint, clusters])
                .to_string();
        let now = self.clock.now_ms();
        let member = self
            .clusters
            .holds(&key, id, EKS_TTL_SECONDS, now, || {
                api.eks_instances(at, &clusters)
            })
            .await
            .map_err(|why| {
                internal(
                    codes::STS_SPIFFE_0099,
                    format!(
                        "failed aws eks attestation, issue while verifying if \
                         nodes id: {id} belong to cluster: {why}"
                    ),
                )
            })?;
        if !member {
            return Err(internal(
                codes::STS_SPIFFE_0108,
                format!(
                    "failed aws eks attestation, nodes id: {id} is not part \
                     of configured EKS cluster"
                ),
            ));
        }
        Ok(())
    }

    /// What the instances' own records say.
    async fn instance_selectors(
        &self,
        api: &dyn AwsApi,
        at: &AwsCall,
        reservations: &[Vec<Instance>],
    ) -> Result<BTreeSet<String>, Refusal> {
        let internal = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0099, Status::Internal, why)
        };
        let profiles = !on(
            &*self.settings,
            "spiffe.awsIidDisableInstanceProfileSelectors",
        );
        let mut values = BTreeSet::new();
        for one in reservations.iter().flatten() {
            for (key, value) in &one.tags {
                values.insert(format!("tag:{key}:{value}"));
            }
            for (id, name) in &one.security_groups {
                values.insert(format!("sg:id:{id}"));
                values.insert(format!("sg:name:{name}"));
            }
            if !profiles || one.profile_arn.is_empty() {
                continue;
            }
            let name = profile_name(&one.profile_arn).ok_or_else(|| {
                internal("arn is not for an instance profile".into())
            })?;
            let roles =
                api.instance_profile_roles(at, name).await.map_err(|why| {
                    internal(format!("failed to get intance profile: {why}"))
                })?;
            for role in roles.iter().filter(|role| !role.is_empty()) {
                values.insert(format!("iamrole:{role}"));
            }
        }
        Ok(values)
    }
}

#[async_trait]
impl NodeAttestor for AwsIid {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "aws_iid"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "An EC2 instance identity document signed by AWS for its region, for \
         a running instance that passes the block device check; once per \
         instance."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let s = &*self.settings;
        let template_text = text(s, "spiffe.awsIidAgentPathTemplate");
        let configured = template_of(
            &template_text,
            "/{{ .PluginName }}/{{ .AccountID }}/{{ .Region }}/\
             {{ .InstanceID }}",
        )
        .and_then(|template| Ok((template, organization(s)?)));
        let (template, org) = configured.map_err(|why| {
            Refusal::new(
                codes::STS_SPIFFE_0085,
                Status::FailedPrecondition,
                format!(
                    "aws_iid is not configured in this realm: {}.",
                    why.trim_end_matches('.')
                ),
            )
        })?;
        let api = self.api.as_deref().ok_or_else(|| {
            Refusal::new(
                codes::STS_SPIFFE_0106,
                Status::FailedPrecondition,
                "aws_iid calls EC2, and this build has no AWS client.",
            )
        })?;
        let doc = self.document(ctx.payload)?;
        let partition = js::string(Some(&s.value("spiffe.awsIidPartition")));
        let role = text(s, "spiffe.awsIidAssumeRole");
        let at = AwsCall {
            region: doc.region.clone(),
            role_arn: if role.is_empty() {
                String::new()
            } else {
                format!("arn:{partition}:iam::{}:role/{role}", doc.account)
            },
            endpoint: text(s, "spiffe.awsIidEndpoint"),
        };
        self.check_members(api, org.as_ref(), &partition, &at, &doc)
            .await?;
        let internal =
            |code, why: String| Refusal::new(code, Status::Internal, why);
        let reservations = api
            .describe_instance(&at, &doc.instance)
            .await
            .map_err(|why| {
                internal(
                    codes::STS_SPIFFE_0099,
                    format!("failed to describe instance: {why}"),
                )
            })?;
        let instance = reservations.first().and_then(|r| r.first());
        let trusted =
            list(s, "spiffe.awsIidLocalValidAccountIds").contains(&doc.account);
        let check_block = !trusted && !on(s, "spiffe.awsIidSkipBlockDevice");
        let needed = check_block || template_text.contains(".Tags");
        if needed && instance.is_none() {
            return Err(internal(
                codes::STS_SPIFFE_0099,
                format!(
                    "failed to query AWS via describe-instances: returned no \
                     {}",
                    if reservations.is_empty() {
                        "reservations"
                    } else {
                        "instances"
                    }
                ),
            ));
        }
        let problem = instance
            .filter(|_| check_block)
            .and_then(block_device_problem);
        if let Some(problem) = problem {
            return Err(internal(
                codes::STS_SPIFFE_0109,
                format!("failed aws ec2 attestation: {problem}"),
            ));
        }
        let tags: Map<String, Json> = instance
            .into_iter()
            .flat_map(|one| &one.tags)
            .map(|(key, value)| (key.clone(), json!(value)))
            .collect();
        let data = json!({
            "PluginName": self.kind(), "AccountID": doc.account,
            "Region": doc.region, "InstanceID": doc.instance,
            "TrustDomain": "", "Tags": tags,
        });
        let agent_id = agent_from(&template, ctx.trust_domain, &data)
            .ok_or_else(|| {
                internal(
                    codes::STS_SPIFFE_0095,
                    "failed to create spiffe ID from the agent path template"
                        .into(),
                )
            })?;
        let mut values =
            self.instance_selectors(api, &at, &reservations).await?;
        values.insert(format!("account_id:{}", doc.account));
        values.insert(format!("image:id:{}", doc.image));
        values.insert(format!("instance:id:{}", doc.instance));
        values.insert(format!("region:{}", doc.region));
        values.insert(format!("az:{}", doc.zone));
        let mut values: Vec<String> = values.into_iter().collect();
        js::sort(&mut values);
        Ok(Attested {
            agent_id,
            selectors: selectors(self.kind(), values),
            can_reattest: false,
            method: "agent attestation (aws_iid)".into(),
            note: format!(
                "attested by an AWS-signed instance identity document for \
                 {}/{}/{}",
                doc.account, doc.region, doc.instance
            ),
            evidence: None,
        })
    }
}
