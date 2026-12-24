// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `azure_imds` (`spiffe/spiffe_attestor_azure_imds.ts`): an Azure attested
//! document carrying this server's nonce, signed under the Azure roots, for
//! a configured tenant and subscription.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::raw_sig::verify_pkcs7_signed_data;
use sts_pki::der;
use sts_pki::fields::certificate_facts;
use sts_pki::foreign::{certificate_bundle, node_base64};
use sts_pki::path::Entry;
use sts_pki::x509::Certificate;
use url::Url;

use super::{
    agent_from, object, quoted, selectors, template_of, Attested, Context,
    NodeAttestor, Refusal, Status,
};
use crate::js;
use crate::ports::{
    list, text, Outbound, OutboundAsk, PathAsk, Random, Settings, Trust,
};

const ALPHANUMERIC: &str =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const AUTHORITY_INFO_ACCESS: &str = "1.3.6.1.5.5.7.1.1";
const CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";

/// How a tenant's own application signs in to Azure.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenAuth {
    pub app_id: String,
    /// The file holding the client assertion, read again, through
    /// `Deployment::read_named_file`, whenever one is wanted.
    pub token_path: String,
}

/// Who Azure is asked as.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AzureCredential {
    pub tenant_id: String,
    /// `None` for the ambient credential.
    pub token_auth: Option<TokenAuth>,
}

/// Azure, as `azure_imds` asks it.
#[async_trait]
pub trait AzureApi: Send + Sync {
    /// A Resource Graph query over one subscription, rows as objects;
    /// nothing where the answer's `totalRecords` is 0.
    async fn graph(
        &self,
        credential: &AzureCredential,
        query: &str,
        subscription: &str,
    ) -> Result<Vec<Json>, String>;
    /// Every VM of a scale set, in the compute SDK's member names.
    async fn scale_set_vms(
        &self,
        credential: &AzureCredential,
        subscription: &str,
        resource_group: &str,
        scale_set: &str,
    ) -> Result<Vec<Json>, String>;
}

/// `AzureImdsAttestor`.
pub struct AzureImds {
    settings: Arc<dyn Settings>,
    random: Arc<dyn Random>,
    trust: Arc<dyn Trust>,
    outbound: Arc<dyn Outbound>,
    api: Option<Arc<dyn AzureApi>>,
    /// Tenant ids by the URL they were looked up at.
    // realm: holds nothing of a realm.
    tenant_ids: Mutex<BTreeMap<String, String>>,
}

/// A list in a tenant's configuration, empty where there is none.
fn entries(tenant: &Json, member: &str) -> Result<Vec<String>, String> {
    match &tenant[member] {
        Json::Array(list) => Ok(list.iter().map(js::text_or_empty).collect()),
        other if !js::truthy(other) => Ok(Vec::new()),
        _ => Err(format!("{member} is not a list")),
    }
}

/// `tenants()`.
fn tenants(settings: &dyn Settings) -> Result<Map<String, Json>, String> {
    let raw = text(settings, "spiffe.azureImdsTenants");
    let none = || {
        "configuration must have at least one tenant \
         (spiffe.azureImdsTenants)"
            .to_string()
    };
    let raw = js::trim(&raw);
    if raw.is_empty() {
        return Err(none());
    }
    let parsed: Json = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let Json::Object(tenants) = parsed else {
        return Err(none());
    };
    if tenants.is_empty() {
        return Err(none());
    }
    for (domain, one) in &tenants {
        let bad =
            |why: &str| format!("misconfigured tenant \"{domain}\": {why}");
        let auth = &one["tokenAuth"];
        if js::truthy(auth)
            && !(js::truthy(&auth["tokenPath"]) && js::truthy(&auth["appId"]))
        {
            return Err(bad("tokenAuth needs tokenPath and appId"));
        }
        entries(one, "allowedVmTags").map_err(|why| bad(&why))?;
        let restricted =
            entries(one, "restrictToSubscriptions").map_err(|why| bad(&why))?;
        if restricted.iter().any(|sub| js::trim(sub).is_empty()) {
            return Err(bad(
                "restrictToSubscriptions entries must be non-empty",
            ));
        }
    }
    Ok(tenants)
}

/// `new URL(text).host`, '' for what is no URL.
fn host_of(text: &str) -> String {
    let Ok(url) = Url::parse(text) else {
        return String::new();
    };
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        (None, _) => String::new(),
    }
}

/// The first CA Issuers URL of a certificate.
fn ca_issuers(certificate: &Certificate) -> Option<String> {
    let access = certificate
        .extensions
        .iter()
        .find(|one| one.oid == AUTHORITY_INFO_ACCESS)?;
    let descriptions = der::children(der::read(&access.value)?.content)?;
    descriptions.iter().find_map(|one| {
        let parts = der::children(one.content)?;
        let [method, location] = parts.as_slice() else {
            return None;
        };
        (der::oid_string(method.content).as_deref() == Some(CA_ISSUERS)
            && location.class == 2
            && location.number == 6)
            .then(|| String::from_utf8_lossy(location.content).into_owned())
    })
}

/// Why a document is refused, and whether for not reaching Azure.
struct Unvalidated {
    unreachable: bool,
    why: String,
}

impl From<String> for Unvalidated {
    fn from(why: String) -> Unvalidated {
        Unvalidated {
            unreachable: false,
            why,
        }
    }
}

impl From<&str> for Unvalidated {
    fn from(why: &str) -> Unvalidated {
        why.to_string().into()
    }
}

/// What is read of a virtual machine.
struct Machine {
    record: Json,
    resource_group: String,
    interfaces: Vec<Json>,
}

impl AzureImds {
    /// The attestor; `api` is `None` in a build with no Azure client.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        settings: Arc<dyn Settings>,
        random: Arc<dyn Random>,
        trust: Arc<dyn Trust>,
        outbound: Arc<dyn Outbound>,
        api: Option<Arc<dyn AzureApi>>,
    ) -> AzureImds {
        AzureImds {
            settings,
            random,
            trust,
            outbound,
            api,
            tenant_ids: Mutex::default(),
        }
    }

    /// `tenantIdOf()`.
    async fn tenant_id(
        &self,
        domain: &str,
        tenant: &Json,
    ) -> Result<String, String> {
        if js::truthy(&tenant["tenantId"]) {
            return Ok(js::string(Some(&tenant["tenantId"])));
        }
        let url = format!(
            "{}/{}/.well-known/openid-configuration",
            text(&*self.settings, "spiffe.azureImdsDiscoveryUrl")
                .trim_end_matches('/'),
            js::encode_uri_component(domain)
        );
        let lock = || {
            self.tenant_ids
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        if let Some(id) = lock().get(&url) {
            return Ok(id.clone());
        }
        let answer = self
            .outbound
            .request(&url, OutboundAsk::default())
            .await
            .map_err(|why| format!("failed to fetch tenant ID: {why}"))?;
        let parsed: Json =
            serde_json::from_slice(&answer.body).map_err(|e| e.to_string())?;
        let issuer = js::text_or_empty(&parsed["issuer"]);
        let id = issuer
            .strip_prefix("https://sts.windows.net/")
            .and_then(|rest| rest.strip_suffix('/'))
            .filter(|id| !id.is_empty() && !id.contains('/'))
            .ok_or_else(|| format!("malformed tenant ID: \"{issuer}\""))?;
        lock().insert(url, id.to_string());
        Ok(id.to_string())
    }

    /// `validatedContent()`: what the document says, once its signer chains
    /// to an Azure root and is a metadata host's.
    ///
    /// CPU work: one RSA verification and a certificate path.
    async fn validated(&self, document: &Json) -> Result<Json, Unvalidated> {
        let s = &*self.settings;
        if !js::truthy(&document["signature"]) {
            return Err("missing signature in attested document".into());
        }
        let signature = node_base64(&js::string(Some(&document["signature"])));
        let signed = verify_pkcs7_signed_data(&signature, &[])
            .map_err(|why| format!("signature verification failed: {why}"))?;
        let signer = Certificate::from_der(&signed.signer_der)
            .map_err(|e| e.to_string())?;
        let failed = |why: String| {
            Unvalidated::from(format!(
                "failed to get intermediate certificate: {why}"
            ))
        };
        let url = ca_issuers(&signer).ok_or_else(|| {
            failed("no CA Issuers URL found in certificate".into())
        })?;
        let allowed_host = text(s, "spiffe.azureImdsIntermediateHost");
        let host = host_of(&url);
        if host.is_empty() || host != allowed_host {
            return Err(failed(format!(
                "CA Issuers URL host \"{host}\" does not match expected value \
                 \"{allowed_host}\""
            )));
        }
        let ask = OutboundAsk {
            headers: vec![("Accept", "*/*".into())],
            signed_artifact: true,
            ..OutboundAsk::default()
        };
        let fetched =
            self.outbound.request(&url, ask).await.map_err(|why| {
                Unvalidated {
                    unreachable: true,
                    why: format!(
                        "failed to fetch intermediate certificate: {why}"
                    ),
                }
            })?;
        let intermediate = Entry::from_der(&fetched.body)
            .or_else(|| {
                let pem = String::from_utf8_lossy(&fetched.body);
                certificate_bundle(&pem).0.into_iter().next()
            })
            .ok_or("failed to parse intermediate certificate")?;
        let domains = list(s, "spiffe.azureImdsAllowedMetadataDomains");
        let names = certificate_facts(&signed.signer_der)?.san.dns;
        let ours = names.iter().any(|name| {
            domains.iter().any(|base| {
                name.strip_suffix(base.as_str())
                    .is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))
            })
        });
        if !ours {
            return Err(format!(
                "signing certificate validation failed: certificate does not \
                 have any valid domain in SAN (found SANs=[{}], allowed \
                 domains=[{}])",
                names.join(" "),
                domains.join(" ")
            )
            .into());
        }
        let mut roots = self.trust.azure_imds_roots();
        let configured = self.trust.configured_pems("spiffe-attestation-azure");
        let (configured, _) = certificate_bundle(&configured.join("\n"));
        roots.extend(configured.into_iter().map(|one| one.der));
        self.trust
            .path(
                &signed.signer_der,
                &[intermediate.der],
                &roots,
                PathAsk::default(),
            )
            .await
            .map_err(|why| {
                format!(
                    "certificate chain validation failed: unable to verify \
                     signing certificate against root CAs: {why}"
                )
            })?;
        Ok(serde_json::from_slice(&signed.content)
            .map_err(|e| e.to_string())?)
    }

    /// The machine the document names, as Azure describes it.
    async fn machine(
        &self,
        api: &dyn AzureApi,
        credential: &AzureCredential,
        scale_set: &str,
        vm_id: &str,
        subscription: &str,
    ) -> Result<Machine, String> {
        if scale_set.is_empty() {
            let query = MACHINE.replace("{vm}", vm_id);
            let rows = api.graph(credential, &query, subscription).await?;
            let row = match rows.as_slice() {
                [one] => one.clone(),
                [] => return Err("resource not found".into()),
                _ => {
                    return Err(
                        "expected one result for resource at most".into()
                    )
                }
            };
            let query = INTERFACES.replace("{id}", &quoted(&row["id"]));
            return Ok(Machine {
                interfaces: api.graph(credential, &query, subscription).await?,
                resource_group: quoted(&row["resourceGroup"]),
                record: row,
            });
        }
        let query = SCALE_SET.replace("{name}", scale_set);
        let rows = api.graph(credential, &query, subscription).await?;
        let info = rows.first().ok_or("resource not found")?;
        let resource_group = quoted(&info["resourceGroup"]);
        let record = api
            .scale_set_vms(credential, subscription, &resource_group, scale_set)
            .await?
            .into_iter()
            .find(|one| one["vmId"] == vm_id)
            .ok_or_else(|| format!("VMSS instance \"{vm_id}\" not found"))?;
        Ok(Machine {
            interfaces: scale_set_interfaces(&record),
            resource_group,
            record,
        })
    }
}

const SCALE_SET: &str = "resources | where type =~ \
    'microsoft.compute/virtualmachinescalesets' | where name == '{name}' | \
    project id, name, location, resourceGroup, subscriptionId";

const MACHINE: &str = "resources | where type =~ \
    'microsoft.compute/virtualmachines' | where properties.vmId == '{vm}' | \
    project id, name, location, tags, vmId = properties.vmId, resourceGroup";

const INTERFACES: &str = "Resources | where type == \
    \"microsoft.network/networkinterfaces\" | where \
    tolower(properties.virtualMachine.id) == tolower(\"{id}\") | mv-expand \
    ipConfig = properties.ipConfigurations | extend subnetId = \
    tostring(ipConfig.properties.subnet.id) | extend vnetName = \
    extract(@\"virtualNetworks/([^/]+)\", 1, subnetId) | extend subnetName = \
    extract(@\"subnets/([^/]+)$\", 1, subnetId) | extend subnetObj = \
    bag_pack(\"vnet\", vnetName, \"name\", subnetName) | extend nsgId = \
    tostring(properties.networkSecurityGroup.id) | extend nsgRg = \
    extract(@\"resourceGroups/([^/]+)\",1,nsgId) | extend nsgName = \
    extract(@\"networkSecurityGroups/([^/]+)\",1,nsgId) | extend \
    securityGroup = bag_pack(\"resourceGroup\", nsgRg, \"name\",nsgName) | \
    summarize subnets = make_list(subnetObj) by id, name, resourceGroup, \
    securityGroup_str = tostring(securityGroup) | project name, \
    resourceGroup, subnets, securityGroup = todynamic(securityGroup_str)";

static GROUP_ID: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^/subscriptions/[^/]+/resourceGroups/([^/]+)/providers/",
        r"Microsoft\.Network/networkSecurityGroups/([^/]+)$"
    ))
    .ok()
});

static SUBNET_ID: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/",
        r"Microsoft\.Network/virtualNetworks/([^/]+)/subnets/([^/]+)$"
    ))
    .ok()
});

/// `vmssInterfaces()`: a scale set VM's interfaces, in the shape the graph
/// answers a plain one's.
fn scale_set_interfaces(vm: &Json) -> Vec<Json> {
    let split = |pattern: &Option<Regex>, id: &Json| {
        let id = js::text_or_empty(id);
        let found = pattern.as_ref()?.captures(&id)?;
        Some((found[1].to_string(), found[2].to_string()))
    };
    vm["networkProfileConfiguration"]["networkInterfaceConfigurations"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|one| {
            let group =
                match split(&GROUP_ID, &one["networkSecurityGroup"]["id"]) {
                    Some((group, name)) => {
                        json!({ "resourceGroup": group, "name": name })
                    }
                    None => json!({}),
                };
            let subnets: Vec<Json> = one["ipConfigurations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|ip| split(&SUBNET_ID, &ip["subnet"]["id"]))
                .map(|(vnet, name)| json!({ "vnet": vnet, "name": name }))
                .collect();
            json!({ "subnets": subnets, "securityGroup": group })
        })
        .collect()
}

/// The selectors of a machine, sorted.
fn machine_selectors(
    machine: &Machine,
    tags: &[String],
    scale_set: &str,
    subscription: &str,
) -> Vec<String> {
    let record = &machine.record;
    let mut values = vec![
        format!("subscription-id:{subscription}"),
        format!("vm-name:{}", quoted(&record["name"])),
        format!("vm-location:{}", quoted(&record["location"])),
        format!("resource-group:{}", machine.resource_group),
    ];
    if !scale_set.is_empty() {
        values.push(format!("vmss-name:{scale_set}"));
    }
    for tag in tags {
        let value = &record["tags"][tag.as_str()];
        if !value.is_null() {
            values.push(format!("vm-tag:{tag}:{}", js::string(Some(value))));
        }
    }
    for one in &machine.interfaces {
        let group = js::text_or_empty(&one["securityGroup"]["resourceGroup"]);
        let name = js::text_or_empty(&one["securityGroup"]["name"]);
        if !group.is_empty() || !name.is_empty() {
            values.push(format!("network-security-group:{group}:{name}"));
        }
        for subnet in one["subnets"].as_array().into_iter().flatten() {
            let vnet = quoted(&subnet["vnet"]);
            values.push(format!("virtual-network:{vnet}"));
            values.push(format!(
                "virtual-network-subnet:{vnet}:{}",
                quoted(&subnet["name"])
            ));
        }
    }
    js::sort(&mut values);
    values.dedup();
    values
}

/// 8-4-4-4-12 hexadecimal digits.
fn is_uuid(text: &str) -> bool {
    let groups: Vec<&str> = text.split('-').collect();
    groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A scale set's name as Azure allows one: nothing in it can end the query
/// it is written into.
fn is_scale_set_name(name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric();
    name.len() <= 64
        && name.chars().all(|c| word(c) || "._-".contains(c))
        && name.starts_with(word)
        && name.ends_with(|c: char| word(c) || c == '_')
}

#[async_trait]
impl NodeAttestor for AzureImds {
    // A hot path, a constant: no span.
    fn kind(&self) -> &'static str {
        "azure_imds"
    }

    // A hot path, a constant: no span.
    fn verifies(&self) -> &'static str {
        "An Azure attested document carrying this server's nonce, signed \
         under the Azure roots, for a configured tenant and subscription; \
         once per VM."
    }

    #[tracing::instrument(level = "debug", skip_all)]
    async fn attest(&self, ctx: &Context<'_>) -> Result<Attested, Refusal> {
        let s = &*self.settings;
        let configured = tenants(s).and_then(|tenants| {
            let template = template_of(
                &text(s, "spiffe.azureImdsAgentPathTemplate"),
                "/{{ .PluginName }}/{{ .TenantID }}/{{ .SubscriptionID }}/\
                 {{ .VMID }}",
            )?;
            Ok((tenants, template))
        });
        let (tenants, template) = configured.map_err(|why| {
            Refusal::new(
                codes::STS_SPIFFE_0085,
                Status::FailedPrecondition,
                format!(
                    "azure_imds is not configured in this realm: {}.",
                    why.trim_end_matches('.')
                ),
            )
        })?;
        let api = self.api.as_deref().ok_or_else(|| {
            Refusal::new(
                codes::STS_SPIFFE_0106,
                Status::FailedPrecondition,
                "azure_imds calls Azure, and this build has no Azure client.",
            )
        })?;
        let internal =
            |code, why: String| Refusal::new(code, Status::Internal, why);
        let bad = |code, why: String| {
            Refusal::new(code, Status::InvalidArgument, why)
        };
        let nonce = self
            .random
            .string(ALPHANUMERIC, 32)
            .map_err(|why| internal(codes::STS_SPIFFE_0095, why))?;
        let answer = ctx
            .conversation
            .challenge(nonce.clone().into_bytes())
            .await?;
        let payload = object(&answer).ok_or_else(|| {
            bad(
                codes::STS_SPIFFE_0086,
                "failed to unmarshal data payload".into(),
            )
        })?;
        let content =
            self.validated(&payload["document"]).await.map_err(|e| {
                let why =
                    format!("failed to validate attested document: {}", e.why);
                if e.unreachable {
                    internal(codes::STS_SPIFFE_0099, why)
                } else {
                    bad(codes::STS_SPIFFE_0107, why)
                }
            })?;
        let vm_id = js::text_or_empty(&content["vmId"]);
        let subscription = js::text_or_empty(&content["subscriptionId"]);
        let problem = if vm_id.is_empty() {
            "missing VM ID in attested document".to_string()
        } else if subscription.is_empty() {
            "missing subscription ID in attested document".to_string()
        } else if js::text_or_empty(&content["nonce"]) != nonce {
            "nonce mismatch".to_string()
        } else if !is_uuid(&vm_id) {
            format!("invalid VM ID: invalid UUID format: \"{vm_id}\"")
        } else {
            String::new()
        };
        if !problem.is_empty() {
            return Err(bad(codes::STS_SPIFFE_0110, problem));
        }
        let denied = |why: String| {
            Refusal::new(codes::STS_SPIFFE_0108, Status::PermissionDenied, why)
        };
        let metadata = &payload["metadata"];
        let domain = js::text_or_empty(&metadata["agentDomain"]);
        let tenant = tenants.get(&domain).filter(|t| js::truthy(t));
        let tenant = tenant.ok_or_else(|| {
            denied(format!("tenant \"{domain}\" is not authorized"))
        })?;
        let unlisted = |why| internal(codes::STS_SPIFFE_0099, why);
        let allowed =
            entries(tenant, "restrictToSubscriptions").map_err(unlisted)?;
        if !allowed.is_empty()
            && !allowed.iter().any(|one| js::trim(one) == subscription)
        {
            return Err(denied(format!(
                "subscription \"{subscription}\" is not authorized"
            )));
        }
        let tenant_id =
            self.tenant_id(&domain, tenant).await.map_err(|why| {
                internal(
                    codes::STS_SPIFFE_0099,
                    format!("unable to lookup tenant ID: {why}"),
                )
            })?;
        let data = json!({
            "PluginName": self.kind(), "TenantID": tenant_id,
            "SubscriptionID": subscription, "VMID": vm_id, "Nonce": nonce,
        });
        let agent_id = agent_from(&template, ctx.trust_domain, &data)
            .ok_or_else(|| {
                internal(
                    codes::STS_SPIFFE_0095,
                    "unable to make agent ID from the agent path template"
                        .into(),
                )
            })?;
        let scale_set = match &metadata["vmssName"] {
            Json::Null => String::new(),
            some => js::string(Some(some)),
        };
        if !scale_set.is_empty() && !is_scale_set_name(&scale_set) {
            return Err(bad(
                codes::STS_SPIFFE_0086,
                format!("invalid VMSS name \"{scale_set}\""),
            ));
        }
        let auth = &tenant["tokenAuth"];
        let credential = AzureCredential {
            tenant_id,
            token_auth: js::truthy(auth).then(|| TokenAuth {
                app_id: js::string(Some(&auth["appId"])),
                token_path: js::string(Some(&auth["tokenPath"])),
            }),
        };
        let tags = entries(tenant, "allowedVmTags").map_err(unlisted)?;
        let machine = self
            .machine(api, &credential, &scale_set, &vm_id, &subscription)
            .await
            .map_err(|why| {
                internal(
                    codes::STS_SPIFFE_0099,
                    format!("unable to get virtual machine: {why}"),
                )
            })?;
        Ok(Attested {
            agent_id,
            selectors: selectors(
                self.kind(),
                machine_selectors(&machine, &tags, &scale_set, &subscription),
            ),
            can_reattest: false,
            method: "agent attestation (azure_imds)".into(),
            note: format!(
                "attested by an Azure attested document for VM {vm_id} in \
                 subscription {subscription}"
            ),
            evidence: None,
        })
    }
}
