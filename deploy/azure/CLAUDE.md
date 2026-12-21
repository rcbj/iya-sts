# deploy/azure/

**The standard iya-sts cluster on Azure, in one, two and three regions, built
and destroyed by Terraform (issue #96).** It combines `deploy/gcp/`'s
single-region pattern (`deploy/gcp/CLAUDE.md`) and `deploy/aws/`'s cells
(#98, #367; `deploy/aws/CLAUDE.md`, *Cells*), built from Azure's parts.
Nothing here runs inside the service; the service image's build removes
`deploy/` altogether.

**WRITTEN AND CHECKED STATICALLY ONLY (2026-09-30):** nothing was applied,
no service image was built, and no plan ran against Azure. The checks were:

* `terraform fmt -check`, `init -backend=false` and `validate` in all four
  stacks;
* `bash -n` and shellcheck on every script;
* an offline `terraform test` of `foundation/`, `environment/` and `global/`
  against a MOCKED azurerm provider (`*/tests/render.tftest.hcl`), which
  applies to the mock:
  * `dev`, `testidp`, a `testidpna` cell in each phase, and a `globalidp`
    cell;
  * both multi-region `global` stacks;
  * the foundation over all five environments;
* every node's cloud-init, units and environment rendered to files from those
  runs and read by eye; the two rendered scripts pass shellcheck;
* the Terraform image built;
* `postgres:18` confirmed to carry, once `ca-certificates` is installed, the
  two roots the schema image names.

The first apply is the real test. *What to look at first*, below, lists what
is most likely to need a change.

| Path | Lifetime | What it is | Applied by |
|---|---|---|---|
| `bootstrap-state.sh` | once | the state resource group, the account `iyaststate<subscription>` (shared keys off, versioned, soft delete) and its `tfstate` container | an administrator |
| `foundation/` | long-lived | **per remote PEP environment (#1284, `pep_units.tf`): a resource group, two identities, a vault with the gateway's placeholder certificate**; per region (`modules/region`): a key vault with the two customer-managed keys, a disk-encryption set per key, the PostgreSQL key identity, a Log Analytics workspace and its syslog rule. Once: the registry (Premium, geo-replicated), **the public zone `azure.iyasec.io`**, and the deployer's custom role. **Per environment, and per cell:** a resource group with *Allowed locations* on it, the nodes' managed identity, the Key Vault its secrets and certificate are in, and every grant. **The key-encryption key** (`kek.tf`, #391): one per environment, and a multi-region environment's global vault for it | an administrator |
| `dns-delegation/` | once | the NS record `azure.iyasec.io` in **the Route 53 zone `iyasec.io`** | an administrator with AWS **and** Azure credentials |
| `environment/` | per run | one environment, or one CELL of a multi-region one: VNet, security groups, Standard Load Balancer, PostgreSQL primary + replica behind a private endpoint, secrets, three zonal scale sets of one VM each, the public record | the deployer |
| `pep-cluster/` | per PEP environment | **a remote XACML PEP cluster as an environment of its own (#1284)**: its own VNet, a NAT gateway (the one egress address), Application Gateway WAF_v2 with a WAF policy, a scale set per member (or one shared, autoscaled), the A record; keys in the foundation's PEP vault, written by `provision.sh`, never in state (*A remote PEP cluster*, below) | the deployer; `provision.sh` by a person |
| `global/` | per run | a multi-region environment's global tier and joins: the global writer and a replica per other cell, the VNet peering mesh, the shared secrets in every cell's vault, Traffic Manager | the deployer |
| `environment/envs/<env>.tfvars` | per environment | what a named environment sets differently; `dev` and `ci` have none | the deployer |
| `environment/envs/<env>.cells.tfvars.json` | per environment | a multi-region environment's cells, pinned countries, primary cell **and public name**, read by the foundation, every cell and `global/` | — |
| `environment/units/` | per run | the systemd units and scripts cloud-init writes on every node | — |
| `node-init/` | per image | `sts-secrets` and `sts-cert`: Key Vault → env files, and the ACME certificate | built by hand for now |
| `schema-init/` | per image | `postgres/schema.sql` against Flexible Server — **AWS's `apply.sh`, not a copy** | built by hand for now |
| `Dockerfile`, `entrypoint.sh`, `terraform-local.sh` | per run | the Terraform image and its launcher; the entrypoint orders a multi-region environment's stacks | a person |

## The three environments

| Environment | Regions | Name | Cells file |
|---|---|---|---|
| `testidp` — **one region** | westus2 | `test-idp.azure.iyasec.io` | none |
| `testidpna` — **two regions** | `zwus2` westus2 (`us`, **primary**), `zcnc` canadacentral (`ca`, `CA` pinned) | `na-idp.azure.iyasec.io` | `testidpna.cells.tfvars.json` |
| `globalidp` — **three regions** | `zwus2` westus2 (`us`, **primary**), `zgwc` germanywestcentral (`eu`, the EU 27 and IS, LI, NO pinned), `zsea` southeastasia (`sg`, `SG` pinned) | `global-idp.azure.iyasec.io` | `globalidp.cells.tfvars.json` |

They mirror AWS's `testidpna` and #97's us/eu/sg choice, and use AWS's names
for the environments. **Each has a name of its own**, so, unlike AWS's
`testidp` and `testidpna`, all three can stand at once. `dev` and `ci` are
single-region with no name, as on AWS and GCP. Two regions or three is only a
cells file: a new N-region environment is a JSON file and a line in the
foundation's `environments`.

**An Azure cell's id is `z` plus its region's short code**: westus2 is
`zwus2`, germanywestcentral `zgwc`, southeastasia `zsea`. Azure region names
have no shape a rule can shorten (AWS's us-west-2 is `usw2` by rule, #367), so
the codes are a TABLE, `region_codes`, taken from Microsoft's naming
abbreviations. `g` is GCP's prefix (#97) and `a…` would read as AWS's `ap-*`.
**The table is in three places**: `foundation/locals.tf`,
`environment/cells.tf` and `global/main.tf`, because one stack cannot read
another's locals. Keep them in step; adding a region is a row in each.

## AWS keeps iyasec.io; Azure answers azure.iyasec.io

This is GCP's arrangement (#95), and rcbj's standing rule. `foundation/`
makes the Azure DNS zone `azure.iyasec.io`, and `dns-delegation/` writes the
one NS record into Route 53, reading the name servers from the zone so the
two cannot disagree. Until that record exists, nothing under
`azure.iyasec.io` resolves and an ACME challenge fails. There is no DNSSEC,
for GCP's reason.

## What each piece became, and why

| AWS | GCP | Azure | Why this and not the obvious alternative |
|---|---|---|---|
| ECS on Fargate, a service per AZ | a zonal MIG per zone, COS | **A Flexible scale set per zone with one instance, Ubuntu 24.04 LTS, Docker from Ubuntu's archive**. `node-a`'s is made first. | Container Apps proxies what it publishes. Container Instances has no zonal load-balanced service that follows its instances. Neither gives 389/636/88/gRPC plus a client certificate at the node. AKS is a cluster to keep. Ubuntu's unattended-upgrades is the nearest thing to COS. A scale set rather than a bare VM because it **repairs**: the Application Health extension asks `/healthcheck`, and three consecutive failures replace the node once the `PT30M` repair grace has passed. |
| task definition | systemd units | **The same units**, in order: `sts-disk` → `sts-registry` → `sts-secrets` → `sts-cert` → `sts-schema` (→ `sts-global-schema` in the primary cell) → `sts-node`. `sts-node` is enabled, so a reboot starts it again. | `Requires=`/`After=` is `dependsOn: SUCCESS` |
| ECS `secrets` | `sts-secrets` from Secret Manager | `sts-secrets` from **Key Vault** over REST with the VM's managed identity, into env files on `/run` | Nothing secret is in the VM's model. The database passwords are read by the SERVICE through `common/secrets.js`'s `azure` provider (`AZURE_CLIENT_ID` names the identity), and the KEK is a Key Vault KEY it wraps with (`azure-keys`, *The key-encryption key*, below) |
| ECR pull | `docker-credential-gcr` | `/etc/sts/registry-login.sh`: an Entra ID token from the metadata endpoint, exchanged at the registry. It runs before every start of the node. | The registry's token lasts about three hours, and systemd restarts the node long after boot |
| NLB, PROXY v2 | passthrough NLB, no PROXY | **Standard Load Balancer**: one zone-redundant public address, one rule per port translating 443 → 8081 and 80 → 8082, one HTTPS probe of `/healthcheck` | A pass-through: the client's certificate and address reach the node, so `STS_PROXY_PROTOCOL=off`. **No register-by-address workaround for SPIFFE**: the pool follows the scale sets. **8092 is still published.** #324 was applied on AWS only. Pass-through is a different fact from the declaration #166 requires |
| NAT-free public subnets | an ephemeral external IP per VM | **The load balancer's outbound rule**, on a second address; the nodes have NO public address, and the subnet's default outbound access is off | New VNets have no default outbound access (since 2025-09-30), and a NAT gateway is zonal. The fixed outbound address is also what the service calling its own public name arrives from |
| security groups | firewall rules by service account | **Two security groups** (nodes, private). Every rule is a resource of its own, and everything is denied at 4096 in both directions | A group's inline rules are its WHOLE list, so the global stack's rule would be deleted by the next cell apply. The deny rules sit ahead of Azure's defaults, which admit every peered VNet |
| #311's private zone for self-calls | nothing | **An inbound rule for the outbound address** (`self`, and `cells-self` from the global stack for every cell's) | The node's packet leaves by the outbound rule and comes back through the public frontend |
| RDS primary + replica | Cloud SQL + PSC endpoint | **Flexible Server 18, primary + a read replica in another zone**, CMK, `require_secure_transport`, 14 days of backups (not geo-redundant). A **private endpoint at a fixed address** (`.10` of the private subnet), which the node dials by the server's own name with `--add-host` | No VNet integration: a delegated subnet refuses to delete when a teardown runs out of order. No private DNS zone. **The certificate chains to a public root**, so node's own trust store verifies it and schema-init runs `verify-full`, unlike GCP |
| Secrets Manager `iya-sts/<env>/<key>` | Secret Manager `iya-sts-<env>-<key>` | **The environment's Key Vault** (the foundation's `ms<env><cell>-<hash>`), a secret per key: `kek`, `db-app-password`, …, and since 2026-11-10 `bootstrap-admin-username` beside `bootstrap-admin-password` (AWS's, `STS_ADMIN_BOOTSTRAP_USERNAME`, read once and kept; the `global/` stack's in a cell) | *The vault*, below |
| an exportable ACM certificate | ACME in a foundation secret | **ACME** (Let's Encrypt, DNS-01 in `azure.iyasec.io` through lego's `azuredns` provider and the node's identity), in the vault's `tls` secret | *The certificate*, below |
| EBS for risk uploads | a second persistent disk | a data disk at LUN 0 (CMK), **emptied on every start** | GCP's argument |
| `awslogs` | `gcplogs` | Docker's `journald` driver → rsyslog → **the Azure Monitor agent → the REGION's workspace** | A log is personal data (#98). The data collection rule must be in its workspace's region |
| a project key / cell keys per region | a key ring per region | **A key vault per region** with `iya-sts` (single-cell and the global tier) and `iya-sts-cell` (a cell's own data), both purge-protected | A key is regional and never replicated, which is the residency line. The global tier needs no multi-region key here: a cross-region replica uses its own region's key |
| ECR, replicated | Artifact Registry | **ACR Premium, geo-replicated** into every region an environment uses | Premium is the tier that replicates. Nodes pull from their own region |
| the deployer role and its boundaries | an impersonated SA | **A custom role granted only on the foundation's resource groups** | *The deployer*, below |

**THREE CONSECUTIVE FAILURES REPLACE THE NODE (#330).** The load balancer's
`probe_threshold` is 3. Azure applies that count to failures and to
successes, so a node returns to rotation only after three good answers;
`number_of_probes` is the older name of the same count and is kept equal.
The probe stops traffic. The scale set replaces the VM from the Application
Health extension's own three probes (`numberOfProbes`) once the repair
grace (`PT30M`) has passed. That grace is the first boot: Docker, the image
pulls and the init units. The extension's `gracePeriod` of 600 seconds is
the ten minutes a restarted service gets before those probes count. Both
checks are an HTTPS GET of `/healthcheck`, so a node whose LDAPS never
binds is not replaced for that. The inter-cell probe uses the same count
and only removes the node from that pool.

## The vault, and why it belongs to the foundation

**A Key Vault's name is global, and a deleted vault keeps it (soft-delete) for
its retention period.** An environment that made its own vault each build
would find the name taken on the next one. So the foundation makes each
environment's vault, one per cell in a multi-region environment, once. The
environment writes its secrets into it.

A destroy deletes those secrets. They are soft-deleted for the vault's seven
days, and the next build **recovers** each by name and writes its new value
as a new version (the provider's `recover_soft_deleted_secrets`). Nothing is
purged. The vault's name is a formula of the subscription, environment and
cell, repeated in `environment/locals.tf` and `global/main.tf`, so no stack
reads the foundation's state.

## The key-encryption key: a Key Vault KEY, never its bytes (#391)

The service seals every value under a data encryption key and wraps each
data key under the KEK. **By default the KEK is a Key Vault key the service
never sees**: `STS_KEYS_KEK_PROVIDER=azure-keys`, `STS_KEYS_KEK_VAULT` the
vault, `STS_KEYS_KEK_REF` the key, and the vault wraps and unwraps each data
key (RSA-OAEP-256) through the node's managed identity, once per data key at
start. `foundation/kek.tf` and `environment/kek.tf` argue it in full.

* **The variables** (`environment/`):
  * `kek_provider`: `kms` (the default; the rule is most secure by default)
    or `secret`, the `kek` secret read into the service through the `azure`
    provider, as before #391. Anything else is refused.
  * `kek_migrating_from_secret` (default false, needs `kms`): also names the
    `kek` secret as `STS_PREVIOUS_KEK_*`.
* **The key is the FOUNDATION's**, not beside the `kek` secret: the deployer
  holds nothing on keys and assigns no role, and a node needs a role on the
  key. `kek-rsa`, RSA 3072, `key_opts` exactly `wrapKey` and `unwrapKey`.
* **Where:** a single-cell environment's own vault. A multi-region
  environment has **ONE key, in a vault of its own** (`ms<env>g-<hash>`, in
  the global group). The service stores `<vault>/keys/<name>` and the version
  in every wrapped row and refuses a row naming another, so every node of
  every cell names the identical URI (without Key Vault's trailing slash) and
  name. A vault of its own rather than the primary cell's because the service
  reads the global database password (which has no vault setting) from the
  KEK's vault: the global vault holds a copy of `global-db-app-password`,
  every cell's nodes may read its secrets, and no cell can read another's
  `cell-kek`. With `kms`, `STS_DATABASE_PASSWORD_VAULT` names the unit's own
  vault (set in both modes).
* **What a multi-region environment gives up:** a starting node in any cell
  dials the primary region's vault. Key Vault's failover to the paired region
  keeps wrap and unwrap working once Microsoft fails it over, which is not
  instant. The `kek` secret was copied into every cell.
* **The role:** *Key Vault Crypto User* for each unit's node identity,
  **scoped to the key** (`resource_versionless_id`), not the vault. It is
  wider than needed: `keys/update` (a node could disable the key, which is an
  outage, not a disclosure) and `keys/backup`. **It lacks
  `keyrotationpolicies/read`**, so `/admin/secrets` shows an error where the
  rotation policy would be; the key itself is reported. A custom role (read,
  wrap, unwrap, rotation-policy read) would be exact.
* **And rotation, since 2026-11-30** (`foundation/`'s `kek_rotation_grant`,
  default true): a custom role, `<name> key-encryption key rotator`, of the
  ONE data action `Microsoft.KeyVault/vaults/keys/rotate/action`, assigned to
  each unit's node identity on the key, beside Crypto User
  (`nodes_kek_rotate`). `keystore.rotateKek()` makes one call for
  `azure-keys` (`common/secrets.js`), `KeyClient.rotateKey` (`POST
  {vault}/keys/{name}/rotate`), and re-wraps every data key under the new
  version at once. Crypto User lacks the action; Crypto Officer has it with
  delete and purge. Without it the daily `keys.kek-age` job (365 days by
  default since #2342) logged STS-KEYS-0219 every day once the key was due.
  **Before rotating, the job reads the current version's `createdOn`**
  (`getKey`, Crypto User's keys/read), so the rotation policy's yearly
  version, another cell's rotation or an operator's restarts its clock
  instead of being followed by a second one. **And it reads the key's
  rotation policy** (`getKeyRotationPolicy`), and with a `Rotate` action no
  less often than `keys.kekMaxAgeDays` (the policy above, `P1Y`) it leaves
  rotation to Key Vault. That read needs `keyrotationpolicies/read`, which
  Crypto User lacks, so a second custom role carries that one data action,
  assigned on the key to every unit's nodes WHATEVER the toggle
  (`nodes_kek_rotation_policy`); it also fixes `/admin/secrets`' rotation
  policy row. **Both roles are defined whatever the toggle says** and named
  with a digest of the subscription id: a custom role's name is unique in
  the tenant, so two subscriptions applying this foundation with one `name`
  collided. Only the rotate assignment follows the toggle (the review of
  #2347). `false` withdraws the rotate assignment.
* **Rotation is a policy:** a new version a year after the last, each
  version expiring after two years, with notice 30 days before. The service
  re-wraps, at its next start, any data key wrapped under a version that is
  not current, so old versions must stay ENABLED until every node has
  restarted. Rotation disables nothing. An expired version still unwraps
  (Key Vault allows decrypt and unwrap outside the validity window). The
  current version never expires while rotation works.
* **Destroy and re-create:** the vaults soft-delete for 7 days and are not
  purge-protected. Within the 7 days a re-create RECOVERS the same key with
  every version. After that a re-create is a new key, and rows wrapped under
  the old one never open again. That is acceptable only because the
  environment's database goes with it.
* **The migration** from `secret` on an environment that holds data:
  1. Apply `kek_provider = "kms"` with `kek_migrating_from_secret = true`.
     Every node is replaced and re-wraps each data key from the secret to the
     key.
  2. Once every node of every cell has started, apply with `false`.

  The `kek` secret is still made in both modes: it is what the migration
  names, and it keeps the stacks' shape independent of the mode.
* **The cell key stays a SECRET** (`STS_CELL_KEK_*`, `cell-kek`): the service
  refuses a key management service for it.
* **RSA is not post-quantum.** An AES-256 `oct-HSM` key in a **Managed HSM**
  (or Key Vault Premium's oct-HSM, in preview) is stronger, and the service
  takes it (A256GCM, the row's binding as AAD). Nothing here builds one (a
  Managed HSM is about $3 an hour). To use an existing one, set
  `STS_KEYS_KEK_PROVIDER=azure-keys`, `STS_KEYS_KEK_VAULT=https://<hsm>.managedhsm.azure.net`
  and `STS_KEYS_KEK_REF=<key>` in `extra_environment`, and grant every node
  identity *Managed HSM Crypto User* on the key in the HSM's local RBAC.
* **The image needs `@azure/keyvault-keys`** beside `@azure/identity` in
  `STS_CLOUD_SDKS` (*Running it by hand*); without it the service refuses to
  start and names the package.

## The certificate

It is GCP's arrangement, argued in `deploy/gcp/CLAUDE.md`:

* **The certificate is ACME.** Azure's own certificate products issue names
  their own way and at a price.
* **It is kept in the foundation's vault.** Let's Encrypt allows five
  certificates a week for one set of names.
* **The foundation writes only a placeholder** (`not-issued`) and ignores
  every later value, so the key is in no Terraform state.
* **node-a alone issues.** Its identity holds a custom role that can write
  TXT records in the one zone and nothing else, which is narrower than GCP's
  `dns.admin`. It also holds Secrets Officer on the `tls` secret alone.

**In a multi-region environment each cell's node-a issues its own
certificate**, for the shared name and the cell's own (`<cell>.<name>`,
#361). The sets of names differ, so each cell has its own five a week. The
cells are applied one after another, not at once, because they share one
`_acme-challenge` TXT record set.

## Azure Front Door in front of the load balancer (#1341)

**rcbj's decision (2026-11-13): a CDN on every pattern.** `cdn_enabled`, with
`direct_hostname` in `envs/testidp.tfvars` or in a cells file, adds
`environment/frontdoor.tf` (Front Door Standard), whose header argues it:

* `public_hostname` → a CNAME to the Front Door endpoint (validated by
  `_dnsauth.<name>`); `direct_hostname` → the load balancer's A record
  (single region) or Traffic Manager's CNAME (`global/routing.tf`), and it is
  Front Door's origin, with the public name as the origin Host.
* **One profile per environment**: the single region's, or the PRIMARY cell's
  in `full`. The origin secret is the global stack's `edge-secret`, written
  into every cell's vault; a single region makes its own.
* The route caches nothing; two rules turn on caching (HonorOrigin) and
  compression for `*.js`, `*.css` and `/web/`. `link_to_default_domain =
  false`, so only the public name is served — Front Door reserves
  `X-Forwarded-Host`/`-Proto` and sets them itself, so no rule can.
* The WAF matches `SocketAddr`, never `RemoteAddr` (which reads
  X-Forwarded-For). No Front Door health probe: it would come from the edge
  ranges without the secret, and there is one origin.
* Nodes: `STS_TRUST_PROXY`, `STS_TRUSTED_PROXIES` and `STS_EDGE_PROXIES` from
  the `AzureFrontDoor.Backend` service tag, `STS_EDGE_SECRET` from the vault;
  the NSG admits that tag on 8081 (`front-door`, 145); the public name is
  `--add-host`ed to the load balancer, so self-calls stay off the edge.
* **The foundation must be re-applied first**: the deployer's role gains
  `Microsoft.Cdn/*`.

**PROVEN OFFLINE ONLY**: `fmt -check`, `init -backend=false`, `validate` in
`environment/`, `global/` and `foundation/`, and `terraform test`
(`environment/tests/frontdoor.tftest.hcl`, five runs; `global/tests` gains
one). No `plan` ran: Azure was never applied. Two stale assertions the run
exposed were fixed: six published ports, not seven (389 unpublished
2026-11-10), and eight shared secrets per vault. **First apply, look at**:
the service-tag data source's `service = "AzureFrontDoor.Backend"`; whether
Front Door overwrites a caller's `X-Forwarded-Host` on the custom domain;
whether an error on a static path without Cache-Control is cached; the
managed certificate's validation.

## The service image runs as uid 10001 (#254, 2026-10-06)

**The image's `USER` is `sts`, 10001:10001, and no longer root** (the root
`Dockerfile` argues it), so what the VM mounts into `iya-sts` is handed to
that user — `local.service_user`, spelt once in `environment/locals.tf`:

* **The upload disk**: `sts-disk.sh` chowns its mount point to it, still
  0700, after emptying it.
* **The TLS key**: `node-init/cert.sh` chowns `key.pem` (still 0400) and
  `certificate.pem` to `STS_TLS_OWNER`, which the `sts-cert` unit passes.
  The node-init image itself still runs as root.
* **The low ports**: `sts-node` passes
  `--sysctl net.ipv4.ip_unprivileged_port_start=0`, which Docker already
  sets in a bridged container; said so a daemon that did not fails loudly.
  Not `setcap` on node (a secure exec ignores `NODE_PATH` and
  `NODE_EXTRA_CA_CERTS`).

The database CA is a public one the image already trusts, so nothing is
mounted for it; the env files under `/etc/sts` and `/run/sts` stay root's
0600, because the Docker daemon reads them, not the container. **They put
every secret in the container's environment**, readable by anything that can
inspect the container or read its `/proc/1/environ`; that is unchanged here
and outside #254.

## The deployer, and what is weaker than AWS

Azure's natural fence is the RESOURCE GROUP, and `foundation/iam_deployer.tf`
builds on it:

1. **A custom role, granted only on the groups the foundation made.** There
   is no subscription-level grant.
2. **No identity and no role assignment.** The role holds no
   `Microsoft.Authorization/*/write` and no identity `write`. It may
   *attach* the identities made for it, and read a vault, never create one.
   This is GCP's rule, and the job AWS's boundaries do.
3. **The region fence** is Azure Policy's built-in *Allowed locations* on
   each group. A cell's group allows its own region; a global group allows
   every region of its cells. Global resources such as Traffic Manager and
   DNS records are exempt by the policy's definition.
4. **Resource-level grants for what is shared:**
   * DNS Zone Contributor on the zone;
   * AcrPush on the registry;
   * Secrets Officer on each environment's vault;
   * Managed Identity Operator on each region's PostgreSQL key identity;
   * blob data on the state container;
   * Reader on the foundation's groups, to FIND what it attaches.

**Who holds it:** `deployer_principal_ids`, preferably an Entra ID group.
There is no deployer credential. A person runs Terraform as themselves
(`az login`, handed to the container by `terraform-local.sh`), and the
provider refreshes the token, so AWS's expired-session lock cannot happen.
A workflow would be a service principal with a federated credential in the
same group; it is not built. **An environment the foundation does not list
cannot be applied**: its resource group does not exist.

**It is weaker than AWS in three places**, stated rather than hidden:

* **One identity per VM** (GCP's weakness). Every container on a node reaches
  the same metadata endpoint, so the service COULD read every secret in its
  vault, the master database password included.
* **The foundation's vaults and the registry accept public network access**
  (Entra ID and RBAC still apply). Denying it with the trusted-services
  bypass would suit the disks and databases, but it would also refuse an
  administrator's key creation from a laptop. It is the first hardening step
  for a real deployment, together with private endpoints for the vaults and a
  customer-managed key on the registry.
* **Key Vault replicates a vault's contents to its PAIRED region** for
  Microsoft's own disaster recovery:
  * westus2 ↔ westcentralus;
  * canadacentral ↔ canadaeast;
  * germanywestcentral ↔ germanynorth;
  * southeastasia ↔ eastasia (Hong Kong), which Microsoft documents as one of
    the regions whose Key Vault data stays in-region. **Confirm that before
    globalidp holds real data**: if it does not stay, `sg` data leaves `sg`.

  The other pairs stay inside their jurisdictions, but that is a property of
  the pairs, not of this design. A cell in a region whose pair crosses a border
  needs a vault with that replication turned off, or Managed HSM. Check it
  before adding one.

## Cells: two and three regions (#98 on Azure)

**A CELL IS `environment/` APPLIED ONCE PER REGION**, with `cell` set, exactly
as on AWS: `cells.tf`'s header lists what changes. The contract with the
service is AWS's, name for name (`deploy/aws/CLAUDE.md`, *The contract with
the code half*), with the `azure` provider where AWS has `aws`.

* **Every secret, the global ones included, is in the CELL's vault.** The
  global stack writes each shared value (`kek`, `global-db-app-password`,
  `admin-api-client-secret`, product mode's three) into every cell's vault.
  It writes the writer's administrator password into the primary cell's
  vault only. **The exception is the key-encryption KEY** (#391): one Key
  Vault key for the whole environment, in its global vault, beside a copy of
  `global-db-app-password` (*The key-encryption key*, below).
* **`STS_CELL_KEK_VAULT` names the cell key's vault.** It is a new setting,
  `keys.cellKekVault` (#96). The cell key has no fallback of any kind, so the
  `azure` provider had no vault URL to read it from, and a cell on Azure could
  not have started. The global database password falls back to the KEK's
  vault: the cell's own with `kek_provider = "secret"`, the environment's
  global vault with `kms`, where `global/` writes a copy.

### The apply order

AWS's two passes, run by `entrypoint.sh` when a multi-region environment is
applied with no `TF_CELL`:

1. **Base.** Each cell with no state yet is applied in `base`, the primary
   first: everything but running nodes (every scale set at 0 instances) and
   no read of the global state.
2. **`global/`.** It reads every cell's state and makes:
   * the global writer and the replicas;
   * a private endpoint for each in its cell;
   * the peering mesh;
   * the shared secrets;
   * Traffic Manager, the public name's alias, and each cell's `cells-self`
     rule.
3. **Full.** Each cell is applied `full`, the primary first. Its nodes are
   told where the global tier is, and the primary's nodes apply the global
   schema to the writer. A physical replica takes the schema, the role and
   its password by replication.

**Destroy** reverses the order: `global/` first, while the cells it reads
still exist, then each cell in `base`.

**The cells run ONE AFTER ANOTHER**, not six at once as AWS's do (#367). That
was for a four-hour session limit this launcher does not have, and it avoids
concurrent writers of one ACME TXT record set. `TF_CELL=<id>` (with
`TF_CELL_PHASE`) runs one cell; `TF_STACK=global` runs the global stack.

### What is where

| | Where | In the other cells |
|---|---|---|
| **the KEK, as a Key Vault key** (`kek_provider = "kms"`) | the environment's global vault, in the primary's region | **NO: one key, dialled from every cell** |
| the `kek` secret and the other shared secrets | every cell's vault, written by `global/` | **a copy in each** |
| the writer's administrator password | the primary cell's vault | no |
| the global database | the writer in the primary cell's region | **a physical cross-region read replica per other cell**, under that region's `iya-sts` key |
| the images | the registry, home region | **geo-replicated** |
| **the cell key (`cell-kek`)** | the cell's vault | **NO, never** |
| **the cell database, disks and logs** | the cell's region, under its `iya-sts-cell` key and workspace | **NO** |

### The inter-cell channel

* **Peering.** The cells' VNets are a **full mesh of global VNet peerings**,
  one half in each VNet's group. Forwarded traffic and gateway transit are
  off, and there are no route tables to write.
* **8446.** The inter-cell listener sits behind an **internal Standard Load
  Balancer at a fixed address**, `.5` of each cell's private subnet. This is
  GCP's choice (#97): Azure has no five-target-group limit that forced AWS
  onto Cloud Map.
* **No DNS.** Every address that crosses a cell is a formula of the cell's
  CIDR, so no cell reads another's state:
  * `.5`, the inter-cell load balancer;
  * `.10`, the cell database's endpoint;
  * `.12`, the global tier's endpoint.

  The formula is in `environment/cells.tf` and `global/main.tf`; keep them in
  step. A node maps each peer's `nodes.<cell>.<env>.iya-sts.internal`, the
  writer's name and its own replica's name to those addresses with
  `--add-host`. That avoids private DNS zones, which a VNet may link only one
  of per name.

### Routing: Traffic Manager (D7)

This is AWS's Route 53 tree, in the Azure DNS zone (`global/routing.tf`):

* **The public name** is an ALIAS to a **Geographic** parent profile.
* **A pinned jurisdiction's countries** map to a **Performance** child over
  that jurisdiction's cells.
* **`WORLD`** maps to a Performance child over every cell.
* **Each cell's own name**, `<cell>.<name>`, is an A record the cell writes.

* **The pin is a jurisdiction's, not a cell's** (#367).
* **A pinned country never fails over out of its jurisdiction**: Traffic
  Manager's geographic method answers only with the endpoint mapped to the
  country, healthy or not. This is AWS's fail-closed rule. Inside a child the
  health checks count.
* **The health checks** are an HTTPS GET of `/healthcheck` on each cell's 443.
  The probers are admitted by the `AzureTrafficManager` service tag rather
  than AWS's list of checker ranges.

**Performance** routing is by the region the endpoint is in, which is what
AWS's latency records do.

## A remote PEP cluster: `pep-cluster/` (#1284, 2026-11-23)

**AWS's `deploy/aws/pep-cluster/`, built from Azure's parts:** the remote
XACML PEP as a scaled service in an environment of its own, behind
Application Gateway WAF_v2. `deploy/aws/CLAUDE.md`, *A remote PEP cluster*,
is the design and its reasons (rcbj's: an environment of its own, not
chained to the iya-sts environment, and "the full aws waf in front of its
load balancer"). This section records what Azure made different.

**WRITTEN AND CHECKED STATICALLY ONLY (2026-11-23):** nothing was applied,
no image was built and no plan ran against Azure. The checks were:

* `terraform fmt -check`, `init -backend=false` and `validate` in
  `pep-cluster/`, `foundation/` and `environment/`;
* `terraform test` against a mocked azurerm: `pep-cluster/tests` (12 runs),
  `foundation/tests` (2, one new: `a_pep_environment`), `environment/tests`
  (16, after the `STS_HTTPS` change);
* `bash -n` on `provision.sh`, both launchers and the three shell templates
  rendered with sample values (no shellcheck on this machine).

**AN ENVIRONMENT OF ITS OWN, AND NOT A UNIT.** A PEP environment is a row of
the foundation's `pep_environments` (`foundation/pep_units.tf`), never of
`environments`: a unit is given a key-encryption key, database-key grants
and a node identity that reads database passwords, and a PEP environment
needs none of them. It gets a resource group (`iya-sts-<env>`, the
deployer's role and *Allowed locations* on it), two identities (`-members`,
`-gateway`), a vault `mp<env>-<hash>` (the units' reasons: a vault's name is
global and soft-deleted) and the grants that tie them together. The stack
finds all of it by name, reads no state, and reaches the identity service at
`idp_url`. A name in both maps is refused (`check`): both would claim the
same group. State: `pep-cluster/<env>/<cluster>.tfstate`.

**WHAT EACH AWS PIECE BECAME:**

| AWS | Azure | Why |
|---|---|---|
| ALB + regional WAF | **Application Gateway WAF_v2** + a WAF policy | Azure's WAF attaches to Application Gateway, Front Door or Application Gateway for Containers, never to a Standard Load Balancer. Front Door is global; Application Gateway is the regional reverse proxy, which is what the ALB is |
| ACM certificate | the vault's **`gateway` CERTIFICATE**: Key Vault's own self-signed placeholder (the foundation's), then **member 1's ACME certificate**, imported as its next version | Azure has no free certificate an Application Gateway can present, and the gateway reads its certificate when it is CREATED. The placeholder's key is made inside Key Vault, so it is in no state |
| NAT gateway + EIP | a **NAT gateway** with one static address, regional | AWS's: one address to admit |
| Fargate service per member | a **Flexible scale set of ONE VM** per member, or one of N (shared); Ubuntu 24.04 and Docker, as the nodes | the nodes' reasons (`environment/nodes.tf`) |
| ECS `secrets` | `pep-secrets.sh`: the VM's identity reads the member's ONE secret into `/run/pep` (a tmpfs) at every start | nothing secret in custom data, a unit file or the state |
| ECS deployment | `provision.sh` **restarts a member's VMs** after writing its pair | a reboot re-reads the secret |
| Application Auto Scaling | **Azure Monitor autoscale** on the shared scale set | the deployer's role gains `Microsoft.Insights/autoscaleSettings/*` |
| the companion as a sidecar container | a second container on the VM, **both on the host's network**; 9700 is the VM's loopback-reachable port, and no rule admits it | one upstream, `http://127.0.0.1:9700`, is each member's own; `--network container:` would tie the companion's life to every PEP restart |

**THE GATEWAY VERIFIES EACH MEMBER'S PAIR; AWS'S ALB DOES NOT.** Application
Gateway v2 refuses an HTTPS backend whose chain does not reach a well-known
root or one it was given, and checks the host name. The realm's listener
pairs chain to the identity service's own Root and name `public_hostname`
(`provision.sh --pep-host`). So the Root is `member_trust_anchor`, which
`provision.sh`'s second pass writes to `pep-cluster/anchors/<env>.crt` (the
last certificate of a pair's chain) and `terraform-local.sh` hands over: **one
apply more than AWS**, after the second pass (`gateway_trusts_members` says
which state it is in). It is a file passed as a variable because `*.pem` is
in both `.dockerignore` and `.gitignore`, and an anchor is a fact of one
deployment; `anchors/` keeps only its `.gitignore`.

**THE WAF'S ALLOWLIST IS A NEGATED BLOCK, NOT AN ALLOW.** Application Gateway
runs CUSTOM rules before MANAGED ones, and a custom allow ends evaluation, so
AWS's "allow allowed_cidrs, default block" would exempt every allowed address
from OWASP. Here: custom 1 blocks what is NOT in `allowed_cidrs` (and
`notify_cidrs`); custom 2 is a per-address rate limit; then OWASP CRS 3.2 and
the bot manager set 1.0, in Prevention; the default allows what passed all of
them, which is the same posture. Request bodies are inspected up to
`waf_body_limit_kb` (128) and refused above it.

**THE CERTIFICATE ISSUER IS MEMBER 1** (`pep-cert.service`): node-init's
`cert.sh`, unchanged but for `STS_ACME_KEY_TYPE` (`rsa2048` here; `ec256`, the
nodes' default, is unchanged), keeps its PEM bundle in the vault's `tls`
secret exactly as an iya-sts node-a does; `gateway-cert.sh` builds a PFX and
imports it as the `gateway` certificate's next version when its `x5t`
differs. The gateway names the version-less secret and follows within four
hours. A failure is not the member's: `pep-member` only `Wants` it. **A SHARED
scale set's VMs are alike, so every one issues**; cert.sh issues only when the
bundle is missing or near expiry, but N VMs started at once on a fresh
environment can each spend one of Let's Encrypt's five a week — start a shared
environment at one VM if that matters.

**THE NUDGE.** An Azure iya-sts environment HAS a fixed egress address (its
load balancer's outbound rule), so unlike testidp on AWS it can be named in
`notify_cidrs`: each member then gets `notify_port_base + n` on the gateway,
its own backend pool, and the address in both the gateway's security group
and the WAF's allowlist. Without it, `provision.sh` calls
`xacml/disable-pep` and the members poll.

**WHAT WAS NOT PORTED, AND WHY:**

* **The disks' customer-managed key and Azure Monitor.** The members' disks
  use platform-managed encryption — nothing secret is on them (the keys are
  on a tmpfs) — and their logs stay in journald (`--log-driver=journald`,
  tag `pep/<env>/<member>`): the region's disk-encryption set and data
  collection rule are found by a region code this stack would have to repeat
  as a fourth copy of `region_codes`.
* **AuthZEN callers by mutual TLS through the gateway**: it ends TLS, as the
  ALB does.

**What to look at first on the first apply:**

* **Application Gateway reading the `gateway` certificate** through its
  identity at create time — the RBAC grant's propagation (the foundation's
  90-second wait), and whether the placeholder's `exportable` key is enough.
* **`gateway-cert.sh`'s import** of a PFX with no password into a certificate
  first made by the `Self` issuer: Key Vault should accept a different
  issuer's certificate as the next version; the policy in the request is
  `exportable`, RSA 2048, `application/x-pkcs12`.
* **The `trusted_root_certificate` as base64 of the PEM** (the provider's
  `data`): if the gateway refuses it, give it the DER instead.
* **Orchestrated scale sets in Application Gateway backend pools**
  (`application_gateway_backend_address_pool_ids` on a Flexible scale set's
  NIC): supported by the API; check the members appear in the pools.
* **The probe on 9443 for the proxy's 9543 backend** (a v2 probe's `port`).
* **The members' NSG**: the gateway's probes and forwards come from its
  subnet; check nothing else is needed for v2's instances.
* **`az vmss list-instances` on a Flexible scale set** in `provision.sh`'s
  restart step.
* **An `AuthorizationFailed`**: add the action to `foundation/iam_deployer.tf`
  and re-apply the foundation, as for an environment.

**Running it** (NOT YET RUN):

```bash
# once: the foundation, with testpep in pep_environments (its default)
TF_STACK=foundation deploy/azure/terraform-local.sh dev apply           # administrator
# the images: the service, init-<tag>, and pep-<tag> and companion-<tag>
docker build -t $R:pep-<tag> -f xacml-pep/Dockerfile .
docker build -t $R:companion-<tag> companion/
P="--env=testpep --idp-url=https://test-idp.azure.iyasec.io --idp-env=testidp \
   --pep-host=test-pep.azure.iyasec.io --image=$R:<tag> --count=2 --pep-app"
deploy/azure/pep-cluster/provision.sh $P                                  # 1
TF_STACK=pep-cluster IMAGE_TAG=<tag> deploy/azure/terraform-local.sh testpep apply   # 2
IMAGE_TAG=<tag> ALLOWED_CIDR=<you>,<egress_ip> deploy/azure/terraform-local.sh testidp apply  # 3
deploy/azure/pep-cluster/provision.sh $P                                  # 4: pairs, anchor
TF_STACK=pep-cluster IMAGE_TAG=<tag> deploy/azure/terraform-local.sh testpep apply   # 5: trust
TF_STACK=pep-cluster deploy/azure/terraform-local.sh testpep destroy
deploy/azure/pep-cluster/provision.sh --env=testpep --remove
```

## What was not ported, and why

* **`run-suite.sh` and `suite-callbacks/`.** GCP's reason. The outputs keep
  AWS's names (`service_url`, `lb_address`, `vault`, `admin_api_client_secret`
  as a secret NAME in `vault`, and `cloud = "azure"`), so the port is mostly
  the callback stack.
* **Mail.** The service already has an Azure Communication Services transport
  (`common/mail_transports.ts`). A per-environment ACS resource and its
  connection string in the vault would be the counterpart of AWS's SES
  identity.
* **`spiffe-realm/` for additional realms.** A realm's ports would be more
  rules on the same load balancer.
* **Unpublishing the Workload API (#324).** `spiffe_default_ports` still
  names `workload` (8092) beside `server` (8181). AWS stopped publishing
  8092 (`deploy/aws/CLAUDE.md`); this stack was not rewritten, because only
  AWS has been applied. The load balancer is a pass-through, so the client's
  certificate and address reach the node. That is a different fact from
  the declaration #166 requires.
* **A GitHub workflow.** It should be a service principal with a federated
  credential (OIDC), in the deployer group.
* **Azure cells in a MULTI-CLOUD environment.** The cells here are all
  Azure's (`cloud` must be `azure`). Joining them to #97's AWS and GCP cells
  would take:
  * a VPN gateway per pair;
  * the global tier as a logical subscriber (Flexible Server can subscribe,
    as Cloud SQL did);
  * the Route 53 tree naming Traffic Manager or the cells' addresses.
* **Zone-redundant HIGH AVAILABILITY on Flexible Server.** This is the Azure
  way to survive a zone. It is not AWS's arrangement (a replica, not a
  standby), so it was left out for parity, but it is the step to take for a
  real deployment.

## What it costs

These are estimates from 2026 list prices in westus2, not measurements:

* **`dev`/`ci`: about $0.55 an hour idle**, before storage.
  * three Standard_B2s (~$0.12/h);
  * two GP_Standard_D2ds_v5 servers (~$0.35/h; the replica needs General
    Purpose);
  * the load balancer's rules (~$0.05/h);
  * two public addresses and the endpoint (~$0.02/h).
* **`testidp`:** three Standard_D2s_v5 (~$0.29/h), **about $0.72 an hour**.
* **A cell:** `testidp` again, plus the inter-cell load balancer (~$0.03/h),
  a global server (~$0.17/h) and an endpoint. That is **about $0.93 an hour
  a cell**, so **`testidpna` about $1.9 and `globalidp` about $2.8 an hour**,
  plus inter-region transfer on the peering and the replication, and Traffic
  Manager's queries and health checks (a few dollars a month).
* **Long-lived, and the one surprise: ACR Premium is about $50 a month, and
  each geo-replica as much again.** With `globalidp` listed that is four
  regions, about **$200 a month**, for as long as the foundation lists them.
  A registry in Standard with no replication is $20 a month, and cells would
  pull across regions. Change `azurerm_container_registry.main` if that
  trade is wanted.
* **Also long-lived:**
  * per region, a key vault and keys (about $1 a month);
  * the key-encryption keys: software keys, charged per operation (a few
    operations per data key per node start), so cents a month;
  * a workspace, by volume;
  * the public zone ($0.50 a month).

## What to look at first on the first apply

* **The Azure Monitor agent's data collection rule association on a
  Flexible scale set.** It is associated with the scale set
  (`nodes.tf`). If no Syslog rows arrive, associate it with each VM instead.
* **Cross-region read replicas of a server that has only a private
  endpoint and public access off**, and the replica's own endpoint. If Azure
  refuses one, VNet integration is the documented path.
* **Flexible Server's `18`.** The provider accepts it. Check that the regions
  offer it on General Purpose.
* **A replica's `customer_managed_key`** naming its own region's key and
  identity.
* **The Application Health extension against a self-signed certificate** on
  8081 (`dev`, which has no public name). If it will not accept one, the probe
  can be `http` on a port the service answers plainly.
* **The private endpoint's `member_name`/`subresource_name`,
  `postgresqlServer`**, with a static address.
* **The load balancer's hairpin.** Check that a node reaching its own public
  name arrives from the outbound address the `self` rule admits.
* **The health probe's source is `AzureLoadBalancer`.** It is admitted
  explicitly because the deny rules sit ahead of Azure's defaults.
* **RBAC propagation.** A node that starts before its grants are honoured
  retries for five minutes (registry, vault). The foundation waits 90 s after
  its own grants before writing.
* **Traffic Manager's geographic behaviour when a pinned child is
  degraded.** Check it answers the child's endpoints, not the `WORLD` ones.
* **The key-encryption key.** Check that the rotation policy is accepted as
  written (`P1Y` rotation, `P2Y` expiry, `P30D` notice). Check that a node's
  first start logs the `kek-rsa` key and its version, and that
  `/admin/secrets` reports the key with only the rotation policy refused. In a
  multi-region environment, check that a non-primary cell starts and reads
  `global-db-app-password` from the global vault.
* **An `AuthorizationFailed` naming an action** on plan or apply: add it to
  `foundation/iam_deployer.tf`'s role, and an administrator re-applies.

## Running it by hand (NOT YET RUN)

```bash
AZURE_SUBSCRIPTION_ID=<id> deploy/azure/bootstrap-state.sh               # once, administrator
cp deploy/azure/foundation/foundation.tfvars.example deploy/azure/foundation/foundation.auto.tfvars   # fill in
TF_STACK=foundation AZURE_SUBSCRIPTION_ID=<id> deploy/azure/terraform-local.sh dev apply   # administrator
terraform -chdir=deploy/azure/dns-delegation init \
  -backend-config=subscription_id=<id> -backend-config=resource_group_name=iya-sts-terraform-state \
  -backend-config=storage_account_name=<account>
terraform -chdir=deploy/azure/dns-delegation apply -var subscription_id=<id>   # AWS + Azure credentials

# the three images, from the repository root
R=<registry login server>/iya-sts
docker build -t $R:<tag> --build-arg STS_CLOUD_SDKS="@azure/keyvault-secrets @azure/keyvault-keys @azure/identity" .
docker build -t $R:schema-<tag> -f deploy/azure/schema-init/Dockerfile .
docker build -t $R:init-<tag> -f deploy/azure/node-init/Dockerfile .
az acr login --name <registry name>
docker push $R:<tag>; docker push $R:schema-<tag>; docker push $R:init-<tag>

# as a deployer, from here on
AZURE_SUBSCRIPTION_ID=<id> IMAGE_TAG=<tag> deploy/azure/terraform-local.sh testidp apply     # 1 region
AZURE_SUBSCRIPTION_ID=<id> IMAGE_TAG=<tag> deploy/azure/terraform-local.sh testidpna apply   # 2 regions
AZURE_SUBSCRIPTION_ID=<id> IMAGE_TAG=<tag> deploy/azure/terraform-local.sh globalidp apply   # 3 regions
AZURE_SUBSCRIPTION_ID=<id> deploy/azure/terraform-local.sh globalidp destroy
```

**The foundation's `terraform-local.sh` run passes `dev` only because the
launcher wants an environment name**; the foundation ignores it. Its
variables come from `foundation.auto.tfvars`. The entrypoint passes the
subscription and derives the state account from it.
