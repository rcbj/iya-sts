# deploy/gcp/

**The standard three-node iya-sts cluster on Google Cloud, built and destroyed
by Terraform (issue #95)** — `deploy/aws/`'s single-region pattern
(`deploy/aws/CLAUDE.md`), rebuilt out of GCP's parts. Nothing here runs inside
the service; the service image's build removes `deploy/` altogether.

**WRITTEN AND CHECKED STATICALLY ONLY, BY rcbj'S INSTRUCTION (2026-09-30):**
nothing was applied, no image was built and no plan ran against GCP. The
checks were `terraform fmt -check`, `init -backend=false` and `validate` in
all three stacks, `bash -n` on every script, and an offline `terraform test`
render of `environment/` with a mocked provider for `dev` and `testidp`
(the cloud-init and the six units a node gets, read by eye). The first apply
is its test; *What to look at first*, below, lists what is most likely to
need a change.

| Path | Lifetime | What it is | Applied by |
|---|---|---|---|
| `bootstrap-state.sh` | once | the GCS state bucket `iya-sts-terraform-state-<project>`, versioned | an administrator |
| `foundation/` | long-lived | the APIs, the KMS key ring and key (and the service agents' use of it), **the service's key-encryption key `iya-sts-kek` and each environment's node account's use of it (#391)**, Artifact Registry `iya-sts`, the log bucket and sink, **the public zone `gcp.iyasec.io`**, the deployer service account, **one node service account per environment** (and one member account per PEP environment, `pep_environments`, #1284), and **one certificate secret per environment with a public name** | an administrator |
| `dns-delegation/` | once | the NS record `gcp.iyasec.io` in **the Route 53 zone `iyasec.io`**, naming Cloud DNS's name servers | an administrator with AWS **and** GCP credentials |
| `environment/` | per run | VPC, firewall, passthrough network load balancer, Cloud SQL primary + replica behind a Private Service Connect endpoint, secrets, three zonal managed instance groups of one VM each, the public A record | the deployer (impersonated) |
| `environment/envs/<env>.tfvars` | per environment | what a named environment sets differently; `dev` and `ci` have none | the deployer |
| `environment/units/` | per run | the systemd units (and the disk script) cloud-init writes on every node | — |
| `node-init/` | per image | `sts-secrets` and `sts-cert`: Secret Manager → env files, and the ACME certificate; `sts-secret-files` (#1284): Secret Manager → files, for a remote PEP member's PEM keys | built by hand for now |
| `pep-cluster/` | per PEP environment | **a remote XACML PEP cluster as an environment of its own (#1284)**: its own VPC, Cloud NAT on one reserved address, a global external Application Load Balancer with a Google-managed certificate and a Cloud Armor policy, a zonal instance group per member (or one regional group), `provision.sh` writing each member's keys to Secret Manager — never to state or metadata. Values in `pep-cluster/envs/<env>.tfvars` (`testpep`); state at `environment/<env>/pep-cluster/<cluster>` (*A remote PEP cluster*, below). Written and checked statically only | the deployer; `provision.sh` by a person |
| `schema-init/` | per image | `postgres/schema.sql` against Cloud SQL — **AWS's `apply.sh`, not a copy** | built by hand for now |
| `Dockerfile`, `entrypoint.sh`, `terraform-local.sh` | per run | the Terraform image and its launcher, AWS's arrangement | a person |

## AWS keeps iyasec.io; GCP answers gcp.iyasec.io

**AWS manages the `iyasec.io` public zone and always will** (rcbj,
2026-09-30). GCP gets a sub-domain: `foundation/dns.tf` makes the Cloud DNS
zone `gcp.iyasec.io`, and `dns-delegation/` writes one NS record into Route
53 naming its four name servers — read from the zone, so the two cannot
disagree. Until that record exists nothing under `gcp.iyasec.io` resolves
from the internet and an ACME DNS-01 challenge fails.

`testidp` on GCP is therefore **`test-idp.gcp.iyasec.io`**. One name served by
both clouds is #97's question (below), and Route 53 is where it will be
answered.

**No DNSSEC**: it would need a DS record in the parent beside the NS record,
and the parent's signing is AWS's.

## What each AWS piece became, and why

| AWS | GCP | Why this and not the obvious alternative |
|---|---|---|
| ECS on Fargate, one service per AZ, desired count 1 | **One zonal managed instance group per zone, size 1**, on Container-Optimized OS; `node-a`'s group STABLE before the others are made | Cloud Run publishes HTTP(S) on one port and terminates TLS — no 389/636/88/gRPC, no client certificate. GKE publishes everything and is a cluster to keep. COS is kept current by Google, which is what Fargate bought. A group, not a bare VM, because it **autoheals** on `/healthcheck` as ECS replaced a task |
| Task definition: `cert-init`, `schema-init`, `iya-sts` | systemd units from cloud-init: `sts-disk` → `sts-registry` → `sts-secrets` → `sts-cert` → `sts-schema` → `sts-node` | `Requires=`/`After=` is `dependsOn: SUCCESS`: a node whose certificate or schema failed does not start |
| ECS `secrets` injection | `sts-secrets` reads Secret Manager into env files on `/run` (a tmpfs); the containers take them as `--env-file` | Nothing secret is ever in instance metadata, which anybody who can describe the VM reads. The database password is still read by the SERVICE through `common/secrets.js`'s `gcp` provider — the path #51 exists to exercise — and so is the KEK with `kek_provider = "secret"`; by default the KEK is a Cloud KMS key the service never reads (*The key-encryption key*, below) |
| NLB, TCP passthrough, PROXY v2, client-IP preservation off | **Regional external passthrough NLB** (backend-service based), one static address, two forwarding rules | A passthrough NLB is not a connection endpoint at all — the node's TLS is the client's, so `GET /tls/sign-in` and RFC 8705 work. It **preserves the client's address and sends no PROXY header**, so the nodes run `STS_PROXY_PROTOCOL=off` and trust no proxy |
| 443 → 8081, 80 → 8082 on the NLB | **Docker publishes them** (`-p 443:8081`, `-p 80:8082`, the rest 1:1) | A passthrough load balancer does not translate ports |
| Five target groups; the Server API (8181) registered BY ADDRESS by hand. The Workload API is not published (#324) | One backend service (the three instance groups); SPIFFE's 8092/8181 are a second forwarding rule on the same address | A forwarding rule takes five ports. **The register-by-address workaround and its "re-apply after every restart" are gone**: the backend follows its instances. **8092 is still published here.** #324 was applied on AWS only, and this stack was not rewritten. Preserving the client address is a different fact from the declaration #166 requires |
| A health check per target group | One HTTPS GET of `/healthcheck` on 443 | A backend service takes one. **A node whose LDAPS failed to bind stays in service**, where on AWS it failed to reach steady state; the failure is still on `GET /admin/ldap/service` |
| Three security groups | Firewall rules targeted by the nodes' SERVICE ACCOUNT: `allowed_cidrs` → the LB address on the published ports; Google's health-check ranges on 443; egress 443, 53 (only with a public name, for the ACME client's propagation check) and 5432 to the endpoint, everything else denied | The client's packets reach the node directly, so the rule AWS put on the NLB is on the nodes, with the LB's address as its DESTINATION — an allowed client can reach the published ports and not a node's own address. A service account rather than a tag, because a tag is set by anybody who can edit an instance |
| RDS PG18 primary + replica, `rds.force_ssl`, project key | **Cloud SQL PG18 primary + replica** in two zones, CMEK, `ssl_mode = ENCRYPTED_ONLY`, `GOOGLE_MANAGED_CAS_CA`, 14 daily backups with PITR | — |
| Private subnets | A **Private Service Connect endpoint** (the private subnet's `.10`) | Private services access peers the VPC with Google's through a `servicenetworking` connection that does not tear down cleanly, and an environment is destroyed often |
| The RDS CA bundle baked into the image | The instance's CA, written by cloud-init and read as `NODE_EXTRA_CA_CERTS`; the node dials the instance's `dns_name`, mapped to the endpoint with `--add-host` | The CA arrives with the instance, so ONE image serves every environment; `--add-host` needs no private DNS zone, which the deployer could not make without the right to delete zones |
| Secrets Manager `iya-sts/<env>/<key>`, recovery window 0 | Secret Manager `iya-sts-<env>-<key>`, CMEK, one region | A secret id may not hold `/`. Read the bootstrap password with `gcloud secrets versions access latest --secret=iya-sts-testidp-bootstrap-admin-password`, and the bootstrap administrator's NAME (2026-11-10; AWS's `bootstrap-admin-username`, `STS_ADMIN_BOOTSTRAP_USERNAME`, read once and kept) from `iya-sts-testidp-bootstrap-admin-username` |
| An **exportable** ACM certificate, exported by `cert-init` on every start | An **ACME certificate** (Let's Encrypt, DNS-01 in `gcp.iyasec.io`) kept in the **foundation's** secret `iya-sts-<env>-tls`; `node-a` issues or renews it, the others wait | *The certificate*, below |
| The private zone for the service calling its own name (#311) | **Nothing** | A passthrough LB's address is configured locally on every backend by the guest agent, so a node dialling its public name is answered by itself |
| EBS volume for risk uploads (#214) | A second persistent disk per VM (10 GiB, CMEK), mounted at the same container path, **emptied on every start** | A persistent disk survives a reboot where the EBS volume did not; emptying it keeps it temporary space |
| `awslogs`, a log group in foundation | Docker's `gcplogs` driver, a sink into a 14-day CMEK log bucket in foundation | Logs are project-wide, so they outlive the environment by construction |
| Deployer ROLE with two permissions boundaries, fenced by name, tag and region | Deployer SERVICE ACCOUNT, **impersonated** (no key), fenced by the PROJECT and by creating NO identity | *The deployer*, below |
| `host-credentials.js` | Nothing | The provider refreshes impersonated tokens itself; the expired-session lock cannot happen |

**THREE CONSECUTIVE FAILURES REPLACE THE NODE (#330).** The one health
check's `unhealthy_threshold` is 3, at a 10-second interval, and each
managed instance group autoheals on that check. A new node is left alone
for `mig_initial_delay_sec` (600). After that, three failures in a row
recreate it. Two successes mark it healthy again. The check is still the
one HTTPS GET of `/healthcheck`: a node whose LDAPS never binds is not
replaced for that. The inter-cell check uses the same failure count and
only removes the backend from that pool.

## A CDN: Cloud CDN behind a global Application Load Balancer (#1341)

**rcbj's decision (2026-11-13): a CDN on every pattern.** `cdn_enabled` and
`direct_hostname` (`envs/testidp.tfvars` sets both) add `environment/cdn.tf`,
whose header argues each decision; AWS's CloudFront (`deploy/aws/CLAUDE.md`,
*CloudFront*) is the pattern:

* `public_hostname` → a global external Application Load Balancer
  (EXTERNAL_MANAGED) with a Google-managed certificate; `direct_hostname` → the
  passthrough NLB, for mutual TLS, Kerberos, LDAP, SPIFFE and revocation
  (`PKI_DISTRIBUTION_*` name it). The node's ACME certificate carries both.
* Two backend services over the same instance groups (named port `https`):
  `api`, no CDN and no compression (BREACH); `static`, Cloud CDN
  `USE_ORIGIN_HEADERS`, negative caching off, chosen by a URL-map regex.
* The URL map REPLACES `X-Forwarded-Host` and `-Proto`; another Host is
  redirected to the public name. Cloud Armor holds `allowed_cidrs` at the
  backend and, for cache hits, at the edge.
* **No origin secret, on purpose**: the front ends (35.191.0.0/16,
  130.211.0.0/22) reach instance-group backends only for this project's load
  balancers, and every Google health check comes from them without a header,
  so `global.edgeProxies` would refuse every health check. They and the ALB's
  address are `STS_TRUSTED_PROXIES` instead.
* A node's own public name is `--add-host`ed to the passthrough address, so a
  self-call stays local, as before.
* **A GCP cell of a multi-cloud environment** gets CloudFront instead (the
  AWS primary's distribution): its nodes trust CloudFront's ranges and require
  `edge-secret` once `deploy/multicloud/gcp-global` hands them both, and its
  certificate carries the direct name.

**PROVEN OFFLINE ONLY**: `fmt -check`, `init -backend=false`, `validate`, and
`environment/tests/cdn.tftest.hcl` (four runs; 11 pass with `kek`). No `plan`
ran: GCP was never applied, so the foundation's data sources have nothing to
read. **First apply, look at**: an instance group shared by the passthrough
backend (CONNECTION) and the ALB's (UTILIZATION) — Google restricts mixed
balancing modes on one group; the managed certificate provisioning once the
public name resolves to the new address; and the deployer's roles
(`loadBalancerAdmin`, `securityAdmin`) covering Cloud Armor's edge policy.

## A remote PEP cluster: `pep-cluster/` (#1284, 2026-11-23)

**AWS's remote PEP cluster on GCP: an environment of its own, written and
checked statically only.** `deploy/aws/pep-cluster/` is the design and
`deploy/aws/CLAUDE.md`, *A remote PEP cluster*, the argument — the PEP image
behind a load balancer with a WAF in front, reaching the identity service at
`idp_url` over the internet, reading nothing of any iya-sts environment
(rcbj, 2026-11-23). AWS's was built and a whole browser sign-in verified
through it; **nothing here has been applied**: `fmt -check`, `init
-backend=false`, `validate`, `tests/render.tftest.hcl` (ten runs, mocked
provider), `bash -n` and ShellCheck on the scripts. The first apply is its
test.

| AWS | GCP | Why |
|---|---|---|
| ECS service of one task per member | a ZONAL managed instance group of size one per member, on COS, spread round the zones | an environment's nodes' arrangement (*What each AWS piece became*); autohealing on the member's `/healthcheck` |
| one shared service, Application Auto Scaling | one REGIONAL group and a regional autoscaler by CPU | the same choice, GCP's parts |
| ALB + regional AWS WAF | **a global external Application Load Balancer (EXTERNAL_MANAGED) + a Cloud Armor policy** on every backend | WAF's GCP counterpart is Cloud Armor, on a backend service |
| ACM certificate | a Google-managed certificate for every name the balancer answers | its key never leaves Google, which is what an edge certificate wants |
| ALB `lb_cookie` on the proxy | `GENERATED_COOKIE` affinity, a day | a sign-in, its session and its DPoP key live in one member |
| decision API on port 9443 | on **`decision_hostname`**, port 443 | a global external ALB's forwarding rule takes 80, 8080 and 443 only |
| a notify PORT per member | a notify NAME per member, `<member>.<public_hostname>`, routed to that member's group alone, behind a Cloud Armor policy of its own admitting `notify_cidrs` | the same port limit; a host rule per member is the stable per-member address |
| NAT gateway, one EIP | **Cloud NAT on one reserved address** (`MANUAL_ONLY`), and Private Google Access on the subnet | the members have NO external address; Google's APIs are reached privately, only the identity service through the NAT |
| ECS `secrets` from Secrets Manager | **node-init's new `sts-secret-files`**: five Secret Manager secrets a member, into files on `/run/pep` (a tmpfs), mounted read-only | a PEM value has newlines, which `sts-secrets`' env file refuses |
| an execution role of its own | **the foundation's `iya-sts-pep-<env>` account** (`pep_environments`) | the deployer creates no identity (*The deployer*); the account holds the log and metric writers and reading the registry — no `dns.admin`, no KEK |
| the companion as a second container | the same, in the PEP container's network namespace (`--network container:xacml-pep`) | `127.0.0.1:9700` is each member's own; no firewall rule names 9700 |

**THE CLOUD ARMOR RULES (`armor.tf`)**, in order: the eight preconfigured WAF
rule sets (CRS 3.3 — sqli, xss, lfi, rfi, rce, protocolattack,
scannerdetection, methodenforcement) at sensitivity 1, then `allowed_cidrs`
THROTTLED (under `waf_rate_limit` a minute per address allowed, over it 429),
and the default deny — the signatures BEFORE the allowlist, because an allow
ends evaluation. **The throttle and the allowlist are one rule matching the
allowed ranges**: a throttle's `conform_action` ends evaluation too, and the
first version's throttle on `*` ahead of a separate allow admitted every
address under the limit, so the deny-all was never reached. Caught in review;
`tests/render.tftest.hcl` now refuses any allow or throttle on `*`. Cloud Armor inspects the first 8 KB of a body and passes the
rest, where AWS's SizeRestrictions_BODY was counted; neither blocks an
application's large POST.

**THE KEYS ARE IN NO STATE AND NO METADATA.** `provision.sh` creates and
writes each member's five secrets (`<name>-<env>-pep-<cluster>-<member>-
<part>`: `assertion-key`, `assertion-cert`, `https-cert`, `https-key`,
`service-ca`), regional under the project key like an environment's, a new
version for a changed value and the older ones disabled, never an empty one.
The stack looks each up by name and grants the members' account
`secretAccessor` on the four a member mounts — `assertion-cert` is only what
makes the utility idempotent. On the VM `pep-secrets` runs
`sts-secret-files` into `/run/pep`; a part with no version (the pair before
the second pass, the anchor where the service's certificate is public) is
simply absent, and `anchor.env` names `PEP_TLS_CA` only when the anchor is
there. A new pair reaches a member at its next boot, so the second pass
`rolling-action replace`s each member it issued one to.

**THE NUDGE IS OFF BY DEFAULT**, for AWS's reason: an iya-sts environment's
nodes leave from addresses that change, so `provision.sh` stops nudging the
rows (`xacml/disable-pep`) and the members poll every 15 seconds. With
`notify_cidrs` the per-member names exist and are advertised.

**THE PEP ENVIRONMENT IS NAMED LIKE ANY OTHER** (`testpep`, its values in
`pep-cluster/envs/`), its state at
`environment/<env>/pep-cluster/<cluster>` (`entrypoint.sh`), and its name
must be in the foundation's `pep_environments` and NOT in `environments` —
the foundation refuses one name in both, since both would write under
`environment/<name>`.

**What to look at first on the first apply**:

* **The managed certificate** provisions only once every name it carries
  (`public_hostname`, `decision_hostname`, any notify names) resolves to the
  load balancer's address; until then the balancer answers TLS errors.
* **Cloud Armor's preconfigured rules against the proxy's own traffic**: a
  sign-in's callback, a SAML POST in the `saml` identity mode or an
  application's form may trip a CRS signature at sensitivity 1. The sampled
  log on the policy says which rule; lower that one's sensitivity or add an
  `opt_out_rule_ids` rather than turning the set off.
* **Docker on COS and `--network container:xacml-pep`**: the companion's
  unit waits for the PEP container to run; a PEP restart takes the
  companion's namespace with it, which `BindsTo=` should follow.
* **`docker-credential-gcr` with `HOME=/var/lib/pep`**, as the nodes' unit
  assumes for `/var/lib/sts`.
* **The members' egress**: everything but 443 is denied, and DNS goes to the
  metadata server, which no firewall rule governs. If a pull or Secret
  Manager read hangs, check Private Google Access on the subnet and the NAT's
  error log.
* **The deployer's roles**: Cloud NAT, the router, Cloud Armor, the managed
  certificate and the instance groups are inside the roles it holds
  (`networkAdmin`, `securityAdmin`, `loadBalancerAdmin`,
  `instanceAdmin.v1`); a 403 naming a permission is a role to add in
  `foundation/iam_deployer.tf`.

## The certificate

**Google releases the private key of no certificate it issues** —
Certificate Manager's certificates can be presented only by a Google load
balancer that terminates TLS, which is the arrangement AWS reversed on
2026-09-17 because then no client certificate reaches the node. So the
certificate is an ACME one and the node obtains it:

* `foundation/tls_secrets.tf` makes an EMPTY secret per environment with a
  public name. The key is in **no Terraform state**; only the node writes a
  version.
* `node-init/cert.sh`, on every start of every node: read the bundle (key,
  leaf, issuers); if it names the host and has more than `acme_renew_days`
  (30) left, write the two files `tls.certificateFile`/`tls.keyFile` read,
  and stop. Otherwise **node-a alone** runs lego against a DNS-01 challenge
  (its account holds `dns.admin` on the one zone), adds the new bundle as a
  version, **disables** the old ones, and writes it out; node-b and node-c
  wait for it (they start after node-a is stable, so normally it is there).
* **In the foundation, not the environment, because of Let's Encrypt's limit
  of five certificates a week for one name.** testidp is rebuilt many times a
  week; a certificate destroyed with each environment would run out.
* A renewal reaches a node at its next start, as on AWS. A node that cannot
  get the certificate does not start — a self-signed certificate under a
  public name would look healthy.
* `acme_server` can point at Let's Encrypt's STAGING directory to try a new
  environment without spending the limit (untrusted certificates). Google's
  own public CA speaks ACME too but needs External Account Binding; not wired.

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

The database CA (`/run/sts/database-ca.pem`, 0644, read-only) needed nothing;
the env files under `/etc/sts` and `/run/sts` stay root's 0600, because the
Docker daemon reads them, not the container. **They put every secret in the
container's environment**, readable by anything that can inspect the container
or read its `/proc/1/environ`; that is unchanged here and outside #254.

## The deployer, and what is weaker than AWS

GCP has no permissions boundary and scopes almost nothing by name or label,
so `foundation/iam_deployer.tf` fences the deployer three other ways: **the
project** (every project role is bounded by it — so this deployment wants a
project of its own), **no identity creation** (the node accounts are made by
the foundation, one per entry in `environments`, and the deployer may only
attach its environment's — `iam.serviceAccountUser` on that account), and
**resource-level grants** where the resource exists first (`dns.admin` on the
one zone, object admin on the state bucket). **An environment the foundation
does not list cannot be applied**: its account does not exist. Adding one is
an administrator's re-apply, as a new `public_dns` name is on AWS.

**Two things are weaker than on AWS, and they are stated rather than hidden:**

* **One identity per VM.** ECS read a task's secrets as the EXECUTION role and
  ran the container as the TASK role, so the service could never read the
  database master password. Every container on a VM reaches the same metadata
  server, so the service here COULD read every secret of its environment.
  Closing it would mean blocking the service container from the metadata
  server, and the service reaches its KEK through it — the Cloud KMS key by
  default, which the VM's identity can USE and never read.
* **`secretmanager.admin` reads every secret in the project**, the
  foundation's certificate keys included — the price of the deployer granting
  per-secret access at all. A dedicated project keeps "every secret" small.

## The key-encryption key: in Cloud KMS by default (#391)

**Every value the service seals is sealed under a data encryption key (DEK),
and every DEK is wrapped by the key-encryption key (KEK).** `environment/kek.tf`
chooses where the KEK is, with `kek_provider`:

| `kek_provider` | The node is told | What it means |
|---|---|---|
| **`kms`** (the default) | `STS_KEYS_KEK_PROVIDER=gcp-kms`, `STS_KEYS_KEK_REF=projects/<p>/locations/<home>/keyRings/iya-sts/cryptoKeys/iya-sts-kek` | **The key never leaves Cloud KMS.** The node asks it to wrap and unwrap each DEK (with the DEK's additional authenticated data), once per DEK at start; no KEK bytes are in the process, a secret, the state or a backup |
| `secret` | `STS_KEYS_KEK_PROVIDER=gcp`, `STS_KEYS_KEK_REF=<the environment's kek secret>` | #95's arrangement: 32 random bytes READ into the process. Anybody who can read the secret — the node, the deployer (`secretmanager.admin`), an owner — holds the key to everything |

`kms` is the default because the project's rule is the most secure choice by
default and the weaker one on request.

**A DEDICATED KEY IN THE FOUNDATION, `iya-sts-kek`, beside `main` in the home
ring — not `main`, and not one per environment:**

* **Not `main`**: `main` is used by Google's service agents to encrypt
  storage (secrets, Cloud SQL, disks, the registry, logs). A node account
  with encrypt/decrypt on it could have the KMS decrypt what the agents
  sealed; on `iya-sts-kek` it can only wrap and unwrap DEKs. Different
  purpose, different grantee, different rotation (`main` 90 days, the KEK
  `kek_rotation_period`, a year).
* **Long-lived, one for the project**: a Cloud KMS key cannot be deleted —
  only its versions destroyed — so a key made by each environment apply
  would leave one behind every time `dev` or `ci` is torn down. Every
  environment on `kms` names this one key, and a key in one location is
  usable from every region.
* **One key name everywhere**: the service stores the key's resource name in
  every wrapped DEK and refuses a row whose name differs, so every node must
  configure the identical name — read from the foundation, never spelt — and
  it is the KEY's name, never a version's (the service refuses a version).
* **Rotation is the key's own**: on a new primary version, each node re-wraps
  at its next start every DEK wrapped under a version that is no longer
  primary. An old version may then be DISABLED; never DESTROY one a database
  backup may still need.

**THE NODE'S RIGHTS ARE GRANTED IN THE FOUNDATION, on that one key**, to every
listed environment's node account (`kms.tf`, `kek_nodes`) — the deployer holds
no IAM administration role, so `environment/` cannot make the grant:

* `roles/cloudkms.cryptoKeyEncrypterDecrypter` — wrap and unwrap;
* **`roles/cloudkms.viewer`** — the service calls `getCryptoKey` at start to
  check the key is ENCRYPT_DECRYPT, GOOGLE_SYMMETRIC_ENCRYPTION, with an
  enabled primary, and **`cloudkms.cryptoKeys.get` is not in the encrypter
  role**. Without it the node stops at start with a 403.
* **since 2026-11-30, `<name>_kek_rotator`** (`kek_rotator`, `kek_rotate`;
  `kek_rotation_grant`, default true) — a CUSTOM role of exactly
  `cloudkms.cryptoKeyVersions.create` and `cloudkms.cryptoKeys.update`, bound
  on the key. `keystore.rotateKek()` makes two calls for `gcp-kms`
  (`common/secrets.js`): `createCryptoKeyVersion`, then
  `updateCryptoKeyPrimaryVersion`; it then re-wraps every DEK under the new
  primary at once. Without it the daily `keys.kek-age` job (365 days by
  default since #2342) logged STS-KEYS-0219 every day once the key was due.
  **Before rotating, the job reads the primary version's `createTime`**
  (`getCryptoKey`, which the viewer role above already allows), so a
  rotation by `kek_rotation_period`, by another environment's nodes or by an
  operator restarts its clock instead of being followed by a second one.
  **And it reads the key's own schedule** (`rotationPeriod` while
  `nextRotationTime` is set, the same read): with `kek_rotation_period` no
  longer than `keys.kekMaxAgeDays` (a year each by default) it leaves
  rotation to Cloud KMS and never makes a version itself. **The custom role
  is defined whatever `kek_rotation_grant` says** (the review of #2347): a
  deleted role id is reserved for about a week, so making and destroying it
  with the toggle failed `true -> false -> true`. Only the binding follows
  the toggle. Custom because no predefined role is narrower than
  `roles/cloudkms.admin`, which also destroys versions. **What
  `cryptoKeys.update` gives beyond the rotation**: the key's rotation period,
  labels and which existing version is primary. None disables or destroys a
  version, so nothing sealed becomes unreadable. `false` withdraws the binding; the role stays.

Nothing project-wide; the GCP cells' accounts get nothing. An environment on
`secret` holds the two roles on a key it never calls, because the deployer
could not add them at the environment's own apply. On `kms` the node LOSES its
read on the `kek` secret (`secrets.tf`) unless a migration is under way.

**MIGRATING an environment that ran on `secret`** (its database holds DEKs
wrapped under the secret) — `STS_PREVIOUS_KEK_*` is the service's rotation
mechanism, and the secret is the previous KEK:

1. apply `kek_provider = "kms"`, `kek_migrating_from_secret = true`: every
   node also gets `STS_PREVIOUS_KEK_PROVIDER=gcp` and
   `STS_PREVIOUS_KEK_REF=<the kek secret>`, and re-wraps every DEK under the
   KMS key at start;
2. let EVERY node start that way;
3. apply `kek_migrating_from_secret = false`.

A new environment needs neither. **The `kek` secret is generated on `kms` too**:
step 1 reads it, and a backup taken before the migration was wrapped under it.

**A GCP CELL (#97) MUST BE `secret`**, and `kek.tf` refuses `kms` there: a
cell's KEK is the global one AWS made and every cell on both clouds shares
(`deploy/multicloud/gcp-global`), and an AWS cell cannot use a Cloud KMS key.
`deploy/multicloud/envs/testidpmc.gcp.tfvars` sets it. **The cell KEK**
(`STS_CELL_KEK_*`) cannot be a KMS key at all — the service refuses one — and
stays a secret everywhere.

**The image needs `@google-cloud/kms`** beside `@google-cloud/secret-manager`
in `STS_CLOUD_SDKS` (*Running it by hand*, below); without it the node stops at
start naming the package. **The foundation must be re-applied with #391
before an environment applies on `kms`**: the environment looks the key up by
name and fails at plan when it is not there.

`environment/tests/kek.tftest.hcl` and `foundation/tests/kek.tftest.hcl` hold
all of this offline (mocked providers): `terraform -chdir=deploy/gcp/<stack>
init -backend=false`, then `terraform test`.

## Cloud SQL's names and TLS

**An instance name carries a random suffix** (`iya-sts-<env>-primary-<hex>`):
Cloud SQL will not give a deleted instance's name to a new one for up to a
week, and an environment is rebuilt far more often.

**The node verifies the server by name.** Under `GOOGLE_MANAGED_CAS_CA` the
certificate names the instance's `dns_name`, with the root's trailing dot;
node's TLS strips a trailing dot on both sides, so `STS_DATABASE_URL` names
the host without it and verification passes. **libpq does not strip it**, so
schema-init's psql runs `verify-ca` (`schema_init_sslmode`) — the CA is still
verified, the name is not. `deploy/aws/schema-init/apply.sh` learned
`STS_SCHEMA_SSLMODE` for this (verify-full by default and nothing weaker than
verify-ca; AWS sets nothing and is unchanged).

## What was not ported, and why

* **`run-suite.sh` and `suite-callbacks/`.** The suite can be pointed at
  `service_url` like any environment, but the two callback jobs need a
  GCP task of their own. The outputs keep AWS's names where there is a
  counterpart so the port is mostly the callback stack.
* **Cells (`global/`, #98) on GCP alone.** This is the standard
  single-region pattern. **A GCP cell of a multi-cloud environment is this
  stack with `cell` set (#97)** — the shared network, a region's key, the
  inter-cell load balancer, the Cloud SQL copy of the global tier —
  `deploy/multicloud/CLAUDE.md` argues it; `cell` empty renders what is
  described above.
* **Mail.** GCP has no mail-sending service; the service's SMTP, ACS and Gmail
  transports can be configured through `extra_environment`.
* **`spiffe-realm/` for additional realms.** A realm's ports would be one more
  forwarding rule on the same backend service — no address registration.
* **Unpublishing the Workload API (#324).** `spiffe_default_ports` still
  names `workload` (8092) beside `server` (8181). AWS stopped publishing
  8092 (`deploy/aws/CLAUDE.md`); this stack was not rewritten, because only
  AWS has been applied. A passthrough NLB here preserves the client address
  and sends no PROXY header. That is a different fact from the declaration
  #166 requires.
* **A GitHub workflow.** It should authenticate with Workload Identity
  Federation and impersonate the deployer, not hold a key.

## With #96 (Azure) and #97 (multi-cloud load balancing) in view

* The layout — `foundation/`, `environment/`, `envs/`, a launcher and an
  init image — is the one an Azure stack can copy, and the environment
  outputs keep AWS's names (`service_url`, `public_hostname`, `secrets`,
  `load_balancer_ports`, `spiffe_default_ports`, `image_tag`) plus `lb_address`
  and `cloud = "gcp"`, so a script reading several clouds reads one set of
  keys.
* **Route 53 stays the only place `iyasec.io` is answered**, so #97's
  cross-cloud records (latency, weighted or failover over AWS's NLB and GCP's
  `lb_address`) go there. A name served by both clouds would need both
  clouds' nodes to present a certificate for it — AWS's exportable ACM
  certificate and GCP's ACME one would be two different certificates for one
  name, which is allowed; `cert.sh` would need the shared name as a second
  domain, validated in Route 53 rather than Cloud DNS.

## What it costs

Estimated from 2026 on-demand list prices in us-west1, not measured:

* `dev`/`ci`: three e2-medium (~$0.10/h), two `db-custom-1-3840` Cloud SQL
  instances (~$0.13/h), the forwarding rules and the PSC endpoint
  (~$0.035/h), four external IPv4 addresses (~$0.02/h) — **about $0.29 an
  hour idle**, before disks and backups.
* `testidp`: three e2-standard-2 (~$0.20/h) — **about $0.39 an hour**.
* Long-lived: the two keys (~$0.06/month per version each; the KEK also
  ~$0.03 per 10,000 operations, one per DEK per node start), a public zone ($0.20/month),
  the log bucket and the registry by volume.

## What to look at first on the first apply

* **The CAS certificate's name.** If the node's database connection fails
  hostname verification, look at the server certificate's SANs
  (`openssl s_client -starttls postgres`) against `dns_name`.
  `--add-host` also assumes `dns_name` is populated for a PSC instance.
* **Docker's port mapping to the LB address.** A passthrough packet arrives
  for the forwarding rule's address, which the guest agent adds to the local
  routing table; Docker's DNAT matches `dst-type LOCAL`, so it should map.
  If health checks never pass, check `ip route show table local` on a node
  for the LB address.
* **COS and cloud-init.** The units assume cloud-init re-runs `write_files`
  and `runcmd` on every boot (COS's `/etc` is not kept), and that
  `docker-credential-gcr` writes under `HOME=/var/lib/sts`.
* **`wait_for_instances_status = "STABLE"`** is meant to wait through
  autohealing's verification; if node-b is made before node-a is healthy,
  the ordering needs a health wait of its own.
* **lego's `gcloud` provider** with `GCE_ZONE_ID` (so it needs no project-wide
  zone listing), and the egress rule on 53 for its propagation check.
* **A 403 naming a permission** on plan or apply: add the narrowest role that
  has it in `foundation/iam_deployer.tf`, and an administrator re-applies.

## Running it by hand (NOT YET RUN)

```bash
GOOGLE_CLOUD_PROJECT=<project> deploy/gcp/bootstrap-state.sh           # once, administrator
terraform -chdir=deploy/gcp/foundation init -backend-config=bucket=iya-sts-terraform-state-<project>
terraform -chdir=deploy/gcp/foundation apply -var project_id=<project> \
  -var 'deployer_members=["user:<you>"]'                                # once, administrator
terraform -chdir=deploy/gcp/dns-delegation init -backend-config=bucket=iya-sts-terraform-state-<project>
terraform -chdir=deploy/gcp/dns-delegation apply -var project_id=<project>   # AWS + GCP credentials

# the three images, from the repository root
R=us-west1-docker.pkg.dev/<project>/iya-sts/iya-sts
docker build -t $R:<tag> --build-arg STS_CLOUD_SDKS="@google-cloud/secret-manager @google-cloud/kms" .
docker build -t $R:schema-<tag> -f deploy/gcp/schema-init/Dockerfile .
docker build -t $R:init-<tag> -f deploy/gcp/node-init/Dockerfile .
gcloud auth print-access-token --impersonate-service-account=iya-sts-deployer@<project>.iam.gserviceaccount.com |
  docker login -u oauth2accesstoken --password-stdin us-west1-docker.pkg.dev
docker push $R:<tag>; docker push $R:schema-<tag>; docker push $R:init-<tag>

# as the deployer, from here on
GOOGLE_CLOUD_PROJECT=<project> IMAGE_TAG=<tag> deploy/gcp/terraform-local.sh dev apply
GOOGLE_CLOUD_PROJECT=<project> deploy/gcp/terraform-local.sh dev destroy
```

**The service image is built WITHOUT `STS_DATABASE_CA_URL`**: the Cloud SQL
CA is per instance and arrives on the VM (above).
