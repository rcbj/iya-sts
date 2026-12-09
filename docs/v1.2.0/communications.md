---
title: Communication inventory
nav_order: 15
---

# Communication inventory

This page lists every connection iya-sts accepts and every connection it makes:
who it authenticates and what it carries. It describes product mode.

`GET /admin/sts-metadata` lists every HTTP endpoint from the running service.
[Listeners](listeners.md) covers ports and which application answers on each.

## Inbound

| Port (default) | Protocol | Who connects | How they are authenticated | What it carries |
|---|---|---|---|---|
| 8081, `global.port` | HTTPS | Browsers, applications, API clients | Per endpoint: session cookie, client authentication, token, DPoP, mutual TLS | Every HTTP protocol, the console and the portal |
| Custom listeners | HTTPS | As you define | `clientAuth` on the listener, then per endpoint | Hosted applications mapped to them |
| 8082 | Plain HTTP | Anyone | None. RFC 5280, RFC 5019 and RFC 8894 expect it | CRLs, OCSP, issuer certificates, SCEP |
| 88, TCP and UDP | Kerberos | Clients | Kerberos pre-authentication | Tickets |
| 636 | LDAPS | Directory clients | Simple bind, app password, or SASL EXTERNAL with a client certificate | Directory operations |
| 389 | Plain LDAP | Directory clients | Off in product (`ldap.plainListener`). On, it answers only the root DSE in product | Root DSE |
| SPIFFE sockets | gRPC, per realm | Workloads and agents | Workload API has no authentication by specification, SPIRE Server API needs an X509-SVID | SVIDs and bundles |
| Cell channel | HTTPS, mutual TLS 1.3 | Other cells | Their certificate | Cell traffic, when cells are configured |
| Embedded debugger, 8444 | HTTPS | Administrators | A token only console administrators are issued | The debugger, when installed |
| Unix socket | Internal | Request workers | Local to the container | Dispatched requests |
| Unix socket | Internal | The embedded debugger's api process | Local to the container, mode 0600. Only requests that passed the debugger listener's sign-in gate are relayed to it | The debugger's `/api` calls |

The remote PEP container connects in over mutual TLS.

## Outbound: infrastructure you configure

| Connects to | Named by | Authenticates | Carries |
|---|---|---|---|
| The database (PostgreSQL) | `persistence.databaseUrl` | The database's certificate, verified; a password from `persistence.databasePasswordProvider` | The store |
| The secret store or key management service | `keys.kekProvider` and related settings | The service's client certificate or cloud identity | Key wrapping, secrets |
| A mail relay or provider | `mail.transport` | The transport's credential. Verified TLS | Mail |
| The malware scanner | `malwareScan.url` | Verified TLS in product | Uploaded files |
| An attribute source's database | An attribute source, limited by `attributeSources.hostPatterns` | Verified TLS and its credential | Attribute lookups |
| Audit export destinations | The administrator, on Audit export | Verified TLS and the destination's token | Audit events |
| Secret push destinations | The administrator, on the destination | Verified TLS and its write credential | Rotated passwords |
| Outbound SCIM services | The administrator, on the client entry | The client's bearer token | Provisioning |
| Container task metadata | The platform, on ECS | None: a link-local address in the task | The task's addresses, for SPIFFE targeting |
| Risk dataset and FIDO downloads | `risk.mdsUrl`, dataset sources, `devices.androidStatusUrl` | Verified TLS | Public datasets |
| The Pwned Passwords API | `risk.breachApiUrl` | Verified TLS | A five-character prefix of a password's SHA-1 hash, and nothing else |
| CRL and OCSP responders | The certificate being checked, only once its chain verified | The answer's signature, from the certificate's issuer | Revocation lookups |
| An external AuthZEN PDP | `authzen.externalPdpUrl`, used only while `authzen.externalPdp` is on (off by default) | Mutual TLS with `authzen.externalPdpClientCertFile` and its key; the PDP's certificate verified, against `authzen.externalPdpCaFile` when set. https only, even where plain http is allowed elsewhere | An evaluation before an RFC 8693 token exchange: the token's claims. No answer, or a refusal, means no token |
| A CSP report collector | `cspReports.forwardUrl` (empty, the default, sends nothing). Per process, set only by a service administrator | Verified TLS, under the same outbound rules as federation's back channels | Each accepted Content Security Policy violation report as a record: the realm, the directive, the page's path without its query, the blocked origin and the disposition. Never the report as the browser sent it |

## Outbound: addresses an administrator or a partner names

A signed or configured record names these. A request cannot.

| Connects to | Named by |
|---|---|
| Federation partners: token, UserInfo, JWKS, metadata and sign-out endpoints | A federation relationship |
| Back-channel logout, CIBA notification, and provider command callbacks | A client's registration |
| Shared Signals receivers and a partner's transmitter | A stream, or a federation relationship |
| OpenID Connect claims providers | `/admin/claim-providers` |
| OpenID Federation Trust Chain and Entity Collection | The realm's Trust Anchors and subtree, and bounded by `oidfed.maxChainDepth` and related limits |
| A SAML metadata lookup (MDQ) | `saml2.mdqBaseUrl`, with only the entityID as a path |
| A GNAP resource server's owner lookup | The resource server's entry |
| Sigstore registries for image signatures | `spiffe.dockerSigstoreAllowedRegistries` |
| A partner's profile photo | A partner's verified assertion, after sign-in, never awaited |

## Outbound: locations a caller can name

Some URLs below are supplied by a caller, such as GNAP's push address. In each
case the listed condition decides whether it is dialled. In product mode a
private, loopback, link-local or reserved address is dialled and the
connection pinned, unless `security.blockPrivateAddresses` is on. A literal
public IP address and a cloud metadata address are refused.

| What | Condition |
|---|---|
| A client's `jwks_uri` | The registered value, when a key is needed |
| GNAP `interact.finish` push URI | Named by the client in its grant request. Held to `gnap.pushFinish` and https in product |
| XACML PEP notification URL | Configured for the PEP. Held to the same address rules |
| A `sector_identifier_uri` | Fetched once, when the client registers it |
| An RFC 9101 `request_uri` | Only the address the client registered |
| A status list in a credential | Only under a signature from a trusted issuer |
| RFC 9728 metadata import | An administrator with Admin Write, by address |
| A `did:web` in SIOPv2 | Only when enrolled, or during a person's own enrolment after every other check passed |
| A person's WebFinger host | Off by default per relationship (`fedWebFinger`). The result must fall within the partner |
| SPIFFE `http_challenge` | Only if the realm's `spiffe.httpChallengeAllowedDnsPatterns` matches |
| An AuthZEN callback | Must equal a URL registered for the requesting PEP |
| A Bluesky account's data server | Reached only with a DID the relationship's issuer answered, from `federation.atprotoPlcDirectory` |
| The embedded debugger's requests | The administrator using the debugger names each one (token endpoints, KDCs, directories, TLS handshakes). They are made by the debugger's own api process, which holds none of the service's secrets. In product it may dial only this service and the addresses in `debugger.allowedDestinations`; in development private addresses are allowed. Its own address guard applies, not the rules in the next paragraph. See [The embedded debugger](debugger/access.md) |

These requests follow the same rules in product mode: no redirects, a private
address dialled and the connection pinned unless `security.blockPrivateAddresses`
is on (an address an administrator configured stays diallable, see
[Every outbound call asks the list](#every-outbound-call-asks-the-list)), a public IP address or a domain name dialled only when
`security.outboundAllowedHosts` names it, a cloud metadata address refused, a response size cap
(`federation.maxResponseBytes`) and a timeout (`federation.outboundTimeoutMs`).
Each is https with verified TLS, except SPIFFE's `http_challenge`, which fetches
a 64-byte value over plain HTTP by its nature. `federation.outbound` turns off
the partner back channels.

### Limit the hosts this service dials

A fresh instance allows the calls a new deployment needs. Two settings narrow
them: `security.outboundAllowedHosts` and `security.blockPrivateAddresses`.

**What a fresh instance dials.** In development `security.outboundAllowedHosts`
is `*`, the exact token for any host name. In product the list is empty.
`security.blockPrivateAddresses` is off. The host list is asked in both modes.
A public IP address or a domain name is refused unless the list names it.
Development dials an address the list allows and leaves the connection
unpinned. Product pins the connection to the address that was checked.

| What is asked | Development | Product |
|---|---|---|
| A host name the list allows | Dialled, unpinned | Dialled, and the connection is pinned |
| A host name the list leaves out | Refused | Refused |
| A private, loopback, link-local or reserved address | Dialled, unpinned, even when the list is empty | Dialled and pinned, unless `security.blockPrivateAddresses` is on |
| A literal public IP address | Dialled, unpinned, only when that address is an entry. `*` does not name it | Dialled and pinned only when that address is an entry. Otherwise refused |
| A [cloud metadata address](#cloud-metadata-addresses) | Dialled while the list matches | Refused, even when the list names it. Private addresses being allowed does not change this, and a risk URL that points at one is refused too |

`*` is that exact token for a host name. A name is allowed when one entry is
`*`, when it equals an entry, or when it ends with an entry that starts with a
dot (`.example.com` is every name under that domain). A token that is only a
dot matches no host name. A public IP address is allowed only by an entry that
is that address.

**An upgraded install reads an empty list as `*`.** Release 1.1.x read an
empty list as "any public host", and that empty list was its default. So
`postgres/upgrade-1.1.0.sql` and `mariadb/upgrade-1.1.0.sql`, which every
1.1.x database store runs before its first 1.2.0 start, store the marker
`security.outboundEmptyMeansAny` = `true` for the default realm, every realm's
fallback, where no value is stored. They write no list. With the marker on,
an **empty effective list** — after every level a value is resolved from
([How a value is resolved](configuration.md#how-a-value-is-resolved)), a
trust realm's own included — is read as `*`, and `STS-FED-0254` is logged once
per realm. A list that names hosts, from the store, the environment or an
appconfig file, is used exactly as written, so a narrow list stays narrow. A
new install never runs the script, has no marker, and an empty list refuses
every public host. Tighten an upgraded install by naming the hosts, or by
turning `security.outboundEmptyMeansAny` off. Where the script did not run —
the in-memory store, or an ldif store, which has no upgrade script — 1.1.x's
`env/defaults.js` (`outboundAllowedHosts: ""`) refuses every public host. See
[From 1.1.x: an empty `security.outboundAllowedHosts` now refuses every public host](configuration.md#from-11x-an-empty-securityoutboundallowedhosts-now-refuses-every-public-host).

**An IPv6 entry is compared as an address.** `[2001:DB8:0::1]`,
`2001:db8::1` and `2001:0db8::0001` are one entry. Each entry and each host
is compared in the WHATWG URL parser's compressed lower-case form without
brackets, and an IPv4-mapped address (`::ffff:192.0.2.10`) as the IPv4
address it reaches.

**An empty list blocks public addresses and domain names.** A list that is
empty, or only spaces and commas, blocks every public IP address and every
domain name, in both modes. It does not block a private, loopback, link-local
or reserved address, and it does not block the three downloads this service
makes for itself — the hosts of `devices.androidStatusUrl`, `risk.mdsUrl` and
`risk.breachApiUrl`. Clearing one of those URLs is how that download is turned
off.

**A named list still leaves those three diallable.** Name the partners,
clients and receivers you mean, for example
`idp.partner.example,.trusted-partners.example,receiver.siem.example`. A
public IP or a domain name absent from that list is refused before the name is
resolved, in either mode. The three risk-download hosts stay diallable,
including when one of them is a literal public IP or a private address and
`security.blockPrivateAddresses` is on, and including when the list is empty.
A cloud metadata address stays refused in product.
`federation.outbound` off stops the partner back channels before the list is
asked.

**Revocation hosts an operator names.** In product a private revocation
address is dialled and pinned unless `security.blockPrivateAddresses` is on.
A host in `pki.revocationInternalHosts` is still dialled when that switch is
on, and the connection is pinned to the address that was checked. It is not
exempt from the cloud metadata rule: in product a listed host that is, or
resolves to, a cloud metadata address is refused. A public IP listed there
is dialled and pinned. One named only in `security.outboundAllowedHosts` is
dialled and pinned. One named in neither is refused. `pki.revocationInternalHosts`
is a separate list. See [PKI](pki.md).

**Cloud metadata addresses.** In product these are refused whatever either
list says, by name, by literal address and by the address a name resolves
to. The connection then goes to the address that was checked, so a name
cannot answer one of these at connect time after answering something else
when it was checked.

| Address or name | What answers there |
|---|---|
| `169.254.169.254` | The instance metadata service of Amazon EC2, Google Compute Engine, Azure, Oracle Cloud Infrastructure, OpenStack, DigitalOcean and others |
| `169.254.170.2` | Amazon ECS task metadata and task-role credentials |
| `169.254.170.23`, `fd00:ec2::23` | The Amazon EKS Pod Identity agent |
| `fd00:ec2::254` | Amazon EC2 instance metadata over IPv6 |
| `fd20:ce::254` | Google Compute Engine metadata on IPv6-only instances |
| `100.100.100.200` | Alibaba Cloud ECS instance metadata |
| `192.0.0.192` | Oracle Cloud Infrastructure Compute Classic metadata |
| `168.63.129.16` | The Azure WireServer |
| `metadata.google.internal`, `metadata.azure.com`, `instance-data`, `instance-data.ec2.internal`, `metadata.tencentyun.com`, and any name below them | The providers' metadata names |

Every spelling of an address counts: in brackets, with a zone id or a
trailing dot, an IPv4 address inside an IPv6 one (`::ffff:169.254.170.2`,
`::a9fe:aa02`, `64:ff9b::a9fe:a9fe`), and the IPv4 shorthands a URL accepts
(`0xa9feaa02`). The Amazon VPC DNS resolver (`169.254.169.253`) and Amazon
Time Sync (`169.254.169.123`) are not metadata and are not on the list.

**On a cloud, turn `security.blockPrivateAddresses` on.** Since 1.2.0 product
dials link-local and private addresses by default. The list above is then the
only thing between a URL a caller supplies and the provider's credentials
endpoints, and a provider may add one. With the switch on, every link-local
and private address is refused as well, and only the hosts in
`pki.revocationInternalHosts` and the three risk-download hosts are dialled
inside your network.

**GNAP.** A push to plain `http` on a loopback address is delivered in
product unless `security.blockPrivateAddresses` is on. An empty host list
does not stop that push.

**How to close the network.**

* Name the exact host names, a leading dot for a whole domain, and any public
  IP address, of the partners, clients, receivers and revocation hosts you
  dial. Product starts with none of these.
* Leave the list empty to refuse every public IP and every domain name. The
  three risk downloads and a private address stay diallable.
* Turn `security.blockPrivateAddresses` on to refuse a private, loopback,
  link-local or reserved address in product. A cloud metadata address stays
  refused in product with the switch off. A public IP stays refused unless
  that address is on the host list.

Set the list on Server configuration (`/admin/config`, *Web security*), with
`POST /admin-api/config/set`, or with `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS`.
The private-address switch is `STS_SECURITY_BLOCK_PRIVATE_ADDRESSES`. Collect
the names from the federation relationships, the clients' registered
callbacks, the Shared Signals streams and the claims providers, then watch
the log for refusals.

### Every outbound call asks the list

Every outbound call this service makes asks `security.outboundAllowedHosts`
before it dials. That includes the calls an administrator configures, not only
those a caller or a published document names:

| Call | Code when the list refuses it |
|---|---|
| A federation partner's token, UserInfo, key set and discovery addresses | `STS-FED-0255` |
| SPIFFE's Kubernetes, kubelet, GCP, Azure and Sigstore requests, claims providers, the AuthZEN external PDP and the CSP report forwarder | The caller's own failure code |
| An outbound SCIM client's base URI and token endpoint | `STS-SCIMC-0036` |
| An XACML PEP's notify URL, on top of `xacml.pepNotifyAllowedHosts` | `STS-XACML-0066` |
| An audit export destination, at the save and at every delivery | `STS-AUDIT-0005` |
| The SMTP relay (`mail.smtpHost`) | `STS-MAIL-0250` |
| The ICAP malware scanner (`malwareScan.url`) | `STS-CORE-0187` |
| A HashiCorp Vault or OpenBao secret destination | `STS-SECDEST-0019` |
| An attribute source's database | `STS-ATTR-0016` |
| A cloud provider's SDK: AWS KMS, Secrets Manager and SES, Azure Key Vault and Communication Services, Gmail, and the SPIFFE AWS and Azure attestors' and the ECS target reconcile's look-ups | `STS-CORE-0188` |

**A cloud provider's own service domains need no entry, for that provider's
SDK only.** Each SDK that accepts a connection agent is given one that asks
the list before it connects, and pins the connection to the address checked.
The provider's own domains pass without an entry:

| Provider | Implied domains |
|---|---|
| AWS | `*.amazonaws.com` |
| Google Cloud | `*.googleapis.com` |
| Azure | `*.vault.azure.net`, `*.communication.azure.com`, `login.microsoftonline.com`, `management.azure.com` |

They are implied only for the provider whose SDK makes the call, and that SDK
runs only where you configured the provider: an Azure client still needs an
entry to reach `*.amazonaws.com`. Any other host must be on the list. That
includes an endpoint override such as `AWS_ENDPOINT_URL` or
`spiffe.awsIidEndpoint`, a private endpoint name, AWS China regions
(`*.amazonaws.com.cn`) and Azure's national clouds. In product a cloud
metadata address is refused even under a provider's own domain.

An address an administrator configured, which every row above is, stays
diallable when it is private, whatever `security.blockPrivateAddresses` says.
These destinations had no address rule before, and a relay, a scanner or a
directory server usually lives on a private network. The list, the product
refusal of a [cloud metadata address](#cloud-metadata-addresses) and the
pinned connection apply to each. The relay, the scanner and the database are
checked when the connection or pool is built, and the connection is pinned to
the checked address while the certificate is still checked against the name.

**What the list does not govern.** These connections cannot be held to it:

| Connection | Why |
|---|---|
| The database store (`persistence.*`) and the secret store that holds the key-encryption key and the database password | They are opened before any setting is read, and the list is itself stored in the database. A Vault or OpenBao secret destination on the same origin as that secret store is exempt for the same reason: the database password's rotation pushes back to the store it is read from |
| Google Cloud's Secret Manager and Cloud KMS clients, and the SPIFFE GCP attestor's Compute client | They speak gRPC, or Google's REST fallback, and take no connection hook. Their endpoint is always Google's own `*.googleapis.com` |
| The cloud credential providers: the AWS default credential chain, Azure's `DefaultAzureCredential` and Google's application default credentials | They reach the platform's own identity endpoint, which is a metadata address by design |
| The container's own task metadata (`ECS_CONTAINER_METADATA_URI_V4`) and the cluster's node snapshot of it | The platform supplies the address to the process. It is held to a narrower rule instead: plain http to an IP address that is either the ECS agent's own `169.254.170.2` or not link-local. Any other link-local or cloud metadata address is not read (`STS-CORE-0189`) |
| A peer cell (`cells.*`) | The cells of one deployment are one service, reached over mutual TLS with this service's own certificate. A list edit must not split it. In product a peer is still not dialled at a cloud metadata address or by a name that did not resolve, and every connection is pinned to the address resolved (`STS-CELL-0070`) |
| Unix sockets: the request workers, the Docker Engine API | Nothing leaves the host |
| A hardware security module | The PKCS#11 library opens its own connection |
| The embedded debugger | It has its own guard, `debugger.allowedDestinations` |
| `risk/risk_install.js` and `spiffe/workload_agent.js` | Separate processes an operator runs, not this service. The risk downloads are already exempt |
| The healthcheck probe | It dials loopback only |

The database, the secret store, the module, the unix sockets, the debugger
and the separate processes do not take the metadata refusal either. The
first two are opened before the stored settings are read, the next two never
leave the host, the debugger has its own guard, and the processes are not
this service.

ACME validation dials nothing. See [ACME](acme.md).

With `security.leavingNoticeTrustsOutboundHosts` on, a `*` entry trusts every
outside host name on the portal, the front page, the reports application and
the console. That asterisk is the development default; product defaults the
list to empty. The switch is off by default. See
[Browser pages](product-security.md#browser-pages).

## Outbound TLS

Every outbound TLS connection in the three tables above — the database, the
secret store, mail, SCIM, Shared Signals, audit export, federation partners
and the rest — takes its versions, suites, key-exchange groups and signature
algorithms from an **outbound TLS profile**. In product mode the default
offers only forward-secret AEAD suites (TLS 1.3, and ECDHE AES-GCM for TLS
1.2) with hybrid ML-KEM key exchange first; in development it offers
Node.js's own list. A target that needs something else is mapped to a named
profile by URL prefix, host, domain suffix or CIDR. See
[Outbound TLS profiles](configure-tls.md#outbound-tls-profiles).

## What is not reached

Nothing dereferences WS-Federation's `wreqptr`. Nothing dials a service
provider's metadata address while issuing.

## Related

* [Listeners and hosted applications](listeners.md)
* [TLS](tls.md)
* [Docker Compose](docker-compose.md#ports)
* [Federation](federation.md)
