---
title: A CDN in front of a cloud deployment
nav_order: 18
---

# A CDN in front of a cloud deployment

Every cloud deployment pattern in `deploy/` can put its provider's content
delivery network in front of the load balancer. The edge ends a browser's TCP
connection close to the browser and carries the request over the provider's
network. On `testidp` in AWS this turned a path that stalled for 9 to 70
seconds on about one fetch in six into 30 fetches out of 30 under 1.5 seconds.

| Pattern | CDN | Turned on by | Where it is |
|---|---|---|---|
| AWS, one region | CloudFront | `cloudfront_enabled`, `direct_hostname` | `deploy/aws/environment/cloudfront.tf` |
| AWS, several regions (cells) | one CloudFront distribution, held by the primary cell | the same two settings in `envs/<env>.tfvars` | the same file, and `dns_cells.tf` |
| GCP, one region | Cloud CDN behind a global external Application Load Balancer | `cdn_enabled`, `direct_hostname` | `deploy/gcp/environment/cdn.tf` |
| Azure, one or several regions | Azure Front Door Standard | `cdn_enabled`, and `direct_hostname` (in the cells file for several regions) | `deploy/azure/environment/frontdoor.tf` |
| AWS and GCP together (`testidpmc`) | the AWS primary cell's CloudFront distribution, in front of both clouds' cells | `cloudfront_enabled`, `cdn_enabled`, and `direct_hostname` in the cells file | `deploy/multicloud/interconnect/routing.tf` |

**Only AWS single-region (`testidp`) has been applied.** The other patterns are
written and checked offline (`terraform validate` and a mocked `terraform test`
render). No `terraform plan` has been run against GCP, Azure or the multi-cell
and multi-cloud AWS environments.

## Two names

A CDN ends TLS, so a client certificate never reaches a node through it, and it
carries only HTTP. Every pattern therefore has two names:

| Use | Name |
|---|---|
| Browsers, OAuth and OpenID Connect clients, the issuer | `public_hostname`, at the CDN |
| Client certificates (certificate sign-in, RFC 8705), Kerberos, LDAP, SPIFFE, CRLs and OCSP | `direct_hostname`, at the load balancer |

With several regions, the direct name is the routing tree that used to be the
public name (Route 53 geolocation and latency or geoproximity records, or Traffic
Manager on Azure). The CDN uses the direct name as its origin, so an edge reaches
the nearest healthy region. The tree is resolved from the edge, not from the
browser, so a pinned country is matched by where the edge is. The service, not
DNS, decides where a person's data is served, so a request that lands in the
wrong region is relayed or refused there as before.

New certificates name the direct host in their CRL and OCSP addresses. The nodes'
own certificate carries both names.

## Presenting a client certificate

The public name stays the issuer. A client that has to present a
certificate dials the direct name. Set `global.mtlsBaseUrl`
(`STS_MTLS_BASE_URL`) to `https://<direct host>`: scheme and host, no path,
query or userinfo, and port 443 omitted. The AWS task sets that when
CloudFront is on
([CloudFront in front of the load balancer](aws-cluster.md#cloudfront-in-front-of-the-load-balancer)).
GCP and Azure use the same variable and do not set it. A single-region GCP
deployment lists no `global.edgeProxies`, so an empty base keeps today's
self-alias: the mutual-TLS aliases equal the canonical endpoints.

The base is the service's, never one realm's: every realm's aliases move
with it, and a realm override is refused (`STS-CORE-0015`). It is set
and reset only in the default realm: `POST /admin-api/config/set` through a
realm's prefix is refused (`STS-TLS-0102`), whoever asks. A realm
override written by an earlier 1.2.0 development build stays in the store
and is not read (`STS-CORE-0008` at the start). While the base is set,
`global.publicBaseUrl` and `oauth2.issuer` cannot be emptied so that
nothing pins the issuer, nor pinned on the direct host (`STS-TLS-0100`).

With the base set, `mtls_endpoint_aliases` names the token, revocation,
introspection, pushed-authorization and userinfo endpoints on that origin,
plus the realm prefix, and the device authorization, CIBA
(`backchannel_authentication_endpoint`) and grant management endpoints
where they are on. Each alias is the endpoint's own path on the direct
origin, built from the endpoint rather than by replacing its prefix, so a
realm pinned only by `oauth2.issuer` moves too; an endpoint the service
cannot place is left where it is and logged once (`STS-TLS-0099`). The
issuer does not move. A custom listener that
asks for a certificate still wins over the base for the alias host.
Discovery fetched on the direct host — `Host` is that host;
`X-Forwarded-Host` is not read — answers 303 to the same path on the
pinned public issuer, `Cache-Control: no-store`. The `Location` is not
built from `Host`.

Leave the base empty while `global.edgeProxies` is set and no custom
listener asks for a certificate. Mutual TLS is then not advertised.
`tls_client_auth` and `self_signed_tls_client_auth` leave the three
authentication-method lists, and
`tls_client_certificate_bound_access_tokens` is omitted (`STS-TLS-0092`,
logged once). `global.trustedProxies` alone does not do that. A value the
write rule refuses is not stored (`STS-TLS-0091`): the host must differ
from the pinned issuer, be listed in `tls.hostnames`, and be a door that
asks for a certificate.

No client-certificate header is forwarded or trusted through the edge. An
address in `global.edgeProxies` is not an RFC 9440 proxy, even when it is
also pinned as one (`STS-TLS-0096`, logged once). The request is given an
empty client-certificate view. A certificate-bound token presented at the
public name, where that certificate is not on the connection, is still
invalid (`STS-OAUTH-0091`).

The sign-on cookie stays host-only. Do not set `authn.cookieDomain` to
share it with the direct name: a `__Host-` cookie cannot carry a `Domain`.
The browser's certificate control still needs `certSignIn.handoff`, which
stays off. The base alone publishes the aliases and does not show the
control. A browser that opens `GET /tls/sign-in` on the direct name with
no certificate is sent to the pinned sign-in screen. One that presents a
verified certificate starts the session on the direct name and returns to
that screen to confirm it. See
[Sign in with a client certificate](configure-tls.md#sign-in-with-a-client-certificate).

### A client assertion's audience

A client that authenticates with `private_key_jwt` or `client_secret_jwt`
should put the **issuer** in the assertion's `aud`, not the token
endpoint's URL. The issuer names this authorization server whichever of
its two names the request is sent to, so one assertion is accepted at the
public token endpoint and at its alias alike; a token endpoint URL names
only one of them.

### The browser's certificate handoff is bound to the browser

The navigation token the sign-in screen offers is minted only for a
browser that already holds a session on the public name, and it carries a
keyed digest of that session. The transfer the direct name mints from it
is bound to the same digest, so only that browser can read the holder's
name or accept the sign-in: a transfer link sent to anybody else is
refused (`STS-TLS-0098`, 403) and starts no session — the login
cross-site request forgery a bare link would otherwise be. The accept is
single-use under concurrency: of several accepts of one transfer, exactly
one succeeds.

### AuthZEN

Every AuthZEN decision endpoint — `access_evaluation_endpoint`,
`access_evaluations_endpoint` and the three search endpoints — uses the
direct base when caller authentication asks for a certificate (`mtls`,
the default, or `mtls+bearer`) and the base is set. A bearer caller stays
on the public name. `policy_decision_point` stays the public identifier.

## What the edge caches

Only the static surfaces: every `*.js` and `*.css` file and everything under
`/web/` (and `/realm/<realm>/web/`). The edge follows the service's own
`Cache-Control`, so an answer marked `no-store` or `no-cache` is never kept.
Every other answer — API calls, protocol endpoints, documents carrying keys — is
neither cached nor compressed at the edge, because compressing a secret beside
text the caller chose is the BREACH attack. No error response is cached.

## What the service is told

| | AWS (CloudFront) | GCP (Cloud CDN) | Azure (Front Door) |
|---|---|---|---|
| Allowlist (`allowed_cidrs`) at the edge | AWS WAF, IPv4 | Cloud Armor, at the backend and at the edge | Front Door WAF on the connecting address |
| `X-Forwarded-Host` and `-Proto` | set by the distribution, replacing a caller's | replaced by the URL map | set by Front Door; only the public name is served |
| The edge's addresses | `global.edgeProxies` and `global.trustedProxies` | `global.trustedProxies` only | `global.edgeProxies` and `global.trustedProxies` |
| Origin secret (`global.edgeSecret`, header `X-Origin-Verify`) | yes | no | yes |

An origin secret is needed where the provider's edge addresses are shared by
every one of its customers, so that another customer's CDN pointed at this load
balancer is refused (error code `STS-CORE-0165`). Google's front ends reach a
backend only from a load balancer in the same project, and every Google health
check comes from those same addresses without any header, so GCP trusts them as
proxies and does not ask them for a secret.

A node that calls its own public name does not go through the edge: inside the
node the name points at its own load balancer.

## Limits

* Certificate sign-in and RFC 8705 mutual TLS work only at the direct name.
  See [Presenting a client certificate](#presenting-a-client-certificate).
* CloudFront limits a URL to 8,192 bytes and an origin's first byte to 60
  seconds; the GCP and Azure patterns use a 60-second origin timeout too.
* The AWS allowlist is IPv4 only, so IPv6 is off at CloudFront.
* The origin secret is part of the CDN's configuration, so anybody who can read
  that configuration can read it.

See [A cluster in AWS](aws-cluster.md) for running the AWS patterns and
[Several regions (cells)](cells.md) for how cells are routed.
