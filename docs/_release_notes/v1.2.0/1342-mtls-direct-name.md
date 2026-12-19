---
title: "Mutual TLS behind a CDN uses a direct name"
kind: behaviour-change
issue: 1342
pr: 2456
---

A CDN ends TLS, so a client certificate never reaches a node through the
public name. Set `global.mtlsBaseUrl` (`STS_MTLS_BASE_URL`) to the https
origin of the direct name: scheme and host, no path, query or userinfo,
and the default port 443 omitted. The issuer stays the public name
(`global.publicBaseUrl`, or `oauth2.issuer` when that is what is pinned).
The token, revocation, introspection, PAR and userinfo members of
`mtls_endpoint_aliases` move onto that origin plus the realm prefix.
Discovery fetched on the direct host answers 303 to the same path on the
pinned public issuer, with `Cache-Control: no-store`. The `Location` is
never taken from `Host`, and `X-Forwarded-Host` is not read.

Leave the setting empty and the aliases stay on the public issuer, unless
`global.edgeProxies` is set, the base is empty and no custom listener asks
for a certificate. Then `tls_client_auth` and
`self_signed_tls_client_auth` leave the three authentication-method lists,
and `tls_client_certificate_bound_access_tokens` is omitted. That is
logged once as `STS-TLS-0092`. `global.trustedProxies` alone does not omit
them. A custom listener that asks for a certificate still names the
aliases. A refused write stores nothing (`STS-TLS-0091`): the host must
differ from the pinned issuer, be listed in `tls.hostnames`, and be a door
that asks for a certificate.

The sign-on cookie stays host-only. This does not set
`authn.cookieDomain`, and a `__Host-` cookie cannot carry a `Domain`. The
browser certificate control is offered only when `certSignIn.handoff` is
also on. The base alone publishes the aliases and does not show the
control. That switch stays off.

On AWS the task sets `STS_MTLS_BASE_URL` to `https://<direct_host>` when
CloudFront is on. It does not turn the handoff on and does not widen the
cookie. GCP and Azure take the same variable and are not set by those
stacks. A single-region GCP deployment has no `global.edgeProxies`, so an
empty base keeps the self-alias.

A certificate-bound token presented at the public name is still refused
(`STS-OAUTH-0091`). An edge is not treated as the client's certificate,
and no client-certificate header is trusted through CloudFront
(`STS-TLS-0096`, logged once). A cross-host handoff comes back with
`certcont` or `certxfer` and `h` in the fragment, never `c` or `t`. A bad
proof is HTTP 400 (`STS-TLS-0093`). A continue or `POST /tls/sign-in` from
an edge is HTTP 403 (`STS-TLS-0094`). A lost handoff stays `STS-TLS-0074`.
A dead navigation token is HTTP 400 (`STS-TLS-0095`, not in the body). The
wrong origin or CSRF token on accept is HTTP 403 (`STS-TLS-0097`). A
browser that opens `GET /tls/sign-in` on the direct name with no
certificate is sent to the pinned sign-in screen.

AuthZEN's `access_evaluation_endpoint` uses the direct base only when
caller authentication is mutual TLS and the base is set. A bearer caller,
and `policy_decision_point`, stay on the public name.

See
[Presenting a client certificate](cdn.md#presenting-a-client-certificate).
