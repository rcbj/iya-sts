---
title: OAuth 2.0 & OpenID Connect
---

# OAuth 2.0 and OpenID Connect

iya-sts is a full **OAuth 2.0 authorization server**
([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)) and **OpenID Connect
provider** ([OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)),
with the extensions around them: discovery, PKCE, dynamic registration, token
exchange, pushed and JWT-secured authorization requests, rich authorization
requests, introspection, revocation, JWT access tokens (opaque handles are
off by default) and both OpenID Connect logout notifications. Every trust
realm is its own authorization server, with
its own issuer, keys, clients, codes and tokens, and one realm (or one process)
can publish several named authorization servers side by side.

It is **permissive by default**, because it exists to exercise clients. The
compliance modes, sender constraints and step-up authentication that make it
strict are on their own page: [OAuth security](oauth-security.md).

## Features

### Discovery and keys

Both discovery documents are served, built from one object so they cannot
disagree:

* `/.well-known/oauth-authorization-server`
  ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)), and
* `/.well-known/openid-configuration`
  ([OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)).

For an issuer with a path, both shapes are answered: RFC 8414 *inserts* the
path after the well-known segment (`/.well-known/openid-configuration/tenant1`)
and OpenID Connect Discovery *appends* it
(`/tenant1/.well-known/openid-configuration`). That difference is the usual
reason a discovery fetch 404s.

**Discovery follows the realms on the one listener.** An issuer here is
`https://host[/realm/<id>][/<server>]`: a [trust realm](trust-realms.md), and
optionally a named authorization server inside it. Both shapes read that
path, and the document comes from the realm it names, with the realm's issuer,
keys and endpoints:

| Issuer | Inserted (RFC 8414) | Appended (OIDC Discovery) |
|---|---|---|
| `https://host/realm/acme` | `/.well-known/openid-configuration/realm/acme` | `/realm/acme/.well-known/openid-configuration` |
| `https://host/realm/acme/t1` | `/.well-known/openid-configuration/realm/acme/t1` | `/realm/acme/t1/.well-known/openid-configuration` |

`oauth-authorization-server` takes the same paths. A path that names no issuer
(an unknown realm, or more than one segment after the realm) is a 404, and it
creates no authorization server.

**WebFinger** (Discovery section 2) is at `/.well-known/webfinger` on the host
root and answers for every realm:

* `acct:alice@acme.example`, `alice@acme.example` or a host `acme.example`
  resolve to the realm whose DNS domain it is. The default realm's domain is
  `global.domain`. The person is never looked up, so WebFinger cannot be used
  to find out whether an account exists. An unknown domain is a 404.
* An `https` URL on this service resolves by its path:
  `https://host/realm/acme` is realm acme's issuer.

```bash
curl -s 'https://localhost:8081/.well-known/webfinger?resource=acct:alice@acme.example&rel=http://openid.net/specs/connect/1.0/issuer'
```

The answer is a JRD (`application/jrd+json`) with the issuer link, and it
carries `Access-Control-Allow-Origin: *`, as RFC 7033 section 5 asks. It is
the one response exempt from the CORS allowlist (`global.corsOrigins` and each
application's `appCorsOrigin`), because it holds nothing but a public URL.

The signing keys are at `/oauth2/jwks`. Both documents carry a
`signed_metadata` member (RFC 8414 section 2.1), signed once and reused while
the document is unchanged. The issuer is the base URL the request arrived on
unless `oauth2.issuer` pins it, so one process answers correctly as
`localhost`, under a compose service name and through a published port.
`global.publicBaseUrl` fixes the base for a deployed service.

**What a document says, this server does.** Where a feature is switched off,
the member that advertises it is removed. A document never lists a grant,
response type or endpoint that would be refused.

An OAuth client looks for `oauth-authorization-server`; an OpenID Connect
client looks for `openid-configuration` and nowhere else, so both are needed
for this service to be configurable from either. **The OpenID Connect document
is the RFC 8414 document extended**, not a second copy. It adds only what
Discovery defines on top: `subject_types_supported`,
`id_token_signing_alg_values_supported`, `claims_supported`,
`claim_types_supported`, `prompt_values_supported`, the request and
claims-parameter booleans, `end_session_endpoint` and the logout-notification
booleans. RFC 8414 was written from Discovery and shares its member registry,
so the overlap is real.

* **`check_session_iframe` is absent** unless `oauth2.sessionManagement` is on.
  An invented value would be worse than the member's absence.
* **`acr_values_supported`** is published because the authorization endpoint
  honours `acr_values` (see [OAuth security](oauth-security.md#step-up-authentication-rfc-9470)).
* **`end_session_endpoint`** is advertised because `/oauth2/logout` is the
  whole of RP-Initiated Logout 1.0 (see [Logout](#logout)).
* **`response_types_supported`** includes `id_token token`, and
  **`authorization_response_iss_parameter_supported`** (RFC 9207) is `true`:
  `iss` is on every authorization response, errors included, and a client may
  only *require* it — and so refuse a mix-up attacker's response without it —
  if the metadata says the server sends it.
* The encryption members for ID Tokens, UserInfo and request objects are
  published because each is implemented.

**The appended form rebuilds the issuer from the path it was reached at.** A
document fetched under `/tenant1` that claims to be issued by the bare origin
is one a conforming client must reject. The inserted form behaves like its
`oauth-authorization-server` twin.

### Flows and response types

* **Authorization code**, with **PKCE**
  ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636), `S256` and `plain`).
  In product mode every client must send a `code_challenge`, confidential ones
  included, unless `oauth2.allowConfidentialWithoutPkce` is on
  ([OAuth security](oauth-security.md#the-authorization-code-flow-section-211)).
* **In product mode a client that declares no response types gets `code`
  alone** (RFC 7591 section 2). One with no `oauthResponseType`, and no
  `implicit` grant declared, is refused `unauthorized_client` for any other
  `response_type`, as the token endpoint holds a client with no
  `oauthGrantType` to `authorization_code` and `refresh_token`.
  `oauth2.allowUndeclaredGrants` lifts both.
* **Implicit and hybrid**: every combination of `code`, `token` and
  `id_token`, including `id_token token`.
* **`response_type=none`**: nothing is issued. The response carries `state`
  and `iss`, in the query. `none` combined with another value is refused
  (Multiple Response Type Encoding Practices section 4).
* **Response modes** `query`, `fragment` and `form_post`. `form_post` is
  answered with a self-submitting form that also has a real submit button.
  When an error is shown instead of redirected (RFC 9700 mode, nobody signed
  in), a `form_post` request's way on is a form with a button that POSTs the
  error, never a link carrying it in the URL.
  Without an explicit mode, `code` alone answers in the query and every
  response type that returns a token or an ID Token answers in the fragment
  ([Multiple Response Type Encoding
  Practices](https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html)
  section 2.1). **An error goes where the success would have gone**, so an
  implicit or hybrid request gets its error in the fragment. An explicit
  `response_mode=query` for a response type that returns a token or an ID
  Token is **refused**, and the error goes in the fragment, because section
  2.1 says that encoding MUST NOT be used.
* **JWT-secured responses (JARM)**: the response modes `query.jwt`,
  `fragment.jwt`, `form_post.jwt` and `jwt` (a query for `code`, a fragment
  otherwise) answer with one `response` parameter, a JWT carrying what the
  response would have carried plus `iss`, `aud` and `exp`. It is signed with
  the client's `authorization_signed_response_alg` (RS256 by default, PS256
  under FAPI 1.0 Advanced), and encrypted to its `jwks` where it registered
  `authorization_encrypted_response_alg`. Errors are answered the same way.
  `query.jwt` is refused with a token or ID Token in clear.
* A hybrid response's ID Token carries **`s_hash`** as well as `c_hash`
  whenever the client sent `state` (FAPI 1.0 Advanced's detached signature).
* The **`iss` authorization response parameter**
  ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)) is on every
  authorization response, errors included.
* `prompt=none`, `prompt=login`, `prompt=select_account` (the sign-in screen,
  where whoever signs in is the account selected) and `prompt=consent` for the
  consent screen (below). `none` combined with any other value is refused
  `invalid_request`.
* **OpenID Connect requests need `openid`.** A response type that returns an
  ID Token is refused `invalid_scope` without the `openid` scope. A request
  with no scope gets no scope; it is not given `openid`.
* **The implicit flow** (`id_token`, `id_token token`) requires a `nonce` and
  refuses an `http` redirect URI that is not a loopback address, in every mode
  (OpenID Connect Core section 3.2.2.1). The hybrid `code id_token` and
  `code id_token token` require a `nonce` too (section 3.3.2.1); `code token`
  does not.
* **`id_token_hint`** is verified as an ID Token this authorization server
  issued to the client, with any of its signing algorithms; an expired one is
  still a valid hint, and an encrypted one is refused. If the person signed in
  is not the one it names, `prompt=none` answers `login_required` and
  otherwise the person is asked to sign in again. A Logout Token or an access
  token is not an ID Token, and is refused as a hint even when this realm signed
  it for the same client.
* **`display`** (`page`, `popup`, `touch`) is accepted. There is one sign-in
  page, and it is what all three get. `wap` is not claimed.
* **`ui_locales`** is accepted and honoured on the sign-in screens and the
  consent screen. The discovery document's `ui_locales_supported` lists the
  locales the language chooser offers. A locale with no catalog is skipped.
  See [Languages and regions](languages.md#which-language-a-page-is-drawn-in).
* **`claims_locales`** is accepted and honoured (OpenID Connect Core 1.0
  section 5.2). It is a space-separated list of BCP 47 tags, best first. A
  tag that is not well-formed, or for which nothing is stored, is skipped
  and is not an error. See [Claims languages](#claims-languages).

The authorization endpoint takes **`GET` and `POST`** `/oauth2/authorize`; a
POST carries the request form-serialized (`application/x-www-form-urlencoded`,
OpenID Connect Core section 3.1.2.1). When nobody is signed
in, it hands the browser to the sign-in service
([Authentication](authentication.md)) and continues when the person comes back.
Every protocol here shares that one session.

### Grants at the token endpoint

`POST /oauth2/token` performs every grant its metadata advertises:

| Grant | Notes |
|---|---|
| `authorization_code` | PKCE, DPoP and certificate binding are checked before the code is spent. In every mode the code is redeemed only by the client it was issued to, and `redirect_uri` must be sent and identical to the authorization request's |
| `refresh_token` | carries the scope, resources and authorization details it was granted, and never widens them. Without `offline_access` it is an **online** refresh token and is refused once the sign-on session it came from has ended |
| `client_credentials` | for a client acting in its own name. With no `resource`, `authorization_details`, party-naming scope or scope of this service's own resource server, the token is addressed to the client itself — its `oauthAudience`, else `urn:sts:client:<client_id>` (#550, #3682). Its permissions on another application come from roles, not from `oauthDelegatedPermission` (#551) |
| `password` | development mode only (see below) |
| `urn:ietf:params:oauth:grant-type:token-exchange` | [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) |
| `urn:ietf:params:oauth:grant-type:jwt-bearer` | [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) section 2.1 — see [JWT assertions](jwt-assertions.md) |
| `urn:ietf:params:oauth:grant-type:saml2-bearer` | [RFC 7522](https://www.rfc-editor.org/rfc/rfc7522) section 2.1 — see [SAML assertions](saml-assertions.md) |
| `urn:ietf:params:oauth:grant-type:pre-authorized_code` | OpenID4VCI — see [OpenID4VCI](oid4vci.md) |
| `urn:ietf:params:oauth:grant-type:device_code` | while `oauth2.deviceAuthorization` is on, [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628) — see [Signing in a device](#signing-in-a-device-rfc-8628) |
| `urn:openid:params:grant-type:ciba` | while `oauth2.ciba` is on, CIBA's poll and ping modes — see [Backchannel sign-in](#backchannel-sign-in-openid-connect-ciba-core-10) |
| `urn:ietf:params:oauth:grant-type:uma-ticket` | while `uma.enabled` is on — see [User-Managed Access](uma.md#the-grant) |

**Resource indicators** ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707))
are read for every grant, repeated or not. A scope that names another
application's `client_id` also becomes the token's audience, and a scope naming a
**delegated permission** (a resource application's base URI plus a permission
name, such as `https://example.com/write`) addresses the token to that base URI
and puts the bare permission name in `scope`. **A token for an API is for that
API alone.** The OpenID Connect scopes are left off it, so a client that wants
UserInfo asks for a separate token.

**The default audience.** A token whose request named no audience is
addressed to this service's default resource indicator, `<base>/resource` —
**except a `client_credentials` token** (#550). One that asks for nothing
else (no `resource`, no `authorization_details`, no scope naming an
application or a permission, and no scope of this service's resource server:
the OpenID Connect scopes, SCIM, Shared Signals, the management API and grant
management) is addressed to **the client itself**: its `oauthAudience`
values, or `urn:sts:client:<client_id>` when it declares none. That is the
token a client sends as an RFC 8693 `actor_token`. The default is a URI
because RFC 9068 section 3 asks for "a default resource indicator", and an
RFC 8707 resource indicator is an absolute URI. A client_id that is already
an absolute URI is used as it is. Until #3682 the default was the bare
`client_id`, and a resource server that compares `aud` with it reads the
`urn:sts:client:` prefix instead.

**A resource must name a registered target, in every mode** (#505, and in
development too since #1140), at the
authorization endpoint, at `POST /oauth2/par` and at the token endpoint for
every grant but the token exchange (whose targets are RFC 8693's, below).
**And no access token is minted for any audience no application object
holds** (#1140, `STS-OAUTH-0986`, `invalid_target`): the rule covers the
default audience, an audience a scope or `authorization_details` derived, and
a client's own, not only a `resource` a request names. The client being
served may always be its token's audience, and so may a location the
`authorization_details` type's declaring application answers to. This
service's own four count only while their applications exist. A
registered target is one of this service's own resource servers — the
default resource indicator `<base>/resource` (or a named authorization
server's), which UserInfo, SCIM, Shared Signals and OpenID4VCI accept;
`<base>/admin-api`; `<base>/account-api`; `<base>/report-api` — or an
application registered through the console, `/admin-api`,
`POST /oauth2/register`, an LDAP add or an OpenID Federation, named by its
audience, permission base URI, `client_id` or identifier. The embedded
debugger's api is such an application, seeded in every install. So are this
service's own four, seeded in every realm as applications of the kind
`oauth2-resource-server` that hold each audience: `sts-resource`,
`sts-management-api`, `sts-account-api` and `sts-report-api`
([Applications](applications.md#the-applications-that-are-this-service)).
**A resource object is never a client**: its client_id is refused at the
authorization, token, PAR, introspection, revocation, device authorization
and CIBA endpoints, in every mode (`invalid_client`, `STS-OAUTH-0985`).
Anything else is `invalid_target` (RFC 8707 section 2): redirected to the
client from the authorization endpoint, a 400 from PAR and from the token
endpoint, in development mode as in product.

**A redeemed code is refused if it is presented again, in every mode**, and
what it bought is revoked (RFC 6749 sections 4.1.2 and 10.5): the tokens the
first redemption issued, the refresh tokens rotated from them since, and the
access tokens those refreshes minted. Each is revoked as a replay, so the
grant's CAEP `session-revoked` and `risk-level-change` are sent
([Shared Signals](shared-signals.md)). The refusal says
when the code was redeemed and by which client, or names the field that differs.
The old development courtesy — an identical repeat answered with the same token
set — is still there as `oauth2.codeReplayIdempotent`, off by default and
ignored in RFC 9700, OAuth 2.1 and FAPI mode. **It is weaker than the
specification**; turn it on only for a client under test that cannot yet cope
with the refusal.

RFC 6749 makes a code single use and section 10.5 says a second presentation
SHOULD invalidate what the first issued. A bare *already-used* refusal is
equally true of a stolen code, a reloaded page, a double-submitted form and a
client retrying after a bad `code_verifier`, and names none of them. So:

* **With `oauth2.codeReplayIdempotent` on, a refused presentation leaves
  the code redeemable.** A wrong `redirect_uri`, PKCE verifier or `dpop_jkt`
  binding is refused and the corrected request gets tokens. Off (the
  default, and always in RFC 9700 mode), that first presentation spends the
  code (#424).
* **With `oauth2.codeReplayIdempotent` on, a redeemed code is idempotent for
  the rest of its own lifetime** (`oauth2.authorizationCodeTtlS`, five
  minutes in development and one in product by default). An identical repeat — same client, `redirect_uri`, PKCE verifier
  and DPoP key — gets the **same** token set, down to the `jti`. Nothing is
  minted twice, and a warning is logged each time saying that RFC 6749
  lets an authorization server refuse it. It departs from the RFC, which is why it is off by
  default. **It is also the only setting under which a redeemed code's whole
  token response is kept** — access token, refresh token and ID Token, for the
  rest of the code's lifetime — because a repeat must get those bytes back.
  Off, the record keeps only each issued token's `jti`, which is all the
  refusal needs to revoke them. A code redeemed while it was off and presented
  again after it is turned on is refused, since there is nothing to replay.
* **The refusals say what happened.** A code presented with anything different
  is refused naming the field that differed, when the code was redeemed and by
  which client. A code this service has no record of gets its own message:
  codes are held in memory only, so one issued before the last restart (or by
  a different authorization server) is *gone* rather than *used*, and the
  message says how long the process has been up.
* The OpenID4VCI **pre-authorized code** is not relaxed: its single use is a
  property of the Credential Offer under test.
* **RFC 9700 mode** turns the relaxation off, as its section 4.5 asks.

**What is kept of a code, and of the other one-time values (#614).** Every
store of a value that is only looked up, spent or compared keeps its base64url
SHA-256 and never the value: authorization codes (and their redemption
records), device codes and user codes, CIBA `auth_req_id`s, pushed
`request_uri`s, DPoP server nonces, client-attestation challenges, and the
`state` of the sign-ins this service makes as a relying party. A memory dump,
a replicated change or a stored row therefore yields nothing that can be
presented. A user code is short, so its digest can be reversed by trying every
code; it is hashed anyway, and its short lifetime and the signed-in approval
are what protect it. A back-channel Logout Token, a CIBA ping or push and a
Provider Command keep their token and body only until they are delivered — a
retry sends the same bytes — and then keep their digests; a dead letter keeps
both until an operator retries or drops it.

### Client authentication

Every method in `token_endpoint_auth_methods_supported` is verified when there
is something to verify against: `client_secret_basic`, `client_secret_post`,
`client_secret_jwt`, `private_key_jwt`, `tls_client_auth`,
`self_signed_tls_client_auth`, `attest_jwt_client_auth` and
`attest_jwt_client_auth_dpop` (below, where the realm trusts a client
attester), and `saml2_bearer` (this service's own name for RFC 7522 section
2.2, which registers none). `none` declares a public client.
A method this service cannot verify is refused rather than waved through. A
client that registered **`token_endpoint_auth_signing_alg`** has an assertion
signed with any other algorithm refused `invalid_client`, in every mode (OpenID
Connect Core section 9).

**In product a client authenticates with a public key**
(`oauth2.requirePublicKeyClientAuthentication`, on in product and off in
development, ASVS 5.0.0 10.4.16). A shared secret (`client_secret_basic`,
`client_secret_post`, `client_secret_jwt`) is refused `invalid_client`
(`STS-OAUTH-1057`), and so is a public client, except `sts-admin-console`,
`sts-user-portal`, `sts-report` and `sts-remote-pep` while their method is
`none`. Those four stay public: the three browsers cannot hold a private
key, and the remote PEP proves its key on the grant assertion rather than
as client authentication. They do not meet 10.4.16. An omitted method is
`client_secret_basic` and is refused. Discovery omits the refused methods
while the setting is on. Device authorization and revocation refuse a
public client that is not one of those four. Set
`STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION=false` to allow
secrets and other public clients.

**Redirect URIs.** A client with redirect URIs of its own is held to an exact
match against them in every mode (OpenID Connect Core section 3.1.2.1). A
`client_id` with nothing registered is accepted with any redirect URI in
development mode only; product mode refuses an unregistered client.

A client's keys come from its registered JWKS, from key pairs this service's
certificate authority issued it, or from an `x5c` chain to this realm's Root.
**A registered `jwks_uri` is fetched** when a key is needed, under the
outbound policy (https, no redirects, a size cap; in product a private address
is dialled and pinned when `security.outboundAllowedHosts` admits it, and a
literal public IP or cloud metadata address is refused). The key set is cached for `oauth2.clientJwksCacheS` and fetched
again for an unknown `kid` at most every `oauth2.clientJwksRefetchS`. An
administrator may also give a client keys in a
[key-set truststore](truststores.md#key-sets) bound to it and assigned to the
`client-jws` use case, beside or instead of what it registered. The mutual TLS methods are
described in [OAuth security](oauth-security.md#mutual-tls-rfc-8705).

**An application may hold several client secrets, each with its own expiry.**
The Credentials tab lists them with an Expires column; **Add a client secret**
mints one (with an optional lifetime in days and a description), **Remove**
takes one away at once, and up to `oauth2.clientSecretsMax` (5 by default) are held. Any
unexpired secret authenticates at the token endpoint; the newest unexpired one
is what this service signs and encrypts with where a client secret is the key
(HS256 ID Tokens, JARM). A secret past its expiry is refused in product mode.
**Rotate the client secret** adds a new one and keeps the old ones working for
`oauth2.clientSecretOverlapS`; **Regenerate: replace every secret** replaces
them all at once. The first secret's lifetime can be given when the
application is created (#394): **Lifetime (days)** beside **Generate Secret**
on the create form, or `lifetimeDays` on `POST /admin-api/applications/create`.
A daily scheduler job warns about secrets close to expiry and removes expired
ones an application holds a live secret beside.

#### Mutual TLS clients (RFC 8705)

The methods, certificate binding and the settings that require a binding are
on [OAuth security](oauth-security.md#mutual-tls-rfc-8705). What a client
operator also needs to know:

* **`client_id` is required** in a request that authenticates by certificate.
  An explicit `tls_client_auth_subject_dn` is compared as a name: attribute
  types, OIDs, escapes, case and a multi-valued RDN's order do not matter.
  `_san_uri` is compared exactly, `_san_ip` by value and `_san_email` with the
  domain case-insensitive. The implicit mapping needs a certificate carrying
  `clientAuth`, the application's identifier as CN and
  `urn:sts:application:<identifier>` as a subjectAltName.
* **A declared certificate method is held to in every mode.** Without a
  certificate that authenticates the client, `/oauth2/token` and `/oauth2/par`
  answer `invalid_client` even in development, where client authentication is
  otherwise only observed.
* **Issuing a certificate**: `POST /admin-api/applications/issue-tls-client-certificate`
  takes `application`, `password` and optionally `keyAlg`, `label` and `days`.
  The reply carries the only copy of the private key — a PKCS#12, an encrypted
  PEM key and the PEM chain, all under `password`.
  `revoke-tls-client-certificate` revokes one of the application's own, and
  `pki.applicationTlsClientCertificateMax` caps how many unexpired ones it
  holds, revoked ones included.
  An application's certificate presented at `GET /tls/sign-in` signs nobody
  in: it is a client credential.
* **The subject parameters are ordinary attributes**
  (`oauthTlsClientAuthSubjectDn`, `oauthTlsClientAuthSanDns`, `…SanUri`,
  `…SanIp`, `…SanEmail`), set with the attribute editor or through RFC 7591
  registration. A second one is refused.
* **Bound tokens at the resources.** UserInfo, the credential endpoints, SCIM,
  Shared Signals, `/admin-api` and the embedded debugger refuse a
  certificate-bound token on a connection without that certificate (401
  `invalid_token`), and `/oauth2/introspect` reports the `cnf`. A registration
  asking for `tls_client_certificate_bound_access_tokens` while the main port
  is not TLS is refused. A **public** client's refresh token is bound to its
  certificate (section 4). Presenting a bound token at the public name,
  where that certificate is not on the connection, stays invalid
  (`STS-OAUTH-0091`).
* **Behind a CDN the certificate endpoints move, and the issuer does not.**
  Set `global.mtlsBaseUrl` to the direct https origin. The five
  `mtls_endpoint_aliases` — token, revocation, introspection, PAR and
  userinfo — are that origin plus the realm prefix. Leave it empty while
  `global.edgeProxies` is set and no custom listener asks for a
  certificate, and the service omits `tls_client_auth`,
  `self_signed_tls_client_auth` and
  `tls_client_certificate_bound_access_tokens` rather than promising a
  handshake the edge cannot carry (`STS-TLS-0092`). A custom listener that
  asks still names the aliases. Discovery fetched on the direct host
  redirects to the public issuer. See
  [Presenting a client certificate](cdn.md#presenting-a-client-certificate).
* **`/admin-api` tokens for a client that declares a certificate are always
  bound** (#1050). A client whose entry declares `tls_client_auth` or
  `self_signed_tls_client_auth` — alone or beside another method — or
  `tls_client_certificate_bound_access_tokens` is issued an access token for
  the management API only bound to the certificate on its connection. Without
  one, `/oauth2/token` answers `invalid_request` (`STS-OAUTH-0489`), even when
  the client authenticated with a secret it also declares; an implicit or
  hybrid response that would carry such a token is refused with
  `invalid_request` (`STS-OAUTH-0490`); and `/admin-api` refuses an unbound
  token of such a client, whenever it was issued (`STS-API-0137`). A token for
  any other resource is unaffected, and the token's scopes still decide what
  it may do. The application's Credentials section says whether this applies
  (`credentials.mtls.adminApiBound` in
  `GET /admin-api/applications?application=`).
* **Not done**: binding at the authorization endpoint's implicit flow, which
  the RFC puts out of scope (section 6.4). A setting that requires a
  certificate binding while the main port is not HTTPS refuses every affected
  request (`STS-OAUTH-0527`) rather than letting it through.
* The error codes are `STS-OAUTH-0480..0490`, `STS-REG-0130..0136`,
  `STS-PKI-0180..0181`, `STS-ADMIN-0720..0724`, `STS-API-0110`,
  `STS-API-0137` and `STS-DBG-0030`; the settings that require a sender constraint add
  `STS-OAUTH-0521..0531`, `STS-API-0120..0121` and `STS-DBG-0031..0032`. See
  [Error codes](error-codes.md).

#### Attestation-based client authentication (Wallet Attestation)

This is [OAuth 2.0 Attestation-Based Client
Authentication](https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/11/),
**draft 11**. The OpenID4VC High Assurance Interoperability Profile (HAIP 1.0
section 4.4.1) calls it Wallet Attestation. A client attester (the wallet's
backend) signs a **Client Attestation JWT** that binds a key the client
instance holds (`cnf.jwk`). The instance proves that key on every request.
Nothing goes in the body: the attestation is the `OAuth-Client-Attestation`
header field.

* **Two methods.**
  * `attest_jwt_client_auth` proves the key with an
    `OAuth-Client-Attestation-PoP` header: a JWT with typ
    `oauth-client-attestation-pop+jwt`, `aud` the issuer identifier, a `jti`,
    an `iat` and the current `challenge`.
  * `attest_jwt_client_auth_dpop` (the "combined mode") proves it with the
    DPoP proof alone, signed by the attested key. The combined mode works at
    `/oauth2/token` and `/oauth2/par`, the two endpoints that verify a DPoP
    proof.
  * Introspection, revocation and CIBA take the first method.
  * A registration declares one of the two methods, and the client is held to
    that method's proof.
* **Which attesters are trusted** is set per realm:
  * `oauth2.clientAttestationTrustAnchors` holds PEM trust anchors. An
    attestation carrying `x5c` must chain to one of them, and its signing
    certificate may not be self-signed.
  * `oauth2.clientAttestationTrustedKeys` holds a JWKS of attester keys, used
    for an attestation without `x5c` and selected by `kid`.
  * With both empty (the default), the two methods and the
    `challenge_endpoint` are not advertised. Every attestation is then
    refused.
  * Only asymmetric algorithms are accepted, including the post-quantum ones.
    A MAC-protected attestation is not accepted.
* **Challenges are required** (`oauth2.clientAttestationChallengeRequired`, on
  by default).
  * `POST /oauth2/challenge` answers `{ "attestation_challenge": … }`, with
    `Cache-Control: no-store`, and with a `DPoP-Nonce` when DPoP nonces are
    required.
  * Every response to a request that carried an attestation also carries a
    fresh challenge in `OAuth-Client-Attestation-Challenge`. Use the most
    recent one.
  * Each challenge and each PoP `jti` is good for one successful request. A
    missing or spent challenge is answered 400 `use_attestation_challenge`
    with a fresh challenge.
  * An attestation older than `oauth2.clientAttestationMaxAgeS` is answered
    400 `use_fresh_attestation`.
* **`client_id` may be left out** of a token request. The attestation's `sub`
  names the client. Where the request does name a `client_id`, it must equal
  the `sub`.
* **Bound to the client instance.** A refresh token issued on an attestation
  is redeemed only with an attestation of the same instance key. A code whose
  authorization request was pushed with an attestation is redeemed only by
  that instance. Both refusals are `invalid_grant`.
* **As an additional signal.** A client using another method may send an
  attestation as well. Where the realm trusts an attester, that attestation is
  verified and must hold.
* **Under FAPI 2.0** the two methods are accepted only with
  `oauth2.fapiAllowClientAttestation` on (HAIP's arrangement). FAPI 1.0 never
  accepts them.
* **Not done**: `jku`, a Wallet Attestation's status list, an attester
  certificate's revocation, and the resource-server half of the draft.
* **The error codes** are `STS-OAUTH-0720..0751`. See
  [Error codes](error-codes.md).

### Consent

`GET /oauth2/consent` is drawn the first time a person signs in to an
application for a scope they have not agreed to. Nothing is issued until they
choose **Allow**; **Deny** returns `access_denied`. The answer is written as
`oauthConsent` on the person's own directory entry, one value per (person,
application, scope), so later sign-ins are silent and an `ldapsearch` shows what
was agreed. `oauthGlobalConsent` on an application's entry consents a scope for
everybody without recording anything about anybody. `prompt=consent` asks again,
and `prompt=none` with something outstanding answers `consent_required`.

**`offline_access`** (OpenID Connect Core section 11) is honoured only for a
response type that returns a code, and only with `prompt=consent` or a recorded
consent to `offline_access` for that client. Otherwise it is removed from the
grant. A refresh token issued with it outlives the sign-on session; one issued
without it is refused after the session ends. A recorded consent counts even
with `oauth2.consentRequired` off.

This service's own console, portal and embedded debugger ask for
`offline_access`, and their seeded consent grants it. That is what lets a
console stay signed in after the sign-on session times out (up to the refresh
token's lifetime). Signing out still ends them and revokes their refresh
tokens. Withdraw `offline_access` from an application's global consent on
`/admin/consent` to turn this off: every session of that surface standing on it
ends at its next token renewal, and the person is asked at their next sign-in.

**A public client is asked every time, in product mode**
(`oauth2.consentAlwaysForPublicClients`, on by default there and off in
development). A public client (`token_endpoint_auth_method=none`) cannot prove
which program holds its `client_id`, so an earlier answer, a recorded
`oauthConsent`, does not speak for it. This service's own applications are not
asked.

Consent is **on by default** (`oauth2.consentRequired`). Turning it off means
nothing is asked and nothing is recorded; it does not mean everybody consented,
so turning it back on asks again. `/admin/consent` is the register. The
settings are listed under [Configuration](#consent-permissions-and-claims) and
on the [Configuration](configuration.md) page.

#### How an answer is recorded

Each `oauthConsent` value is three fields separated by a space — when it was
agreed (a GeneralizedTime), the scope, and the `client_id`:

```
oauthConsent: 20260901143000Z openid webapp1
oauthConsent: 20260901143000Z https://example.com/write webapp1
```

* **The `client_id` is last** because it is the only field that may contain
  anything, spaces included; it takes the rest of the value. A scope never
  contains a space. The timestamp is checked against its own shape, so a
  sentence left on the entry by an `ldapmodify` is not read as a consent.
* **One value per (person, application, scope)**, never one per request.
  `openid profile` and `profile openid` are the same agreement, and adding a
  scope to a request does not throw away the agreement to the others. A
  second visit asks only about the **new** scopes, with the ones already
  agreed to under a fold.
* **A delegated permission is recorded by its whole identifier**
  (`https://example.com/write`, never `write`), because two resources may each
  expose a permission of the same name.

**`oauthGlobalConsent`**, on the client application's entry, is an
**override** rather than a record: a scope named there is never asked about,
for anybody, and nothing is written about anybody. Two things follow:

* **Removing one asks everybody again**, including people who would have said
  yes, because nothing was ever written about them. Removing a person's own
  `oauthConsent` asks only that person.
* **It is keyed on (application, scope)**, never on the scope alone. Consenting
  `read` for one application does not consent it for another that spells the
  same word.

Both are ordinary attributes on directory entries, so an `ldapmodify` changes
them like any other configuration, and they persist wherever the directory
does.

#### The consent screen

* `prompt=consent` asks again whatever is recorded, and **takes nothing away**:
  somebody who cancels keeps what they had. `prompt=none` with something
  outstanding is **`consent_required`** (OpenID Connect Core section 3.1.2.6)
  rather than the general `interaction_required`, so a client can tell a
  missing consent from a missing session.
* **The pending consent is server-side.** The only thing in the URL is an
  unguessable id, so there is no return address to rewrite. The answer is a
  **POST** to `/authn-api/consent/{id}` (a GET that recorded consent could
  be given by anything that prefetches a link), the id is spent when it is answered, and the session
  presenting the answer must be the person who was asked.
* **The screen is a static page since #576**: `/oauth2/consent` answers a
  page that is drawn in the browser from `GET /authn-api/consent/{id}` and
  sends Allow or Deny to `POST /authn-api/consent/{id}` as JSON, bound to
  the browser's session by a CSRF token ([the sign-in API](authn-api.md)).
  It needs JavaScript. The answer names the authorization request to go
  back to, so what reaches the application — a redirect, `form_post`, JARM
  — is decided by the authorization endpoint, exactly as before.
* **The screen says where and for how long.** It lists each RFC 8707
  `resource` the request names, and says that consent lasts until the person
  withdraws it and that each grant can keep access for up to the client's
  refresh token lifetime (`oauth2.refreshTokenTtlS`, or the client's own), in
  hours.
* Consent is a question asked of somebody already signed in. It is not a
  password check.

#### What a person sees on `/portal/consents`

The page lists what the person agreed each application may ask for, with a
**Withdraw** button per scope and per application. Below that, under
**Administrative consents**, it lists the scopes an application's global
consent (`oauthGlobalConsent`) answered for them when they signed in to it.
These were agreed for everybody by an administrator, so the person was never
asked and cannot withdraw them there.

A global consent is recorded on the person's entry (`oauthConsentApplied`) the
first time it answers for them, once per application and scope. The section
shows only the records whose global consent still stands, and leaves out a
scope the person has also agreed to themselves, because that one is listed as
theirs. A sign-in made before this record existed is not listed until the
person signs in to that application again.

#### Withdrawing consent

A consent is withdrawn at `/admin/consent` or through
`POST /admin-api/consent/{action}` by an administrator, or by the person
themselves on `/portal/consents`, the user portal's list of what they have
agreed each application may ask for. Whichever door is used:

* **Every token issued under it is revoked at once.** That is every access and
  refresh token the application holds for that person carrying the scope, and a
  refresh token's whole grant with it (RFC 7009 section 2.1). The revocation
  goes on the register every node reads, so the tokens introspect inactive
  everywhere. Withdrawing one scope revokes the whole refresh token.
* **The instant is recorded**: `oauthConsentWithdrawn` on the person's entry,
  and `oauthGlobalConsentWithdrawn` on the application's entry for a global
  consent. A refresh token carries the instant its grant was made, and the
  refresh grant refuses it (`invalid_grant`) when a consent it stood on was
  withdrawn at or after that instant. Consenting again does not revive it.
* **A renewal is refused while the token register cannot be read**: HTTP 503
  `temporarily_unavailable` with a `Retry-After`. Nothing is spent, and the
  same refresh token works when it is presented again later.
* **The refresh grant re-checks consent at every refresh**, in both modes,
  against the directory. That makes it hold on every node, including for a
  token the withdrawal's revocation never saw.
* **`oauth2.refreshRequiresConsent`** (on by default) also refuses a refresh
  token from the authorization endpoint whose scopes no recorded consent covers
  while consent is required. That is a token obtained while consent was off.
  **Turning it off renews grants nobody agreed to**, including `offline_access`
  ones that run while the person is away.

Withdrawing a global consent revokes the tokens of everybody it covered, except
people who agreed to the scope themselves. It is the only way to take a global
consent away: removing `oauthGlobalConsent` through the generic application
edit is refused, because that door would do half a withdrawal.

`/admin/consent` shows both halves under headings that say which is which, with
five controls: consent a scope for everybody, stop consenting it, take back one
person's answer, withdraw everything one person agreed to for one application,
and forget everything one person agreed to. `GET /admin-api/consent` and
`POST /admin-api/consent/{action}` are the same five.

### Scopes a client may be issued

A client is issued only the scopes it **declares** (#110). The list is
`oauthAllowedScope` on its application entry — RFC 7591 section 2's `scope`,
written there by a registration, returned by the registration and by RFC 7592's
read, and edited on the application's console page or with
`POST /admin-api/applications/add` and `remove`. `oauthScope` beside it only
records what the client has asked for.

* **This service's own protected scopes** are issued only to a client that
  declares them, **in both modes**. The scopes of the management, account and
  reports APIs (`admin:read`, `admin:write`, `admin:security`,
  `admin:console`, `account:manage`, `account:read`, `report:use`,
  `report:admin`, `report:read`) are declared by a **delegated permission
  grant** on the API's object (`sts-management-api`, `sts-account-api`,
  `sts-report-api`); listing one on `oauthAllowedScope` does not declare it.
  The SCIM scopes (`scim.scopeRead`, `scim.scopeWrite`) and the Shared Signals
  scopes (`ssf.authScopeRead`, `ssf.authScopeWrite`, and always `ssf.read` and
  `ssf.manage`; write includes read, so listing a write scope authorizes the
  read scope as well) are declared on `oauthAllowedScope`.
  `/admin-api`, SCIM and Shared Signals ask again on every call, so withdrawing
  a declaration cuts off tokens already issued. A registration cannot declare
  one (`invalid_client_metadata`); an administrator does. The seeded
  `sts-api-client` and `sts-admin-console` hold the delegated permission
  grants of the admin scopes.
* **Every other scope, in product mode**, is issued only when the list names it.
  A client with **no list** has the default set `oauth2.undeclaredClientScopes`
  chooses: `openid` alone by default since 1.2.0 (ASVS 5.0.0 10.4.11);
  `identity` adds `profile`, `email`, `address` and `phone`; `legacy`, what an
  upgraded store keeps, adds `offline_access` and this realm's OpenID4VCI
  credential scopes too. A client that registers itself and needs more names
  it in the registration's `scope`. In development any scope is issued.
* **A scope naming another application or a delegated permission** keeps its own
  rules: the first becomes the access token's audience, the second is
  described in *Permissions on another application*, below.

The authorization, pushed authorization and token endpoints refuse anything else
with `invalid_scope` (RFC 6749 section 3.3). A grant that carries its scope from
earlier — a refresh, a token exchange inheriting the subject token's scope, an
assertion grant — is issued without the scope instead, and the token response's
`scope` says what was issued.

**Declaring a scope is a request, and some scopes also need a role** (#302,
#303). A scope that is *gated by role* is issued only to a subject whose roles
authorize it. For a person that is the signed-in person; for `client_credentials`
it is the client itself. Two kinds of scope are gated:

* **`admin:read`, `admin:write` and `admin:security`**, always. They are
  authorized by the `ADMIN_READ`, `ADMIN_WRITE` and `SECURITY_ADMIN` roles. A
  person holds those through the console's Admin Read, Admin Write and
  Security Administrator groups, and an application by being a member of the
  role ([Management API](management-api.md),
  [Security Administrator](security-administrator.md)).
* **`report:use` and `report:admin`**, always. They are authorized by the
  native roles `REPORT_USE` and `REPORT_ADMIN`: a person through the groups
  `report-users` and `report-admins` or as a direct member, an application
  (`client_credentials`) as a member ([Reports](reporting.md#who-can-open-it)).
* **`ssf.read` and `ssf.manage`**, always. They are authorized by the ordinary
  native roles `SSF_READ` and `SSF_MANAGE`. A person is issued one only while
  they belong to that role's group (`ssf-read` or `ssf-manage`, unless an
  administrator changes the group) and the application they are signing in to
  is a member of the role. An application's own token (`client_credentials`)
  is issued one only while the application is a member. A direct user member
  and a client that confers the role do not stand in for the group.
  `SSF_MANAGE` does not authorize `ssf.read`. Declaring the scope, including a
  write declaration covering a read request, is still required and is a
  separate gate.
* **An application permission its resource opts in.** List the permission's
  name in `oauthRoleGatedPermission` on the resource application. Then name the
  full permission (base URI + name) on a role, with the `add-permission` action
  on `/admin/roles` or `POST /admin-api/roles/add-permission`.

A gated scope the subject's roles do not authorize is left off the token. If
nothing else was requested, the request is refused with `invalid_scope`.

#### Permissions on another application: delegated, or the application's own

A resource application exposes **permissions**: `oauthPermissionBaseUri` plus
`oauthPermission` names, asked for as the full identifier
(`https://api.example/read`). The access token is addressed to the base URI
and carries the bare name (`read`) in `scope`; a bare name in the request is
not recognised as a permission. How a client is allowed one depends on whether
a **person** is behind the token (#551):

| The token's subject | Where the permission comes from | Without it |
|---|---|---|
| **A person** — authorization code, password, device, CIBA, a refresh of those, a token exchange about a person | a **delegated** grant on the client: `oauthDelegatedPermission` (`POST /admin-api/permissions/grant-permission`, `/admin/delegation`) | product refuses `invalid_scope`; development issues it and logs it ungranted, unless `oauth2.delegatedPermissionsEnforced` |
| **The client itself** — `client_credentials` | a **role** the client holds whose `rolePermission` names the permission: a realm role, or an app role of the resource's (`<role>@<resource>`, #310) — `create-role`, `add-member` (`kind: application`), `add-permission` on `/admin/roles` or `POST /admin-api/roles/*` | left off the token, in **every mode** (STS-OAUTH-0957); `invalid_scope` when nothing else was asked for |

So `oauthDelegatedPermission` authorizes a permission only on a person's
behalf, and is not consulted on `client_credentials`; a role authorizes the
client's own use. Where the resource also gates the permission by role
(`oauthRoleGatedPermission`, above), a person needs the delegated grant **and**
a role. In a token exchange the calling client must hold the delegated grant
for a permission the subject token did not carry (#549); one it does not hold
is left off.

```
# the client's own permission: an app role of the resource, held by the client
POST /admin-api/roles/create-role     {"role":"reader","application":"api1"}
POST /admin-api/roles/add-member      {"role":"reader@api1","kind":"application","member":"svc1"}
POST /admin-api/roles/add-permission  {"role":"reader@api1","permission":"https://api1.example/read"}

POST /oauth2/token
  grant_type=client_credentials&client_id=svc1&client_secret=<secret>
  &scope=https://api1.example/read
→ aud "https://api1.example/", scope "read"
```

### ID Tokens

An ID Token carries `nonce`, `at_hash` and `c_hash` in all three flows, plus
`auth_time`, `amr` and `acr` where an authentication is behind it; `auth_time`
is left out when the time is not known rather than set to the issue time. A
refreshed ID Token keeps the **original** `auth_time`, `amr` and `acr` (OpenID
Connect Core section 12.2). An ID Token issued on a browser session carries
`sid` while either logout notification is on.

* **`at_hash` and `c_hash`** use the hash of the ID Token's own `alg`:
  SHA-256 for the 256 algorithms, SHA-384 for the 384 ones and SHA-512 for the
  512 ones. Where the specification names no hash, this service uses the hash
  of the same security level: SHA-512 for EdDSA (Ed25519), SHA-256, SHA-384
  and SHA-512 for ML-DSA-44, -65 and -87, SHA-256 for the SLH-DSA 128-bit sets,
  and a composite algorithm's traditional half (SHAKE256 with a 114-byte output
  for the Ed448 composite).
* **Profile claims** (`name`, `email` and the rest of section 5.4's scopes) are
  in the ID Token **only for `response_type=id_token`**, where there is no
  access token to fetch them with. Every other flow gets them from UserInfo, or
  in the ID Token by naming them in a `claims` request.

* **Signing**: a client may register `id_token_signed_response_alg`. Every
  algorithm in this service's table is offered, the post-quantum ones included.
  A client that registers none is signed with `oauth2.idTokenSigningAlg`,
  **ES384 by default**. That departs from OpenID Connect, whose default is
  RS256 (Dynamic Client Registration 1.0 section 2, Core section 3.1.3.7).
  Set `oauth2.idTokenSigningAlg` to `RS256`, in a realm or for the whole
  service, to restore it; a relying party that cannot verify ECDSA can also
  register `id_token_signed_response_alg: RS256` for itself. RS256 stays in
  `id_token_signing_alg_values_supported`, and the P-384 key that verifies an
  ES384 ID Token is in `/oauth2/jwks`. Back-Channel Logout Tokens, Command
  Tokens and the groups endpoint's answer are signed as the client's ID Token
  is, so they follow the same default. Under FAPI 1.0 Advanced and FAPI 2.0
  the default is PS256, as before. Where the realm may not sign with the
  setting's algorithm (`keys.signingAlgorithms` leaves it out, `keys.pqcOnly`,
  or a switch is off), ID Tokens are signed RS256 and `STS-KEYS-0302` is
  logged once.
* **Encryption** (OpenID Connect Core section 10.2): a client that registers
  `id_token_encrypted_response_alg` gets a signed-then-encrypted token,
  encrypted to a key in its `jwks` or registered `jwks_uri`. Only asymmetric key management
  is offered — RSA-OAEP, ECDH-ES, and the post-quantum and hybrid ML-KEM and
  HPKE algorithms ([Post-quantum key establishment](post-quantum-encryption.md)).
  A registration with no key to encrypt to is refused, and so is
  an issuance that cannot be encrypted. It is never sent in the clear.
* **Subject**: `sub` is `urn:uuid:<entryUUID>` of the person's directory entry,
  the same for every `public` client. A renamed person keeps their `sub`. A
  person deleted and re-created under the same name is a different subject.
* **Pairwise subjects** (OpenID Connect Core section 8): a client registered
  with `subject_type=pairwise` (the `oauthSubjectType` attribute) is given a
  `sub` of its own, derived from the person, the client's **sector** and a
  secret every node shares (`STS_OIDC_PAIRWISE_SECRET` pins it). The sector is
  the host of `sector_identifier_uri` (`oauthSectorIdentifierUri`) or, without
  one, the host all the client's redirect URIs share. A registration that
  names a `sector_identifier_uri` has it fetched once, and it must serve a
  JSON array listing every redirect URI; a value an administrator writes on
  the console is not fetched. UserInfo and Logout Tokens name the same
  pairwise `sub` as the ID Token.
* **Ephemeral subjects** (the Ephemeral Subject Identifier draft, #149): a
  client registered with `subject_type=ephemeral` is given a random `sub`
  (160 bits) for each authentication. Everything one sign-in issues it — the
  ID Token, UserInfo, a refreshed ID Token, the Logout Token — names that
  one `sub`. The next sign-in gets another, never reused. The mapping is
  kept only as long as a token or the session of that sign-in can last, and
  a scheduler job removes it after that. An `id_token_hint` carrying an
  ephemeral `sub` still names the person while the mapping lasts.
* **Shared Signals events** sent to a stream a pairwise or ephemeral client
  owns name that client's `sub` for the person, not the public one.

### UserInfo and the claims request

`GET` or `POST /oauth2/userinfo` answers from four layers, later ones winning:

1. the configured **UserInfo claim set** (`/admin/userinfo-claims`),
2. the scope-driven claims of OpenID Connect Core section 5.4 (`profile`,
   `email`, `address` and `phone`, each claim from the person object or the
   directory entry, absent when neither holds it),
3. the claims named individually in an OpenID Connect Core section 5.5
   **`claims` request**, read from the person's directory entry,
4. `sub`, which is always set last.

**Every claim of the four scopes has a directory attribute** (#1292), so a
person whose entry holds them is answered all fourteen `profile` claims. The
five that had none until then: `middle_name` (`middleName`), `gender`
(SCHAC's `schacGender`, ISO/IEC 5218: `1` is answered `male`, `2` `female`,
`0` `not known`, `9` `not applicable`), `zoneinfo` (`timeZone`, an IANA time
zone), `picture` (`pictureUrl`) and `profile` (`profileUrl`). In development
mode a value the entry lacks is invented, as for the rest; in product mode
it is absent. [The LDAP schema](ldap-schema.md) lists them.

**A person with a photo here is answered this realm's own address in
`picture`**, at `/web/photo/{id}`: one they set on the
[user portal](user-facing-pages.md#the-user-portal), or a copy of a
[federation partner's](federation.md#what-a-federated-sign-in-writes). A
relying party fetches it with no credential. The address changes when the photo
does, so fetch it from the latest token or UserInfo response rather than
keeping it. The realm's own limits are under
[Profile photos](configuration.md#profile-photos). The same address can go into
a SAML assertion: add a custom attribute on the set's
[claims page](admin-console.md) with `pictureUrl` as its directory attribute. No
assertion carries it unless you add that row.

**The Identity Assurance Claims Registration's claims** can be asked for by
name in a `claims` request, and are listed in `claims_supported`:

* `place_of_birth`: `country` (ISO 3166-1 alpha-3), `region` and `locality`.
* `nationalities`: an array of ICAO three-letter codes.
* `birth_family_name`, `birth_given_name`, `birth_middle_name` and
  `also_known_as`.
* `salutation`, and `title`, which is the **honorific** ("Dr"). The job title
  is `job_title`.
* `msisdn`, the mobile number as E.164 digits.
* `address.country_code`, the ISO 3166-1 alpha-3 code beside `country`.

A `claims` request is parsed at the authorization endpoint (a malformed one is
refused `invalid_request` there), carried **inside the access token** and
honoured in the ID Token (`id_token` member) and at UserInfo (`userinfo`
member). A refresh keeps it. An **`acr` marked `essential` with `value` or
`values` is a requirement**, met or refused like `acr_values` (section
5.5.1.1). For every other claim, `essential`, `value` and `values` are carried
and **not enforced**: an unavailable claim is left out and logged, and a value
that does not match is answered with the value this service holds.

#### Claims languages

`claims_locales` (OpenID Connect Core 1.0 section 5.2) is a space-separated
list of BCP 47 tags, best first. A tag that is not well-formed, or for which
nothing is stored, is skipped. It is not an error, and it does not add a
`#` member.

Eight claims take a language, stored together as one JSON attribute,
`stsLocalizedClaims`: `name`, `given_name`, `family_name`, `middle_name`,
`nickname`, the whole `address` object (Core 5.1.1, not its members),
`profile` and `website`. `profile` and `website` are `http` or `https` URLs
that may differ by language. `preferred_username`, `email`, `phone_number`,
`birthdate`, `gender`, `zoneinfo`, `locale`, `picture` and
`employee_number` stay untagged.

One requested language that is stored replaces the untagged claim and adds
no `#` member. Several requested languages return the untagged claim as the
first stored language that was asked for, and `claim#tag` for each stored
language that was asked for. A section 5.5 request for `family_name#fr`
returns the value stored for that tag, or omits the member when none is
stored. The directory's untagged value is never labelled with the requested
tag. An address language overlays the stored members onto the address
already assembled; members nobody stored stay.

The same selection is applied to the ID Token and to UserInfo, after the
claims are assembled and before the result is signed. A `claims_locales`
query or form parameter on UserInfo overrides the list carried from the
authorization request, including a parameter that names no usable tag. With
no `claims_locales` at all, the response stays the untagged claims it
returned before. `ui_locales` is the language of the sign-in and consent
screens and is a different parameter.

`claims_locales_supported` lists [`oauth2.claimsLocales`](configuration.md)
(default `en-US`) and then any tag stored on a person in the realm. The
signed-in person edits their own languages at
[`/portal/claim-languages`](user-facing-pages.md). An administrator uses
`POST /admin-api/users/set-localized-claims`.

### Native SSO (OpenID Connect Native SSO for Mobile Apps 1.0)

Apps from one vendor on one device can share a sign-in:

1. **The first app** signs in with the authorization code flow and
   `scope=openid device_sso`. The token response carries a `device_secret`,
   and the ID Token a `ds_hash` of it and the `sid` of the session. The app
   stores both where the vendor's other apps can read them.
2. **The second app** calls the token endpoint with
   `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
   `subject_token` the first app's ID Token
   (`subject_token_type=urn:ietf:params:oauth:token-type:id_token`),
   `actor_token` the device secret
   (`actor_token_type=urn:openid:params:token-type:device-secret`) and
   `audience` this service's issuer, and is issued tokens of its own for the
   same session.

**Both apps must be enabled** — `oauthNativeSso` TRUE and the same
`oauthNativeSsoGroup` on their application entries, set on the console or
through `/admin-api` (a dynamic registration can set them only through a
trusted software statement). Anything else is refused `invalid_scope` or
`unauthorized_client`, in every mode.

**The device secret lasts as long as the sign-on session.** Signing out, the
session expiring, the account being disabled or a Shared Signals
`session-revoked` all end it; `/oauth2/revoke` revokes it on its own. It is
never rotated: a later sign-in whose code grant sends it back as
`device_secret` keeps the same device and the same secret.

**Each device is an entry in the directory** under `ou=devices`, owned by the
person and linked to every application that used it. People see theirs on
`/portal/devices`; administrators on the person's page and at
`GET /admin-api/users/devices`, and either can remove one. A person holds at
most `devices.maxPerPerson` (20); the whole register is
[Devices](devices.md).

**Token exchange reads its token types.** Every RFC 8693 exchange must send
`subject_token_type` (and `actor_token_type` with an `actor_token`); each
must be `access_token`, `refresh_token`, `id_token`, `jwt`, `saml2`, `saml1`
or one of the six Kerberos token types
([a Kerberos ticket](configure-oauth2-grants.md#a-kerberos-ticket-as-the-subject-the-actor-or-the-token-issued));
and a token this service issued must be the type it is declared as. Anything else is refused
`invalid_request`.

### Backchannel sign-in (OpenID Connect CIBA Core 1.0)

A client that cannot show the person a browser — a call centre, a point of
sale — can ask this service to sign them in **on a device of their own**.
It is **off by default**; turn on `oauth2.ciba` in the realm.

1. **Register the client** with `backchannel_token_delivery_mode` — `poll`,
   `ping` or `push` — and, for ping and push,
   `backchannel_client_notification_endpoint` (https). Optionally
   `backchannel_authentication_request_signing_alg` (every request must then
   be a signed `request`) and `backchannel_user_code_parameter`.
2. **The client asks** at `POST /oauth2/bc-authorize`, authenticating as it
   would at the token endpoint, with `scope` including `openid` and exactly
   one of `login_hint` (a username), `id_token_hint` or `login_hint_token`.
   It may add `binding_message` (shown to the person), `acr_values`,
   `requested_expiry`, `user_code`, and — for ping and push —
   `client_notification_token`. The answer is an `auth_req_id`,
   `expires_in` and, except for push, `interval`.
3. **The person approves or denies** on `/portal/ciba`, their own sign-in
   requests page. If the request's `acr_values` ask for more than their
   sign-in proved, they sign in again with it first.
4. **The client collects its tokens**:
   * **poll** — `grant_type=urn:openid:params:grant-type:ciba` with the
     `auth_req_id` at the token endpoint; `authorization_pending` until the
     person answers, `slow_down` (and a longer interval) when asked too soon;
   * **ping** — this service POSTs `{"auth_req_id": …}` to the notification
     endpoint with the `client_notification_token` as a Bearer, and the
     client then makes that token request;
   * **push** — this service POSTs the tokens themselves (or the error) to
     the notification endpoint. A push client may not poll.

The ID Token carries `urn:openid:params:jwt:claim:auth_req_id`, and `rt_hash`
beside a refresh token. A ping or push that fails is retried with a growing
back-off and given up after `oauth2.cibaNotifyAttempts` tries.

**An unknown person is `unknown_user_id` in every mode**, and at most
`oauth2.cibaMaxPendingPerPerson` (5) requests may wait for one person. A
person's **user code** is set on the same portal page; a client registered
with `backchannel_user_code_parameter` must send it with every request.

The person does not have to watch that page. If they have the user portal open,
a banner says that a request waits. With `oauth2.cibaMailPerson` on, which it is
not by default, they also get an email with a link to the page.

### Verified claims (OpenID Connect for Identity Assurance 1.0)

A `claims` request may ask for **`verified_claims`** in its `id_token` or
`userinfo` member — one element or an array — each with a `verification`
(which must name `trust_framework`, `null` for any) and a non-empty `claims`
object:

```json
{"userinfo": {"verified_claims": {
  "verification": {"trust_framework": {"value": "eidas"},
                   "time": {"max_age": 31536000},
                   "evidence": [{"type": {"value": "document"},
                                 "document_details": {"type": null}}]},
  "claims": {"given_name": null, "family_name": null, "birthdate": null}}}}
```

It is answered from the **identity verifications recorded for the person**:

* an administrator records them on the person's page under Directory → Users,
  or with `POST /admin-api/users/record-verification` (and lists them with
  `GET /admin-api/users/verifications`) — a trust framework from
  `oauth2.idaTrustFrameworks`, one of the four evidence types (`document`,
  `electronic_record`, `vouch`, `electronic_signature`), and the claims that
  were checked;
* a **wallet sign-in** with a credential this realm issued records an
  `electronic_record` of the disclosed claims the directory agrees with, and a
  **client certificate sign-in** an `electronic_signature` of the subject's,
  while `oauth2.idaAutomaticVerifications` is on (the default).

`value`, `values` and `time.max_age` on the verification and its evidence
**choose** which record answers; an element no record satisfies is left out
entirely, and only the members you asked for are returned. `value` and
`values` on a claim inside `verified_claims` are enforced too (section
5.7.4): a claim that does not match is left out, and an element left with no
claim is left out whole. On ordinary claims they are still only reported. A claim is released
as verified only **while the directory still holds the value that was
verified** — change the entry and the claim drops out of `verified_claims`
(the ordinary claim carries the new value). A malformed request —
no `verification`, no `trust_framework` member, empty `claims`, a `purpose`
outside 3 to 300 characters — is refused `invalid_request`.

**In development mode** a person with no recorded verification is answered
with an invented one under the trust framework `urn:sts:demo`, so any account
can exercise a client's parser; a request naming a real framework never
matches it. **Product mode** releases recorded verifications only.

Discovery publishes `verified_claims_supported`, `trust_frameworks_supported`,
`evidence_supported`, `documents_supported`,
`documents_check_methods_supported`, `electronic_records_supported` and
`claims_in_verified_claims_supported`. Aggregated and distributed verified
claims, and attachments, are not supported.

**A verification recorded or removed is announced over Shared Signals**, to a
person holding live tokens: CAEP `token-claims-change` carrying the new
`verified_claims` (frameworks, levels and claims — never evidence), and CAEP
`assurance-level-change` when their identity assurance level moved, in this
service's `urn:sts:ial` namespace, or `NIST-IAL` for an `nist_800_63A`
verification. See [the CAEP events](caep-events.md#assurance-level-change).

### A person's DID: the `did` claim

With `oauth2.didClaim` on (off by default), a person's **preferred DID** —
one they proved with their wallet and marked on `/portal/self-issued`
([SIOPv2](oid4vp.md#self-issued-id-tokens-siopv2)) — is released as the
claim **`did`**, asked for with the scope **`did`**, in the ID Token and the
UserInfo response. Neither name is registered for anything else (IANA's JWT
claims registry, OpenID Connect's scopes). It is a value the person chose
to share, and it is the same at every client told it, so the conditions are
strict and the claim is simply absent when one fails:

* the client declares `did` on `oauthAllowedScope`, **in both modes** — it
  is in no default set (`STS-OAUTH-0972`);
* the request asked for the scope and it was granted;
* **the person consented to it for that client themselves**: the consent
  screen lists `did` as releasing their DID, and neither a global consent
  (`oauthGlobalConsent`) nor consent turned off counts (`STS-OAUTH-0973`).
  Withdrawing it on `/portal/consents` revokes the client's tokens with it;
* the person has a preferred DID they **proved** — never an
  administrator's by-value entry, never a JWK thumbprint (`STS-OAUTH-0975`);
* the account is not disabled (`STS-OAUTH-0976`);
* the client's subject type is `public`. **A pairwise or ephemeral client
  is never told it** (`STS-OAUTH-0974`): those subjects exist so that it
  cannot correlate the person with other clients, which one DID everywhere
  defeats — unless its entry sets `oauthDidClaimWithPairwise` to `TRUE`.

A claim called `did` from any other layer — a configured or typed claim, a
claims request (OIDC Core 5.5), a Claims Provider — is removed
(`STS-OAUTH-0977`), so none of them is a way round those rules. Each code is
recorded in the log (at most once per client and reason in ten minutes) and
never sent. The scope and the claim are in the discovery document only while
the setting is on. SAML assertions never carry it: an attribute there has no
consent of the person's to stand behind it. The recipe is in
[Configure OIDC flows](configure-oidc-flows.md#release-a-persons-did-as-a-claim).

### Enterprise Extensions: `session_expiry`, `tenant`, `aud_sub`, `domain_hint`

OpenID Connect Enterprise Extensions 1.0 (#148), in every mode:

* **The ID Token** carries `tenant` (the trust realm's id) and, when it is
  issued on a sign-on session, `session_expiry`: the session's absolute end.
  A later sign-in does not extend a session, so a relying party can end its
  own session no later than this. **Each is put in an ID Token only when the
  client asks for it by name** in the `id_token` member of the `claims`
  request parameter (OpenID Connect Core 5.5), for example
  `{"id_token":{"session_expiry":null,"tenant":null}}`, because a claim
  nobody requested is what the OpenID conformance suite reports (#1292).
  `oauth2.enterpriseClaimsAlways` (off by default, per realm) puts both in
  every ID Token, as before #1292. Where an administrator recorded the
  account id a client knows the person by (`POST
  /admin-api/users/set-aud-sub`, or the person's page on the console), the
  ID Token for that client carries it as `aud_sub`.
* **`tenant` on an authorization request** must be the realm's own id. One
  naming another realm is refused with `invalid_request`: a realm is chosen
  by the path the request is sent to, never by a parameter.
* **`domain_hint`** is home-realm discovery. A federation relationship whose
  `fedHomeRealmDomain` lists the domain receives the person's sign-in
  directly, unless the application names a partner of its own.
* **Third-party-initiated login** from the portal adds `tenant`,
  `domain_hint` (the realm's DNS domain) and `target_link_uri` (the link's
  `target`, which must be one of the client's registered https addresses,
  else the application's registered https home page) to `iss` and
  `login_hint`.

### Signing in a device (RFC 8628)

A television, a console or a command line with no usable browser can sign a
person in **on another device**. It is **off by default**; turn on
`oauth2.deviceAuthorization` in the realm.

1. **Register the client** with the grant type
   `urn:ietf:params:oauth:grant-type:device_code`.
2. **The device asks** at `POST /oauth2/device_authorization`, authenticating
   as it would at the token endpoint (a public client sends its `client_id`),
   with an optional `scope`. It gets a `device_code`, a `user_code` such as
   `WDJB-MJHT`, `verification_uri` (`/portal/device`),
   `verification_uri_complete`, `expires_in` and `interval`.
3. **The person** opens `/portal/device`, types the code (or follows the
   complete URI), is shown which application asks and for what, and
   approves or denies. Five codes that match nothing lock the session out
   for ten minutes.
4. **The device polls** `POST /oauth2/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:device_code` and the
   `device_code`, no faster than `interval`: `authorization_pending`,
   `slow_down` (the interval grows by five seconds), `expired_token`,
   `access_denied`, and then the tokens, once.

A DPoP proof on the device request binds the device code to its key; the
tokens are then issued only to a proof from that key.

### Key-bound ID Tokens (OpenID Connect Key Binding)

A client that asks for the `bound_key` scope gets an ID Token bound to its
DPoP key, in every mode:

* the authorization request carries `dpop_jkt` and `response_type=code`
  (otherwise `invalid_request`);
* the token request's DPoP proof carries `c_s256`, the base64url SHA-256 of
  the authorization code (or device code);
* the ID Token carries `cnf.jwk` and the JOSE header `typ: dpop+id_token`;
* a refresh must carry a proof from the same key, and the renewed ID Token
  is bound to it;
* a bound ID Token presented as a token exchange `subject_token` (Native SSO
  included) needs a DPoP proof from its key.

DPoP keys may be any post-quantum JWS algorithm this service supports, all
`kty: AKP`, as well as RSA, EC and OKP: ML-DSA-44, ML-DSA-65 and ML-DSA-87
(RFC 9964), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s, the five composites
of draft-ietf-jose-pq-composite-sigs-07 (ML-DSA-44-ES256, ML-DSA-65-ES256,
ML-DSA-65-ES384, ML-DSA-87-ES384, ML-DSA-44-Ed25519), and the two composites
-03 defined and -07 dropped (ML-DSA-65-Ed25519, ML-DSA-87-Ed448). Only the
three ML-DSA names are in the JOSE registry; the other nine are draft names,
so a proof made with one works with this service but may not work with
other servers. `keys.postQuantumSigning` off removes all twelve.

An OKP key under `EdDSA` may be Ed25519 or Ed448: RFC 8037 lets the key's
`crv` choose the curve. Ed448 proofs were refused until #2708.

**Turning it off (`oauth2.keyBinding`, #315).** Key Binding is on by
default. Because `bound_key` is advertised in `scopes_supported`, a relying
party that asks for every advertised scope and knows nothing of Key Binding
sends `bound_key` without `dpop_jkt` and is refused. Set `oauth2.keyBinding`
to off in the realm and the service behaves as OpenID Connect Core alone:
`bound_key` is not advertised or granted by default, a request carrying it
is accepted with the scope ignored, and no ID Token is bound. A grant bound
before the setting was turned off still needs its key on refresh.

### OpenID Provider Commands

This service can tell a relying party what to do with an account. It sends
an OpenID Provider Commands 1.0 (draft 02) Command Token to the
`command_endpoint` the relying party registered. It is **off by default**;
turn on `oauth2.providerCommands` in the realm.

1. **Register the client** with `command_endpoint` (https, no fragment), in
   `POST /oauth2/register`, on `/admin/applications` or through the API.
2. **Send `metadata`** from Protocols → Provider Commands (`/admin/commands`)
   or `POST /admin-api/commands/send-tenant`. The answer records what the
   relying party supports and whether it needs an `aud_sub`.
3. **Send a command:**
   * an **account command** about one person: `activate`, `maintain`,
     `suspend`, `reactivate`, `archive`, `restore`, `delete`, `audit`,
     `invalidate`, `migrate`, or any of them with `_async`;
   * a **tenant command** about everybody: `audit_tenant`, `suspend_tenant`,
     `archive_tenant`, `delete_tenant`, `invalidate_tenant`. These are read
     as a Server-Sent Events stream.

   Each account state the relying party reports is kept, per relying party.
4. **Automatic commands** (`oauth2.commandAutomatic`, on while commands are)
   are sent on these events:

   | Event | Command |
   |---|---|
   | a disable | `suspend` |
   | an enable | `reactivate` |
   | a directory or SCIM delete | `delete` |
   | a change to the person or their groups | `maintain` |
   | an administrator's global sign-out | `invalidate` |

   A command goes only to a relying party that listed it and where the person
   has an account.

A relying party posts `_async` results, and asks for a fresh `metadata` or
`audit_tenant`, at `POST /oauth2/commands/callback`, Bearer the
`callback_token` its command carried. A command that cannot be delivered is
a dead letter on Monitoring → Outbound deliveries (`/admin/deliveries`),
beside undelivered Logout Tokens and CIBA notifications, with a Retry. Each
kind's table there is paged on a parameter of its own (`providerCommandsPage`,
`backchannelLogoutPage`, `cibaPage`, `cellOpsPage`), and so are the four lists
on `/admin/commands` (`clientsPage`, `accountsPage`, `runsPage`,
`deliveriesPage`); every row is reachable.

Command Tokens name an `iss`. Set `global.publicBaseUrl` so an automatic
command knows its issuer before any command has been sent from the console.

### Aggregated and distributed claims (Claims Providers)

A realm can hand a relying party claims that another OpenID Provider vouches
for (OpenID Connect Core section 5.6.2, and the Claims Aggregation draft).

1. **An administrator registers the Claims Provider** on
   `/admin/claim-providers` or `POST /admin-api/claim-providers/add-provider`.
   The registration names the provider's issuer (its endpoints can be filled
   from its discovery document), this realm's client id and secret there
   (the secret is sealed), and the claims it supplies. It also says whether
   those claims are delivered **aggregated** (the default) or
   **distributed**. At the provider, register this realm as a client whose
   redirect URI is the one the page shows
   (`<realm>/portal/claim-sources/callback`). Its UserInfo responses must be
   signed.
2. **A person links the provider** on `/portal/claim-sources`. They sign in
   and agree at the provider, and come back linked. The link finishes only
   in the browser that started it, and only while the sign-in it was started
   from lasts; if it cannot be finished, the page says why. Their tokens there are
   kept sealed on their own directory entry. An administrator sees every link
   and can revoke one; the links are searched by `linkq` and paged by
   `linksPage`, the providers by `providersPage`.
3. **A relying party asks for one of those claims by name** with the `claims`
   request parameter. If the person's own entry does not answer it, the ID
   Token or UserInfo response carries `_claim_names` and `_claim_sources`:
   * **aggregated**: the provider's signed UserInfo JWT, which this service
     verified against the provider's keys, for the person's subject there;
   * **distributed**: the provider's endpoint and an access token for it.

   A value the person's own entry holds is never replaced.

`claim_types_supported` lists `normal`, `aggregated` and `distributed`.

**As a federation service provider**, claim sources an upstream OpenID
Provider sends are resolved too, but only from a Claims Provider registered in
the realm, and only when that provider's keys verify them.

UserInfo takes the access token in the `Authorization` header or, on a
form-encoded `POST`, as an `access_token` body parameter (RFC 6750 section
2.2). Sending both is refused.

As a debugging aid that no specification defines, UserInfo also accepts
`?claims={json}` and repeated `?claim=name` on the request itself, on `GET` and
on a form-encoded `POST`. These are a **union** with what the token carries and
can never remove a claim from it. They exist so that comparing what the
endpoint does with `address`, `address.locality` and a name nothing can produce
is three requests rather than three authorization flows. A malformed one is
refused `invalid_request` rather than ignored, because an ignored mistyped
parameter looks exactly like one never sent.

### UserInfo: the token, and a protected response

**UserInfo verifies the token it is given**, and refuses one another issuer
signed. The OpenID4VCI endpoints may accept a token they cannot verify in
development, because OID4VCI lets the authorization server be somebody else;
UserInfo answers *who did you authenticate*, and about the subject of a
signature it cannot check this server knows nothing. It is also what gives
`cnf.jkt` meaning here, since a DPoP binding is real only on a token whose
signature was checked. Each check has its own answer, because a bare
`invalid_token` sends people looking in the wrong place:

* the signature and expiry (401, saying which);
* the `typ`, which is what tells an access token from a refresh token or an ID
  Token;
* revocation, so `/oauth2/revoke` is honoured here as everywhere;
* the `openid` scope — 403 `insufficient_scope` otherwise. A
  `client_credentials` token that was granted `openid` is answered with its
  `sub` alone: it has no end-user and so no profile, and no ID Token was
  issued beside it. A missing `openid` is the usual reason a working token
  exchange looks broken.

**A scope changes the answer.** `openid` alone returns only `sub`; `profile`,
`email`, `address` and `phone` ask for their claim sets here (section 5.4).

**Layer 3 beats layer 2** (see [UserInfo and the claims request](#userinfo-and-the-claims-request)):
a scope asks for a *category* and a claims request names a *claim*, so
answering `{"email":null}` with an invented address while the entry holds a
real `mail` would defeat the point. A claims request can never reach a
structural claim: every name it resolves comes from the attribute catalogue or
the persona's claims. A nested claim may be asked for by its flat name
(`address.locality`) or its top-level name (`address`, the whole Address Claim
of Core 5.1.1), and a language tag is part of the name (`family_name#ja-Kana-JP`
comes back under exactly that name, with the one value this service holds). An
essential claim this service cannot produce is left out and logged at warn
level, as section 5.5.1 requires; a `value`/`values` mismatch is reported in the
log and the response's artifact. `claims_supported` deliberately does not list
what `/admin/userinfo-claims` adds or the whole catalogue a request can reach,
because discovery is cached by clients and both change at runtime.
`GET /admin-api/userinfo-claims` is the live answer.

**The response can be signed, encrypted, or both**, decided entirely by what
the client registered (RFC 7591, OpenID Connect Core section 5.3.2):

* `userinfo_signed_response_alg` gives a JWS (`application/jwt`) carrying `iss`
  and `aud` — without them a signed profile issued for one client is one any
  other client would also believe. Every signing algorithm in this service's
  table is offered: the fourteen of the JWS registry (RS, PS and ES at 256, 384
  and 512, ES256K, EdDSA, and HS256/384/512 keyed by the client's own secret)
  and the twelve post-quantum ones.
* `userinfo_encrypted_response_alg` gives a JWE (ML-KEM and the HPKE
  suites too, X-Wing among them — see
  [Post-quantum key establishment](post-quantum-encryption.md)): RSA-OAEP, RSA-OAEP-256,
  ECDH-ES and its three key-wrapping variants, over any of the three AES-GCM
  and three AES-CBC-HMAC content encryptions. **`enc` defaults to
  `A128CBC-HS256`** when only an `alg` is registered, as the registration
  specification says. In product mode, unless `crypto.allowCbcJwe` is on, the
  AES-CBC-HMAC encryptions are neither offered nor accepted and the default is
  `A256GCM`, and RSA-OAEP (over SHA-1) needs `crypto.allowLegacyHashes`. The recipient key comes from the client's inline `jwks`
  or its registered `jwks_uri`, fetched and cached (see
  [Client authentication](#client-authentication)).
* Both give a **Nested JWT**, signed then encrypted, with `cty: "JWT"`.

The three lists are advertised as `userinfo_signing_alg_values_supported`,
`userinfo_encryption_alg_values_supported` and
`userinfo_encryption_enc_values_supported`. **An algorithm this service cannot
perform is refused, never downgraded to JSON**: a client that registered
protection and got an unprotected 200 would go on believing it had verified
something.

The RFC 6750 `WWW-Authenticate` challenge carries the same
`error_description` as the JSON body, folded to ASCII, because an HTTP field
value is ASCII; the body keeps the original text.

### Signing algorithms and keys

The keys and algorithm table belong to the whole service, and every JOSE
surface reads them: ID Tokens and UserInfo offer every signing algorithm, and
DPoP proofs, OpenID4VCI proofs of possession, Key Binding JWTs and client
assertions accept every asymmetric one. The advertised metadata lists are
derived from the same table, so what is advertised is what is accepted.

* **The traditional keys**: RSA, P-256, P-384, P-521, secp256k1, Ed25519 and
  Ed448, all published in `/oauth2/jwks` (RSA first). In product mode the
  secp256k1 key is published, and
  ES256K offered, only where `keys.signingAlgorithms` lists it (see
  [Limiting a realm to named signing algorithms](#limiting-a-realm-to-named-signing-algorithms)). ES256K's signature is the R‖S concatenation RFC 7518
  section 3.4 requires, not OpenSSL's DER.
* **Twelve post-quantum algorithms**: ML-DSA at three parameter sets (FIPS 204,
  RFC 9964), SLH-DSA at two (FIPS 205), and the seven composite ML-DSA +
  traditional algorithms of draft-ietf-jose-pq-composite-sigs (-07's five,
  and two -03 defined), published as
  `kty: "AKP"` JWKs. The JOSE framing is written independently of the parent
  debugger's, so a misunderstanding cannot be shared by both ends; the
  traditional half of a composite runs on node's OpenSSL.
* **The post-quantum keys are generated lazily.** All twelve take about two
  seconds, almost all of it one SLH-DSA key, so the first thing that needs one
  (in practice the first JWKS fetch on a realm) pays once.
* **`oauth2.eddsaCurve`** chooses Ed448 by default, or Ed25519, for `EdDSA`, since RFC 8037
  registers one `alg` for both curves. Both keys are published under different
  `kid`s whatever it says, so a verifier follows the `kid` and a cached JWKS
  never changes shape.

#### Post-quantum signing, switched off

**`keys.postQuantumSigning`** (Key material, per realm, **on by default**)
turns the twelve post-quantum algorithms off in one realm, for a client whose
JOSE library rejects a JWK Set containing an `AKP` key or a metadata list
naming an algorithm it does not know. With it off, the realm is a classical
JOSE issuer and verifier:

* `/oauth2/jwks` carries no post-quantum signing key — the per-algorithm keys,
  their standby and retired generations, pinned keys and a signer group's bare
  ML-DSA key all leave together. The ML-KEM decryption keys
  (`keys.encryptionKemAlgs`, `use: "enc"`) stay.
* No algorithm list of the OpenID Connect Discovery, RFC 8414, OpenID
  Federation, OpenID4VCI or OpenID4VP documents names one, and nor does the
  DID document's key list.
* A JWS signed with one is refused wherever the realm verifies one: request
  objects, client assertions, DPoP proofs, key proofs, presentations,
  federation statements.
* A client cannot register one, and a client that registered one while the
  setting was on is refused the response it would need signed, rather than
  sent a signature made with a key the realm no longer publishes.

Passkeys (COSE), XML signatures, TLS and certificates are not affected; a
`hybrid-groups` certificate still carries its ML-DSA alternative key in
`x5c`. The OpenID conformance jobs run every plan twice, once in a realm with
the setting on and once with it off, so the second run is the evidence of a
clean result with no post-quantum exemption.

#### EdDSA signing, off by default

**`keys.eddsaSigning`** (Key material, per realm, **off by default**, #1292)
decides whether the realm signs with EdDSA (RFC 8037, Ed25519 and Ed448) and
publishes its `kty: OKP` signing keys. It is off by default because the
OpenID conformance suite, which OpenID Connect certification runs, cannot
parse an OKP key in a JWK Set. With it off:

* `/oauth2/jwks` carries no OKP signing key (standby, pinned and signer-group
  keys included).
* `EdDSA` is not in `id_token_signing_alg_values_supported`,
  `userinfo_signing_alg_values_supported`,
  `introspection_signing_alg_values_supported` or
  `authorization_signing_alg_values_supported`, and a client cannot register
  it for those responses or be given it on the console or `/admin-api`
  (`STS-REG-0185` and the members' own refusals).
* A client registered for EdDSA while the setting was on is refused the
  response it would need signed (`STS-KEYS-0165`), and so is an SSF,
  WS-Trust or Provider Commands token whose algorithm names EdDSA.
* A `/portal/wallet` offer cannot choose EdDSA for a credential.

EdDSA that a **client** signs with is unaffected: client assertions, DPoP
proofs, request objects and wallet proofs are still verified, and the lists
that advertise what the realm accepts still name it. So is a signature whose
key travels in an `x5c` or a DID document. `oid4vci.credentialSigningAlgorithm`
still signs, so do not configure EdDSA there with the setting off. An
`oauth2.accessTokenSigningAlg` or `oidfed.signingAlg` of EdDSA signs with the
realm's default instead (`STS-KEYS-0178`, logged once per realm). Turn it on to sign with EdDSA and publish the
keys as `oauth2.eddsaCurve` says.

#### Limiting a realm to named signing algorithms

**`keys.signingAlgorithms`** (Key material, per realm, **empty by default**)
names the JWS algorithms the realm signs with and publishes keys for. Empty
leaves every algorithm the realm otherwise has, except that in product mode
`ES256K` is left out: secp256k1 is not an approved curve, so with no list a
product realm publishes no secp256k1 signing key, names `ES256K` in none of the
lists below, and refuses a signature with it (`STS-KEYS-0166`). List it to use
it. A list must include `RS256`,
which OpenID Connect Discovery requires and which is the default for ID Tokens
and access tokens; anything else is refused (`STS-KEYS-0167`). With a list:

* `/oauth2/jwks` carries no signing key for an unlisted algorithm (standby,
  pinned and signer-group keys included). One RSA key serves every `RS` and
  `PS` algorithm, so the RSA key stays.
* An unlisted algorithm is not in `id_token_signing_alg_values_supported`,
  `userinfo_signing_alg_values_supported`,
  `introspection_signing_alg_values_supported` or
  `authorization_signing_alg_values_supported`, and a client cannot register
  it for those responses or be given it on the console or `/admin-api`.
* A client registered for an unlisted algorithm before the list was set is
  refused the response it would need signed (`STS-KEYS-0166`), and so is an
  SSF, WS-Trust or Provider Commands token whose algorithm is unlisted.
* An unlisted `oauth2.accessTokenSigningAlg`, or a named authorization
  server's own, signs with RS256 instead.

`keys.postQuantumSigning` and `keys.eddsaSigning` still apply: listing an
algorithm does not turn its family on. Under FAPI 1.0 Advanced, list `PS256`
as well.

What the realm **accepts** from clients is unaffected (client assertions, DPoP
proofs, request objects, wallet proofs), and a UserInfo response can still be
plain JSON. `oauth2.httpSignatureResponseAlg` and `oidfed.signingAlg` still
sign with what they name, so name a listed algorithm there.

**Verifiable credentials follow the list.** While
`oid4vci.credentialSigningAlgorithm` names an unlisted algorithm, the realm
signs no `dc+sd-jwt` or `jwt_vc_json` credential, no status list and no Domain
Linkage Credential (`STS-KEYS-0166`). That setting defaults to `ES384`, so a
realm that issues credentials needs `ES384` in the list or a listed algorithm
in that setting. See [OpenID4VCI](configure-oid4vci.md).

#### Naming a published key's certificates by URL

**`keys.jwksCertificateUrl`** (Key material, per realm, **off by default**)
makes `/oauth2/jwks` name each key's certificate chain with `x5u` (RFC 7517
section 4.6) instead of carrying it in `x5c`. The address is
`/pki/chain/{scope}/{sha256}.pem`, the same document a token's `x5u` header
names. It makes the JWK Set much smaller, and a client that wants the chain
fetches it over TLS, so check that your clients do not read `x5c` from the JWK
Set before you turn it on. A key whose chain that address cannot serve keeps
its `x5c`. A token's own header is unaffected: each use case's setting decides
that.

### Custom claims — `/admin/claims`

**Protocols → OAuth2 / OIDC → Custom claims** says what to add to every access
token and every ID Token issued **from now on**. There are two sets because the
two tokens go to different readers (a resource server and a client). Each set
takes:
* typed claims;
* LDAP attribute types ticked from those found under `ou=users`, and the
  realm's own [custom attributes](policies.md#the-attribute-policy), each
  claimed under its own name;
* **directory-attribute claims**, a claim name of your choosing carrying any
  attribute of the person's entry (#94, see
  [the admin console](admin-console.md));
* the groups claim.

Custom claims are **additive only**. A name the protocol sets itself (`exp`,
`scope`, `iss` and the rest) is refused when you configure it, because a
setting like that would produce tokens that fail to verify. Nothing already
issued changes. The page shares one store with **Custom SAML attributes**
(`/admin/saml-attributes`), which holds the SAML 2.0 and SAML 1.1 sets. The API
is `/admin-api/claims`.

**Per application.** A client can have claims of its own. They are added to these and win by name, on its OAuth 2.0 / OpenID Connect configuration tab: see [Applications](applications.md#custom-claims-saml-attributes-and-token-lifetimes).

### UserInfo claims — `/admin/userinfo-claims`

**Protocols → OAuth2 / OIDC → UserInfo claims** configures the same kind of
set for the UserInfo response. The response is built on **every call**, so a
claim added here reaches a client that signed in an hour ago, with no new
sign-in. It is the one claim set a client can add to, through the section 5.5
`claims` request above. `claims_supported` in discovery deliberately does not
try to follow these runtime changes. `GET /admin-api/userinfo-claims` gives the
live list of claims a request may name.

### Token lifetimes — `/admin/token-lifetimes`

**Protocols → OAuth2 / OIDC → Token lifetimes** holds the four timing
settings (see [Configuration](configuration.md#the-four-token-lifetimes)):

| Setting | Default |
|---|---|
| `oauth2.accessTokenTtlS` | one hour |
| `oauth2.idTokenTtlS` | one hour, separate from the access token |
| `oauth2.refreshTokenTtlS` | twenty-four hours |
| `oauth2.clockSkewS` | 30 seconds, applied wherever this service reads back its own tokens and on every console screen |

Each lifetime is a whole number of thirty-second units, and a change reaches
the **next** token only. To take a token that was already issued out of
circulation, revoke it. Give the access token and the ID Token different
lifetimes to see which one a client actually notices. The page also carries the
per-client settings a client may override on its own entry: the three
lifetimes, and RFC 9700 mode's refresh idle timeout and revoke-on-logout.
`/admin-api/token-lifetimes` and `POST /admin-api/token-lifetimes/set` are the
same controls.


**Per application.** The four lifetimes can be overridden per client. Its OAuth 2.0 / OpenID Connect tab shows the values in force with these warnings: see [Applications](applications.md#custom-claims-saml-attributes-and-token-lifetimes).
### Refresh tokens

Every refresh token is a **nested JWT**: signed, then encrypted as a JWE to this
realm's own keys, so it is opaque to the client. It opens only in the realm that
minted it. A refresh token that was not encrypted is refused. The JWE
follows **CNSA 1.0** by default: A256KW key wrap and A256GCM content
encryption (AES-256), and where an operator picks an RSA or ECDH algorithm,
an RSA key of 3072 bits and an EC key on P-384, in every mode. ML-KEM and HPKE
are selectable and are not the default. A named authorization server may
carry its own `refresh_token_signing_alg`, `refresh_token_encryption_alg` and
`refresh_token_encryption_enc` (#2712); without them it follows the realm.
A token opens whatever sealed it, because the refresh grant reads the
algorithm each token names. A refresh
**hands on the grant it was given**: narrowing `scope` or `resource` narrows the
new access token, and the rotated refresh token still carries the whole grant.
A chain of refreshes has an absolute limit, `oauth2.refreshTokenMaxChainS`,
counted from its first refresh token: 30 days in product mode and none in
development. Past it the person signs in again.
Rotation with replay detection belongs to [OAuth security](oauth-security.md).

### JWT access tokens (RFC 9068)

The default access token is a [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)
JWT, **in every mode**: header `typ: at+jwt`, the seven required claims,
`username` for a person, and `auth_time`, `amr` and `acr` where an
authentication is behind the grant. The `profile`, `email`, `address` and
`phone` claims — `preferred_username` among them — are UserInfo's (OIDC Core
section 5.4); an access token carries them only where the resource server it
is for declares them and their scope was granted (#395, [Applications →
Identity claims a resource server wants](applications.md#identity-claims-a-resource-server-wants-in-its-access-tokens)).
Every access token also carries a
`status` claim, `{ "status_list": { "idx", "uri" } }`
([Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)
section 6.1). It names the token's index in the realm's **access-token status
list** at `/status-lists/access-tokens`. A resource server that checks tokens
on its own fetches that list, verifies its signature against `/oauth2/jwks`,
and reads the bit: `1` means the token was revoked, by `/oauth2/revoke`,
`/admin/tokens`, a sign-out, or anything else that revokes. The authorization
server metadata names the list's aggregation as
`status_list_aggregation_endpoint` (section 9.1). The list is the realm's
only one, and GNAP's JWT access tokens are on it too. The list is in JWT form,
or in CWT form when `Accept` asks for `application/statuslist+cwt`. It has one
bit per token, and `oauth2.accessTokenStatusListTtlS` (60 s) is how long a
resource server may cache it. Every resource server here (UserInfo, the
OpenID4VCI endpoints, SCIM, Shared Signals, `/admin-api` and the embedded
debugger) applies section 4: the type, an issuer this service publishes **at
the request's address**, and itself in `aud`, compared as the whole URL. A token
minted at `localhost` is therefore refused at `127.0.0.1`. Set
`global.publicBaseUrl` for a service reached under several names. Scopes naming
two APIs, or an API the request did not address, are refused (section 3).

Access and refresh tokens are signed **ES384** by default (#2529, the
classical signature of CNSA 1.0); an install upgraded from 1.1 keeps RS256.
`oauth2.accessTokenSigningAlg` chooses another algorithm this realm holds a key
for (`RS256`, `PS256`, `ES256`, `EdDSA` and the rest of the RSA and
elliptic-curve table, and since #2685 ML-DSA-44/65/87, SLH-DSA and the seven
JOSE composites), and a named authorization server can set its own
`access_token_signing_alg` from the same list. A post-quantum choice signs
only while `keys.postQuantumSigning` is on; with it off the token is signed
with the default instead (`STS-KEYS-0178` is logged). Under FAPI 1.0 Advanced
the default is **PS256**, and anything other than PS256 or ES256 is replaced
by it.

`oauth2.accessTokenFormat=opaque` switches the access token only. The token
endpoint returns a 256-bit handle, this realm keeps the claims, and a resource
server resolves the handle through introspection or by presenting it to a
resource server here. Refresh tokens stay nested JWTs. ID tokens stay JWTs.
An outstanding JWT keeps verifying if the setting changes, and an outstanding
handle keeps resolving until it expires. A handle has no JOSE header, so a
resource server here does not apply the `typ` check to it; the issuer and the
audience still have to match. `oauth2.maxOpaqueAccessTokens`
(100000 per realm) is how many handles are remembered; a further mint is
refused when that store is full, rather than forgetting a live token.

#### Opaque access tokens for one application

`oauthAccessTokenFormat` on an application (`jwt` or `opaque`) overrides the
realm's `oauth2.accessTokenFormat`. For each new access token this is asked in
order, and the first that has an answer decides:

1. **the resource server**, found by the token's audience in `oauthAudience`.
   If the token is for several and they disagree, it is opaque. One that sets
   nothing has no say: if one of two sets `jwt`, the token is a JWT, and the
   client is not asked;
2. **the client** the token is issued to;
3. **the realm's setting**.

```bash
api applications/set '{"application":"orders-api","attribute":"oauthAccessTokenFormat","value":"opaque"}'
```

Set it on the resource server where that server, or a proxy in front of it,
cannot carry a large [post-quantum token](post-quantum.md#token-size-and-what-carries-the-token).
That server then reads each token at `/oauth2/introspect`, so make sure it calls
that endpoint before you change the format. A token already issued keeps its
format, and an empty value goes back to the next choice in the list.

Set it once every node runs a version that has it: an older node ignores the
attribute and issues in the realm's format. Clear it before you go back to an
older version.

### Token exchange (RFC 8693)

With no `actor_token`, an exchange is **impersonation**: the token that comes
back names the subject and nothing else. With an `actor_token` it is
**delegation**, and the token carries a nested `act` claim naming the actor.
The `act` chain begins with the original client and gives every entry an
`iss`, as the Ena and MITRE token-chaining profiles have it
([Delegation](delegation.md#act-who-acted)).
Both are recorded on `/admin/delegation`. `audience` and `resource` may be used
together. A refresh token comes back when the client asks with
`requested_token_type=urn:ietf:params:oauth:token-type:refresh_token`, or as
`oauth2.tokenExchangeRefreshToken` says; `issued_token_type` is always
`access_token`.

**The actor_token is the client's own, in both modes** (#550). It must have
been issued to the exchanging client — its `client_id` (or `azp`) is that
client, a token with neither names the client in `aud`, and a client's token
is about that client — and its `aud` must name this authorization server (its
issuer or token endpoint) or the exchanging client (its `client_id`, its
`urn:sts:client:` form, identifier or `oauthAudience`). A `client_credentials` token that asked for
nothing else meets both. Anything else is `invalid_request`
(STS-OAUTH-0955, STS-OAUTH-0956): another client's token, which would make
`act` name that client and be decided with its settings, or a token minted
for some other resource, which that resource could replay as its actor.
Assertions as actor tokens follow their own rules ([JWT assertions](jwt-assertions.md)).

**Which tokens are verified.** In product mode the `subject_token` and
`actor_token` must both verify against this realm's key. In development a
token this server signed is verified, and one it did not is **read without
any signature check**, and the log says so. The interesting exchange is the
federated one, where the subject token came from another identity provider this
service has no key for; refusing it would make the grant untestable. It is
also exactly what would be a critical vulnerability in a deployed authorization
server, which is why it is development only.

**The refresh token.** RFC 8693 section 2.2.1 says one is worth issuing where
the client "needs the ability to access a resource even when the original
credential is no longer valid" — the user-not-present case, where there is no
session by design. `oauth2.tokenExchangeRefreshToken` has three values,
because authorization servers differ and a client meets all of them:

| Value | Behaviour |
|---|---|
| `when-requested` (default) | a refresh token only when `requested_token_type` asks for one |
| `never` | the ask is ignored: the exchange succeeds without one, and the log names the setting (`requested_token_type` is a request, not an instruction) |
| `always` | every exchange gets one, asked or not — which tests whether a client leaks a credential it never asked for |

`oauthTokenExchangeRefreshToken` on the **client's** entry overrides it for that
client. What comes back is an ordinary refresh token of this service: the same
lifetime (`oauth2.refreshTokenTtlS`), redeemable at the refresh grant, revocable
at `/oauth2/revoke`, listed at `/admin/tokens`, rotated wherever rotation is
required, bound to the DPoP key or client certificate the exchange was made
with, and holding the RFC 8707 resources the exchange named so a renewal cannot
widen the audience. It is in `refresh_token`; `issued_token_type` describes the
`access_token` member. Any other `requested_token_type` is accepted and answered
as an access token.

An exchanged token is issued with the scope asked for, so without `openid` it
gets 403 `insufficient_scope` at UserInfo: there is no end-user behind it.

**Who may act for whom, and as what**, is decided by the issuance policy, with
the same controls as WS-Trust and Kerberos — see
[Delegation and impersonation](delegation.md). The actor is the
`actor_token`'s subject, else the client; the subject_token's `aud` (else its
`client_id`) is the application it was issued for; the one `audience` or
`resource` is the target. This service's extension parameter
`exchange_semantics=delegation|impersonation` asks for the semantics:
delegation puts `act` on the token, impersonation does not. In **product**
mode a refusal is `invalid_request`, or `invalid_target` for a target (RFC
8693 section 2.2.2), and a requested `scope` wider than the subject_token's
is `invalid_scope`; in **development** the exchange is issued and
`/admin/delegation` says what would have been refused.

**`may_act`** (section 4.4) is read in every mode: a subject_token whose
`may_act` names somebody other than the actor (or the client, with no
`actor_token`) is refused `invalid_request`. It is issued in every access token
about a person who has named a delegate — `stsMayAct`, set on
`/portal/delegate` or with `POST /admin-api/users/set-may-act`. **`act` nests**:
a prior actor stays beneath the new one (section 4.1).

### Pushed authorization requests (RFC 9126)

`POST /oauth2/par` takes an authorization request over the back channel, with
the client authenticating as it would at the token endpoint, and answers with a
one-time `request_uri` (256 random bits) for the browser to carry. The push is
checked by the **same code** as a request at the authorization endpoint, so a
request that could never be answered is refused while the client can still be
told. The pushed parameters are checked again when the `request_uri` is used.
The `request_uri` is bound to its client and to the authorization server it was
pushed to, and it is spent when a response is issued, so the reads before and
after sign-in count as one use. PAR can be required for the whole realm, by a
client's `require_pushed_authorization_requests`, or by a named authorization
server.

```
POST /oauth2/par                 Authorization: Basic …   (as at the token endpoint)
response_type=code&redirect_uri=…&scope=openid&state=…&code_challenge=…

201 {"request_uri":"urn:ietf:params:oauth:request_uri:<256 bits>","expires_in":60}

GET /oauth2/authorize?client_id=app1&request_uri=urn:ietf:params:oauth:request_uri:…
```

Every named authorization server has its own at `/{id}/oauth2/par`.

* **Client authentication** (section 2) is refused when it fails in RFC 9700
  mode, OAuth 2.1 mode and product mode, and observed in development. A client
  assertion may name the issuer, the token endpoint or the PAR endpoint as its
  audience.
* **The push is validated as an authorization request** — the authorization
  endpoint's own checks plus the `resource`, `claims`, `authorization_details`,
  permission and RFC 9068 audience parsers — and refused as JSON, before any
  person is involved. `request_uri` in a push is refused (section 2.1), and so
  is a repeated parameter other than `resource`. 405 for any method but POST,
  413 past `oauth2.parMaxBodyBytes`, 429 past `oauth2.parRequestsPerMinute`,
  503 when the realm already holds `oauth2.parMaxRequests`.
* **A `request` object may carry the parameters** (section 3), verified as
  RFC 9101 requires. The authenticated client must be its `client_id` claim,
  and nothing else may sit in the form beside it. Where a signed object is
  required, a plain push is refused.
* **A DPoP proof sent with the push binds the authorization code** to its key
  (RFC 9449 section 10.1); a `dpop_jkt` naming another key is refused.
* **The `request_uri`** lives `oauth2.parRequestUriLifetimeS` (60 seconds by
  default, 5–600) and only the pushed parameters are used; the query's own are
  ignored. An unknown, expired, spent, other client's or other server's
  `request_uri` is refused `invalid_request_uri` as a 400 on this server, never
  redirected. A client's policy is checked again when its `request_uri` is
  used, so a plain push is refused once a signed object becomes required.
* **Section 2.4**: with `oauth2.parAllowUnregisteredRedirectUris` on (off by
  default), a client that **authenticated** at the push may name a redirect URI
  it never registered. A public client never may, and the setting is asked
  again at the authorization endpoint.

Both discovery documents carry `pushed_authorization_request_endpoint` and
`require_pushed_authorization_requests`. With
`oauth2.pushedAuthorizationRequests` off the endpoint answers 404 and the
member is removed; a `request_uri` already issued still works.
`/admin/oauth2/monitor` counts pushes, reads, spends, expiries and refusals per
client and lists the requests still held. Each is named by its **handle**, the
base64url SHA-256 of its `request_uri` (shown shortened as `sha256:` and twelve
hex characters), because the store keeps no `request_uri`. **Withdraw**, and
`POST /admin-api/oauth2/monitor/delete-pushed-request` with
`{"request_uri_digest": "<handle>"}`, removes one by that handle.

### JWT-secured authorization requests (RFC 9101)

An authorization request may arrive as a signed and optionally encrypted
`request` object, or as a `request_uri`. **A `request_uri` is fetched only when
the client registered that exact address** (`require_request_uri_registration`
is `true`), with no redirects, a timeout and a size cap. It is dialled under
the same outbound rules as a client's `jwks_uri`: nothing is fetched while
`federation.outbound` is off, `security.outboundAllowedHosts` applies, and in
product mode a host that resolves to a loopback, private, link-local or
reserved address is refused `invalid_request_uri` (`STS-OAUTH-1004`), and the
connection is pinned to the address that was checked. The object's
parameters **replace** the query, so every check runs on what was signed, and
the round trip through sign-in carries the object rather than its resolved
parameters. Each realm publishes an RSA and an EC key with `use: enc` for
encrypting to it, and the symmetric algorithms are keyed from the client
secret. A request object's `jti` is accepted once.

Under [paranoid PKI mode](pki.md#paranoid-pki-mode), on by default in product mode, the server hosting a `request_uri` is held to the same checks as any other server this service dials. A client hosting one on a self-signed certificate is refused until that certificate is [accepted by name](signer-truststore.md#accepting-one-certificate-by-name). A private CA named in `federation.outboundCaFile` is reached as before. The same applies to a client's `jwks_uri` and `sector_identifier_uri`.

The query's `client_id` must be present and identical to the object's;
anything else in the query is ignored, and the redirect URI, PKCE and RFC 9700
checks all run on what was signed.

* **Signed** with any JWS algorithm this service verifies, by a key the client
  registered (`jwks`, `jwks_uri`, or an issued assertion key pair) or, for
  HS256/384/512, its client secret. A `kid` must name one of those keys, and a
  certificate on the key has its chain and revocation checked. A client may
  register `request_object_signing_alg` to pin one.
* **Unsigned** (`alg: none`, OpenID Connect Core section 6.1) is accepted in
  development and refused in product, and refused anywhere a signed object is
  required: `oauth2.requireSignedRequestObject`, the client's
  `require_signed_request_object`, or a named authorization server publishing
  it.
* **Encrypted** as a Nested JWT to the realm's own RSA or EC key (published in
  `/oauth2/jwks` with `use: "enc"`) or, for the symmetric algorithms, to a key
  derived from the client secret (OpenID Connect Core section 10.2). A client
  that registers `request_object_encryption_alg` / `_enc` is then refused a
  plain object.
* **`iss`, `aud`, `exp` and `nbf`** are checked where present. `typ` is refused
  only when it names another kind of JWT, unless
  `oauth2.requireRequestObjectType` is on.
* **`request_uri`**: the client registers it in `request_uris`. In product mode
  it must be `https` and answer `application/oauth-authz-req+jwt` (or
  `application/jwt`). A fragment of 43 base64url characters must be the
  SHA-256 of the content (OpenID Connect Core section 6.2), and
  `oauth2.requestUriCacheS` caches by URI. A pushed request's URN goes to the
  PAR store instead and is never fetched.
* **The `jti`** is checked on every pass through the authorization endpoint
  and spent only when an authorization response is issued on the object, or
  when `POST /oauth2/par` keeps a pushed one, so the passes before and after
  the sign-in screen are one request; a replay afterwards is refused
  `invalid_request_object`. It is kept in the used-assertion history
  (`/admin/used-assertions`) beside RFC 7523 JWTs, until `exp` plus the clock
  skew, or for `oauth2.requestObjectJtiRetentionS` when there is no `exp`.
  `oauth2.requestObjectJtiOnce=false` accepts a replay; an object with no
  `jti` is accepted either way.

Errors are RFC 9101's own — `invalid_request_object`, `invalid_request_uri`,
`request_not_supported`, `request_uri_not_supported` — answered as a 400 on this
server. Both discovery documents carry `request_parameter_supported`,
`request_uri_parameter_supported`, `require_request_uri_registration`,
`require_signed_request_object` and the three
`request_object_*_values_supported` lists, and a named authorization server's
profile narrows each at its endpoint. The sign-in and consent screens say when
the request was a verified request object.

### Rich authorization requests (RFC 9396)

`authorization_details` is accepted at the authorization, token and PAR
endpoints. A **type belongs to the resource application that declares it**
(`oauthAuthorizationDetailsType`, a name or a JSON definition with a JSON
Schema), plus the built-in OpenID4VCI `openid_credential` and, in a token
exchange only, [`agent_transaction`](agents.md#approving-one-transaction). An unknown or
non-conforming detail is refused `invalid_authorization_details` in every mode.
The token is addressed to the type's resource. Consent draws each detail and is
asked **every time**. The refresh token keeps the whole grant, and a token
request may narrow it under section 6's subset rule.

```json
[{"type": "payment_initiation",
  "locations": ["https://pay.bank.example/"],
  "actions": ["initiate"],
  "instructedAmount": {"currency": "EUR", "amount": "12.50"}}]
```

**A type is declared by the resource that understands it.** An application
acting as a resource server lists its types in `oauthAuthorizationDetailsType`,
one per value: a bare name, or a JSON definition such as

```json
{"type": "payment_initiation", "description": "Initiate a payment",
 "locations": ["https://pay.bank.example/"],
 "schema": {"type": "object", "required": ["instructedAmount"]}}
```

written on the console, through `/admin-api`, or proposed by the RFC 9728
import from a resource's `authorization_details_types_supported`.
**A definition written since 1.2.0 is held to a subset** (#2220): its
`schema` may use only the keywords a `limits` schema may (below), and every
`pattern` in either is at most 1024 characters, with no backreference and no
quantifier applied to a group that is itself quantified or an alternation,
and must compile (`STS-REG-0374`). A definition stored before then is still
used as it is; the application's Access types tab marks it, and
`/admin/mode`'s `access-type-schemas` row lists it, until it is rewritten.
`authorization_details_types_supported` in both discovery documents is
`openid_credential` and every declared type in the realm, then
`agent_transaction` where an agent of the realm has an OAuth client. A named
authorization server may publish a narrower list, and a client may register
`authorization_details_types` (section 10) to limit itself. `authorization_details`
is also accepted inside a request object.

* **Refused in every mode** with `invalid_authorization_details`: unreadable
  JSON, an entry with no `type`, a malformed common field (`locations`,
  `actions`, `datatypes`, `identifier`, `privileges`), a type nobody declares
  (section 5), a type outside the client's or the authorization server's list,
  a detail failing its type's schema, and a location the resource does not
  answer to.
* **One token is for one resource**: the detail's `locations`, or the
  resource's permission base URI, `oauthAudience` or client_id. Details of two
  resources, or a `resource` or scope naming a different API beside them, are
  refused (`invalid_authorization_details`, `invalid_target`, `invalid_scope`).
* **Consent draws every detail, member by member.** A detail is about one
  transaction, so Allow holds for exactly that array, that person and that
  client, once; it is not remembered like a scope. `prompt=none` answers
  `consent_required`. `openid_credential` follows the scope rules.
* **What was granted travels with the token**: the access token's
  `authorization_details` claim, the token response and `/oauth2/introspect`.
  A subset (section 6) is fewer actions or locations with the same values
  otherwise, on an authorization code or a refresh token. A direct grant
  (`client_credentials`, `password`, the assertion grants, token exchange) is
  granted the details it asks for. `oauth2.authorizationDetailsMaxEntries` caps
  the array.

**The declarations are the access-type catalogue GNAP reads too** (#432). A
JSON definition may also say, and each is enforced here:

| Member | Effect on a rich authorization request |
|---|---|
| `actions`, `datatypes`, `privileges` | a detail naming another value is refused (`STS-OAUTH-0456`) |
| `required` | a detail without one of these members is refused (`STS-OAUTH-0456`) |
| `limits` | a JSON Schema (a subset: `type`, `properties`, `required`, `additionalProperties`, `items`, `enum`, `const`, bounds, `pattern`, `format`) the detail's `limits` must meet (`STS-OAUTH-0877`); a type declaring none refuses `limits` (`STS-OAUTH-0876`) |
| `bearer: false` | the access token must be sender-constrained by DPoP or a client certificate (`STS-OAUTH-0878`) |
| `maxLifetimeS` | the access token lives no longer than this |
| `introspectionClaims` | the person's claims the declaring resource server is told at `/oauth2/introspect` (as top-level members), when it authenticates there; it then sees only the details of its own types |

**Limits on a detail.** A detail of a type that declares a `limits` schema
may carry `limits` — `amount` with its `currency`, `count`, `receiver`, an
ISO 8601 repeating `interval`, a `window` — read exactly as GNAP reads them
(see [GNAP limits](gnap.md#limits)); unreadable ones are refused
`invalid_authorization_details` (`STS-OAUTH-0916`). The consent screen shows
each detail's limits as fields the person may **lower, never raise**
(`STS-OAUTH-0918`, `0919`), and the authorization grants the lowered values.
Every access token carrying a detail with limits has a `grant_id` claim —
the Grant Management `grant_id` where the grant is managed, otherwise an
identifier fixed for the authorization — that stays the same across every
refresh, and `/oauth2/introspect` returns it. **A resource server keeps its
running totals under that `grant_id`**, so a client cannot renew its budget
by refreshing its token. ([GNAP](gnap.md#limits) describes what a resource
server does with the totals.)

**How a detail reaches the owning application's policy** (fine-grained
authorization, #564). A definition may also say which of a detail's members
an XACML policy sees, and which it deliberately does not:

| Member | What it says |
|---|---|
| `xacml` | rows of `path` (a member, or a dotted path into a nested object) → `attributeId`, and optionally `category` (default `resource`), `dataType` (default `string`) and `multiplicity` (`single`, the default, or `bag` for an array) |
| `notForPolicy` | member paths that are never sent to the policy |

The five common fields need neither: whenever a detail carries them they are
sent as `urn:sts:xacml:fga:detail:action`, `…:detail:privilege` (action
category), `…:detail:location`, `…:detail:datatype` and
`…:detail:identifier` (resource category). Beside them the policy is told,
by the service and never by the detail, the detail's type
(`urn:sts:xacml:fga:detail-type`), the owning application
(`urn:sts:xacml:fga:application`), a SHA-256 of the type's definition
(`urn:sts:xacml:fga:definition-digest`), the stage
(`urn:sts:xacml:fga:stage`: `authorize`, `token`, `refresh`, `exchange`,
`par`), every member path the policy was sent
(`urn:sts:xacml:fga:supplied`, so an empty value and an absent one differ),
the subject, the client and the realm, with the action
`grant-authorization-detail`. The issue's document example, with a closed
schema:

```json
{"type": "document_access",
 "actions": ["read", "update", "delete"],
 "schema": {"type": "object", "additionalProperties": false,
            "properties": {"type": {}, "actions": {}, "identifier": {},
                           "locations": {}, "classification": {"type": "string"},
                           "owner": {"type": "object", "additionalProperties": false,
                                     "properties": {"department": {"type": "string"}}},
                           "note": {"type": "string"}}},
 "xacml": [
   {"path": "classification", "attributeId": "urn:example:classification"},
   {"path": "owner.department", "attributeId": "urn:example:department"}],
 "notForPolicy": ["note"]}
```

* **A row may not name a trusted identifier**: anything under
  `urn:sts:xacml:`, XACML's subject-id, resource-id and action-id, the
  current-time attributes, or a bare directory attribute name (such as
  `employeeType`) in a subject category. Such a definition is refused when it
  is written (`STS-REG-0112`), as are an unknown category or datatype, a row
  for `type` or a common field, two rows for one member and a member both
  mapped and listed in `notForPolicy`. These are the rules
  [AuthZEN's catalogue](authzen.md#3-the-realms-conversion-rules-the-attribute-catalogue) follows.
* **Values are typed by the row**: a string is parsed as the row's datatype,
  a JSON number reaches only an `integer` or `double` row, `null` is refused,
  an array only for a `bag` row, and a nested object only through dotted
  rows. A member no row maps and `notForPolicy` does not list never becomes
  an attribute.
* **A type is covered** when every member its schema permits is a common
  field, mapped, or listed in `notForPolicy`. A schema that permits members it
  does not name — no schema, or no `"additionalProperties": false` — can never
  be covered, so close it.

**When the declaring application enforces fine-grained authorization**
(`appFgaEnforced`), each detail of its types is granted only when the
application's own policy says Permit: asked at `/oauth2/authorize` after
sign-in and before the consent screen (a refusal is `access_denied`, sent to
the `redirect_uri`), at `/oauth2/par` and at `/oauth2/token` for every grant,
a refresh included (`invalid_authorization_details`). A policy that cannot be
used is `server_error`, never a grant, and a token exchange may ask only for
details its `subject_token` already carries. Applications that do not
enforce it are unaffected. See [what happens at
issuance](fga.md#what-happens-at-issuance).

`derivableFrom` is GNAP's (RFC 9767 derivation), and GNAP ignores `xacml` and
`notForPolicy`. `interaction` and `consentActions` decide who must approve a
GNAP grant ([GNAP](gnap.md#who-must-be-asked-and-how-strongly-signed-in)).
`acr` holds here too: an authorization request whose details carry such a
type asks the person to sign in again with that level, and no token endpoint
grant issues the detail without an authentication that meets it.
The resource application's page has an **Access types** tab that edits the
catalogue, and `/admin-api/applications/set-access-type` and
`/remove-access-type` do the same. See [GNAP](gnap.md#access-types-and-the-issuance-policy).

**`openid_credential` and a subset of the claims.** OpenID4VCI 1.0 puts a
wallet's claim selection in the `claims` member of an `openid_credential`
detail (section 5.1.1), not in the Credential Request, so it is made when the
issuance is authorized and travels inside the signed access token; a wallet
cannot widen it. Each entry is a claims description object (Appendix A.1)
whose `path` is a claims path pointer (Appendix B) — an array, since a claim
may be nested (`["address","locality"]`) or address array elements with
integers or `null`. The paths are exactly those the issuer metadata publishes
for the configuration's format: top-level for `dc+sd-jwt`, under
`credentialSubject` for `jwt_vc_json`, the flat context terms for `ldp_vc`.
Refused with `invalid_authorization_details`: a `claims` that is not a
non-empty array, a `path` that is not a non-empty array of strings, nulls and
integers, a claim described twice (A.3), and a path this issuer does not
advertise. **Absent is not empty**: no `claims` member means the whole
configured set. The token request may carry `authorization_details` too
(section 6.1.1), which is the only route the pre-authorized code flow has; a
detail naming a configuration the Credential Offer did not is refused, and the
refresh grant carries the granted details forward. See
[OpenID4VCI](oid4vci.md).

### Lodging an intent (the FAPI lodging intent pattern)

The lodging intent pattern keeps a large or sensitive authorization request —
a payment, a consent to share accounts — off the browser: the client lodges
it with the authorization server first, and the browser carries only a
reference. Here that is **rich authorization requests pushed through PAR**,
and there is no separate intent endpoint:

1. The client POSTs its `authorization_details` (and the rest of the request)
   to `/oauth2/par`, authenticating as it does at the token endpoint. The
   details are validated against the type the resource application declared.
2. The answer is a `request_uri` — the lodged intent's reference.
3. The browser goes to `/oauth2/authorize?client_id=…&request_uri=…`. The
   person sees each detail on the consent screen and approves it.
4. The token is addressed to the type's resource, and the token response
   carries the approved `authorization_details` back.

```
POST /oauth2/par
client_id=bank-app&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb
&code_challenge=…&code_challenge_method=S256
&authorization_details=[{"type":"payment_initiation","actions":["initiate"],
  "locations":["https://pay.bank.example/"],
  "instructedAmount":{"currency":"EUR","amount":"12.50"}}]
```

### Grant management (Grant Management for OAuth 2.0)

A **confidential** client can name and manage what a person let it do
([Grant Management for OAuth 2.0](https://github.com/openid/fapi/blob/main/oauth-v2-grant-management.md),
draft 03). It is on in every mode.

* **Creating, merging and replacing.** An authorization request (or a pushed
  or signed one, or a CIBA request) carries `grant_management_action`:
  `create` makes a new grant; `merge` adds this request's permissions to the
  grant named by `grant_id`; `replace` makes that grant hold only this
  request's. The token response carries `grant_id`.
* **A grant exists once its tokens are claimed** at the token endpoint. An
  authorization nobody redeems leaves nothing behind.
* **Merge and replace invalidate the refresh tokens issued before**, on every
  node. A merge carries the grant's earlier scopes forward only while the
  person's consent still covers them.
* **Reading and revoking.** `GET /oauth2/grants/{grant_id}` answers the
  grant: its `scopes` (with their `resource`s), `claims`,
  `authorization_details`, `created_at`, `last_updated`, `expires_at` and
  `updated_by`. `DELETE` revokes it (204): every refresh token issued under it
  is refused from then on, and every token this realm recorded under it is
  revoked. Both need an access token of **the client that holds the grant**,
  carrying `grant_management_query` or `grant_management_revoke`. These are
  protected scopes: the client must declare them (`oauthAllowedScope`).
* **A grant expires with its last token.** The hourly
  `oauth2.grant-management-purge` job removes it then.
* **Refusals.** `invalid_request` for an unknown action, a `grant_id` with
  `create` or without an action, `merge` or `replace` without a `grant_id`, a
  public client, or a response type that returns an access token from the
  authorization endpoint; `invalid_grant_id` for a grant this client and this
  person do not hold.

The console lists every grant on **Monitoring → Grants** (`/admin/grants`,
`GET /admin-api/grants`), with a Revoke button each
(`POST /admin-api/grants/revoke-grant`). The list is paged by `grantsPage`
and searched by `grantq` (a grant id, client or subject). What the person
agreed to is **Consent**, beside it.

### Introspection and revocation

`POST /oauth2/introspect` answers as
[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) JSON or, when the `Accept`
header names `application/token-introspection+jwt`, as an
[RFC 9701](https://www.rfc-editor.org/rfc/rfc9701) signed (and optionally
encrypted) JWT addressed to the resource server that asked. A JWT request must
authenticate in every mode, because its `aud` has to name the caller. An
authenticated caller learns only about tokens meant for it; any other token is
reported as `{"active": false}`. The answer is about an access token or a
refresh token: an ID Token, or anything else this service signs, is reported
the same way. A GNAP access token is asked about at GNAP's own
`/gnap/introspect`. The answer includes `cnf`, `acr`, `auth_time`
and `authorization_details`. `token_type_hint` is a hint: an unknown value,
such as Keycloak's `requesting_party_token`, is ignored (RFC 7662 section
2.1).

#### Introspection as a JWT (RFC 9701)

The JWT is chosen when `Accept` **names** `application/token-introspection+jwt`
with a quality at least as high as `application/json`'s, at
`/oauth2/introspect` and `/{as}/oauth2/introspect`:

```
header  {"typ": "token-introspection+jwt", "alg": "RS256", "kid": "..."}
claims  {"iss": "<this authorization server>",
         "aud": "<the resource server's client_id>",
         "iat": 1789000000,
         "token_introspection": {"active": true, "scope": "...", "sub": "...", ...}}
```

An inactive token's claim is `{"active": false}` and nothing else. The JWT
carries no `sub` and no `exp`, so it cannot be mistaken for an access token,
and it is not recorded in `/admin/tokens`: it is a response, not a credential.

* **The caller authenticates in every mode.** No credential, an unknown or
  public client, a client with nothing on file to verify, or a credential that
  does not verify is **400 `invalid_client`** (section 5). Every token-endpoint
  method works, through the same check and the same secret rate limit. A JSON
  request in product mode is refused **401 `invalid_client`** without one
  (RFC 7662 section 2.3).
* **What the resource server registers decides the protection** (section 6):

  | Member | Attribute on the application | Default |
  |---|---|---|
  | `introspection_signed_response_alg` | `oauthIntrospectionSignedResponseAlg` | `RS256` — any JWS algorithm in `introspection_signing_alg_values_supported`, HMAC keyed by the client secret; never `none` |
  | `introspection_encrypted_response_alg` | `oauthIntrospectionEncryptedResponseAlg` | not encrypted — RSA-OAEP, RSA-OAEP-256 or ECDH-ES(+A*KW), to a key in the client's `jwks` or registered `jwks_uri` |
  | `introspection_encrypted_response_enc` | `oauthIntrospectionEncryptedResponseEnc` | `A128CBC-HS256` once an `alg` is set (`A256GCM` in product mode unless `crypto.allowCbcJwe` is on); refused without one |

  Set them in an RFC 7591 registration (an RFC 7592 update clears a member it
  omits), on the application's console page, or with
  `POST /admin-api/applications/set`. A value this service cannot honour is
  refused where it is written (`invalid_client_metadata`); one written by
  `ldapmodify` makes the JWT response fail **500 `server_error`** with the
  reason, rather than go out with different protection. An encrypted response
  is a Nested JWT with `cty: "JWT"` and the same `typ`.
* The discovery documents publish `introspection_signing_alg_values_supported`,
  `introspection_encryption_alg_values_supported` and
  `introspection_encryption_enc_values_supported`;
  `oauth2.introspectionCertificateHeader` decides whether the signature names
  its certificate chain.
* **Tokens meant for the caller.** Wherever the caller authenticated, a token
  is active only if it is the caller's own (`client_id`), if its `aud` is this
  service's default resource indicator (`<base>/resource`, or a named
  authorization server's), or if its `aud` names the caller's application by
  `oauthClientId`, `oauthAudience` or `oauthPermissionBaseUri`. A client's
  plain `client_credentials` token is addressed to that client (#550), so
  another resource server is told it is inactive. A refresh token
  is reported only to its own client. An anonymous development JSON caller is
  not restricted.
* **A named authorization server's profile can narrow it**:
  `introspection_endpoint_auth_methods_supported` refuses a client whose
  method is not listed, and the three `introspection_*_values_supported` lists
  refuse a resource server whose algorithm (or the RS256 default) is not
  listed, both `invalid_client`. Removing a member turns its check off.
* **OAuth 2.1 mode** refuses a request carrying two client authentication
  methods (section 2.4).
* **Not done**: RFC 9701 section 9's legal basis for releasing a token's data
  is the deployment's to establish.

`POST /oauth2/revoke` ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009))
writes to the same revocation set as the console's **Revoke** buttons, and
since [#102](https://github.com/rcbj/iya-sts/issues/102) it follows section 2.1:

* **The client first.** In product mode every request comes from a client: a
  confidential one presents a credential that verifies, by any method the
  token endpoint accepts, and a public one names its registered `client_id`.
  Anything else is 401 `invalid_client`. In development a request with no
  credential still revokes, but a credential that is presented is verified,
  and one that fails is refused the same way.
* **A client revokes only its own tokens.** A token issued to another client
  is refused `invalid_grant` and nothing is revoked.
* **Access and refresh tokens only.** An ID Token, or any other token this
  realm signed, is `unsupported_token_type` (section 2.2.1). A token that does
  not verify is still answered 200, as section 2.2 says.
* **`token` is required** (`invalid_request` without it), and
  `token_type_hint` is a hint: an unknown value is ignored.
* **A refresh token takes its grant with it.** Revoking one revokes every
  refresh token of its family and every access token issued beside them.
  Revoking an access token revokes that token alone.
* **503 `temporarily_unavailable` means it is not finished** (section 2.2.1):
  not every token of the grant could be read. The token presented is revoked
  all the same. Send the request again after the time in `Retry-After`.

`revocation_endpoint_auth_methods_supported` is the same list as
introspection's, `none` included.

### Dynamic registration and software statements

`POST /oauth2/register` ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591))
and the [RFC 7592](https://www.rfc-editor.org/rfc/rfc7592) read, update and
delete operations at `/oauth2/register/{client_id}`. A registration becomes an
entry under `ou=applications`. The registry is not a cache, so an `ldapmodify`
of the entry changes what the endpoints accept. What an endpoint would refuse,
registration refuses too. The registered `scope` is the list the client may be
issued (`oauthAllowedScope`, see [Scopes](#scopes-a-client-may-be-issued)), and
it may not name this service's own protected scopes.

**Registration applies OpenID Connect Registration's rules in every mode.**

* The defaults are stored and returned: `client_secret_basic`,
  `authorization_code`, `code` and `application_type` `web`.
* A `native` client's redirect URIs must be loopback `http` or a private-use
  scheme. A `web` client using the implicit grant must use `https` and not
  `localhost`.
* `grant_types` and `response_types` must agree. They are then **enforced**:
  a response type the client did not register is `unauthorized_client` at the
  authorization endpoint, and so is an unregistered grant at the token
  endpoint. A client that did not register `refresh_token` gets no refresh
  token.
* `jwks` and `jwks_uri` together are refused.
* `default_max_age` and `default_acr_values` apply unless the request names
  its own `max_age`, or its own `acr_values` or essential `acr`.
* An `initiate_login_uri` must be `https`. The user portal (`/portal/applications`) shows a
  **Sign in** link to it, carrying `iss` and `login_hint` (Core section 4) and
  Enterprise Extensions' `tenant`, `domain_hint` and `target_link_uri`.

An RFC 7592 update must name the client's own `client_id` and, if it sends a
`client_secret`, the one it was issued. A registration access token for a
client that no longer exists is revoked and answered `401 invalid_token`.
An update or a delete of a client that an [agent](agents.md) holds is answered
`403 access_denied`: an agent does not change its own client.

A **software statement** (RFC 7591 section 2.3) is trusted when this realm
issued it (from an application's page or
`POST /admin-api/applications/issue-software-statement`), or when an
application declares its issuer on `oauthSoftwareStatementIssuer` and holds the
signing key. A trusted statement's claims take precedence over the JSON. A
client admitted through a closed endpoint by a statement must present a
statement from the same issuer with every update. A publisher's `jwks_uri` is
fetched like a client's. No initial access token is issued.

Applications can also be created by hand on `/admin/applications/new`, which can
import an [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource
metadata document.

### Clients that describe themselves (Client ID Metadata Documents)

A client can have the `https` URL of a document as its `client_id`. The document
describes the client, so nobody has to register it first. This follows the
[OAuth Client ID Metadata Document](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html)
draft, revision 03.

It is **off by default**, for each realm. To use it:

1. Turn on `oauth2.clientIdMetadataDocuments`. The authorization server metadata
   then says `client_id_metadata_document_supported: true`.
2. List what you accept in `oauth2.clientIdMetadataAllowed`: an exact URL, or an
   origin such as `https://apps.example.com`, which accepts every document it
   serves. Nothing is accepted, or fetched, until you do.

An MCP server that is open to the public cannot know its clients in advance. For
that, turn on `oauth2.clientIdMetadataAnyPublisher`, which accepts a document
from any public address. See [Clients nobody listed](#clients-nobody-listed).

```json
{
  "client_id": "https://apps.example.com/client.json",
  "client_name": "Records reader",
  "redirect_uris": ["https://apps.example.com/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks_uri": "https://apps.example.com/jwks.json"
}
```

**The document identifies a client. It authorizes nothing.** The client gets an
application of its own on **Applications**, and what it may do is decided there,
as for any other: its delegated permission grants, its scopes, and the
authorization servers it may be issued an
[identity assertion](agent-tokens.md) for. A document never registers an agent.
An administrator can make the client the credential of an
[agent](agents.md), and the client is then accepted when it asks for an identity
assertion and when it redeems one.

#### What is accepted

| | |
|---|---|
| **The URL** | `https`, with a path, and with no fragment, user name, password or dot segment. It must be written in its normal form. One with a query must be listed exactly |
| **The answer** | Status 200, `application/json` or a `+json` type, at most `oauth2.clientIdMetadataMaxBytes` (5 KB). A redirect is refused and not followed |
| **The document** | Its `client_id` is exactly the URL. It holds no secret and no private key, and not both `jwks` and `jwks_uri` |
| **The address** | A public one. `oauth2.clientIdMetadataInternalAddresses` allows internal ones, for development and testing. The same holds for every address the document names, each time this service connects to it |
| **Authentication** | `private_key_jwt`, the mutual TLS methods or an attestation method, under the realm's signing rules, post-quantum algorithms included. `none` is a public client. No method that uses a shared secret |
| **Redirect URIs** | Exactly the ones in the document. `oauth2.clientIdMetadataSameOriginRedirects` also holds them to the document's own origin |

A client that has a key must use it, in development mode too. In product mode a
public client is refused while `oauth2.requirePublicKeyClientAuthentication` is
on.

Anything wrong with the document is answered `invalid_client`, on this service's
own page. The browser is never sent to an address from a document that was
refused. A host that does not answer is a `503`, and the client can try again.
So is a `client_id` that another write is giving to an application at the same
moment.

#### Clients nobody listed

While `oauth2.clientIdMetadataAnyPublisher` is on (it is off by default), a client
that is not on `oauth2.clientIdMetadataAllowed` is accepted too, and held to
less:

* It can use the authorization code flow and its refresh token. Every other grant
  type in its document is left out, and the device, backchannel and introspection
  endpoints refuse it (`STS-OAUTH-1136`).
* A person is asked every time, even where `oauth2.consentRequired` is off, and
  even when the client names no scope.
* Its `redirect_uris` come from its own document, so they are not trusted. Until
  the person has answered the consent page for a request, any error that request
  meets (`prompt=none` with nobody signed in, a bad parameter, a sign-in that
  was cancelled) is shown on this service's error page and is not sent to the
  client. This holds in every mode. After the person answers, the answer goes to
  the client, and a Deny is sent as `access_denied`. The answer counts for the
  request that showed the page and for no other.
* Its `post_logout_redirect_uris` come from its document too. A sign-out that
  names one ends on this service's page instead (`STS-OAUTH-1138`), with or
  without an `id_token_hint`, in every mode.
* Its document is at a public address, whatever
  `oauth2.clientIdMetadataInternalAddresses` says, and its URL has no query.
* These clients can fill three quarters of `oauth2.clientIdMetadataMaxClients`, so
  the ones you listed always have room. One that is not used for 30 days is
  removed.
* One network address can cause 120 of their documents to be fetched a minute,
  and the realm fetches at most `oauth2.clientIdMetadataUnlistedPerMinute` (600
  by default) of them a minute in all. Past either limit the client is told to
  try again (`STS-OAUTH-1114`, `STS-OAUTH-1137`).

List a client to lift these limits. Turning the setting off ends every client that
was accepted only by it, and everything it was issued.

#### When the document changes

A document is used for as long as its `Cache-Control` says, but no less than
`oauth2.clientIdMetadataMinCacheS` (5 minutes) and no more than
`oauth2.clientIdMetadataMaxCacheS` (1 hour). After that, the next request fetches
it again. An error or an invalid document is never kept. While the host does not
answer, a document that was good is used for up to one more day.

| The change | What happens |
|---|---|
| A key is added, and an old one stays | The client goes on working. This is how to rotate a key |
| Every key is replaced, or the client stops using one | Everything it was issued before ends: access tokens, refresh tokens and authorization codes. The client is answered `503` for a minute |
| The document names another `client_id` | The same, and the client is refused |
| A redirect URI is removed | It is no longer accepted |
| The document cannot be used for another reason | The client is refused until it can. `oauth2.clientIdMetadataRevokeOnRefusal` revokes its tokens too |
| You take the URL off the list, or turn the feature off | The client is refused at once, and everything it was issued ends. Listing it again does not bring that back |
| You changed the scopes, grant types, response types or authorization details types on its application | Your change stays |
| You changed its redirect URIs, keys or name there | The next changed document replaces them |

To have a document fetched before its time, press **Fetch again at the next
request** on the **Client document** tab of the application, or use
`POST /admin-api/applications/refresh-client-document`.

#### What a person sees

The sign-in and consent pages show the client's name and the host of its
`client_id`, because the host is what was checked and the name is not. They say
so, unless the client is on `oauth2.clientIdMetadataReviewed`. A person is asked
for consent on every authorization request, so `prompt=none` answers
`consent_required`. If you turned consent off for the realm
(`oauth2.consentRequired`), nobody is asked, except about a client nobody listed.

The consent page also shows the host the answer goes to, for every client. When
every redirect URI of a client that describes itself is on the person's own
machine, a warning says that any program there could be the one asking.

A logo is shown only for a reviewed client, and only while
`oauth2.clientIdMetadataLogos` is on. This service copies the image and serves
the copy, so a browser never calls the client's address.

#### Two other ways to use a document

**Register a client from its document, once.** On **Applications → New**, or with
`POST /admin-api/applications/register-client-document`, the document is fetched
and checked now, and the client becomes an ordinary application. It is not
fetched again. Use this when you want to approve later changes yourself.

**Publish a document for a developer.** A client that is still being built may
have no public address. Turn on `oauth2.clientIdMetadataService`, and an
administrator can publish a document here
(`POST /admin-api/applications/publish-client-document`). The answer is the
`client_id` to give the developer. Only this realm accepts it, people are told
that the client is under development, and it ends after
`oauth2.clientIdMetadataServiceDays` (30).

#### This service as such a client

A [federation](federation.md) relationship with a FAPI profile authenticates with
a key, so it can describe itself in the same way. Set its `fedClientId` to
`https://<this service>/federation/client-metadata/{id}`, and the document is
served there for the partner to read.

### Multiple authorization servers — `/admin/authorization-servers`

**Protocols → OAuth2 / OIDC → Authorization servers.** The path component that
both discovery shapes carry selects an **authorization server profile**. Each
profile is an authorization server in its own right, with its own endpoints
(`/{id}/oauth2/authorize`, `/{id}/oauth2/token` and the rest), its own issuer
and its own audience. **A credential does not cross between them**: a code
issued by one is refused at another's token endpoint.

The page lists the realm's default authorization server as well as every
named profile. The realm's default authorization server is the identity
provider: it issues an identity assertion. A named Resource Authorization
Server redeems one. That default server is the unprefixed endpoints. It is
listed even when no profile named `default` is stored, and opening the row
does not create a profile. A profile whose id is `default` is that same
server.

Any metadata member can be set, including one this service has never heard of.
Members marked *enforced* on the page drive the endpoints — response types,
grant types, PKCE methods, client authentication methods, DPoP algorithms, the
request object and introspection lists, and the authorization details types —
so narrowing one narrows that server alone. Any other member is published and
reported as **drift**, except `resource_authorization`.

`resource_authorization` configures that profile as a **Resource
Authorization Server** for an identity assertion (ID-JAG). It names the
identity-provider issuers this server trusts, the federation relationship
that resolves each subject, and the policy that narrows what is issued or
refuses it. It is server configuration. It is not a discovery member, it is
not published, and it is not drift. The Resource Authorization Server is
the recommended place to redeem an ID-JAG. The identity provider's
issuance is not the decision to allow the API. One realm may have several,
and they do not share an allow.
[Agent tokens](agent-tokens.md#a-person-from-an-outside-identity-provider)
says how redemption uses it. Set it with
`POST /admin-api/authorization-servers/set` and
`member` `resource_authorization`. `null` clears it. `remove` and `reset`
of that name clear it and do not publish an absence.

#### Protected resource metadata

A Resource Authorization Server can publish
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource
metadata for a resource an administrator configured on it. Nothing is
published until that configuration is present, and a document is not
published for any other audience, except this service's own APIs.

**This service's own APIs publish one each**: `/admin-api`, `/account-api`,
`/report-api`, `/access/v1`, `/xacml/pep` and `/uma`, in every realm. Their
`Bearer` and `DPoP` challenges name it in `resource_metadata`. The AuthZEN API has
one only while `authzen.callerAuthentication` accepts a token, and the UMA
protection API only while UMA is on. Removing the application that represents an
API removes its document.

The document is served at the URL RFC 9728 section 3 builds by inserting
`/.well-known/oauth-protected-resource` between the host and the resource
path. A resource in a realm is
`/.well-known/oauth-protected-resource/realm/<id>/…`. The `resource`
member is that identifier. A realm that has a listener of its own serves
the same path there for its own resources. The path is read as it was
sent, so a percent-encoded resource is found as it is written and `%2F`
is not a slash. The answer is `application/json` with
`Cache-Control: no-store`. A path that names nothing configured is a 404.
A query does not choose the document.

`authorization_servers` is this Resource Authorization Server's own
issuer. The document may also carry the scopes, bearer methods, resource
name, authorization-detail types and token-binding flags the administrator
set. An empty list is omitted. A flag is included when it was set,
including when it is false. The document does not carry `jwks_uri` or
`signed_metadata`, and it does not carry a URL taken from the request.

That server's discovery documents, the RFC 8414 document and the OpenID
Provider document, name those resources in `protected_resources` when the
list is not empty. The member is computed after the profile is applied, so
an override cannot replace it. A resource whose origin is not this
response's origin is left out. Another authorization server in the realm
does not gain the member.

Which issuers the server trusts stays unpublished. Setting the list does
not fetch a URL. A caller-supplied address is not retrieved, and a
discovery pointer names only a document this server itself serves.

Configure it on the same `resource_authorization` object, with
`POST /admin-api/authorization-servers/set`, `member`
`resource_authorization`, and `protectedResources` inside the value. Each
entry's `resource` is an `https` URL with no user information, query,
fragment or trailing slash, written in canonical form, and served in the
server's own realm. An entry may also hold `scopes`, `bearerMethods`
(`header`, `body` or `query`, and nothing else), `resourceName`,
`authorizationDetailsTypes`, `tlsClientCertificateBoundAccessTokens` and
`dpopBoundAccessTokensRequired`. A server publishes at most 32 resources.
**One resource is published by one server in a realm**: a resource
already in another profile's list is refused. Changes to the profiles of
one realm are made one at a time, so of two administrators who give one
resource to two servers at the same moment, the second waits for the first
and is then refused. `null` clears the role, including the list.
`protected_resources` is not set, removed or reset as a discovery member.

A name nobody configured is created with the defaults the
first time it is used. One that was deleted is not, until somebody creates it
again. `GET|POST /admin-api/authorization-servers` does the same from a script.

### Logout

* **[RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)**:
  `/oauth2/logout` accepts GET and POST.
  * The request is validated before anything ends. A malformed request is a
    page, and the person stays signed in.
  * An `id_token_hint` is verified as an ID Token this server issued. An
    expired one still counts. Its audience names the client.
  * Without a hint for the current session, the person is asked to confirm on
    a page with a real button and no script.
  * `post_logout_redirect_uri` is followed only if the client registered it
    exactly, in every mode. Development still follows one for a client that
    registered none. `state` is returned with it. A request that names no
    client at all (neither `id_token_hint` nor `client_id`) is never
    redirected, in any mode: section 2 says the OP must not redirect unless
    something confirms the address.
* **[Front-Channel Logout 1.0](https://openid.net/specs/openid-connect-frontchannel-1_0.html)**:
  every sign-out page renders a hidden iframe per registered
  `frontchannel_logout_uri`, with a visible link beside each one.
* **[Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)**:
  when a session ends — by any sign-out, an account being disabled, or
  **expiry** — every relying party on it that registered a
  `backchannel_logout_uri` is POSTed a `logout+jwt`. The Logout Token is signed
  like the client's ID Token and encrypted where it registered encryption. Each
  delivery is a persisted row: it is sent once for the cluster, retried with
  backoff across restarts, and dead-lettered on a final failure (listed and
  retried on `/admin/logout`). An `http` logout URI is accepted only from a
  confidential client, and only where the outbound policy sends over `http`
  (`federation.outboundAllowHttp`, development mode).
* **Refresh tokens at sign-out** (Back-Channel Logout section 2.7): in every
  mode, a sign-out revokes the refresh tokens issued on that session without
  `offline_access`. Tokens granted `offline_access` are kept.

#### Front-Channel Logout in detail

```
POST /oauth2/register
  { "frontchannel_logout_uri": "https://rp.example/logout",
    "frontchannel_logout_session_required": true }

GET /.well-known/openid-configuration
  "frontchannel_logout_supported": true
  "frontchannel_logout_session_supported": true

id_token: { …, "sid": "EO-iqvyoBaXVAwJMzzHQuEcBlw4dcI36" }

any sign-out ->  <iframe src="https://rp.example/logout?iss=…&sid=EO-iqvy…">
```

* **`sid` is in the ID Token because the specification needs it** (section 3).
  `oauth2.frontchannelLogout` off removes the members; `sid` goes too only
  when `oauth2.backchannelLogout` is off as well.
* **`iss` and `sid` go only to a client that registered
  `frontchannel_logout_session_required`** (section 2). An omitted boolean is
  false (RFC 7591 section 2), and an RP that did not ask may be validating the
  query string it gets.
* **Every URL is printed as a link beside its iframe.** The provider cannot
  know whether a notification succeeded (section 5): a dead relying party, a
  certificate the browser refuses and a mistyped URI all look like success.
  The link is something a person can click to see.
* **A redirect becomes a page when there is a fan-out.** A 302 to
  `post_logout_redirect_uri` would abandon the document before any iframe
  loads, so `/oauth2/logout` renders the iframes and offers the return as a
  link. Where there is nothing to notify, the redirect is unchanged.

#### Back-Channel Logout in detail

```
POST /oauth2/register
  { "backchannel_logout_uri": "https://rp.example/bc-logout",
    "backchannel_logout_session_required": true }

GET /.well-known/openid-configuration
  "backchannel_logout_supported": true
  "backchannel_logout_session_supported": true

any sign-out ->  POST https://rp.example/bc-logout
                 Content-Type: application/x-www-form-urlencoded
                 logout_token=eyJ0eXAiOiJsb2dvdXQrand0Ii…
```

Any sign-out sends it: `/oauth2/logout`, `/logout`, `wsignout1.0`, SAML Single
Logout, the console and `/admin-api`.

* **The token** is typed `logout+jwt` and carries `iss` (the issuer the
  client's ID Token came from), `aud`, `iat`, `exp` (`oauth2.backchannelLogoutTokenTtlS`
  on), `jti`, the `http://schemas.openid.net/event/backchannel-logout` event,
  `sub` and `sid`, and no `nonce`. It is signed like the client's ID Token, and
  encrypted as a Nested JWT where the client registered
  `id_token_encrypted_response_alg`.
* **Sent after the sign-out has answered, and written down.** 200 and 204 are
  success; **400 is final** (section 2.8); a timeout, a connection failure,
  5xx, 408 and 429 are retried `oauth2.backchannelLogoutAttempts` times with a
  doubling backoff, by any node and across a restart, because the row carries
  the state and the token. A sign-out's result lists each delivery as
  `pending`, and `/admin/logout` (and `GET /admin-api/logout`) lists where each
  got to, from every node. Every final outcome is one `logout.backchannel`
  audit row (a failure with its `STS-OAUTH-05xx` code), and the log gets a
  periodic summary rather than a line per failure.
* **A delivery that never succeeds is a dead letter** — refused with 400,
  refused by the outbound policy, or out of attempts — kept with its reason and
  sent again only by **Retry** on `/admin/logout`
  (`POST /admin-api/logout/retry-backchannel`), which mints a new token and
  uses the client's current address.
* **The outbound policy applies**: nothing at all with `federation.outbound`
  off, https with the certificate verified, no redirect followed, and in
  product mode no loopback, private or link-local address — the name is
  resolved once and the connection pinned to the address that was checked.
* **Expiry and disabling send too.** `oauth2.backchannelLogoutOnExpiry` (on)
  sends when a session expires, since a relying party never told keeps a
  session this service no longer vouches for. An account disabled from
  `/admin/users` ends every session and sends them as well.
* **Several processes send it once.** The process that reports the session's
  end sends, and each attempt is claimed with a lease, so an attempt by a
  process that dies is taken over once the lease lapses, and the stalled
  process cannot overwrite the outcome when it wakes.

`oauth2.backchannelLogout` off removes the members, the fan-out and this
feature's half of `sid` together.

### Session Management

[OpenID Connect Session Management 1.0](https://openid.net/specs/openid-connect-session-1_0.html)
is **off by default**. Turn it on per realm with `oauth2.sessionManagement`.
When it is on:

* Discovery names `check_session_iframe`.
* Every OpenID Connect authentication response to an `http(s)` redirect URI
  carries `session_state`. That includes errors, `prompt=none` and JARM
  responses.
* `/oauth2/check_session` is the OP iframe. A relying party frames it and
  posts `client_id session_state`. It answers `changed`, `unchanged` or
  `error`.
* Only the origins of the realm's registered redirect URIs may frame it.
* The iframe is one document: its script is inline, and its
  `Content-Security-Policy` admits exactly that script by its SHA-256
  (`script-src 'sha256-…'`), never `'unsafe-inline'`. So the iframe is
  listening as soon as the page has loaded, and a relying party that posts
  once, soon after loading it, gets an answer.

The OP browser state is the cookie `sts_op_browser_state`. Script can read
it, and on an HTTPS port it is `SameSite=None` so the iframe is sent it. It
changes at every sign-in and is cleared at every sign-out.

**Limitations:**

* Browsers that block third-party cookies never send the cookie to the
  iframe.
* An expired or administratively ended session shows as `unchanged` until the
  relying party asks the authorization endpoint again. Use
  [Back-Channel Logout](#logout) for that.
* A native client, whose redirect URI uses a private-use scheme, gets no
  `session_state`.

[Signing out](signing-out.md) describes the protocol-independent `/logout` and
what it reaches.

### DPoP and step-up at these endpoints

The proof checks, the nonce handshake and the settings that require a binding
are on [OAuth security](oauth-security.md#dpop-rfc-9449). As they meet the
endpoints on this page:

* **DPoP** binds the access **and** refresh tokens (`cnf.jkt`). A wallet or
  other public client's unbound refresh token would be a bearer credential that
  mints bound access tokens for whoever holds it. The metadata advertises
  `dpop_signing_alg_values_supported` (section 5.1), the only signal that DPoP
  is on offer; `dpop_jkt` binds a code before it is issued (section 10);
  introspection reports `token_type` `DPoP`.
* **Where DPoP applies.** OpenID4VCI recommends it and lets the Credential
  Issuer send a `DPoP-Nonce`, so it covers the token endpoint and the
  Credential, Deferred Credential and Notification endpoints. OpenID4VP has no
  access token to bind — its proof of possession is the Key Binding JWT — so it
  does not apply there. DPoP binds an OAuth token, not a credential, so it
  works unchanged for every credential format.
* **The nonce request has two shapes**: the authorization server asks with a
  400 JSON body, a resource server with a 401 `WWW-Authenticate` challenge.
  Whether nonces are demanded is the per-realm setting
  `oauth2.dpopNonceRequired`, on the OAuth 2.0 / OIDC page or through
  `POST /admin-api/config/set`, in either mode (the test control
  `/dpop/nonce-mode` was deleted by #597).
* **A foreign token's `cnf.jkt` is only a claim.** For a token this service
  did not issue (accepted by the OpenID4VCI endpoints in development), anyone
  could have written it; the binding is real only for tokens issued here,
  which is why UserInfo refuses foreign tokens.
* **Step-up** (RFC 9470): the authorization endpoint honours `acr_values` and
  `max_age` with or without `openid`, and an elapsed `max_age` re-authenticates,
  which OpenID Connect Core requires anyway. An `mfa` session asked for
  `acr_values=1` is issued `acr: "1"` — the most preferred requested value that
  was met.
  ```
  GET https://api1.example/photos            Authorization: Bearer <acr "1">
  401 WWW-Authenticate: Bearer error="insufficient_user_authentication",
        error_description="…", acr_values="mfa", max_age="600"

  GET /oauth2/authorize?client_id=app1&…&acr_values=mfa&max_age=600
  ```
  The challenge is the API's to send, from the requirement it declares on its
  application entry (`oauthStepUpAcrValues`, `oauthStepUpMaxAge`); this
  service's own endpoints send it for `oauth2.stepUpAcrValues` and
  `oauth2.stepUpMaxAgeS`. A token with no `auth_time` does not meet a
  `max_age`. (A stand-in resource that answered for a registered API,
  `/oauth2/step-up/resource/{application}`, was removed in #593.)
  `/admin/oauth2/monitor` counts
  requirements met by the session or by a sign-in, people sent to sign in
  again, both refusals and resource-server challenges, per client.

### What is not built yet, and why

The record of each item below, with why it is missing and whether it is coming, is [What is not built yet](spec-compliance-roadmap.md#oauth). OpenID Connect's are under [OpenID Connect](spec-compliance-roadmap.md#openid-connect).

* A Self-Issued OP (#129).
* Enforcing `value`/`values` or `essential` in a claims request, other than
  for `acr`.
* Encrypted access tokens, and the RFC 9068 `roles` and `entitlements` claims.
* An initial access token for registration.
* A foreign `subject_token` issuer in product mode.
* Enrichment of declared `authorization_details` types (RFC 9396 section 7).
* Reading a `resource_metadata` challenge, publishing protected resource
  metadata for every audience, and verifying `signed_metadata`
  (RFC 9728). A document is published for this service's own APIs, and by a
  Resource Authorization Server for a resource an administrator configured,
  which it names in `protected_resources`.

Under [paranoid PKI mode](pki.md#paranoid-pki-mode), on by default in product mode, a client's encryption key that carries an `x5c` is held to that certificate; a bare key is left alone. See the `encryption-recipient` row of the [use cases](pki-use-cases.md).

## Development and product mode

`global.mode` changes a good deal here. The full list, with the reasoning, is
on [What is not checked](what-is-not-checked.md).

| | Development (default) | Product |
|---|---|---|
| Client authentication | nothing is required: a client may send only a `client_id` | a confidential client must present a credential that verifies, and that method must be a public-key method (`oauth2.requirePublicKeyClientAuthentication`): a shared secret is refused `invalid_client`. A public client is allowed only for `sts-admin-console`, `sts-user-portal`, `sts-report` and `sts-remote-pep` |
| Sender-constrained access tokens | issued and accepted as bearer tokens unless a setting asks otherwise | issued only when the request binds the token, by DPoP or the connection's certificate, and a resource refuses a token bound to neither (`oauth2.accessTokenRequireSenderConstraint`) |
| Authorization request | may travel in the browser's query | must be pushed to `/oauth2/par` (`oauth2.requirePushedAuthorizationRequests`); `authorization_details` must come through that push |
| RFC 9700 | only where `oauth2.rfc9700` or `oauth2.oauth21` is set | **always**, for every realm — see [OAuth security](oauth-security.md) |
| Unknown client or authorization server | created the first time it is named | refused; create it ahead of time |
| A client nobody **registered** — unknown, or recorded only because a development request named it | served | the authorization endpoint answers a 400 page and never redirects (`invalid_client`; no `client_id` at all is `invalid_request`); the token endpoint answers 401 `invalid_client` before anything is recorded (#496). Registered means through the console, `/admin-api`, `POST /oauth2/register` or an OpenID Federation |
| Redirect URIs | any | only one registered for the client |
| Password grant | offered; accepts any password but `invalid` | not offered (RFC 9700 section 2.4) |
| Grants for a public client | all | authorization code and refresh only |
| A client that declares no grant or response types | any grant and response type | `authorization_code`, `refresh_token` and `response_type=code` only (`oauth2.allowUndeclaredGrants`; with it on, still `code`'s response modes unless `oauth2.emptyResponseModesMeanAny`) |
| A client whose `oauthResponseMode` lists nothing | any response mode | the modes its response types need, derived when it asks (`oauth2.emptyResponseModesMeanAny`) |
| PKCE for a confidential client | recommended: omitting it is logged | required (`oauth2.allowConfidentialWithoutPkce`) |
| A repeated parameter at the authorization or token endpoint | the last value is taken, outside OAuth 2.1 mode | refused `invalid_request` |
| A chain of refresh tokens | no absolute limit | ends 30 days after its first token (`oauth2.refreshTokenMaxChainS`) |
| Consent for a public client | asked once, then recorded | asked every time (`oauth2.consentAlwaysForPublicClients`) |
| `POST /oauth2/register` | open | closed unless `oauth2.openRegistration`, or a trusted software statement |
| JSON introspection | answers anybody holding the token | the caller must authenticate |
| Request objects | `alg: none` accepted unless a signature is required; `request_uri` may be `http` | must be signed; `request_uri` must be https and answer a JWT media type |
| Token exchange | an unverified `subject_token` or `actor_token` is exchanged | both must verify against this realm's key |
| Expired client secret | accepted and logged | refused `invalid_client` |
| Scopes | any; this service's protected scopes only to a client declaring them | only those the client declares, or the default set; `invalid_scope` otherwise |
| Ungranted delegated permission (a person's token) | honoured unless `oauth2.delegatedPermissionsEnforced` | refused `invalid_scope` |
| A role, membership, permission or scope taken away | tokens already issued keep it until they expire | the tokens carrying it are revoked (`oauth2.revokeOnAuthorizationChange`, [when an authorization is taken away](authorization.md#when-an-authorization-is-taken-away)) |
| Permission on `client_credentials` with no role authorizing it (#551) | left off | left off |
| `actor_token` not the client's own, or addressed elsewhere (#550) | refused `invalid_request` | refused `invalid_request` |
| Profile claims | an invented persona fills gaps | from the directory entry or omitted; `email_verified` is `true` only for an address the person verified ([mail](mail.md)), else `false` |
| Signing keys | new on every start | persisted, sealed, and rotated with an overlap |
| `/logout?username=` | honoured (`logout.anyUser`) | ignored |

Under [paranoid PKI mode](pki.md#paranoid-pki-mode), on by default in product mode, the certificate behind attestation-based client authentication must also permit digitalSignature, and is asked about revocation where its chain names a source. A root in this realm's [signer truststore](signer-truststore.md) can stand in for `oauth2.clientAttestationTrustAnchors`. `pki.paranoidClientAttestation` turns this row off.

## Configuration

These are the `oauth2.*` settings that are not about security modes, plus
`oidcRp.*` (this service's own console and portal as relying parties) and
`logout.*`. The compliance, DPoP, sender-constraint and step-up settings are
on [OAuth security](oauth-security.md#configuration).

### Issuer, discovery and signing

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.issuer` | `STS_OAUTH2_ISSUER` | *(empty)* | yes | Pins the `issuer` in both discovery documents and the `iss` of every token; empty names the base URL each request arrived on. |
| `oauth2.maxAuthorizationServerProfiles` | `STS_OAUTH2_MAX_AUTHORIZATION_SERVER_PROFILES` | `200` | yes | How many path-selected authorization server profiles are recorded; a name past it is still served, with the defaults. Creating a profile when the limit is reached drops the oldest one that only a request made and nobody configured. |
| `oauth2.signedMetadataAlgorithm` | `STS_OAUTH2_SIGNED_METADATA_ALGORITHM` | `ES384` | yes | The JWS algorithm of `signed_metadata` in the RFC 8414, OpenID Provider and OID4VCI issuer metadata. ML-DSA-44, -65 and -87 are offered. Under `keys.pqcOnly` an RS256 value signs with the realm's default post-quantum algorithm. |
| `oauth2.signedMetadataCacheS` | `STS_OAUTH2_SIGNED_METADATA_CACHE_S` | `60` | yes | How long one signature over an unchanged metadata document is reused; 0 signs per request. |
| `oauth2.maxSignedMetadataEntries` | `STS_OAUTH2_MAX_SIGNED_METADATA_ENTRIES` | `64` | yes | How many distinct signed metadata documents are cached (the key includes the Host the request arrived on). |
| `oauth2.signedMetadataCertificateHeader` | `STS_OAUTH2_SIGNED_METADATA_CERTIFICATE_HEADER` | `x5u` | yes | Whether `signed_metadata` names its signing certificate chain: `x5u`, `x5c`, `both` or `none`. |
| `oauth2.accessTokenSigningAlg` | `STS_OAUTH2_ACCESS_TOKEN_SIGNING_ALG` | `ES384` | yes | The JWS algorithm of access and refresh tokens, ES384 by default; a post-quantum algorithm may be chosen (#2685). `default` is RS256, or PS256 under FAPI 1.0 Advanced, where ES384 is replaced by PS256 too. |
| `oauth2.idTokenSigningAlg` | `STS_OAUTH2_ID_TOKEN_SIGNING_ALG` | `ES384` | yes | The JWS algorithm of an ID Token whose client registered no `id_token_signed_response_alg`, ES384 by default. OpenID Connect's own default is RS256, and setting this to `RS256` restores it. See [ID Tokens](#id-tokens). |
| `oauth2.accessTokenFormat` | `STS_OAUTH2_ACCESS_TOKEN_FORMAT` | `jwt` | yes | `jwt` (the default) or `opaque`. Opaque returns a 256-bit handle and keeps the claims in this realm. Refresh tokens and ID tokens stay JWTs. |
| `oauth2.maxOpaqueAccessTokens` | `STS_OAUTH2_MAX_OPAQUE_ACCESS_TOKENS` | `100000` | yes | How many opaque access tokens this realm remembers. A full store refuses the next mint rather than evicting a live token. |
| `oauth2.jarmResponseLifetimeS` | `STS_OAUTH2_JARM_RESPONSE_LIFETIME_S` | `600` | yes | The `exp` of a JARM response, in seconds after it is signed (at most 600). |
| `oauth2.eddsaCurve` | `STS_OAUTH2_EDDSA_CURVE` | `Ed448` | yes | Which Edwards curve an `EdDSA` signature uses; both keys are published in the JWKS under different kids. |
| `oauth2.basicAuthRealm` | `STS_OAUTH2_BASIC_AUTH_REALM` | `sts` | yes | The `realm` in the `WWW-Authenticate: Basic` challenge the token endpoint sends on a failed `client_secret_basic`. |

### Lifetimes, codes and the token register

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.accessTokenTtlS` | `STS_OAUTH2_ACCESS_TOKEN_TTL_S` | `3600` | yes | An access token's lifetime and `expires_in`; read per token, in steps of 30 seconds. |
| `oauth2.idTokenTtlS` | `STS_OAUTH2_ID_TOKEN_TTL_S` | `3600` | yes | An ID Token's lifetime, separate from the access token's. |
| `oauth2.refreshTokenTtlS` | `STS_OAUTH2_REFRESH_TOKEN_TTL_S` | `86400` | yes | A refresh token's absolute lifetime, in both modes (it was thirty days before; `2592000` restores that). |
| `oauth2.refreshTokenMaxChainS` | `STS_OAUTH2_REFRESH_TOKEN_MAX_CHAIN_S` | `0` (`2592000` in product) | yes | The absolute limit on a grant renewed by refresh tokens, counted from the first one; a renewed token never expires past it. 0 is no limit. |
| `oauth2.clockSkewS` | `STS_OAUTH2_CLOCK_SKEW_S` | `30` | yes | The allowance on `exp` and `nbf` wherever this service reads back a token it issued, and on every console screen's state. |
| `oauth2.authorizationCodeTtlS` | `STS_OAUTH2_AUTHORIZATION_CODE_TTL_S` | *(300; 60 in product)* | yes | How long an authorization code may wait to be redeemed; RFC 9700 mode's transaction memory is measured from it. |
| `oauth2.redeemedCodeCacheSize` | `STS_OAUTH2_REDEEMED_CODE_CACHE_SIZE` | `10000` | yes | How many redeemed codes are remembered, so a repeat is refused naming when and by whom the code was redeemed (or the field that differs) and what it bought is revoked. Only with `oauth2.codeReplayIdempotent` on does an identical repeat get the same tokens. Past the limit the oldest is forgotten, and its replay is refused as an unknown code. |
| `oauth2.expiredTokenRetentionS` | `STS_OAUTH2_EXPIRED_TOKEN_RETENTION_S` | `86400` | yes | How long an expired token stays in the `/admin/tokens` register before the hourly purge job deletes its record. |
| `oauth2.accessTokenStatusListTtlS` | `STS_OAUTH2_ACCESS_TOKEN_STATUS_LIST_TTL_S` | `60` | yes | The `ttl` (and HTTP `max-age`) of the realm's access-token status list and of the revoked-biscuit list: how long a resource server that checks access tokens on its own may keep them, and so how long a revocation can take to reach it (#432). |
| `oauth2.accessTokenStatusListLifetimeS` | `STS_OAUTH2_ACCESS_TOKEN_STATUS_LIST_LIFETIME_S` | `3600` | yes | How long after it is signed the access-token status list says it is valid (its `exp`). |
| `oauth2.maxRevokedJtis` | `STS_OAUTH2_MAX_REVOKED_JTIS` | `100000` | yes | The most revoked token ids a realm keeps. A revocation is dropped anyway once its token expires; at the cap the expired ones are dropped. An unexpired revocation is never forgotten: with none expired the register grows past the cap (`STS-OAUTH-1024`). |

### Certificate chain headers

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.accessTokenCertificateHeader` | `STS_OAUTH2_ACCESS_TOKEN_CERTIFICATE_HEADER` | `x5u` | yes | Whether an access token names its signing certificate chain: `x5u` (an address), `x5c` (inline), `both` or `none`. |
| `oauth2.idTokenCertificateHeader` | `STS_OAUTH2_ID_TOKEN_CERTIFICATE_HEADER` | `x5u` | yes | The same for an ID Token. |
| `oauth2.refreshTokenCertificateHeader` | `STS_OAUTH2_REFRESH_TOKEN_CERTIFICATE_HEADER` | `x5u` | yes | The same for the signed JWT inside a refresh token. |
| `oauth2.userinfoCertificateHeader` | `STS_OAUTH2_USERINFO_CERTIFICATE_HEADER` | `x5u` | yes | The same for a signed UserInfo response. |
| `oauth2.introspectionCertificateHeader` | `STS_OAUTH2_INTROSPECTION_CERTIFICATE_HEADER` | `x5u` | yes | The same for an RFC 9701 JWT introspection response. |

### Refresh token encryption

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.refreshTokenEncryptionAlg` | `STS_OAUTH2_REFRESH_TOKEN_ENCRYPTION_ALG` | `A256KW` (`RSA-OAEP-256` until 2026-10-21; a token sealed under it still opens) | yes | The JWE key management algorithm every refresh token is sealed under, to this realm's own keys. A256KW is AES-256 and meets CNSA 1.0; A128KW, A192KW and their GCM forms are below it. ML-KEM and HPKE are selectable. A named authorization server's `refresh_token_encryption_alg` replaces it for that server. |
| `oauth2.refreshTokenEncryptionEnc` | `STS_OAUTH2_REFRESH_TOKEN_ENCRYPTION_ENC` | `A256GCM` | yes | The JWE content encryption algorithm for refresh tokens. A256GCM meets CNSA 1.0; the 128- and 192-bit choices are below it. A named authorization server's `refresh_token_encryption_enc` replaces it for that server. |
| `oauth2.refreshTokenEncryptionKeyBits` | `STS_OAUTH2_REFRESH_TOKEN_ENCRYPTION_KEY_BITS` | `3072` (until #2712, `2048` in development) | yes | The size of each realm's RSA refresh-token encryption key, CNSA 1.0's minimum by default; 2048 is accepted and is below it. Reaches keys made after the change; a rotation's retired keys still open the tokens they sealed. |
| `oauth2.refreshTokenEncryptionCurve` | `STS_OAUTH2_REFRESH_TOKEN_ENCRYPTION_CURVE` | `P-384` (`P-256` until #2712) | yes | The curve of each realm's EC refresh-token encryption key, CNSA 1.0's by default; P-256 is accepted and is below it. Reaches keys made after the change. |

### Consent, permissions and claims

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.consentRequired` | `STS_OAUTH2_CONSENT_REQUIRED` | `true` | yes | Ask the person, on `/oauth2/consent`, before issuing for a scope they have not agreed to for that application. |
| `oauth2.consentAlwaysForPublicClients` | `STS_OAUTH2_CONSENT_ALWAYS_FOR_PUBLIC_CLIENTS` | `false` (`true` in product) | yes | Ask every time a public client requests access, whatever the person answered before. This service's own applications are not asked. |
| `oauth2.delegatedPermissionsEnforced` | `STS_OAUTH2_DELEGATED_PERMISSIONS_ENFORCED` | `false` | yes | In development, refuse `invalid_scope` a request, on a person's behalf, for a delegated permission the client has not been granted; off, it is honoured and logged. Product mode always refuses one. Not asked on `client_credentials`, where a role decides (#551). |
| `oauth2.revokeOnAuthorizationChange` | `STS_OAUTH2_REVOKE_ON_AUTHORIZATION_CHANGE` | `auto` | yes | Whether taking an authorization away (a role, a role or group membership, a permission on a role, a delegated permission, a permission removed from its resource, an allowed scope the scope policy now refuses) revokes the outstanding access and refresh tokens that carry it, at once, so introspection, the refresh grant and this service's own resource servers refuse them. Each change is audited with its count (`oauth2.authorization-change-revoked`). A JWT a third party validates by its signature alone is not reached; the CAEP `token-claims-change` is still sent. `auto` is on in product mode and off in development; `on` and `off` force it. See [When an authorization is taken away](authorization.md#when-an-authorization-is-taken-away). |
| `oauth2.maxRequestedClaims` | `STS_OAUTH2_MAX_REQUESTED_CLAIMS` | `64` | yes | The most claims one OpenID Connect Core 5.5 claims request may name. |
| `oauth2.didClaim` | `STS_OAUTH2_DID_CLAIM` | `false` | yes | Release a person's preferred, proved DID as the `did` claim behind the `did` scope (#693). See [A person's DID](#a-persons-did-the-did-claim). |
| `oauth2.claimsAggregation` | `STS_OAUTH2_CLAIMS_AGGREGATION` | `true` | yes | Whether the user portal offers Connected claim sources (`/portal/claim-sources`), OpenID Connect claims aggregation. On by default. |
| `oauth2.claimsLocales` | `STS_OAUTH2_CLAIMS_LOCALES` | `en-US` | yes | The language tags discovery lists in `claims_locales_supported`, before any tag stored only on a person. See [Claims languages](#claims-languages). |

### Grants and assertions

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.allowUndeclaredGrants` | `STS_OAUTH2_ALLOW_UNDECLARED_GRANTS` | `false` | yes | Product mode only. On, a client that declares no grant or response types may use any grant and ask for any response type, but is still answered only in `code`'s response modes unless `oauth2.emptyResponseModesMeanAny` is on too. Off, `authorization_code`, `refresh_token` and `response_type=code` alone. For test stacks. |
| `oauth2.emptyResponseModesMeanAny` | `STS_OAUTH2_EMPTY_RESPONSE_MODES_MEAN_ANY` | `false` | yes | Product mode only. On, a client whose `oauthResponseMode` lists nothing may use any response mode this service offers. Off, the modes its response types need. While its list is written. |
| `oauth2.tokenExchangeAudience` | `STS_OAUTH2_TOKEN_EXCHANGE_AUDIENCE` | `authorization-server` | yes | What an exchanged assertion may be addressed to: this authorization server, or also (`any-declared-relying-party`) a relying party registered here — token forwarding. See [Delegation](delegation.md#assertions-as-the-subject-or-the-actor). |
| `oauth2.tokenExchangeRefreshToken` | `STS_OAUTH2_TOKEN_EXCHANGE_REFRESH_TOKEN` | `when-requested` | yes | Whether an RFC 8693 exchange returns a refresh token: `never`, `when-requested` or `always`. |
| `oauth2.jwtBearerGrant` | `STS_OAUTH2_JWT_BEARER_GRANT` | `true` | yes | Offer and advertise the RFC 7523 JWT bearer grant. |
| `oauth2.jwtBearerRequireRegisteredIssuer` | `STS_OAUTH2_JWT_BEARER_REQUIRE_REGISTERED_ISSUER` | `true` | yes | Refuse an RFC 7523 grant whose `iss` no application declares on `oauthAssertionIssuer`. |
| `oauth2.jwtBearerMaxLifetimeS` | `STS_OAUTH2_JWT_BEARER_MAX_LIFETIME_S` | `300` | yes | The longest `iat`-to-`exp` span accepted in an RFC 7523 grant (and, in product mode, a client assertion); 0 is off. |
| `oauth2.saml2BearerGrant` | `STS_OAUTH2_SAML2_BEARER_GRANT` | `true` | yes | Offer and advertise the RFC 7522 SAML 2.0 bearer grant. |
| `oauth2.saml2BearerRequireRegisteredIssuer` | `STS_OAUTH2_SAML2_BEARER_REQUIRE_REGISTERED_ISSUER` | `true` | yes | Refuse an RFC 7522 grant whose `<Issuer>` no application declares on `oauthSamlAssertionIssuer`. |
| `oauth2.saml2BearerMaxLifetimeS` | `STS_OAUTH2_SAML2_BEARER_MAX_LIFETIME_S` | `300` | yes | The longest `IssueInstant`-to-expiry span accepted in an RFC 7522 grant; 0 is off. |
| `oauth2.clientAssertionSkewS` | `STS_OAUTH2_CLIENT_ASSERTION_SKEW_S` | `60` | yes | How far out a client assertion's `exp`, `nbf` and `iat` may be, and how long past expiry its `jti` is remembered. |
| `oauth2.assertionReplayCacheSize` | `STS_OAUTH2_ASSERTION_REPLAY_CACHE_SIZE` | `1000` | yes | How many live rows the used-assertion history holds per realm; a full history refuses the next assertion. |

### Registration and client secrets

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.openRegistration` | `STS_OAUTH2_OPEN_REGISTRATION` | `false` | yes | Whether `POST /oauth2/register` accepts anybody in product mode (development always does). |
| `oauth2.softwareStatementRequireTrustedIssuer` | `STS_OAUTH2_SOFTWARE_STATEMENT_REQUIRE_TRUSTED_ISSUER` | `true` | yes | Refuse a `software_statement` whose issuer this realm does not trust, in both modes. |
| `oauth2.softwareStatementOpensRegistration` | `STS_OAUTH2_SOFTWARE_STATEMENT_OPENS_REGISTRATION` | `true` | yes | Let a registration carrying a trusted software statement through a closed registration endpoint. |
| `oauth2.softwareStatementRequired` | `STS_OAUTH2_SOFTWARE_STATEMENT_REQUIRED` | `false` | yes | Refuse a registration or RFC 7592 update that carries no software statement. |
| `oauth2.softwareStatementLifetimeS` | `STS_OAUTH2_SOFTWARE_STATEMENT_LIFETIME_S` | `31536000` | yes | How long a software statement this realm issues is valid; 0 issues one with no `exp`. |
| `oauth2.registeredClientIdPrefix` | `STS_OAUTH2_REGISTERED_CLIENT_ID_PREFIX` | `sts-client-` | yes | What a dynamically registered `client_id` starts with. |
| `oauth2.registeredClientIdBytes` | `STS_OAUTH2_REGISTERED_CLIENT_ID_BYTES` | `8` | yes | How many random bytes follow that prefix. |
| `oauth2.registeredSecretBytes` | `STS_OAUTH2_REGISTERED_SECRET_BYTES` | `48` | yes | How many random bytes make a registered client's secret and registration access token. 48 by default so a `client_secret_jwt` secret is long enough for HS512 (RFC 7518 section 3.2, enforced in product). **Below 24, even HS256 is refused in product.** |
| `oauth2.clientSecretLifetimeDays` | `STS_OAUTH2_CLIENT_SECRET_LIFETIME_DAYS` | `365` | yes | The lifetime, in days (0 to 730), of every new client secret, and the `client_secret_expires_at` published for a registered client; 0 is never. |
| `oauth2.clientSecretOverlapS` | `STS_OAUTH2_CLIENT_SECRET_OVERLAP_S` | `604800` | yes | How long a rotated-out client secret keeps working beside the new one; 0 ends it at once. |
| `oauth2.clientSecretExpiryWarningDays` | `STS_OAUTH2_CLIENT_SECRET_EXPIRY_WARNING_DAYS` | `14` | yes | How many days before a client secret expires the daily job warns and the console marks it. |

### Request objects (RFC 9101)

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.requireSignedRequestObject` | `STS_OAUTH2_REQUIRE_SIGNED_REQUEST_OBJECT` | `false` | yes | Refuse every authorization request that is not JWT-secured, or whose object is unsigned; published as `require_signed_request_object`. |
| `oauth2.requireRequestObjectType` | `STS_OAUTH2_REQUIRE_REQUEST_OBJECT_TYPE` | `false` | yes | Require every request object to be typed `oauth-authz-req+jwt`. |
| `oauth2.requireRequestObjectIssuerAudience` | `STS_OAUTH2_REQUIRE_REQUEST_OBJECT_ISSUER_AUDIENCE` | `false` | yes | Require `iss` and `aud` in a request object (each is checked wherever present either way). |
| `oauth2.requestObjectJtiOnce` | `STS_OAUTH2_REQUEST_OBJECT_JTI_ONCE` | `true` | yes | Accept a request object's `jti` once per client; an object with no `jti` is accepted either way. |
| `oauth2.requestObjectJtiRetentionS` | `STS_OAUTH2_REQUEST_OBJECT_JTI_RETENTION_S` | `3600` | yes | How long a spent `jti` is remembered when its object has no `exp`. |
| `oauth2.requestUriTimeoutMs` | `STS_OAUTH2_REQUEST_URI_TIMEOUT_MS` | `5000` | yes | How long a registered `request_uri` may take: the deadline for the whole fetch, from the wait for a connection to the last byte of the answer, and the longest pause while the answer arrives. |
| `oauth2.requestUriMaxBytes` | `STS_OAUTH2_REQUEST_URI_MAX_BYTES` | `65536` | yes | The largest answer a `request_uri` may give. |
| `oauth2.clientJwksCacheS` | `STS_OAUTH2_CLIENT_JWKS_CACHE_S` | `300` | yes | How long a key set fetched from a client's `jwks_uri` is reused, in each process. |
| `oauth2.clientJwksRefetchS` | `STS_OAUTH2_CLIENT_JWKS_REFETCH_S` | `30` | yes | The least time between two fetches of one `jwks_uri` for a `kid` the cached set lacks, in each process. |
| `oauth2.requestUriCacheS` | `STS_OAUTH2_REQUEST_URI_CACHE_S` | `0` | yes | How long a fetched `request_uri` answer is reused; 0 fetches every time. |
| `oauth2.requestObjectEncryptionKeyBits` | `STS_OAUTH2_REQUEST_OBJECT_ENCRYPTION_KEY_BITS` | `2048` (`3072` in product) | yes | The size of the RSA key each realm publishes (`use: enc`) for encrypted request objects. |
| `oauth2.requestObjectEncryptionCurve` | `STS_OAUTH2_REQUEST_OBJECT_ENCRYPTION_CURVE` | `P-384` | yes | The curve of the EC key each realm publishes for ECDH-ES request object encryption. |

### Client ID Metadata Documents

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.clientIdMetadataDocuments` | `STS_OAUTH2_CLIENT_ID_METADATA_DOCUMENTS` | `false` | yes | Whether a client_id may be the https URL of a document that describes the client (OAuth Client ID Metadata Document, draft-ietf-oauth-client-id-metadata-document-03). Off, the default, such a client_id is treated like any other. On, only the URLs that oauth2.clientIdMetadataAllowed names are accepted, unless oauth2.clientIdMetadataAnyPublisher is on, and the authorization server metadata says client_id_metadata_document_supported. |
| `oauth2.clientIdMetadataAllowed` | `STS_OAUTH2_CLIENT_ID_METADATA_ALLOWED` | *(empty)* | yes | Which documents this realm accepts, comma-separated: an exact client_id URL (https://apps.example.com/client.json) or an origin (https://apps.example.com), which accepts every document it serves. Compared as written. Empty, the default, accepts none. Taking an entry off the list refuses its clients at once. |
| `oauth2.clientIdMetadataAnyPublisher` | `STS_OAUTH2_CLIENT_ID_METADATA_ANY_PUBLISHER` | `false` | yes | Off, the default, only a document that oauth2.clientIdMetadataAllowed names is accepted. On, so is one at any other public https address, which is what a Model Context Protocol client nobody registered needs. Such a client may use the authorization code flow only, and a person is asked every time, with a warning that nobody has checked it, whatever oauth2.consentRequired says. Its redirect_uris are its own document's, so until the person has answered that question for the request, any error the request meets is shown on this service's page and never sent to the client, in every mode. While this is on, oauth2.clientIdMetadataInternalAddresses has no effect. |
| `oauth2.clientIdMetadataMinCacheS` | `STS_OAUTH2_CLIENT_ID_METADATA_MIN_CACHE_S` | `300` | yes | The least time a fetched document is used before it is fetched again, whatever its Cache-Control says, and the time used when it says nothing. An error or an invalid document is never kept. |
| `oauth2.clientIdMetadataMaxCacheS` | `STS_OAUTH2_CLIENT_ID_METADATA_MAX_CACHE_S` | `3600` | yes | The greatest time a fetched document is used before it is fetched again, whatever its Cache-Control says. It is also how long a key or a redirect URI the client has removed may go on being accepted. Below oauth2.clientIdMetadataMinCacheS, this one is used. |
| `oauth2.clientIdMetadataMaxBytes` | `STS_OAUTH2_CLIENT_ID_METADATA_MAX_BYTES` | `5120` | yes | A larger document is refused. The draft recommends 5 KB. A client with post-quantum keys publishes them at a jwks_uri, or needs this raised. |
| `oauth2.clientIdMetadataMaxClients` | `STS_OAUTH2_CLIENT_ID_METADATA_MAX_CLIENTS` | `1000` | yes | How many clients this realm holds from Client ID Metadata Documents. One more is refused until the clean-up job removes those whose document was not fetched for 90 days, or an administrator does. Clients accepted only by oauth2.clientIdMetadataAnyPublisher may fill three quarters of it, and are removed after 30 days. |
| `oauth2.clientIdMetadataUnlistedPerMinute` | `STS_OAUTH2_CLIENT_ID_METADATA_UNLISTED_PER_MINUTE` | `600` | yes | How many Client ID Metadata Documents of clients accepted only by oauth2.clientIdMetadataAnyPublisher this realm fetches in a minute, every host and every caller counted together, beside the limits on one host and on one caller. One more is refused, and the client is told to try again. Documents an administrator listed are not counted. |
| `oauth2.clientIdMetadataInternalAddresses` | `STS_OAUTH2_CLIENT_ID_METADATA_INTERNAL_ADDRESSES` | `false` | yes | Whether a document, its jwks_uri or its logo may be fetched from a loopback, private, link-local or reserved address. Off, the default. The draft allows it only for development and testing. On, security.outboundAllowedHosts still decides. It has no effect while oauth2.clientIdMetadataAnyPublisher is on. |
| `oauth2.clientIdMetadataSameOriginRedirects` | `STS_OAUTH2_CLIENT_ID_METADATA_SAME_ORIGIN_REDIRECTS` | `false` | yes | On, a Client ID Metadata Document is refused when one of its redirect_uris is not on the origin of its client_id. A document this service publishes itself (oauth2.clientIdMetadataService) is exempt, so a developer can still use localhost. |
| `oauth2.clientIdMetadataRevokeOnRefusal` | `STS_OAUTH2_CLIENT_ID_METADATA_REVOKE_ON_REFUSAL` | `false` | yes | On, a client whose document is fetched again and refused for any lasting reason loses its access and refresh tokens. Off, the default, that happens only when the document names another client_id or its key was replaced; otherwise the client is refused until its document is valid again. A host that cannot be reached never revokes. |
| `oauth2.clientIdMetadataReviewed` | `STS_OAUTH2_CLIENT_ID_METADATA_REVIEWED` | *(empty)* | yes | Whose clients are shown without a warning, comma-separated: an exact client_id URL, an origin, or every host under a domain (https://*.example.com). Anybody else's client is shown with its host name, a warning that its name was not checked, and no logo. This list accepts nothing; oauth2.clientIdMetadataAllowed does. |
| `oauth2.clientIdMetadataLogos` | `STS_OAUTH2_CLIENT_ID_METADATA_LOGOS` | `false` | yes | On, this service fetches the logo_uri of a client on oauth2.clientIdMetadataReviewed, checks that it is a PNG, JPEG or WebP image, and serves its own copy. A browser is never sent to the client's address. Off, the default, no document client has a logo. |
| `oauth2.clientIdMetadataService` | `STS_OAUTH2_CLIENT_ID_METADATA_SERVICE` | `false` | yes | On, an administrator can publish a document here for a client that is still being developed, and give the developer its client_id URL. This realm accepts it while oauth2.clientIdMetadataDocuments is on, and the sign-in and consent pages say it is under development. Off, the default, none is served or accepted. |
| `oauth2.clientIdMetadataServiceDays` | `STS_OAUTH2_CLIENT_ID_METADATA_SERVICE_DAYS` | `30` | yes | When a document published with oauth2.clientIdMetadataService ends. After that its URL answers 404 and its client is refused. |

### Client attestation

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.clientAttestationTrustAnchors` | `STS_OAUTH2_CLIENT_ATTESTATION_TRUST_ANCHORS` | (empty) | yes | PEM trust anchors for an attestation's `x5c`. |
| `oauth2.clientAttestationTrustedKeys` | `STS_OAUTH2_CLIENT_ATTESTATION_TRUSTED_KEYS` | (empty) | yes | A JWKS of trusted attester keys. |
| `oauth2.clientAttestationChallengeRequired` | `STS_OAUTH2_CLIENT_ATTESTATION_CHALLENGE_REQUIRED` | `true` | yes | Require a challenge in every PoP. **Off is weaker and not recommended.** |
| `oauth2.clientAttestationChallengeTtlS` | `STS_OAUTH2_CLIENT_ATTESTATION_CHALLENGE_TTL_S` | `300` | yes | How long a challenge is accepted. |
| `oauth2.clientAttestationChallengeCacheSize` | `STS_OAUTH2_CLIENT_ATTESTATION_CHALLENGE_CACHE_SIZE` | `10000` | yes | Unexpired challenges a realm holds; the oldest goes first. |
| `oauth2.clientAttestationMaxAgeS` | `STS_OAUTH2_CLIENT_ATTESTATION_MAX_AGE_S` | `86400` | yes | The oldest attestation (by `iat`) accepted. |
| `oauth2.clientAttestationPopMaxAgeS` | `STS_OAUTH2_CLIENT_ATTESTATION_POP_MAX_AGE_S` | `300` | yes | The oldest PoP (by `iat`) accepted. |
| `oauth2.fapiAllowClientAttestation` | `STS_OAUTH2_FAPI_ALLOW_CLIENT_ATTESTATION` | `false` | yes | Accept the two methods under FAPI 2.0 (HAIP 1.0 section 4). |

### Pushed authorization requests (RFC 9126)

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.pushedAuthorizationRequests` | `STS_OAUTH2_PUSHED_AUTHORIZATION_REQUESTS` | `true` | yes | Offer `POST /oauth2/par` and advertise it; off answers 404. |
| `oauth2.requirePushedAuthorizationRequests` | `STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS` | `false` (`true` in product) | yes | Refuse any authorization request that was not pushed first; published as `require_pushed_authorization_requests`. On in product (ASVS 5.0.0 10.4.13). |
| `oauth2.authorizationDetailsRequirePar` | `STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR` | `false` (`true` in product) | yes | On in product and off in development (ASVS 5.0.0 10.4.15). On, the authorization endpoint refuses a request that carries RFC 9396 `authorization_details` and was not pushed (a 400 on this server, `STS-OAUTH-1015`), and refuses a signed request object passed by value. A request with no `authorization_details` is unaffected. |
| `oauth2.requirePublicKeyClientAuthentication` | `STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION` | `false` (`true` in product) | yes | On in product and off in development (ASVS 5.0.0 10.4.16). A shared secret and a public client other than `sts-admin-console`, `sts-user-portal`, `sts-report` and `sts-remote-pep` are refused `invalid_client` (`STS-OAUTH-1057`). Discovery omits the refused methods while this is on. |
| `oauth2.parRequestUriLifetimeS` | `STS_OAUTH2_PAR_REQUEST_URI_LIFETIME_S` | `60` | yes | How long a pushed `request_uri` lives — the whole sign-in, since it is read again on the way back. |
| `oauth2.parMaxRequests` | `STS_OAUTH2_PAR_MAX_REQUESTS` | `10000` | yes | The most pushed requests a realm holds; a full store refuses the next push (503). |
| `oauth2.parMaxBodyBytes` | `STS_OAUTH2_PAR_MAX_BODY_BYTES` | `65536` | yes | The largest body `/oauth2/par` accepts (413 otherwise). |
| `oauth2.parRequestsPerMinute` | `STS_OAUTH2_PAR_REQUESTS_PER_MINUTE` | `600` | yes | Pushes one client may make from one address per rate-limit window before 429. |
| `oauth2.parAllowUnregisteredRedirectUris` | `STS_OAUTH2_PAR_ALLOW_UNREGISTERED_REDIRECT_URIS` | `false` | yes | RFC 9126 section 2.4: let an authenticated client push a redirect URI it never registered. |

### Rich authorization requests (RFC 9396)

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.authorizationDetailsMaxEntries` | `STS_OAUTH2_AUTHORIZATION_DETAILS_MAX_ENTRIES` | `20` | yes | How many objects one `authorization_details` array may carry. |

### Logout

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oauth2.sessionManagement` | `STS_OAUTH2_SESSION_MANAGEMENT` | `false` | yes | Session Management 1.0: `check_session_iframe`, `session_state` and the OP browser state cookie. |
| `oauth2.frontchannelLogout` | `STS_OAUTH2_FRONTCHANNEL_LOGOUT` | `true` | yes | Front-Channel Logout 1.0: the discovery members, the `sid` claim and a hidden iframe per registered `frontchannel_logout_uri`. |
| `oauth2.backchannelLogout` | `STS_OAUTH2_BACKCHANNEL_LOGOUT` | `true` | yes | Back-Channel Logout 1.0: the discovery members, the `sid` claim and a Logout Token POSTed to every registered `backchannel_logout_uri`. |
| `oauth2.backchannelLogoutOnExpiry` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_ON_EXPIRY` | `true` | yes | Send Logout Tokens when a session expires, not only when somebody signs out. |
| `oauth2.backchannelLogoutTokenTtlS` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_TOKEN_TTL_S` | `120` | yes | How far in the future a Logout Token's `exp` is. |
| `oauth2.backchannelLogoutAttempts` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_ATTEMPTS` | `3` | yes | How many times one Logout Token is POSTed before its delivery is a dead letter. |
| `oauth2.backchannelLogoutTimeoutMs` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_TIMEOUT_MS` | `5000` | yes | How long one POST of a Logout Token may take. |
| `oauth2.backchannelLogoutBackoffMs` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_BACKOFF_MS` | `1000` | yes | The wait before the second attempt, doubling after. |
| `oauth2.backchannelLogoutLeaseMs` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_LEASE_MS` | `60000` | yes | How long one process holds its claim on one delivery attempt before another may take it over. |
| `oauth2.backchannelLogoutSweepS` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_SWEEP_S` | `10` | yes | How often the scheduler looks for deliveries that are due. |
| `oauth2.backchannelLogoutRetentionS` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_RETENTION_S` | `86400` | yes | How long a delivery is kept; one still pending past it is dead-lettered. |
| `oauth2.backchannelLogoutMaxRows` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_MAX_ROWS` | `2000` | yes | The most deliveries one realm keeps; finished rows go first. |
| `oauth2.backchannelLogoutConcurrency` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_CONCURRENCY` | `8` | yes | How many due deliveries one process attempts at once. |
| `oauth2.backchannelLogoutSummaryS` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_SUMMARY_S` | `60` | yes | How often one realm's logout count may be logged. A dead letter or a deferred delivery is a warning (STS-OAUTH-0545); a count with neither is written only at debug. |
| `logout.anyUser` | `LOGOUT_ANY_USER` | `true` | yes | `/logout` honours a `username` naming somebody else (development only; ignored in product mode). |
| `logout.kerberosSignOut` | `LOGOUT_KERBEROS_SIGN_OUT` | `true` | yes | Signing out stamps an instant on the Kerberos principal, after which older tickets are refused at the TGS. |
| `logout.ldapDisconnect` | `LOGOUT_LDAP_DISCONNECT` | `true` | yes | Signing out closes every directory connection bound as that person. |
| `logout.maxRows` | `LOGOUT_MAX_ROWS` | `500` | yes | How many sessions and credentials `/logout` lists for one person (a global logout still ends all of them). |

### The console and portal as relying parties

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oidcRp.maxFlows` | `STS_OIDC_RP_MAX_FLOWS` | `200` | yes | How many unfinished sign-in flows the console and portal may hold per realm. |
| `oidcRp.backChannelTimeoutS` | `STS_OIDC_RP_BACK_CHANNEL_TIMEOUT_S` | `10` | yes | How long the console and portal wait for this service's own token endpoint and JWKS. |
| `oidcRp.maxRedirectUris` | `STS_OIDC_RP_MAX_REDIRECT_URIS` | `20` | yes | The most callback addresses `sts-admin-console` and `sts-user-portal` may learn (development mode only). |
| `oidcRp.renewBeforeExpiryS` | `STS_OIDC_RP_RENEW_BEFORE_EXPIRY_S` | `60` | yes | How long before its tokens expire the console or portal renews them with the refresh grant. |

These tables are a copy of rows in `common/config.js`. The live source is
`/admin/oauth2` (and `/admin/token-lifetimes` for the lifetimes) and
`GET /admin-api/config`, which also give each row's full description. See
[Configuration](configuration.md) for how a value is resolved. Change a value on
the console page or with `POST /admin-api/config/set`. Runtime settings may also
be set per [trust realm](trust-realms.md).

## Design decisions

* **Permissive by default, strict by switch.** A client is exercised by both
  answers. One that has only met a permissive server has never run its own
  refusal paths, and one that has only met a strict server cannot reproduce the
  behaviour it is trying to detect. The strict answers are in
  [OAuth security](oauth-security.md).
* **Two discovery documents from one object.** RFC 8414 and OpenID Connect
  Discovery overlap in about twenty-five members. Two hand-kept copies would
  drift, and a client configured from one would then behave differently from a
  client configured from the other.
* **A metadata member is a promise.** A switched-off grant, endpoint or
  capability is removed from discovery, and a named authorization server's
  enforced members drive its endpoints. The document is the behaviour.
* **No URL a request supplies is fetched to verify something.** A `jwks_uri`
  and a `request_uri` are fetched only because the client REGISTERED them,
  under the outbound policy.
* **Consent is on by default, unlike every other policy here.** Every real
  authorization server shows a consent screen at first sign-in, and a client
  that has never met one has never run the code that handles it. The screen adds
  a test case rather than removing one.
* **A withdrawn consent ends the grant it covered** (#172). Withdrawing a
  consent revokes every token issued under it, and the refresh grant re-checks
  consent at every refresh: a refresh token granted before a withdrawal is
  refused even after consent is given again. With
  `oauth2.refreshRequiresConsent` on (the default), turning consent on also
  refuses a refresh of a grant nobody consented to. Delegated-permission
  enforcement still does not re-judge an earlier grant.
* **A token for an API is for that API alone.** RFC 9068 section 2.2.3 says
  every scope on a token must mean something to its audience, so the OpenID
  Connect scopes are left off a token addressed to an API. They stay granted.
* **RFC 9068 checks apply in every mode.** The profile is what the token *is*.
  If some resource servers could validate it only under a restart-only flag,
  that would be two formats under one name.
* **An address is part of an issuer.** Tokens, software statements and
  audiences are compared as whole URLs. The earlier path-only match accepted a
  token narrowed to somebody else's `/resource`.
* **A redeemed code is refused, and named, when it comes again.** A reloaded
  page, a double-submitted form and a retry after a bad `code_verifier` are
  indistinguishable from a stolen code, so in every mode the repeat is
  refused and what the code bought is revoked (RFC 6749 section 10.5). The
  refusal says when and by which client the code was redeemed, or which field
  differs, which tells the client what happened. Answering an identical
  repeat with the same tokens is `oauth2.codeReplayIdempotent`, off by
  default and ignored in RFC 9700, OAuth 2.1 and FAPI mode.
* **Refresh tokens are encrypted to their realm.** Nobody but this service
  needs to read one, and a token from one realm cannot be redeemed in another.
* **Claims requests are honoured and never echoed.** `value`/`values` could be
  satisfied by repeating what the client asked for. A UserInfo response that
  agreed with whatever it was asked would be useless for testing.
* **UserInfo refuses a token it did not issue.** Unlike the OpenID4VCI
  endpoints in development, it answers *who did you authenticate*, and a
  profile made up for an unverifiable token would teach a client the wrong
  lesson.
* **A front-channel fan-out turns a redirect into a page.** An iframe cannot
  load in a document that has already been redirected away, and a visible link
  per notification is the only way a person can see one that silently failed.
* **The token-exchange refresh setting has three values, not two.** A boolean
  could not express `always`, which is where a client that leaks a credential
  it never asked for is caught.
* **An encrypted response is refused rather than downgraded.** A client that
  registered ID Token, UserInfo or introspection encryption never gets a
  plaintext answer.
* **Back-Channel Logout follows expiry; front-channel cannot.** A Logout Token
  needs no browser, so it goes out wherever a session ends. An iframe needs a
  sign-out page, so it cannot follow an expiry.
* **One delivery row per Logout Token, sent once for the cluster.** HTTP is
  at-least-once, so every retry carries the same token and `jti`, and the
  relying party deduplicates on it.

## In the running service

The console's **Protocols → OAuth2 / OIDC** group:

| Page | What it is for |
|---|---|
| `/admin/oauth2` | the `oauth2.*` settings: issuer, both compliance modes, redirect URIs, logout, the deliberate `breakIdTokenNonce` defect (development mode only) |
| `/admin/authorization-servers` | named authorization server profiles, their members and their drift |
| `/admin/token-lifetimes` | the three lifetimes and the clock skew, beside a count of what has expired |
| `/admin/claims` | the access token and ID Token custom claim sets |
| `/admin/userinfo-claims` | the UserInfo claim set, and what a claims request can reach |

Elsewhere: `/admin/applications` (clients, their secrets, keys and
registrations), `/admin/consent`, `/admin/delegation`, `/admin/tokens` (every
issued token by response, with **Revoke**), `/admin/used-assertions`,
`/admin/logout` (back-channel dead letters), and **Monitoring → OAuth 2.0 /
OIDC activity** (`/admin/oauth2/monitor`), which counts pushed requests and
step-up outcomes per client.

The management API mirrors these: `/admin-api/oauth2`,
`/admin-api/authorization-servers`, `/admin-api/token-lifetimes`,
`/admin-api/claims`, `/admin-api/userinfo-claims`, `/admin-api/consent`,
`/admin-api/oauth2/monitor`. `GET /admin-api/openapi.json` lists every
operation.

Live, self-describing endpoints: the two discovery documents,
`GET /oauth2/rfc9700` and `GET /oauth2/oauth21` (the compliance models), and
`GET /admin/sts-metadata` for every endpoint this service registers.


## Post-quantum support

**Yes: ML-DSA, SLH-DSA and composite ML-DSA, signed and verified.** The
OAuth 2.0 authorization server and OpenID provider sign and verify with
ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204) under the JOSE identifiers of
RFC 9964, with SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205), and with
the seven composite ML-DSA algorithms of draft-ietf-jose-pq-composite-sigs.

* **Keys and the JWKS.** Every realm holds a key for each of them and
  publishes it in `/oauth2/jwks` as an RFC 9964 `AKP` JWK (`kty`, `alg`,
  `pub`, `use`, `kid`). The private key is the 32-byte seed RFC 9964
  defines, and is never published. With `kid` set to `jwk-thumbprint-uri`
  ([PKI](pki.md)), a post-quantum key's `kid` is its RFC 9964 thumbprint
  (members `alg`, `kty`, `pub`).
* **Metadata.** Discovery lists them in `id_token_signing_alg_values_supported`,
  `userinfo_signing_alg_values_supported`,
  `request_object_signing_alg_values_supported`,
  `token_endpoint_auth_signing_alg_values_supported`,
  `introspection_signing_alg_values_supported`,
  `authorization_signing_alg_values_supported` (JARM) and
  `dpop_signing_alg_values_supported`.
* **What the realm signs.** ID Tokens, UserInfo responses, JWT introspection
  responses (RFC 9701), JARM responses and logout tokens use a client's
  registered `*_signed_response_alg`, ML-DSA included. Access tokens and
  everything else follow `keys.signingAlgorithms` (put an ML-DSA algorithm
  first) or `keys.pqcOnly`. With nothing configured, access tokens and ID
  Tokens are ES384 (`oauth2.idTokenSigningAlg` puts the ID Token back on
  RS256). OpenID Connect Discovery requires RS256 to be offered, and a
  relying party that is not an
  [Iya authentication library](authentication-libraries.md#signature-and-encryption-algorithms)
  may not verify ML-DSA yet. Those libraries do.
* **A choice for everything else the realm signs** (#2694). Each is a
  setting on **OAuth 2.0 / OIDC** at `/admin/oauth2`, drawn and set like
  `oauth2.accessTokenSigningAlg` (and through `/admin-api`'s settings
  operations), and its default is what was signed before:

  | What | Setting | Offers | Default |
  |---|---|---|---|
  | The signed JWT inside a refresh token | `oauth2.refreshTokenSigningAlg`, or a named authorization server's `refresh_token_signing_alg` | every asymmetric JWS algorithm | `access-token`: the access token's algorithm |
  | The JWE around it | `oauth2.refreshTokenEncryptionAlg`, `oauth2.refreshTokenEncryptionEnc`, or a named authorization server's `refresh_token_encryption_alg` and `refresh_token_encryption_enc` (#2712) | every key management algorithm the JWE engine has but PBES2, ML-KEM and HPKE included; every content encryption | `A256KW`, `A256GCM` (CNSA 1.0) |
  | The access-token status list, JWT and CWT | `oauth2.accessTokenStatusListSigningAlg` | classical, ML-DSA and the five COSE composites (the CWT form has no SLH-DSA or -03 composite identifier) | RS256 |
  | `signed_metadata` | `oauth2.signedMetadataAlgorithm` | classical, ML-DSA and the seven composites | ES384 |
  | A software statement this realm issues | `oauth2.softwareStatementSigningAlg` | every asymmetric JWS algorithm | RS256 |

  A refresh token is still a nested JWT: the signing row sets the inner
  JWS's `alg`, the encryption rows the outer JWE's `alg` and `enc`, and
  neither drives the other. The refresh grant verifies the `alg` a token
  names, so changing the choice strands no token already issued. With
  `keys.postQuantumSigning` off a post-quantum choice signs with the realm's
  default algorithm instead, and `STS-KEYS-0178` is logged once, as for
  access tokens; under FAPI 1.0 Advanced a refresh token is PS256 or ES256.
* **What the realm accepts.** `private_key_jwt` client assertions, RFC 7523
  grants, request objects (JAR and PAR) and DPoP proofs signed with any of
  them.
* **The switch.** `keys.postQuantumSigning` (on by default) publishes,
  signs with and verifies them; off, nothing post-quantum is published.

[Post-quantum JWT signatures](post-quantum-jwt-signatures.md) shows the two
settings in a video, with the tokens verified on idptools.com.

**Every algorithm, by name:** [JOSE](supported-algorithms.md#jose-jws), [HTTP Message Signatures](supported-algorithms.md#http-message-signatures) on [Supported algorithms](supported-algorithms.md). **What a running realm signs with and accepts:** `GET /crypto/metadata` (no sign-in), or **Cryptography → Algorithms, by surface** at `/admin/crypto-metadata`. **Every use case:** [Post-quantum cryptography support](post-quantum.md).

## Related

* [OAuth security](oauth-security.md) — RFC 9700 mode, OAuth 2.1 mode, DPoP,
  mutual TLS, sender constraints, step-up
* [JWT assertions](jwt-assertions.md) and [SAML assertions](saml-assertions.md)
  — RFC 7523 and RFC 7522
* [Accepted tokens](accepted-tokens.md) — which tokens each door takes
* [Authentication](authentication.md) and [Sessions](sessions.md)
* [Signing out](signing-out.md)
* [OpenID4VCI](oid4vci.md) — the pre-authorized code grant and
  `openid_credential`
* [Trust realms](trust-realms.md), [Configuration](configuration.md),
  [What is not checked](what-is-not-checked.md), [Error codes](error-codes.md)
