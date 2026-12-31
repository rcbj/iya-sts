---
title: Configuration
nav_order: 3
---

# Configuration

**There is exactly one place a setting is read**, `common/config.js`, and one
table inside it. That is not tidiness — it is what makes the next three sentences
possible.

From one row in that table, a setting appears in the admin console — on the page
for the protocol it configures — in `GET /admin-api/config`, in the management API's OpenAPI
document, and in the startup audit that logs what the appconfig file omitted and
what key it carried that the table does not know. None of those four has a list
of its own. A `process.env` read added anywhere else is invisible to all four,
which is the state this arrangement exists to end.

## How a value is resolved

Six levels, first match wins:

1. **A runtime override** — set on the console page for that setting's protocol, or through `POST /admin-api/config/set`
2. **The environment variable**
3. **A legacy environment variable** — there is none since #523, when `STS_ISSUER` was retired
4. **The appconfig file** named by `CONFIG_FILE`
5. **`env/defaults.js`** — the default appconfig file that 4 is unioned on top of
6. **The setting's own default**, built into the image — the floor beneath every file

Environment beating the file is deliberate: it is what keeps existing containers
and test harnesses working when the shipped `env/*.js` files carry every key.

**Levels 4 and 5 are one layer, unioned.** `env/defaults.js` carries a default
for every setting; the file `CONFIG_FILE` names is merged over it key by key and
**the operator's value wins wherever both carry a key**. So a config file may
carry as few keys as its author likes and still be complete — a file carrying
only `logLevel` resolves everything else through the defaults, which is what lets
the parent project's in-process Kerberos jobs point `CONFIG_FILE` at their own
test config and still load these modules.

**Level 6 is what makes an upgrade safe with an older `env/`** (since
2026-11-16). `env/defaults.js` lives in the directory an operator customises,
and a directory mounted over the image's `/usr/src/sts/env` — or a copy of
`defaults.js` kept beside a deployment — carries the file from the release it
was copied from. When a newer image adds a setting, that older file has no row
for it; the setting then takes the image's own default (the `dflt` the console,
`GET /admin-api/config` and [Every setting](#every-setting) already show as
*Default*), its source is reported as `default`, and the start logs a
**warning**, `STS-CORE-0177`, naming each such setting and the defaults file
that lacked it. A defaults file holding a value that is not this image's
default is used as written — it is what the service ran on before the upgrade
— and logged as `STS-CORE-0178`, because a stale copy also pins every default a
later release changed. A missing `env/defaults.js` is the first case for every
setting. See [Upgrading with a mounted `env/`](#upgrading-with-a-mounted-env).

**What still stops the start**:

* **A value you set that the console would refuse** — an enum value it does
  not list, an integer out of bounds, a boolean spelt some other way — in the
  environment, the `CONFIG_FILE` file or `env/defaults.js` (`STS-CORE-0108`),
  naming each value and where it was found. A floor beneath the files does not
  make a wrong value right.
* **A setting with no default and no value anywhere** (`STS-CORE-0002`) — a
  value that must be supplied, such as a required secret. The refusal names
  each one and every place its value could go:

```
config: FATAL — 1 setting(s) have no default and no value in the appconfig layer or the environment:

  example.secret  STS_EXAMPLE_SECRET

Each must be set in ./env/local.js, in ./env/defaults.js (the default appconfig
file every other one is unioned on top of), or as the environment variable
beside it.
```

* **An `env/defaults.js` that is there and will not load** (`STS-CORE-0179`) —
  whatever it was meant to say is unknown. Remove it to run on the image's own
  defaults, or replace it with the image's.

Until 2026-11-16 there was no sixth level, and any setting missing from both
files stopped the start (`STS-CORE-0002`). That caught a maintainer adding a
setting without regenerating `env/defaults.js` — which
`tests/config_defaults_layer.js` now catches before an image is built — and it
also stopped an upgraded image whose `env/` had been mounted from an older
release, which is why it went.

`env/defaults.js` is GENERATED from the table — `node env/generate_defaults.js`
writes it from the `dflt` column, where each default is written down next to the
paragraph explaining why it is the default — and is not the file to edit. Two
copies of a default is one copy that will be wrong, and wrong in the quietest
possible way: the service running on one value while the console, the OpenAPI
document and the settings list all report the other. To configure a deployment,
edit the file `CONFIG_FILE` names or set the environment variable.

**`CONFIG_FILE` is the one environment variable with no appconfig key**, and it
cannot have one: it is what chooses the file. It names a JavaScript module,
resolved against the package root and then against the working directory, so
`./env/local.js` works from wherever the process was started. It defaults to
nothing: unset, every value comes from `env/defaults.js` or from the
environment. A file that cannot be loaded is fatal and says so, because
continuing would mean starting a service configured as nobody asked for.

**Every setting has an environment variable**, and four settings are absent
from both files, marked *(derived)* in
[Every setting](#every-setting), because their default is DERIVED from a
neighbour rather than written in a file: `global.https` from `oauth2.rfc9700`,
`oid4vp.walletUrl` from `oid4vci.walletUrl`, `krb5.serviceDomains` from
`krb5.realm`, and `adminApi.audience` — the base URL of the management API —
from `global.publicBaseUrl`, or from the main port's scheme, host and port where
that is empty. A literal in a file would freeze the derivation at whatever it
evaluated to the day the file was written. Each still has its own key and its
own variable, and setting either replaces the derivation.

A DERIVED DEFAULT IS NOT THE SAME AS AN ABSENT VALUE, and `global.https` is the
one where the difference is visible: the appconfig files in `env/` all set it
explicitly, so the derivation is what a service reading some OTHER file falls
back to and not what any stack here runs on. See its own section below.

[Every setting](#every-setting), below, lists every appconfig key, its
environment variable, its default and whether it can be changed without a
restart.

**There is one issuer per realm, and it is not a setting (#523).** The
`<saml:Issuer>` of every SAML 2.0 and SAML 1.1 assertion (SAML SSO,
WS-Federation and WS-Trust alike), the `entityID` of the identity provider
metadata (`/saml2/metadata`, `/saml11/metadata` and the WS-Federation
document), the name `GET /sts` publishes and the `iss` of every JWT are one
string: the realm's OAuth 2.0 issuer, what
`/.well-known/oauth-authorization-server` publishes. It follows the public
base URL, so **pin `global.publicBaseUrl` in a deployment**: an unpinned
service names itself by whatever host a request arrived on, and a relying
party configured from one name refuses tokens issued under another.

**An assertion another party signed is accepted only when it names this
service.** That is the audience of an RFC 7523 or RFC 7522 grant (and the RFC
7522 `Recipient`), of an RFC 8693 assertion or actor token, of a client
assertion at the token endpoint, PAR, introspection, revocation, device
authorization and backchannel authentication, of a Client Attestation PoP, and
of an OpenID Federation registration request or proof; the `Audience`,
`Recipient` and `Destination` of a partner's SAML or WS-Federation response at
`/federation/acs/{id}`, for a relationship with no `fedLocalEntityId`; the
`Destination` of a partner's signed sign-out message, and the address an
answer to an OAuth 2.0, OpenID Connect, OpenID 2.0 (Steam), Discourse or AT
Protocol relationship returns to, whatever the relationship holds; and the
names WS-Trust answers to as an audience. A pinned base
(`global.publicBaseUrl`, a listener's `publicBaseUrl`, `global.mtlsBaseUrl`)
and a pinned `oauth2.issuer` name this service. With none pinned, product mode
counts the address a request arrived at only when its host is one
`tls.hostnames` or `tls.ips` names, or a pinned base's host, on one of this
service's ports, and an address with no port only where the service, or the
trusted proxy that named the host, listens on the scheme's default port (a
port a trusted proxy names counts only where `X-Forwarded-Host` holds one
value; with several, only this service's own ports and, where the first value
names none, the default port); development mode counts it whatever the host. A
wildcard in `tls.hostnames` makes every host one label below it an own name:
`*.example.org` names `a.example.org` and every other sibling, so list only
the names this service is reached by where its siblings are other servers.
Where no base is pinned, a `Host` or a trusted proxy's `X-Forwarded-Host` that
is not a bare host and port is refused at those doors: `invalid_request`
(`STS-OAUTH-1132`), and a 401 or 403 page at `/federation/acs/{id}` and
`/federation/slo/{id}` (`STS-FED-0276`), as is a federated message in product
that arrived under a name that is not this service's.

Behind a CDN that public name stays the issuer. Where a client presents a
certificate is [`global.mtlsBaseUrl`](#every-setting). See
[Presenting a client certificate](cdn.md#presenting-a-client-certificate).

`STS_ISSUER`, `saml.issuer`, `saml2.entityId`, `saml2.perApplicationEntityId`,
`saml11.providerId`, `saml11.perApplicationProviderId`, `wstrust.issuer` and
`wsfed.entityId` were retired with it. A start that still names one of them,
in the appconfig file or the environment, is refused and says so
(`STS-CORE-0105`).

### Upgrading with a mounted `env/`

A deployment customises the service by mounting a directory over the image's
`/usr/src/sts/env` (the compose file mounts the checkout's `./env` there), or by
keeping its own copy of `env/defaults.js`. **That directory is not upgraded
with the image**: after `docker pull` it still holds the files of the release it
was copied from. What happens on the first start of the newer image:

* **A setting the newer release added** has no row in the older
  `defaults.js`. It takes the image's own default, and the start logs one
  warning naming every such setting and the file:

  ```
  [STS-CORE-0177] config: 1 setting(s) have no row in the defaults file /usr/src/sts/env/defaults.js and no value in any layer above it, so each takes this image's own default: <each setting>. ...
  ```

  The service runs. `/admin/config` shows the setting with source *default*.
* **A setting whose default the newer release changed** keeps the OLD value,
  because the older `defaults.js` still says it, and the start logs
  `STS-CORE-0178` naming each one. That is the value the service ran on before
  the upgrade, so nothing changes under you — but it is no longer what the
  release ships.
* **No `defaults.js` in the mounted directory at all** is the first case for
  every setting: every value the selected file does not carry is the image's
  default, and `STS-CORE-0177` says the file is not there.
* **A value you set that the newer release refuses** — a value an enum no
  longer lists (`STS-CORE-0108`), a setting the release replaced with others
  (`STS-CORE-0105`) — still stops
  the start, naming the line. That is the one kind of change an upgrade may ask
  you to make, and the release notes say which.

**The cure for both warnings is the same: stop carrying `defaults.js`.** Keep
only the file `CONFIG_FILE` names (`local.js`, or your own) in the mounted
directory, holding only the settings you mean, and let the image supply the
rest. If you mount the whole checkout's `env/`, update the checkout to the
release you run. `env/defaults.js` is generated from the image's own table and
is never the place to configure a deployment.

#### From 1.1.x: an empty `security.outboundAllowedHosts` now refuses every public host

**This one is not an old value kept but a meaning changed, and no warning
names it.** Release 1.1.x's `env/defaults.js` carries

```js
  security: {
    outboundAllowedHosts: "",   // Hosts this service may dial
```

and in 1.1.x an empty list meant *any public host*. In 1.2.0 an empty
`security.outboundAllowedHosts` (`STS_SECURITY_OUTBOUND_ALLOWED_HOSTS`) means
the opposite: **every public IP address and every domain name is refused, in
development and in product alike.** A 1.1.x `env/` mounted over a 1.2.0 image
therefore stops the outbound requests this list governs from reaching any
public host: a client's `jwks_uri` or `sector_identifier_uri`, a registered
`request_uri`, a partner's published metadata and keys, an OpenID Federation
entity, a credential status list, a Back-Channel Logout Token, a Shared
Signals push, a GNAP push finish URI, and a CRL, OCSP responder or LDAP
directory a certificate names. In product an empty list refuses a
private, loopback, link-local or reserved address too, since 1.2.0 names
those in the same list (`private,loopback` is the product default).
What an empty list still dials: the host of each of
`devices.androidStatusUrl`, `risk.mdsUrl` and `risk.breachApiUrl`, for that
download only (admitted by that setting), a cloud provider's own service
domains for that provider's SDK, and, in development, an internal address.
See
[Limit the hosts this service dials](communications.md#limit-the-hosts-this-service-dials).

**The start says nothing about it.** The setting's 1.2.0 default is derived
from the mode (`*` in development, `private,loopback` in product), and a derived setting is
not compared by the `STS-CORE-0178` check above, so a mounted `""` is used
without a startup warning. `/admin/config` and `GET /admin-api/config` show the value
with source `defaults` (from the mounted `env/defaults.js`) or `appconfig`
(from the file `CONFIG_FILE` names).

**When it applies: where the upgrade marker is not set.** The 1.1→1.2
upgrade scripts (`postgres/upgrade-1.1.0.sql`, `mariadb/upgrade-1.1.0.sql`)
store one setting, `security.outboundEmptyMeansAny` = `true`
(`STS_SECURITY_OUTBOUND_EMPTY_MEANS_ANY`), which says this install came from
1.1.x. With it on, the **effective list** — the value after every level
above, a trust realm's own included — is read as 1.1.x read it: a list that
names no host name, domain or public IP address (an empty one, or the product
default `private,loopback`) is read as `*`, any host name and every internal
address, and a list that names hosts but no internal address admits every
internal address, as 1.1.x dialled an address an administrator configured
without asking. The service logs once per realm:

```
[STS-FED-0254] outbound: realm "default": security.outboundEmptyMeansAny is on (this install was upgraded from 1.1.x) and security.outboundAllowedHosts names no host, so it is read as *, any host name and every internal address, as release 1.1.x read it. To tighten it, ...
```

A list that names both hosts and internal addresses, from any level, is used
exactly as written, so a narrow list set in the environment or an appconfig
file stays narrow on an upgraded store. The scripts write no list. So the
mounted `""` refuses every public host only where the marker is not set:

* the in-memory store (the default), and an ldif store, which has no upgrade
  script;
* a database store whose marker was turned off or reset;
* a new install, which never stores the marker.

An empty `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS` in the environment is read the
same way as the file.

**What a refused dial looks like.** Nothing is refused at the start. Each dial
is refused when it is made, before the name is resolved, for one of these
reasons:

```
"idp.partner.example" is not in security.outboundAllowedHosts.
"203.0.113.10" is a public IP address and is not in security.outboundAllowedHosts. A * entry does not name a public IP address; write the address itself, or a CIDR holding it.
"10.1.2.3" is a loopback, private, link-local or reserved address that security.outboundAllowedHosts does not admit. Add its group (private, loopback, link-local, reserved), a CIDR holding it or the address itself to dial it.
```

The reason is recorded under the code of the feature that made the request:

| Code | Where |
|---|---|
| `STS-PKI-0326` | A CRL, OCSP or LDAP revocation address a certificate names. Logged as a warning once per host while it stays refused: `[STS-PKI-0326] revocation: "<host>" is not dialled: <reason> Said once while it stays refused.` |
| `STS-PKI-0188` | That certificate refused under `pki.revocationCheck=hard-fail`, because no revocation address it names may be dialled. |
| `STS-OAUTH-1004` | A registered `request_uri`. The client is answered `invalid_request_uri` (HTTP 400). |
| `STS-SSF-0158` | A Shared Signals push delivery. The delivery fails. |
| `STS-GNAP-0606` | A GNAP push interaction finish URI, refused at the grant request (`invalid_interaction`). |

Every other request the list governs carries the same reason in the failure
its own feature records. [Error codes](error-codes.md) lists every code.

**How to fix it.** Say what the service may dial, in a layer that is not the
1.1.x `defaults.js`:

* To keep 1.1.x's behaviour, set the list to `*`, which allows any host name:
  `outboundAllowedHosts: "*"` under `security` in the file `CONFIG_FILE`
  names, or `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS='*'`. On a store the upgrade
  script did not run on, turning `security.outboundEmptyMeansAny` on does the
  same for an empty list only.
* Or, better, list the hosts this service dials: exact names, a leading dot
  for a whole domain, and any public IP address written out, because `*` does
  not name an address — for example
  `idp.partner.example,.trusted-partners.example,203.0.113.10`.
* And stop carrying the 1.1.x `env/defaults.js`, as above. Without it a
  development deployment gets `*` from the image. Product still starts empty,
  so a product deployment sets the list either way.

* To tighten an upgraded install, name the hosts, or turn
  `security.outboundEmptyMeansAny` off so that an empty list refuses every
  public host.

`POST /admin-api/config/set` and the console (*Web security*, *Hosts this
service may dial*, *Read an empty host list as any host*) set the same values
as a runtime override. It lasts across a
restart only where a persistent store keeps it, so on the in-memory store use
the file or the environment.

### An environment variable is a string, and the table knows what to do with it

A `bool` takes `1/true/yes/on` and `0/false/no/off` in either case. A `csv` is a
comma-separated list, trimmed, and may be written as a real array in an appconfig
file; a list drawn from a closed set (`csvValues`) holds only its members. An
`enum` holds one of its `enumValues`, spelt exactly. An `int` may narrow itself
with a minimum, a maximum and a multiple-of — the four token lifetimes do.

**These are one check, wherever the value is written.** The console's form, the
management API, a realm's override, the appconfig file and the environment are
all held to it. A value typed into `/admin/config` that would be refused is
refused the same way at startup: the service does not start (`STS-CORE-0108`),
and it names every offending value, the file or variable it came from, and what
the setting accepts. For example, `LDAP_AUTOCREATE_USERS=treu`,
`STS_PKI_KEY_ALGORITHM=RSA-2048` (the ids are lower case) or
`webauthn: { algorithms: 'ES256,NOSUCHALG' }` all stop the start. Every layer
that holds a value is checked, including one an environment variable currently
shadows, because it becomes live when the variable is unset.

## Runtime versus restart-only

Every row declares whether it can change while the service is running. **A
restart-only setting is REFUSED rather than accepted**, with the reason, because
an accepted change that does nothing reads as having worked.

Three kinds are restart-only and it is worth knowing which:

- **A bound socket.** Every port above, and the main port's *scheme* — see
  `global.https` below.
- **Material derived at startup.** The TLS certificate is issued for
  `tls.hostnames` / `tls.ips` at boot; the Kerberos principal database and every
  long-term key in it come from the realm, the SIDs and the passwords at require
  time.
- **The directory tree**, which `global.domain` is the root of (the default
  realm's; every other realm's is its own domain, fixed when it is created).

Everything else is live. That is why so much of the code reads a setting through
a function call rather than a module-level `const` — a `const` captured at
require time is the one thing a runtime override cannot change, and it fails in
the direction that looks like the console is broken.

## The settings worth knowing about first

### `oauth2.rfc9700` — the compliance mode

Off by default. On, it turns the OAuth 2.0 / OIDC authorization flow into an
RFC 9700-conforming one: registered redirect URIs, PKCE, no implicit grant, no
password grant, refresh token rotation with replay detection, sender-constrained
tokens, one-shot authorization codes.

**Sender-constrained does not mean required.** Section 2.2.1 makes it a SHOULD,
and the mode honours a DPoP or RFC 8705 binding wherever a client offers one
rather than refusing a client that offers none. The six settings under *Sender
constraints* below are how an operator asks for more than that.

**Off changes nothing.** Every existing caller of this service uses an unregistered
`redirect_uri`, no PKCE, or the implicit grant, and both answers exercise a
client — so the flag has to be able to be off and the mode has to be complete.

It is **restart-only**, and only because of a socket: `global.https` derives its
default from it, so turning it on binds the main port as HTTPS. A flag that was
runtime for its checks and restart-only for its socket would report the mode as
on while every authorization response still went out over plain HTTP.

What it does and does not enforce is published at `GET /oauth2/rfc9700`, row by
row, with `enforced` as `yes`, `detected`, `always`, `deployment`, `waived`
(below) or `no` — two
requirements are `no` because they are the *client's* and nothing this server
observes can tell a client that checks from one that does not.

### `oauth2.allowImplicitTokenResponses` — the one requirement of the mode an administrator may waive

Off by default. Product mode implies the mode above in every realm, and its
section 2.1.2 refuses the response types that issue an access token from the
authorization endpoint — which the OpenID Connect Implicit, Hybrid and Dynamic
OP profiles need. Section 2.1.2 is a SHOULD NOT, so an administrator may waive
it, **per realm and for that requirement alone**: `token`, `id_token token`,
`code token` and `code id_token token` are then accepted and advertised, with
the `implicit` grant, while PKCE, exact redirect matching, the nonce and the
rest of the mode and of product mode stay in force. `GET /oauth2/rfc9700`
reports the row `waived`, and `/admin/mode` shows it under the BCP row.
**OAuth 2.1 mode and the FAPI profiles ignore it** — the first removes the
implicit grant outright, and a FAPI profile is stricter than the mode it is
layered on. **The waiver is per application (#1296)**: it makes the four
possible, and an application uses one only when its
`oauthAllowedTokenResponseTypes` lists it — set by an administrator or the
application's owner, or by a client registering itself within
`oauth2.dynamicRegistrationTokenResponseTypes` (empty by default). See [the implicit grant](oauth-security.md#the-implicit-grant-section-212).

### `oauth2.oauth21` — OAuth 2.1, and it turns the mode above on

Off by default. On, it enforces the OAuth 2.1 Authorization Framework
(draft-ietf-oauth-v2-1-16, still a draft) — which means RFC 9700 mode plus what
2.1 adds: PKCE for confidential clients too, a client that registered its own
redirect URI (**`oauth2.redirectUris` is not read**), a presented credential
that must verify, a JWT client assertion addressed to the issuer alone, no SAML
client authentication, no repeated parameters and a ten-minute code.

**It is not RFC 9700 mode renamed.** That mode requires `redirect_uri` at the
token endpoint, which OAuth 2.1 removed, and requires it at the authorization
endpoint even when the client registered one; a client written for 2.1 is
refused there and answered here.

Restart-only and settable on a trust realm, for exactly the reason above.
`GET /oauth2/oauth21` lists every requirement it adds, which it inherits, and
the grants it deliberately exempts.

### `oauth2.fapi` — a FAPI security profile, and it turns RFC 9700 mode on

`off` by default. `1-baseline` enforces FAPI 1.0 Part 1: Baseline (final):
RFC 9700 mode, plus confidential clients authenticating by mutual TLS,
`private_key_jwt` or `client_secret_jwt`, key sizes, PKCE with S256 for every
client, an https `redirect_uri` always sent, `nonce` with `openid` and `state`
without it, the person's own consent, one client per request, and access
tokens of at most ten minutes unless sender-constrained.

Restart-only and settable on a trust realm, for the reason above. A **named
authorization server** may also carry its own value, or `off` to opt out of
its realm's (the `fapi` member on `/admin/authorization-servers`).
`GET /oauth2/fapi` lists every requirement. See
[OAuth security](oauth-security.md#fapi-10-baseline).

`1-advanced` is FAPI 1.0 Part 2: Advanced (final) on top of all of that: a
signed request object, `code id_token` or `code` with JARM, sender-constrained
access tokens only (`oauth2.fapiRequireMtls` makes that mutual TLS only),
`private_key_jwt` or mutual TLS client authentication, and PS256 or ES256 for
every signature. See [OAuth security](oauth-security.md#fapi-10-advanced).

`2-security` is the FAPI 2.0 Security Profile (final), a profile of its own:
confidential clients only, PAR required, `code` only, PKCE S256,
sender-constrained tokens by mutual TLS or DPoP, codes of 60 seconds, no
refresh-token rotation, and PS256, ES256 or EdDSA. See
[OAuth security](oauth-security.md#fapi-20-security-profile).

`2-message-signing` is FAPI 2.0 Message Signing on top of that: a signed
request object at PAR, JARM required, and signed introspection responses.
See [OAuth security](oauth-security.md#fapi-20-message-signing).

### Sender constraints — six settings that ask for more than either mode

**Neither OAuth 2.1 nor RFC 9700 requires DPoP**, and that is worth saying once
before the six rows below. OAuth 2.1 section 4.3.1 gives a public client's
refresh token a *choice* of two treatments — sender-constrained, or rotated with
replay detection — and this service already takes the second. RFC 9700 section
2.2.1 makes a sender-constrained access token a SHOULD, and nothing anywhere
makes it a MUST.

So none of these six is implied by either mode and every one of them defaults
to off. They exist because a client under test should be able to meet a strict
authorization server here before it meets one in production. All six are
runtime settings and therefore per trust realm: one realm may demand a proof
while the next does not.

Five of the six **refuse**. Everywhere else this service prefers to answer with
something weaker rather than not answer at all; these do the opposite, and that
is the point of them. The sixth, `oauth2.refreshTokenRotation`, changes what is
issued rather than what is accepted.

### `oauth2.refreshTokenRotation`

Off. On, every refresh issues a NEW refresh token, the one that was spent is
refused, and a replay is treated as a compromise: the whole family descended
from the original grant is revoked rather than only the token replayed (OAuth
2.1 section 4.3.1, RFC 9700 section 4.14.2).

**RFC 9700 mode and OAuth 2.1 mode already do this for every client**, so this
setting is how to have it with both modes off. Turning it off while a mode is on
changes nothing — the mode is the stricter answer and wins.

**What it does not bring with it** is the rest of RFC 9700 section 2.2.2. The
idle timeout (`oauth2.refreshIdleSeconds`), the client binding and the scope
subset check stay behind `oauth2.rfc9700`, because none of them is what asking
for rotation asked for. What does come with it is replay detection, because
rotation without it is bookkeeping nobody reads.

A refresh token minted before it was turned on carries no family and is rotated
from its next use, so there is nothing to migrate.

### `oauth2.refreshTokenRequireDpop`

Off. On, a token request that would mint a refresh token and carries no DPoP
proof is **refused**, and the refresh grant is refused unless the presented
refresh token is bound (`cnf.jkt`) to the key that proves this request (RFC 9449
section 5).

**What it changes for a confidential client.** With the setting off, RFC 9449
section 5 is followed as written: a refresh token issued to a public client is
bound to its DPoP key, and one issued to a client that *authenticated* on the
token request is not — "they are already sender-constrained with a different
existing mechanism", the client's authentication — so that client may prove a
new key at each refresh, and the access token it gets is bound to the new one.
On, every refresh token is bound, a confidential client's too. (Until
2026-09-24 a confidential client's was bound either way, and the OpenID
conformance suite's FAPI 2.0 refresh module failed on it — #176.)

**The whole token request is refused**, access token included. Minting the
access token and dropping the refresh token silently would leave a client that
believes it has a durable grant and discovers otherwise an hour later, which is
a worse failure than the error it gets instead.

**An unbound refresh token is refused rather than bound on first use.** Binding
it would be the friendlier answer and the wrong one: the token was handed out
with no constraint, anybody holding it could bind it to a key of their own, and
the operator who turned this on would have been told the tokens were constrained
at the moment a stolen one constrained itself. The message says to sign in again
for a bound one.

**Nothing is exempt from this setting, and nothing needs to be.** `/admin` and
`/portal` are OpenID Connect clients of this service, and they carry a DPoP key of their own and prove it on every back-channel token call — so
turning this on does not lock an operator out of either. The two clients named
under the next setting are exempt from **that setting only**.

### `oauth2.refreshTokenRequireMtls`

Off. The same refusal for RFC 8705: no refresh token is issued over a connection
carrying no verified client certificate, and the refresh grant requires the
presented token's `cnf["x5t#S256"]` to match the certificate on *this*
connection.

**RFC 8705 section 7.1 still passes** a client that authenticated with
`tls_client_auth` or `self_signed_tls_client_auth` on the same request and owns
the token, whether or not the token carries a thumbprint. That client's refresh
token is bound to the CLIENT rather than to the certificate, which is exactly
what the section is for: it may rotate its certificate without stranding the
grant.

**It needs `global.https`.** A listener that cannot ask for a client certificate
cannot be satisfied by one, so where the main port is plain HTTP every affected
request is refused with `STS-OAUTH-0527` rather than let through.

**Two clients are exempt, and from this setting only.** The seeded
`sts-admin-console` and `sts-user-portal` clients — this service's own relying
parties — redeem their codes and refresh tokens over a loopback call from this
process to itself, where there is no certificate to present and nobody on the
other end who is not already this process. `sts-debugger-ui` is deliberately not
exempt from anything: the embedded debugger is an ordinary client of this
authorization server and is configured to meet whatever the realm it points at
requires.

### `oauth2.accessTokenRequireDpop`

Off. On, a request presenting an access token as anything other than a proved,
DPoP-bound token is refused: the token must carry `cnf.jkt` and the request must
carry a proof for that key.

**It is a refusal at the RESOURCE and nowhere else.** The token endpoint goes on
minting Bearer tokens, which these surfaces then refuse — that is what lets a
client be driven against the refusal rather than merely told about it, and it is
why a 401 here is not a bug in the issuer.

What it covers is every surface that accepts a PRESENTED access token: UserInfo,
the RFC 9470 step-up resource, the three OpenID4VCI endpoints, `/scim/v2`, the
Shared Signals endpoints, `/admin-api` and the embedded debugger's listener.
What it does not cover is what is not an OAuth access token presented as a
credential: GNAP's own tokens, an RFC 7592 registration access token, and the
endpoints that take a token as a **parameter** (introspection, revocation, token
exchange).

**A token this service did not issue is held to it too.** The confirmation a
token carries can be read without trusting the token, and one carrying none
cannot satisfy a requirement that it be constrained — so unlike the binding
checks that run in every mode, this one does not step aside for a token that
cannot be verified.

**`/admin/api-explorer` stops working while it is on**, because its script sends
a plain `Bearer` header. Use `curl` with a DPoP proof, or turn the setting off
for that realm.

### `oauth2.accessTokenRequireMtls`

Off. The RFC 8705 half of the setting above, at the same surfaces: a presented
access token must carry `cnf["x5t#S256"]`, and the connection must present that
certificate.

**It needs `global.https`**, for the reason `oauth2.refreshTokenRequireMtls`
does, and it is refused with the same `STS-OAUTH-0527` where a certificate
cannot be asked for.

**The debugger's listener asks for a client certificate** so that a bound token can be presented there at all — `requestCert` with
`rejectUnauthorized: false`, the posture the main port already takes, so the
handshake succeeds either way and what a certificate is worth is decided per
request. A listener that never asked would have made this setting an exemption
dressed up as a refusal.


### `oauth2.accessTokenRequireSenderConstraint`

On in product and off in development (ASVS 5.0.0 10.3.5 and 10.4.14). On,
the token endpoint issues an access token only to a request that binds it:
a DPoP proof (RFC 9449) or the connection's client certificate (RFC 8705),
either one, for every grant. A request with neither is refused
`invalid_dpop_proof` (`STS-OAUTH-1013`). A resource then refuses a presented
token bound to neither (`STS-OAUTH-1056`, `invalid_token`). The
authorization endpoint refuses a `response_type` that would mint a token in
the browser (implicit and hybrid `token`, `STS-OAUTH-1014`), because that
token could never be bound.

The two settings above still require one named binding and stay off. Either
binding is enough for this one. A certificate on the connection does not
count unless the token itself carries that binding.

The console, the user portal and the report application already send DPoP,
so they keep working. The seeded `sts-api-client` is issued a bearer token,
so a default product install refuses it at `/admin-api` as well as at the
token endpoint (the public-key setting below). The console remains the way
in. `/admin/api-explorer` and a library that sends a plain bearer stop
working while this is on. Set
`STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT=false` to mint and
accept bearer tokens. An operator can turn the setting off, and the four
public clients this service seeds stay public, so a later assessment can
still find the control incomplete.

### `oauth2.requirePushedAuthorizationRequests`

On in product and off in development (ASVS 5.0.0 10.4.13). The
authorization endpoint refuses, with `invalid_request` and a 400 on this
server, any request that does not carry a `request_uri` this service issued
at `/oauth2/par`. Discovery publishes
`require_pushed_authorization_requests`. The endpoint itself stays on
(`oauth2.pushedAuthorizationRequests`). The console, the portal and the
report application push when discovery requires it.

`oauth2.authorizationDetailsRequirePar` is on in product as well (ASVS
5.0.0 10.4.15). A request that carries RFC 9396 `authorization_details`
and did not come through that push is refused (`STS-OAUTH-1015`), and a
signed request object passed by value is refused too, because it travels
in the browser. A request with no `authorization_details` is unaffected.
Set `STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS=false` to allow a
request in the browser's query, and
`STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR=false` to accept rich
authorization requests on the front channel.

### `oauth2.requirePublicKeyClientAuthentication`

On in product and off in development (ASVS 5.0.0 10.4.16). A client
authenticates with a replay-resistant public-key method:
`private_key_jwt`, `tls_client_auth`, `self_signed_tls_client_auth`,
`saml2_bearer` or an attestation method. A shared secret
(`client_secret_basic`, `client_secret_post`, `client_secret_jwt`) is
refused `invalid_client` (`STS-OAUTH-1057`), and so is a public client,
except `sts-admin-console`, `sts-user-portal`, `sts-report` and
`sts-remote-pep` while their method is `none`. Those four stay public: the
three browsers cannot hold a private key, and the remote PEP proves its
key on the grant assertion rather than as client authentication. They do
not meet 10.4.16. An omitted method is `client_secret_basic` and is
refused. Device authorization and revocation refuse a public client that
is not one of those four. Discovery omits the refused methods while this
is on. Set
`STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION=false` to allow
secrets and other public clients. The seeded `sts-api-client` uses a
shared secret, so it does not authenticate on a default product install
until that variable is set; the console remains the way in.

### `oauth2.delegatedPermissionsEnforced` — the OTHER mode, and not part of the first

Off by default, runtime, and settable on a trust realm. **It matters in
development only**: product mode refuses an ungranted permission whatever it
says (#110).

It refuses an authorization or token request that asks, **on a person's
behalf**, for a **delegated permission** the client has not been granted. On
`client_credentials` there is no person and the delegated grant is not asked
at all: the client's own use of a permission comes from a role it holds
(`rolePermission`), in every mode (#551). A resource application exposes an
API — a base URI and a list of permission names, joined into
`https://example.com/write` — and a client application is granted some of them;
the shape is Microsoft Entra ID's. `/admin/delegation` is where the RESOURCE
half is typed — the base URI and the permission names — and the GRANT is typed
on the client application's own page under *Directory › Applications*, where the
client half of the pair is the entry you are looking at rather than an option in
a list of every application in the service.

**It is deliberately NOT part of `oauth2.rfc9700`.** Every check in that mode
cites a section of a published Best Current Practice. A delegated permission
cites nothing, because no RFC says an authorization server must have one — it is
a product's design rather than a standard — so folding it in would make
`GET /oauth2/rfc9700` advertise a requirement no document contains.

**Off, in development, changes nothing about what is issued**, which is what makes the register
usable before anybody enforces anything: a permission scope still becomes the
token's audience and its scope claim, and the console still marks which requests
were not backed by a grant. On, the same request is `invalid_scope` at the
AUTHORIZATION endpoint — where the client can still be told — and at the token
endpoint for the grants that never reach it.

**It does not re-judge a grant already issued.** An authorization code redeemed
without a scope of its own carries what was authorized, and this service does not
go back and ask whether that is still allowed — so turning it on refuses the next
REQUEST rather than invalidating what is outstanding, which is what makes it safe
to turn on while something is running.

### `oauth2.consentRequired` — the one setting here that is ON by default

Runtime, settable on a trust realm, and **on unless you turn it off**, which no
other policy in this service is.

The first time a given username signs in to a given `client_id` for a given
scope, `/oauth2/consent` is drawn listing the scopes that are new. Nothing is
issued until they press **Allow**; **Deny** returns `access_denied` to the client
and records nothing at all.

**Why on, when everything else here is off.** Every other refusal is off by
default because this service exists to exercise clients and a refusal that
cannot be turned off removes a test case rather than adding one. Consent is not
a refusal — it is the screen every real authorization server draws on a first
sign-in, and a client that has never met one has never run the code that
survives it: the extra redirect, the second visit to the authorization endpoint,
the `access_denied` when somebody says no. Off by default would have meant the
interesting behaviour was the one nobody saw.

**OFF means what this service did before the screen existed** — nothing asked,
nothing recorded. It is *not* "everybody consented": no agreement is written
down, so turning it back on asks again.

#### Where the answer goes

`oauthConsent` on the person's own entry under `ou=users`, one value per
(person, application, scope):

```
oauthConsent: 20260901143000Z openid webapp1
oauthConsent: 20260901143000Z https://example.com/write webapp1
```

When it was agreed, the scope, and the application — **the `client_id` last,
because it is the only field with no rule about what it may contain**, so it
takes the remainder of the value. A delegated permission is recorded by its
WHOLE identifier and never by the bare permission name, because two resources
may each expose a `read`.

One value per triple and never one per request: a consent recorded against the
whole `scope` string would make `openid profile` and `profile openid` two
different agreements, and adding one scope would throw away the agreement to the
other four. A second visit asks about the *difference*, with what was already
agreed under a fold.

#### Consenting a scope for everybody

`oauthGlobalConsent` on the **client application's** entry, one value per scope,
typed at `/admin/consent` or through `POST /admin-api/consent/grant-global-consent`.
A scope named there is never asked about and **nothing is written about
anybody**.

Two things follow, and both are the difference between an *override* and a
*record*:

* **Removing one asks everybody again**, including the people who would have
  said yes. Removing a person's own answer asks one person.
* **It is keyed on the pair, not on the scope.** Consenting `read` consents it
  for *that* application; one registered five minutes later that spells the same
  word is still asked.

Both are ordinary attributes on ordinary directory entries, so an `ldapmodify`
is a configuration change here exactly as it is for a redirect URI, and they
persist wherever the directory does.

#### The two prompt values

`prompt=consent` asks again whatever is on the entry and takes nothing away.
`prompt=none` with something outstanding is **`consent_required`** — OpenID
Connect Core section 3.1.2.6's own code rather than the general
`interaction_required`, because a client that gets the general one cannot tell a
missing session from a missing consent.

#### Withdrawing a consent ends what was issued under it (#172)

Revoking a consent — one scope, one application, a person's whole list, or a
global consent — revokes every access and refresh token issued under it, on
every node, and writes the instant down: `oauthConsentWithdrawn` on the
person's entry, `oauthGlobalConsentWithdrawn` on the application's. A refresh
token carries when its grant was made, and the refresh grant refuses it when a
consent it stood on was withdrawn at or after that — whatever the mode, and even
after the person consents again. Withdrawing one scope revokes the whole refresh
token. A person withdraws their own at `/portal/consents`.

### `oauth2.refreshRequiresConsent` — a grant nobody agreed to is not renewed

Runtime, settable on a trust realm, **on by default**. While consent is required
(`oauth2.consentRequired`, or a FAPI 1.0 profile), a refresh token issued at the
authorization endpoint is renewed only if every scope it carries was covered,
when it was granted, by the person's own recorded consent or by the
application's global consent. Otherwise the refresh is `invalid_grant`
(`STS-OAUTH-0616`). That is a token obtained while consent was off, or while
the directory could not record the answer; turning consent on sends each such
client back through the authorization endpoint once. A withdrawn consent is
refused whatever this says, and refresh tokens from the grants that never ask
anybody (the password grant, token exchange and the like) are held to
withdrawals only.

> **Warning.** Turning this off renews grants that nobody agreed to. A client
> that obtained a refresh token while consent was off keeps renewing it for the
> token's whole lifetime — while the person is away, if it holds
> `offline_access` — although this service now requires their consent.

### `oauth2.tokenExchangeRefreshToken` — three servers, one switch

Runtime, settable on a trust realm, and the only OAuth setting here whose value
is a WORD rather than a number or a yes/no.

An RFC 8693 token exchange trades one token for another. Whether the response
also carries a `refresh_token` is left to the authorization server by section
2.2.1, which names the case it is for: a client that must keep reaching a
resource *"even when the original credential is no longer valid"* — the
user-not-present case, where there is no session by design. Real authorization
servers differ, so this one can be any of them:

| Value | What an exchange gets back |
|---|---|
| `when-requested` | **The default.** Section 2.1 read literally: the client asks with `requested_token_type=urn:ietf:params:oauth:token-type:refresh_token` and gets a refresh token only if it did. |
| `never` | No refresh token from an exchange, whatever the request said. An exchange that asked still SUCCEEDS — the ask is a request and not an instruction — and the log says which setting swallowed it. |
| `always` | Every exchange response carries one, asked for or not. |

**Why three words and not a switch.** `false` would have had to mean `never`,
which leaves `true` meaning either of the other two and no way to reach the
third — and `always` is the interesting one to point a client at, because a
credential arrives that it never asked for and must not leak.

**What comes back is an ordinary refresh token of this service**, in every case
and by construction: it is minted by the one function every grant here mints one
through. It redeems at the refresh grant, reports at `/oauth2/introspect`, is
revocable at `/oauth2/revoke`, lives for `oauth2.refreshTokenTtlS`, rotates
wherever rotation is required (RFC 9700 mode, OAuth 2.1 mode or
`oauth2.refreshTokenRotation`), and is bound to the DPoP key or client
certificate the exchange was made with. It also remembers the RFC 8707 resources the exchange named, so a
renewal cannot widen the audience the exchange narrowed.

`issued_token_type` says `access_token` throughout. It describes the token in
the `access_token` member, and that member holds an access token whichever way
this is set.

#### One client at a time

`oauthTokenExchangeRefreshToken` on the **client application's** entry, holding
one of the same three words, overrides this for that client alone — typed on
`/admin/applications`, on `/admin/applications/new`, or through
`POST /admin-api/applications/set`.

The CLIENT performing the exchange and not the audience, for two reasons that
point the same way: the refresh token is handed to the client, so it is that
party's credential to hold and redeem; and in the interesting case the subject
the exchange is *about* has no entry here at all, the whole point of an exchange
being a `subject_token` from somewhere else.

**It is the one attribute in this registry that is REFUSED on an application of
the wrong kind.** It applies to the OAuth 2.0 and OpenID Connect families, and
writing it onto an entry declared for neither is turned away by the console and
by `/admin-api`, naming the family to tick first. Every other per-application
setting is a default something reads if it ever gets the chance, so writing one
onto an application that never reaches that protocol costs nothing; this one
decides what the *token endpoint* does for a `client_id`, so on an entry no
token request could ever name it would sit there reading like a policy that was
in force. Clearing it is never refused, and `ldapmodify` reaches it like every
other attribute.

A value that is not one of the three words is not an error either: the log says
which entry carries what, and the service-wide setting decides.

### `global.https` — TLS on the main port

**ON in every appconfig file this repository ships.** That is
a statement about `env/local.js`, `env/test.js` and `env/docker-tests.js`, which
each carry `global.https: true`, and NOT about the setting's own default — that
still derives from `oauth2.rfc9700` and is still `false`, which is what a
service handed somebody else's appconfig file (the parent project's Kerberos
jobs, say) gets. Both compose files here set `STS_HTTPS` to the same answer, so
the container's healthcheck probes the scheme its service is actually bound in.

Why it was turned on: 8443, 9443 and LDAPS 636 were TLS and the main port —
the one every one of the seventeen protocol families actually answers on — was
not, so a caller who had already trusted this service's key for three sockets
still met an unencrypted fourth. One certificate, one trust decision, every
port. **The first two of those listeners have since been deleted**, which
makes the argument shorter rather than weaker: the port every protocol answers
on is also the port a client certificate is presented to, so it is the last
place that should be in the clear.

`STS_HTTPS=false` is the way back to a plain listener, and it is a supported
configuration rather than an escape hatch: a client that cannot be taught to
trust a certificate whose Root is rebuilt on every start (in development mode)
is exactly what this service exists to exercise.

When it is on there is **no plain HTTP listener in this process**, which costs
one thing that is stated on the page rather than left to be met as a handshake
failure: `GET /tls/server-certificate` exists to be reachable *before*
anything is trusted, so the first call to it has to be made with verification
off:

```bash
curl -k https://localhost:8081/tls/server-certificate > /tmp/sts.pem
export NODE_EXTRA_CA_CERTS=/tmp/sts.pem      # node trusts it from here on
```

It uses the same certificate as LDAPS 636 and the embedded debugger's
listener, issued under this service's Root CA, so a caller trusts this service
once rather than three times. The answer is the leaf, the chain and the Root
(the Root last), so the file `NODE_EXTRA_CA_CERTS` names holds the anchor;
without it a node client fails certificate verification, or, through
`fetch()`, with a bare `TypeError: fetch failed` that names nothing. In
development mode the Root is rebuilt at every start, so the file is fetched
again after a restart ([TLS](tls.md#the-server-certificate)).

### `ldap.autocreateUsers`

On. An identity that authenticates through a protocol with no switch of its
own gets an entry under `ou=users`, seeded from a single funnel rather than
one call site per family. Federation is the exception: a service-provider
relationship creates a person only when its own `fedAutocreateUsers` is on,
and that switch wins over this one in both directions. Turning this setting
off does not stop a relationship that stores TRUE, and leaving it on does not
make a relationship that stores FALSE create anybody.
[Federation](federation.md#provisioning-dynamic-or-pre-provisioned).

### `groups.claim` — and the reason it is safe to have on

On by default. It puts a claim naming somebody's group membership into every
access token, ID Token and both SAML assertions.

That is only defensible as a default because **the claim is omitted entirely for
somebody in no group** — absent, not an empty array. On a fresh start the only
people in a group are the three the directory seeds, so a caller who never
touched `ou=groups` gets exactly the tokens it got before the feature existed.

Nothing reads the claim back. No endpoint checks it and nothing decides anything
on it: carrying a group is not granting one. Three groups are the exception and
are not an exception to *that* sentence — `admin.readGroup`, `admin.writeGroup`
and `admin.securityGroup` below are read from the directory by `/admin`, never
from this claim, so a token carrying `admin-write` still does nothing a token
without it cannot.

### `global.mode` — and the four gate settings it replaced

**`scim.authRequired`, `spiffe.authRequired`, `admin.authRequired` and
`ssf.authRequired` are gone**. They were one question
with four answers, and a deployment that required a credential at SCIM and not
at the console was not partly secured — it was unsecured with a longer
configuration file.

All four gates are now **unconditional**, in both modes: `/scim/v2` takes a
credential, the SPIRE Server API takes an X509-SVID over mutual TLS, `/admin`
takes a session and a role, and the Shared Signals endpoints take a credential.

What `global.mode` decides is whether what they ask for is **checked**.
`development` is the default and is every release of this service before that
date: a presented password is not verified, anything named is created, and there
are no public-client restrictions — which is what makes this a test service. `product`
runs the same protocol implementations with that permissiveness taken out, and
additionally gates `/admin-api`. A federated sign-in does not follow that
create rule either way: the relationship's `fedAutocreateUsers` decides, on
when the relationship is created in development and off in product, and the
entry is `<relationship>~<subject>`
([Federation](federation.md#provisioning-dynamic-or-pre-provisioned)). It is
settable per trust realm, so one process can serve a development realm and a
product realm at once.

**Switching a realm from `development` to `product` does not carry over the
return addresses development learnt.** A SAML ACS URL, a SAML 1.1 `shire`, a
WS-Federation `wreply` or a console/portal callback that a development-mode
request put on an application entry is marked *observed*, and product refuses it
until somebody confirms it on that application's page (or with
`POST /admin-api/applications/confirm-address`). Confirm or discard them before
the switch; addresses recorded before the marking existed carry no mark and need
reviewing by hand. See [what is not checked](what-is-not-checked.md).

Each gate is explained under [what is not checked](what-is-not-checked.md).

### `admin.readGroup`, `admin.writeGroup`, `admin.securityGroup`, `admin.openWhenEmpty` and `admin.bootstrapUsername`

The console's three roles are three ordinary groups in the embedded directory —
`cn=admin-read`, `cn=admin-write` and `cn=security-admin` by default — so
`/admin/rbac`, `POST /admin-api/rbac/grant`, an `ldapmodify` and a SCIM `PATCH`
all write the same membership. **Write implies read**, and so does the
**Security Administrator** role (`admin.securityGroup`), which does not imply
write: it is the only role that may change a policy on Directory → Policies,
name a policy on an application, group or person, grant the role itself, or
act on the account of a person who holds it. See
[the Security Administrator](security-administrator.md).

`admin.bootstrapUsername` (`admin`) names the default realm's bootstrap
administrator — and every trust realm's, where the account
and the role groups belong to that realm and administer it alone (see
[trust realms](trust-realms.md)). Startup creates it if it is absent and makes
it a member of Admin Read and Admin Write, and in the default realm of Security
Administrator as well. A realm created at runtime gets one at once, and in
product mode the realm's password is shown once by the create. A newly created
account must choose a new password at its first sign-in, and the account cannot
be deleted or renamed. In development any password reaches that screen. In
product mode the account gets a generated password, written with its name to
`bootstrap-admin-password` in `persistence.dataDir` (a trust realm's is
`bootstrap-admin-password-<realm id>`); the log says where. A later start
deletes a file once the password in it no longer opens its account. Until then
it is left, even on a start that finds the account already there: on nodes that
share `persistence.dataDir`, a node that starts just after the one that
bootstrapped would otherwise delete the only copy of a password nobody has read
yet.

`admin.openWhenEmpty` is honoured **in development mode only**. There it is on
and keeps the console open to anybody who signs in until that account first
signs in to `/admin`; every page says so while it lasts. Off, only members of
the role groups may use the console from the start. A process that never seeded
the bootstrap administrator keeps the older rule: open while *none* of them
has a member.

**Product mode never opens the console to anybody**, whatever this setting
says: only the roster decides, which at first is the
bootstrap administrator alone. Until that account has claimed the console, its
roles are honoured only from a **password** sign-in through its own realm, and
only such a sign-in claims it — a federation partner asserting `admin`, a
certificate whose CN is `admin`, a wallet or a Kerberos ticket holds nothing.
The embedded debugger waits for the claim too. A realm with no bootstrap
administrator and nobody on its roster is closed, and says so in the log at
startup (`STS-ADMIN-0798`).

If the console is ever closed to everybody, `/admin-api` is the way back out:
it is gated by a credential of its own (`adminApi.authRequired`, an OAuth 2.0
access token rather than a console session), so getting back in means holding
that token and calling `POST /admin-api/rbac/grant`. In development, turning
that one setting off restores an open API. Product ignores the setting turned
off: pin `adminApi.clientSecret` before the start, so that a token can always
be minted — or, better, keep an application of your own in `ADMIN_READ` and
`ADMIN_WRITE` ([Management API → An application of your
own](management-api.md#an-application-of-your-own-for-every-token-after-that)).

Renaming a role group does not move anybody: the members stay in the old group,
which stops granting anything the moment the name changes.

All four are process-wide: a trust realm cannot carry its own
value, because they decide who administers the service.

### The federation settings, and the one that is stricter than development mode usually is

`federation.enabled` is ON, and that is safe in a way it would not be anywhere
else here, because the endpoints do **nothing** without a relationship: a partner
is created disabled, and one that is enabled and half-configured refuses rather
than half-working. Turning it off makes every `/federation` route 404 without
changing any relationship — the blunt instrument, for taking the feature away for
one test run.

`federation.usernamePrefix` is **empty by default.** It is put in front of the
name a `link-at-first-sign-in` confirm looks up, and the name `any-existing`
matches, after that value has been chosen. A value with an `@` is looked up
whole first, and only where nobody here is called that is it reduced to the
part before the last `@`. Empty means a partner subject
`alice@partner.example` confirms the local `alice`, which is what a service
being pointed at a partner to see what comes back usually wants: the person
proves here that they are that account, and a prefixed confirm-name would miss them. Set it (for example `fed-`) when
that confirm, or `any-existing`, must not meet a local person. Changing it
does not change which incoming value was chosen.

It is not part of the name an entry a sign-in creates. Under
`link-at-first-sign-in` and `jit-namespaced` that name is
`<relationship>~<subject>` whether the prefix is empty or not, so
`alice@a.example` and `alice@b.example` stay two people.
[Federation](federation.md#provisioning-dynamic-or-pre-provisioned) is the
whole of it, including when the entry is created at all.

`federation.outbound` governs **the only outbound HTTP request this service
makes** — a partner's token endpoint, UserInfo or JWKS. Turn it off for a
deployment with no egress: SAML, SAML 1.1 and WS-Federation need no back channel
at all, and an OpenID Connect partner can still be used with
`fedResponseType: id_token` and its keys pasted into `fedJwks`.

**A partner's certificate is always verified in product mode, and plain http is
never used there** (#171). What travels on those requests is a client secret and
an authorization code, at somebody else's service. Three settings govern it, all
off or empty by default:

* `federation.outboundAllowHttp` accepts an `http://` endpoint — in development
  mode only;
* `federation.outboundSkipTlsVerification` accepts a certificate nothing here
  trusts — in development mode only, which is what federating against another
  instance on localhost needs. Product ignores it and refuses to set it;
* `federation.outboundCaFile` names a PEM file of CA certificates a partner may
  chain to, beside node's own store, which is how product reaches a partner
  certified by a private CA.

Every request made insecurely is logged as such, rather than the setting being
logged once at startup and forgotten. GNAP push (`gnap.push…`), Shared Signals
push (`ssf.push…`) and the XACML PEP nudge (`xacml.pepNotify…`) have the same
three settings each. The old single `…AllowInsecure` switches were removed and
a service whose configuration still names one refuses to start
(`STS-CORE-0105`).

Everything else about a relationship is not a setting at all: it is an entry
under `ou=federations`, configured at `/admin/federation`, through `POST
/admin-api/federation/*`, or with an `ldapmodify`.

### Persistence

Three things can survive a restart. **Nothing this service
mints ever does**, in any mode, and that is deliberate rather than unfinished:
the signing key is regenerated on every start, so a token or an assertion that
outlived it would verify against nothing.

| Persists when a store is on | Never persists |
|---|---|
| the embedded LDAP directory — which is also the applications registry, the federation register and the SPIFFE registry, because in this service those *are* directory entries | sessions, access tokens, ID Tokens, refresh tokens |
| the trust realm registry: names, descriptions, per-realm settings | authorization codes, pre-authorized codes, SAML artifacts |
| runtime setting changes — what the console and `POST /admin-api/config/set` write | Kerberos tickets, the replay caches (bar the RFC 7523 / 7522 used-assertion history, which a store keeps in both modes), the statistics, the audit log |

| Setting | Default | What it does |
|---|---|---|
| `persistence.mode` | `memory` | `memory` writes nothing. `ldif` writes an RFC 2849 file per realm plus two JSON files in `dataDir`, and needs no database. `postgres` writes three tables. `mariadb` is the same store on MariaDB (`mariadb/schema.sql`), a second engine the test suite runs against; `databaseUrl` is then a `mariadb://` address. |
| `persistence.dataDir` | `./data` | Where `ldif` writes. Relative paths resolve against the package root, not the working directory. |
| `persistence.databaseUrl` | `postgres://sts:sts@localhost:5432/sts` | The connection string `postgres` mode dials. Inert unless `mode` is `postgres`. **The default names an owner and the compose stack does not**: this value is for a local database with nothing in it, which the service builds for itself, while the stack dials the least-privileged `sts_app` that `postgres/schema.sql` creates — read/write on the rows, no `CREATE` on the schema. See [Persistence](persistence.md). |
| `persistence.writeDelay` | `1500` | How long a change waits before the `ldif` files are rewritten. Postgres ignores it and commits per request. |
| `persistence.realms` | `true` | Write the realm registry down too. |
| `persistence.appconfig` | `true` | Make a setting changed at runtime survive a restart. |

`memory` is the default, so a run that says nothing about persistence behaves
exactly as every run before this existed — which is why no test in the suite had
to be told about it.

**All but `writeDelay` are restart-only**, because the store is opened and read
before the HTTP listener binds. That ordering is also what makes restoring
settings safe: only a runtime-changeable setting can be overridden at all, and a
runtime setting is by definition one that is read per call rather than captured
at startup — so nothing in a saved override file can reach `global.https`,
`oauth2.rfc9700` or a bound port.

**A failed write is logged and never thrown.** If the database goes away, the
operation that triggered the write still succeeds, this service keeps answering
out of memory, and `/admin/persistence` and `GET /admin/ldap/service` both carry the error.
The next change recomputes the same difference and tries again, so a failure
loses nothing.

**Processes against one database store (PostgreSQL or MariaDB) coordinate.**
Every change goes into a monotonic log inside the transaction that made it, and
each process applies what the others committed; on PostgreSQL a
`LISTEN`/`NOTIFY` nudge makes that prompt (MariaDB is polled), so a missed
notification costs latency and never a change. `persistence.coordinate` turns
it off and `persistence.pollInterval` sets the worst-case lag. It shares
**state and not sockets** — the KDC, the LDAP listeners, the main port and
SPIFFE's sockets are per process. A single-use value — an authorization code,
a DPoP `jti`, a SAML artifact, a Kerberos authenticator, an RFC 7523 or RFC 7522
assertion — is spent once across every process through one atomic claim in the
store, so there is no window in which a second process accepts it. See
[Persistence](persistence.md) and [How the cluster works](cluster-concepts.md).

### The TOTP settings, and the two that behave differently from the rest

Eight `totp.*` rows, drawn on `/admin/totp` under Protocols. Two things about
them are unlike every other setting in this service.

**Six of them affect NEW enrolments only.** The digest, the digit count, the
period and the secret length are all copied onto a person's enrolment when they
scan the QR code, because they are what the QR code TOLD the authenticator app —
and this service cannot change what an app was told after the fact. So changing
`totp.digits` from 6 to 8 does not invalidate anybody: the next person to enrol
gets eight, and everybody already enrolled goes on typing six. A setting that
silently locked out everybody who had already set an app up would be the worst
kind of knob.

**`totp.window` is the exception and applies to everybody.** How much a
deployment forgives a phone with a drifting clock is a policy rather than
something an app was told, so it is read live. The default is `1` — RFC 6238
section 5.2's recommended maximum, which makes a code good for about ninety
seconds. `0` demands a perfectly synchronised clock and is the setting to reach
for when demonstrating what happens without one.

**Leave `totp.algorithm` at `SHA1` unless that is exactly what you are
testing.** Several widely used authenticator apps — Google Authenticator among
them — ignore the `algorithm` parameter in the QR code and always compute SHA-1,
so any other value produces a code that scans perfectly and then generates codes
this service refuses, with nothing anywhere saying why. SHA-1 is not a weakness
here: what RFC 4226 uses it for is a keyed MAC over a counter, not a
collision-resistant digest.

**The authentication policy's TOTP row off (it was `totp.enabled=false` until
#64) does not disable an existing enrolment.** It stops new
ones. A person who enrolled while it was on still holds the second factor their
account is configured for, and the sign-in screen still asks for the code — a
switch that silently downgraded every one of those accounts to a password alone
would be a security control whose off position does something other than what it
says. Clearing an enrolment is on that person's own row under `/admin/users`,
or `POST
/admin-api/mfa/clear-totp`.

### The recovery code settings: NIST SP 800-63B-4's look-up secrets

Five `backupCodes.*` rows, drawn on `/admin/backup-codes` under Protocols. They
configure the way back in when the second factor is not to hand — the phone is
lost or flat, the security key is at home.

**Recovery codes are what [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html)
section 3.1.2 calls look-up secrets**, and they meet its verifier requirements:
generated by an approved random bit generator, at least six digits' worth,
stored with a salted password hash (scrypt), accepted successfully once, and
rate limited (five attempts a minute, by identity and by address). The
decisions the guideline leaves open are this service's own, and
`common/backup_codes.ts` argues each.

**A person generates their own set, on `/portal/mfa`** — a set is not issued
automatically when a second factor is enrolled. The set is shown ONCE, and stored only when the person confirms they
have kept it. Until they do it waits apart from their entry for
`backupCodes.pendingTtlS`, and one that expires changes nothing about a set they
already held. A person who holds a second factor and no set is prompted to
generate one.

**Generating again REPLACES the set whole; a set is never topped up.** When it
runs low the person generates a new one. **An operator's Clear on that person's
row under `/admin/users` (or `POST /admin-api/users/clear-backup-codes`)
deletes a set**; no console or API operation creates one or shows a code.

**The codes are HASHED, one scrypt hash per code**, as `userPassword` is. A
secret this service only VERIFIES is hashed, and since the set is shown exactly
once and never again, nothing has to be able to present a code back — which is
what the earlier design, sealing the codes so the portal could show them again,
had to give up hashing for.

**None of these rows invalidates a set that exists**, which is the way the
`totp.*` rows above differ: those carry a paragraph about NEW enrolments because
their values were told to an app this service cannot reach. A stored code is
compared against its hash, so shortening `backupCodes.length` changes what the
next set looks like and leaves an existing one matching exactly as it did.
The recovery-code row off (it was `backupCodes.enabled=false`) likewise stops
a new set being generated and takes
nothing away: a switch that removed the only way back into an account whose
phone is lost would be the worst one here.

**Nothing but the person sees them, and only once.** The console reports
counts, the management API reports counts, and neither has an operation that
returns a code. Showing them to whoever holds Admin Read would be an
administrative door handing out a working second factor — the same refusal this
service already makes about enrolling an authenticator app from the console.

[Authentication](authentication.md#recovery-codes) describes the sign-in side:
where a code is typed, what the session records, and why a spend that cannot be
written refuses the sign-in.

### The WebAuthn settings, and the ceremony settings this service checks

The `webauthn.*` rows, drawn on `/admin/webauthn` under Protocols.
The specification and the browser decide the cryptography, not the ceremony:
the RP name, the algorithms offered, the user verification requirement, the
attestation conveyance and the timeout are this service's choices, and these
rows are how to ask for a ceremony shaped another way.

They are four kinds of thing and the page says which each is, because the kind
decides what it means:

* **THE CEREMONY** — `rpName`, `rpId`, `algorithms` (and the three flags that
  widen or narrow it: `insecureAlgorithms`, `pqcOnly`,
  `pqcAlongsideClassical`), `userVerification`, `attestation`, `timeoutMs`.
  Handed to the browser in the options and no more.
* **CTAP2** — `authenticatorAttachment`, `credProps`. Also handed to the
  browser, and translated by it into what it asks the AUTHENTICATOR for: which
  kind may answer, and whether the browser is asked to report back whether the
  credential is discoverable. Whether it is asked for a discoverable credential
  (a resident key, which is what a passkey is) is no longer a setting: the
  `webauthn.residentKey` row was removed in #527 and replaced by the passkey
  policy's `securityKeyResidentKey` (Directory → Policies).
* **POLICY** — `enabled`, `primaryAllowed`, `mfaAllowed`, `maxKeysPerPerson`,
  `postQuantumAllowCredentials`. Not WebAuthn at all: what THIS
  service will do with a key once the ceremony is over, and — for
  `postQuantumAllowCredentials`, while a post-quantum passkey is required —
  whether a classical one is left out of the request or listed and refused
  afterwards ([Passkeys](passkeys.md#narrow-or-list-and-refuse)). Who is
  asked to upgrade a classical passkey is the
  [post-login activity policy's](post-login-activities.md) to say.
* **THE ATTESTATION STATEMENT** — `attestationPolicy` and the
  `attestation*` rows beside it, below, including the RFC 4998 evidence
  timestamp authority. Unlike the ceremony rows these do refuse a
  registration.

**Three ceremony rows are CHECKED when the ceremony comes back**, because the
answer carries something signed or hashed to check them against:

* **`webauthn.userVerification`.** `required` is sent to the browser AND the UV
  flag in the signed authenticator data is verified, so an authenticator that
  did not verify the person is refused rather than quietly accepted
  (`STS-AUTHN-0033`).
* **`webauthn.algorithms`**, as `webauthn.pqcOnly` and
  `webauthn.insecureAlgorithms` narrow or widen it. A new credential whose
  algorithm was not offered is refused (WebAuthn Level 3 section 7.1,
  `STS-AUTHN-0228`), which is how `pqcOnly` refuses a key that is not ML-DSA;
  and an assertion by a key whose algorithm is insecure is refused while
  `insecureAlgorithms` is off (`STS-AUTHN-0294`).
* **`webauthn.rpId`.** The `rpIdHash` in the authenticator data must be the
  SHA-256 of the RP ID (`STS-AUTHN-0031`).

The other ceremony rows (`rpName`, `attestation`, `timeoutMs`) and the CTAP2
rows cannot be checked: nothing signed says what the browser was asked for, so
a check would be a comparison against a value this service itself supplied.
What it does instead is RECORD what came back: the attachment the browser
reported, and the `credProps` answer about whether the credential is really
discoverable.

**Raising it does not change what a session claims.** A passwordless sign-in
still records `amr ["hwk"]` and `acr "1"` under `required`. RFC 8176 has no
value for *the authenticator verified the user* that this service could honestly
assert, and claiming `mfa` because the ceremony was phishing-resistant would be
exactly the kind of fake this service refuses everywhere else.

**What is done with the attestation statement is `webauthn.attestationPolicy`
(#105).** `by-mode`, the default, verifies every statement in product mode
(`verify-if-present`: all eight WebAuthn Level 3 section 8 formats, the chain
against `webauthn.attestationTrustAnchors` and the FIDO Metadata Service's
roots, revocation, and MDS status reports) and nothing in development (`off`,
which product refuses to hold). `require-trusted` accepts only a statement that
chains to an anchor, which refuses every synced passkey. An AAGUID allow-list
(`webauthn.attestationAllowedAaguids`), a least certification level
(`webauthn.attestationMinCertificationLevel`) and FIPS
(`webauthn.attestationRequireFips`) each demand a trusted statement; a realm
that demands one asks the browser for `direct` whatever `webauthn.attestation`
says. `webauthn.attestationAllowSafetynet` and
`webauthn.attestationAndroidSoftwareKeys` are weaker options, off, each with a
warning in its description. `direct` is the conveyance default because this is
a debugging service and the object is worth looking at; a deployment with no
use for the authenticator's model sends `none`. `enterprise` is asked only for
the RP IDs `webauthn.attestationEnterpriseRpIds` lists (a client passes it
through, and an authenticator answers it, only for an RP ID provisioned for it);
any other RP ID is asked for `direct`, which the ceremony's audit row and the
key's attestation record note.

### Enterprise attestation

Set `webauthn.attestation` to `enterprise` and list, in
`webauthn.attestationEnterpriseRpIds`, exactly the RP IDs your authenticators
and browsers are provisioned to release enterprise attestation for — choosing
`enterprise` with the list empty is refused (`STS-AUTHN-0500`), and so is
emptying the list while it is chosen; the console's WebAuthn section saves the
two together. A registration at a listed RP ID asks for `enterprise`; one
anywhere else asks for `direct`, and its `webauthn.ceremony` audit row's
`attestation` detail begins `enterprise not listed, asked direct`, as the key's
attestation record carries `conveyance: direct` and `enterpriseDowngraded:
true`. **The device serial the passkey policy's `enterpriseSerialAttribute`
binds is read only from a statement an enterprise request produced**, so with
that attribute set, a security key registered at an unlisted RP ID names no
serial and is refused (`STS-AUTHN-0321`).

**`webauthn.rpId` may only WIDEN the RP ID**, to a registrable domain suffix of
the host this service was reached on — `example.com` at `sts.example.com`. That
is WebAuthn's own rule and browsers enforce it. This service enforces it too and
refuses anything else BY NAME in the log, because a browser refuses it with a
`SecurityError` that a ceremony reports as one of its several indistinguishable
failures — so a wrong value here would look like a broken authenticator.

**`enabled` and `maxKeysPerPerson` refuse an ENROLMENT; `primaryAllowed` and
`mfaAllowed` decide a USE, at the sign-in, for every key alike** (since
[#1135](https://github.com/rcbj/iya-sts/issues/1135)). A key carries no role:
nobody is asked at registration whether it replaces a password or follows
one, and every key a person holds may sign them in on its own while
`primaryAllowed` is on (and the authentication policy's passkey row as a first
factor), and be the step after a password while `mfaAllowed` is on (and its
security-key row as a second factor), and at a browser sign-in an
application may narrow either further (the named authentication policy it
names, `appAuthnPolicy`). A step the realm does not accept is
refused (`STS-AUTHN-0045`, `0046`, `0253`, `0254`), and with neither use
accepted no new key can be registered (`STS-AUTHN-0531`), since it could never
answer anything. Until #1135 these two rows refused only a new key enrolled in
a role, and a key already enrolled in it went on working; with no role there
is nothing to enrol into, and a switch that did not stop the use it names
would do something other than what it says. **So turning `primaryAllowed` off
stops everybody's passkey signing them in without a password**: make sure the
people with no password have another way in first. Turning a row off removes
no key. Removing a key is on that person's own row under `/admin/users`, or
`POST /admin-api/users/clear-key`.

### A second factor required of everybody, and `security.passwordResetTtlMinutes`

**The authentication policy's `requireSecondFactor: always`** (Directory →
Policies, `if-held` by default, per realm, inherited from the default realm;
it was the `authn.mfaRequired` setting until #64) requires a second factor of
everybody who signs in at the realm's sign-in screen. Somebody who
holds none is sent to `/authn/mfa-setup` after their password is accepted and
chooses an authenticator app (the page shows the QR code and asks for a code)
or a security key; no session exists until one is enrolled. A passwordless
security-key sign-in is refused while it is on. An administrator can place the
same requirement on one person with **Require MFA** on their `/admin/users`
page, which writes `stsMfaRequired` on the entry.

**The sign-in screen is the one door that can ask for it.** In product mode
the five doors that take a password and nothing else — an LDAP bind, a WS-Trust
UsernameToken, SCIM, Shared Signals and EST Basic — refuse the person's own
password instead, answered as a wrong password, and accept an app password
scoped to the door. A federated assertion, a SPNEGO ticket or a Kerberos
AS-REQ, and a TLS client certificate authenticate somebody without that screen,
and a session that already exists is not ended. If both mechanisms are switched
off (the authentication policy's TOTP row, and `webauthn.enabled` or
`webauthn.mfaAllowed`), the
screen refuses the sign-in and names those settings rather than silently not
asking.

**`authn.passwordAloneDoors`** (empty, runtime, per realm; product only) lists
the password-only doors — `ldap`, `wstrust`, `scim`, `ssf`, `est` — that still
accept such a person's own password. **Every door listed lowers every such
person to one factor there** (NIST SP 800-63B section 4.2); prefer app
passwords. **`appPasswords.enabled`** (on) lets people make app passwords on
`/portal/app-passwords` and administrators make them on `/admin/users` and
`/admin-api`; turning it off stops new ones and leaves the made ones working.
**`appPasswords.maxPerPerson`** (10, 1–50) caps how many one person holds.

**`security.passwordResetTtlMinutes`** (60) is how long a reset link issued with
**Send a reset link** on a person's `/admin/users` page stays usable at
`/portal/reset-password`. Issuing the link removes the current password and
signs the person out everywhere, so an expired link leaves nothing to sign in
with until an administrator issues another or resets the password.

### `oauth2.breakIdTokenNonce`

Off. On, it puts a deliberately wrong `nonce` in every ID Token and logs that it
did. It is **not** part of RFC 9700 mode and must not be folded into it — a
compliance flag that also breaks tokens is a flag nobody will turn on. It exists
because "the client must validate the nonce" is a requirement no server can
check, and a reachable negative is the only way to find out whether a client
does.

**It works in development mode only** (#104). A realm in product mode ignores
it where the ID Token is built — a value still stored from before the realm was
switched is logged once (`STS-CORE-0106`) — and refuses turning it on
(`STS-CORE-0103`). The same marker (`onlyWhile` on the row in
`common/config.js`) makes `ssf.breakSetSignature`, `ssf.legacySubClaim`,
`spiffe.acceptAssertedSelectors` and `spiffe.attestWorkloads` off development
only, and the four `…SkipTlsVerification` settings before them (#171). On
`oid4vp.requireStatusReference` it governs one value only: `off` is
development only, while `own-only` may be set in product (#165).

### The four token lifetimes

| Setting | Default | Allowed |
|---|---|---|
| `oauth2.accessTokenTtlS` | `3600` (one hour) | 30–2592000, in steps of 30 |
| `oauth2.idTokenTtlS` | `3600` (one hour) | 30–2592000, in steps of 30 |
| `oauth2.refreshTokenTtlS` | `86400` (twenty-four hours) | 30–2592000, in steps of 30 |
| `oauth2.clockSkewS` | `30` | 0–300, in steps of 30 |

All four are runtime settings, read per token, and they are drawn twice: with
the rest of the `oauth2.*` rows on `/admin/oauth2`, and on a page of their own at
`/admin/token-lifetimes` that puts them beside a count of what has already
expired. Both write through the same function — one store, two doors.

Set one low and the next token dies on cue, which is the reason to point a client
at a test service at all:

```bash
curl -s -X POST localhost:8081/admin-api/token-lifetimes/set \
  -H 'content-type: application/json' \
  -d '{"oauth2.accessTokenTtlS": 60}'
```

**A change reaches the next token and nothing already issued.** A lifetime is
stamped into a token as its `exp` when it is signed; to take one already in a
client's hands out of circulation, revoke it at `/oauth2/revoke` or on
`/admin/tokens`.

**Every lifetime is a whole number of thirty-second units**, and that is a
decision rather than a formatting rule: below half a minute a token expires
between the response being written and the client reading it, and the hour that
costs goes on debugging the wrong half of the exchange.

`oauth2.clockSkewS` is not a lifetime. It is the allowance applied to `exp` and
`nbf` wherever this service reads back a token it signed — introspection,
UserInfo, the refresh grant, token exchange, the DPoP-bound access token check —
**and** to the state every console screen reports, so the console and the
endpoints never disagree about what has expired. It never changes what goes into
a token. It is a different setting from `oauth2.clientAssertionSkewS`, which is
how far out a *client's* assertion may be (RFC 7523): one is somebody else's
clock, the other is this service's own.

> **`oauth2.refreshTokenTtlS` is twenty-four hours**, not thirty days. Set it
> to `2592000` for thirty. It is not
> `oauth2.refreshIdleSeconds`, which is RFC 9700 mode's inactivity timeout on a
> refresh *chain* and is measured from the last redemption rather than from
> issuance.

### `saml.clockSkewS` — the skew added to what is issued

The one setting here that changes what goes INTO an assertion's validity window
rather than how long that window is. `saml.clockSkewS` is added to BOTH ENDS of
every assertion this service issues — `NotBefore` backdated, `NotOnOrAfter`
extended — which is the answer to a service provider whose clock is a few seconds
behind refusing a perfectly good assertion as not-yet-valid.

It is deliberately not `oauth2.clockSkewS`: that one is a TOLERANCE applied
wherever this service reads a document back, including an inbound federation
partner's assertion, and a deployment wanting a strict reading and a forgiving
issuance has to be able to say so. How LONG an assertion is valid is still per
profile — `saml2.assertionLifetimeMin` and `saml11.assertionLifetimeMin` —
because the two profiles are separate implementations consumed differently. All
three are drawn together on `/admin/saml-assertions`, which is the only page
where both lifetimes are visible at once.

## Reading the current configuration

```bash
curl -s localhost:8081/admin-api/config | jq
```

Every row, with its value, where the value came from, its type, its prose, and
whether it can be set at runtime — the whole table, whichever page edits it. It
also carries `homes`: which console page draws each group.
The console's settings page is drawn from that same answer.

**In the console each group is on the page for the protocol it configures** —
`/admin/kerberos`, `/admin/ldap`, `/admin/saml2`, `/admin/scim`, and so on.
`/admin/config` holds the groups that belong to no protocol, each on a tab of
its own, and is otherwise the INDEX: every group, its size, what is overridden
right now, and the page that draws it. [Editing settings in the
console](#editing-settings-in-the-console) describes the page. Every one of those forms posts to the same endpoint,
so there is one store however many pages draw the door. The console shows each
setting's effective value and **which level it came from** (or the trust
realm's own value) — the question it exists to answer, since the levels are
indistinguishable once a value has been read. The startup log line reports how many settings there are; that
count is the one to trust.

At log level `debug` the service logs every endpoint call — path, request and
response headers and bodies, status, elapsed time — and every assertion, JWT and
SD-JWT VC both before and after signing or encryption, which is the point of
development mode. The shipped appconfig files set `info`; `STS_LOG_LEVEL=debug` asks for the
whole record.

## Editing settings in the console

**Server configuration → Configuration** has one tab for the index and one for
each group it edits: Global, Key material, Web security, Signing algorithms,
Reporting and Transactions. The address names the open tab.

**Find a setting** above the tabs searches every setting of the service, on
this page and on every other, by key, name and description. A result opens the
page and the tab that hold the setting.

A setting that is a list has controls of its own:

| The setting is | It is drawn as | Example |
|---|---|---|
| a list of pairs | one line per entry, with **Add an entry** and **Remove** | `risk.signalFactors` |
| a choice from a fixed list | a check box for each value | `gnap.tokenFormats` |
| a choice from a fixed list, in order of preference | a check box and an order number for each value | `webauthn.algorithms` |

What is stored has not changed: the setting is the same text the management API
and the environment variable take.

- **An entry the editor cannot read** is shown as it is stored, and a save
  keeps it.
- **An entry with the same key as another** is marked when it has no effect.
  Which of the two counts depends on the setting, and the line says which.
- **A part of an entry may not contain the character that separates the
  entries.** The save is refused, names the entry, and changes nothing.

**A save sends only the settings that were changed.** A setting left alone gets
no override, and a value another administrator saved in the meantime stays.
Changes not yet saved are marked *not saved*, on the setting and on its tab.
They stay when another tab is opened or saved, and when a save is refused.
Leaving the page or loading it again discards them.

## Changing one at runtime

```bash
curl -s -X POST localhost:8081/admin-api/config/set \
  -H 'content-type: application/json' \
  -d '{"key":"groups.claimName","value":"roles"}'
```

A restart-only key comes back refused, naming the reason. So does a value that
does not fit the setting's type.

The change applies to the next token, assertion, ticket or search; nothing
already issued changes, because a token is a signed document.

**Whether it survives a restart is `persistence.appconfig`.** With a
persistent store turned on (`persistence.mode=ldif` or `postgres`) it is
written down and applied again at the next start, through the same
`setOverride()` a caller uses, so nothing about the layering changes: it is
still a runtime override sitting above the environment and the appconfig file,
and a *reset* is written down too. Only in `persistence.mode=memory` — the
default — is the override in memory and gone with the process.

**A change made inside a trust realm** (`/realm/<id>/admin-api/config/set`, or
a console Save on a realm's page) lands on that realm, not on the process, and
is written down with the realm's row in the realm registry — so there
`persistence.realms` decides it, with the same store under it. The reply's
`message` says which case applied: *written to the postgres store and kept
across restarts*, or *in memory and gone on restart*. The same is true of the
Token lifetimes and SAML assertions pages, which write through the same
function.

**Nothing writes to the appconfig FILE in either mode**, deliberately, because a
service that edited a file checked into a repository would leave a test's
forgotten change behind permanently. The durable copy goes to the persistent
store instead, which is not a place anything is checked in from. See
[the persistence settings](#persistence) below.

So the file is what a person EDITS and the store is what the console WRITES, and
neither overwrites the other.

`POST /admin-api/config/set-many` changes a whole section at once and is
all-or-nothing: every value is checked before any is written, so a body with one
bad field changes nothing and names it — a section's Save on the console cannot
half-apply. `POST /admin-api/config/reset` puts one setting back and
`POST /admin-api/config/reset-all` puts them all back, which is what a test
should call to leave the service as it found it; in memory mode a restart does
the same thing. A trust realm's administrator resets that realm's own settings:
the ones only a service administrator may change stay as they are, and the
answer names them.

## Per-application configuration

`/admin/applications/new` is where an application's own answers are typed, and
these settings can be answered there for one application rather than only
service-wide:

| Protocol | Settings a single application may overrule | Attributes |
|---|---|---|
| OAuth 2.0 / OIDC | the three token lifetimes, the refresh idle timeout, the maximum authentication age, revoke-on-logout, and whether an RFC 8693 token exchange comes back with a refresh token | `oauthAccessTokenTtlS`, `oauthIdTokenTtlS`, `oauthRefreshTokenTtlS`, `oauthRefreshIdleSeconds`, `oauthMaxAuthAgeS`, `oauthRevokeRefreshOnLogout`, `oauthTokenExchangeRefreshToken` |
| SAML 2.0 | assertion lifetime, both signature switches, NameID format, artifact lifetime | `saml2AssertionLifetimeMin`, `saml2SignAssertion`, `saml2SignResponse`, `saml2NameIdFormat`, `saml2ArtifactTtlS` |
| SAML 1.1 | the same five | `saml11*` |
| WS-Federation | assertion lifetime | `wsfedAssertionLifetimeMin` |
| the groups claim | whether it is carried, its name, its value form (`appGroupsClaimFromMemberOf` is retired and ignored, 1.2.0) | `appGroupsClaim`, `appGroupsClaimName`, `appGroupsClaimValue`, `appGroupsClaimFromMemberOf` |

They are also written with `POST /admin-api/applications/set` or an
`ldapmodify`. Where one is set, that answer wins for that application alone, and
the service-wide setting is the answer for every application that has not been
given one of its own. An **absent attribute means inherit** — there is no third
state — and a value that will not parse is ignored, logged and the setting used
instead. The three token lifetimes, the idle timeout and revoke-on-logout are
the table on `/admin/token-lifetimes`. `oauth2.maxAuthAgeS` is not a lifetime:
the same page draws it below that table with the rest of the per-client group,
and an application's own value is `oauthMaxAuthAgeS` on its OAuth
configuration tab. The admin console (`sts-admin-console`), the user
portal (`sts-user-portal`) and the reports application (`sts-report`) take the
shorter of their own positive maximum authentication age, refresh lifetime and
refresh idle and the matching realm limit (`authn.sessionLifetimeS` for the
age). Raising the realm never lengthens those three. Clearing one of those
attributes, or storing 0, is refused, and a different number is kept only when
the save confirms it. A value removed outside that door is restored at the next
start. The debugger client is not one of the three. The defaults for the token
lifetimes also live on `/admin/token-lifetimes` and
`/admin/saml-assertions`, and each page names the attribute that overrides each
row; `GET /admin-api/saml-assertions` lists which setting each SAML attribute
overrides. The globals each protocol keeps — its issuer identity, its sockets,
its clock skews — stay on that protocol's own page.

**`oauthTokenExchangeRefreshToken` is the one attribute REFUSED rather than
merely inert on an entry of the wrong family** — see
[One client at a time](#one-client-at-a-time) above. The rule is declared on the
schema row itself (`families: ['oauth2', 'oidc']`) rather than written into
either door, so a second attribute that needs it costs a member and nothing
else. `ldapmodify` reaches the attribute either way, as it reaches every
attribute here: the refusal is the difference between offering an operation and
merely not preventing it.

**The New Application form shows a field only when its protocol is ticked**, so
an OAuth client is not asked for a SAML entityID. That is done in CSS with
`:has()` and no script; a browser without `:has()` shows every field, which the
page says on itself.

**An application declared for a family gets that family's identifier
attribute** — its own identifier, if none was given (#393) — so an OAuth client
needs no separate `client_id`, and a SAML service provider's metadata at
`/saml2/metadata/{sp}` and `/saml11/metadata/{rp}` is publishable the moment the
entry exists. A certificate subject, a bind DN and a SPIFFE ID are never filled;
[Applications](applications.md) lists the rest.

**The scopes a client may be issued are declared here too (#110).**
`oauthAllowedScope` is RFC 7591 section 2's `scope` — a registration writes it
and returns it — and is edited like any other list attribute, on the console and
through `/admin-api/applications/add` and `remove`. This service's own protected
scopes are held in both modes: the SCIM and Shared Signals scopes are issued
only to a client that lists them, and the scopes of `/admin-api`,
`/account-api` and `/report-api` (`admin:read`, `admin:write` and the rest)
only to a client holding a delegated permission grant for them, which listing
them here does not replace. Each of those APIs asks again on every call; in product
every other scope is held to the list, or, where there is none, to the default
set `oauth2.undeclaredClientScopes` chooses (`openid` alone by default).
`oauthScope`
beside it is only what the client has asked for.

## Behind an L4 load balancer — the PROXY protocol

**Put this service behind a Network Load Balancer, not an Application Load
Balancer**, and pass TLS through. An L7 balancer terminates TLS, and every
feature here that reads the client's certificate — RFC 8705
`tls_client_auth` and certificate-bound tokens, `GET /tls/sign-in`, the
XACML certificate gates, the SPIRE Server API — needs the handshake to happen on
the node; no forwarded certificate header is believed, in any mode. An L7
balancer also cannot carry LDAP, LDAPS or Kerberos at all.

At L4 the node sees the balancer as every connection's peer. `global.proxyProtocol`
set to `v2` is how the client's address still arrives: the balancer writes a
binary header at the front of each TCP connection, and this service takes it off
before TLS, LDAP or the KDC read a byte. For an **AWS Network Load Balancer**:

* **TCP listeners** (not TLS listeners) for 443→8081, 389, 636 and 88,
  each forwarding to a **TCP target group** on the node's port. A client
  certificate arrives on 443. The KDC's UDP 88 cannot carry a header; put
  Kerberos clients on TCP.
* **`proxy_protocol_v2.enabled = true`** on every one of those target groups.
  AWS documents that health checks then carry the header too, with no client
  information in it — they are accepted, and keep the balancer's address.
* **`preserve_client_ip.enabled = false`** (the default for IP targets, not for
  instance targets), so connections come from the balancer's own private
  addresses, and **`global.trustedProxies`** set to the CIDRs of the subnets the
  balancer is in. With client IP preservation on, the peer is the client and
  every connection is refused as untrusted.
* `global.publicBaseUrl` set to the name clients use, as for any deployment.

A connection from an address outside `global.trustedProxies` is **closed**, not
served — a node reachable around the balancer is a network fault, and closing it
makes the balancer the only way in. A trusted address that sends no header is
closed too (`STS-PROXY-0002`). The one exception is **this host**: loopback, or a
peer on the node's own address, is served plain, because the console's and the
portal's OpenID Connect back channel and the Shared Signals push dial the main
port on loopback without a header. `common/proxy_protocol.ts` argues each of
these; the refusals are `STS-PROXY-0001`–`0009` in
[Error codes](error-codes.md).

## Every setting

Taken from `common/config.js`'s table — the same rows the console renders
and `GET /admin-api/config` answers — and checked against it, so a row here
cannot name a setting this service does not have, and it holds a row for
every one. The **Group** each setting belongs to
is also the console page that draws it: the *Kerberos* rows are on
`/admin/kerberos`, the *SCIM* rows on `/admin/scim`, and `/admin/config` lists
the mapping for every group.

How to read it. **The appconfig key is the dot path in the file**, so
`oid4vci.batchSize` is `oid4vci: { batchSize: … }`; `logLevel` is the one key
that sits at the top level rather than in a section, because it was there before
this table existed and moving it would have broken every config file for no
gain. **Every setting has an environment variable and it beats the file.**
**Change while running** says whether the console and `POST
/admin-api/config/set` will take it: *restart* means the value was consumed
before the service was listening — a bound socket, the TLS certificate's names,
the Kerberos principal database and its long-term keys, the directory tree's
root — and the reason is on the row. ***(derived)*** marks the four whose
default is computed from a neighbouring setting rather than written in a file
(see [How a value is resolved](#how-a-value-is-resolved)).

The *What it does* column is the first sentence or two of the setting's own
description. The full paragraph — with the reasoning, which is usually the
record of something having gone wrong once — is in `common/config.js` beside the
row, and beside the input on whichever console page draws it.

Five things about these settings do not fit in a cell and have cost real time:

* **A wallet APP is reached by its scheme, and `OID4VCI_WALLET_URL` is only
  for a WEB wallet** (since 2026-10-12). An offer is handed over as
  `openid-credential-offer://` and a presentation request as `openid4vp://`
  (or HAIP's `haip-vci://` and `haip-vp://`, `oid4vci.walletInvocation` and
  `oid4vp.walletInvocation`), which the wallet on the device registered for.
  `oid4vci.walletUrl` is empty by default; set it, with
  `oid4vci.walletIssuancePath` and `oid4vp.walletPresentationPath`
  (`/vc-issuance-1.html` and `/vc-presentation-1.html` for the embedded
  debugger's), to offer a web wallet beside the app link. It is a URL the
  BROWSER uses, not one this service fetches: get it wrong and the hand-off
  lands on an unreachable origin.
* **`KRB5_KDC_PORT` is the TCP *and* UDP port.** Both transports are bound to the
  same number on purpose: a client that fails over from UDP after
  `KRB_ERR_RESPONSE_TOO_BIG` retries at the address it already had.
* **`LDAPS_PORT` is bound by a second server object**, not by an option on the
  first — ldapjs decides between a `net.Server` and a `tls.Server` at
  construction — so 389 and 636 fail independently and `GET /admin/ldap/service` reports each
  separately. There is no StartTLS to turn on instead: it is an extended
  operation, ldapjs implements none, and this repository does not patch that
  submodule. And each trust realm's naming context is DERIVED from its DNS
  domain — the default realm's from `STS_DOMAIN` (`global.domain`), `example.com`
  being `dc=example,dc=com` — with `ou=users`, `ou=groups`, `ou=applications`
  and `ou=spiffe` derived beneath it rather than configured, because two
  variables that could disagree with it would put entries in a tree nobody is
  searching.
* **There is no separate TLS or mutual-TLS port.** A client certificate is
  presented to the main port, which asks every connection for one and requires
  none — a server that *required* one could not also be the port every other
  protocol arrives at. A certificate that does not verify is refused where it is
  USED: RFC 8705 client authentication, `/xacml`, `/scim/v2`,
  `GET /tls/sign-in` and a GNAP key proved by mutual TLS under
  `gnap.mtlsTrust=pki`. `STS_TLS_PORT` and `STS_MTLS_PORT` are not settings, and
  a deployment that sets one gets an "unknown setting" warning at startup.
* **Six secrets can be handed over as a file instead of a value.**
  `ADMIN_API_CLIENT_SECRET_FILE`, `KRB5_KRBTGT_PASSWORD_FILE`,
  `KRB5_SERVICE_PASSWORD_FILE`, `STS_EDGE_SECRET_FILE`,
  `STS_ADMIN_BOOTSTRAP_PASSWORD_FILE` and `SCIM_DIGEST_PASSWORD_FILE` name a
  file holding `adminApi.clientSecret`, `krb5.krbtgtPassword`,
  `krb5.servicePassword`, `global.edgeSecret`, `admin.bootstrapPassword` or
  `scim.digestPassword`. Two of them need never be held in the clear at all:
  `global.edgeSecret` may be `sha256:<hex digest>` of what the CDN sends, and
  `admin.bootstrapPassword` may be a `$scrypt$` or argon2id hash, stored as it
  stands (ASVS 5.0.0 13.3.1). The service reads the file
  once at start, before the protocol stack loads, and deletes it, so the value is
  never in `docker inspect` or the process's environment. An empty file, or
  one it cannot read, stops the start. The value is resolved at level 2, as
  the environment variable would be. No other setting takes a `_FILE` form. The compose stack hands over the
  management API secret this way
  ([Management API → The client secret](management-api.md#the-client-secret)).


### Trust realms

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `realms.enabled` | `STS_REALMS_ENABLED` | `true` | yes | Whether the realms defined on `/admin/realms` answer on their path prefixes. Turning it OFF leaves every definition in place and stops the paths working, which is what to reach for when a realm is answering something it should not: nothing has to be deleted to find out whether a realm is the reason for something. It has no effect at all until at least one realm is defined. |
| `realms.pathSegment` | `STS_REALMS_PATH_SEGMENT` | `realm` | yes | The segment in front of a realm id, so that the realm `acme` is at `/realm/acme/oauth2/token`. Set it to the empty string for the bare `/acme/oauth2/token` shape. A realm may never be named after the first segment of a path this service already serves, WHATEVER this is set to, precisely so that clearing it cannot turn an existing realm into a shadow over the console or the authorization server. |
| `realms.removalDeliveryTimeoutS` | `STS_REALMS_REMOVAL_DELIVERY_TIMEOUT_S` | `10` | yes | How long removing a trust realm waits for what it owes to be delivered — the session-revoked and back-channel Logout Tokens of its sessions, RISC account-purged for its people, SSF stream-updated (disabled) to its streams — before its stores are purged. What is not delivered by then is logged (`STS-CORE-0120`) and goes with the realm. `0` sends everything and does not wait. |
| `realms.maxCount` | `STS_REALMS_MAX_COUNT` | `10` | yes, and only in the default realm | How many trust realms this cluster may hold, the built-in default realm included, so 10 is the default realm and nine others. A service administrator sets it. From inside another realm the control is disabled and the write is refused. Lowering it does not remove realms that already exist; a create is refused until the count is back under it. |

**No `realms.*` key can be set ON a realm.** A realm that could switch realms
off would be doing it from inside the request that found it, and a realm that
could move its own prefix would change the prefix already used to find it. They
are refused at both ends. `realms.maxCount` has one further limit: it can be
changed only while the default realm is ambient, by a service administrator.

### Global

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `global.mode` | `STS_MODE` | `development` | yes — and it is **per trust realm**, so one process can serve a development realm and a product realm at once | What this service IS. `development` is what makes it a test service: no password is checked, anything named is created, and there are no public-client restrictions. `product` runs the SAME protocol implementations with the permissiveness taken out — a presented password is verified against the hashed `userPassword` on the person's own entry, nothing is created because it was named, every OAuth application that declared a confidential method authenticates with it, every development-only setting is ignored, and `/admin-api` is gated. A federation relationship does not follow that create rule: `fedAutocreateUsers` is written on in development and off in product, and either mode creates when the relationship stores TRUE ([Federation](federation.md)). `GET /admin/mode` and `GET /admin-api/mode` list what it changes. The console, SCIM, the SPIRE Server API and Shared Signals are gated in BOTH modes, with no setting to open them — what the mode changes is whether the credential they ask for is CHECKED. |
| `global.host` | `STS_HOST` | `0.0.0.0` | **restart** — the listener is bound when the process starts | The address the HTTP listener binds. 0.0.0.0 is every interface, which is what a container needs; 127.0.0.1 confines this service to the machine it runs on. |
| `global.port` | `STS_PORT` | `8081` | **restart** — the listener is bound when the process starts | The port everything HTTP here answers on: the protocol endpoints, the console and this API. The two TLS listeners are separate and are under TLS below. **Several nodes against one store must all use the same value**: the console's and portal's own Shared Signals receivers are seeded at `<loopback>:<global.port>` and every node pushes to that address on its own loopback (`ssf/CLAUDE.md`, *Several nodes*). |
| `listeners.custom` | `STS_LISTENERS_CUSTOM` | *(empty)* | yes — every node binds, rebinds or closes the listeners at once | The service's custom HTTPS listeners (#472), a JSON array of `{ id, port, publicBaseUrl, hostnames, certificateFile, privateKeyFile, certificateAlgorithms, clientAuth, tls }`; they answer every realm. See [Listeners](listeners.md). |
| `listeners.realm` | *(none — set on a realm)* | *(empty)* | yes, on a realm | A realm's own listeners, the same JSON; they answer that realm alone. What #99's realm listener became. |
| `listeners.applications` | `STS_LISTENERS_APPLICATIONS` | *(empty)* | yes — per realm, a realm's own entries read before the service's | Which hosted application is on which listener: `{ "<application>": { "listeners": [...], "advertised": "..." } }`, `*` for every one not named. An application not named is on `main`. **Changing where `oauth-oidc` is advertised changes the issuer.** |
| `listeners.adminOnMain` | `STS_LISTENERS_ADMIN_ON_MAIN` | `false` | **restart** — the way back in, which no write may turn off | Puts the admin console and the management API back on the main port, advertised there, whatever the mapping says. |
| `global.https` *(derived)* | `STS_HTTPS` | `false`, but **`true` in every appconfig file shipped here** — see *Running it* | **restart** — the listener is bound when the process starts, and its scheme is decided there | Serve the main port over HTTPS, with the SAME certificate and key the LDAPS 636 listener and the embedded debugger's use — issued under this service's Root CA (rebuilt at every start in development mode), so a caller trusts this service once rather than three times. It is also what lets the main port ask for a client certificate, which is where mutual TLS happens. |
| `global.domain` | `STS_DOMAIN` | `example.com` | **restart** — the default realm's directory tree is built under it at startup | The DNS domain of the DEFAULT trust realm. Its directory is rooted at the RFC 2247 mapping of it (`example.com` is `dc=example,dc=com`), and a realm created without a domain of its own is given `<id>.<this value>`. It names what the realm invents, never where it is reached. |
| `global.trustProxy` | `STS_TRUST_PROXY` | `false` | yes | Believe X-Forwarded-Proto and X-Forwarded-Host — which is what a TLS-terminating reverse proxy sets to say what the CLIENT used. |
| `global.trustedProxies` | `STS_TRUSTED_PROXIES` | *(empty)* | yes | The addresses or CIDR ranges this deployment's own proxies connect from. Read for forwarded headers only with `global.trustProxy` on, and for a PROXY protocol header whenever `global.proxyProtocol` is `v2` — where empty trusts nobody and the service does not start. **Empty keeps the old rule in development mode** — forwarded headers believed from any caller, the rate limiter taking the left-most `X-Forwarded-For` entry. **In product mode empty believes them from nobody**, so the client is the connection's peer. Set, they are believed only from a peer in a range and the client is the right-most hop outside them, so a caller reaching a node directly cannot choose its own rate-limit address or this service's URL. `common/CLAUDE.md`, *Several nodes*, also says why mutual TLS needs L4 passthrough. |
| `global.edgeProxies` | `STS_EDGE_PROXIES` | *(empty)* | yes | The addresses or CIDR ranges a CDN in front of this service connects from, comma-separated. A CDN's edges serve all of its customers, so a request from one of these ranges is refused unless it carries `global.edgeSecret` in its `X-Origin-Verify` header. Empty asks nothing of anybody. |
| `global.edgeSecret` | `STS_EDGE_SECRET` | *(empty)* | **restart** — read once at startup | What this deployment's own CDN distribution sends in `X-Origin-Verify`, which tells it from another customer's distribution at the same edges. The header is removed once read. Empty with `global.edgeProxies` set refuses every request from those ranges. It may be given as `sha256:<hex digest>`, so this service holds only the digest, and delivered as a file named by STS_EDGE_SECRET_FILE. |
| `http.keepAliveTimeoutS` | `STS_HTTP_KEEP_ALIVE_TIMEOUT_S` | `60` | yes — applied to each listener's server object at once | How long an HTTP listener keeps an idle connection open for the client's next request (node's own default is 5) — an HTTP/1.1 connection between requests, or an HTTP/2 one on which no frame has passed, which is then closed with a GOAWAY; pipelined requests are answered in order. Every HTTP listener inherits it unless it sets its own `listener<Id>.keepAliveTimeoutS` on Server configuration → Listeners (`-1` inherits). Behind a balancer, keep the balancer's idle timeout above it. It was `global.httpKeepAliveTimeoutS`, the main port's alone, until #429. See [TLS](tls.md). |
| `http.headersTimeoutS` | `STS_HTTP_HEADERS_TIMEOUT_S` | `0` | yes | How long a request's headers may take to arrive. `0` is the keep-alive timeout plus one second, and a value at or below the keep-alive is raised to that, so a connection reused at the last moment never meets one this end is closing. Per listener as `listener<Id>.headersTimeoutS`. |
| `http.maxRequestsPerSocket` | `STS_HTTP_MAX_REQUESTS_PER_SOCKET` | `0` | yes | How many requests one connection may carry before the listener closes it; `0` is no limit. Per listener as `listener<Id>.maxRequestsPerSocket`. |
| `http.maxConnections` | `STS_HTTP_MAX_CONNECTIONS` | `0` | yes | How many connections an HTTP listener holds at once; a connection past it is dropped. `0` is no limit. Per listener as `listener<Id>.maxConnections`. |
| `http.maxHeaderBytes` | `STS_HTTP_MAX_HEADER_BYTES` | `65536` | yes (per process) | How many bytes the request line and all the headers of one request may take together, cookies included, from `8192` to `65536`; a larger HTTP/1.1 request is answered `431`. The default leaves room for an access token and a DPoP proof signed with ML-DSA-87, about 18 KB together. An HTTP/2 request is held to the same limit, counted with 32 more bytes for each header, and its stream is refused past it. Until this is set, a `--max-http-header-size` in `NODE_OPTIONS` decides instead, for both protocols, and may be above `65536`; setting this, to its default included, ends that. Per listener as `listener<Id>.maxHeaderBytes`. |
| `http.http2` | `STS_HTTP_HTTP2` | `true` | yes — the next connection; an open one keeps its protocol | Whether every HTTPS listener — the main port, the protocol debugger's, and each custom listener — offers HTTP/2 when a client asks for it in the TLS handshake (ALPN). HTTP/1.1 is answered either way. Turn it off for a client or a balancer whose HTTP/2 misbehaves. Per listener as `listener<Id>.http2` (`inherit`, `on`, `off`) and a custom listener's `tls.http2`. The plain-HTTP revocation listener is HTTP/1.1 only. See [TLS](tls.md). |
| `http.http2MaxConcurrentStreams` | `STS_HTTP_HTTP2_MAX_CONCURRENT_STREAMS` | `100` | yes — the next connection, and an open one is sent the new value | How many requests one HTTP/2 connection may have open at once (`SETTINGS_MAX_CONCURRENT_STREAMS`, 1 to 1000); a stream past it is refused until one finishes. `100` is the smallest value RFC 9113 recommends; node's own is unbounded, which would let one connection carry the work of thousands. Per listener as `listener<Id>.http2MaxConcurrentStreams` (`-1` inherits) and a custom listener's `tls.http2MaxConcurrentStreams`. |
| `global.proxyProtocol` | `STS_PROXY_PROTOCOL` | `off` | **restart** — installed on each listener when it binds | `v2` reads a HAProxy PROXY protocol version 2 header at the front of every connection to the main port, 389, 636, the KDC's TCP 88 (not UDP), the debugger and 8082 **before TLS**, so the client's address reaches the rate limiter, LDAP and the request workers while TLS and mutual TLS still terminate on the node. A connection from `global.trustedProxies` must carry a valid header (a `LOCAL` one — a health check — keeps the balancer's address); any other address is closed, except this host's own, which is served plain. Version 1 is refused; the SPIFFE gRPC listeners are not covered. See [Behind an L4 load balancer](#behind-an-l4-load-balancer--the-proxy-protocol) above. |
| `global.proxyProtocolTimeoutMs` | `STS_PROXY_PROTOCOL_TIMEOUT_MS` | `30000` | yes | How long a trusted proxy may take to send its complete header before the connection is closed. |
| `global.publicBaseUrl` | `STS_PUBLIC_BASE_URL` | *(empty)* | yes | The scheme, host and port this service is reached at, as a client should name it — `https://idp.example.com`, with no path. **Empty reads it off each request**, which lets one process answer correctly under every name it is reached by. Set, it is the base of every issuer, metadata URL, redirect and origin this service builds, whatever `Host` header a request carried — what a deployed identity provider wants — and it beats `global.trustProxy`. A trust realm's path prefix is still appended. |
| `global.mtlsBaseUrl` | `STS_MTLS_BASE_URL` | *(empty)* | yes | The https origin — scheme and host, no path, default port 443 omitted — where a client presents a certificate (#1342). **Empty** leaves RFC 8705's `mtls_endpoint_aliases` on the public issuer, except when `global.edgeProxies` is set and no custom listener asks for a certificate: then the two certificate client-authentication methods and `tls_client_certificate_bound_access_tokens` are omitted (`STS-TLS-0092`, logged once). Set, every RFC 8705 alias uses this origin plus the realm prefix: token, revocation, introspection, PAR and userinfo, and device authorization, CIBA and grant management where they are on (#2478). **It is the service's, never one realm's**: a realm override is refused (`STS-CORE-0015`), and one stored by an earlier 1.2.0 development build is left in the store, not read (`STS-CORE-0008`). While it is set, `global.publicBaseUrl` and `oauth2.issuer` cannot be emptied so that nothing pins the issuer, or pinned on its host (`STS-TLS-0100`). The issuer stays the public name. A custom listener that asks for a certificate still wins. The host must differ from the pinned issuer, be listed in `tls.hostnames`, and be a door that asks for a certificate; a refused write stores nothing (`STS-TLS-0091`). It does not widen the sign-on cookie. The browser certificate control still requires `certSignIn.handoff`. See [Presenting a client certificate](cdn.md#presenting-a-client-certificate). |
| `global.corsOrigins` | `STS_CORS_ORIGINS` | *(empty)* | yes | Origins CORS treats as this deployment's OWN, comma-separated — allowed on every path whichever client a request names, beside this service's listeners, `global.publicBaseUrl` and the embedded debugger. **Empty adds none**; every other origin must be listed in an application's `appCorsOrigin`. A value that is not an origin is ignored and logged. |
| `global.logLevel` | `STS_LOG_LEVEL` | `info` | yes | debug is the useful level for a service whose job is to show what it did: every endpoint call, and every token and assertion both before and after it was signed. |
| `workers.readYourWrite` | `STS_WORKERS_READ_YOUR_WRITE` | `session` | yes (per process — a realm may not carry it) | Whether a request worker catches up with writes made through the other workers before it serves. `session` (the default, #820): a request carrying a session cookie, the pool cookie or a sign-in flow in its address waits for the writes of earlier requests that carried the same, for every write of a request that carried none of them (a back channel writes what a browser then reads: a GNAP grant, a pushed request, a CIBA request), and for the front process's own; a request carrying none of them — SCIM, a management API call with a bearer token and no cookie — waits for every write answered before it, as `global` does. A refresh grant in a small form that names one refresh token waits for that token's earlier writes and for keyless writes, and not for another browser's; a refresh token this process did not read out of a token response counts as one of those keyless writes (#879). So a browser always sees its own writes and the keyless writes, and another browser's or another refresh token's only once the workers converge, half a second to a second; a console page shows another session's change after that. `global`: every request waits for every write answered before it — the behaviour before #820, tens of milliseconds a request under load. `off`: no request waits, and a caller can miss its own write (about one code exchange in five, measured). `true` means `session` and `false` means `off`. A surface pool (`workers.surfaceCount`) refuses to start with it off. |
| `workers.readBarrierTimeoutMs` | `STS_WORKERS_READ_BARRIER_TIMEOUT_MS` | `30000` | yes (per process — a realm may not carry it) | How long, in all, a request may wait for its request worker (or the front process, for a request it answers itself) to catch up with the writes answered before it, when `workers.readYourWrite` says it must. The worker is asked again every five seconds. Past this wait the request is refused with HTTP 503 and `Retry-After` (`STS-WORKER-0053`, `STS-WORKER-0054`; an LDAP, Kerberos or SPIFFE operation with its protocol's unavailable answer) rather than answered from a copy that may be stale. Until 2026-11-14 the wait was a fixed 5 s, after which the request was served from what the worker held. 1000 to 600000. |
| `workers.socketDir` | `STS_WORKERS_SOCKET_DIR` | *(empty)* | **restart** — the owner-only directory is created once, when the pool starts, and removed on the way out | Where the unix sockets request workers listen on are created. Empty means the system temporary directory. |
| `workers.startTimeoutMs` | `STS_WORKERS_START_TIMEOUT_MS` | `60000` | no — a worker reads it when it starts | How long a request or surface worker may take to bring its state up (the store, the keys, the minted rows, coordination) before the pool stops waiting for it. A worker past it is slow, not failed: it is left to finish and joins the pool when it is ready (#820). Only at four times this does it report it could not start; three such failures in a row and the pool stops forking until `workers.giveUpRetryMs`, then tries one worker; until it is up, the process holding the sockets answers everything, on one thread. Raise it where starts are slow — a realm key set every start re-certifies, a cold database (#311). |
| `workers.giveUpRetryMs` | `STS_WORKERS_GIVE_UP_RETRY_MS` | `300000` | yes — read when a cool-down is armed | How long the pool waits after three workers in a row failed to start before it tries one worker again. The wait doubles after each attempt that also fails, and never grows past an hour. Until that worker reports ready, requests stay where the give-up put them. A worker that comes up clears the give-up and the rest of the pool is forked. `0` stays given up until this process restarts (#333). |
| `workers.requestCount` | `STS_WORKERS_REQUEST_COUNT` | `1` | **restart** — the pool is forked before the listener binds, and the check that refuses to dispatch without a coordinating store runs once, there | How many worker THREADS requests are handled in, so that the thread holding the sockets is doing request and response I/O and not running handlers. |
| `workers.heapLimitMb` | `STS_WORKERS_HEAP_LIMIT_MB` | `0` (derive) | **restart** — V8 reads it when a process starts | The V8 old-space limit of the front thread (`--max-old-space-size`) and of every request worker thread (its `resourceLimits`); each is also given a 48 MiB young generation. `-1` turns it off: no limit is applied, but the memory report still works. A value above 0 is the old-space limit in MiB. `0` derives it from the container: (memory limit − 15 % headroom, at least 256 MiB) ÷ (1 + `workers.requestCount` + `workers.surfaceCount`) − 48 MiB, and never less than 192 MiB. The limit is read from cgroup v2, then cgroup v1, then the ECS task metadata endpoint, and with no visible limit nothing is set. The front process restarts itself with the flag before it loads anything. A worker that runs out of heap is reported as `STS-WORKER-0046`, and one the kernel's OOM killer ends as `STS-WORKER-0047`. |
| `workers.startConcurrency` | `STS_WORKERS_START_CONCURRENCY` | `0` | **restart** — the pool forks its workers when the process starts | How many request workers, of the protocol and hosted-surface pools together, may be starting at the same time. The next is forked when one reports ready or fails. `0` decides from memory: the first worker starts alone and what its start added to the process is measured, and the rest start as many at once as the room under the container's limit (or, with none, the available memory) holds at one and a half starts each, keeping 15% and at least 256 MiB back (#639). A number from 1 up is a fixed width; `1` starts them one after another, as every start did before #639. The listener binds once the first worker of each pool has settled. A replacement for a worker that died waits its turn the same way. |
| `workers.dispatch` | `STS_WORKERS_DISPATCH` | `*` | **restart** — dispatching is REFUSED at startup unless this process is coordinating, and that check runs once, before the listener binds — anything named afterwards would be dispatched without it having run at all | A comma-separated list of what goes to a request worker instead of being handled in the process that owns the sockets. An entry is one of three things and says which by its shape: - a \*\*path prefix\*\*, which begins with a slash — "/scim/v2,/admin-api". |
| `workers.fanout` | `STS_WORKERS_FANOUT` | `/scim,/xacml,/admin-api,/account-api` | **restart** — the workers this spreads requests across are forked before the listener binds | A comma-separated list of path prefixes that go to the least-loaded request worker instead of being stuck to the session or flow they belong to. |
| `workers.surfaceCount` | `STS_WORKERS_SURFACE_COUNT` | `0` | **restart** — the pool is forked before the listener binds, and the checks that refuse it without coordination and without read-your-write run once, there | How many worker threads are kept for this service's OWN two hosted surfaces — the admin console and the user portal, or whatever workers.surfaces names — separately from the workers.requestCount workers that run the protocols. |
| `workers.surfaces` | `STS_WORKERS_SURFACES` | `/admin,/portal` | **restart** — the pool that answers these is forked before the listener binds | A comma-separated list of path prefixes that go to the hosted-surface workers (workers.surfaceCount) instead of the protocol workers. Matched after the realm segment is removed and at a segment boundary, so /admin covers /realm/acme/admin/users and does NOT cover /admin-api — the management API is a machine's door and stays with the protocols by default, so that a bulk load through it cannot hold the console. |
| `workers.batch` | `STS_WORKERS_BATCH` | `/scim,/admin/signals/receive,/portal/signals/receive,/report/signals/receive` | yes (per process — a realm may not carry it) | Path prefixes that are **batch traffic** when requests are dispatched to request workers: routed only to a share of each pool's workers and held to a number in flight, so a bulk load cannot take every worker. Empty turns the lane off. |
| `workers.batchWorkerShare` | `STS_WORKERS_BATCH_WORKER_SHARE` | `50` | yes (per process) | The percentage of a pool's workers batch traffic may use — at least one, and one fewer than the pool below 100. A request already bound to a worker (a write to one SCIM resource) keeps it. |
| `workers.batchConcurrency` | `STS_WORKERS_BATCH_CONCURRENCY` | `8` | yes (per process) | Batch requests in flight per lane worker, per pool; the rest wait in the front process in order. `0` keeps the lane and removes the cap. |
| `workers.batchQueueLimit` | `STS_WORKERS_BATCH_QUEUE_LIMIT` | `5000` | yes (per process) | How many batch requests may wait; past it they are answered 503 with Retry-After. |
| `workers.batchQueueTimeoutS` | `STS_WORKERS_BATCH_QUEUE_TIMEOUT_S` | `60` | yes (per process) | A batch request that waited this long is answered 503 with Retry-After. |
| `workers.maxSockets` | `STS_WORKERS_MAX_SOCKETS` | `64` | **restart** — each worker's connection agent is built when it is forked | How many connections the front process may have open to ONE request worker at a time. Past it a dispatched request waits for a connection rather than opening another, so the front process cannot have an unbounded number of connections open to a worker that is one thread. |

### GNAP

The Grant Negotiation and Authorization Protocol (RFC 9635) and its resource
server connections (RFC 9767), drawn on `/admin/gnap`. Every row is settable per
trust realm. [GNAP](gnap.md) says what each one changes on the wire.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `gnap.enabled` | `STS_GNAP_ENABLED` | `true` | yes | Off makes every /gnap endpoint, the RS-facing discovery document and the resource-owner pages answer that GNAP is turned off in this realm. |
| `gnap.accessTokenFormat` | `STS_GNAP_ACCESS_TOKEN_FORMAT` | `jwt-signed` | yes | The RFC 9767 token format issued when nothing more specific decides. |
| `gnap.accessTokenSigningAlg` | `STS_GNAP_ACCESS_TOKEN_SIGNING_ALG` | `default` | yes | The JWS algorithm of the `jwt-signed` and `jwt-encrypted` access tokens (#2694). `default` is the realm's default algorithm, as before; any asymmetric JWS algorithm may be chosen. `GET /gnap/keys` names the `alg` and `kid` that sign. A post-quantum choice needs `keys.postQuantumSigning` on; with it off the realm's default signs. |
| `gnap.tokenFormats` | `STS_GNAP_TOKEN_FORMATS` | `jwt-signed,jwt-encrypted,macaroon,biscuit,zcap` | yes | RFC 9767 section 3.1's token_formats_supported. |
| `gnap.zcapCryptosuite` | `STS_GNAP_ZCAP_CRYPTOSUITE` | `mldsa44-jcs-2024` | yes | The Data Integrity proof a zcap token is signed with, and the only one accepted back. `mldsa44-jcs-2024` by default. `eddsa-jcs-2022` stays selectable, as do `slhdsa128-jcs-2024` and `Ed25519Signature2020`. **Warning:** `Ed25519Signature2020` is for compatibility only — it signs the RDF canonicalization rather than the JSON, and cannot be verified without a JSON-LD processor ([GNAP](gnap.md)). |
| `gnap.accessTokenLifetimeS` | `STS_GNAP_ACCESS_TOKEN_LIFETIME_S` | `3600` | yes | The expires_in of every access token, and the exp of the formats that carry one. |
| `gnap.grantLifetimeS` | `STS_GNAP_GRANT_LIFETIME_S` | `86400` | yes | How long a grant lives, separate from the access token lifetime: past it the grant cannot be continued, modified or have a token rotated, no token issued under it expires later, and it is finalized as expired. |
| `gnap.interactionLifetimeS` | `STS_GNAP_INTERACTION_LIFETIME_S` | `600` | yes | How long the interaction start URIs and user codes of a pending grant stay usable (RFC 9635 section 3.3's expires_in). |
| `gnap.continueWaitS` | `STS_GNAP_CONTINUE_WAIT_S` | `5` | yes | The wait of every continuation response. |
| `gnap.maxPolls` | `STS_GNAP_MAX_POLLS` | `60` | yes | How many continuation polls a pending grant accepts before it is finalized with too_many_attempts (section 5.2). |
| `gnap.signatureMaxAgeS` | `STS_GNAP_SIGNATURE_MAX_AGE_S` | `300` | yes | How far a key proof's created time may be from now, either way (sections 7.3.1, 7.3.3 and 7.3.4). |
| `gnap.replayCacheSize` | `STS_GNAP_REPLAY_CACHE_SIZE` | `10000` | yes | How many live signed GNAP requests (JWS proofs and HTTP message signature nonces) a trust realm remembers, each for twice gnap.signatureMaxAgeS. |
| `gnap.interactionStartModes` | `STS_GNAP_INTERACTION_START_MODES` | `redirect,app,user_code,user_code_uri` | yes | Section 9's interaction_start_modes_supported. |
| `gnap.finishMethods` | `STS_GNAP_FINISH_METHODS` | `redirect,push` | yes | Section 9's interaction_finish_methods_supported. |
| `gnap.keyProofs` | `STS_GNAP_KEY_PROOFS` | `httpsig,mtls,jwsd,jws` | yes | Section 9's key_proofs_supported. |
| `gnap.mtlsTrust` | `STS_GNAP_MTLS_TRUST` | `auto` | yes | How a key proved by mutual TLS is trusted (RFC 9635 sections 7.3.2 and 11.4): `pki` — a chain to the client truststore, the revocation check, and a certificate bound to the client's entry (issued to it here, or matching its one `oauthTlsClientAuth*` subject) — or `pinned` — the certificate the key names, self-signed allowed. A revoked certificate is refused in both. `auto` is `pki` in product and `pinned` in development. **Warning:** `pinned` gives up chain validation and rotation at the certificate authority. An application's `gnapMtlsTrust` may be stricter, never weaker. |
| `gnap.subIdFormats` | `STS_GNAP_SUB_ID_FORMATS` | `opaque,iss_sub,email,account,uri,phone_number,aliases` | yes | Section 9's sub_id_formats_supported, in RFC 9493's own spellings. |
| `gnap.assertionFormats` | `STS_GNAP_ASSERTION_FORMATS` | `id_token,saml2` | yes | Section 9's assertion_formats_supported: an OpenID Connect ID Token and a SAML 2.0 assertion, built by the same code the OIDC and SAML families use. |
| `gnap.assertionMaxAgeS` | `STS_GNAP_ASSERTION_MAX_AGE_S` | `300` (`0` in product unless set) | yes | Section 2.4 lets an AS "accept a recently expired assertion in order to help bootstrap a new session". An assertion this realm signed is accepted as a user hint for this long past its exp. In product mode no grace is given unless an operator sets a value. |
| `gnap.keyRotation` | `STS_GNAP_KEY_ROTATION` | `true` | yes | Section 9's key_rotation_supported, and section 6.1.1. |
| `gnap.tokenManagement` | `STS_GNAP_TOKEN_MANAGEMENT` | `true` | yes | Whether access tokens carry a manage URI and management token (section 6). |
| `gnap.bearerTokens` | `STS_GNAP_BEARER_TOKENS` | `true` | yes | Off refuses the bearer flag with invalid_flag for every client (section 2.1.1). |
| `gnap.durableTokens` | `STS_GNAP_DURABLE_TOKENS` | `false` | yes | Section 3.2.1's durable flag: a token survives the grant being modified. |
| `gnap.revokeOnModify` | `STS_GNAP_REVOKE_ON_MODIFY` | `true` | yes | Section 5.3: "The AS MAY revoke previously issued access tokens after a modification has occurred" — unless they were issued durable. |
| `gnap.instanceIds` | `STS_GNAP_INSTANCE_IDS` | `true` | yes | Section 3.5: a client that sent its key by value is handed an instance_id it can send by reference next time. |
| `gnap.unregisteredInstances` | `STS_GNAP_UNREGISTERED_INSTANCES` | `true` | yes | Sections 2.3 and 2.3.3: a key no application registers is accepted as an instance of the registered GNAP client its class_id names, when that client lists a registered gnapFinishUri — how a browser application, which makes a key per browser, signs people in. Such an instance never skips the approval page. Off: an unregistered key is refused in product (#1216). |
| `gnap.continueAfterApproval` | `STS_GNAP_CONTINUE_AFTER_APPROVAL` | `true` | yes | Whether an approved grant's response carries a continue member, so the client can modify (section 5.3) or revoke (section 5.4) it later. |
| `gnap.consentRequired` | `STS_GNAP_CONSENT_REQUIRED` | `true` | yes | Off approves every interactive grant as soon as the resource owner has signed in, with no approval page. |
| `gnap.rememberApprovals` | `STS_GNAP_REMEMBER_APPROVALS` | `true` | yes | Write what a resource owner approved into the consent register on their own entry (as gnap:<digest> values), so the same rights are not asked for again. |
| `gnap.ownerApproval` | `STS_GNAP_OWNER_APPROVAL` | `false` | yes | Sections 1.4 and 2.4: a request naming a person who is not at the approval page, or offering no interaction, waits for that person on `/portal/ciba` (with a mail notice) while the client polls. Off: `unknown_user`, or refused. Replaced `gnap.allowCrossUser` (#432). |
| `gnap.ownerApprovalLifetimeS` | `STS_GNAP_OWNER_APPROVAL_LIFETIME_S` | `600` | yes | Seconds an absent owner has to answer before the grant is finalized as rejected. |
| `gnap.ownerApprovalMaxPending` | `STS_GNAP_OWNER_APPROVAL_MAX_PENDING` | `5` | yes | The most grants that may wait for one person at once. |
| `gnap.userCodeLength` | `STS_GNAP_USER_CODE_LENGTH` | `8` | yes | Section 3.3.3: RECOMMENDED between six and eight characters. |
| `gnap.unknownAccessReferences` | `STS_GNAP_UNKNOWN_ACCESS_REFERENCES` | `accept` | yes | What an access reference string (section 8.1) that names no registered resource set, and is not in the client's gnapAllowedAccess, does: carried onto the token as it stands, or refused with request_denied. |
| `gnap.introspection` | `STS_GNAP_INTROSPECTION` | `true` | yes | RFC 9767 section 3.3. |
| `gnap.resourceRegistration` | `STS_GNAP_RESOURCE_REGISTRATION` | `true` | yes | RFC 9767 section 3.4. |
| `gnap.tokenDerivation` | `STS_GNAP_TOKEN_DERIVATION` | `true` | yes | RFC 9767 section 4: a resource server presents a token it was given as existing_access_token and receives a token for a downstream resource server. |
| `gnap.maxDerivationDepth` | `STS_GNAP_MAX_DERIVATION_DEPTH` | `2` | yes | How many resource servers a derived token's actor chain (act) may name: each RFC 9767 section 4 derivation adds the deriving resource server, and a derivation past this depth is refused (request_denied) in every mode. |
| `gnap.pushFinish` | `STS_GNAP_PUSH_FINISH` | `true` | yes | Section 4.2.2: an HTTP POST to a URI the CLIENT supplied. |
| `gnap.pushAllowHttp` | `STS_GNAP_PUSH_ALLOW_HTTP` | `false` | yes | Push to a plain http finish URI: any host in development, loopback only in product (RFC 9635 section 2.5.2.1). |
| `gnap.pushSkipTlsVerification` | `STS_GNAP_PUSH_SKIP_TLS_VERIFICATION` | `false` | yes | **Development only.** Push to an https URI without verifying its certificate. Product ignores it (`STS-GNAP-0720`) and refuses to set it (`STS-CORE-0103`). |
| `gnap.pushCaFile` | `STS_GNAP_PUSH_CA_FILE` | `` | yes | A PEM file of CA certificates a push listener may chain to, beside node's store. |
| `gnap.pushAllowedHosts` | `STS_GNAP_PUSH_ALLOWED_HOSTS` | `` | yes | Host names a push finish may go to. |
| `gnap.pushTimeoutMs` | `STS_GNAP_PUSH_TIMEOUT_MS` | `5000` | yes | How long a push interaction finish may take. |
| `gnap.jweEnc` | `STS_GNAP_JWE_ENC` | `A256GCM` | yes | The enc of a jwt-encrypted token encrypted to a resource server's own key. |
| `gnap.accessTokenCertificateHeader` | `STS_GNAP_ACCESS_TOKEN_CERTIFICATE_HEADER` | `x5u` | yes | Whether a GNAP access token in the jwt-signed or jwt-encrypted format names the certificate chain of the key that signed it — on the JWS in both, never on the JWE around jwt-encrypted, which is encrypted to a resource server's key or a secret. |
| `gnap.ownerLookupCacheS` | `STS_GNAP_OWNER_LOOKUP_CACHE_S` | `60` | yes | How long the owner a resource server's gnapOwnerLookupUri named for an identifier is held before it is asked again (#432 phase 5): a grant asks at its request, on its approval page and at issue. A failed lookup is never held. 0 asks every time; a longer one keeps a former owner able to approve for that long after the resource server says otherwise. |
| `gnap.caepEvents` | `STS_GNAP_CAEP_EVENTS` | `true` | yes | A grant or token revoked sends session-revoked, and a grant modified onto different access sends token-claims-change, to every stream that takes them. |
| `gnap.scopedSignals` | `STS_GNAP_SCOPED_SIGNALS` | `true` | yes | A Shared Signals stream owned by a GNAP client application with a finish URI carries events only about people who approved a grant to that application. A stream owned by a GNAP resource server hears only `session-revoked` for the GNAP tokens and grants audienced to it (#432). |

### ACME

Automatic Certificate Management Environment (RFC 8555), drawn on `/admin/acme`. Every row is settable per trust realm. [ACME](acme.md) says what each one changes on the wire.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `acme.enabled` | `STS_ACME_ENABLED` | `true` | yes | Off makes every /enroll/acme endpoint answer that ACME is turned off in this realm (HTTP 503, an RFC 7807 serverInternal problem naming the setting). |
| `acme.allowedProfiles` | `STS_ACME_ALLOWED_PROFILES` | `tls-server,tls-client,tls-server-client,digital-signature,key-encipherment,code-signing,email,timestamping,smartcard-logon` | yes | The /admin/pki profiles an order may name in its `profile` member (draft-ietf-acme-profiles) and the directory advertises. |
| `acme.defaultProfile` | `STS_ACME_DEFAULT_PROFILE` | `tls-client` | yes | Most ACME clients never name a profile. An order naming none whose identifiers are all dns or ip is issued tls-server when acme.allowedProfiles holds it; every other such order is issued this. |
| `acme.certificateLifetimeDays` | `STS_ACME_CERTIFICATE_LIFETIME_DAYS` | `90` | yes | The validity of a certificate issued at finalize, shortened to the ACME Issuing CA's own notAfter. |
| `acme.maxRequestBytes` | `STS_ACME_MAX_REQUEST_BYTES` | `65536` | yes | A flattened JWS larger than this is refused (HTTP 413) before it is parsed. |
| `acme.attemptsPerIdentity` | `STS_ACME_ATTEMPTS_PER_IDENTITY` | `30` | yes | Refused requests one account (or EAB key id) may make in one web-security window before ACME answers rateLimited. |
| `acme.attemptsPerAddress` | `STS_ACME_ATTEMPTS_PER_ADDRESS` | `120` | yes | Refused requests one client address may make in one web-security window before ACME answers rateLimited. |
| `acme.nonceLifetimeS` | `STS_ACME_NONCE_LIFETIME_S` | `300` | yes | How long a Replay-Nonce may wait before it is presented. |
| `acme.maxSpentNonces` | `STS_ACME_MAX_SPENT_NONCES` | `10000` | yes | Spent nonces a realm remembers; a history full of live ones answers the next request `badNonce` rather than forget one. **At the default that is about 33 requests a second, sustained; past it every ACME request in the realm is refused until nonces expire.** Raise it for a busier realm. |
| `acme.orderLifetimeS` | `STS_ACME_ORDER_LIFETIME_S` | `86400` | yes | How long an order stays pending or ready before it expires with its authorizations. |
| `acme.eabLifetimeS` | `STS_ACME_EAB_LIFETIME_S` | `604800` | yes | How long an EAB key issued on the console, through /admin-api or on the user portal may wait before it binds an account. |
| `acme.minAccountRsaBits` | `STS_ACME_MIN_ACCOUNT_RSA_BITS` | `2048` (`3072` in product) | yes | The smallest RSA key an ACME account may register or sign with. Nothing under 2048 is accepted. Set it to 2048 to keep the RSA-2048 account keys many clients use, without lowering `keys.peerRsaMinBits` for every other peer key. Both the account registration and the account signature are held to this number. |

### EST

Enrollment over Secure Transport (RFC 7030), drawn on `/admin/est`. Every row is settable per trust realm. [EST](est.md) says what each one changes on the wire.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `est.enabled` | `STS_EST_ENABLED` | `true` | yes | Off makes every /.well-known/est endpoint answer 503 in this realm. |
| `est.allowedProfiles` | `STS_EST_ALLOWED_PROFILES` | `tls-server,tls-client,tls-server-client,digital-signature,key-encipherment,code-signing,email,timestamping,smartcard-logon,device` | yes | The /admin/pki profiles an EST label may name (/.well-known/est/<profile>/…), and `device` — a certificate issued to a DEVICE entry (#164). The five CA, OCSP and KDC profiles are never issued over an enrollment protocol. |
| `est.defaultProfile` | `STS_EST_DEFAULT_PROFILE` | `tls-client` | yes | What /.well-known/est/simpleenroll issues, with no label. |
| `est.certificateLifetimeDays` | `STS_EST_CERTIFICATE_LIFETIME_DAYS` | `365` | yes | The validity of an EST certificate, shortened to the EST Issuing CA's own notAfter. |
| `est.maxRequestBytes` | `STS_EST_MAX_REQUEST_BYTES` | `65536` | yes | A PKCS#10 body larger than this is refused (HTTP 413) before it is decoded. |
| `est.attemptsPerIdentity` | `STS_EST_ATTEMPTS_PER_IDENTITY` | `10` | yes | Refused authentications or enrollments one username, client_id or certificate may make in one web-security window before EST answers 429. |
| `est.attemptsPerAddress` | `STS_EST_ATTEMPTS_PER_ADDRESS` | `60` | yes | Refused requests one client address may make in one web-security window before EST answers 429. |
| `est.basicAuthentication` | `STS_EST_BASIC_AUTHENTICATION` | `true` | yes | A person's directory password or an application's client_id and client_secret (RFC 7030 section 3.2.3). |
| `est.certificateAuthentication` | `STS_EST_CERTIFICATE_AUTHENTICATION` | `true` | yes | A client certificate THIS REALM issued, verified to its Intermediate and mapped to its entry by the urn:sts:person:, urn:sts:sa: (a service account) or urn:sts:application: name in it (RFC 7030 section 3.3.2). |
| `est.serverKeyGeneration` | `STS_EST_SERVER_KEY_GENERATION` | `true` | yes | Whether this service generates the key pair (RFC 7030 section 4.4) — the one enrollment path in which it holds a private key, which it then keeps, sealed, on the entry the certificate names. |

### SCEP

The Simple Certificate Enrolment Protocol (RFC 8894), drawn on `/admin/scep`. Every row is settable per trust realm. [SCEP](scep.md) says what each one changes on the wire.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `scep.enabled` | `STS_SCEP_ENABLED` | `true` | yes | Off makes every /enroll/scep request answer 503 in this realm. |
| `scep.allowInProduct` | `STS_SCEP_ALLOW_IN_PRODUCT` | `false` | yes | Product mode only. On, /enroll/scep answers in product mode. Off, the default, it answers 503. WARNING: RFC 8894 requires RSAES-PKCS1-v1.5 and AES-CBC, which ASVS 5.0.0 requirements 11.3.1 and 11.3.2 do not accept, so turn this on only for devices that speak nothing newer. |
| `scep.allowedProfiles` | `STS_SCEP_ALLOWED_PROFILES` | `tls-server,tls-client,tls-server-client,digital-signature,key-encipherment,code-signing,email,timestamping,smartcard-logon,device` | yes | The /admin/pki profiles a challenge password may be issued for, and `device` — a certificate issued to a DEVICE entry (#164). The five CA, OCSP and KDC profiles are never issued over an enrollment protocol. |
| `scep.defaultProfile` | `STS_SCEP_DEFAULT_PROFILE` | `tls-client` | yes | The profile preselected when a challenge password is made. |
| `scep.certificateLifetimeDays` | `STS_SCEP_CERTIFICATE_LIFETIME_DAYS` | `365` | yes | The validity of a SCEP certificate, shortened to the SCEP Issuing CA's own notAfter. |
| `scep.maxRequestBytes` | `STS_SCEP_MAX_REQUEST_BYTES` | `262144` | yes | A pkiMessage larger than this — POSTed, or base64 in the GET binding's message parameter — is refused before it is decoded. |
| `scep.attemptsPerIdentity` | `STS_SCEP_ATTEMPTS_PER_IDENTITY` | `10` | yes | Refused PKIOperations one challenge id may cause in one web-security window before SCEP answers 429. |
| `scep.attemptsPerAddress` | `STS_SCEP_ATTEMPTS_PER_ADDRESS` | `60` | yes | Refused requests one client address may make in one web-security window before SCEP answers 429. |
| `scep.challengeLifetimeS` | `STS_SCEP_CHALLENGE_LIFETIME_S` | `3600` | yes | How long a challenge password may wait before it is redeemed. |
| `scep.raKeyAlgorithm` | `STS_SCEP_RA_KEY_ALGORITHM` | `rsa-2048` (`rsa-3072` in product) | yes | SCEP encrypts the request to the RA with RSA key transport (RFC 8894 section 3.1), so the RA certificate is RSA whatever the SCEP Issuing CA is. |

### Web security

Sessions, the sign-in clocks, this service's own OpenID Connect client, and
passwords.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `security.fileRoots` | `STS_SECURITY_FILE_ROOTS` | `/etc/ssl,/etc/pki,/usr/share/ca-certificates,/usr/local/share/ca-certificates,/run/secrets,/var/run/secrets,/etc/sts` | no | Product mode only. A comma-separated list of absolute directories. A file an administrator names in a setting or a request (a CA file, a SPIFFE token or key file, a Sigstore file, a mail certificate or key) is read only if its real path, after following symbolic links, is inside one of them. It is set in the environment or the appconfig file and cannot be changed through the console or the API, so that an administrator's request cannot widen it. WARNING: adding / or another broad directory means ASVS 5.0.0 requirement 5.3.2 is not met. |
| `security.allowUnscopedPeople` | `STS_SECURITY_ALLOW_UNSCOPED_PEOPLE` | `false` | yes | Product mode only. Off, the default, somebody authenticated to /scim/v2 or Shared Signals by a scheme that carries no scope, such as HTTP Basic or the session cookie, needs Admin Read to read and Admin Write to write. On, any authenticated person may. WARNING: on, ASVS 5.0.0 requirements 8.2.1 and 8.2.2 are not met, because any person could change any account. Use OAuth scopes for provisioning clients instead. |
| `admin.logBootstrapPassword` | `STS_ADMIN_LOG_BOOTSTRAP_PASSWORD` | `false` | yes | Product mode only. Off, the default, the password generated for the first administrator is written to the file bootstrap-admin-password in persistence.dataDir, readable only by this service, and the log says where. A trust realm's file adds a hyphen and the realm id to that name. A later start deletes a file once the password in it no longer opens its account. On, it is written to the service log instead. WARNING: on, ASVS 5.0.0 requirement 16.2.5 is not met, because a credential reaches the log. |
| `security.freeFormCredentials` | `STS_SECURITY_FREE_FORM_CREDENTIALS` | `block` | yes | What the management, account, sign-in and report APIs do with an answer that relays a value whose shape is not this service's, such as a partner's metadata or a JWK Set, when that value holds a member named like a credential (`password`, `client_secret`, `private_key`, `refresh_token`, in any spelling, holding a string that is not a mask such as `(withheld)`) or a private JWK member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, AKP's `priv`, or `k` of an `oct` key). `block`, the default: the answer is not sent, the caller gets 500, and the log records STS-API-0149 with the member's name, never its value. `log`: the answer is sent and the same line is logged. Either way the request's audit row carries the code. See [the management API](management-api.md#every-answer-matches-the-document). |
| `oauth2.allowConfidentialWithoutPkce` | `STS_OAUTH2_ALLOW_CONFIDENTIAL_WITHOUT_PKCE` | `false` | yes | Product mode only. Off, the default, an authorization request with no code_challenge is refused for every client. On, a confidential client may omit it and the request is only logged. WARNING: on, ASVS 5.0.0 requirement 10.4.6 is not met. |
| `security.passwordContextWords` | `STS_SECURITY_PASSWORD_CONTEXT_WORDS` | *(empty)* | yes | Extra words a new password may not contain, such as your organization, product, project or department names. Comma separated. The service name and the realm's name and domain are always refused. A word needs at least four letters, and the check ignores case and common letter swaps such as 0 for o. |
| `oauth2.refreshTokenMaxChainS` | `STS_OAUTH2_REFRESH_TOKEN_MAX_CHAIN_S` | *(0; 2592000 in product)* | yes | The absolute limit on a grant renewed by refresh tokens, counted from the first one. Once it passes the person signs in again, however often the client refreshed. 0 means no limit, which is the development default. Product mode defaults to 30 days. |
| `federation.allowUntypedLogoutToken` | `STS_FEDERATION_ALLOW_UNTYPED_LOGOUT_TOKEN` | `false` | yes | Off, the default, product mode accepts a partner's Logout Token only if it is typed logout+jwt. On, a token typed jwt or carrying no type is accepted too, for a partner that does not send the type. The OpenID specification only recommends it. |
| `account.recentAuthMinutes` | `STS_ACCOUNT_RECENT_AUTH_MINUTES` | *(0; 15 in product)* | yes | How recently somebody must have signed in to change how a person signs in. On the portal: their second factors, recovery codes, passkeys, app passwords, certificates, signing keys, self-issued IDs, email address or a wallet credential offer; they are sent to sign in again first. For an administrator: changing a person's password, second factor, passkey, recovery codes, email address or app passwords through the console or `/admin-api`, which answers RFC 9470's `insufficient_user_authentication`. The same applies to an administrator granting or removing a role, creating, changing or removing a trust realm, acting on the PKI, the signing keys, the key-encryption key or the secret push destinations, and changing any setting (#2161); and to changing an application, a federation relationship, a SAML service provider, an access policy, a group, a named policy, the claims a token carries, or anything else that decides who can sign in, what they are issued or where it goes (#2247). 0 means it is not asked, which is the development default. Product mode defaults to 15. |
| `account.writesPerSubject` | `STS_ACCOUNT_WRITES_PER_SUBJECT` | *(0; 300 in product)* | yes | How many changes one signed-in person may make to their own account through `/account-api` (the portal) in an `account.writeWindowS` window: profile edits, credentials enrolled or removed, consents withdrawn, device changes. Counted by the token's subject, not by address, so people behind one address do not share it. Past it a write is refused with 429 and `Retry-After` until the window passes; reading the account goes on. 0 means no limit, which is the development default. Product mode defaults to 300. |
| `account.writeWindowS` | `STS_ACCOUNT_WRITE_WINDOW_S` | `600` | yes | The window `account.writesPerSubject` is counted in, in seconds. A fixed window, as every rate limit here is. |
| `account.burstWritesPerSubject` | `STS_ACCOUNT_BURST_WRITES_PER_SUBJECT` | *(0; 20 in product)* | yes | How many changes one signed-in person may make to their own account through `/account-api` in an `account.burstWindowS` window, beside `account.writesPerSubject`: the bound on how fast, where that one is the bound on how many. Past it a write is refused with 429 and `Retry-After` for the few seconds left. It applies only while `account.writesPerSubject` is on. 0 means no burst bound, which is the development default. Product mode defaults to 20. |
| `account.burstWindowS` | `STS_ACCOUNT_BURST_WINDOW_S` | `10` | yes | The window `account.burstWritesPerSubject` is counted in, in seconds. A fixed window, as every rate limit here is. A value longer than `account.writeWindowS` is counted as that window. |
| `account.dormantAfterDays` | `STS_ACCOUNT_DORMANT_AFTER_DAYS` | `365` | yes | Directory > Account review lists a person who has not signed in, redeemed a refresh token, come back to a sign-on session, continued a GNAP grant or renewed a Kerberos ticket for this many days. A person not seen active since 1.2.0 is counted from their last multi-factor sign-in or their creation. Listing deletes nothing. |
| `account.disabledReviewAfterDays` | `STS_ACCOUNT_DISABLED_REVIEW_AFTER_DAYS` | `90` | yes | Directory > Account review lists an account disabled for more than this many days. Listing deletes nothing. |
| `account.deleteDormantAfterDays` | `STS_ACCOUNT_DELETE_DORMANT_AFTER_DAYS` | `0` | yes | 0, the default, never deletes anybody. Above 0, a daily job deletes an account that has been on the dormant or disabled list for this many days more, through the administrator's delete, never a service account, anybody holding a session or a token, the bootstrap administrator or the last holder of a console role, nor (unless `account.deleteIncludes` names them) an administrator or a person SCIM or a partner provisioned, and audits each. Time before the service recorded activity is not counted. |
| `account.deleteIncludes` | `STS_ACCOUNT_DELETE_INCLUDES` | empty | yes | Who the delete job may delete besides ordinary people: any of `administrators`, `scim`, `federated`. Empty, the default, leaves console administrators and SCIM- and partner-provisioned people listed but never deleted. |
| `persistence.allowDefaultDatabasePassword` | `STS_PERSISTENCE_ALLOW_DEFAULT_DATABASE_PASSWORD` | `false` | yes | Off, the default, product mode will not start with a well-known database password, such as the shipped compose file's sts_app, or a password equal to the user name. On, it starts anyway. Use it only for a test stack. |
| `authn.sessionsEndedBefore` | `STS_AUTHN_SESSIONS_ENDED_BEFORE` | `0` | yes | Set by End every session on the Sessions page. A sign-on session started before this instant, in milliseconds since 1970, has ended. 0 means none has. The default realm's value counts in every realm. |
| `oauth2.consentAlwaysForPublicClients` | `STS_OAUTH2_CONSENT_ALWAYS_FOR_PUBLIC_CLIENTS` | `false` (`true` in product) | yes | A public client cannot prove who it is, so a person is asked every time it requests access, whatever they answered before. This service's own applications are not asked. On by default in product mode. |
| `federation.maxPartnerAuthAgeS` | `STS_FEDERATION_MAX_PARTNER_AUTH_AGE_S` | `0` | yes | Refuses a federated sign-in whose partner says the person authenticated longer ago than this, using auth_time or AuthnInstant. While a limit is set, a partner that does not say when is refused. 0, the default, does not ask. |
| `security.requestsPerAddressPerMinute` | `STS_SECURITY_REQUESTS_PER_ADDRESS_PER_MINUTE` | *(0; 6000 in product)* | yes | A ceiling on all requests from one address, per process. It is a brake on abuse, separate from the limits on credential attempts. 0 means no ceiling, which is the development default. Product mode defaults to 6000. Behind a proxy, set global.trustedProxies so that addresses are read correctly. |
| `security.pbes2MinIterations` | `STS_SECURITY_PBES2_MIN_ITERATIONS` | *(1000; 600000 in product)* | yes | A JWE encrypted to a password (PBES2, RFC 7518 section 4.8) names its own iteration count, and one below this is refused before anything is derived. Product mode defaults to 600000, OWASP's figure for PBKDF2-HMAC-SHA256; development to RFC 7518's recommended 1000. A sender using a library's smaller default is refused in product until this is lowered. The key is derived on libuv's thread pool, never on the event loop, and above 600000 iterations is refused. |
| `audit.allowPlainSyslog` | `STS_AUDIT_ALLOW_PLAIN_SYSLOG` | `false` | yes | Off, the default, product mode accepts only the tls transport for a syslog audit destination. On, tcp and udp are accepted too, so the audit log crosses the network unencrypted. Use it only on a network you trust. |
| `security.publishBuildInfo` | `STS_SECURITY_PUBLISH_BUILD_INFO` | `auto` | yes | Whether the exact version, build number, build time and commit appear where someone other than an administrator can read them: the footer of every page, the sign-in, portal and reports APIs and their OpenAPI documents, and the User-Agent of the requests this service makes to partners. `auto`, the default, shows them in development mode and hides them in product mode, where the documents name the API's own version instead and the User-Agent is the product name alone; `on` and `off` force it in either mode. The console and the management API always show the build. |
| `security.outboundAllowedHosts` | `STS_SECURITY_OUTBOUND_ALLOWED_HOSTS` | *(`*`; `private,loopback` in product)* | yes | Every outbound call this service makes asks it. An exact name, or a leading dot for a whole domain such as .example.com, names hosts: a domain name is dialled only when it is listed. A public IP address is dialled only when it, or a CIDR holding it (203.0.113.0/24), is listed. In product mode a private, loopback, link-local or reserved address, written or resolved from a name, is dialled only when the list admits it: by its group (`private`, `loopback`, `link-local`, `reserved`), a CIDR or the address itself. `*` allows any host name and every internal address, and is the development default; it does not name a public IP address. Product defaults to `private,loopback`, so a list written for product should keep those two words to go on dialling those addresses. Development dials an internal address whether or not it is listed. Three settings each admit their own host for their own download only: `devices.androidStatusUrl` for the Android attestation status list, `risk.mdsUrl` for the FIDO metadata BLOB and `risk.breachApiUrl` for the Pwned Passwords range API. Any other call to that host needs an entry here, and in product a private address it resolves to must still be admitted. Clearing one of those URLs turns its download off. A cloud metadata address is never dialled in product mode. A cloud provider's SDK reaches that provider's own service domains without an entry. A malformed entry is refused. Not governed: the database and secret store this service starts from, Google Cloud's gRPC clients, the cloud credential providers, its own task metadata, and its peer cells. |
| `security.outboundEmptyMeansAny` | `STS_SECURITY_OUTBOUND_EMPTY_MEANS_ANY` | `false` | yes | On, `security.outboundAllowedHosts` is read as release 1.1.x read it, and a warning says so once: a list that names no host name, domain or public IP address is read as `*`, any host name, and a list that names hosts but no internal address admits every internal address. The 1.1.x upgrade scripts turn it on; a new install leaves it off. A list that names both is used as written either way. Off, the default, the list is read as written. Turn it off, or name the hosts and the internal addresses, to tighten an upgraded install. |
| `security.leavingNoticeTrustsOutboundHosts` | `STS_SECURITY_LEAVING_NOTICE_TRUSTS_OUTBOUND_HOSTS` | `false` | yes | A link on the portal, the front page, the reports application or the console that goes to a site outside this service first shows where it goes, with Continue and Cancel. On, a link to a host named in Hosts this service may dial opens without the notice, and that list is written into those pages for the browser to read. A single asterisk names every host, so turning this on while the list is a single asterisk trusts every outside site. That asterisk is the development default; product defaults the list to `private,loopback`, which names no host. Off, the default, every outside site asks first. |
| `security.protocolLeavingNotice` | `STS_SECURITY_PROTOCOL_LEAVING_NOTICE` | `false` (`true` in product) | yes | On, a browser navigation that would leave for a registered relying party or a federation partner stops on a page that shows the address, with Continue and Cancel. That covers an authorization redirect, a form post, a SAML or WS-Federation reply, a federation hand-off and a post-logout redirect. Off, those hops leave at once, which is the development default. A program that does not send a browser's navigation headers is sent on either way, and an address on this service does not ask. Product mode defaults to on. |
| `security.leavingNoticeRemember` | `STS_SECURITY_LEAVING_NOTICE_REMEMBER` | `true` | yes | On, the notice shown before a link or a protocol redirect leaves this service has a box, not ticked, that skips the notice for that site for the rest of the session once the person continues with it ticked. It is kept for the site (its scheme, host and port), for the person signed in and for this sign-on session only, and it is forgotten at sign-out. Cancel is never kept. Off, no box is drawn and every notice asks again. |
| `security.maskSensitiveValues` | `STS_SECURITY_MASK_SENSITIVE_VALUES` | `true` | yes | On, the default, the console and the user portal draw a telephone number, a date or place of birth, a home address, identity evidence and any custom attribute marked masked as dots with a Show button that reveals that one value. Masking keeps a value off the screen; it does not withhold it from the browser, which already holds it. Pressing Show on a value of somebody else's entry in the console is recorded in the audit log as a request, not as access to the data. Off, every value is drawn as it is. The APIs and the exports answer the whole value either way. |
| `security.hstsIncludeSubDomains` | `STS_SECURITY_HSTS_INCLUDE_SUBDOMAINS` | `false` (`true` in product) | yes | Adds includeSubDomains to Strict-Transport-Security, so browsers use HTTPS for every subdomain of this service's host name too. On by default in product mode. Turn it off if a subdomain of this host name must still answer over plain HTTP. |
| `security.hstsPreload` | `STS_SECURITY_HSTS_PRELOAD` | `false` | yes | Adds preload to Strict-Transport-Security, which only product mode sends, so the host name can be submitted to the browsers' preload list at hstspreload.org. Preloading commits the whole registrable domain and every subdomain to HTTPS in every browser, and leaving the list takes months. Sent only while Apply HSTS to subdomains is on. |
| `cspReports.forwardUrl` | `STS_CSP_REPORTS_FORWARD_URL` | *(empty)* | yes | Off when empty, the default. An https URL that receives each Content Security Policy violation report this service accepts, as JSON: the realm, the directive, the page's path without its query, the blocked origin and the disposition, never the report as the browser sent it. Sent through the same outbound rules as federation's back channels. |
| `federation.allowAssertionWithoutAudience` | `STS_FEDERATION_ALLOW_ASSERTION_WITHOUT_AUDIENCE` | `false` | yes | Off, the default, product mode refuses a partner's SAML 1.1 or WS-Federation assertion that carries no audience restriction, because nothing says it was meant for this service. On, it is accepted with a warning, for a partner that cannot send one. |
| `malwareScan.enabled` | `STS_MALWARE_SCAN_ENABLED` | `false` | yes | Off, the default, nothing is scanned. On, every profile photo, logo, photo copied from a federation partner and uploaded risk dataset is sent to the ICAP service in malwareScan.url first, and refused if the service flags it or cannot answer. |
| `malwareScan.url` | `STS_MALWARE_SCAN_URL` | *(empty)* | yes | The service to scan with, as icap://host:port/service or icaps://host:port/service (RFC 3507). Any antivirus product with an ICAP service can be used. |
| `malwareScan.timeoutMs` | `STS_MALWARE_SCAN_TIMEOUT_MS` | `30000` | yes | How long to wait for the service. A large file is allowed a second more per mebibyte. |
| `malwareScan.concurrency` | `STS_MALWARE_SCAN_CONCURRENCY` | `8` | yes | How many files one process sends to the scanner at once. Others wait their turn. |
| `malwareScan.queueLimit` | `STS_MALWARE_SCAN_QUEUE_LIMIT` | `64` | yes | How many files may wait for a scan beyond those running. A file past it is refused 503 (`STS-CORE-0182`). |
| `malwareScan.caFile` | `STS_MALWARE_SCAN_CA_FILE` | *(empty)* | yes | A PEM file of CA certificates an icaps service may chain to, beside the public roots. Held to security.fileRoots. |
| `malwareScan.allowCleartext` | `STS_MALWARE_SCAN_ALLOW_CLEARTEXT` | `false` | yes | Off, the default, product mode refuses an icap:// address and files are not accepted until an icaps:// address is set. On, files may reach the scanner unencrypted. Use it only on a network you trust. |
| `authn.allowOptionalSecondFactor` | `STS_AUTHN_ALLOW_OPTIONAL_SECOND_FACTOR` | `false` | yes | Product mode only. Off, the default, a second factor is required of everybody, administrators included, whatever the authentication policy says, and a person who holds none enrols one at sign-in. Exempt service accounts stay exempt. On, the authentication policy decides. WARNING: on, ASVS 5.0.0 requirement 6.3.3 is not met unless the policy requires one. |
| `authn.allowOptionalAttestedHardware` | `STS_AUTHN_ALLOW_OPTIONAL_ATTESTED_HARDWARE` | `true` | yes | Product mode only. On, the default, the authentication policy decides which second factors a browser sign-in accepts, as before 1.2.0: an authenticator app (TOTP), a recovery code, an emailed code or link, a passkey or security key, and the rest the policy allows. Off, a browser sign-in needs a phishing-resistant hardware factor the person acts on: a passkey or security key, or a smart card. Somebody who holds none enrols a security key at the sign-in screen. A federated sign-in, the built-in administrator, an exempt service account and a program session are not asked. A door that cannot ask refuses the sign-in. ASVS 5.0.0 requirement 6.3.3 Level 3 is met only with this off, or where the policy requires attested hardware. |
| `crypto.allowCbcJwe` | `STS_CRYPTO_ALLOW_CBC_JWE` | `false` | yes | Product mode only. Off, the default, JWE uses and accepts AES-GCM alone: A128CBC-HS256, A192CBC-HS384 and A256CBC-HS512 are neither offered nor accepted, and a client that names an algorithm and no enc is answered in A256GCM. On, they work as in development. WARNING: while this is on, ASVS 5.0.0 requirement 11.3.2 is not met, so turn it on only for a partner that cannot read AES-GCM. |
| `crypto.allowLegacyHashes` | `STS_CRYPTO_ALLOW_LEGACY_HASHES` | `false` | yes | Product mode only. Off, the default, this service does not use OAEP over SHA-1 in XML encryption or JWE, the SHA-1 PKINIT key derivation, or the HMAC-MD5 checksum of S4U2Self. On, it does. WARNING: ASVS 5.0.0 requirement 11.4.1 disallows those hashes, so turn this on only for partners or clients that support nothing newer. |
| `security.rateLimitWindowS` | `STS_SECURITY_RATE_WINDOW_S` | `60` | yes | How long a rate-limit window lasts. A FIXED WINDOW rather than a token bucket, deliberately: what it has to stop is thousands of guesses a second, the refill semantics do not matter for that, and "5 in 60 seconds" is something an operator can reason about. |
| `security.rateLimitPerIdentity` | `STS_SECURITY_RATE_PER_IDENTITY` | `5` | yes | How many credential attempts one IDENTITY may make in a window, counted across every address — so an account cannot be ground down from a botnet. |
| `security.rateLimitPerAddress` | `STS_SECURITY_RATE_PER_ADDRESS` | `20` | yes | How many credential attempts one ADDRESS may make in a window, counted across every identity — so one address cannot grind down many accounts. |
| `security.activationTtlMinutes` | `STS_SECURITY_ACTIVATION_TTL_MINUTES` | `1440` | yes | How long an activation URL stays valid. It is the one credential in this service that can complete an account setup on its own, so a leaked one is an account takeover — which is why it is single-use, hashed at rest like a password, and expires. |
| `authn.cookieDomain` | `STS_AUTHN_COOKIE_DOMAIN` | *(empty)* | yes | The Domain the sign-on session's cookies carry, so applications on listeners with different host names under one domain share a sign-on (#472). Empty, the default, is host-only. **Warning:** every host under the domain is sent the session cookie. |
| `authn.sessionLifetimeS` | `STS_AUTHN_SESSION_LIFETIME_S` | `3600` | yes — applies to the next session | How long a sign-on session lasts from creation, and with it the console's and the portal's own sessions. ABSOLUTE for a browser; an API client's session is extended by this much on every call. |
| `authn.maxSessions` | `STS_AUTHN_MAX_SESSIONS` | `100000` | yes — at the next session created | The most sessions a trust realm holds. At the cap a new row is refused (`STS-AUTHN-0337`); nothing is ended to make room for somebody else. A subject already at `authn.maxSessionsPerSubject` loses their own oldest countable session instead (`STS-AUTHN-0292`), one row. Lowering this does not end sessions already held. |
| `authn.maxSessionsPerSubject` | `STS_AUTHN_MAX_SESSIONS_PER_SUBJECT` | `32` | yes | How many countable sessions one subject may hold (chosen sign-on, keyed API, relying party). An arrival does not count. At the cap the next session that subject starts ends their own oldest countable row. Never another subject's row. A value above the current `authn.maxSessions` is read as that cap. |
| `authn.sessionShedPerSweep` | `STS_AUTHN_SESSION_SHED_PER_SWEEP` | `100` | yes | How many of a subject's own surplus sessions one run of `authn.session-expiry` ends in that realm. Each realm spends its own value. Does not end an arrival for capacity, and does not end a subject at or under their cap even when the realm is over `authn.maxSessions`. |
| `authn.sessionWindow` | `STS_AUTHN_SESSION_WINDOW` | `auto` | **restart** — a start that skips session bodies cannot put them back when the window is turned off | Whether one process holds every sign-on session or a bounded window of them. `auto`, the default, holds the window when minted persistence is enabled, the service is one cell, and the minted key is a digest. Otherwise it keeps the full map and logs `STS-AUTHN-0339` once at start. `on` is refused at start in that same state. `off` keeps the full map. It is a property of this process: a realm cannot carry its own value. |
| `authn.sessionCacheEntries` | `STS_AUTHN_SESSION_CACHE_ENTRIES` | `10000` | yes — this process, not one realm | How many sign-on sessions one process holds when `authn.sessionWindow` is `on`. One cache serves every realm. A session past the bound is forgotten in memory after its upsert has committed. It is not ended. The row stays in the store and is read back on the next miss. |
| `authn.sessionReadTimeoutMs` | `STS_AUTHN_SESSION_READ_TIMEOUT_MS` | `2000` | yes — this process, not one realm | How long one session read may wait, and how long a failed read is not retried. `0` does not wait and does not cool the next miss down. A failed read is not treated as a missing session. |
| `authn.sessionIdleTimeoutS` | `STS_AUTHN_SESSION_IDLE_TIMEOUT_S` | `0` (`1800` in product) | yes — applies to sessions that already exist | How long a session may go unused before it ends, on top of the lifetime. **Zero means no idle timeout**, which is what this service has always done. A request to the console or the portal counts as use of the sign-on session behind it. In product mode, where this is left unset, the default is 1800. |
| `authn.deviceBoundSessions` | `STS_AUTHN_DEVICE_BOUND_SESSIONS` | `false` | yes | W3C Device Bound Session Credentials (#725): a sign-in asks the browser to bind the session to a key it holds, and a bound session then needs a short-lived second cookie only a proof of that key renews. A refresh signed by another key, or replaying a spent challenge, ends the session. A browser without DBSC keeps an ordinary session. Off, nothing is offered and a bound session is an ordinary one. See [Sessions](sessions.md). |
| `authn.deviceBoundCookieLifetimeS` | `STS_AUTHN_DEVICE_BOUND_COOKIE_LIFETIME_S` | `600` | yes — at the next cookie issued | How long a device-bound session's second cookie lives before the browser must prove its key again (60–86400), and so how long a copied pair of cookies keeps working. Never past the session's end. |
| `authn.deviceBoundIncludeSite` | `STS_AUTHN_DEVICE_BOUND_INCLUDE_SITE` | `false` | yes | Scope a device-bound session to the registrable domain (#742). Off, the cookie stays host-only and `scope.include_site` is false. On, `include_site` is true and the cookie's Domain is that domain (`webauthn.rpId` when it is a suffix, otherwise the last two labels). An address, localhost or a single label is not widened. The debugger's public host and a custom listener's host under that domain are excluded. A debugger on the same host and another port cannot be excluded. |
| `authn.deviceBoundIssuanceWaitS` | `STS_AUTHN_DEVICE_BOUND_ISSUANCE_WAIT_S` | `60` | yes — at the next issuance | How long an issuance that requires a device-bound session waits after registration was offered (0–86400, #740). Read when the issuance is asked, not by a timer. Past it the session's fact is `timedout`. Zero means the wait has already elapsed. |
| `authn.multipleAccounts` | `STS_AUTHN_MULTIPLE_ACCOUNTS` | `true` | yes — at the next request | Let one browser hold sign-on sessions for several people at once and choose between them ([Several accounts in one browser](multiple-accounts.md)). On, signing in as a different person ADDS a session to the browser's account set instead of ending the one it had, and a request that names no account while more than one is signed in goes to the account picker at `/authn/accounts`. On is the default (since 2026-10-20). Off, a different person signing in ends the browser's session. Turning it either way ends nothing. |
| `authn.maxBrowserAccounts` | `STS_AUTHN_MAX_BROWSER_ACCOUNTS` | `10` | yes | With several accounts on, the most accounts one browser's set holds, signed in and signed out together (1–50). Past it the account that signed out longest ago is dropped; when every place is a signed-in account the sign-in is refused (`STS-AUTHN-0340`). |
| `authn.rememberedAccountDays` | `STS_AUTHN_REMEMBERED_ACCOUNT_DAYS` | `30` | yes | With several accounts on, how long the picker keeps offering an account that signed out in a browser — its username, display name and subject, never a credential, kept on the server (1–365). The scheduler job `authn.account-set-expiry` drops it after that. |
| `authn.pendingTtlS` | `STS_AUTHN_PENDING_TTL_S` | `600` | yes | How long a sign-in waits at the screen — and the console's and portal's own authorization code flows, and an arrival session's inactivity window, which are the same clock on purpose. |
| `authn.mfaStepTtlS` | `STS_AUTHN_MFA_STEP_TTL_S` | `300` | yes | How long somebody past the password step has to present a security key, a one-time code or a recovery code. |
| `authn.passwordAloneDoors` | `STS_AUTHN_PASSWORD_ALONE_DOORS` | *(empty)* | yes | Product mode only. The password-only doors — any of `ldap`, `wstrust`, `scim`, `ssf`, `est`, `xacml-pep` — at which a person who holds or must hold a second factor is STILL accepted with their own password. Empty refuses it at all six and accepts only an app password there. **Warning: every door listed lowers every such person to ONE factor at that door** (NIST SP 800-63B section 4.2), so a stolen password opens it without the second factor. |
| `appPasswords.enabled` | `STS_APP_PASSWORDS_ENABLED` | `true` | yes | Whether a person may make an app password on `/portal/app-passwords`, and an administrator one for them on their `/admin/users` page or `POST /admin-api/users/create-app-password`. Generated, shown once, stored as a scrypt hash, named and scoped to password-only doors; never accepted at the sign-in screen. Turning it off does not invalidate one already made. |
| `appPasswords.maxPerPerson` | `STS_APP_PASSWORDS_MAX` | `10` | yes | How many app passwords one person may hold at once (1–50). |
| `oidcRp.maxFlows` | `STS_OIDC_RP_MAX_FLOWS` | `200` | yes | Console and portal sign-ins in flight at once, per trust realm; past it the oldest is dropped. |
| `oidcRp.backChannelTimeoutS` | `STS_OIDC_RP_BACK_CHANNEL_TIMEOUT_S` | `10` | yes | How long the console and the portal wait for this service's own token endpoint and JWKS over the loopback interface. |
| `oidcRp.maxRedirectUris` | `STS_OIDC_RP_MAX_REDIRECT_URIS` | `20` | yes | The most redirect URIs `sts-admin-console` and `sts-user-portal` may carry before a sign-in at a new address stops adding its callback. **Learning happens only in development mode with `global.publicBaseUrl` empty**; in product mode an address the entry does not carry is REFUSED, and a pinned base is never learnt. |
| `oidcRp.renewBeforeExpiryS` | `STS_OIDC_RP_RENEW_BEFORE_EXPIRY_S` | `60` | yes | How long before their ID Token or access token runs out the console and the portal renew them with the refresh token grant, on the next request. **The renewal is inside the same session** — same cookie, same page, no sign-in — and a session renews for at most the refresh token's lifetime from its sign-in (`oauth2.refreshTokenTtlS`, or the client's `oauthRefreshTokenTtlS`). `0` renews only once they have run out. |
| `security.passwordHashLogN` | `STS_SECURITY_PASSWORD_HASH_LOG_N` | `15` | yes | log2 of scrypt's N for a NEWLY stored client secret, activation or reset token, recovery code or app password; 14 is the floor. A stored hash carries its own parameters and keeps verifying. A person's password follows the password policy's algorithm instead (scrypt at 2^15, r=8, p=3 by default). |
| `security.passwordHashR` | `STS_SECURITY_PASSWORD_HASH_R` | `8` | yes | scrypt's block size for a new hash. |
| `security.passwordHashP` | `STS_SECURITY_PASSWORD_HASH_P` | `1` (`3` in product) | yes | scrypt's parallelism for a new hash. |
| `security.passwordResetTtlMinutes` | `STS_SECURITY_PASSWORD_RESET_TTL_MINUTES` | `60` | yes | How long a password reset link an administrator issues from a person's `/admin/users` page stays usable at `/portal/reset-password`. Issuing one also removes the person's current password and signs them out everywhere, so the link is the only way back in until it is used or another is issued. |
| `authn.sessionSweepS` | `STS_AUTHN_SESSION_SWEEP_S` | `30` | yes | The interval of the scheduler job `authn.session-expiry` (Monitoring → Scheduler), which ends every sign-on session whose lifetime or idle timeout has passed — the audit row, CAEP session-revoked and the back-channel Logout Tokens going out ONCE for the whole cluster — whether or not anybody comes back to present it. |
| `credentials.factorScanLimit` | `STS_CREDENTIALS_FACTOR_SCAN_LIMIT` | `5000` | yes | How many directory entries the second-factor columns on `/admin/users` and `GET /admin-api/mfa` read before stopping; the reply says when it stopped. |

### Sign-in appearance

A realm's colours, layout, display name and logo on the sign-in screen and
the other public pages, the front door and the user portal. There are two
palettes: the light one, and the dark one a browser asks for with
`prefers-color-scheme: dark`. Every default is the look the service always
had, and a realm that sets nothing still follows a dark colour scheme with
the dark defaults. Set them per realm, on the console's *Sign-in appearance*
page or through `/admin-api/branding`; the logo itself is uploaded rather
than set. [Sign-in appearance](sign-in-appearance.md) is the whole story.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `branding.layout` | `STS_BRANDING_LAYOUT` | `centered` | yes | How this realm's public pages are laid out: `centered` (the card in the middle, the logo and name above it), `split` (a panel in the accent colour beside the card) or `banner` (a band in the accent colour across the top). The form is never changed. |
| `branding.accentColor` | `STS_BRANDING_ACCENT_COLOR` | `#12107c` | yes | Buttons, links, focus rings, the split panel and the banner. `#rgb` or `#rrggbb`; the text on a button is black or white, whichever reads better. Refused below 4.5:1 against the card (`STS-AUTHN-0544`). |
| `branding.pageColor` | `STS_BRANDING_PAGE_COLOR` | `#f4f4f7` | yes | The background behind the card. |
| `branding.cardColor` | `STS_BRANDING_CARD_COLOR` | `#ffffff` | yes | The card's background. The text and accent must each keep 4.5:1 against it (`STS-AUTHN-0544`). |
| `branding.textColor` | `STS_BRANDING_TEXT_COLOR` | `#222222` | yes | The text on the card; the quieter text is mixed from it and the card. Refused below 4.5:1 against the card (`STS-AUTHN-0544`). |
| `branding.darkAccentColor` | `STS_BRANDING_DARK_ACCENT_COLOR` | `#8b93e6` | yes | Buttons, links, focus rings, the split panel and the banner when the browser asks for a dark colour scheme. `#rgb` or `#rrggbb`. Refused below 4.5:1 against the dark card (`STS-AUTHN-0544`). The light palette is unchanged. |
| `branding.darkPageColor` | `STS_BRANDING_DARK_PAGE_COLOR` | `#121218` | yes | The background behind the card when the browser asks for a dark colour scheme. |
| `branding.darkCardColor` | `STS_BRANDING_DARK_CARD_COLOR` | `#1e1e2a` | yes | The card's background in a dark colour scheme. The dark text and dark accent must each keep 4.5:1 against it (`STS-AUTHN-0544`). |
| `branding.darkTextColor` | `STS_BRANDING_DARK_TEXT_COLOR` | `#e8e8f2` | yes | The text on the card in a dark colour scheme; the quieter text is mixed from it and the dark card. Refused below 4.5:1 against the dark card (`STS-AUTHN-0544`). |
| `branding.displayName` | `STS_BRANDING_DISPLAY_NAME` | *(empty)* | yes | A name shown beside the logo and at the end of the browser tab's title, as plain text and never translated. At most 80 characters. |
| `branding.logoAlt` | `STS_BRANDING_LOGO_ALT` | *(empty)* | yes | What a screen reader reads in place of the logo. Required while the realm has a logo (`STS-AUTHN-0548`). At most 160 characters. |
| `branding.logoLinkUrl` | `STS_BRANDING_LOGO_LINK_URL` | *(empty)* | yes | Where the logo leads, an absolute https URL (`STS-AUTHN-0551` otherwise). Empty, the default, the logo is not a link. |
| `branding.hideProduct` | `STS_BRANDING_HIDE_PRODUCT` | `false` | yes | Says nowhere on this realm's pages which identity provider this is: every page is drawn without its footer (no Documentation, Contact or About links, no social media icons, no copyright line and no version), and the front page at `/` answers a blank white page with `200`. Off by default in every mode. |
| `branding.logoMaxBytes` | `STS_BRANDING_LOGO_MAX_BYTES` | `262144` | yes — this process, not one realm | The largest logo an upload may carry, for every realm (1024–2097152). A larger one is refused (`STS-AUTHN-0546`). |

### Profile photos

What a person may set on the portal, and what is copied from a federation
partner. [The user portal](user-facing-pages.md#the-user-portal) describes the
card, and each of these applies per realm. Directory → **Users**
(`/admin/users`) draws these rows on its **Settings** tab.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `profilePhoto.selfService` | `STS_PROFILE_PHOTO_SELF_SERVICE` | `true` | yes | Whether a person may set and replace their own profile photo on the user portal. Off, the portal offers no upload and the operation is refused (`STS-PORTAL-0634`); a person may still remove the photo they have. |
| `profilePhoto.cacheFederated` | `STS_PROFILE_PHOTO_CACHE_FEDERATED` | `true` | yes | Whether a picture address a federation partner sends is fetched after the sign-in and kept here, so that the picture claim names this realm's copy. Off, or where the copy fails, the claim carries the partner's address. The fetch follows the federation outbound policy and no redirect. |
| `profilePhoto.maxFileBytes` | `STS_PROFILE_PHOTO_MAX_FILE_BYTES` | `5242880` | yes | The largest file the portal lets a person choose, 5 MiB by default. The browser crops and scales it before it is sent, so this is not what is kept: `profilePhoto.maxStoredBytes` is. |
| `profilePhoto.maxStoredBytes` | `STS_PROFILE_PHOTO_MAX_STORED_BYTES` | `1048576` | yes | The largest image this realm keeps, from a person or a federation partner. A larger one is refused (`STS-PORTAL-0631`). 1 MiB by default and 3 MiB at most: the image travels base64-encoded in a JSON request. |
| `profilePhoto.minPixels` | `STS_PROFILE_PHOTO_MIN_PIXELS` | `250` | yes | The shortest side a photo a person sets may have. A smaller one is refused (`STS-PORTAL-0632`). It does not apply to a partner's copy, which is often smaller. |
| `profilePhoto.maxPixels` | `STS_PROFILE_PHOTO_MAX_PIXELS` | `4096` | yes | The longest side a kept photo may have, because every browser showing it has to decode it. A larger one is refused (`STS-PORTAL-0632`). |

### OAuth 2.0 / OIDC

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `oauth2.issuer` | `STS_OAUTH2_ISSUER` | *(empty)* | yes | The `issuer` in the RFC 8414 and OpenID Provider metadata, and the `iss` of every token signed here. |
| `oauth2.rfc9700` | `STS_OAUTH2_RFC9700` | `false` | **restart** — it decides whether the main port is bound as HTTPS (global.https), and a listener is bound when the process starts. A **trust realm** may carry it even so: a realm binds no socket, so only the mode's checks change | Enforce RFC 9700 (OAuth 2.0 Security Best Current Practice) on the authorization flow: exact-string redirect URI matching with the loopback port exception, no open redirects, no http redirect URI off the loopback, PKCE required of public clients with S256 only, PKCE downgrade and value-reuse refused, a nonce required with any id_token, and no response type that issues an access token from the authorization endpoint. |
| `oauth2.allowImplicitTokenResponses` | `STS_OAUTH2_ALLOW_IMPLICIT_TOKEN_RESPONSES` | `false` | yes | Waive RFC 9700 section 2.1.2 (`no-implicit`, a SHOULD NOT) where RFC 9700 mode is in force, as it always is in product mode: `token`, `id_token token`, `code token` and `code id_token token` are advertised with the `implicit` grant, and accepted at the authorization endpoint for an application whose `oauthAllowedTokenResponseTypes` lists the one asked for (`unauthorized_client` otherwise, #1296) and at registration within `oauth2.dynamicRegistrationTokenResponseTypes`. Every other requirement stays in force. No effect under OAuth 2.1 mode or a FAPI profile. Set it per realm. |
| `oauth2.dynamicRegistrationTokenResponseTypes` | `STS_OAUTH2_DYNAMIC_REGISTRATION_TOKEN_RESPONSE_TYPES` | *(empty)* | yes | Which of `token`, `code token`, `id_token token` and `code id_token token` a client registering itself at `POST /oauth2/register` may enable for itself where `oauth2.allowImplicitTokenResponses` is in force (#1296). A listed type a registration asks for is recorded as its `oauthAllowedTokenResponseTypes`; any other is refused `invalid_client_metadata`, and an RFC 7592 update is held to the same list. Empty by default: only an administrator or an application's owner enables these types. |
| `oauth2.oauth21` | `STS_OAUTH2_OAUTH21` | `false` | **restart** — it turns RFC 9700 mode on, which decides whether the main port is bound as HTTPS (global.https). A **trust realm** may carry it even so: a realm binds no socket | Enforce the OAuth 2.1 Authorization Framework (draft-ietf-oauth-v2-1-16, still an Internet-Draft). It turns RFC 9700 mode on and adds PKCE for confidential clients (unless one relies on the OpenID Connect nonce), `code_challenge_method` required, a client that registered its own redirect URI (`oauth2.redirectUris` is not read), a token request naming an undeclared client refused, a presented credential that must verify, one authentication method per request, client credentials for authenticated clients only, a JWT client assertion addressed to the issuer alone, no SAML client authentication, no repeated parameters, a ten-minute code and `error_description`'s grammar. A token request may omit `redirect_uri`, and an authorization request may omit it when the client registered one. `GET /oauth2/oauth21` lists every requirement. |
| `oauth2.fapi` | `STS_OAUTH2_FAPI` | `off` | **restart** — a profile turns RFC 9700 mode on, which decides whether the main port is bound as HTTPS (global.https). A **trust realm** may carry it even so, and so may a **named authorization server** (its `fapi` member, or `off` to opt out) | A FAPI security profile. `1-baseline` is FAPI 1.0 Part 1 (final): RFC 9700 mode on, and beyond it confidential clients authenticating with mTLS, `private_key_jwt` or `client_secret_jwt` (the secret methods refused at registration, the token and PAR endpoints), RSA keys of 2048 bits and EC keys of 160, PKCE S256 for every client, `redirect_uri` sent and https, `nonce` with `openid` and `state` without it, the person's own consent (a global consent does not count), one client per request, and unbound access tokens of at most 600 seconds. `1-advanced` is FAPI 1.0 Part 2 (final) on top: a signed request object (`exp` and `nbf` within 60 minutes, `aud` the issuer), `code id_token` or `code` with JARM, sender-constrained access tokens only, `tls_client_auth`, `self_signed_tls_client_auth` or `private_key_jwt` and no public client, PS256 or ES256 for every signature, and PKCE only for pushed requests. `2-security` is the FAPI 2.0 Security Profile (final), a profile of its own: confidential clients by mTLS or `private_key_jwt`, sender-constrained tokens by mTLS or DPoP, PAR required, `code` only, PKCE S256, codes of 60 seconds, request_uris under 600, no refresh-token rotation unless `oauth2.refreshTokenRotation` forces it, an `iat`/`nbf` over 60 seconds ahead refused, and PS256, ES256 or EdDSA. `2-message-signing` is FAPI 2.0 Message Signing (final) on top: a JAR-signed request object required at PAR (`exp`/`nbf` within 60 minutes, `aud` the issuer), JARM required, and signed RFC 9701 introspection responses. `GET /oauth2/fapi` lists every requirement. |
| `oauth2.fapiRequireMtls` | `STS_OAUTH2_FAPI_REQUIRE_MTLS` | `false` | yes | Under `oauth2.fapi=1-advanced`, accept only a TLS client certificate (RFC 8705) as the sender constraint. Off, a DPoP-bound token counts too. |
| `oauth2.accessTokenSigningAlg` | `STS_OAUTH2_ACCESS_TOKEN_SIGNING_ALG` | `ES384` | yes | The JWS algorithm of access and refresh tokens, by this realm's key for it: RS256, PS256, ES256, EdDSA and the rest of the classical table, or (#2685) ML-DSA-44/65/87, SLH-DSA or one of the seven JOSE composites; ES384 by default (CNSA 1.0). A post-quantum choice signs only while `keys.postQuantumSigning` is on, and falls back to the default otherwise. `default` is RS256, or PS256 under FAPI 1.0 Advanced, where ES384 is replaced by PS256 too. A named authorization server may carry its own `access_token_signing_alg`, from the same list. |
| `oauth2.idTokenSigningAlg` | `STS_OAUTH2_ID_TOKEN_SIGNING_ALG` | `ES384` | yes | The JWS algorithm of an ID Token whose client registered no `id_token_signed_response_alg`; any asymmetric JWS algorithm this realm signs with. **ES384 by default, which departs from OpenID Connect**: Dynamic Client Registration 1.0 section 2 makes RS256 the default, and setting this to `RS256` restores it. A client that registered an algorithm keeps it, and RS256 stays in `id_token_signing_alg_values_supported`. Back-Channel Logout Tokens, Command Tokens and the groups endpoint's answer follow the same default. FAPI 1.0 Advanced and FAPI 2.0 sign PS256 by default whatever this says. An algorithm the realm may not sign with (`keys.signingAlgorithms`, `keys.pqcOnly`, `keys.postQuantumSigning`, `keys.eddsaSigning`) signs RS256 instead (`STS-KEYS-0302`). See [ID Tokens](oauth-oidc.md#id-tokens). |
| `oauth2.accessTokenFormat` | `STS_OAUTH2_ACCESS_TOKEN_FORMAT` | `jwt` | yes | Whether a new access token is an RFC 9068 JWT (`jwt`) or a 256-bit opaque handle (`opaque`). The claims of an opaque token stay in this realm. Refresh tokens stay nested JWTs and ID tokens stay JWTs. A token already issued keeps the shape it was minted with. An application's `oauthAccessTokenFormat` decides before this: the resource server's, then the client's ([how the format is decided](oauth-oidc.md#opaque-access-tokens-for-one-application)). |
| `oauth2.maxOpaqueAccessTokens` | `STS_OAUTH2_MAX_OPAQUE_ACCESS_TOKENS` | `100000` | yes | How many opaque access tokens this realm remembers. When it is full, expired rows are dropped and a further mint is refused (STS-OAUTH-0979) rather than evicting a live token. Applies when `oauth2.accessTokenFormat`, or an application's `oauthAccessTokenFormat`, is `opaque`. |
| `oauth2.jarmResponseLifetimeS` | `STS_OAUTH2_JARM_RESPONSE_LIFETIME_S` | `600` | yes | The `exp` of a JWT-secured authorization response (JARM), in seconds after it is signed; at most ten minutes. |
| `oauth2.delegatedPermissionsEnforced` | `STS_OAUTH2_DELEGATED_PERMISSIONS_ENFORCED` | `false` | yes | REFUSE an authorization or token request that asks for a permission the client has not been granted, IN DEVELOPMENT MODE — product mode always refuses one, whatever this says. A permission is defined on a resource application — a base URI and a name, joined into `https://example.com/write` — and granted to a client application on its own entry; `/admin/delegation` is the register and defines both. With this OFF (the default) in development an ungranted permission is still honoured: the token is audienced to the base URI and carries the permission name on its scope claim exactly as a granted one would, and the console marks it. With it ON the same request is refused `invalid_scope` at the AUTHORIZATION endpoint — where the client can still be told — and at the token endpoint for the grants that never reach it. A scope naming no defined permission is unaffected in both modes. It does NOT re-judge a grant already issued. Not asked on `client_credentials` (#551): with no person behind the token a delegated grant does not count, and a role the client holds decides, in every mode. |
| `oauth2.revokeOnAuthorizationChange` | `STS_OAUTH2_REVOKE_ON_AUTHORIZATION_CHANGE` | `auto` | yes | Whether taking an authorization away (a role, a role or group membership, a permission on a role, a delegated permission, a permission removed from its resource, an allowed scope the scope policy now refuses) revokes the outstanding access and refresh tokens that carry it, at once, so introspection, the refresh grant and this service's own resource servers refuse them. Each change is audited with its count (`oauth2.authorization-change-revoked`). A JWT a third party validates by its signature alone is not reached; the CAEP `token-claims-change` is still sent. `auto` is on in product mode and off in development; `on` and `off` force it. See [When an authorization is taken away](authorization.md#when-an-authorization-is-taken-away). |
| `oauth2.consentRequired` | `STS_OAUTH2_CONSENT_REQUIRED` | **`true`** — the one policy here that is on by default | yes | ASK THE PERSON before the authorization endpoint issues anything for a scope they have not already agreed to for that application. The first time a given username signs in to a given `client_id` for a given scope, `/oauth2/consent` is drawn listing the scopes that are new; nothing is issued until they press Allow, and Deny returns `access_denied` to the client. The answer is written to `oauthConsent` on that person's own entry under `ou=users` — one value per (person, application, scope), spelled `<when> <scope> <client_id>` — so the second sign-in is silent and an `ldapsearch` can read what somebody agreed to. A delegated permission is recorded by its WHOLE identifier (`https://example.com/write`) and never by the bare permission name, because two resources may each expose a `read`. `oauthGlobalConsent` on an APPLICATION's entry consents a scope for everybody who signs in to it and writes nothing about anybody — an override rather than a record, so removing it asks everybody again. `prompt=consent` asks again whatever is on the entry; `prompt=none` with something outstanding is `consent_required`. With this OFF nothing is asked and nothing is recorded, which is what this service did before the screen existed — it is NOT "everybody consented". Withdrawing a consent revokes what was issued under it and the refresh grant re-checks consent (#172). `/admin/consent` is the register. |
| `oauth2.refreshRequiresConsent` | `STS_OAUTH2_REFRESH_REQUIRES_CONSENT` | **`true`** | yes | WHETHER THE REFRESH GRANT REFUSES A GRANT NOBODY CONSENTED TO. While consent is required (`oauth2.consentRequired`, or a FAPI 1.0 profile), a refresh token issued at the authorization endpoint is renewed only if every scope it carries was covered, when it was granted, by the person's own recorded consent or the application's global consent; otherwise `invalid_grant` (`STS-OAUTH-0616`). A WITHDRAWN consent is refused whatever this says. **Warning: turning this off renews grants that nobody agreed to** — a client that obtained a refresh token while consent was off keeps renewing it, while the person is absent if it holds `offline_access`. |
| `oauth2.tokenExchangeAudience` | `STS_OAUTH2_TOKEN_EXCHANGE_AUDIENCE` | `authorization-server` | yes | WHAT AN ASSERTION PRESENTED TO AN RFC 8693 TOKEN EXCHANGE MAY BE ADDRESSED TO — an RFC 7523 JWT, an RFC 7522 SAML 2.0 assertion or a SAML 1.1 assertion from a declared issuer, as the `subject_token` or the `actor_token`. `authorization-server`, the default, is the assertion grant's own rule: the audience names this token endpoint or issuer, and a SAML `Recipient` the token endpoint. `any-declared-relying-party` also accepts an audience naming an application registered in the realm, and a SAML `Recipient` that is an assertion consumer service registered on the exchanging client — TOKEN FORWARDING, recorded on the act in `/admin/delegation` as such. **Warning:** under forwarding, every relying party an assertion was issued to can exchange it here; turn it on only where that is the design. See [Delegation and impersonation](delegation.md#assertions-as-the-subject-or-the-actor). |
| `oauth2.tokenExchangeKerberosInput` | `STS_OAUTH2_TOKEN_EXCHANGE_KERBEROS_INPUT` | `true` | yes | Whether an RFC 8693 `subject_token` or `actor_token` may be a Kerberos token: an AP-REQ for this authorization server's own SPN, typed by one of the Kerberos Token Profile 1.1's six URIs, checked by the acceptor in both modes. A delegated subject token names the exchanging client last in its PAC's `S4U_DELEGATION_INFO` ([a Kerberos ticket](configure-oauth2-grants.md#a-kerberos-ticket-as-the-subject-the-actor-or-the-token-issued)). |
| `oauth2.tokenExchangeKerberosOutput` | `STS_OAUTH2_TOKEN_EXCHANGE_KERBEROS_OUTPUT` | `false` | yes | Whether a `requested_token_type` naming a Kerberos token type is answered with a Kerberos token for the one audience or resource, a Kerberos service, in `access_token` with `token_type` `N_A` and the session key beside it ([a Kerberos ticket](configure-oauth2-grants.md#a-kerberos-ticket-as-the-subject-the-actor-or-the-token-issued)). |
| `oauth2.tokenExchangeRefreshToken` | `STS_OAUTH2_TOKEN_EXCHANGE_REFRESH_TOKEN` | `when-requested` | yes | WHETHER AN RFC 8693 TOKEN EXCHANGE HANDS BACK A `refresh_token` beside the exchanged access token. Section 2.2.1 makes it OPTIONAL and names the case it is for: a client that must keep reaching a resource "even when the original credential is no longer valid" — the user-not-present case, where there is no session by design. Three values. `when-requested` is the default and is section 2.1 read literally — the client asks with `requested_token_type=urn:ietf:params:oauth:token-type:refresh_token` and gets one only if it did. `never` refuses the ask silently: the exchange still succeeds, with no refresh token in it, which is what this service did before the parameter was implemented. `always` hands one to every exchange whether it asked or not, which is how several deployed authorization servers behave and is the path a client written against the other two has never run. What comes back is an ORDINARY refresh token of this service in every case — redeemable at the refresh grant, revocable, subject to `oauth2.refreshTokenTtlS`, rotated wherever rotation is required (either compliance mode, or `oauth2.refreshTokenRotation`), and bound to the DPoP key or client certificate the exchange was made with — and `issued_token_type` says `access_token` throughout, because it describes the token in the `access_token` member. `oauthTokenExchangeRefreshToken` on the CLIENT application's entry overrides it for that client alone. |
| `oauth2.breakIdTokenNonce` | `STS_OAUTH2_BREAK_ID_TOKEN_NONCE` | `false` | yes | Put a DELIBERATELY WRONG nonce in every ID Token that should carry one. DEVELOPMENT MODE ONLY: ignored in a product realm and refused there on write. |
| `oauth2.refreshIdleSeconds` | `STS_OAUTH2_REFRESH_IDLE_SECONDS` | `86400` | yes | In RFC 9700 mode, how long a refresh CHAIN may go unused before it stops working — section 2.2.2 says a refresh token SHOULD expire after a period of client inactivity, and says the period is deployment-dependent, which is why this is a setting rather than a constant. |
| `oauth2.revokeRefreshOnLogout` | `STS_OAUTH2_REVOKE_REFRESH_ON_LOGOUT` | `true` | yes | In every mode (#123), end a browser sign-on session and every refresh token issued ON that session without `offline_access` is revoked — OpenID Connect Back-Channel Logout 1.0 section 2.7's SHOULD. A token granted `offline_access` is kept. |
| `oauth2.thirdPartyInitiatedLogin` | `STS_OAUTH2_THIRD_PARTY_INITIATED_LOGIN` | `false` | yes | Whether `/launch/{app}`, and the user portal's Sign in link, sends a person to an OpenID Connect client's `initiate_login_uri` (OpenID Connect Core section 4) with `iss`, `login_hint` and `target_link_uri`. **Off by default**; per client with `oauthThirdPartyInitiatedLogin`. |
| `oauth2.spInitiatedSso` | `STS_OAUTH2_SP_INITIATED_SSO` | `true` | yes | Whether `/oauth2/authorize` answers a client that was not just launched. Off (or `oauthSpInitiatedSso` FALSE on the client), only an authorization request that follows a `/launch` of that client on the same session within `oauth2.launchWindowS` is answered, once per launch; any other gets `unauthorized_client`. |
| `oauth2.launchWindowS` | `STS_OAUTH2_LAUNCH_WINDOW_S` | `300` | yes | How long after a `/launch` a client's authorization request still counts as following it, for a client whose own start is off. |
| `oauth2.errorPageAutoRedirectS` | `STS_OAUTH2_ERROR_PAGE_AUTO_REDIRECT_S` | `0` | yes | The page shown instead of redirecting an authorization error to the client when the person has not signed in here (RFC 9700 section 4.11.2) has a link to continue. `0`: the person decides. Above `0` (at most 60), the page also continues by itself after that many seconds, by a meta refresh, and says so. **This weakens the protection the page exists for**: it is still an automatic redirect of a browser that has not authenticated here. The address was already matched to the client's registration, which bounds the risk. A `form_post` error keeps its button. (#317) |
| `oauth2.keyBinding` | `STS_OAUTH2_KEY_BINDING` | `true` | yes | OpenID Connect Key Binding 1.0 (#150). On: `bound_key` in `scopes_supported` and the `identity` and `legacy` default scope sets, a request for it refused without `dpop_jkt` or outside the code flow, and a granted one binding the ID Token to the DPoP key. Off (#315): OpenID Connect Core alone — `bound_key` is not advertised, a request carrying it is not refused (the scope is ignored and not granted), and nothing is bound. Turn it off for relying parties that request every advertised scope and know nothing of Key Binding. |
| `oauth2.undeclaredClientScopes` | `STS_OAUTH2_UNDECLARED_CLIENT_SCOPES` | `openid` | yes | Product mode only. What a client whose `oauthAllowedScope` lists nothing (typically one that registered itself without a `scope`) may be issued: `openid` (the default since 1.2.0: `openid` alone, so every other scope must be declared; ASVS 5.0.0 10.4.11), `identity` (`openid`, `profile`, `email`, `address`, `phone`, and `bound_key` while Key Binding is on; never `offline_access` or an OpenID4VCI scope), or `legacy` (what releases before 1.2.0 gave: the identity scopes, `offline_access` and this realm's OpenID4VCI scopes). A scope outside the set is refused `invalid_scope` (`STS-OAUTH-0578`). `/admin/mode` reports the requirement as not met while it is not `openid`, and each such client's OAuth tab names the set it gets. **Upgrading from 1.1: the upgrade script (`postgres/upgrade-1.1.0.sql`, `mariadb/upgrade-1.1.0.sql`) stores `legacy` for a store that holds any application and no value of its own; declare each client's scopes, then set `openid`. Without the script (the LDIF store), set `legacy` yourself.** See [Release notes](../release-notes/v1.2.0.md#a-client-that-declares-no-scopes-is-issued-openid-alone-2114). |
| `oauth2.enterpriseClaimsAlways` | `STS_OAUTH2_ENTERPRISE_CLAIMS_ALWAYS` | `false` | yes | Put OpenID Connect Enterprise Extensions' `session_expiry` and `tenant` in every ID Token (#148's behaviour). Off by default (#1292): each is in an ID Token only when the client names it in the `id_token` member of a `claims` request, because the OpenID conformance suite reports a claim nobody requested. Both stay in `claims_supported`. See [Enterprise Extensions](oauth-oidc.md#enterprise-extensions-session_expiry-tenant-aud_sub-domain_hint). |
| `oauth2.didClaim` | `STS_OAUTH2_DID_CLAIM` | `false` | yes | The `did` claim (#693): a person's preferred DID, one they PROVED with their wallet on `/portal/self-issued`, in the ID Token and the UserInfo response behind the `did` scope. Released only when the client declares `did` on `oauthAllowedScope` (both modes; it is in no default set), asked for the scope, the person consented to it for that client themselves (a global consent does not count), and the account is not disabled; never to a pairwise or ephemeral client unless its `oauthDidClaimWithPairwise` is `TRUE`. A `did` claim from any other layer is removed. Off: `did` is not advertised and nothing is released. See [Configure OIDC flows](configure-oidc-flows.md#release-a-persons-did-as-a-claim). |
| `oauth2.claimsAggregation` | `STS_OAUTH2_CLAIMS_AGGREGATION` | `true` | yes | Whether the user portal offers Connected claim sources (`/portal/claim-sources`), OpenID Connect claims aggregation. On by default. Off hides that page and refuses a new link and its callback; a person may still unlink. It does not stop the claims from links already made, nor the claims this realm releases itself. |
| `oauth2.claimsLocales` | `STS_OAUTH2_CLAIMS_LOCALES` | `en-US` | yes | The language tags discovery lists in `claims_locales_supported`, before any tag stored only on a person (#1328). A `claims_locales` authorization parameter selects a stored language of `name`, `given_name`, `family_name`, `middle_name`, `nickname`, `address`, `profile` and `website`: one language replaces the untagged claim, and several also return `claim#tag`. A tag that is not well-formed or not stored is skipped. See [Claims languages](oauth-oidc.md#claims-languages). |
| `oauth2.sessionManagement` | `STS_OAUTH2_SESSION_MANAGEMENT` | `false` | yes | OpenID Connect Session Management 1.0 (#121). On: `check_session_iframe` in discovery, `session_state` on every OpenID Connect authentication response to an http(s) redirect URI, the OP iframe at `/oauth2/check_session` (framable only by the realm's registered redirect-URI origins), and the OP browser state as the script-readable cookie `sts_op_browser_state` (`SameSite=None` on an HTTPS port). Off by default: it adds a cross-site cookie, and browsers blocking third-party cookies defeat it anyway. |
| `oauth2.frontchannelLogout` | `STS_OAUTH2_FRONTCHANNEL_LOGOUT` | `true` | yes | OpenID Connect Front-Channel Logout 1.0: the two discovery members, the `sid` claim on an ID Token issued on a browser sign-on session, and a hidden iframe per registered `frontchannel_logout_uri` on every sign-out — with `iss` and `sid` where the client registered `frontchannel_logout_session_required`. Off, none of the three happens; `sid` stays while `oauth2.backchannelLogout` is on, so only both off restores the tokens issued before either feature existed. |
| `oauth2.frontchannelLogoutWaitS` | `STS_OAUTH2_FRONTCHANNEL_LOGOUT_WAIT_S` | `3` | yes | After an `/oauth2/logout` that notified relying parties by Front-Channel Logout, the seconds the sign-out page waits for their iframes to load before a `<meta>` refresh returns the browser to the checked `post_logout_redirect_uri` (section 4). The link stays beside it. `0` returns only when the link is followed. |
| `oauth2.backchannelLogout` | `STS_OAUTH2_BACKCHANNEL_LOGOUT` | `true` | yes | OpenID Connect Back-Channel Logout 1.0: `backchannel_logout_supported` and `backchannel_logout_session_supported` in discovery, the `sid` claim, and — whenever a session ends, by any door, by an account being disabled, or by EXPIRY — a signed (and where registered encrypted) Logout Token POSTed to every relying party on it that registered a `backchannel_logout_uri`. Each delivery is a persisted row sent once for the cluster and retried by any node; through the outbound policy (`federation.outbound`, https with the certificate verified, a private address dialled and pinned in product when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address refused). |
| `oauth2.backchannelLogoutOnExpiry` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_ON_EXPIRY` | `true` | yes | Send the Logout Tokens when a session EXPIRES — its lifetime ran out, or it went idle — as well as when somebody signs out. Off for a deployment whose relying parties deliberately outlive the provider's idle timeout, or a test that wants an expiry silent. Front-channel logout cannot follow an expiry either way: it needs the browser. |
| `oauth2.backchannelLogoutTokenTtlS` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_TOKEN_TTL_S` | `120` | yes | How far in the future a Logout Token's `exp` is — the specification's "at most two minutes". A token is signed once and resent unchanged while it is good; one that would expire before a retry is signed again with the same `jti`. |
| `oauth2.backchannelLogoutAttempts` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_ATTEMPTS` | `3` | yes | How many times one Logout Token is POSTed before the delivery becomes a dead letter. Only a timeout, a connection failure, a 5xx, 408 or 429 is retried; a 400 is final (section 2.8), and so is an outbound-policy refusal. |
| `oauth2.backchannelLogoutTimeoutMs` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_TIMEOUT_MS` | `5000` | yes | How long one POST may take. Nobody waits on it — the sign-out has already answered. |
| `oauth2.backchannelLogoutBackoffMs` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_BACKOFF_MS` | `1000` | yes | The wait before the second attempt, doubling before each one after. |
| `oauth2.backchannelLogoutLeaseMs` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_LEASE_MS` | `60000` | yes | How long one process holds its claim on one delivery attempt. A process that dies mid-attempt has it taken over after this, and the claim's time fences the stalled process out when it wakes. Never less than one request timeout and a second. |
| `oauth2.backchannelLogoutSweepS` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_SWEEP_S` | `10` | yes | How often every process looks for deliveries that are due — a retry whose backoff has passed, a lease that lapsed, a row restored after a restart. |
| `oauth2.backchannelLogoutConcurrency` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_CONCURRENCY` | `8` | yes | How many due deliveries one process attempts at once. Per process, like every other cap here. |
| `oauth2.backchannelLogoutRetentionS` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_RETENTION_S` | `86400` | yes | How long a delivery is kept after it was queued. A row still pending when this passes is dead-lettered, so nothing is pending for ever. |
| `oauth2.backchannelLogoutMaxRows` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_MAX_ROWS` | `2000` | yes | The most deliveries one realm keeps; past it the oldest FINISHED rows go first. |
| `oauth2.backchannelLogoutSummaryS` | `STS_OAUTH2_BACKCHANNEL_LOGOUT_SUMMARY_S` | `60` | yes | How often one realm's logout count may be logged. A dead letter or a deferred delivery is a warning (STS-OAUTH-0545); a count with neither is written only at debug. Never a line per attempt. |
| `oauth2.eddsaCurve` | `STS_OAUTH2_EDDSA_CURVE` | `Ed448` | yes | Which Edwards curve an `EdDSA` signature is made on (`Ed25519` or `Ed448`). RFC 8037 registers ONE algorithm value for both curves and puts the curve in the key itself, so a client registering `id_token_signed_response_alg="EdDSA"` has no way to say which it wants — this is that way. BOTH keys are published in the JWKS whatever this is set to, with different kids, so a verifier follows the kid and needs to know nothing about this setting. |
| `oauth2.clientAssertionSkewS` | `STS_OAUTH2_CLIENT_ASSERTION_SKEW_S` | `60` | yes | How far out an assertion's exp, nbf and iat may be and still be accepted (RFC 7523 section 3). It applies to BOTH halves of that profile — the `client_assertion` of section 2.2 and the `assertion` of the section 2.1 grant — because it answers "how far out may somebody else's clock be" and this service has no reason to hold two opinions about that. Sixty seconds is the usual allowance for two machines that are not synchronised. |
| `oauth2.clientAttestationTrustAnchors` | `STS_OAUTH2_CLIENT_ATTESTATION_TRUST_ANCHORS` | `(empty)` | yes | PEM certificates, concatenated: the trust anchors a Client Attestation's `x5c` chain must lead to (`attest_jwt_client_auth`, draft-ietf-oauth-attestation-based-client-auth-11 section 10.8). The signing certificate may not be self-signed (HAIP 1.0 section 4.4.1). Empty, with `oauth2.clientAttestationTrustedKeys` empty too, trusts no attester: the two attestation methods are then not advertised and every attestation is refused. |
| `oauth2.clientAttestationTrustedKeys` | `STS_OAUTH2_CLIENT_ATTESTATION_TRUSTED_KEYS` | `(empty)` | yes | A JWKS of client attester public keys: an attestation carrying no `x5c` must verify under one of them, narrowed by its `kid`. Symmetric and private keys are refused; a MAC-protected attestation is not accepted. Post-quantum (AKP) keys are accepted. |
| `oauth2.clientAttestationChallengeRequired` | `STS_OAUTH2_CLIENT_ATTESTATION_CHALLENGE_REQUIRED` | `true` | yes | Require every Client Attestation PoP to carry a challenge this server issued (`POST /oauth2/challenge`, or the `OAuth-Client-Attestation-Challenge` header on the previous response), each good for one request. A PoP without one is answered 400 `use_attestation_challenge` with a fresh challenge. **Turning it off is weaker and not recommended**: the PoP's `jti` and `iat` are then the only replay protection. The DPoP combined mode uses DPoP nonces instead. |
| `oauth2.clientAttestationChallengeTtlS` | `STS_OAUTH2_CLIENT_ATTESTATION_CHALLENGE_TTL_S` | `300` | yes | How long a challenge this server hands out is accepted in a Client Attestation PoP. |
| `oauth2.clientAttestationChallengeCacheSize` | `STS_OAUTH2_CLIENT_ATTESTATION_CHALLENGE_CACHE_SIZE` | `10000` | yes | The most unexpired challenges a realm holds; at the bound the oldest is dropped, and a client presenting it is given a fresh one. |
| `oauth2.clientAttestationMaxAgeS` | `STS_OAUTH2_CLIENT_ATTESTATION_MAX_AGE_S` | `86400` | yes | How long after its `iat` a Client Attestation is still fresh enough; an older one is answered `use_fresh_attestation`. |
| `oauth2.clientAttestationPopMaxAgeS` | `STS_OAUTH2_CLIENT_ATTESTATION_POP_MAX_AGE_S` | `300` | yes | How long after its `iat` a Client Attestation PoP is accepted, plus `oauth2.clientAssertionSkewS`; its `jti` is remembered for the same window. |
| `oauth2.fapiAllowClientAttestation` | `STS_OAUTH2_FAPI_ALLOW_CLIENT_ATTESTATION` | `false` | yes | Under a FAPI 2.0 profile, accept `attest_jwt_client_auth` and `attest_jwt_client_auth_dpop` beside mTLS and `private_key_jwt`, as HAIP 1.0 section 4 allows. Off, FAPI 2.0 section 5.3.2.1 item 6 is held to as written; FAPI 1.0 never accepts them. |
| `oauth2.jwtBearerGrant` | `STS_OAUTH2_JWT_BEARER_GRANT` | `true` | yes | Whether the token endpoint performs `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523 section 2.1). The metadata advertises the grant only while it is on, because a `grant_types_supported` member is a promise. It does NOT affect section 2.2 — client authentication by assertion — which is a different feature sharing a document format. |
| `oauth2.jwtBearerRequireRegisteredIssuer` | `STS_OAUTH2_JWT_BEARER_REQUIRE_REGISTERED_ISSUER` | `true` | yes | Whether that grant is refused when no application in the realm declares the assertion's `iss` on `oauthAssertionIssuer`. **ON, and it is one of only two refusals here that default to on** — federation is the other, for the same reason. Turning it off does not make the grant accept unsigned assertions; the signature still has to verify against a key registered for the issuer or a certificate this service issued. |
| `oauth2.jwtBearerMaxLifetimeS` | `STS_OAUTH2_JWT_BEARER_MAX_LIFETIME_S` | `300` | yes | The most seconds between an assertion's `iat` and its `exp` that this authorization server will accept in an RFC 7523 grant. RFC 7521 section 5.2 invites a server to refuse an assertion whose lifetime is unreasonable and leaves "unreasonable" to it; a short life is the whole difference between an assertion and a long-lived credential somebody has to be able to revoke. ZERO switches the check off, which is the way to exercise a client that mints day-long assertions. An assertion with no `iat` is measured from NOW to its `exp` — so leaving out the optional claim is not a way round the ceiling. IN PRODUCT MODE the same ceiling also applies to an RFC 7523 CLIENT assertion (private_key_jwt, client_secret_jwt), which there must carry an `exp` as well; development leaves client assertions uncapped, as it always did. |
| `oauth2.identityAssertionBinding` | `STS_OAUTH2_IDENTITY_ASSERTION_BINDING` | `auto` | yes | Whether an identity assertion (ID-JAG) has to be bound to a key the client proves, with a DPoP proof or a client certificate. `required` refuses to issue one without a key and to redeem one that names none. `optional` accepts both, and still binds one whenever the client proves a key. `auto` is required in product mode and optional in development. |
| `oauth2.actorProfile` | `STS_OAUTH2_ACTOR_PROFILE` | `off` | yes | Whether an identity assertion (ID-JAG) says which agent acts for the person, by the OAuth Actor Profile for Delegation. `00` is that draft's revision, and every authorization server that exchanges assertions with this one has to follow the same one. With it on, an agent names itself with an actor_token when it asks for the assertion, and the token issued for the assertion carries the same actors. A Transaction Token made from such a token names them too, with the client that asked for it outermost. With it off, an actor_token sent for an identity assertion is not read. |
| `oauth2.actorChainDepth` | `STS_OAUTH2_ACTOR_CHAIN_DEPTH` | `4` | yes | How many actors, one acting for the next, an identity assertion may name while oauth2.actorProfile is on. A request that would add one more is refused, and so is an assertion that arrives with more. A chain is never shortened. |
| `oauth2.identityContinuation` | `STS_OAUTH2_IDENTITY_CONTINUATION` | `off` | yes | Whether a service that was called with a person's access token may carry that work on at an authorization server further on, by the Identity Continuation Assertion for ID-JAG. `02` is that draft's revision, and every server in the chain has to follow the same one. It is on for both sides: this service begins and continues chains as the identity provider, and attests what it accepted as the authorization server of an API. Turning it on allows nothing until the record of an authorization server says who may continue and to where. |
| `oauth2.continuationHops` | `STS_OAUTH2_CONTINUATION_HOPS` | `16` | yes | How many identity assertions (ID-JAGs) may be issued in one chain, on all its branches together and the first one included. A chain begun again from the same sign-in or refresh token, by the same client for the same server, is counted with it. |
| `oauth2.continuationFanOut` | `STS_OAUTH2_CONTINUATION_FAN_OUT` | `0` | yes | How many times work may be continued from one step of a chain. 0 sets no limit of its own, and the limit on the steps of a chain still applies. |
| `oauth2.continuationRate` | `STS_OAUTH2_CONTINUATION_RATE` | `0` | yes | How many identity assertions may be issued in one chain in one minute. 0 sets no limit. Requests that were refused are not counted. |
| `oauth2.continuationLifetimeS` | `STS_OAUTH2_CONTINUATION_LIFETIME_S` | `28800` | yes | How long after its first identity assertion work may still be continued. A chain ends sooner when the sign-in or the grant it was begun from does. |
| `oauth2.continuationRetryS` | `STS_OAUTH2_CONTINUATION_RETRY_S` | `60` | yes | How long the same request, sent again with the same Identity Continuation Assertion, is given the same identity assertion, for a client that lost the first answer. 0 refuses every second use. The answer is kept encrypted, and only that assertion decrypts it. |
| `oauth2.identityAssertionTrustPolicy` | `STS_OAUTH2_IDENTITY_ASSERTION_TRUST_POLICY` | `off` | yes | Whether an authorization server that accepts identity assertions (ID-JAGs) from other identity providers may have a trust policy, by the OAuth Trust Framework for JWT Authorization Grants. `01` is that draft's revision. A server with no policy accepts the issuers it lists, as before. One with a policy accepts only what satisfies it, and accepts nothing while this is off. |
| `oauth2.trustPolicyResolver` | `STS_OAUTH2_TRUST_POLICY_RESOLVER` | (none) | yes | The https address of a DNS over HTTPS resolver (RFC 8484), asked whether the owner of an email domain lets an identity provider speak for its people. It has to validate every answer with DNSSEC: an answer it does not mark as validated is taken to be from a domain that is not signed. With none, no domain's policy can be read, and a trust policy that needs one accepts nothing. |
| `oauth2.publicSuffixListUrl` | `STS_OAUTH2_PUBLIC_SUFFIX_LIST_URL` | `https://publicsuffix.org/list/public_suffix_list.dat` | yes | Where the public suffix list is fetched from, which says whose domain an email address is in. It is fetched only when a trust policy asks about a domain, at most once a day in each process, and is not used once it is 30 days old. |
| `oauth2.saml2BearerGrant` | `STS_OAUTH2_SAML2_BEARER_GRANT` | `true` | yes | Whether the token endpoint performs `grant_type=urn:ietf:params:oauth:grant-type:saml2-bearer` (RFC 7522 section 2.1). The metadata advertises the grant only while it is on. **It is a separate setting from `oauth2.jwtBearerGrant` and not the same switch**: RFC 7522 and RFC 7523 are two profiles of one framework and a deployment legitimately offers one and not the other, so a single switch would make "turn the JWT grant off" also turn off a grant a SAML deployment depends on. It does NOT affect section 2.2 — client authentication by SAML assertion. |
| `oauth2.saml2BearerRequireRegisteredIssuer` | `STS_OAUTH2_SAML2_BEARER_REQUIRE_REGISTERED_ISSUER` | `true` | yes | Whether that grant is refused when no application in the realm declares the assertion's `<Issuer>` on `oauthSamlAssertionIssuer`. **ON**, for the reason the JWT row above is on. Turning it off does not make the grant accept unsigned assertions, and it does not make it accept a certificate this service holds no registration for: a SAML assertion is only ever verified against a certificate registered against the asserting party under the RFC 7522 attributes, and there is no setting that changes that. |
| `oauth2.saml2BearerMaxLifetimeS` | `STS_OAUTH2_SAML2_BEARER_MAX_LIFETIME_S` | `300` | yes | The most seconds between a SAML assertion's `IssueInstant` and its expiry that this authorization server accepts. RFC 7522 section 3 item 6 says a server may reject an assertion whose `NotOnOrAfter` is unreasonably far in the future and leaves "unreasonable" to it. Zero switches the check off. The expiry it measures to is the `<Conditions>` `NotOnOrAfter` where there is one and the `<SubjectConfirmationData>` one otherwise, which is item 4's own ordering. |
| `oauth2.assertionReplayCacheSize` | `STS_OAUTH2_ASSERTION_REPLAY_CACHE_SIZE` | `1000` | yes | How many unexpired rows the USED-ASSERTION HISTORY holds per trust realm: every RFC 7523 JWT and RFC 7522 SAML assertion accepted, as client authentication or as a grant, in ONE history. The history persists in the ldif and postgres stores in both modes, so this bounds a file or a table as well as memory. **A FULL HISTORY REFUSES THE NEXT ASSERTION RATHER THAN FORGETTING A LIVE ONE**: dropping the oldest entry whether or not it had expired would let a captured assertion be replayed as soon as enough newer ones had pushed it out. Expired rows are swept first, so the refusal is reached only by that many assertions being live at once — raise this, or shorten oauth2.jwtBearerMaxLifetimeS, rather than accept a replay window. /admin/used-assertions lists what is held. |
| `oauth2.dpopNonceRequired` | `STS_OAUTH2_DPOP_NONCE_REQUIRED` | `false` | yes | Require every DPoP proof to carry a nonce this server supplied (RFC 9449 sections 8 and 9), which turns the first request of a session into a 401 or 400 and a retry. It makes proofs FRESHER and never makes them mandatory: a request with no DPoP header is still a Bearer request. PER TRUST REALM: a realm turning it on turns it on for that realm alone. This row — through /admin/oauth2 or POST /admin-api/config/set, both behind a credential — is the only way to change it, in either mode. |
| `oauth2.dpopIatSkewS` | `STS_OAUTH2_DPOP_IAT_SKEW_S` | `300` | yes | How far a DPoP proof's `iat` may be from now, either way (RFC 9449 section 11.1). It is how long a captured proof stays useful for the same method and URI, so it is short; the jti replay cache remembers a proof for twice this, so the two cover the same span. |
| `oauth2.dpopNonceTtlS` | `STS_OAUTH2_DPOP_NONCE_TTL_S` | `300` | yes | How long a server-supplied DPoP nonce is accepted after it was handed out. Only read while oauth2.dpopNonceRequired is on. |
| `oauth2.dpopReplayCacheSize` | `STS_OAUTH2_DPOP_REPLAY_CACHE_SIZE` | `10000` | yes | How many live DPoP proof IDs (jti) a trust realm remembers, each for twice oauth2.dpopIatSkewS. \*\*A FULL HISTORY REFUSES THE NEXT PROOF (STS-OAUTH-0554) RATHER THAN FORGETTING A LIVE ONE\*\*, since a forgotten jti is a proof that can be replayed. |
| `oauth2.dpopNonceCacheSize` | `STS_OAUTH2_DPOP_NONCE_CACHE_SIZE` | `10000` | yes | How many server-issued DPoP nonces a trust realm holds. Past it the OLDEST is dropped: a client presenting it is answered use_dpop_nonce with a fresh one, which RFC 9449 section 8 already requires it to handle. |
| `oauth2.codeReplayIdempotent` | `STS_OAUTH2_CODE_REPLAY_IDEMPOTENT` | `false` | yes | **Weaker than the specification — leave it off.** With it on, an IDENTICAL repeat of a Token Request for an authorization code already redeemed is answered with the tokens it already got, for the rest of the code's own lifetime. RFC 6749 section 4.1.2 says a code used twice MUST be refused; off (the default) it is, and everything the first redemption bought is revoked (section 10.5). RFC 9700, OAuth 2.1, FAPI and product mode ignore it. On, each redeemed code's whole token response is kept for the rest of its lifetime so it can be sent again; off, only the issued tokens' `jti` values are kept. |
| `oauth2.refreshTokenRotation` | `STS_OAUTH2_REFRESH_TOKEN_ROTATION` | `false` | yes | Issue a NEW refresh token on every refresh, refuse the one that was spent, and treat a replay as a compromise — the whole token family is revoked, not just the token replayed (OAuth 2.1 section 4.3.1, RFC 9700 section 4.14.2). **RFC 9700 mode and OAuth 2.1 mode already do this for every client**, so this row is how to have it with both modes off; turning it off while a mode is on changes nothing, because the mode is the stricter answer. What it does NOT bring with it is the rest of RFC 9700 section 2.2.2 — the idle timeout and the refusal of a refresh naming no client stay behind `oauth2.rfc9700`, because neither is what asking for rotation asked for. (A token presented by a DIFFERENT client, and a refresh asking for more scope than its grant, are RFC 6749 section 6's own MUSTs and refused in every mode.) A refresh token minted before it was turned on carries no family and is rotated from its next use, so there is nothing to migrate. |
| `oauth2.refreshTokenRequireDpop` | `STS_OAUTH2_REFRESH_TOKEN_REQUIRE_DPOP` | `false` | yes | REFUSE to issue a refresh token to a request carrying no DPoP proof, and refuse the refresh grant unless the presented refresh token is bound (`cnf.jkt`) to the key that proves this request (RFC 9449 section 5). With it on, a confidential client's refresh token is bound too; off, section 5 leaves one unbound, since its client authentication constrains it (#176). **Neither OAuth 2.1 nor RFC 9700 asks for this** — section 4.3.1 wants a public client's refresh token sender-constrained *or* rotated, and this service rotates — so it is off unless somebody sets it. An UNBOUND refresh token is refused rather than bound on first use: binding it here would let whoever is holding it choose the key, which is the opposite of the guarantee the setting was turned on for. The WHOLE token request is refused rather than the refresh token quietly dropped, so a client never receives an access token it can use beside a refresh token it cannot. **Nothing is exempt from this row and nothing needs to be**: `/admin` and `/portal` are OpenID Connect clients of this service and carry a DPoP key of their own, proving it on every back-channel token call, so turning this on does not lock an operator out of either. The two clients named on the row below are exempt from THAT row alone. |
| `oauth2.refreshTokenRequireMtls` | `STS_OAUTH2_REFRESH_TOKEN_REQUIRE_MTLS` | `false` | yes | The same refusal for RFC 8705: no refresh token is issued over a connection carrying no verified client certificate, and the refresh grant requires the presented token's `cnf["x5t#S256"]` to match the certificate on THIS connection. Section 7.1 still passes a client that authenticated with `tls_client_auth` or `self_signed_tls_client_auth` on the same request and owns the token — its refresh token is bound to the CLIENT, so it may rotate its certificate. **It needs the main port bound as HTTPS** (`global.https`), which is the only way a certificate can be asked for at all; with HTTP every affected request is refused instead. The seeded `sts-admin-console` and `sts-user-portal` clients are EXEMPT from this row and nothing else: they redeem over a loopback call from this process to itself, where there is no certificate to present and nobody on the other end who is not already this process. `sts-debugger-ui` is deliberately NOT exempt — the embedded debugger is an ordinary client and is configured to match the realm it points at. |
| `oauth2.accessTokenRequireDpop` | `STS_OAUTH2_ACCESS_TOKEN_REQUIRE_DPOP` | `false` | yes | Refuse any inbound request that presents an access token as anything other than a proved, DPoP-bound token — the token must carry `cnf.jkt` and the request must carry a proof for that key. It covers every surface that accepts a PRESENTED access token: UserInfo, the RFC 9470 step-up resource, the three OpenID4VCI endpoints, `/scim/v2`, the Shared Signals endpoints, `/admin-api` and the embedded debugger's listener. It does not cover what is not an OAuth access token presented as a credential: GNAP's own tokens, an RFC 7592 registration access token, or the endpoints that take a token as a PARAMETER (introspection, revocation, token exchange). **This is a resource-side refusal only**: the token endpoint goes on minting Bearer tokens, which those resources then refuse — which is exactly what lets a client be tested against the refusal. A token this service did not issue is held to it too, because the confirmation a token carries can be read without trusting the token. `/admin/api-explorer` stops working while it is on, because its script sends a plain `Bearer` header. |
| `oauth2.httpSignatures` | `STS_OAUTH2_HTTP_SIGNATURES` | `off` | yes | The FAPI 2.0 HTTP Signatures profile (RFC 9421 with RFC 9530, draft of 26 June 2026) at every resource server that takes an OAuth access token. `off` signs no response unless the request was signed; `sign-responses` signs every response to a request whose access token was accepted, with `tag="fapi-2-response"` and the realm key `oauth2.httpSignatureResponseAlg` names; `require-requests` does that and refuses, with 401, a request with no valid `fapi-2-request` signature by a key in the client's registered `jwks` or `jwks_uri`. A signature a client sends is verified in every setting. One client can require signed requests of itself with `oauthHttpSignedRequests` on its entry. See [FAPI 2.0 HTTP Signatures](oauth-security.md#fapi-20-http-signatures). |
| `oauth2.httpSignatureMaxAgeS` | `STS_OAUTH2_HTTP_SIGNATURE_MAX_AGE_S` | `60` | yes | How far a signed resource request's `created` may be from this server's clock, in either direction, before it is refused with 401. The draft recommends 1 minute. |
| `oauth2.httpSignatureResponseAlg` | `STS_OAUTH2_HTTP_SIGNATURE_RESPONSE_ALG` | `ES384` | yes | Which of the realm's keys signs a resource response, by its JWS algorithm: `ES384` (default), `ES256`, `EdDSA` (Ed25519 only under FAPI 2.0, so `oauth2.eddsaCurve` must be `Ed25519`), `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, or (#2685) one of the seven JOSE composites (ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384, ML-DSA-44-Ed25519, ML-DSA-65-Ed25519 and ML-DSA-87-Ed448). **Warning:** the ML-DSA and composite choices are post-quantum and only an RFC 9964 (or draft-ietf-jose-pq-composite-sigs) client can verify them. They are not FAPI 2.0 algorithms. The RSA key is not offered: it is published as RS256, which FAPI 2.0 does not allow. |
| `oauth2.accessTokenRequireMtls` | `STS_OAUTH2_ACCESS_TOKEN_REQUIRE_MTLS` | `false` | yes | The RFC 8705 half of the row above, at the same surfaces: a presented access token must carry `cnf["x5t#S256"]` and the connection must carry that certificate. **It needs the main port bound as HTTPS** (`global.https`), and the debugger's listener ASKS for a client certificate so that a bound token can be presented there at all — asked for, never required, the posture the main port takes. Where a certificate cannot be asked for the affected request is refused with `STS-OAUTH-0527` rather than let through. |
| `oauth2.accessTokenRequireSenderConstraint` | `STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT` | `false` (`true` in product) | yes | On in product and off in development. The token endpoint issues an access token only to a request that binds it, by a DPoP proof or the connection's client certificate, either one, and a resource refuses a presented token bound to neither (`STS-OAUTH-1056`). The authorization endpoint refuses a `token` response type (ASVS 5.0.0 10.3.5, 10.4.14). Set `STS_OAUTH2_ACCESS_TOKEN_REQUIRE_SENDER_CONSTRAINT=false` to mint and accept bearer tokens. The two named-binding rows stay off. |
| `oauth2.openRegistration` | `STS_OAUTH2_OPEN_REGISTRATION` | `false` | yes | Whether POST /oauth2/register (RFC 7591) accepts a registration from anybody who can reach it IN PRODUCT MODE. Development always does — it is how a client under test registers itself — and this setting changes nothing there. In product it is OFF, the endpoint refuses with `access_denied` naming this setting, and `registration_endpoint` is left out of both discovery documents: a published endpoint that refuses every caller is a promise broken. Create applications through /admin or /admin-api instead, which require a credential. Turning it on is a decision to let the internet mint confidential clients on this authorization server. |
| `oauth2.softwareStatementRequireTrustedIssuer` | `STS_OAUTH2_SOFTWARE_STATEMENT_REQUIRE_TRUSTED_ISSUER` | `true` | yes | Whether registration refuses a `software_statement` whose issuer nothing in this realm trusts, with `unapproved_software_statement`, in both modes. Off, such a statement is accepted UNVERIFIED: its claims lose to the JSON, the entry records it as untrusted, and it never opens a closed endpoint. A malformed, unsigned, badly signed or expired statement is refused either way. |
| `oauth2.softwareStatementOpensRegistration` | `STS_OAUTH2_SOFTWARE_STATEMENT_OPENS_REGISTRATION` | `true` | yes | Whether a registration carrying a TRUSTED software statement is accepted where `POST /oauth2/register` is otherwise closed (product mode, `oauth2.openRegistration` off). While on, `registration_endpoint` stays advertised, and a client registered this way must present a trusted statement from the same issuer with every RFC 7592 update. |
| `oauth2.softwareStatementRequired` | `STS_OAUTH2_SOFTWARE_STATEMENT_REQUIRED` | `false` | yes | Whether registration and RFC 7592 updates refuse a document carrying no `software_statement`, with `invalid_software_statement`. |
| `oauth2.authorizationDetailsMaxEntries` | `STS_OAUTH2_AUTHORIZATION_DETAILS_MAX_ENTRIES` | `20` | yes | How many objects one RFC 9396 `authorization_details` array may carry at the authorization, token and pushed authorization request endpoints. A longer array is refused `invalid_authorization_details` before any type's schema is run. |
| `oauth2.requireSignedRequestObject` | `STS_OAUTH2_REQUIRE_SIGNED_REQUEST_OBJECT` | `false` | yes | RFC 9101 section 10.5 for the whole realm: an authorization request with no request object, or with an unsigned one, is refused. Published as `require_signed_request_object`, and `none` leaves `request_object_signing_alg_values_supported`. A client's own `require_signed_request_object` and a named authorization server's member do the same for that client or that server. |
| `oauth2.requireRequestObjectType` | `STS_OAUTH2_REQUIRE_REQUEST_OBJECT_TYPE` | `false` | yes | Whether a request object must carry `typ: oauth-authz-req+jwt`. Off, a missing `typ` or `JWT` is accepted and only a JWT typed as something ELSE (section 10.8) is refused. |
| `oauth2.requireRequestObjectIssuerAudience` | `STS_OAUTH2_REQUIRE_REQUEST_OBJECT_ISSUER_AUDIENCE` | `false` | yes | Whether a request object must carry `iss` and `aud`. They are checked wherever present either way: `iss` must be the client and `aud` this authorization server's issuer or its authorization endpoint. |
| `oauth2.requestUriTimeoutMs` | `STS_OAUTH2_REQUEST_URI_TIMEOUT_MS` | `5000` | yes | How long fetching a registered `request_uri` may take before the request is refused `invalid_request_uri`: the deadline for the whole fetch (the wait for a connection, the connect, the handshake and the answer), and the longest pause while the answer arrives. |
| `oauth2.requestUriMaxBytes` | `STS_OAUTH2_REQUEST_URI_MAX_BYTES` | `65536` | yes | The largest request object a `request_uri` may answer with; a longer answer is abandoned and refused. |
| `oauth2.requestObjectJtiOnce` | `STS_OAUTH2_REQUEST_OBJECT_JTI_ONCE` | `true` | yes | Whether a request object's `jti` is accepted once. It is spent when an authorization response is issued on the object or a pushed authorization request keeps it, and a replay after that is refused with `invalid_request_object`. An object with no `jti` is accepted either way. |
| `oauth2.requestObjectJtiRetentionS` | `STS_OAUTH2_REQUEST_OBJECT_JTI_RETENTION_S` | `3600` | yes | How long a spent `jti` is remembered when its request object has no `exp`. After this a replay of such an object is accepted; one with `exp` is remembered until then plus `oauth2.clientAssertionSkewS`. |
| `oauth2.clientJwksCacheS` | `STS_OAUTH2_CLIENT_JWKS_CACHE_S` | `300` | yes | How long a JSON Web Key Set fetched from a client's registered `jwks_uri` is reused (#120). The fetch takes the federation outbound policy. Zero keeps a set for a second. Each process of the service keeps a copy of its own. |
| `oauth2.clientJwksRefetchS` | `STS_OAUTH2_CLIENT_JWKS_REFETCH_S` | `30` | yes | A client assertion or request object naming a `kid` the cached set lacks fetches the `jwks_uri` again, at most this often, so a client that rotated its keys is picked up without a made-up `kid` forcing a fetch per request. Each process of the service counts this on its own. |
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
| `oauth2.requestUriFragmentCheck` | `STS_OAUTH2_REQUEST_URI_FRAGMENT_CHECK` | `true` | yes | OpenID Connect Core section 6.2 gives a request_uri's fragment as the base64url SHA-256 of its content, a signal that a cached copy is out of date. ON (the default) also treats a fragment of that shape as an integrity check, and refuses content that does not hash to it. The section does not require an OP to verify it, and the OpenID conformance suite's request_uri modules send a fragment hashed from random bytes, so its OpenID Connect realms turn this off. Off, the fragment only names a version of the content for `oauth2.requestUriCacheS`. |
| `oauth2.requestUriCacheS` | `STS_OAUTH2_REQUEST_URI_CACHE_S` | `0` | yes | How long a fetched request object is reused for the same `request_uri` (OpenID Connect Core section 6.2). Zero fetches on every request — and the authorization endpoint runs each request twice, before and after sign-in. A fragment names a version, so a changed fragment is a different entry. |
| `oauth2.requestObjectEncryptionKeyBits` | `STS_OAUTH2_REQUEST_OBJECT_ENCRYPTION_KEY_BITS` | `2048` (`3072` in product) | yes | The size of the realm's RSA request object encryption key, published in the JWKS with `use: "enc"`. Read when a key set is made. |
| `oauth2.requestObjectEncryptionCurve` | `STS_OAUTH2_REQUEST_OBJECT_ENCRYPTION_CURVE` | `P-384` | yes | The curve of the realm's EC request object encryption key (ECDH-ES), published beside the RSA one. Read when a key set is made. |
| `oauth2.pushedAuthorizationRequests` | `STS_OAUTH2_PUSHED_AUTHORIZATION_REQUESTS` | `true` | yes | RFC 9126: offer `POST /oauth2/par` and publish `pushed_authorization_request_endpoint`. Off, the member is removed and the endpoint answers 404; a `request_uri` already issued stays usable. |
| `oauth2.requirePushedAuthorizationRequests` | `STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS` | `false` (`true` in product) | yes | RFC 9126 section 4 for the whole realm, on in product and off in development (ASVS 5.0.0 10.4.13): an authorization request that was not pushed is refused `invalid_request`. Published as `require_pushed_authorization_requests`. A client's own member and a named authorization server's do the same for that client or server. Set `STS_OAUTH2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS=false` to allow a request in the browser's query. |
| `oauth2.authorizationDetailsRequirePar` | `STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR` | `false` (`true` in product) | yes | On in product and off in development (ASVS 5.0.0 10.4.15). On, the authorization endpoint refuses a request that carries RFC 9396 `authorization_details` and was not pushed (a 400 on this server, `STS-OAUTH-1015`), and refuses a signed request object passed by value for the same reason. A request with no `authorization_details` is unaffected. Set `STS_OAUTH2_AUTHORIZATION_DETAILS_REQUIRE_PAR=false` to accept them on the front channel. |
| `oauth2.requirePublicKeyClientAuthentication` | `STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION` | `false` (`true` in product) | yes | On in product and off in development (ASVS 5.0.0 10.4.16). On, a client authenticates with a replay-resistant public-key method (`private_key_jwt`, `tls_client_auth`, `self_signed_tls_client_auth`, `saml2_bearer` or an attestation method). A shared secret and any other public client are refused `invalid_client` (`STS-OAUTH-1057`). `sts-admin-console`, `sts-user-portal`, `sts-report` and `sts-remote-pep` stay public while their method is `none`. An omitted method is `client_secret_basic` and is refused. Discovery omits the refused methods while this is on. Set `STS_OAUTH2_REQUIRE_PUBLIC_KEY_CLIENT_AUTHENTICATION=false` to allow secrets and other public clients. |
| `oauth2.parRequestUriLifetimeS` | `STS_OAUTH2_PAR_REQUEST_URI_LIFETIME_S` | `60` | yes | The `expires_in` of a pushed `request_uri`, 5 to 600 seconds. It covers the whole sign-in: the `request_uri` is read again after the sign-in and consent screens and spent when the authorization response is issued. |
| `oauth2.parMaxRequests` | `STS_OAUTH2_PAR_MAX_REQUESTS` | `10000` | yes | How many live pushed requests one realm holds. Expired ones are swept first; a full store refuses the next push 503 rather than forgetting a live one. |
| `oauth2.parMaxBodyBytes` | `STS_OAUTH2_PAR_MAX_BODY_BYTES` | `65536` | yes | The largest body `/oauth2/par` accepts; a larger one is 413. |
| `oauth2.parRequestsPerMinute` | `STS_OAUTH2_PAR_REQUESTS_PER_MINUTE` | `600` | yes | Pushes one client_id may make from one address per `security.rateLimitWindowS` before a 429 (the address bucket is ten times this). |
| `oauth2.parAllowUnregisteredRedirectUris` | `STS_OAUTH2_PAR_ALLOW_UNREGISTERED_REDIRECT_URIS` | `false` | yes | RFC 9126 section 2.4: a client that authenticated at the push may name a redirect URI it never registered. A public client never may; asked again when the `request_uri` is used. |
| `oauth2.stepUpAcrValues` | `STS_OAUTH2_STEP_UP_ACR_VALUES` | *(empty)* | yes | RFC 9470 section 3 at this service's own resource server (UserInfo, the OpenID4VCI endpoints, SCIM, Shared Signals): space-separated acr values, most preferred first. A token meeting none is challenged 401 `insufficient_user_authentication`. Ordered `0` < `1` < `mfa`. Empty requires nothing. |
| `oauth2.stepUpMaxAgeS` | `STS_OAUTH2_STEP_UP_MAX_AGE_S` | `-1` | yes | RFC 9470's `max_age` at the same endpoints: a token whose `auth_time` is older, or absent, is challenged. `-1` requires nothing; `0` is a real requirement. |
| `oauth2.softwareStatementLifetimeS` | `STS_OAUTH2_SOFTWARE_STATEMENT_LIFETIME_S` | `31536000` | yes | The `exp` of a software statement this realm issues, as seconds after issue, unless the issue request names its own. Zero issues one with no `exp`. |
| `oauth2.softwareStatementSigningAlg` | `STS_OAUTH2_SOFTWARE_STATEMENT_SIGNING_ALG` | `RS256` | yes | The JWS algorithm a software statement this realm issues is signed with (#2694); any asymmetric JWS algorithm. A post-quantum choice needs `keys.postQuantumSigning` on; with it off, or RS256 under `keys.pqcOnly`, the realm's default signs. |
| `oauth2.clientSecretOverlapS` | `STS_OAUTH2_CLIENT_SECRET_OVERLAP_S` | `604800` | yes | How long the secrets a ROTATION replaced (Rotate secret on /admin/applications, or rotate-secret on /admin-api) go on authenticating at the token endpoint beside the new one, so a client can change over without an outage: a rotation sets each live secret's expiry to now plus this, or leaves an earlier one. |
| `oauth2.clientSecretsMax` | `STS_OAUTH2_CLIENT_SECRETS_MAX` | `5` | yes | How many client secrets one application may hold at once (each a record on oauthClientSecret with its own expiry). Adding or rotating in a secret past this is refused (STS-REG-0208); remove one first. |
| `oauth2.clientSecretLifetimeDays` | `STS_OAUTH2_CLIENT_SECRET_LIFETIME_DAYS` | `365` | yes | The lifetime, in days (0 to 730), of every client secret this service mints or is given — a regeneration, a rotation, an added secret, a value typed on the console — unless the add form names another, or the create form does for an application's first secret, and so the `client_secret_expires_at` RFC 7591 section 3.2.1 publishes for a client registered at POST /oauth2/register. The default is 365 days (ASVS 5.0.0 13.3.4; it was 0 until 1.2.0, and a secret made before keeps the expiry it has); ZERO is that section's own "never". It is stamped on each secret when it is made and is not moved by a later change. It replaced `oauth2.registeredSecretLifetimeS` (seconds) on 2026-10-01, which is refused at start. |
| `oauth2.clientSecretAutoRotate` | `STS_OAUTH2_CLIENT_SECRET_AUTO_ROTATE` | *(empty)* | yes | The applications whose client secret the daily `oauth2.client-secret-expiry` job rotates before it expires. Each entry is a `client_id`, or `client_id=destination/secret-name` to push the new secret to that secret destination before it is committed. Without a destination the client reads its new secret from its RFC 7592 configuration. The old secret still works for `oauth2.clientSecretOverlapS`. See [Applications](applications.md#automatic-rotation). |
| `oauth2.clientSecretAutoRotateDays` | `STS_OAUTH2_CLIENT_SECRET_AUTO_ROTATE_DAYS` | `30` | yes | How long before its primary secret expires a listed application is rotated. |
| `oauth2.clientSecretExpiryWarningDays` | `STS_OAUTH2_CLIENT_SECRET_EXPIRY_WARNING_DAYS` | `14` | yes | The daily scheduler job oauth2.client-secret-expiry writes an audit row and a warning for every application holding a secret that expires within this many days (the expiry on each oauthClientSecret record), and /admin/applications marks it. |
| `oauth2.registeredClientIdPrefix` | `STS_OAUTH2_REGISTERED_CLIENT_ID_PREFIX` | `sts-client-` | yes | What a client_id minted by POST /oauth2/register starts with, before its random part. RFC 7591 leaves the shape to the server; a prefix is how an operator tells a dynamically registered client from one created by hand in a list. |
| `oauth2.registeredClientIdBytes` | `STS_OAUTH2_REGISTERED_CLIENT_ID_BYTES` | `8` | yes | How many random bytes follow the prefix in a registered client_id, base64url-encoded. A client_id is not a secret, so this is about collisions and not about guessing. |
| `oauth2.registeredSecretBytes` | `STS_OAUTH2_REGISTERED_SECRET_BYTES` | `48` | yes | How many random bytes make a registered client's `client_secret` and its RFC 7592 `registration_access_token`. Both ARE secrets, which is why the floor is 16 bytes (128 bits). 48 by default (#202): a `client_secret_jwt` client signs with the UTF-8 octets of its base64url secret, and RFC 7518 section 3.2 requires at least the hash output, which product mode enforces — 48 bytes are 64 characters, enough for HS512. **Warning: below 24 even HS256 is refused in product mode, and below 48 HS512 is.** |
| `oauth2.authorizationCodeTtlS` | `STS_OAUTH2_AUTHORIZATION_CODE_TTL_S` | *(300; 60 in product)* | yes | How long an authorization code may wait to be redeemed: at most 300 seconds. A value you set is kept in either mode. RFC 6749 section 4.1.2 recommends at most ten minutes. It is ALSO what RFC 9700 mode's transaction memory is measured from — a PKCE challenge or nonce is remembered for twice this — so the two cannot drift apart. A code already issued keeps the expiry it was minted with. |
| `oauth2.redeemedCodeCacheSize` | `STS_OAUTH2_REDEEMED_CODE_CACHE_SIZE` | `10000` | yes | How many redeemed authorization codes a trust realm remembers. A repeat of a remembered code is refused in every mode, naming when and by which client it was redeemed (or the field that differs), and the tokens it bought are revoked (RFC 6749 section 10.5); only with oauth2.codeReplayIdempotent on is an identical repeat answered with the tokens it already got. |
| `oauth2.maxPendingTransactions` | `STS_OAUTH2_MAX_PENDING_TRANSACTIONS` | `500` | yes | How many authorization transactions RFC 9700 mode remembers to refuse a reused PKCE challenge or nonce. Past it the oldest is forgotten, and a forgotten one is a reuse check NOT made rather than a false refusal — which is the safe direction for this cache, because what it protects against is a client bug and not a captured credential. |
| `oauth2.maxRefreshTokenFamilies` | `STS_OAUTH2_MAX_REFRESH_TOKEN_FAMILIES` | `2000` | yes | How many refresh tokens are tracked for rotation and replay detection wherever rotation is required — RFC 9700 mode, OAuth 2.1 mode or `oauth2.refreshTokenRotation`. When it is full, EXPIRED ones are forgotten first, then ROTATED ones (already revoked, so a replay of one is still refused — what is lost is the whole-family revocation that replay would trigger), and only then the oldest live one, with a warning. A live one forgotten still works; its next rotation starts a new family. Raise it for a deployment with more concurrently live refresh tokens than this. |
| `oauth2.allowUndeclaredGrants` | `STS_OAUTH2_ALLOW_UNDECLARED_GRANTS` | `false` | yes | Product mode only. Off, the default, a client that declares no grant types may use `authorization_code` and `refresh_token` alone, and one that declares no response types (and not the implicit grant) may use `response_type=code` alone. On, it may use any grant this service offers and ask for any response type; it is still answered only in the response modes its declared response types need (`code`'s where it declares none), so an implicit or hybrid response is refused unless `oauth2.emptyResponseModesMeanAny` is on as well. WARNING: ASVS 5.0.0 requirement 10.4.4 limits a client to the grants it needs, so leave this off outside a test stack. |
| `oauth2.emptyResponseModesMeanAny` | `STS_OAUTH2_EMPTY_RESPONSE_MODES_MEAN_ANY` | `false` | yes | Product mode only. Off, the default, a client whose `oauthResponseMode` lists nothing is held at the authorization endpoint to the response modes its response types need (`code` where it declares none), derived when it asks; nothing stored changes. On, it may use any response mode this service offers, as before 1.2.0. WARNING: ASVS 5.0.0 requirement 10.4.12 limits a client to the response modes it needs, so turn this on only while a client's list is being written. |
| `oauth2.signedMetadataAlgorithm` | `STS_OAUTH2_SIGNED_METADATA_ALGORITHM` | `ES384` | yes | The JWS algorithm of the `signed_metadata` member of the RFC 8414 document, the OpenID Provider Configuration and the OID4VCI issuer metadata. Every value is one this realm holds a key for, and every key is in /oauth2/jwks under its own kid. ML-DSA-44, -65 and -87 and (#2694) the seven composite ML-DSA algorithms are offered; SLH-DSA is not, because some signed metadata is signed on the request thread. A value the realm may not sign with (RS256 under keys.pqcOnly, one keys.signingAlgorithms leaves out) signs with the realm's default algorithm instead. |
| `oauth2.accessTokenCertificateHeader` | `STS_OAUTH2_ACCESS_TOKEN_CERTIFICATE_HEADER` | `x5u` | yes | Whether an ACCESS TOKEN names the certificate chain of the key that signed it — every grant, the management API's tokens included. An access token rides in an Authorization header, so `x5c` here is several kilobytes per request past every proxy on the way. |
| `oauth2.idTokenCertificateHeader` | `STS_OAUTH2_ID_TOKEN_CERTIFICATE_HEADER` | `x5u` | yes | Whether an ID TOKEN names the certificate chain of the key that signed it, in RS256 and in whatever id_token_signed_response_alg a client registered — the post-quantum keys included, once certified. |
| `oauth2.refreshTokenCertificateHeader` | `STS_OAUTH2_REFRESH_TOKEN_CERTIFICATE_HEADER` | `x5u` | yes | Whether the signed JWT INSIDE a refresh token names the certificate chain of the key that signed it. The JWE around it gets nothing, and only this service ever opens one, so this changes the size of the token a client stores and nothing a client can read. |
| `oauth2.userinfoCertificateHeader` | `STS_OAUTH2_USERINFO_CERTIFICATE_HEADER` | `x5u` | yes | Whether a SIGNED USERINFO RESPONSE (userinfo_signed_response_alg) names the certificate chain of the key that signed it. `x5u` — the default — is the address of the chain on this service, `/pki/chain/{scope}/{sha256}.pem`, about a hundred bytes; `x5c` is the chain inline, leaf first and the service Root last, base64 DER, several kilobytes; `both` is both and `none` neither. |
| `oauth2.introspectionCertificateHeader` | `STS_OAUTH2_INTROSPECTION_CERTIFICATE_HEADER` | `x5u` | yes | Whether an RFC 9701 JWT INTROSPECTION RESPONSE names the certificate chain of the key that signed it, in RS256 and in whatever introspection_signed_response_alg a resource server registered. |
| `oauth2.signedMetadataCertificateHeader` | `STS_OAUTH2_SIGNED_METADATA_CERTIFICATE_HEADER` | `x5u` | yes | Whether the `signed_metadata` of the RFC 8414 document and the OpenID Provider Configuration names the certificate chain of the key that signed it. |
| `oauth2.signedMetadataCacheS` | `STS_OAUTH2_SIGNED_METADATA_CACHE_S` | `60` | yes | How long one signature over an unchanged metadata document is served before it is signed again. ZERO signs per request. The ceiling is half the signature's own hour, so a caller is never handed one about to expire. |
| `oauth2.maxSignedMetadataEntries` | `STS_OAUTH2_MAX_SIGNED_METADATA_ENTRIES` | `64` | yes | How many distinct signed metadata documents are cached. The key includes the base URL a request arrived on, which comes off the Host header, so it has to be bounded. |
| `oauth2.basicAuthRealm` | `STS_OAUTH2_BASIC_AUTH_REALM` | `sts` | yes | The `realm` in the `WWW-Authenticate: Basic` challenge the token endpoint answers a failed client_secret_basic with (RFC 7617 section 2). A browser shows it in its credential prompt, which is why a deployment names itself here. |
| `oauth2.maxAuthorizationServerProfiles` | `STS_OAUTH2_MAX_AUTHORIZATION_SERVER_PROFILES` | `200` | yes | How many path-selected authorization server profiles are RECORDED. A name past it is still served with the defaults and simply not recorded, because the name comes off a URL path and a load generator must not take the feature away from the names that matter. |
| `oauth2.maxRequestedClaims` | `STS_OAUTH2_MAX_REQUESTED_CLAIMS` | `64` | yes | The most claims one OpenID Connect Core section 5.5 claims request may name, across its members. The request rides inside the access token, so this also bounds the token. |
| `oauth2.deviceAuthorization` | `STS_OAUTH2_DEVICE_AUTHORIZATION` | `false` | yes | Answer RFC 8628 at /oauth2/device_authorization: a device with no browser is given a device code and a user code, the person approves on /portal/device, and the device polls the token endpoint with the device_code grant (#150). OFF by default: a new way in is something a realm turns on, and section 5.4 describes the phishing a device flow invites. |
| `oauth2.deviceCodeLifetimeS` | `STS_OAUTH2_DEVICE_CODE_LIFETIME_S` | `600` | yes | How long a device code and its user code stay valid (RFC 8628 expires_in). Short, because the user code is short. |
| `oauth2.deviceCodeIntervalS` | `STS_OAUTH2_DEVICE_CODE_INTERVAL_S` | `5` | yes | The minimum wait between a device's polls (RFC 8628 interval); a poll sooner is answered slow_down and the interval grows by five seconds. |
| `oauth2.ciba` | `STS_OAUTH2_CIBA` | `false` | yes | Answer OpenID Connect Client-Initiated Backchannel Authentication (CIBA Core 1.0) at /oauth2/bc-authorize: a client names a person by a hint, the person approves on /portal/ciba, and the client polls, is pinged or is pushed its tokens. OFF by default: a new way in is something a realm turns on. |
| `oauth2.cibaDefaultExpiryS` | `STS_OAUTH2_CIBA_DEFAULT_EXPIRY_S` | `120` | yes | How long a backchannel authentication request waits for the person when the client sends no requested_expiry. |
| `oauth2.cibaMaxExpiryS` | `STS_OAUTH2_CIBA_MAX_EXPIRY_S` | `600` | yes | The longest a client's requested_expiry may make a request wait; a longer one is cut to this. |
| `oauth2.cibaIntervalS` | `STS_OAUTH2_CIBA_INTERVAL_S` | `5` | yes | The interval a poll-mode or ping-mode client is told to wait between token requests. Polling sooner is answered slow_down, and the interval grows by five seconds. |
| `oauth2.cibaMaxPendingPerPerson` | `STS_OAUTH2_CIBA_MAX_PENDING_PER_PERSON` | `5` | yes | How many backchannel authentication requests may wait for one person at once; more are refused access_denied, so no client can flood somebody's sign-in requests page. |
| `oauth2.cibaMailPerson` | `STS_OAUTH2_CIBA_MAIL_PERSON` | `false` | yes | Whether a person is sent an email, with a link to their sign-in requests page, when a backchannel authentication request waits for them (#3322). It needs mail to be configured. Off by default. The user portal they have open says so either way, and an agent's request for an approval is mailed whatever this says. |
| `oauth2.cibaNotifyTimeoutMs` | `STS_OAUTH2_CIBA_NOTIFY_TIMEOUT_MS` | `5000` | yes | How long one ping or push to a client's notification endpoint may take. |
| `oauth2.cibaNotifyAttempts` | `STS_OAUTH2_CIBA_NOTIFY_ATTEMPTS` | `5` | yes | How many times a ping or push is tried before it is given up (dead-lettered). |
| `oauth2.cibaNotifyBackoffMs` | `STS_OAUTH2_CIBA_NOTIFY_BACKOFF_MS` | `2000` | yes | The wait before a failed ping or push is tried again, doubling each time. |
| `oauth2.providerCommands` | `STS_OAUTH2_PROVIDER_COMMANDS` | `false` | yes | Send OpenID Provider Commands (draft 02, #151): a signed Command Token POSTed to each relying party's registered command_endpoint — account commands about one person, tenant commands about all of them — and accept their callbacks at /oauth2/commands/callback. OFF by default: it tells other services what to do with accounts. |
| `oauth2.commandAutomatic` | `STS_OAUTH2_COMMAND_AUTOMATIC` | `true` | yes | While provider commands are on: send suspend on a disable, reactivate on an enable, delete on a directory or SCIM delete, maintain on a change to the person or their groups and invalidate on an administrator's global sign-out — only to a relying party whose metadata answer listed the command, and where the person has an account there. |
| `oauth2.commandTokenTtlS` | `STS_OAUTH2_COMMAND_TOKEN_TTL_S` | `120` | yes | How long a Command Token is valid; the draft asks for at most two minutes, so a retry after a backoff signs it again with the same jti. |
| `oauth2.commandAttempts` | `STS_OAUTH2_COMMAND_ATTEMPTS` | `5` | yes | How many times a command is tried before it is a dead letter. Only a timeout, a connection failure, 5xx, 408 and 429 are tried again. |
| `oauth2.commandTimeoutMs` | `STS_OAUTH2_COMMAND_TIMEOUT_MS` | `10000` | yes | How long one command request may take. |
| `oauth2.commandBackoffMs` | `STS_OAUTH2_COMMAND_BACKOFF_MS` | `2000` | yes | The wait before a failed command is tried again, doubling each time. |
| `oauth2.commandLeaseMs` | `STS_OAUTH2_COMMAND_LEASE_MS` | `60000` | yes | How long one process holds an attempt before another may take it over; never less than the timeout and a second. |
| `oauth2.commandRetentionS` | `STS_OAUTH2_COMMAND_RETENTION_S` | `86400` | yes | How long a command delivery and a finished tenant run are kept; a delivery still pending this long is dead-lettered. |
| `oauth2.commandMaxRows` | `STS_OAUTH2_COMMAND_MAX_ROWS` | `5000` | yes | The most command deliveries kept per realm; past it the oldest FINISHED one goes first. |
| `oauth2.commandConcurrency` | `STS_OAUTH2_COMMAND_CONCURRENCY` | `8` | yes | How many command attempts one sweep makes at once in one process. |
| `oauth2.commandSummaryS` | `STS_OAUTH2_COMMAND_SUMMARY_S` | `60` | yes | How often one realm's command count may be logged. A dead letter or a deferred delivery is a warning; a count with neither is written only at debug. |
| `oauth2.commandSweepS` | `STS_OAUTH2_COMMAND_SWEEP_S` | `15` | yes | How often the oauth2.command-sweep scheduler job sends what is due and drops expired callback tokens and old tenant runs. |
| `oauth2.commandCallbackTtlS` | `STS_OAUTH2_COMMAND_CALLBACK_TTL_S` | `86400` | yes | How long a callback_token this service put in a Command Token is accepted at /oauth2/commands/callback. |
| `oauth2.commandStreamIdleMs` | `STS_OAUTH2_COMMAND_STREAM_IDLE_MS` | `30000` | yes | How long a tenant command's event stream may be silent before it is treated as dropped and resumed. |
| `oauth2.commandStreamResumes` | `STS_OAUTH2_COMMAND_STREAM_RESUMES` | `3` | yes | How many times a tenant command's stream that dropped before command-complete is resumed with Last-Event-ID before the run fails. |
| `oauth2.commandStreamMaxEvents` | `STS_OAUTH2_COMMAND_STREAM_MAX_EVENTS` | `1000000` | yes | The most events one tenant command's stream may carry. |
| `oauth2.commandMetadataMaxGroups` | `STS_OAUTH2_COMMAND_METADATA_MAX_GROUPS` | `200` | yes | The most directory groups the metadata command's OP metadata lists. |
| `oauth2.cibaNotifyRetentionS` | `STS_OAUTH2_CIBA_NOTIFY_RETENTION_S` | `3600` | yes | How long a ping or push delivery is kept after it was queued, sent or dead; one still pending this long is dead-lettered, so nothing is pending for ever. |
| `oauth2.cibaNotifyMaxRows` | `STS_OAUTH2_CIBA_NOTIFY_MAX_ROWS` | `2000` | yes | The most ping and push deliveries kept per realm; past it the oldest FINISHED one goes first, and a pending one is never dropped to make room. |
| `oauth2.cibaNotifyConcurrency` | `STS_OAUTH2_CIBA_NOTIFY_CONCURRENCY` | `8` | yes | How many ping and push attempts one sweep makes at once in one process. |
| `oauth2.cibaNotifySummaryS` | `STS_OAUTH2_CIBA_NOTIFY_SUMMARY_S` | `60` | yes | How often one realm's ping and push count may be logged. A dead letter or a deferred delivery is a warning; a count with neither is written only at debug. |
| `oauth2.cibaSweepS` | `STS_OAUTH2_CIBA_SWEEP_S` | `30` | yes | How often the oauth2.ciba-sweep scheduler job retries due notifications and expires unanswered requests. |
| `oauth2.idaTrustFrameworks` | `STS_OAUTH2_IDA_TRUST_FRAMEWORKS` | `urn:sts:local` | yes | The trust frameworks (OpenID Connect for Identity Assurance section 5.1) an administrator may record a person's identity verification under, comma-separated, and what discovery publishes as trust_frameworks_supported. The first is the framework a sign-in's own verification is recorded under. `urn:sts:demo` is reserved for development mode's invented verification. |
| `oauth2.idaAutomaticVerifications` | `STS_OAUTH2_IDA_AUTOMATIC_VERIFICATIONS` | `true` | yes | ON: a wallet sign-in with a credential this realm issued records an electronic_record verification, and a client certificate sign-in an electronic_signature one, of the claims the entry agrees with. OFF: only what an administrator records is released as verified_claims. |
| `oauth2.idaEvidenceRetentionDays` | `STS_OAUTH2_IDA_EVIDENCE_RETENTION_DAYS` | `730` | yes | How long the evidence of a person's identity verification (document, record, voucher or signature details, document numbers and serials) is kept after the verification's time. A daily job then removes it, keeping the trust framework, assurance level, time, process and the verified claims, and audits each person. 0 keeps evidence for as long as the record. See [Data classification](data-classification.md#retention). |
| `oauth2.expiredTokenRetentionS` | `STS_OAUTH2_EXPIRED_TOKEN_RETENTION_S` | `86400` | yes | How long a token this service issued stays in the register /admin/tokens and /admin-api/tokens read after it has expired (its exp plus oauth2.clockSkewS), before the hourly scheduler job oauth2.expired-token-purge deletes its record. |
| `oauth2.accessTokenTtlS` | `STS_OAUTH2_ACCESS_TOKEN_TTL_S` | `3600` | yes | How long an access token is good for: its `exp` is this many seconds after it was signed, and it is the `expires_in` of every token response that carries one. One hour by default. |
| `oauth2.idTokenTtlS` | `STS_OAUTH2_ID_TOKEN_TTL_S` | `3600` | yes | How long an ID Token is good for. |
| `oauth2.refreshTokenTtlS` | `STS_OAUTH2_REFRESH_TOKEN_TTL_S` | `86400` | yes | The ABSOLUTE lifetime of a refresh token — the `exp` on the token itself, enforced in both modes by the refresh grant. |
| `oauth2.maxAuthAgeS` | `STS_OAUTH2_MAX_AUTH_AGE_S` | `0` | yes | How long ago a client was authenticated, in seconds, before an authorization request must authenticate again, even when the request sends no max_age. 0, the default, adds no bound of its own, so an ordinary client is unchanged. Read on each authorization request: it does not rewrite a session already stored. The admin console (sts-admin-console), the user portal (sts-user-portal) and the reports application (sts-report) each carry their own value and take the shorter of it and authn.sessionLifetimeS, so raising this setting or the session lifetime never lengthens those three. A per-client override is oauthMaxAuthAgeS. This is not a token lifetime: /admin/token-lifetimes draws it below the lifetimes, with the rest of its group (#825, #2070). |
| `oauth2.refreshTokenSigningAlg` | `STS_OAUTH2_REFRESH_TOKEN_SIGNING_ALG` | `access-token` | yes | The JWS algorithm of the signed JWT inside every refresh token (#2694); the JWE around it is `oauth2.refreshTokenEncryptionAlg` and `oauth2.refreshTokenEncryptionEnc`, and neither drives the other. `access-token`, the default, is the access token's algorithm, as before; any asymmetric JWS algorithm may be chosen, and a named authorization server may carry its own (`refresh_token_signing_alg`). A post-quantum choice needs `keys.postQuantumSigning` on; under FAPI 1.0 Advanced anything but PS256 or ES256 is PS256. A token already issued is redeemed whatever this says. |
| `oauth2.refreshTokenEncryptionAlg` | `STS_OAUTH2_REFRESH_TOKEN_ENCRYPTION_ALG` | `A256KW` | yes | Any ML-KEM or HPKE algorithm may be chosen too (#82): the token is then sealed to a key pair derived from the realm's secret for that algorithm, never published, so nothing a client sees changes; `HPKE-10-KE` (X-Wing) makes a refresh token captured today safe against a future quantum adversary. EVERY REFRESH TOKEN IS A SIGNED JWT ENCRYPTED TO ITS OWN TRUST REALM — a compact JWE with `cty: JWT` (RFC 7519 section 11.2), opaque to the client as RFC 6749 section 1.5 already makes it. This picks the key management algorithm a new token is sealed under: any the JWE module implements (RSA-OAEP, RSA-OAEP-256, ECDH-ES and its three key-wrap variants, A128KW–A256KW, A128GCMKW–A256GCMKW, `dir`; RSA1_5 is not offered). Each realm holds its own RSA key, EC key and secret, so a change strands no token already issued. An UNENCRYPTED refresh token is refused (`invalid_grant`, and `active: false` at introspection). PBES2 is not offered: the secret is random, so stretching it as a password adds nothing. The default, A256KW, is AES-256 and meets CNSA 1.0 (#2712); A128KW, A192KW and their GCM forms are below it. A named authorization server's `refresh_token_encryption_alg` replaces it for that server. |
| `oauth2.refreshTokenEncryptionEnc` | `STS_OAUTH2_REFRESH_TOKEN_ENCRYPTION_ENC` | `A256GCM` | yes | The JWE content encryption algorithm for refresh tokens — A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384 or A256CBC-HS512. A256GCM, the default, meets CNSA 1.0; the 128- and 192-bit choices are below it. A named authorization server's `refresh_token_encryption_enc` replaces it for that server. |
| `oauth2.sealOriginClients` | `STS_OAUTH2_SEAL_ORIGIN_CLIENTS` | `false` | yes | Whether the list of applications a token was issued from is sealed (#3426). An access token, an ID Token or an identity assertion issued from another application's token lists them, so it ends when one of them is withdrawn or deleted. Off, the default, the list is the plain claim `sts_origin_clients`, readable by a resource server or relying party that holds the token. On, it is `sts_oc`, a compact JWE under the realm's refresh-token encryption keys and algorithms, which only this service opens; one that does not open is treated as ended. Both forms are read whatever this says, so turning it on or off strands no token. |
| `oauth2.refreshTokenEncryptionKeyBits` | `STS_OAUTH2_REFRESH_TOKEN_ENCRYPTION_KEY_BITS` | `3072` | yes | The RSA modulus of each realm's refresh-token encryption key (for RSA-OAEP). 3072 in every mode since #2712, CNSA 1.0's minimum; it was 2048 in development. 2048 is still accepted and is below CNSA 1.0. Reaches key sets made after the change; rotate a realm's keys to apply it, and the retired keys still open every token sealed under them through the rotation's grace. |
| `oauth2.refreshTokenEncryptionCurve` | `STS_OAUTH2_REFRESH_TOKEN_ENCRYPTION_CURVE` | `P-384` | yes | The curve of each realm's refresh-token encryption EC key (for ECDH-ES): P-256, P-384 or P-521. P-384 since #2712, CNSA 1.0's curve; it was P-256, which is still accepted and is below CNSA 1.0. Reaches key sets made after the change, as the key size does. |
| `oauth2.accessTokenStatusListTtlS` | `STS_OAUTH2_ACCESS_TOKEN_STATUS_LIST_TTL_S` | `60` | yes | The `ttl` (and HTTP `max-age`) of the realm's access-token status list and of the revoked-biscuit list: how long a resource server that checks access tokens on its own may keep them, and so how long a revocation can take to reach it (#432). |
| `oauth2.accessTokenStatusListLifetimeS` | `STS_OAUTH2_ACCESS_TOKEN_STATUS_LIST_LIFETIME_S` | `3600` | yes | How long after it is signed the access-token status list says it is valid (its `exp`). |
| `oauth2.accessTokenStatusListSigningAlg` | `STS_OAUTH2_ACCESS_TOKEN_STATUS_LIST_SIGNING_ALG` | `RS256` | yes | The algorithm the access-token status list is signed with, JWT and CWT (#2694): classical, ML-DSA-44/65/87 or one of the five composites with a COSE identifier (#2686); no SLH-DSA or -03 composite, which the CWT form has no identifier for. A post-quantum choice needs `keys.postQuantumSigning` on. |
| `oauth2.maxRevokedJtis` | `STS_OAUTH2_MAX_REVOKED_JTIS` | `100000` | yes | The most revoked token ids a trust realm keeps. A revocation is dropped anyway once its token has expired (the hourly `oauth2.expired-token-purge`); at the cap the expired ones are dropped (at most once a minute). An unexpired revocation is never forgotten: with none expired the register grows past the cap, logged as `STS-OAUTH-1024`. |
| `oauth2.clockSkewS` | `STS_OAUTH2_CLOCK_SKEW_S` | `30` | yes | The allowance applied to `exp` and `nbf` EVERYWHERE this service reads back a token it issued: introspection, UserInfo, the refresh grant, token exchange, the DPoP-bound access token check, and the expiry every console screen reports. |
| `oauth2.redirectUris` | `STS_OAUTH2_REDIRECT_URIS` | *(empty)* | yes | The redirect URIs RFC 9700 mode compares an authorization request against, by EXACT STRING MATCH — for every client that did not register its own redirect_uris at POST /oauth2/register, which is every client this service has only ever seen at the authorization endpoint. |
| `oauth2.loopbackPortWildcard` | `STS_OAUTH2_LOOPBACK_PORT_WILDCARD` | `true` | yes | In RFC 9700 mode, allow a registered LOOPBACK redirect URI (127.0.0.1, [::1] or localhost) to match on any port — RFC 8252 section 7.3, because a native application cannot reserve one. |

### PKI

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `pki.crlLifetimeMinutes` | `PKI_CRL_LIFETIME_MINUTES` | `60` | yes | The gap between `thisUpdate` and `nextUpdate` on every CRL this service publishes, and the `nextUpdate` on every OCSP answer. \*\*SHORT ON PURPOSE.\*\* The interesting thing to do with a revocation list here is revoke something and watch a client notice — and a client that cached a twenty-four hour list will not notice for twenty-four hours. |
| `pki.httpPort` | `PKI_HTTP_PORT` | `8082` | **restart** — the listener is bound when the process starts | A second HTTP listener, PLAIN rather than TLS, that answers the revocation endpoints under `/pki/` and SCEP under `/enroll/scep` (RFC 8894 is HTTP and secures its own messages; sscep and most device firmware speak no TLS), and refuses every other path. |
| `pki.distributionBaseUrl` | `PKI_DISTRIBUTION_BASE_URL` | *(empty)* | yes | The base that goes INSIDE certificates, in their cRLDistributionPoints and authorityInfoAccess extensions — `http://pki.example.com`, with no path. |
| `pki.distributionPort` | `PKI_DISTRIBUTION_PORT` | `0` | yes | The port in the CRL, OCSP and caIssuers addresses built when `pki.distributionBaseUrl` is empty. 0 (the default) means the port the listener those addresses name is bound to — `pki.httpPort`, or `global.port` where that is 0 — which is the wrong answer exactly when the service is reached through a port mapping, since a certificate is read from OUTSIDE it. |
| `pki.distributionLdapHost` | `PKI_DISTRIBUTION_LDAP_HOST` | *(empty)* | yes | The host in the `ldap://` CRL distribution point; the port is `pki.distributionLdapPort`. Empty means the first of `tls.hostnames`, for `pki.distributionBaseUrl`'s reason. |
| `pki.distributionLdapPort` | `PKI_DISTRIBUTION_LDAP_PORT` | `0` | yes | The port in the `ldap://` CRL distribution point. 0 (the default) means `ldap.port`. |
| `pki.publishCrlToDirectory` | `PKI_PUBLISH_CRL_TO_DIRECTORY` | `true` | yes | Write each authority's CRL into the embedded directory as `certificateRevocationList;binary` on a `cRLDistributionPoint` entry under `ou=crl`, so the `ldap://` address in every certificate this service issues actually resolves (RFC 4523 section 4). |
| `pki.autoBuild` | `PKI_AUTO_BUILD` | `true` | **restart** — the hierarchy is built before the listener binds, because a key pair can only be issued by an authority that exists when the key is made — and the keys are made at startup. Turning it off while the service runs would leave the authority that has already certified them standing. | ON by default, and turning it off is how this service behaves as it did before 2026-09-11. With it on, a Root CA is built for the SERVICE at startup, an Intermediate CA for the process and one per trust realm, and an Issuing CA under each for every use case — and every key pair this service generates is certified under it. |
| `pki.keyAlgorithm` | `STS_PKI_KEY_ALGORITHM` | `ec-p384` | yes | Which key algorithm a new certificate authority is built with when the form names none: `rsa-2048`, `rsa-3072`, `rsa-4096`, `ec-p256`, `ec-p384`, `ec-p521` or `ed25519`. `ec-p384` since 1.2.0 (NSA's CNSA 1.0 classical signature); an upgraded install's existing authorities keep their keys, since this is read only at a build. It was RSA (`rsa-2048` in development, `rsa-3072` in product), because the leaf signs a client assertion somebody else's OAuth library has to verify. |
| `pki.signatureAlgorithm` | `STS_PKI_SIGNATURE_ALGORITHM` | *(empty)* | yes | Which signature algorithm the tiers sign each other with. **Empty means "the right one for the key algorithm"**, which is what almost every deployment wants: an EC key's digest is decided by its CURVE, and a fixed value here would hand a P-521 key SHA-256 — legal, verifying, and nobody's intention. `sha1-rsa` and `sha1-ecdsa` are development mode only: product uses the key's default instead and refuses setting either, or a build naming one (#181). |
| `pki.alternativeKeyAlgorithm` | `STS_PKI_ALTERNATIVE_KEY_ALGORITHM` | `none` | yes | **Off by default** (a hybrid certificate is too large for some products; libest refuses an enroll response over 4 KB). Otherwise, the post-quantum key every certificate authority this service builds holds beside its classical one, in ITU-T X.509 (2019) clause 9.8's non-critical alternative-key extensions; each authority signs everything it issues twice, and a certificate in this service's own hierarchy whose alternative signature is missing or wrong is refused (`STS-PKI-0202`, `STS-PKI-0201`). Read at the next build; a hierarchy keeps what it was built with. One of `ml-dsa-87`, `ml-dsa-65`, `ml-dsa-44`, `slh-dsa-sha2-256s`, `slh-dsa-sha2-192s`, `slh-dsa-sha2-128s` or `none`; `ml-dsa-87` is the recommended value. **Warning:** `none` builds classical-only authorities a quantum-capable attacker can forge; SLH-DSA costs seconds per certificate issued. |
| `pki.organisation` | `STS_PKI_ORGANISATION` | `iya-sts` | yes | The `O=` every tier of a new hierarchy carries, and what the tiers are named after when the form gives no common names. |
| `pki.leafLifetimeDays` | `STS_PKI_LEAF_LIFETIME_DAYS` | `365` | yes | How long a signing certificate issued to an application or a person is good for when the request names no lifetime — every door that issues one. **Clamped** to the Issuing CA's own expiry rather than refused where it would overshoot. |
| `pki.personSelfService` | `STS_PKI_PERSON_SELF_SERVICE` | `true` | yes | Whether `/portal/signing-key` lets a person issue **themselves** an RFC 7523 or RFC 7522 key pair (one switch for both). The key can only assert about its own holder, so it is a credential for an account they are already signed in to. **Turning it off takes nobody's key away** — one already on an entry goes on verifying — and it stops new ones from the PORTAL only; `/admin/pki` and `POST /admin-api/pki/issue` are an operator's door and are unaffected. |
| `pki.personSelfServicePerIdentity` | `STS_PKI_PERSON_SELF_SERVICE_PER_IDENTITY` | `5` | yes | How many self-issued key pairs one person may generate on `/portal/signing-key` per `security.rateLimitWindowS` window. |
| `pki.personSelfServicePerAddress` | `STS_PKI_PERSON_SELF_SERVICE_PER_ADDRESS` | `5` | yes | The same limit per client ADDRESS, counted across everybody behind it — its own row so a deployment reached through one NAT can raise it without raising what one person may do. Both limits are counted **per realm**: an issuance in one realm spends nothing of another realm's budget, so the number a realm sets governs only its own issuances. They cover the portal's signing keys and TLS client certificates, its ACME and SCEP credentials, and SSH user certificates. |
| `pki.personTlsClientCertificateMax` | `STS_PKI_PERSON_TLS_CLIENT_CERTIFICATE_MAX` | `5` | yes | How many unexpired TLS client certificates one person may hold from `/portal/signing-key` — one per browser or device. A revoked one counts until it expires, so revoking does not make room; past it the portal refuses (`STS-PKI-0170`). |
| `pki.personSshCertificateMax` | `STS_PKI_PERSON_SSH_CERTIFICATE_MAX` | `20` | yes | How many unexpired SSH user certificates one person may hold, whether they issued them or an administrator did. Revoked ones count until they expire; an issuance that also makes an ML-DSA certificate counts two. Past it the issuance is refused (`STS-SSHCA-0012`, HTTP 429). |
| `pki.personSigningKeyMax` | `STS_PKI_PERSON_SIGNING_KEY_MAX` | `5` | yes | How many unexpired assertion signing key pairs one person may hold for EACH profile — RFC 7523 and RFC 7522 counted separately — issued on `/portal/signing-key`, by an administrator, or uploaded. A revoked one counts until it expires, except one revoked in the same act that issues its replacement (a remote PEP's key rotated with `revokePrevious`), which stops counting at once; past it the portal replaces Generate with a note and every door refuses (`STS-PKI-0223`). |
| `pki.applicationTlsClientCertificateMax` | `STS_PKI_APPLICATION_TLS_CLIENT_CERTIFICATE_MAX` | `5` | yes | How many unexpired TLS client certificates an administrator may issue one application from its Credentials section on /admin/applications or POST /admin-api/applications/issue-tls-client-certificate — one per instance, or two while a certificate is being rotated. |
| `pki.messageSigningCertificateMax` | `STS_PKI_MESSAGE_SIGNING_CERTIFICATE_MAX` | `5` | yes | How many unexpired message-signing certificates (the ones a WS-Trust requester signs its request with) an administrator may issue one person or one application, from `/admin/users`, `/admin/applications` or `/admin-api`. A revoked one counts until it expires; past it the issue is refused (`STS-PKI-0220`). See [PKI](pki.md#a-message-signing-certificate-for-a-ws-trust-requester). |
| `pki.pinnedSigners` | `STS_PKI_PINNED_SIGNERS` | `false` | yes | **Off by default.** On, a key pair pinned into a `jose` or `xml` slot on `/admin/pki` becomes the key this realm signs with for that algorithm (tokens and SETs for `jose`; SAML, WS-Federation and WS-Trust for `xml`). **Warning:** you take over its lifecycle — it is never rotated and ends with its certificate. Off, a pin into a slot the realm signs from is refused (`STS-PKI-0206`). It cannot be turned off while a pinned key is live or pending (`STS-PKI-0215`): unpin first. See [PKI](pki.md#a-pinned-key-pair-as-the-realms-signer-off-by-default). |
| `pki.pinnedSignerLeadMinutes` | `STS_PKI_PINNED_SIGNER_LEAD_MINUTES` | `1440` | yes | How long a pinned signing key is published (JWKS, metadata, `/crypto/metadata`) before it signs. `0` signs at once. |
| `pki.pinnedSignerExpiryWarningDays` | `STS_PKI_PINNED_SIGNER_EXPIRY_WARNING_DAYS` | `30` | yes | How far ahead of a pinned signing key's certificate expiry `/admin/pki` and the log warn (`STS-PKI-0212`; `STS-PKI-0213` once expired). |
| `pki.rootLifetimeYears` | `STS_PKI_ROOT_LIFETIME_YEARS` | `0` | yes | How long a Root CA is built for when the build names no lifetime. **Zero is the `root-ca` profile's own twenty years.** |
| `pki.intermediateLifetimeYears` | `STS_PKI_INTERMEDIATE_LIFETIME_YEARS` | `0` | yes | The same for an Intermediate CA — at startup, for a realm created at runtime, and for a branch rebuilt under a replaced Root. Zero is the profile's ten. |
| `pki.issuingLifetimeYears` | `STS_PKI_ISSUING_LIFETIME_YEARS` | `0` | yes | The same for each Issuing CA. Zero is the profile's five. |
| `pki.caRenewal` | `STS_PKI_CA_RENEWAL` | `true` | yes | Whether the daily `pki.ca-renew` job renews the Root, each Intermediate and each Issuing CA inside its lead over the **same key and subject**, so everything it signed goes on verifying (#2220). A renewed Root is published beside the one it replaced, at `/pki/ca/service/root-previous.cer`, until that one expires. An imported CA is never renewed. |
| `pki.rootRenewalLeadDays` | `STS_PKI_ROOT_RENEWAL_LEAD_DAYS` | `1095` | yes | How long before the Root expires it is renewed, at most half its lifetime. |
| `pki.caRenewalLeadDays` | `STS_PKI_CA_RENEWAL_LEAD_DAYS` | `365` | yes | How long before an Intermediate or Issuing CA expires it is renewed, at most half its lifetime. A CA whose parent expires first waits for the parent's renewal. |
| `pki.caKeysInHsm` | `STS_PKI_CA_KEYS_IN_HSM` | `auto` | yes (per process) | Where a NEW certificate authority key is made: the Root, each Intermediate and each Issuing CA, the keys that also sign this service's CRLs and OCSP answers. |
| `pki.hsmKeyDestroyGraceDays` | `STS_PKI_HSM_KEY_DESTROY_GRACE_DAYS` | `30` | yes | How long a certificate authority key in the HSM waits, once no CA holds it any more (a reissued Issuing CA, a rebuilt branch, a replaced Root, a re-key into the HSM, a removed realm), before the daily `pki.hsm-key-destroy` job destroys its key objects in the token (#2354). It also waits until the last certificate the key was certified by has expired. Destruction is irreversible and audited per key; `0` destroys nothing. See [Hardware security modules](hsm.md#removing-old-key-objects). |
| `pki.maxStoredObjects` | `STS_PKI_MAX_STORED_OBJECTS` | `200` | yes | How many objects the Certificate Workbench keeps per realm. **A full store refuses the next one** rather than discarding the oldest, which may carry a private key somebody kept. |
| `pki.revocationCheck` | `STS_PKI_REVOCATION_CHECK` | `auto` | yes | Whether a certificate PRESENTED to this service — on the main port (XACML, SCIM, RFC 8705 client authentication, a GNAP key proved by mutual TLS and `GET /tls/sign-in`), at the SPIRE Server API or in an assertion's `x5c` — is checked for revocation: `off`, `soft-fail` (refuse a revoked one), `hard-fail` (refuse one whose status could not be established too). One this service issued is looked up in its own register; one from another authority against the CRL it names. **`auto` is hard-fail in product mode and soft-fail in development.** |
| `pki.revocationRequireDistributionPoint` | `STS_PKI_REVOCATION_REQUIRE_DISTRIBUTION_POINT` | `auto` | yes | Under hard-fail, whether a CA-issued foreign certificate naming no CRL and no OCSP responder (and no RFC 9608 `noRevAvail`) is refused. `auto` is `mode.refusesUnrevocableCertificates()`: refused in product (`STS-PKI-0190`), accepted in development; `on` refuses in both. **`off` accepts certificates nobody can ever revoke** — a stolen key under such an authority is good until it expires. |
| `pki.revocationFetchTimeoutMs` | `STS_PKI_REVOCATION_FETCH_TIMEOUT_MS` | `3000` | yes | How long fetching a foreign CRL may take. |
| `pki.revocationMaxCrlBytes` | `STS_PKI_REVOCATION_MAX_CRL_BYTES` | `1048576` | yes | The largest CRL fetched; a bigger answer is refused as unreachable. |
| `pki.revocationCrlCacheEntries` | `STS_PKI_REVOCATION_CRL_CACHE_ENTRIES` | `256` | yes | How many verified foreign CRLs (and remembered failures) are held in memory. |
| `pki.revocationCrlMaxAgeS` | `STS_PKI_REVOCATION_CRL_MAX_AGE_S` | `3600` | yes | A cached CRL is used until its own `nextUpdate` or this long after it was fetched, whichever is sooner. |
| `pki.revocationFailureRetryS` | `STS_PKI_REVOCATION_FAILURE_RETRY_S` | `60` | yes | How long an unreachable or unusable CRL is remembered before it is dialled again. Zero retries on every request. |
| `pki.revocationOcsp` | `STS_PKI_REVOCATION_OCSP` | `first` | yes | Whether the OCSP responder a foreign certificate names is asked (RFC 6960): `first` (before the CRL, which is the fallback), `after-crl` (only when the CRL gave no answer) or `off`. A signed `unknown` is never upgraded to good by a CRL; a CRL that revokes still wins. |
| `pki.revocationOcspMaxAgeS` | `STS_PKI_REVOCATION_OCSP_MAX_AGE_S` | `3600` | yes | How long an OCSP response with no `nextUpdate` is fresh after its `thisUpdate`, and the longest any response is cached. |
| `pki.revocationOcspRequireNonce` | `STS_PKI_REVOCATION_OCSP_REQUIRE_NONCE` | `false` | yes | Every OCSP request carries a nonce and a response echoing a different one is always refused. Turn this on to refuse a response that echoes none too — off by default, because the pre-produced responses most large responders serve cannot carry one. |
| `pki.revocationClockSkewS` | `STS_PKI_REVOCATION_CLOCK_SKEW_S` | `300` | yes | How far a CRL's or OCSP response's `nextUpdate` may be in the past, and an OCSP `thisUpdate` in the future, before it is refused. Zero is legal. |
| `pki.revocationCrlIssuersFile` | `STS_PKI_REVOCATION_CRL_ISSUERS_FILE` | *(empty)* | yes | A PEM file of certificates that may sign an INDIRECT CRL a certificate's `cRLIssuer` names. Also looked for in the presented chain, among this service's own authorities, and at the caIssuers address the CRL itself names; in every case it must carry `cRLSign` and chain to an authority the presented chain passes through. |
| `pki.revocationLdap` | `STS_PKI_REVOCATION_LDAP` | `ldaps` | yes | Whether ldap: and ldaps: CRL distribution points and caIssuers addresses are dialled: `ldaps` (TLS only, the directory's certificate verified), `ldaps-and-ldap` or `off`. An address not dialled is refused under hard-fail when it is all a certificate names (`STS-PKI-0188`). |
| `pki.revocationInternalHosts` | `STS_PKI_REVOCATION_INTERNAL_HOSTS` | *(empty)* | yes | In product mode a CRL distribution point, OCSP responder or LDAP directory a certificate names is dialled when its host is a private, loopback, link-local or reserved address, and the connection is pinned to the address that was checked, when `security.outboundAllowedHosts` admits it; one the list does not admit is refused (STS-PKI-0326). Hosts listed here are dialled anyway and pinned, and are still refused when one is, or resolves to, a cloud metadata address: comma separated, an exact name or a leading dot for a whole domain, such as .pki.example.internal. A literal public IP address listed here is dialled and pinned. One named only in `security.outboundAllowedHosts` is dialled and pinned in product, and one named in neither is refused. Empty, the default, lists none. Development mode dials an address the outbound list allows, unpinned, whatever this says. |
| `pki.revocationLdapCaFile` | `STS_PKI_REVOCATION_LDAP_CA_FILE` | *(empty)* | yes | A PEM file of CA certificates an ldaps directory's certificate may chain to, beside node's own CA store. |
| `pki.revocationHttpsCaFile` | `STS_PKI_REVOCATION_HTTPS_CA_FILE` | *(empty)* | yes | A PEM file of CA certificates an https CRL distribution point's or OCSP responder's certificate may chain to, beside node's own CA store (#201). |
| `pki.paranoid` | `STS_PKI_PARANOID` | `auto` | yes | Paranoid PKI mode (#1360): whether every X.509 certificate this service relies on — at a TLS handshake in either direction, under a signature, as an encryption recipient, in an attestation, in a CMS message — is held to the full set of checks through the one validation door (common/certificate_trust.ts): a path to an anchor this service was told about, validity at now, revocation, and the basicConstraints, keyUsage and extendedKeyUsage its use case asks, with a check the use case never ran counting as a refusal. **`auto` is on in product mode and off in development** (mode.enforcesParanoidPki()); `on` and `off` force it in either mode. While it is in force each `pki.paranoid<UseCase>` row below is consulted; while it is not, every use case behaves exactly as it did before #1360. Forced off in product the master is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust; nothing refuses the write. A certificate that names no CRL distribution point and no OCSP responder, in itself or a CA above it, has no revocation check to perform: a source that is named is enforced, and a certificate this service issued is always asked of its own register. |
| `pki.paranoidTlsClient` | `STS_PKI_PARANOID_TLS_CLIENT` | `true` | yes | Use case `tls-client`: a client certificate presented to the main port, a custom listener, LDAPS or the debugger listener, and every consumer of socket.authorized. Paranoid holds EVERY listener to the path rules (not only the main port and custom listeners), asks extendedKeyUsage clientAuth and keyUsage digitalSignature or keyAgreement of every leaf, consults revocation on every listener, carries a demoted verdict across TLS resumption, and fails CLOSED when the hold throws. Anchors: the client-certificate truststore and the service Root. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. On SPIFFE's gRPC sockets it holds no connection and only refuses to bind the SPIRE Server API in the clear; the channel between cells has a row of its own, pki.paranoidCellPeer. |
| `pki.paranoidTlsClientSelfSigned` | `STS_PKI_PARANOID_TLS_CLIENT_SELF_SIGNED` | `true` | yes | Use case `tls-client-self-signed`: RFC 8705 section 2.2 self_signed_tls_client_auth and a GNAP key proved by a pinned certificate (RFC 9635 section 7.3.2). Both specifications define the method as certificate EQUALITY, so no chain is asked (exempt by spec); paranoid adds the validity window, keyUsage digitalSignature or keyAgreement, and the register's revocation. The one use case where a self-signed leaf is accepted at a TLS handshake. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidOutboundTls` | `STS_PKI_PARANOID_OUTBOUND_TLS` | `true` | yes | Use case `tls-server-outbound`: every address this service dials — federation back channels, SSF and GNAP push, the XACML PEP nudge, SCIM provisioning, mail, the database, the secret store, the cloud SDKs, CRL and OCSP over https, LDAPS. Paranoid adds revocation of the peer's certificate (OCSP stapling first, then OCSP or CRL) gated on the handshake before any request body is written, extendedKeyUsage serverAuth, the path rules and RFC 9525 host check in every process, and the signer truststore beside each family's CA file. Exempt by spec: a CRL or OCSP fetch over plain http has no certificate to check (RFC 5280 section 4.2.1.13). Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidJoseSigner` | `STS_PKI_PARANOID_JOSE_SIGNER` | `true` | yes | Use case `jose-signer`: the x5c behind an RFC 7523 assertion, private_key_jwt, a JAR request object, a software statement and a registered JWK's x5c. Paranoid completes an incomplete registered chain from the signer truststore before refusing it, asks keyUsage digitalSignature of the leaf, and holds a self-signed x5c[0] pasted into a JWK to the upload door's rule (no bare self-signed leaf). Anchors: the realm's CA, the registered root, the signer truststore. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidSamlSigner` | `STS_PKI_PARANOID_SAML_SIGNER` | `true` | yes | Use case `saml-signer`: the certificate behind an RFC 7522 assertion, a service provider's signed AuthnRequest or LogoutRequest, the SOAP artifact caller and an SP metadata signature. Paranoid adds validity at every use, a chain to the signer truststore when the certificate is not self-signed, revocation, keyUsage digitalSignature, and REFUSES SP metadata that reaches no anchor (accepted on first use before). A self-signed certificate registered on the application is accepted by spec (SAML Metadata section 2.4.1.1) and listed on the inventory as self-signed. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidFederationPartner` | `STS_PKI_PARANOID_FEDERATION_PARTNER` | `true` | yes | Use case `federation-partner`: a partner's SAML or WS-Federation signature, a partner JWK's x5c and a federated logout signer. Paranoid adds validity at every use, a chain to the signer truststore when the certificate is not self-signed, revocation on logout and sign-in alike, and field checks at the registration door. A self-signed certificate registered on the relationship is accepted by spec, as a SAML signer's is. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidWsSecurityToken` | `STS_PKI_PARANOID_WS_SECURITY_TOKEN` | `true` | yes | Use case `wss-x509-token`: the WS-Security X.509 Token Profile signer of a WS-Trust request. Paranoid requires a stored outside leaf to chain to the signer truststore and takes the OCSP or CRL issuer from the truststore's path, never from the leaf's own Authority Information Access alone. Anchors: the realm's CA, the stored leaf, the signer truststore. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidJoseBareKey` | `STS_PKI_PARANOID_JOSE_BARE_KEY` | `true` | yes | Use case `jose-bare-key`: OpenID Federation entity keys, SSF transmitter keys, claims-provider keys and GNAP `cert` keys. A JWK that CARRIES an x5c is validated as a JOSE signer under paranoid; a bare JWK is left alone, because OpenID Federation 1.1 section 3 defines entity keys as bare JWKs (exempt by spec when no x5c is present). Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidEncryptionRecipient` | `STS_PKI_PARANOID_ENCRYPTION_RECIPIENT` | `true` | yes | Use case `encryption-recipient`: the certificate a SAML assertion is encrypted to and a JWE recipient's x5c. Paranoid adds validity, keyUsage keyEncipherment or keyAgreement and revocation, and never encrypts to a certificate merely OBSERVED on a request (development did, before #1360, outside paranoid). A self-signed certificate registered on the application is accepted by spec. A bare JWK with no x5c is exempt (RFC 7517 section 4.7 makes x5c optional). Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidClientAttestation` | `STS_PKI_PARANOID_CLIENT_ATTESTATION` | `true` | yes | Use case `client-attestation`: the attester's certificate behind OAuth attestation-based client authentication. Paranoid adds revocation and keyUsage digitalSignature on the leaf. Anchors: oauth2.clientAttestationTrustAnchors and the signer truststore. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidWebauthnAttestation` | `STS_PKI_PARANOID_WEBAUTHN_ATTESTATION` | `true` | yes | Use case `webauthn-attestation`: a passkey's attestation statement in the packed, tpm, android-key, android-safetynet and apple formats. Paranoid makes each format's extendedKeyUsage and keyUsage explicit through the door (the TPM AIK EKU 2.23.133.8.3 required for tpm); revocation was already asked. Validity is evaluated at now, as before — an expired attestation certificate makes the statement untrusted (rcbj, 2026-11-06). Anchors: webauthn.attestationTrustAnchors, the FIDO Metadata Service roots, the signer truststore. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidDeviceAttestation` | `STS_PKI_PARANOID_DEVICE_ATTESTATION` | `true` | yes | Use case `device-attestation`: Android key attestation, Apple App Attest and TPM attestation of a registered device. Paranoid adds OCSP or CRL for the Apple and TPM chains where the chain names any, and the extendedKeyUsage each format asks. Anchors: the devices.*TrustAnchors settings, the shipped roots, the signer truststore. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidSpiffeSvid` | `STS_PKI_PARANOID_SPIFFE_SVID` | `true` | yes | Use case `spiffe-svid`: the X509-SVID a caller of the SPIRE Server API or the Broker API presents, and a federated SVID. Paranoid makes the X509-SVID specification's section 4.3 extendedKeyUsage SHOULD a MUST and field-checks a federated bundle's authority certificate when it is registered and when it is used. Exempt by spec: the Workload API MUST NOT authenticate and is untouched, and a federated SVID's revocation is not consulted because the federated authority publishes nothing this service may dial. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidSpiffeAttestation` | `STS_PKI_PARANOID_SPIFFE_ATTESTATION` | `true` | yes | Use case `spiffe-attestation`: the x509pop, TPM DevID, Azure IMDS, AWS instance identity and sigstore attestors. Paranoid adds revocation where the chain names any, the keyUsage and extendedKeyUsage each attestor asks, the AWS pinned certificate's validity, and requires the Azure AIA intermediate to chain before it is used. Exempt by spec: sigstore evaluates validity at the certificate's notBefore (the Sigstore client specification's rule); the SCT and Rekor skips stay their own settings. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidPkinit` | `STS_PKI_PARANOID_PKINIT` | `true` | yes | Use case `pkinit`: the client certificate in an RFC 4556 AS-REQ. The check was already full (path to the realm's identity CAs, validity with krb5.clockSkew, id-pkinit-KPClientAuth or the Microsoft smart-card EKU, revocation); paranoid makes it one call of the door, so it is the same code as every other use case. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidEnrollmentCredential` | `STS_PKI_PARANOID_ENROLLMENT_CREDENTIAL` | `true` | yes | Use case `enrollment-credential`: the client certificate an EST request presents and the signer of a SCEP renewal. Already full for EST; paranoid gives SCEP's self-signed PKCSReq signer the validity window. Exempt by spec: RFC 8894 section 2.3 defines the PKCSReq signer as self-signed, so no chain is asked of it. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidPivAttestation` | `STS_PKI_PARANOID_PIV_ATTESTATION` | `true` | yes | Use case `piv-attestation` (#1955): the slot attestation certificate and the f9 attestation certificate of a PIV enrolment. Paranoid asks the validity window at now, the path to piv.attestationAnchors and revocation where the chain names a list. Off, this use case alone runs the path check without the field checks, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidOpenpgpAttestation` | `STS_PKI_PARANOID_OPENPGP_ATTESTATION` | `true` | yes | Use case `openpgp-attestation` (#3148): the attestation statements and the device's attestation certificate sent with an OpenPGP key. Paranoid asks the validity window at now, the path to openpgp.attestationAnchors and revocation where the chain names a list. Off, this use case alone runs the path check without the field checks, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidPivCard` | `STS_PKI_PARANOID_PIV_CARD` | `true` | yes | Use case `piv-card` (#1955): a client certificate from an issuing CA in piv.externalIssuers, mapped by its card UUID. Paranoid asks keyUsage digitalSignature and the validity window of the leaf beside the one-hop issuer check. Off, this use case alone runs the issuer check only, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidVcKeyAttestation` | `STS_PKI_PARANOID_VC_KEY_ATTESTATION` | `true` | yes | Use case `vc-key-attestation`: the x5c of a wallet's key attestation at the OpenID4VCI credential endpoint. Paranoid builds a real path with intermediates (one hop before), consults revocation and asks keyUsage digitalSignature of the leaf. Anchors: oidc4vci.keyAttestationTrustedCertificates and the signer truststore. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidVcIssuer` | `STS_PKI_PARANOID_VC_ISSUER` | `true` | yes | Use case `vc-issuer`: an mdoc's IACA-to-DS chain, a CWT status-list signer, an OpenID4VP trusted issuer certificate and a foreign status list's signer. Paranoid asks the ISO 18013-5 document-signer EKU 1.0.18013.5.1.2 and DS profile (keyUsage digitalSignature, a DS validity inside its IACA's), revocation for the status-list signer, and validity and a chain for a trusted-issuer certificate that is not self-signed. A configured trusted-issuer certificate is accepted self-signed by spec, with validity and revocation still asked. Anchors: oid4vp.mdocTrustAnchors, oid4vp.trustedIssuerCertificates, the signer truststore. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidCellPeer` | `STS_PKI_PARANOID_CELL_PEER` | `true` | yes | Use case `cell-peer`: the certificate the other cell presents on the inter-cell channel, in both directions. Paranoid adds revocation from the register, extendedKeyUsage clientAuth and serverAuth (this service's own CA issues both), and the path rules. Anchor: the service Root. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidCaImport` | `STS_PKI_PARANOID_CA_IMPORT` | `true` | yes | Use case `ca-import`: /admin/pki's import of an operator's Root or Issuing CA and a pinned key pair. Paranoid requires an imported Issuing CA to chain to the service Root and checks cA, keyCertSign, validity and pathLen; a pinned leaf is field-checked. An imported Root stays self-anchoring. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidAnchorAdmission` | `STS_PKI_PARANOID_ANCHOR_ADMISSION` | `true` | yes | Use case `anchor-admission`: what /admin/tls/trust, the signer truststore, tls.trustAnchorsFile and pki.signerTrustAnchorsFile accept. An anchor is a self-signed CA within validity whose self-signature verifies (cA, and keyCertSign where keyUsage is present); an intermediate is a CA that chains to an anchor already held; a leaf is refused from both truststores — a leaf to pin goes on the entry or relationship that uses it. Before #1360 the client truststore accepted anything OpenSSL could parse. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidRevocationSigner` | `STS_PKI_PARANOID_REVOCATION_SIGNER` | `true` | yes | Use case `revocation-signer`: the delegated OCSP responder certificate and the CRL signer inside common/revocation_status.js. Already full (id-kp-OCSPSigning, cRLSign); paranoid asks the door so the checks are the same code. Exempt by spec: a responder carrying id-pkix-ocsp-nocheck is not itself checked for revocation (RFC 6960 section 4.2.2.2.1). Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidFidoMds` | `STS_PKI_PARANOID_FIDO_MDS` | `true` | yes | Use case `fido-mds`: the signer of an imported FIDO MDS3 BLOB. Already full; paranoid asks the door so the checks are the same code. The administrator's audited overrideSignature bypass is unchanged. Anchors: risk.mdsTrustAnchors, the GlobalSign Root R3, the signer truststore. Off, this use case alone behaves as it did before #1360, while every other row and the master are untouched; off in product mode it is logged once (STS-PKI-0239) and drawn red on /admin/pki/trust. |
| `pki.paranoidPolicySigner` | `STS_PKI_PARANOID_POLICY_SIGNER` | `true` | yes | Use case `policy-signer`: the certificate a policy export from Directory → Policies is signed with, and the chain in its x5c, when it is inspected or imported (#1713). |
| `pki.policyExportAlgorithm` | `STS_PKI_POLICY_EXPORT_ALGORITHM` | `ES384` | yes | The JWS algorithm a policy export from Directory → Policies is signed with (#1713). Each export is signed by a fresh key of this algorithm, certified by this realm's Policy Export Signing CA, and the document carries that certificate and its whole chain in the x5c. |
| `pki.signerTrustAnchorsFile` | `STS_PKI_SIGNER_TRUST_ANCHORS_FILE` | *(empty)* | **restart** — the file is read once, before anything validates | A PEM bundle loaded into the DEFAULT realm's signer truststore when the process starts: the certificate authorities, and the intermediates under them, that a third party's signing, encryption or attestation certificate may chain to when it is not this service's own (common/signer_truststore.ts). Each block goes through the admission rule: a self-signed CA is an anchor, another CA an intermediate, and a leaf is refused by name. Named and unreadable, or holding no certificate, it is FATAL (STS-PKI-0237), as tls.trustAnchorsFile is. Anchors added at runtime through /admin/pki/trust are kept in the directory beside them. Empty by default. |
| `pki.pinnedCertificateWarningDays` | `STS_PKI_PINNED_CERTIFICATE_WARNING_DAYS` | `30` | yes | How far ahead of a pinned certificate's notAfter the /admin/pki/trust inventory marks it `expiring` and the daily pki.pins.audit job logs it (STS-PKI-0263, once per change of state). A pinned certificate is one registered on an application entry, a relationship, a setting, a JWK's x5c, a federated bundle or the cloud-anchor table; an expired, revoked or chain-missing one is STS-PKI-0264. |
| `pki.revocationLdapDirectory` | `STS_PKI_REVOCATION_LDAP_DIRECTORY` | *(empty)* | yes | The directory (`ldaps://host:port`) a distribution point named relative to its CRL issuer is looked up in. Empty: such a name is not dialled. |
| `pki.enrollmentMaxCertificatesPerEntry` | `STS_PKI_ENROLLMENT_MAX_CERTIFICATES_PER_ENTRY` | `20` | yes | How many certificates issued over ACME, EST or SCEP one person or application entry may carry at once. An expired certificate is dropped from the entry before this is counted; past it a request is refused (STS-ENROLL-0040) rather than an older certificate being forgotten, because a certificate somebody is still using must not disappear from the entry that says who it belongs to. |

### Admin console

**There is no setting that opens this console.** Every page and every form
under `/admin` needs a browser sign-on session and one of the three roles below, in BOTH modes, and `mode.gatesConsole()`
is the one place that is decided. What the mode changes is whether the password
typed at that screen is CHECKED — in `development` it is not, so the gate is a
turnstile proving somebody typed a name that holds a role.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `admin.readGroup` | `ADMIN_READ_GROUP` | `admin-read` | yes | The cn of the directory group whose members may READ the console — every page, and every /admin-api read it is drawn from. It is an ordinary group under ou=groups, so an ldapmodify, a SCIM PATCH and the /admin/rbac screen are three doors onto the same membership. |
| `admin.writeGroup` | `ADMIN_WRITE_GROUP` | `admin-write` | yes | The cn of the directory group whose members may POST a console form — revoke a token, add a claim, change a setting, grant a role. |
| `admin.securityGroup` | `ADMIN_SECURITY_GROUP` | `security-admin` | yes | The cn of the directory group whose members are Security Administrators: only they may change a policy on Directory → Policies, name a policy on an application, group or person, grant this role, or act on the account of a person who holds it. The role implies Admin Read and nothing else. |
| `admin.dualControl` | `STS_ADMIN_DUAL_CONTROL` | `false` | yes | Two-person approval (#2166). On, a high-risk administrator act (removing a realm, granting an administrator role, re-keying or revoking a CA, replacing a trust anchor, signing-key and key-encryption-key rotation, and turning this off) waits on Pending approvals until a second, different administrator with the same authority approves or refuses it. When fewer than two people could decide, the act runs and is recorded as `STS-ADMIN-0976`. In development mode nothing is held: the act runs and is recorded as `STS-ADMIN-1161`. See [Two-person approval](admin-console.md#two-person-approval). |
| `admin.dualControlLifetimeHours` | `STS_ADMIN_DUAL_CONTROL_LIFETIME_HOURS` | `24` | yes | How long a held act waits for a decision, 1 to 168 hours; after it the act has expired and never runs. |
| `admin.openWhenEmpty` | `ADMIN_OPEN_WHEN_EMPTY` | `true` | yes | **Development mode only** — product never opens the console to anybody, whatever this says, and until the bootstrap administrator has claimed the console its roles are honoured only from a password sign-in. In development: ON, anybody who signs in holds every console role (in a trust realm, Admin Read and Admin Write) UNTIL the bootstrap administrator (`admin.bootstrapUsername`) first signs in to `/admin`, and the console says so in a banner on every page; OFF, only members of the role groups from the start. A process that never seeded the bootstrap administrator keeps the older rule: open while NONE of the role groups has a member. |
| `adminApi.writesPerSubject` | `ADMIN_API_WRITES_PER_SUBJECT` | *(0; 1200 in product)* | yes | How many changes one signed-in administrator may make through `/admin-api` (the admin console included) in an `adminApi.writeWindowS` window. Counted by the token's subject, not by address. Every POST that writes counts; reads do not. Past it a change is refused with 429 and `Retry-After` until the window passes, and reading goes on. A program's token is counted by `adminApi.programWritesPerSubject` instead. 0 means no limit, which is the development default. Product mode defaults to 1200. |
| `adminApi.programWritesPerSubject` | `ADMIN_API_PROGRAM_WRITES_PER_SUBJECT` | `0` | yes | How many changes one program may make through `/admin-api` in an `adminApi.writeWindowS` window: a `client_credentials` token, counted by its client, or a service account's, counted by its subject. Past it a change is refused with 429 and `Retry-After` until the window passes. 0, the default in every mode, means no limit, because a provisioning run or a migration legitimately makes thousands of changes in minutes; set it to what your programs need. |
| `adminApi.writeWindowS` | `ADMIN_API_WRITE_WINDOW_S` | `600` | yes | The window `adminApi.writesPerSubject` and `adminApi.programWritesPerSubject` are counted in, in seconds. A fixed window, as every rate limit here is. |
| `adminApi.burstWritesPerSubject` | `ADMIN_API_BURST_WRITES_PER_SUBJECT` | *(0; 40 in product)* | yes | How many changes one signed-in administrator may make through `/admin-api` (the admin console included) in an `adminApi.burstWindowS` window, beside `adminApi.writesPerSubject`: the bound on how fast, where that one is the bound on how many. Past it a change is refused with 429 and `Retry-After` for the few seconds left. It applies only while `adminApi.writesPerSubject` is on, and never to a program's token. 0 means no burst bound, which is the development default. Product mode defaults to 40. |
| `adminApi.burstWindowS` | `ADMIN_API_BURST_WINDOW_S` | `10` | yes | The window `adminApi.burstWritesPerSubject` is counted in, in seconds. A fixed window, as every rate limit here is. A value longer than `adminApi.writeWindowS` is counted as that window. |
| `adminApi.authRequired` | `ADMIN_API_AUTH_REQUIRED` | `true` | yes (per process) | Every call into /admin-api must present an access token this service issued, audienced to this API, carrying `admin:read` for a read and `admin:write` for anything that changes state. |
| `adminApi.clientSecret` | `ADMIN_API_CLIENT_SECRET` | *(empty)* | **restart** — the seeded registration is written once, at startup, so a secret changed while running would be a value nothing reads until the next start — and the client would go on authenticating with the old one meanwhile. | The `client_secret` of the seeded `sts-api-client` client, which is what a caller exchanges for an access token. EMPTY means one is minted at every start — fine while this API was open, and a BOOTSTRAP HOLE now that it is not: the secret is only readable THROUGH the API it unlocks, so a restart would leave nobody able to get in. |
| `adminApi.audience` *(derived)* | `ADMIN_API_AUDIENCE` | *(the management API's base URL: `global.publicBaseUrl` followed by `/admin-api`, or this process's own scheme, host and port)* | yes | What the `aud` claim of a token must name for `/admin-api` to accept it. While it is at its default, a token audienced to `/admin-api` under the host the request arrived on is accepted as well, which is what a client gets by asking for `resource=<base>/admin-api` (RFC 8707). Set it to pin one value where the service is reached under several names. It is the service's, never one realm's. |
| `admin.allowDefaultUsername` | `STS_ADMIN_ALLOW_DEFAULT_USERNAME` | `false` | **restart** — the bootstrap runs once, between the persistence store opening and the listener binding, so a change after that has nothing left to name | Product mode only. Off, the default, a bootstrap administrator named admin, root, sa or administrator, or with no name at all, is given an unpredictable generated name, written with its password to the bootstrap-admin-password file at first start. A trust realm's file adds a hyphen and the realm id to that name. A later start deletes a file once the password in it no longer opens its account. On, the configured name is used as it is. WARNING: ASVS 5.0.0 requirement 6.3.2 forbids a default account name, so leave this off outside a test stack. |
| `admin.bootstrapUsername` | `STS_ADMIN_BOOTSTRAP_USERNAME` | `admin` | **restart** — the account is seeded once, before the listener binds | The default realm's bootstrap administrator: made at startup if absent, a member of Admin Read and Admin Write (and in the default realm of Security Administrator), forced to choose a new password at its first sign-in, and impossible to delete or rename. In product mode it is also who gets the generated password when nobody holds a credential; the name and password are written to `bootstrap-admin-password` in `persistence.dataDir`, and the log says where. A trust realm's file adds a hyphen and the realm id to that name. A later start deletes a file once the password in it no longer opens its account. A default name is replaced by a generated one unless `admin.allowDefaultUsername` is on. |
| `admin.bootstrapPassword` | `STS_ADMIN_BOOTSTRAP_PASSWORD` | *(empty)* | **restart** — the bootstrap runs once, between the persistence store opening and the listener binding, so a change after that has nothing left to set | The password given to the bootstrap administrator instead of a generated one, in PRODUCT MODE and only where nobody in the realm holds a credential — the same single moment admin.bootstrapUsername describes, under exactly the same conditions. |

### Protocol debugger

**There is no setting that opens the debugger either.** Every request to it
needs the debugger's own sign-in session, for a member of one of the console
role groups, asked again on every request. These rows decide whether it
is served, where, and what its api may dial.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `debugger.enabled` | `STS_DEBUGGER_ENABLED` | `auto` | **restart** — the listener is bound and the api process forked when the service starts | Whether this process serves the identity protocol debugger on a listener of its own. `auto` is on in development mode and off in product mode. |
| `debugger.port` | `STS_DEBUGGER_PORT` | `8444` | **restart** — the listener is bound when the process starts | The port the debugger is served on, in the main port's scheme and with its certificate — a separate origin from the console on purpose. |
| `debugger.publicBaseUrl` | `STS_DEBUGGER_PUBLIC_BASE_URL` | *(empty)* | **restart** — the debugger client's redirect URI is seeded at startup | The scheme, host and port the debugger is reached at. Empty reads it off each request. |
| `debugger.uiDirectory` | `STS_DEBUGGER_UI_DIRECTORY` | `debugger/embedded/ui` | **restart** — the listener checks the directory when it starts | Where the debugger's built static site is. |
| `debugger.apiDirectory` | `STS_DEBUGGER_API_DIRECTORY` | `debugger/embedded/api` | **restart** — the api process is forked when the service starts | Where the debugger's api tree is — forked, never required. |
| `debugger.allowedDestinations` | `STS_DEBUGGER_ALLOWED_DESTINATIONS` | *(empty)* | **restart** — the allow-list is handed to the api process when it is forked | CIDR ranges the embedded api may dial IN PRODUCT MODE, beside this service's own addresses. |
| `debugger.startTimeoutS` | `STS_DEBUGGER_START_TIMEOUT_S` | `30` | yes | How long a forked api process has to report that it is listening. |
| `debugger.restartLimit` | `STS_DEBUGGER_RESTART_LIMIT` | `5` | yes | Failed starts in a row before the api is given up on until a restart. |
| `debugger.proxyTimeoutS` | `STS_DEBUGGER_PROXY_TIMEOUT_S` | `120` | yes | How long the gate waits on the api process for one response. |
| `debugger.maxRequestBytes` | `STS_DEBUGGER_MAX_REQUEST_BYTES` | `5242880` | yes | The largest request body forwarded to the api process. |

### Applications

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `applications.max` | `STS_APPLICATIONS_MAX` | `500` | yes | How many entries may live under ou=applications — an OAuth client_id, a WS-Federation wtrealm, a SAML entityID, a WS-Trust AppliesTo, a Kerberos SPN. |
| `applications.tokenEndsMax` | `STS_APPLICATIONS_TOKEN_ENDS_MAX` | `100000` | yes | How many records of ended tokens a realm may hold. A record is written when an application's registration is withdrawn, its entry deleted or one of its names given up by an edit, and kept until nothing issued before can still be good. A client name's record holds for every case of it, so two clients whose names differ only in case share one. While this many are held, a registration a client makes for itself (RFC 7591, or through an OpenID Federation) is refused with `temporarily_unavailable` (`STS-REG-0386`), and a write a client or a partner drives (an RFC 7592 update, an OpenID Federation refresh) that would write a new record is refused and changes nothing (`STS-REG-0392`); an administrator's edit is taken over the bound and audited (`STS-REG-0393`). A withdrawal or a deletion is never refused, and no record is dropped to make room. With open RFC 7591 registration, a client that registers and deletes itself over and over can fill it, and then every registration a client makes for itself, an OpenID Federation's included, is refused until records expire; the remedy is to raise this setting. |
| `portal.applicationScanLimit` | `STS_PORTAL_APPLICATION_SCAN_LIMIT` | `1000` | yes | How many registry entries `/portal/applications` asks the issuance policy about before it stops; the page says how many it did not look at. |
| `applications.seedInternal` | `STS_APPLICATIONS_SEED_INTERNAL` | `true` | **restart** — the entries are written once, as ldap_server.js is required and fills the registry's directory slot | Create application entries for this service's own surfaces when it starts, under ou=applications: the admin console at /admin, the user portal at /portal, the reports application at /report, the report API at /report-api, and the management API at /admin-api. Deleting one is refused. |

### Federation

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `federation.enabled` | `STS_FEDERATION_ENABLED` | `true` | yes | Whether /federation answers at all. |
| `federation.max` | `STS_FEDERATION_MAX` | `50` | yes | How many entries may live under ou=federations. |
| `federation.usernamePrefix` | `STS_FEDERATION_USERNAME_PREFIX` | *(empty)* | yes | Put in front of the confirm-lookup name and the `any-existing` name. A value nobody here is called is reduced to the part before the last `@`, so empty means `alice@partner.example` confirms the local `alice`. An entry created under `link-at-first-sign-in` or `jit-namespaced` is `<relationship>~<subject>` either way. |
| `federation.loginButtons` | `STS_FEDERATION_LOGIN_BUTTONS` | `true` | yes | Show a button per usable service-provider-side relationship on /authn/login, so a federated identity can satisfy ANY flow already in progress — an OAuth 2.0 authorization request, a WS-Federation sign-in, a SAML AuthnRequest, the admin console. |
| `federation.consumerProviders` | `STS_FEDERATION_CONSUMER_PROVIDERS` | `false` | yes | Let this realm federate with consumer and social providers (Google, Discord, GitHub and the rest of the catalogue) as relationships of their own category. Off, a realm cannot be given one, cannot enable one, and refuses a sign-in through one at every door. Enterprise partners are not affected. |
| `federation.connectRecentAuthMinutes` | `STS_FEDERATION_CONNECT_RECENT_AUTH_MINUTES` | `10` | yes | How recently a person must have authenticated to connect a consumer or social provider to their account on the portal's Connected accounts page. Older, and they are asked to sign in again first. |
| `federation.consumerProvisionCap` | `STS_FEDERATION_CONSUMER_PROVISION_CAP` | `10000` | yes | How many people a consumer or social provider's relationship may create, unless the relationship's own `fedProvisionCap` says otherwise. Written onto a consumer relationship when it is created, and used for one whose `fedProvisionCap` is empty. At the cap a newcomer is refused (`STS-FED-0090`) and a person already connected still signs in. An enterprise partner is not affected: its empty `fedProvisionCap` is unlimited. |
| `federation.outbound` | `STS_FEDERATION_OUTBOUND` | `true` | yes | Whether this service may make an HTTP request OUT, to a partner's token endpoint, UserInfo endpoint or JWKS. |
| `federation.outboundTimeoutMs` | `STS_FEDERATION_OUTBOUND_TIMEOUT_MS` | `15000` | yes | How long to wait for a partner to answer before giving up. It is generous because the partner here is usually THIS process (a trust realm is a logical copy of this service), and the first thing anybody asks a brand-new realm for is its JWKS — which brings that realm's twelve post-quantum keys into being, one of them an SLH-DSA key generation of about five seconds. |
| `federation.outboundMaxSockets` | `STS_FEDERATION_OUTBOUND_MAX_SOCKETS` | `64` | yes | Outbound HTTP connections one process holds open to one destination. Past it a request waits, within its deadline (`STS-HTTP-0032`). Applies to every outbound HTTP call. |
| `federation.outboundMaxTotalSockets` | `STS_FEDERATION_OUTBOUND_MAX_TOTAL_SOCKETS` | `1024` | yes | Outbound HTTP connections one process holds open in all. |
| `federation.outboundDeadlineMs` | `STS_FEDERATION_OUTBOUND_DEADLINE_MS` | `120000` | yes | The longest any outbound HTTP call may take in all, or the call's own timeout where that is longer (`STS-HTTP-0033`). |
| `federation.outboundConnectTimeoutMs` | `STS_FEDERATION_OUTBOUND_CONNECT_TIMEOUT_MS` | `10000` | yes | How long a new outbound connection may take to connect, with its TLS handshake (`STS-HTTP-0034`). |
| `federation.outboundAllowHttp` | `STS_FEDERATION_OUTBOUND_ALLOW_HTTP` | `false` | yes | Accept an `http://` partner endpoint, in development mode only; product refuses plain http whatever it says (#171). What travels on these requests is a client secret and an authorization code, at somebody else's service. |
| `federation.outboundSkipTlsVerification` | `STS_FEDERATION_OUTBOUND_SKIP_TLS_VERIFICATION` | `false` | yes | **Development only.** Dial a partner WITHOUT verifying its certificate, logged on every request. Product mode ignores it (logged once, `STS-FED-0113`) and refuses to set it (`STS-CORE-0103`). |
| `federation.outboundCaFile` | `STS_FEDERATION_OUTBOUND_CA_FILE` | `` | yes | A PEM file of CA certificates a partner may chain to, beside node's store — how a privately certified partner is reached with verification on. |
| `federation.requestTtlMin` | `STS_FEDERATION_REQUEST_TTL_MIN` | `10` | yes | How long this service remembers that it sent somebody to a partner. |
| `federation.maxContexts` | `STS_FEDERATION_MAX_CONTEXTS` | `500` | yes | Outbound federated sign-ins held per realm; past it the oldest is dropped. Was a constant. |
| `federation.maxApplicationLength` | `STS_FEDERATION_MAX_APPLICATION_LENGTH` | `256` | yes | The longest `?application=` a federated login carries across the round trip. |
| `federation.maxApplicationUse` | `STS_FEDERATION_MAX_APPLICATION_USE` | `64` | yes | Per-application counter rows (`fedApplicationUse`) kept on one relationship. |
| `federation.releaseIndexTtlMs` | `STS_FEDERATION_RELEASE_INDEX_TTL_MS` | `5000` | yes | How long the release-policy index is reused before the register is walked again; `0` rebuilds it per token. |
| `federation.maxResponseBytes` | `STS_FEDERATION_MAX_RESPONSE_BYTES` | `262144` | yes | The cap on a partner's token response, UserInfo document or JWKS. |
| `federation.jwtAlgorithms` | `STS_FEDERATION_JWT_ALGORITHMS` | `RS256,RS384,RS512,PS256,PS384,PS512,ES384,ES512,ML-DSA-44,ML-DSA-65,ML-DSA-87,SLH-DSA-SHA2-128s,SLH-DSA-SHAKE-128s,ML-DSA-65-ES384,ML-DSA-87-ES384,ML-DSA-87-Ed448` | yes | The algorithms a partner's ID Token or JWT access token may use. It NARROWS the family the partner's key admits (an AKP key admits only the one `alg` it names) and cannot add `none` or an HMAC. The post-quantum names are accepted only while `keys.postQuantumSigning` is on (#2685). |
| `federation.spNameIdFormat` | `STS_FEDERATION_SP_NAMEID_FORMAT` | `urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified` | yes | The `<md:NameIDFormat>` in `/federation/metadata/{id}`. |
| `federation.atprotoPlcDirectory` | `STS_FEDERATION_ATPROTO_PLC_DIRECTORY` | `https://plc.directory` | yes | Where a Bluesky sign-in looks up the did:plc it was given, to check that the person's data server trusts the issuer that named them. A Bluesky relationship is the only reader. |
| `federation.encryptionKeyGraceS` | `STS_FEDERATION_ENCRYPTION_KEY_GRACE_S` | `86400` | yes | How long a federation relationship's encryption key still decrypts after a rotation replaced it (#168); `0` ends it at the rotation. |
| `federation.clientCertificateRenewDays` | `STS_FEDERATION_CLIENT_CERTIFICATE_RENEW_DAYS` | `30` | yes | How many days before a FAPI 1.0 Advanced relationship's TLS client certificate expires the scheduler job `federation.client-certificate-renew` issues a new one, with the same subject (#931). |

### SAML

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `saml.clockSkewS` | `STS_SAML_CLOCK_SKEW_S` | `0` | yes | How far to widen the validity window of every assertion this service ISSUES, at both ends: Conditions/NotBefore is backdated by this many seconds and NotOnOrAfter is extended by it. Both builders apply it, so it reaches SAML 2.0, SAML 1.1, WS-Trust and WS-Federation alike. IssueInstant and the authentication instant are NOT moved — those state when something happened. 0 to 300; 0 is what this service always did. It is NOT `oauth2.clockSkewS`, which is the tolerance applied when this service READS a document back. |
| `saml.signatureAlgorithm` | `STS_SAML_SIGNATURE_ALGORITHM` | `rsa-sha256` | yes | The SignatureMethod of every XML signature this service makes on a SAML assertion, response, LogoutRequest/Response, SAML or WS-Federation metadata and a signed federated AuthnRequest, and the Redirect binding's `SigAlg`: `rsa-sha256`, `rsa-sha384`, `rsa-sha512`, or the broken `rsa-sha1`. `rsa-sha1` is development mode only: product signs with `rsa-sha256` instead and refuses setting it (#181). **In a realm with `keys.signerModel = hybrid-groups` (#68)** it may also be `ecdsa-sha256` or `ecdsa-sha384` (the XML signer group's P-256 or P-384 key) or `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` or `slh-dsa-sha2-128s` (the group's post-quantum keys, each with its own certificate, under the W3C xmldsig-more **draft** identifiers — few service providers verify them yet). Elsewhere, or before that key is certified, the realm signs `rsa-sha256` and says so once. |
| `saml.canonicalizationAlgorithm` | `STS_SAML_CANONICALIZATION_ALGORITHM` | `exclusive` | yes | `exclusive` or `exclusive-with-comments`. Inclusive c14n is not offered: an assertion is signed standalone and embedded, and inclusive c14n would fail at every relying party. |
| `saml.allowSha1Signatures` | `STS_SAML_ALLOW_SHA1_SIGNATURES` | `false` | yes | Whether an XML signature this service VERIFIES may use SHA-1 (SignatureMethod or any DigestMethod). Off in both modes: refused before any cryptography, on every path (SAML 2.0 and 1.1, federation, RFC 7522, WS-Trust, WS-Federation). On: verified and recorded `weak`. On is development mode only: product refuses SHA-1 whatever this says, and refuses turning it on (#181). |
| `saml.xmlSignatureMinRsaBits` | `STS_SAML_XML_SIGNATURE_MIN_RSA_BITS` | *(0; 3072 in product)* | yes | The smallest RSA key an XML signature this service VERIFIES may be made with, on every path (SAML 2.0 and 1.1, federation, RFC 7522, WS-Trust, WS-Federation, the Redirect binding). A smaller one is refused before any cryptography (`STS-KEYS-0255`) and logged once per key with the certificate's subject and the key digest that exempts it. 0 is no floor, the development default. See [Key management](key-management.md#approved-algorithms). |
| `saml.xmlSignatureRsaExemptKeys` | `STS_SAML_XML_SIGNATURE_RSA_EXEMPT_KEYS` | *(empty)* | yes | Keys `saml.xmlSignatureMinRsaBits` does not apply to, each the lowercase hex SHA-256 of its SubjectPublicKeyInfo, as the refusal's log line prints it. For one old partner that still signs with a smaller key. |
| `saml.xmlSignatureRsaHonourGrandfathered` | `STS_SAML_XML_SIGNATURE_RSA_HONOUR_GRANDFATHERED` | `false` | yes | Whether a partner's RSA key under `saml.xmlSignatureMinRsaBits` that was already registered when 1.2.0 first ran in this realm (grandfathered, `STS-SAML-0122`) keeps verifying XML signatures. A key registered afterwards is refused whatever this says. Off by default since 1.3.0 (it was on through 1.2.x). Turn it on, or add each grandfathered key's digest to `saml.xmlSignatureRsaExemptKeys`, to keep those keys verifying. |
| `saml.organizationName` | `STS_SAML_ORGANIZATION_NAME` | `sts` | yes | `<md:OrganizationName>` in `/saml2/metadata` and `/saml11/metadata`. Empty omits the whole `<md:Organization>`, in either mode. |
| `saml.organizationDisplayName` | `STS_SAML_ORGANIZATION_DISPLAY_NAME` | `Security token service` | yes | `<md:OrganizationDisplayName>`; empty omits the element. |
| `saml.organizationUrl` | `STS_SAML_ORGANIZATION_URL` | *(empty)* | yes | `<md:OrganizationURL>`; empty means this service's own base URL. |

### SAML 2.0

These are their own group, apart from the SAML group above: that group governs
the assertions WS-Trust and WS-Federation share, while every row here governs
how this service behaves as an identity provider in a browser profile.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `saml2.assertionLifetimeMin` | `STS_SAML2_ASSERTION_LIFETIME_MIN` | `60` | yes | How long an issued assertion is valid for: it becomes Conditions/NotOnOrAfter and the bearer SubjectConfirmationData/NotOnOrAfter alike. Set it to 1 to watch a service provider refuse a stale assertion, which is the check most of them get wrong. |
| `saml2.publishAlgorithmSupport` | `STS_SAML2_PUBLISH_ALGORITHM_SUPPORT` | `true` | yes, per realm | Whether IdP metadata carries `<alg:SigningMethod>` and `<alg:DigestMethod>` (SAML V2.0 Metadata Profile for Algorithm Support 1.0), listing the XML signature methods and digests this realm can verify, in order of preference. A consumer that does not know the profile ignores them. |
| `saml2.signAssertion` | `STS_SAML2_SIGN_ASSERTION` | `true` | yes | Sign the <saml:Assertion> itself. ON by default because a service provider that verifies anything verifies this, and because an assertion that travels on its own — out of an ArtifactResponse, say — has nothing else carrying a signature. Turning it OFF is a test case rather than a mistake: a service provider that accepts an unsigned assertion has a hole, and this is how to find out. Off is development mode only: product signs every assertion, and turning it off is refused, here and per application (#181). |
| `saml2.signResponse` | `STS_SAML2_SIGN_RESPONSE` | `true` | yes | Sign the <samlp:Response> around the assertion as well, which is what AD FS and Keycloak do by default. Both signatures are ordinary: the response is signed AFTER the assertion inside it, so the assertion's own signature is part of what the response signature covers. On the HTTP Redirect binding this ALSO controls the query-string signature of section 3.4.4.1, which is the one a redirect response is really verified by. |
| `saml2.nameIdFormat` | `STS_SAML2_NAMEID_FORMAT` | `urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified` | yes | The Format on the NameID when the AuthnRequest's NameIDPolicy asks for none. A request that DOES name one is answered with the one it named — any of them, including a format this service has never heard of, because a service provider being told its own format back is the behaviour worth exercising and refusing with InvalidNameIDPolicy would remove the test case. |
| `saml2.artifactTtlS` | `STS_SAML2_ARTIFACT_TTL_S` | `300` | yes | How long a SAML artifact can be resolved for at the Artifact Resolution Service. An artifact is ALSO one-shot — resolving it destroys it, which section 3.6.4.1 requires and which no lifetime can express — so a second ArtifactResolve for the same artifact is refused however long this is. |
| `saml2.encryptAssertion` | `STS_SAML2_ENCRYPT_ASSERTION` | `false` | yes | Wrap the assertion in a `<saml:EncryptedAssertion>`. Needs a recipient certificate; with none the assertion is sent IN CLEAR and the reason is logged at WARN. Per application with `saml2EncryptAssertion`. |
| `saml2.encryptionAlgorithm` | `STS_SAML2_ENCRYPTION_ALGORITHM` | `aes256-gcm` | yes | The block cipher: `aes256-gcm`, `aes128-gcm`, `aes256-cbc`, `aes128-cbc`. The GCM pair is authenticated; the CBC pair is not, which is CBC's property and is offered because real service providers require it. Per application with `saml2EncryptionAlgorithm`. |
| `saml2.signatureAlgorithm` | `STS_SAML2_SIGNATURE_ALGORITHM` | *(empty)* | yes | The SignatureMethod of every XML signature SAML 2.0 makes (#2696). **Empty, the default, is `saml.signatureAlgorithm`.** Every value that setting takes, and `ml-dsa-65-es384` or `ml-dsa-87-es384`, RFC 10073's ML-DSA + ECDSA P-384 composites under **provisional** XML identifiers that will change. A composite signs only where `saml2.xmlComposites` lists it too, with a key derived from the realm's XML signing key and certified under its XML Issuing CA when first asked; until then, or where it is not listed, the realm-wide algorithm signs (`STS-CORE-0190`). |
| `saml2.xmlComposites` | `STS_SAML2_XML_COMPOSITES` | *(empty)* | yes | The composite algorithms SAML 2.0 uses (#2696), none by default: `ML-DSA-65-ES384` and `ML-DSA-87-ES384` to sign with and accept, and `ml-kem-768-x25519`, `ml-kem-768-p256` and `ml-kem-1024-p384` (draft-ietf-lamps-pq-composite-kem-24) to encrypt to a recipient certificate holding that key and decrypt with one. Enabled for SAML 2.0 alone; a surface that does not list one refuses it (`STS-KEYS-0296`). Their XML identifiers are **provisional** and will change. |
| `saml2.keyTransportAlgorithm` | `STS_SAML2_KEY_TRANSPORT_ALGORITHM` | `rsa-oaep-mgf1p` | yes | How the content key is wrapped: `rsa-oaep-mgf1p` or `rsa-1_5`. The second is Bleichenbacher-broken and is offered because many deployed service providers accept nothing else. Per application with `saml2KeyTransportAlgorithm`. `rsa-1_5` is development mode only: product wraps with `rsa-oaep-mgf1p` instead, here and per application, and refuses setting it (#181). |
| `saml2.encryptLogoutNameId` | `STS_SAML2_ENCRYPT_LOGOUT_NAMEID` | `false` | yes | Send `<saml:EncryptedID>` rather than `<saml:NameID>` in a LogoutRequest — the only encryptable thing in a SAML 2.0 request. Reading one is never gated. Per application with `saml2EncryptLogoutNameId`. |
| `saml2.autocreateApplications` | `STS_SAML2_AUTOCREATE_APPLICATIONS` | `true` | yes | ON by default: an entityID this service has not seen before gets an application entry under ou=applications the moment it appears in a valid AuthnRequest — or the moment somebody asks for its metadata — so nothing has to be provisioned before a service provider can be pointed here. OFF still ANSWERS the request; it simply records nothing, which is what somebody driving a fuzzer at this endpoint wants before their directory has ten thousand entries in it. |
| `saml2.requireSignedAuthnRequests` | `STS_SAML2_REQUIRE_SIGNED_AUTHN_REQUESTS` | `auto` | yes | Whether an UNSIGNED AuthnRequest — and an unsigned LogoutRequest from a service provider — is refused. `auto` is on in product mode and off in development; a service provider whose consumed metadata says `AuthnRequestsSigned="true"` is held to it regardless. A signature that is present is verified against the service provider's REGISTERED certificates in every mode, never against the one the request carries. It is also what the metadata's `WantAuthnRequestsSigned` says. |
| `saml2.idpInitiatedSso` | `STS_SAML2_IDP_INITIATED_SSO` | `false` | yes | Whether `/saml2/unsolicited[/{sp}]`, and `/launch/{app}` for SAML 2.0, sends an UNSOLICITED Response (saml-profiles-2.0-os section 4.1.5): a sign-in started here for a service provider that did not ask. **Off by default**; `saml2IdpInitiatedSso` on an application entry overrides it for that service provider. The assertion carries no InResponseTo, so the service provider cannot tell a Response it was sent from one pushed into its browser. Was `saml2.unsolicitedSso`, on, until #426. |
| `saml2.ssoConsent` | `STS_SAML2_SSO_CONSENT` | `true` in product, `false` in development | yes | Whether a person is asked, once per service provider, before SAML 2.0 single sign-on signs them in to it from a session they already have (ASVS 5.0.0 7.6.2); the answer is kept, and a passive request is refused rather than shown the screen. Per service provider with `saml2SsoConsent`. |
| `saml2.spInitiatedSso` | `STS_SAML2_SP_INITIATED_SSO` | `true` | yes | Whether an `<samlp:AuthnRequest>` is answered at `/saml2/sso`. Off, a request is answered RequestDenied. Per service provider with `saml2SpInitiatedSso`. |
| `saml2.defaultSingleLogoutService` | `STS_SAML2_DEFAULT_SLO_SERVICE` | *(empty)* | yes | Where a <samlp:LogoutResponse> goes when the service provider has no SingleLogoutService registered — neither from its consumed metadata nor declared on its entry. Without this the fallback is the assertion consumer service URL that application last used, which is stated on the page rather than done quietly. |
| `saml2.requestTtlMin` | `STS_SAML2_REQUEST_TTL_MIN` | `10` | yes | How long an AuthnRequest is held while the browser is at the sign-in screen. |
| `saml2.maxArtifacts` | `STS_SAML2_MAX_ARTIFACTS` | `10000` | yes | How many SAML 2.0 artifacts may wait to be resolved, per trust realm. Expired artifacts are cleared first; a store still full REFUSES the next sign-in on the HTTP-Artifact binding with a page (HTTP 503, `STS-SAML-0110`) rather than forget an artifact a service provider has not resolved yet. |
| `saml2.redirectWarnLength` | `STS_SAML2_REDIRECT_WARN_LENGTH` | `8000` | yes | A Response on the HTTP Redirect binding longer than this is logged at WARN (and still sent). |
| `saml2.spMetadataMaxBytes` | `STS_SAML2_SP_METADATA_MAX_BYTES` | `524288` | yes | The cap on a service provider's metadata fetched by the refresh action or uploaded on the SAML 2.0 page. |
| `saml2.spMetadataRefresh` | `STS_SAML2_SP_METADATA_REFRESH` | `true` | yes | Whether the background refresher fetches a stale service provider metadata document again (past its `cacheDuration`, or halfway to `validUntil`) from its URL or the MDQ responder. A failed fetch changes nothing. Expiry is enforced either way. |
| `saml2.spMetadataRefreshIntervalS` | `STS_SAML2_SP_METADATA_REFRESH_INTERVAL_S` | `300` | yes | How often the refresher looks; one node per cluster refreshes each document. Also how long a failed MDQ lookup is remembered. |
| `saml2.metadataTrustAnchors` | `STS_SAML2_METADATA_TRUST_ANCHORS` | *(empty)* | yes | Base64 DER certificates, comma-separated, a consumed metadata document may be signed with (a federation operator's keys). Set, every document must verify against one of them or the entry's own certificate. |
| `saml2.mdqBaseUrl` | `STS_SAML2_MDQ_BASE_URL` | *(empty)* | yes | A Metadata Query Protocol responder: `<base>/entities/<entityID>`, asked by the `mdq-import` action, by the refresh of an entry with no URL, by the refresher, and — never awaited — for a service provider with no metadata. In product mode it registers an unknown service provider only on an answer that verifies against `saml2.metadataTrustAnchors`; with none, a request's lookup is not made. |
| `saml2.mdqImportWithoutAnchors` | `STS_SAML2_MDQ_IMPORT_WITHOUT_ANCHORS` | `false` | yes | Product mode only: lets an administrator's MDQ import register a service provider with no `saml2.metadataTrustAnchors` (refused by default, `STS-SAML-0084`). **Warning**: the document is then consumed with no signature check. A request's lookup still needs an anchor. Under paranoid PKI mode this does not lift the requirement: the import is refused until pki.paranoidSamlSigner is off as well. |

### SAML 1.1

These are a group of their own for the reason the SAML 2.0 rows are, and for
one more besides. The shared reason: the SAML group above governs the assertions
WS-Trust and WS-Federation share, while every row here governs
how this service behaves as an identity provider in a browser profile. The reason
peculiar to this group: **SAML 1.1 and SAML 2.0 are different specifications
rather than two dialects**, and a shared set of rows would make `signResponse`
mean two things — over there it is an XML signature or a signed query string
depending on the binding, and here there is no redirect binding for a response at
all. A relying party that trusts this service for 1.1 and not for 2.0 is also the
ordinary case, and one `entityId` between them would make that unexpressible.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `saml11.assertionLifetimeMin` | `STS_SAML11_ASSERTION_LIFETIME_MIN` | `60` | yes | How long the browser profiles' assertions are valid for, in the NotBefore and NotOnOrAfter of <saml:Conditions>. It is separate from the WS-Federation lifetime for the same reason the SAML 2.0 one is: a browser profile assertion is consumed within seconds of being issued and a short lifetime here is a realistic test, where the same value would make a WS-Federation session expire while somebody was reading it. |
| `saml11.signAssertion` | `STS_SAML11_SIGN_ASSERTION` | `true` | yes | Sign the <saml:Assertion> itself, with ds:Signature as its LAST child and the reference naming AssertionID — which is where the 1.1 schema puts it and is not where SAML 2.0 does. ON by default because the Browser/POST profile REQUIRES a signed assertion (saml-profile-1.1 section 4.2.1.4): the assertion passes through the browser, so nothing else authenticates it. Turning it off is a test case rather than a mistake — a relying party that accepts it anyway has a hole in it, and this is how somebody finds that out. Off is development mode only: product signs every assertion, and turning it off is refused, here and per relying party (#181). |
| `saml11.signatureAlgorithm` | `STS_SAML11_SIGNATURE_ALGORITHM` | *(empty)* | yes | The SignatureMethod of every XML signature SAML 1.1 makes (#2696). **Empty, the default, is `saml.signatureAlgorithm`.** Every value that setting takes, and `ml-dsa-65-es384` or `ml-dsa-87-es384`, RFC 10073's ML-DSA + ECDSA P-384 composites under **provisional** XML identifiers that will change. A composite signs only where `saml11.xmlComposites` lists it too, with a key derived from the realm's XML signing key and certified under its XML Issuing CA when first asked; until then, or where it is not listed, the realm-wide algorithm signs (`STS-CORE-0190`). |
| `saml11.xmlComposites` | `STS_SAML11_XML_COMPOSITES` | *(empty)* | yes | The composite algorithms SAML 1.1 uses (#2696), none by default: `ML-DSA-65-ES384` and `ML-DSA-87-ES384` to sign with and accept, and `ml-kem-768-x25519`, `ml-kem-768-p256` and `ml-kem-1024-p384` (draft-ietf-lamps-pq-composite-kem-24) to encrypt to a recipient certificate holding that key and decrypt with one. Enabled for SAML 1.1 alone; a surface that does not list one refuses it (`STS-KEYS-0296`). Their XML identifiers are **provisional** and will change. |
| `saml11.signResponse` | `STS_SAML11_SIGN_RESPONSE` | `true` | yes | Sign the <samlp:Response> around the assertion as well, with the reference naming ResponseID. Real identity providers differ here and both are worth exercising, which is why it is a setting: the profile requires the RESPONSE to be signed in Browser/POST and says nothing about it for the assertion pulled back over the artifact channel, where the SOAP exchange is what a relying party is trusting. Off is development mode only: Browser/POST requires a signed Response, so product always signs it and refuses turning it off (#181). |
| `saml11.nameIdFormat` | `STS_SAML11_NAMEID_FORMAT` | `urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified` | yes | The Format on the <saml:NameIdentifier> when the request asks for none — which in SAML 1.1 is ALWAYS, because the profile has no request message to carry a NameIDPolicy in. That is the difference from saml2.nameIdFormat, which is a default a request routinely overrides: this one is the answer, unless the relying party's entry sets saml11NameIdFormat. |
| `saml11.defaultProfile` | `STS_SAML11_DEFAULT_PROFILE` | `post` | yes | Which profile the inter-site transfer service uses when the relying party registered no binding for the `shire` it sends: Browser/POST (section 4.2), where the assertion travels through the browser in a form POST, or Browser/Artifact (section 4.1), where a reference travels through the browser and the relying party fetches the assertion over SOAP. POST is the default because it needs no server behind the relying party's assertion consumer, so it is the one that works when somebody points this at a URL and watches. The binding a relying party registered for the `shire` it sends (samlAcsEndpoint, from consumed metadata) overrides it; nothing in the request does. |
| `saml11.doNotCacheCondition` | `STS_SAML11_DO_NOT_CACHE_CONDITION` | `false` | yes | Put a <saml:DoNotCacheCondition/> in the Conditions of an assertion sent on the Browser/POST profile. OFF by default (#189): the profile does not ask for one — its single-use policy (oasis-sstc-saml-bindings-1.1 section 4.1.2) is the RELYING PARTY's to keep. WARNING: turning it on makes the Shibboleth SP refuse every such assertion with its stock security-policy.xml; turn it on only for relying parties known to honour the condition. |
| `saml11.artifactTtlS` | `STS_SAML11_ARTIFACT_TTL_S` | `300` | yes | How long an artifact can be resolved for at the SAML responder before it is swept. It is an UPPER bound and not the rule that matters: an artifact is resolvable exactly ONCE (saml-bindings-1.1 section 3.2.3), so resolving one destroys it whatever this says, and no lifetime setting can express that. Five minutes is what the profile recommends and is generous for an exchange that takes milliseconds. |
| `saml11.autocreateApplications` | `STS_SAML11_AUTOCREATE_APPLICATIONS` | `true` | yes | Create an application entry under ou=applications the first time a relying party is named — by a TARGET arriving, by a metadata document being fetched, or by an artifact being resolved. Off means the browser profiles still work and /admin/saml11 stays empty, which is what somebody driving a load test wants and nobody else does. |
| `saml11.idpInitiatedSso` | `STS_SAML11_IDP_INITIATED_SSO` | `false` | yes | Whether a SAML 1.1 sign-in started here is answered: `/saml11/sso/{rp}` with a TARGET and no `shire`, and `/launch/{app}` for SAML 1.1. **Off by default**; per relying party with `saml11IdpInitiatedSso`. |
| `saml11.ssoConsent` | `STS_SAML11_SSO_CONSENT` | `true` in product, `false` in development | yes | Whether a person is asked, once per relying party, before SAML 1.1 single sign-on signs them in to it from a session they already have (ASVS 5.0.0 7.6.2); the answer is kept, and a passive request is refused rather than shown the screen. Per relying party with `saml11SsoConsent`. |
| `saml11.spInitiatedSso` | `STS_SAML11_SP_INITIATED_SSO` | `true` | yes | Whether a SAML 1.1 sign-in the relying party started — the Shibboleth 1.3 AuthnRequest profile, a request carrying `shire` — is answered. Per relying party with `saml11SpInitiatedSso`. The request is an unsigned URL, so off closes the door rather than proving who opened it. |
| `saml11.requestTtlMin` | `STS_SAML11_REQUEST_TTL_MIN` | `10` | yes | How long a SAML 1.1 browser flow is held while the browser is at the sign-in screen. |
| `saml11.assertionCacheMax` | `STS_SAML11_ASSERTION_CACHE_MAX` | `500` | yes | Assertions the SAML 1.1 responder keeps per realm for `<samlp:AssertionIDReference>`. |
| `saml11.assertionCacheTtlS` | `STS_SAML11_ASSERTION_CACHE_TTL_S` | `3600` | yes | How long an issued assertion stays answerable by `AssertionIDReference` when it carries no NotOnOrAfter. One that does — every assertion this service builds — is kept until its NotOnOrAfter and no longer. |
| `saml11.maxArtifacts` | `STS_SAML11_MAX_ARTIFACTS` | `10000` | yes | How many SAML 1.1 artifacts may wait to be resolved, per trust realm. Expired artifacts are cleared first; a store still full REFUSES the next Browser/Artifact sign-in with a page (HTTP 503, `STS-SAML-0110`) rather than forget an artifact a relying party has not resolved yet. |

### WS-Trust

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `wstrust.tokenLifetimeMin` | `STS_WSTRUST_TOKEN_LIFETIME_MIN` | `60` | yes | How long an issued or renewed token is valid for when the RST carries no `wst:Lifetime`. |
| `wstrust.maxTokenLifetimeMin` | `STS_WSTRUST_MAX_TOKEN_LIFETIME_MIN` | `1440` | yes | The ceiling on a requested `wst:Lifetime`, in both modes; the RSTR states what was issued. |
| `wstrust.jwtAlgorithm` | `STS_WSTRUST_JWT_ALGORITHM` | `ES384` | yes | The `alg` of the JWT token type: `RS256`–`RS512`, `PS256`–`PS512`, `ES256`–`ES512` or `EdDSA`, with the key's `kid` in the header. |
| `wstrust.signatureAlgorithm` | `STS_WSTRUST_SIGNATURE_ALGORITHM` | *(empty)* | yes | The SignatureMethod of every XML signature WS-Trust makes (#2696). **Empty, the default, is `saml.signatureAlgorithm`.** Every value that setting takes, and `ml-dsa-65-es384` or `ml-dsa-87-es384`, RFC 10073's ML-DSA + ECDSA P-384 composites under **provisional** XML identifiers that will change. A composite signs only where `wstrust.xmlComposites` lists it too, with a key derived from the realm's XML signing key and certified under its XML Issuing CA when first asked; until then, or where it is not listed, the realm-wide algorithm signs (`STS-CORE-0190`). |
| `wstrust.xmlComposites` | `STS_WSTRUST_XML_COMPOSITES` | *(empty)* | yes | The composite algorithms WS-Trust uses (#2696), none by default: `ML-DSA-65-ES384` and `ML-DSA-87-ES384` to sign with and accept, and `ml-kem-768-x25519`, `ml-kem-768-p256` and `ml-kem-1024-p384` (draft-ietf-lamps-pq-composite-kem-24) to encrypt to a recipient certificate holding that key and decrypt with one. Enabled for WS-Trust alone; a surface that does not list one refuses it (`STS-KEYS-0296`). Their XML identifiers are **provisional** and will change. |
| `wstrust.jwtCertificateHeader` | `STS_WSTRUST_JWT_CERTIFICATE_HEADER` | `x5u` | yes | Whether a JWT this STS returns in a RequestSecurityTokenResponse names the certificate chain of the key that signed it. A SAML assertion carries its certificate in its own XML Signature and is not affected. |
| `wstrust.acceptClientCertificate` | `STS_WSTRUST_ACCEPT_CLIENT_CERTIFICATE` | `true` | yes | Whether a request whose `wsse:Security` carries no credential is authenticated by the verified TLS client certificate on the connection, where this realm issued it to a person or an application ([WS-Trust](ws-trust.md#credentials)). |
| `wstrust.acceptKerberos` | `STS_WSTRUST_ACCEPT_KERBEROS` | `true` | yes | Whether a Kerberos token (an AP-REQ for this service's own SPN, in a BinarySecurityToken of one of the Kerberos Token Profile 1.1's six ValueTypes) is accepted as the requester's credential and, when it was obtained by Kerberos delegation, inside `OnBehalfOf` / `ActAs` ([WS-Trust](ws-trust.md#kerberos-tokens)). |
| `wstrust.issueKerberos` | `STS_WSTRUST_ISSUE_KERBEROS` | `false` | yes | Whether a `wst:TokenType` naming a Kerberos token is answered with one: a service ticket the realm's KDC issued for the subject to the `AppliesTo`'s Kerberos service, its session key the proof token, sent over TLS only ([WS-Trust](ws-trust.md#kerberos-tokens)). |
| `wstrust.encryptRequest` | `STS_WSTRUST_ENCRYPT_REQUEST` | `false` | yes | Whether a RequestSecurityToken whose AppliesTo names no application of its own must arrive with the elements of `wstrustEncryptRequestElements` encrypted. An application's `wstrustEncryptRequest` overrides this. Which ciphertext is opened at all is `wstrust.acceptEncryptedElements`; the AppliesTo is read from the opened request. On, and the map is empty, or an expression matches an element that arrived in the clear or nothing that was restored, the request is a `wsse:FailedCheck` (`STS-WSTRUST-0075`) and processing stops; a ciphertext that will not open is that fault either way ([WS-Trust](ws-trust.md#xml-encryption)). |
| `wstrust.acceptEncryptedElements` | `STS_WSTRUST_ACCEPT_ENCRYPTED_ELEMENTS` | `false` | yes | Whether a RequestSecurityToken may carry XML Encryption anywhere, a header or the body, with no request map naming it. On, every encrypted element is opened. Off, ciphertext is accepted only where the application's `wstrustEncryptRequestElements` names it, and ciphertext with no map is `wst:InvalidRequest` (`STS-WSTRUST-0080`). Either way it must open with this realm's keys. An application's `wstrustAcceptEncryptedElements` overrides this. The WSDL offers request encryption only while it is on ([WS-Trust](ws-trust.md#xml-encryption)). |
| `wstrust.advertiseEndpointIdentity` | `STS_WSTRUST_ADVERTISE_ENDPOINT_IDENTITY` | `false` | yes | Whether every port of the WSDL at `/sts/metadata` carries a `wsa:EndpointReference` whose `wsid:Identity` holds this realm's XML Encryption certificate, the certificate a request is encrypted to. The element is from WS-AddressingIdentity, a Microsoft specification that was never standardised; WCF reads it, and so do the toolkits that copy WCF. Off, the WSDL names no certificate and a client is configured with it out of band: the `KeyDescriptor use="encryption"` of `/saml2/metadata`, the same certificate. What a request may encrypt is unchanged either way ([WS-Trust](ws-trust.md#xml-encryption)). |
| `wstrust.encryptResponse` | `STS_WSTRUST_ENCRYPT_RESPONSE` | `false` | yes | Whether a RequestSecurityTokenResponse has the elements of `wstrustEncryptResponseElements` replaced by `xenc:EncryptedData` after it is built, for any token type. An application's `wstrustEncryptResponse` overrides this. The recipient is that application's `wstrustEncryptionCertificate`, else the certificate element `wstrustResponseRecipientXPath` selects, else the first signer certificate element the request's WS-Security signature names. On, and the encryption cannot be completed, the request is a fault in both modes and the clear response is not sent. A fault is sent in the clear. |
| `wstrust.encryptionAlgorithm` | `STS_WSTRUST_ENCRYPTION_ALGORITHM` | `aes256-gcm` | yes | The block cipher a WS-Trust response's encrypted elements are encrypted with. `aes256-gcm` and `aes128-gcm` are authenticated; `aes256-cbc` and `aes128-cbc` are not, and are available only where broken algorithms are allowed. An application's `wstrustEncryptionAlgorithm` overrides this. A `wst:EncryptionAlgorithm` element may name this cipher only while response encryption is on. |
| `wstrust.keyTransportAlgorithm` | `STS_WSTRUST_KEY_TRANSPORT_ALGORITHM` | `rsa-oaep-mgf1p` | yes | How the one-time content key of a WS-Trust response is wrapped to the recipient's RSA public key. `rsa-oaep` is RSA-OAEP with SHA-256 and MGF1-SHA-256; `rsa-oaep-mgf1p` is OAEP over SHA-1. An EC recipient uses ECDH-ES whatever this says. An application's `wstrustKeyTransportAlgorithm` overrides this. `rsa-1_5` is available only where broken algorithms are allowed, and product mode ignores it (`rsa-oaep-mgf1p` is used). A `wst:EncryptWith` element may name this algorithm only while response encryption is on. |
| `wstrust.signRequest` | `STS_WSTRUST_SIGN_REQUEST` | `false` | yes | Whether a RequestSecurityToken whose AppliesTo names no application of its own must carry a WS-Security message signature. An application's `wstrustSignRequest` overrides this, and its `wstrustSignRequestElements` names what else the signature must cover beside the SOAP Body. On, a request with no accepted signature, or whose signature does not cover a named element, is `wsse:FailedCheck` ([WS-Trust](ws-trust.md#message-integrity)). |
| `wstrust.signResponse` | `STS_WSTRUST_SIGN_RESPONSE` | `false` | yes | Whether a RequestSecurityTokenResponse carries a `wsu:Timestamp` and a WS-Security message signature over it and the SOAP Body, made with this realm's XML signing key and naming its certificate in a BinarySecurityToken. An application's `wstrustSignResponse` overrides this, and its `wstrustSignResponseElements` names what the signature covers in place of the Body. A fault is sent unsigned. The WSDL's binding carries `sp:IncludeTimestamp` while this is on ([WS-Trust](ws-trust.md#message-integrity)). |
| `wstrust.responseProtectionOrder` | `STS_WSTRUST_RESPONSE_PROTECTION_ORDER` | `sign-then-encrypt` | yes | The order a WS-Trust response is signed and encrypted in when both are on: `sign-then-encrypt` (WS-SecurityPolicy's default) or `encrypt-then-sign`, which the WSDL then states as `sp:EncryptBeforeSigning`. An application's `wstrustResponseProtectionOrder` overrides this. |
| `wstrust.encryptSignature` | `STS_WSTRUST_ENCRYPT_SIGNATURE` | `false` | yes | Whether the `ds:Signature` of a WS-Trust response is encrypted too (`sp:EncryptSignature`), to the response's recipient, while the response is signed and then encrypted. An application's `wstrustEncryptSignature` overrides this. |
| `wstrust.recipientIgnoresKeyUsage` | `STS_WSTRUST_RECIPIENT_IGNORES_KEY_USAGE` | `false` | yes | Whether a WS-Trust response may be encrypted to a certificate whose `keyUsage` permits neither `keyEncipherment` nor `keyAgreement`, most often the request's signing certificate (this realm's message-signing certificates permit `digitalSignature` only). Only that check is waived; validity, path and revocation are still checked where paranoid PKI mode checks them. An application's `wstrustRecipientIgnoresKeyUsage` overrides this. |

### WS-Federation

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `wsfed.assertionLifetimeMin` | `STS_WSFED_ASSERTION_LIFETIME_MIN` | `60` | yes | How long the SAML 1.1 assertion inside a WS-Federation sign-in response is valid, and the wsu:Lifetime of the RequestSecurityTokenResponse around it. Per relying party with `wsfedAssertionLifetimeMin` on the application entry; the default is drawn on `/admin/saml-assertions`, because a WS-Federation response carries a SAML 1.1 assertion built by the same function. |
| `wsfed.idpInitiatedSso` | `STS_WSFED_IDP_INITIATED_SSO` | `false` | yes | Whether `/wsfed/initiate/{rp}`, and `/launch/{app}` for WS-Federation, signs a person in to a relying party that did not ask, posting to its registered `wsfedReplyUrl`. **Off by default**; per relying party with `wsfedIdpInitiatedSso`. |
| `wsfed.signatureAlgorithm` | `STS_WSFED_SIGNATURE_ALGORITHM` | *(empty)* | yes | The SignatureMethod of every XML signature WS-Federation makes (#2696). **Empty, the default, is `saml.signatureAlgorithm`.** Every value that setting takes, and `ml-dsa-65-es384` or `ml-dsa-87-es384`, RFC 10073's ML-DSA + ECDSA P-384 composites under **provisional** XML identifiers that will change. A composite signs only where `wsfed.xmlComposites` lists it too, with a key derived from the realm's XML signing key and certified under its XML Issuing CA when first asked; until then, or where it is not listed, the realm-wide algorithm signs (`STS-CORE-0190`). |
| `wsfed.xmlComposites` | `STS_WSFED_XML_COMPOSITES` | *(empty)* | yes | The composite algorithms WS-Federation uses (#2696), none by default: `ML-DSA-65-ES384` and `ML-DSA-87-ES384` to sign with and accept, and `ml-kem-768-x25519`, `ml-kem-768-p256` and `ml-kem-1024-p384` (draft-ietf-lamps-pq-composite-kem-24) to encrypt to a recipient certificate holding that key and decrypt with one. Enabled for WS-Federation alone; a surface that does not list one refuses it (`STS-KEYS-0296`). Their XML identifiers are **provisional** and will change. |
| `wsfed.ssoConsent` | `STS_WSFED_SSO_CONSENT` | `true` in product, `false` in development | yes | Whether a person is asked, once per relying party, before WS-Federation single sign-on signs them in to it from a session they already have (ASVS 5.0.0 7.6.2); the answer is kept, and a passive request is refused rather than shown the screen. Per relying party with `wsfedSsoConsent`. |
| `wsfed.spInitiatedSso` | `STS_WSFED_SP_INITIATED_SSO` | `true` | yes | Whether a `wsignin1.0` at `/wsfed` is answered. Per relying party with `wsfedSpInitiatedSso`. A wsignin1.0 is an unsigned URL, so off closes the door rather than proving who opened it. |

### TLS

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `tls.trustIssuedClientCertificates` | `STS_TLS_TRUST_ISSUED_CLIENT_CERTIFICATES` | `true` | **restart** — the service Root is put into the listeners' client truststore when their TLS context is built | Adds this service's own Root CA to the client truststore of the main port, so a TLS client certificate issued on the user portal signs its holder in, in the realm whose TLS client Issuing CA signed it. A chain through that Root is an identity only for a TLS client or enrollment (ACME, EST, SCEP) leaf with `clientAuth` and one `urn:sts:person:`/`urn:sts:application:` name; every other key pair this service issues is refused as one. |
| `tls.hostnames` | `STS_TLS_HOSTNAMES` | `localhost,sts,sts-mock,sts.example.com` | **restart** — the server certificate is issued at startup for these names | The subjectAltName DNS entries on the certificate both TLS listeners present. |
| `tls.ips` | `STS_TLS_IPS` | `127.0.0.1` | **restart** — the server certificate is issued at startup for these addresses | The subjectAltName IP entries on the same certificate. |
| `tls.serverCertificateRenewal` | `STS_TLS_SERVER_CERTIFICATE_RENEWAL` | `true` | yes, per process | Whether the hourly `tls.server-certificate-renew` job renews the listener certificate over the same key once less than a third of its validity is left, and puts it on the main port, LDAPS and the debugger without a restart (#2220). Each node renews its own. A certificate you supply in `tls.certificateFile` is yours to renew. |
| `tls.serverCertificateRenewLeadDays` | `STS_TLS_SERVER_CERTIFICATE_RENEW_LEAD_DAYS` | `0` | yes, per process | Renew the listener certificate this many days before it expires, where that is earlier than a third of its validity. 0 keeps the third. |
| `tls.ocspStapling` | `STS_TLS_OCSP_STAPLING` | `auto` | yes, per process | Whether the main port, LDAPS, the debugger and every custom listener staple an OCSP response for their certificate when a client asks (RFC 6066 `status_request`, TLS 1.2 and 1.3): this service's own responder's answer, made in the process holding the socket and refreshed by the `tls.ocsp-staple-refresh` job before its `nextUpdate` (#2254). A certificate from an outside authority is not stapled; a staple that cannot be made leaves the handshake without one. `auto` is on in product mode and off in development; `on` and `off` force it. [TLS](tls.md#ocsp-stapling). |
| `tls.certificateAlgorithms` | `STS_TLS_CERT_ALGS` | `rsa` | **restart** — the certificates are issued when the listeners are bound | Which server certificates the main port, LDAPS and the debugger present, one per value: `rsa` (the default, at `tls.selfSignedKeyBits`), `rsa-2048`, `rsa-3072`, `rsa-4096`, `ec-p256`, `ec-p384`, `ec-p521`, `ed25519`, `ed448`, `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`, each issued by the TLS Issuing CA. MORE THAN ONE IS THE INTERESTING SETTING — OpenSSL serves whichever certificate matches the signature algorithms the CLIENT offered, so `ec-p384,ml-dsa-87` answers an ordinary client with P-384 and a post-quantum one with ML-DSA-87 over the same port. At most one RSA size and one ECDSA curve (OpenSSL keeps one certificate per key type; STS-TLS-0103). It is not ML-DSA by default because an ML-DSA certificate is refused by everything older than OpenSSL 3.5. See [Post-quantum server certificates](tls.md#post-quantum-server-certificates). |
| `tls.certificateFile` | `STS_TLS_CERT_FILE` | *(empty)* | **restart** — the certificate is read when the listeners are bound | Serve a certificate somebody else issued instead of the self-signed one this service makes at every start. Set it with tls.keyFile; either one alone is refused, because a certificate and a key that do not go together fail at the handshake with a message about neither. |
| `tls.keyFile` | `STS_TLS_KEY_FILE` | *(empty)* | **restart** — the key is read when the listeners are bound | The PKCS#8 or PKCS#1 private key for tls.certificateFile, unencrypted — this service is never given a passphrase to prompt for. Set both or neither. |
| `tls.minVersion` | `STS_TLS_MIN_VERSION` | `TLSv1.2` | **restart** — the TLS contexts are built when the listeners are created | The lowest protocol version LDAPS, the main HTTPS port and the debugger's listener negotiate: `TLSv1`, `TLSv1.1`, `TLSv1.2` (node's own default, and what this service always did) or `TLSv1.3`. |
| `tls.mainPortSharedTickets` | `STS_TLS_MAIN_PORT_SHARED_TICKETS` | `true` | **restart** — the main listener is tracked when it binds | In an active-active cluster the main port seals its TLS session tickets under the key every node shares (`tls.sessionTicketRotationS`), so a session one node made resumes on whichever node the balancer picks — and a browser holding a matching client certificate is not asked about it again. The verified client-certificate chain a resumed session needs is replicated with it. `false` keeps a key per node. |
| `tls.sessionTimeoutS` | `STS_TLS_SESSION_TIMEOUT_S` | `300` | yes — the next handshake | How long, in seconds, a TLS session may be resumed, by ticket or by session ID. A resumed session skips the full handshake and its client-certificate request. Every TLS listener inherits it unless it sets its own `listener<Id>.sessionTimeoutS` (`-1` inherits). It was `tls.mainSessionTimeoutS`, the main port's alone, until #429. |
| `tls.sessionCacheSize` | `STS_TLS_SESSION_CACHE_SIZE` | `2048` | yes | How many TLS 1.2 session IDs a listener keeps for resumption, the oldest dropped first; `0` keeps none, and a session resumes by ticket only (TLS 1.3 always resumes by ticket). Per listener as `listener<Id>.sessionCacheSize`; not on the SPIFFE listeners, whose gRPC server offers no session-ID cache. |
| `tls.resumedChainWaitMs` | `STS_TLS_RESUMED_CHAIN_WAIT_MS` | `2000` | yes | How long a request on a TLS session resumed from another node waits for that session's client-certificate chain to replicate before its revocation check; after that it goes on with the leaf alone (`STS-TLS-0038`). Under paranoid PKI mode it is also how long such a session waits for its full handshake's verdict (#1360). It also bounds the reads of the store a resumed session makes for its ticket's record (#3105), the chain checks' and path rules' verdict; a record still missing then leaves the session unverified. `0` never waits: only a record already on the node verifies. |
| `tls.acceptSha224ClientCertificates` | `STS_TLS_ACCEPT_SHA224_CLIENT_CERTIFICATES` | `false` | yes | In product mode, accepts a TLS client certificate chain in which the leaf, or a certificate above it other than the anchor, is signed over SHA-224 or SHA3-224, at every place that refuses one: the listeners (`STS-TLS-0104`), the SPIRE Server and Broker APIs (`STS-SPIFFE-0160`) and a certificate forwarded by a trusted proxy. Each certificate accepted this way is logged once as weak (`STS-TLS-0105`). It exists only for a partner whose CA cannot yet re-issue with SHA-256 or better; leave it off, and turn it off again once the partner has re-issued. Development mode accepts these chains either way. See [TLS](tls.md#client-certificates-signed-over-sha-224). |
| `tls.ciphers` | `STS_TLS_CIPHERS` | BCP 195: `ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384` | **restart** — the TLS contexts are built when the listeners are created | The TLS 1.2 cipher list for the same listeners, applied in the SERVER's order (the TLS 1.3 suites are `tls.tls13CipherSuites` since #423; a `TLS_` name here is refused). The default is BCP 195 (RFC 9325 section 4.2): only the four ECDHE AES-GCM suites, which is what the FAPI 2.0 Security Profile requires (section 5.2.2). **Empty means node's default list, which allows suites BCP 195 recommends against**; widen it only to test an old client. A list matching no cipher stops the service at startup, naming this setting. |
| `tls.disableTls12` | `STS_TLS_DISABLE_TLS12` | `true` | yes | Every TLS listener negotiates TLS 1.3 only (the default since #429); off lets TLS 1.2 back on, which has no post-quantum key exchange. Each listener has its own `listener<Id>.disableTls12` (inherit/on/off). |
| `tls.tls13CipherSuites` | `STS_TLS_TLS13_CIPHER_SUITES` | `TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256` | yes | The TLS 1.3 suites every listener accepts, in order; RFC 8446's five may be chosen, and at least one is required. |
| `tls.pqcOnly` | `STS_TLS_PQC_ONLY` | `false` | yes | TLS 1.3, the 256-bit suites and the ML-KEM groups only, on every TLS listener. |
| `tls.mainPortDisableOptionalClientCertificate` | `STS_TLS_MAIN_DISABLE_OPTIONAL_CLIENT_CERT` | `false` | yes | The main port sends no CertificateRequest. |
| `tls.mainPortRequireClientCertificate` | `STS_TLS_MAIN_REQUIRE_CLIENT_CERT` | `false` | yes | The main port requires a client certificate chaining to the client truststore; wins over the row above. |
| `listenerMain.minVersion` | `STS_LISTENER_MAIN_MIN_VERSION` | `inherit` | **restart** — the TLS contexts are built when the listeners are created | For the Main port listener alone: tls.minVersion. inherit, the default, follows tls.minVersion; anything else decides for this listener only. |
| `listenerMain.disableTls12` | `STS_LISTENER_MAIN_DISABLE_TLS12` | `inherit` | yes (per process) | For the Main port listener alone: tls.disableTls12. inherit, the default, follows tls.disableTls12; anything else decides for this listener only. |
| `listenerMain.ciphers` | `STS_LISTENER_MAIN_CIPHERS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the Main port listener alone: tls.ciphers. Empty, the default, follows tls.ciphers; anything else decides for this listener only. |
| `listenerMain.tls13CipherSuites` | `STS_LISTENER_MAIN_TLS13_CIPHER_SUITES` | *(empty)* | yes (per process) | For the Main port listener alone: tls.tls13CipherSuites. Empty, the default, follows tls.tls13CipherSuites; anything else decides for this listener only. |
| `listenerMain.pqcOnly` | `STS_LISTENER_MAIN_PQC_ONLY` | `inherit` | yes (per process) | For the Main port listener alone: tls.pqcOnly. inherit, the default, follows tls.pqcOnly. |
| `listenerMain.groups` | `STS_LISTENER_MAIN_GROUPS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the Main port listener alone: tls.groups. Empty, the default, follows tls.groups; anything else decides for this listener only. |
| `listenerMain.signatureAlgorithms` | `STS_LISTENER_MAIN_SIGNATURE_ALGORITHMS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the Main port listener alone: tls.signatureAlgorithms. Empty, the default, follows tls.signatureAlgorithms; anything else decides for this listener only. |
| `listenerMain.trustAnchorsFile` | `STS_LISTENER_MAIN_TRUST_ANCHORS_FILE` | *(empty)* | **restart** — the anchors are read when the listeners are created | For the Main port listener alone: tls.trustAnchorsFile. Empty, the default, follows tls.trustAnchorsFile; anything else decides for this listener only. |
| `listenerMain.trustIssuedClientCertificates` | `STS_LISTENER_MAIN_TRUST_ISSUED_CLIENT_CERTIFICATES` | `inherit` | **restart** — the service Root is put into the listeners' client truststore when their TLS context is built | For the Main port listener alone: tls.trustIssuedClientCertificates. inherit, the default, follows tls.trustIssuedClientCertificates; anything else decides for this listener only. |
| `listenerMain.sessionTimeoutS` | `STS_LISTENER_MAIN_SESSION_TIMEOUT_S` | `-1` | yes (per process) | For the Main port listener alone: tls.sessionTimeoutS. -1, the default, follows tls.sessionTimeoutS; anything else decides for this listener only. |
| `listenerMain.sessionCacheSize` | `STS_LISTENER_MAIN_SESSION_CACHE_SIZE` | `-1` | yes (per process) | For the Main port listener alone: tls.sessionCacheSize. -1, the default, follows tls.sessionCacheSize; anything else decides for this listener only. |
| `listenerMain.keepAliveTimeoutS` | `STS_LISTENER_MAIN_KEEP_ALIVE_TIMEOUT_S` | `-1` | yes (per process) | For the Main port listener alone: http.keepAliveTimeoutS. -1, the default, follows http.keepAliveTimeoutS; anything else decides for this listener only. |
| `listenerMain.headersTimeoutS` | `STS_LISTENER_MAIN_HEADERS_TIMEOUT_S` | `-1` | yes (per process) | For the Main port listener alone: http.headersTimeoutS. -1, the default, follows http.headersTimeoutS; anything else decides for this listener only. |
| `listenerMain.maxRequestsPerSocket` | `STS_LISTENER_MAIN_MAX_REQUESTS_PER_SOCKET` | `-1` | yes (per process) | For the Main port listener alone: http.maxRequestsPerSocket. -1, the default, follows http.maxRequestsPerSocket; anything else decides for this listener only. |
| `listenerMain.maxConnections` | `STS_LISTENER_MAIN_MAX_CONNECTIONS` | `-1` | yes (per process) | For the Main port listener alone: http.maxConnections. -1, the default, follows http.maxConnections; anything else decides for this listener only. |
| `listenerMain.maxHeaderBytes` | `STS_LISTENER_MAIN_MAX_HEADER_BYTES` | `-1` | yes (per process) | For the Main port listener alone: http.maxHeaderBytes. -1, the default, follows http.maxHeaderBytes; anything else decides for this listener only. |
| `listenerMain.http2` | `STS_LISTENER_MAIN_HTTP2` | `inherit` | yes (per process) | For the Main port listener alone: http.http2. inherit, the default, follows http.http2; anything else decides for this listener only. Whether an HTTPS listener offers HTTP/2 when a client asks for it in the TLS handshake (ALPN). |
| `listenerMain.http2MaxConcurrentStreams` | `STS_LISTENER_MAIN_HTTP2_MAX_CONCURRENT_STREAMS` | `-1` | yes (per process) | For the Main port listener alone: http.http2MaxConcurrentStreams. -1, the default, follows http.http2MaxConcurrentStreams; anything else decides for this listener only. |
| `ldap.ldapsDisableOptionalClientCertificate` | `STS_LDAPS_DISABLE_OPTIONAL_CLIENT_CERT` | `true` | yes | LDAPS sends no CertificateRequest (what it always did). |
| `ldap.ldapsRequireClientCertificate` | `STS_LDAPS_REQUIRE_CLIENT_CERT` | `false` | yes | LDAPS requires a client certificate chaining to the client truststore. |
| `listenerLdaps.minVersion` | `STS_LISTENER_LDAPS_MIN_VERSION` | `inherit` | **restart** — the TLS contexts are built when the listeners are created | For the LDAPS listener alone: tls.minVersion. inherit, the default, follows tls.minVersion; anything else decides for this listener only. The lowest protocol version LDAPS and the main HTTPS port will negotiate. |
| `listenerLdaps.disableTls12` | `STS_LISTENER_LDAPS_DISABLE_TLS12` | `inherit` | yes (per process) | For the LDAPS listener alone: tls.disableTls12. inherit, the default, follows tls.disableTls12; anything else decides for this listener only. |
| `listenerLdaps.ciphers` | `STS_LISTENER_LDAPS_CIPHERS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the LDAPS listener alone: tls.ciphers. Empty, the default, follows tls.ciphers; anything else decides for this listener only. |
| `listenerLdaps.tls13CipherSuites` | `STS_LISTENER_LDAPS_TLS13_CIPHER_SUITES` | *(empty)* | yes (per process) | For the LDAPS listener alone: tls.tls13CipherSuites. Empty, the default, follows tls.tls13CipherSuites; anything else decides for this listener only. |
| `listenerLdaps.pqcOnly` | `STS_LISTENER_LDAPS_PQC_ONLY` | `inherit` | yes (per process) | For the LDAPS listener alone: tls.pqcOnly. inherit, the default, follows tls.pqcOnly. |
| `listenerLdaps.groups` | `STS_LISTENER_LDAPS_GROUPS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the LDAPS listener alone: tls.groups. Empty, the default, follows tls.groups; anything else decides for this listener only. |
| `listenerLdaps.signatureAlgorithms` | `STS_LISTENER_LDAPS_SIGNATURE_ALGORITHMS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the LDAPS listener alone: tls.signatureAlgorithms. Empty, the default, follows tls.signatureAlgorithms; anything else decides for this listener only. |
| `listenerLdaps.trustAnchorsFile` | `STS_LISTENER_LDAPS_TRUST_ANCHORS_FILE` | *(empty)* | **restart** — the anchors are read when the listeners are created | For the LDAPS listener alone: tls.trustAnchorsFile. Empty, the default, follows tls.trustAnchorsFile; anything else decides for this listener only. |
| `listenerLdaps.trustIssuedClientCertificates` | `STS_LISTENER_LDAPS_TRUST_ISSUED_CLIENT_CERTIFICATES` | `inherit` | **restart** — the service Root is put into the listeners' client truststore when their TLS context is built | For the LDAPS listener alone: tls.trustIssuedClientCertificates. inherit, the default, follows tls.trustIssuedClientCertificates; anything else decides for this listener only. |
| `listenerLdaps.sessionTimeoutS` | `STS_LISTENER_LDAPS_SESSION_TIMEOUT_S` | `-1` | yes (per process) | For the LDAPS listener alone: tls.sessionTimeoutS. -1, the default, follows tls.sessionTimeoutS; anything else decides for this listener only. |
| `listenerLdaps.sessionCacheSize` | `STS_LISTENER_LDAPS_SESSION_CACHE_SIZE` | `-1` | yes (per process) | For the LDAPS listener alone: tls.sessionCacheSize. -1, the default, follows tls.sessionCacheSize; anything else decides for this listener only. |
| `debugger.disableOptionalClientCertificate` | `STS_DEBUGGER_DISABLE_OPTIONAL_CLIENT_CERT` | `false` | yes | The debugger's listener sends no CertificateRequest. |
| `debugger.requireClientCertificate` | `STS_DEBUGGER_REQUIRE_CLIENT_CERT` | `false` | yes | The debugger's listener requires a client certificate. |
| `listenerDebugger.minVersion` | `STS_LISTENER_DEBUGGER_MIN_VERSION` | `inherit` | **restart** — the TLS contexts are built when the listeners are created | For the Protocol debugger listener alone: tls.minVersion. inherit, the default, follows tls.minVersion; anything else decides for this listener only. |
| `listenerDebugger.disableTls12` | `STS_LISTENER_DEBUGGER_DISABLE_TLS12` | `inherit` | yes (per process) | For the Protocol debugger listener alone: tls.disableTls12. inherit, the default, follows tls.disableTls12; anything else decides for this listener only. |
| `listenerDebugger.ciphers` | `STS_LISTENER_DEBUGGER_CIPHERS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the Protocol debugger listener alone: tls.ciphers. Empty, the default, follows tls.ciphers; anything else decides for this listener only. |
| `listenerDebugger.tls13CipherSuites` | `STS_LISTENER_DEBUGGER_TLS13_CIPHER_SUITES` | *(empty)* | yes (per process) | For the Protocol debugger listener alone: tls.tls13CipherSuites. Empty, the default, follows tls.tls13CipherSuites; anything else decides for this listener only. |
| `listenerDebugger.pqcOnly` | `STS_LISTENER_DEBUGGER_PQC_ONLY` | `inherit` | yes (per process) | For the Protocol debugger listener alone: tls.pqcOnly. inherit, the default, follows tls.pqcOnly; anything else decides for this listener only. |
| `listenerDebugger.groups` | `STS_LISTENER_DEBUGGER_GROUPS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the Protocol debugger listener alone: tls.groups. Empty, the default, follows tls.groups; anything else decides for this listener only. |
| `listenerDebugger.signatureAlgorithms` | `STS_LISTENER_DEBUGGER_SIGNATURE_ALGORITHMS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the Protocol debugger listener alone: tls.signatureAlgorithms. Empty, the default, follows tls.signatureAlgorithms; anything else decides for this listener only. |
| `listenerDebugger.trustAnchorsFile` | `STS_LISTENER_DEBUGGER_TRUST_ANCHORS_FILE` | *(empty)* | **restart** — the anchors are read when the listeners are created | For the Protocol debugger listener alone: tls.trustAnchorsFile. Empty, the default, follows tls.trustAnchorsFile; anything else decides for this listener only. |
| `listenerDebugger.trustIssuedClientCertificates` | `STS_LISTENER_DEBUGGER_TRUST_ISSUED_CLIENT_CERTIFICATES` | `inherit` | **restart** — the service Root is put into the listeners' client truststore when their TLS context is built | For the Protocol debugger listener alone: tls.trustIssuedClientCertificates. inherit, the default, follows tls.trustIssuedClientCertificates; anything else decides for this listener only. |
| `listenerDebugger.sessionTimeoutS` | `STS_LISTENER_DEBUGGER_SESSION_TIMEOUT_S` | `-1` | yes (per process) | For the Protocol debugger listener alone: tls.sessionTimeoutS. -1, the default, follows tls.sessionTimeoutS; anything else decides for this listener only. |
| `listenerDebugger.sessionCacheSize` | `STS_LISTENER_DEBUGGER_SESSION_CACHE_SIZE` | `-1` | yes (per process) | For the Protocol debugger listener alone: tls.sessionCacheSize. -1, the default, follows tls.sessionCacheSize; anything else decides for this listener only. |
| `listenerDebugger.keepAliveTimeoutS` | `STS_LISTENER_DEBUGGER_KEEP_ALIVE_TIMEOUT_S` | `-1` | yes (per process) | For the Protocol debugger listener alone: http.keepAliveTimeoutS. -1, the default, follows http.keepAliveTimeoutS; anything else decides for this listener only. |
| `listenerDebugger.headersTimeoutS` | `STS_LISTENER_DEBUGGER_HEADERS_TIMEOUT_S` | `-1` | yes (per process) | For the Protocol debugger listener alone: http.headersTimeoutS. -1, the default, follows http.headersTimeoutS; anything else decides for this listener only. |
| `listenerDebugger.maxRequestsPerSocket` | `STS_LISTENER_DEBUGGER_MAX_REQUESTS_PER_SOCKET` | `-1` | yes (per process) | For the Protocol debugger listener alone: http.maxRequestsPerSocket. -1, the default, follows http.maxRequestsPerSocket; anything else decides for this listener only. |
| `listenerDebugger.maxConnections` | `STS_LISTENER_DEBUGGER_MAX_CONNECTIONS` | `-1` | yes (per process) | For the Protocol debugger listener alone: http.maxConnections. -1, the default, follows http.maxConnections; anything else decides for this listener only. |
| `listenerDebugger.maxHeaderBytes` | `STS_LISTENER_DEBUGGER_MAX_HEADER_BYTES` | `-1` | yes (per process) | For the Protocol debugger listener alone: http.maxHeaderBytes. -1, the default, follows http.maxHeaderBytes; anything else decides for this listener only. |
| `listenerDebugger.http2` | `STS_LISTENER_DEBUGGER_HTTP2` | `inherit` | yes (per process) | For the Protocol debugger listener alone: http.http2. inherit, the default, follows http.http2; anything else decides for this listener only. |
| `listenerDebugger.http2MaxConcurrentStreams` | `STS_LISTENER_DEBUGGER_HTTP2_MAX_CONCURRENT_STREAMS` | `-1` | yes (per process) | For the Protocol debugger listener alone: http.http2MaxConcurrentStreams. -1, the default, follows http.http2MaxConcurrentStreams; anything else decides for this listener only. |
| `listenerSpiffeServer.minVersion` | `STS_LISTENER_SPIFFE_SERVER_MIN_VERSION` | `inherit` | **restart** — the TLS contexts are built when the listeners are created | For the SPIRE Server API listener alone: tls.minVersion. inherit, the default, follows tls.minVersion; anything else decides for this listener only. |
| `listenerSpiffeServer.disableTls12` | `STS_LISTENER_SPIFFE_SERVER_DISABLE_TLS12` | `inherit` | yes (per process) | For the SPIRE Server API listener alone: tls.disableTls12. inherit, the default, follows tls.disableTls12; anything else decides for this listener only. |
| `listenerSpiffeServer.ciphers` | `STS_LISTENER_SPIFFE_SERVER_CIPHERS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the SPIRE Server API listener alone: tls.ciphers. Empty, the default, follows tls.ciphers; anything else decides for this listener only. |
| `listenerSpiffeServer.tls13CipherSuites` | `STS_LISTENER_SPIFFE_SERVER_TLS13_CIPHER_SUITES` | *(empty)* | yes (per process) | For the SPIRE Server API listener alone: tls.tls13CipherSuites. Empty, the default, follows tls.tls13CipherSuites; anything else decides for this listener only. |
| `listenerSpiffeServer.pqcOnly` | `STS_LISTENER_SPIFFE_SERVER_PQC_ONLY` | `inherit` | yes (per process) | For the SPIRE Server API listener alone: tls.pqcOnly. inherit, the default, follows tls.pqcOnly; anything else decides for this listener only. |
| `listenerSpiffeServer.groups` | `STS_LISTENER_SPIFFE_SERVER_GROUPS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the SPIRE Server API listener alone: tls.groups. Empty, the default, follows tls.groups; anything else decides for this listener only. |
| `listenerSpiffeServer.signatureAlgorithms` | `STS_LISTENER_SPIFFE_SERVER_SIGNATURE_ALGORITHMS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the SPIRE Server API listener alone: tls.signatureAlgorithms. Empty, the default, follows tls.signatureAlgorithms; anything else decides for this listener only. |
| `listenerSpiffeServer.sessionTimeoutS` | `STS_LISTENER_SPIFFE_SERVER_SESSION_TIMEOUT_S` | `-1` | yes (per process) | For the SPIRE Server API listener alone: tls.sessionTimeoutS. -1, the default, follows tls.sessionTimeoutS; anything else decides for this listener only. |
| `listenerSpiffeBroker.minVersion` | `STS_LISTENER_SPIFFE_BROKER_MIN_VERSION` | `inherit` | **restart** — the TLS contexts are built when the listeners are created | For the SPIFFE Broker API listener alone: tls.minVersion. inherit, the default, follows tls.minVersion; anything else decides for this listener only. |
| `listenerSpiffeBroker.disableTls12` | `STS_LISTENER_SPIFFE_BROKER_DISABLE_TLS12` | `inherit` | yes (per process) | For the SPIFFE Broker API listener alone: tls.disableTls12. inherit, the default, follows tls.disableTls12; anything else decides for this listener only. |
| `listenerSpiffeBroker.ciphers` | `STS_LISTENER_SPIFFE_BROKER_CIPHERS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the SPIFFE Broker API listener alone: tls.ciphers. Empty, the default, follows tls.ciphers; anything else decides for this listener only. |
| `listenerSpiffeBroker.tls13CipherSuites` | `STS_LISTENER_SPIFFE_BROKER_TLS13_CIPHER_SUITES` | *(empty)* | yes (per process) | For the SPIFFE Broker API listener alone: tls.tls13CipherSuites. Empty, the default, follows tls.tls13CipherSuites; anything else decides for this listener only. |
| `listenerSpiffeBroker.pqcOnly` | `STS_LISTENER_SPIFFE_BROKER_PQC_ONLY` | `inherit` | yes (per process) | For the SPIFFE Broker API listener alone: tls.pqcOnly. inherit, the default, follows tls.pqcOnly; anything else decides for this listener only. |
| `listenerSpiffeBroker.groups` | `STS_LISTENER_SPIFFE_BROKER_GROUPS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the SPIFFE Broker API listener alone: tls.groups. Empty, the default, follows tls.groups; anything else decides for this listener only. |
| `listenerSpiffeBroker.signatureAlgorithms` | `STS_LISTENER_SPIFFE_BROKER_SIGNATURE_ALGORITHMS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the SPIFFE Broker API listener alone: tls.signatureAlgorithms. Empty, the default, follows tls.signatureAlgorithms; anything else decides for this listener only. |
| `listenerSpiffeBroker.sessionTimeoutS` | `STS_LISTENER_SPIFFE_BROKER_SESSION_TIMEOUT_S` | `-1` | yes (per process) | For the SPIFFE Broker API listener alone: tls.sessionTimeoutS. -1, the default, follows tls.sessionTimeoutS; anything else decides for this listener only. |
| `listenerCell.tls13CipherSuites` | `STS_LISTENER_CELL_TLS13_CIPHER_SUITES` | *(empty)* | yes (per process) | For the Channel between cells listener alone: tls.tls13CipherSuites. Empty, the default, follows tls.tls13CipherSuites; anything else decides for this listener only. |
| `listenerCell.pqcOnly` | `STS_LISTENER_CELL_PQC_ONLY` | `inherit` | yes (per process) | For the Channel between cells listener alone: tls.pqcOnly. inherit, the default, follows tls.pqcOnly; anything else decides for this listener only. |
| `listenerCell.groups` | `STS_LISTENER_CELL_GROUPS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the Channel between cells listener alone: tls.groups. Empty, the default, follows tls.groups; anything else decides for this listener only. |
| `listenerCell.signatureAlgorithms` | `STS_LISTENER_CELL_SIGNATURE_ALGORITHMS` | *(empty)* | **restart** — the TLS contexts are built when the listeners are created | For the Channel between cells listener alone: tls.signatureAlgorithms. Empty, the default, follows tls.signatureAlgorithms; anything else decides for this listener only. |
| `listenerCell.sessionTimeoutS` | `STS_LISTENER_CELL_SESSION_TIMEOUT_S` | `-1` | yes (per process) | For the Channel between cells listener alone: tls.sessionTimeoutS. -1, the default, follows tls.sessionTimeoutS; anything else decides for this listener only. |
| `listenerCell.sessionCacheSize` | `STS_LISTENER_CELL_SESSION_CACHE_SIZE` | `-1` | yes (per process) | For the Channel between cells listener alone: tls.sessionCacheSize. -1, the default, follows tls.sessionCacheSize; anything else decides for this listener only. |
| `listenerRevocation.keepAliveTimeoutS` | `STS_LISTENER_REVOCATION_KEEP_ALIVE_TIMEOUT_S` | `-1` | yes (per process) | For the Revocation (plain HTTP) listener alone: http.keepAliveTimeoutS. -1, the default, follows http.keepAliveTimeoutS; anything else decides for this listener only. |
| `listenerRevocation.headersTimeoutS` | `STS_LISTENER_REVOCATION_HEADERS_TIMEOUT_S` | `-1` | yes (per process) | For the Revocation (plain HTTP) listener alone: http.headersTimeoutS. -1, the default, follows http.headersTimeoutS; anything else decides for this listener only. |
| `listenerRevocation.maxRequestsPerSocket` | `STS_LISTENER_REVOCATION_MAX_REQUESTS_PER_SOCKET` | `-1` | yes (per process) | For the Revocation (plain HTTP) listener alone: http.maxRequestsPerSocket. -1, the default, follows http.maxRequestsPerSocket; anything else decides for this listener only. |
| `listenerRevocation.maxConnections` | `STS_LISTENER_REVOCATION_MAX_CONNECTIONS` | `-1` | yes (per process) | For the Revocation (plain HTTP) listener alone: http.maxConnections. -1, the default, follows http.maxConnections; anything else decides for this listener only. |
| `listenerRevocation.maxHeaderBytes` | `STS_LISTENER_REVOCATION_MAX_HEADER_BYTES` | `-1` | yes (per process) | For the Revocation (plain HTTP) listener alone: http.maxHeaderBytes. -1, the default, follows http.maxHeaderBytes; anything else decides for this listener only. |
| `tls.groups` | `STS_TLS_GROUPS` | `SecP384r1MLKEM1024 / X448:P-384:P-521` | **restart** — the TLS contexts are built when the listeners are created | The key-exchange groups of the same listeners, as an OpenSSL groups list (node's `ecdhCurve`). Post-quantum hybrids first; `/` separates tuples, and a client that supports a group in an earlier tuple than the key share it sent is asked (HelloRetryRequest) for one there. No finite-field group. **Empty means node's `auto`**, which offers only X25519MLKEM768 of the hybrids and adds ffdhe2048 and ffdhe3072. A list that builds no context stops the service at startup. |
| `tls.signatureAlgorithms` | `STS_TLS_SIGALGS` | ML-DSA, then ECDSA on P-384 and P-521, Ed448, RSA-PSS and RSA PKCS #1 v1.5 with SHA-256/384/512. P-256, Ed25519 and the hybrids that use them stay selectable. DSA, SHA-224 and brainpool stay out | **restart** — the TLS contexts are built when the listeners are created | The signature schemes the same listeners sign with and accept from a client certificate, and what a CertificateRequest advertises (node's `sigalgs`). **Empty means OpenSSL's default, which advertises DSA and SHA-224 in TLS 1.2** and so a `dss_sign` certificate type, and brainpool in TLS 1.3 (a client certificate whose EC key is on a curve other than the NIST ones is then closed after the handshake, `STS-TLS-0035`). A list that builds no context stops the service at startup. |
| `tls.sessionTicketRotationS` | `STS_TLS_SESSION_TICKET_ROTATION_S` | `3600` | yes (per process) | In an active-active cluster, every node's LDAPS listener and main port (unless tls.mainPortSharedTickets is off) seal session tickets under one shared key, so a ticket one node issued resumes on another (the debugger's listener keeps a key per node). |
| `tls.trustAnchorsFile` | `STS_TLS_TRUST_ANCHORS_FILE` | *(empty)* | **restart** — the anchors are read when the listeners are created | A PEM file of CA certificates that client certificates are verified against, read at startup. The way to fill the truststore before anything listens; at runtime `/admin/tls/trust` and `POST /admin-api/tls/trust/add` do it behind a credential, in either mode. A file that cannot be read stops the service. |
| `tls.selfSignedKeyBits` | `STS_TLS_SELF_SIGNED_KEY_BITS` | `2048` (`3072` in product) | **restart** — the certificate is generated when the process starts | The RSA key size of the self-signed listener certificate made when no other certificate is available. 2048–8192, in steps of 1024. |
| `tls.selfSignedValidityYears` | `STS_TLS_SELF_SIGNED_YEARS` | `2` | **restart** — the certificate is generated when the process starts | How long that certificate is valid. |
| `tls.selfSignedOrganization` | `STS_TLS_SELF_SIGNED_ORGANIZATION` | `iya-sts` | **restart** — the certificate is generated when the process starts | The `O=` of its subject; the `CN` is the first of `tls.hostnames`. |

### Outbound TLS

What this service offers when it dials a TLS server — a partner, the
database, the secret store, a mail relay, a SCIM or SSF receiver, an audit
destination — as named profiles in the listeners' own terms, and which
target uses which. [Outbound TLS profiles](configure-tls.md#outbound-tls-profiles)
is the guide; Server configuration → **Listeners** → *Outbound TLS* draws
these rows. All three are the process's, not a realm's.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `outboundTls.defaultProfile` | `STS_OUTBOUND_TLS_DEFAULT_PROFILE` | `auto` | yes | The profile a connection gets when no rule names its target. `auto` is `forward-secret` in product mode (TLS 1.2 and 1.3, the TLS 1.3 suites and the four ECDHE AES-GCM TLS 1.2 suites, hybrid ML-KEM groups first, no renegotiation) and `node-default` in development (Node.js's own list, which includes RSA key exchange and CBC suites). Any configured profile may be named. |
| `outboundTls.profiles` | `STS_OUTBOUND_TLS_PROFILES` | *(empty)* | yes | A JSON array of named client profiles: `id`, and any of `base` (`forward-secret` or `node-default`), `label`, `minVersion`, `maxVersion`, `disableTls12`, `ciphers`, `tls13CipherSuites`, `pqcOnly`, `groups`, `signatureAlgorithms`, `sessionResumption`, `renegotiation`, `servername`, `alpn`, `truststore`, `certificateFile` with `privateKeyFile`. A listener-only setting such as `honorCipherOrder` is refused (`STS-TLS-0083`). |
| `outboundTls.rules` | `STS_OUTBOUND_TLS_RULES` | *(empty)* | yes | A JSON array of `{ "target", "profile" }`. A target is an https URL prefix, a host or IP address, a domain suffix (`.example.com`) or a CIDR; the most specific wins: URL prefix, host, domain suffix, CIDR, then the default. |

### Certificate sign-in

Certificate sign-in profiles, the revocation a certificate sign-in needs, the
handoff to a listener of its own and a TLS-terminating proxy in front of one.
[Smart-card and certificate sign-in](configure-tls.md#smart-card-and-certificate-sign-in)
is the guide; Protocols → **PIV** (`/admin/piv`) and Server configuration →
**Listeners** draw these rows, `certSignIn.profiles` as a form, profile by
profile. Until #2080 they were in the *TLS* group; keys, variables and
defaults did not change.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `certSignIn.profiles` | `STS_CERT_SIGN_IN_PROFILES` | *(empty)* | yes | A JSON array of certificate sign-in profiles for client certificates from authorities this service does not run. A profile covers a certificate whose validated path holds one of its `issuers` (the SHA-256 of a CA's SubjectPublicKeyInfo), and holds it to the profile's `keyUsage` (all), `extendedKeyUsage` (one of) and `policies` (RFC 5280 policy processing, mappings honoured). Its `bindings` say which account it is: `certificate-sha256`, `issuer-serial`, `issuer-ski`, `spki-sha256`, `card-uuid`, and the name methods `upn`, `email`, `issuer-subject` and `subject` only with `"lowAffinity": true`; `certificate-sha256` and `issuer-serial` by default. Every method is asked, and two accounts or none sign nobody in. Empty covers no certificate ([Smart-card and certificate sign-in](configure-tls.md#smart-card-and-certificate-sign-in)). |
| `certSignIn.requireRevocation` | `STS_CERT_SIGN_IN_REQUIRE_REVOCATION` | `auto` | yes | Whether a client certificate signs a person in only with a verified revocation status, every certificate of its path looked up and none on a list. `auto` requires it in product mode and leaves development to `pki.revocationCheck`; `on` requires it in every mode, so an unknown or unconsulted status refuses the sign-in (`STS-TLS-0071`). Sign-ins only: `/tls/sign-in`, the sign-in screen and the certificate handoff. |
| `certSignIn.handoff` | `STS_CERT_SIGN_IN_HANDOFF` | `false` | yes | On, the sign-in screen offers **Sign in with a smart card or certificate**, which sends the browser to `/authn/certificate/continue` on the listener the `certificate-sign-in` hosted application is mapped to (a custom listener whose `clientAuth` asks for a certificate) and back to the screen as the certificate's holder. That listener must share the main port's host name, or both be under `authn.cookieDomain`. Off, the screen offers only a certificate presented on its own connection. |
| `tls.trustedProxyCertificates` | `STS_TLS_TRUSTED_PROXY_CERTIFICATES` | *(empty)* | yes | The SHA-256 fingerprints of the client certificates a TLS-terminating proxy presents when it connects here, in hex (colons and a `sha256:` prefix allowed). `spki:` before the same hex pins the SHA-256 of the certificate's SubjectPublicKeyInfo instead, which a renewal under the same key keeps; a malformed entry is refused (`STS-TLS-0077`). A request on such a connection, from an address in `tls.trustedProxyAddresses`, has its RFC 9440 `Client-Cert` and `Client-Cert-Chain` verified against the client truststore, and that certificate stands for the handshake's at every door. Both settings are required; from any other sender the two headers are removed (`STS-TLS-0072`). |
| `tls.trustedProxyAddresses` | `STS_TLS_TRUSTED_PROXY_ADDRESSES` | *(empty)* | yes | The addresses or CIDR ranges a proxy in `tls.trustedProxyCertificates` connects from (`10.0.0.0/8`, `fd00::/8`). A value that is not an address or a range is ignored and logged. |

### Portal pages

One show switch per page of the user portal's column, and one per top
section except Your account, drawn at Server configuration → **Portal
pages** (`/admin/portal-pages`). The page follows that column: a
section, then each page, with that page's settings under it. Every
section starts collapsed. On, the default, the portal may show the page
or the section. Off leaves it out of the column, and a direct visit
draws none of it, even when the person holds a credential that would
otherwise keep the page. Off on a section hides every page in it, and
wins over a page switch that is on. Your account cannot be hidden as a
section. On does not bring back a page a protocol switch has turned
off, and hiding a page or a section does not turn that protocol off.

Overview has two more switches, both on by default. **Update core LDAP
attributes** lets a person change the attributes their account is
required to hold, except `uid`, `dn` and `cn`, which the directory sets
in its own way. **Update extended LDAP attributes** lets them change
the other attributes that page shows about them. A password, a binary
value and mail stay on their own pages. A custom attribute the
definition already lets them edit stays editable either way. See
[Hiding a portal page](user-facing-pages.md#hiding-a-portal-page).

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `portalPages.section.owned` | `STS_PORTAL_PAGES_SECTION_OWNED` | `true` | yes | Whether the user portal shows the Resources I own section. Off hides every page in it. |
| `portalPages.section.sharing` | `STS_PORTAL_PAGES_SECTION_SHARING` | `true` | yes | Whether the user portal shows the Sharing section. Off hides every page in it. |
| `portalPages.section.signIn` | `STS_PORTAL_PAGES_SECTION_SIGN_IN` | `true` | yes | Whether the user portal shows the How I sign in section. Off hides every page in it. |
| `portalPages.overview` | `STS_PORTAL_PAGES_OVERVIEW` | `true` | yes | Whether the user portal shows Overview. |
| `portalPages.overview.updateCore` | `STS_PORTAL_PAGES_OVERVIEW_UPDATE_CORE` | `false` | yes | Off, the default: Overview shows the attributes the account is required to hold, read-only. On, a person may change them, except uid, dn and cn and any attribute an access policy, identity assurance or the attribute policy relies on. |
| `portalPages.overview.updateExtended` | `STS_PORTAL_PAGES_OVERVIEW_UPDATE_EXTENDED` | `false` | yes | Off, the default: Overview shows its other attributes read-only. On, a person may change the contact details and other text attributes that page shows, never employeeType, departmentNumber, ou, o, employeeNumber, title, manager, the birth details or an attribute a stored policy or a verified claim relies on. A custom attribute is editable only where its definition says so. |
| `portalPages.applications` | `STS_PORTAL_PAGES_APPLICATIONS` | `true` | yes | Whether the user portal shows Applications. |
| `portalPages.signals` | `STS_PORTAL_PAGES_SIGNALS` | `true` | yes | Whether the user portal shows Security activity. |
| `portalPages.signIns` | `STS_PORTAL_PAGES_SIGN_INS` | `true` | yes | Whether the user portal shows Recent sign-ins. |
| `portalPages.consents` | `STS_PORTAL_PAGES_CONSENTS` | `true` | yes | Whether the user portal shows Consents. |
| `portalPages.gnap` | `STS_PORTAL_PAGES_GNAP` | `true` | yes | Whether the user portal shows GNAP grants. |
| `portalPages.email` | `STS_PORTAL_PAGES_EMAIL` | `true` | yes | Whether the user portal shows Email. |
| `portalPages.pseudonyms` | `STS_PORTAL_PAGES_PSEUDONYMS` | `true` | yes | Whether the user portal shows Sign-in names. |
| `portalPages.claimLanguages` | `STS_PORTAL_PAGES_CLAIM_LANGUAGES` | `true` | yes | Whether the user portal shows Claim languages. |
| `portalPages.selfService` | `STS_PORTAL_PAGES_SELF_SERVICE` | `true` | yes | Whether the user portal shows Self-service. |
| `portalPages.ownedRoles` | `STS_PORTAL_PAGES_OWNED_ROLES` | `true` | yes | Whether the user portal shows Roles you own. |
| `portalPages.ownedGroups` | `STS_PORTAL_PAGES_OWNED_GROUPS` | `true` | yes | Whether the user portal shows Groups you own. |
| `portalPages.ownedServiceAccounts` | `STS_PORTAL_PAGES_OWNED_SERVICE_ACCOUNTS` | `true` | yes | Whether the user portal shows Service accounts you own. |
| `portalPages.ownedApplications` | `STS_PORTAL_PAGES_OWNED_APPLICATIONS` | `true` | yes | Whether the user portal shows Applications you own. |
| `portalPages.shared` | `STS_PORTAL_PAGES_SHARED` | `true` | yes | Whether the user portal shows What I share. |
| `portalPages.sharedWithMe` | `STS_PORTAL_PAGES_SHARED_WITH_ME` | `true` | yes | Whether the user portal shows Shared with me. |
| `portalPages.password` | `STS_PORTAL_PAGES_PASSWORD` | `true` | yes | Whether the user portal shows Password. |
| `portalPages.keys` | `STS_PORTAL_PAGES_KEYS` | `true` | yes | Whether the user portal shows Passkeys. |
| `portalPages.tokensAndKeys` | `STS_PORTAL_PAGES_TOKENS_AND_KEYS` | `true` | yes | Whether the user portal shows Tokens and keys. |
| `portalPages.mfa` | `STS_PORTAL_PAGES_MFA` | `true` | yes | Whether the user portal shows Authenticator app. |
| `portalPages.signingKey` | `STS_PORTAL_PAGES_SIGNING_KEY` | `true` | yes | Whether the user portal shows Signing keys. |
| `portalPages.certificates` | `STS_PORTAL_PAGES_CERTIFICATES` | `true` | yes | Whether the user portal shows Certificates. |
| `portalPages.appPasswords` | `STS_PORTAL_PAGES_APP_PASSWORDS` | `true` | yes | Whether the user portal shows App passwords. |
| `portalPages.kerberos` | `STS_PORTAL_PAGES_KERBEROS` | `true` | yes | Whether the user portal shows Kerberos. |
| `portalPages.delegate` | `STS_PORTAL_PAGES_DELEGATE` | `true` | yes | Whether the user portal shows Who may act for you. |
| `portalPages.selfIssued` | `STS_PORTAL_PAGES_SELF_ISSUED` | `true` | yes | Whether the user portal shows Self-issued IDs. |
| `portalPages.wallet` | `STS_PORTAL_PAGES_WALLET` | `true` | yes | Whether the user portal shows Add to your wallet. |
| `portalPages.devices` | `STS_PORTAL_PAGES_DEVICES` | `true` | yes | Whether the user portal shows Devices. |
| `portalPages.ciba` | `STS_PORTAL_PAGES_CIBA` | `true` | yes | Whether the user portal shows Sign-in requests. |
| `portalPages.accessRequests` | `STS_PORTAL_PAGES_ACCESS_REQUESTS` | `true` | yes | Whether the user portal shows Access requests. |
| `portalPages.accessRequest` | `STS_PORTAL_PAGES_ACCESS_REQUEST` | `true` | yes | Whether the user portal shows Your access requests. |
| `portalPages.agents` | `STS_PORTAL_PAGES_AGENTS` | `true` | yes | Whether the user portal shows Agents, with all its tabs. |
| `portalPages.agentApprovals` | `STS_PORTAL_PAGES_AGENT_APPROVALS` | `true` | yes | Whether the user portal shows the Approvals tab of Agents. |
| `portalPages.agentNotifications` | `STS_PORTAL_PAGES_AGENT_NOTIFICATIONS` | `true` | yes | Whether the user portal shows the Notifications tab of Agents. |
| `portalPages.agentHosts` | `STS_PORTAL_PAGES_AGENT_HOSTS` | `true` | yes | Whether the user portal shows the Hosts tab of Agents. |
| `portalPages.agentDelegations` | `STS_PORTAL_PAGES_AGENT_DELEGATIONS` | `true` | yes | Whether the user portal shows the Delegations tab of Agents. |
| `portalPages.agentSponsorships` | `STS_PORTAL_PAGES_AGENT_SPONSORSHIPS` | `true` | yes | Whether the user portal shows the Sponsorships tab of Agents. |
| `portalPages.agentSupervision` | `STS_PORTAL_PAGES_AGENT_SUPERVISION` | `true` | yes | Whether the user portal shows the Supervision tab of Agents, to an Agent Supervisor. |
| `portalPages.device` | `STS_PORTAL_PAGES_DEVICE` | `true` | yes | Whether the user portal shows Sign in a device. |
| `portalPages.claimSources` | `STS_PORTAL_PAGES_CLAIM_SOURCES` | `true` | yes | Whether the user portal shows Claim sources. |
| `portalPages.connectedAccounts` | `STS_PORTAL_PAGES_CONNECTED_ACCOUNTS` | `true` | yes | Whether the user portal shows Connected accounts. |

### Agents

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `agents.requireAttestation` | `STS_AGENTS_REQUIRE_ATTESTATION` | `false` | yes | On, resolving a SPIFFE credential is refused unless that credential holds an unexpired attestWorkload digest. Off, the default, resolving that credential is unchanged. A read that fails is not treated as off. |
| `agents.unassessedRisk` | `STS_AGENTS_UNASSESSED_RISK` | `LOW` | yes | What the agent authorization policy is told of an agent that has no risk assessment: LOW, MEDIUM or HIGH, which the policy treats as any other level, or refuse, which issues it nothing and accepts none of its tokens until it is assessed. One agent's own value replaces this one. Records that cannot be read refuse whatever this says. Only a Security Administrator may change it. |
| `agents.operationClasses` | `STS_AGENTS_OPERATION_CLASSES` | *(empty)* | yes | What an operation does, as `operation=class`: `read`, `reversible` or `consequential`. The [agent-authorization](agents.md#the-policy) policy says which classes an agent runs alone, `read` and `reversible` unless it is changed; any other class, and an operation not listed, needs a person's approval of that one action. An agent or a delegation may only make an operation stricter. An agent host may name [classes of its own](agent-governance.md#a-hosts-own-operation-classes) (*Operation classes* on the host's page, or `operationClasses` in `/admin-api/agent-hosts`): each replaces this class of that operation for the agents on the host, and an operation it does not name keeps the class here. Where the agents of a chain run on several hosts, or on none, the strictest class among their hosts and this setting counts. Only a Security Administrator may change it, or a host's. |
| `agents.personDelegationDepth` | `STS_AGENTS_PERSON_DELEGATION_DEPTH` | `2` | yes | How deep a delegation a person may grant in the user portal: how many agents may act one after another on it, the first one included. A downstream delegation actor registered as an application, not as an agent, does not count. An agent that asks another agent needs 2. The access-control policy refuses a deeper one, which an administrator can still grant. A change does not alter a delegation that was granted before it. |
| `agents.approvalLifetimeS` | `STS_AGENTS_APPROVAL_LIFETIME_S` | `3600` | yes | How long a transaction an agent asks a person to approve waits. After half of it, a request its first approver did not answer goes to the group behind them, when there is one. |
| `agents.approvalAuthenticationAgeS` | `STS_AGENTS_APPROVAL_AUTHENTICATION_AGE_S` | `300` | yes | A person whose sign-in is older than this signs in again before they approve an agent's transaction. |
| `agents.approvedTokenLifetimeS` | `STS_AGENTS_APPROVED_TOKEN_LIFETIME_S` | `300` | yes | The longest an access token issued on an approved transaction lives. No refresh token is issued beside it. |
| `agents.approvalCarriesToDownstreamActor` | `STS_AGENTS_APPROVAL_CARRIES_TO_DOWNSTREAM_ACTOR` | `true` | yes | On, the default, a person's approval of a transaction for an agent also counts for a downstream delegation actor registered as an agent directly below it (another agent, or a product registered as one), when the agent's application names that actor in oauthDownstreamDelegationActor, the call is for the same transaction and audience, and the person who approved is the one the delegation begins with. The approval is still spent once, by whichever of the two uses it, and a hold or a suspension anywhere in the chain still refuses. Off, the downstream delegation actor needs an approval of its own. |
| `agents.transactionTokenLifetimeS` | `STS_AGENTS_TRANSACTION_TOKEN_LIFETIME_S` | `300` | yes | The longest a Transaction Token lives. A replacement never outlives the token it replaces. |

### OID4VCI

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `oid4vci.enabled` | `OID4VCI_ENABLED` | `true` | yes | Whether the user portal offers Add to your wallet (`/portal/wallet`). On by default. Off hides that page and refuses the portal's own offer and remove requests. It does not turn off the OpenID4VCI endpoints, nor the W3C VC API (`vcApi.enabled`), wallet sign-in (`oid4vp.signIn`) or self-issued sign-in (`oid4vp.signInSelfIssued`). |
| `oid4vci.walletUrl` | `OID4VCI_WALLET_URL` | *(empty)* | yes | A WEB wallet's address, as a URL the BROWSER can use, for a deployment that runs one: a Credential Offer is then also offered as a link to it, beside the `oid4vci.walletInvocation` link a wallet app opens. Empty: no web wallet is offered. |
| `oid4vci.walletInvocation` | `OID4VCI_WALLET_INVOCATION` | `openid-credential-offer` | yes | The custom URL scheme a Credential Offer is handed to a wallet app under: `openid-credential-offer` (`openid-credential-offer://`, OpenID4VCI 1.0 section 4.1) or `haip-vci` (`haip-vci://`, OpenID4VC HAIP 1.0 section 4.2). |
| `oid4vci.authorizationServer` | `OID4VCI_AUTHORIZATION_SERVER` | *(empty)* | yes | Set this to advertise a SEPARATE authorization server in the credential issuer metadata's authorization_servers. Empty — the default — means this service is its own, which is the arrangement every test here uses. |
| `oid4vci.batchSize` | `OID4VCI_BATCH_SIZE` | `4` | yes | batch_credential_issuance.batch_size in the issuer metadata: how many proofs one credential request may carry, and therefore how many credentials come back from it. |
| `oid4vci.deferredReadyMs` | `OID4VCI_DEFERRED_READY_MS` | `4000` | yes | How long a deferred credential takes to become ready. Until then the deferred endpoint answers 202 with the same transaction_id and an interval. Long enough that a wallet has to poll and short enough that a test does not time out. |
| `oid4vci.deferredIntervalS` | `OID4VCI_DEFERRED_INTERVAL_S` | `2` | yes | The `interval` this issuer asks a wallet to wait between deferred polls. |
| `oid4vci.offerUsername` | `OID4VCI_OFFER_USERNAME` | `diploma.student` | yes | Whom a pre-authorized offer names when whoever makes it names nobody. No door does since the demonstration issuer left the service (#594): the portal's offer names the person signed in. |
| `oid4vci.requestEncryptionRequired` | `OID4VCI_REQUEST_ENCRYPTION_REQUIRED` | `false` | yes | When on, a credential request that is not a JWE is refused. The negative worth having: a wallet cannot prove it encrypts by encrypting when the issuer accepts plaintext too. |
| `oid4vci.sdJwtIssuerDid` | `OID4VCI_SD_JWT_ISSUER_DID` | `false` | **restart** — vc_did.js reads it once at require time, and the issuer metadata is built from what it read | Switch the PLAIN dc+sd-jwt credential configuration over to naming its issuer by did:web instead of by https URL — what a deployment that had gone to DIDs throughout would look like. |
| `oid4vci.ldpVcIssuerDid` | `OID4VCI_LDP_VC_ISSUER_DID` | `false` | **restart** — vc_did.js reads it once at require time, and the issuer metadata is built from what it read | The same for the PLAIN ldp_vc configuration. |
| `oid4vci.ldpVcMandatoryPointers` | `OID4VCI_LDP_VC_MANDATORY_POINTERS` | `/issuer,/type,/validFrom,/validUntil` | yes | The JSON pointers of the statements every derived proof of an IdentityCredentialLdpVc credential must reveal: bbs-2023 hashes them into the signature's header, so a holder cannot leave one out. A pointer that names nothing in the credential refuses the issuance (`STS-VC-0180`). |
| `oid4vci.ldpVcDidMandatoryPointers` | `OID4VCI_LDP_VC_DID_MANDATORY_POINTERS` | `/issuer,/type,/validFrom,/validUntil` | yes | The same for the IdentityCredentialLdpVcDid configuration. |
| `oid4vci.txCodeLength` | `OID4VCI_TX_CODE_LENGTH` | `5` | yes | How many digits the Transaction Code a pre-authorized offer shows on the issuer's screen has. Drawn from a CSPRNG whatever this is. |
| `oid4vci.txCodeMaxAttempts` | `OID4VCI_TX_CODE_MAX_ATTEMPTS` | `5` | yes | IN PRODUCT MODE, how many wrong Transaction Codes a pre-authorized code survives. The last one SPENDS it, so a five-digit code cannot be guessed at the token endpoint inside the offer's lifetime; the End-User asks the issuer for a new offer. Development counts nothing, so a wallet can be driven through its wrong-code path as often as a test likes. |
| `oid4vci.offerTtlS` | `OID4VCI_OFFER_TTL_S` | `600` | yes | How long a Credential Offer, its issuer_state, its pre-authorized code and a notification_id stay usable. |
| `oid4vci.walletIssuancePath` | `OID4VCI_WALLET_ISSUANCE_PATH` | *(empty)* | yes | The page under `oid4vci.walletUrl` a Credential Offer is handed to, for a web wallet whose offer page is not its root (`/vc-issuance-1.html` for the embedded debugger's). |
| `oid4vci.requestEncryptionKeyBits` | `OID4VCI_REQUEST_ENCRYPTION_KEY_BITS` | `2048` (`3072` in product) | yes | The RSA modulus of the key credential_request_encryption publishes. Each trust realm has its own key, made when the realm first needs one, so a change reaches keys made AFTER it and never a key that exists. |
| `oid4vci.requestEncryptionEncValues` | `OID4VCI_REQUEST_ENCRYPTION_ENC_VALUES` | `A128GCM,A256GCM` | yes | The content encryption algorithms credential_request_encryption advertises and accepts. Only A128GCM and A256GCM are implemented; anything else named here is ignored with a warning rather than advertised, because metadata that overstates is worse than metadata that says little. |
| `oid4vci.responseEncryptionEncValues` | `OID4VCI_RESPONSE_ENCRYPTION_ENC_VALUES` | `A128GCM,A256GCM` | yes | The content encryption algorithms credential_response_encryption advertises and accepts. Same rule as the request row: A128GCM and A256GCM are implemented and nothing else is advertised. The key transport is RSA-OAEP-256, which is the only one implemented and is not a setting. |
| `oid4vci.responseEncryptionRequired` | `OID4VCI_RESPONSE_ENCRYPTION_REQUIRED` | `false` | yes | When on, a credential request that does not ask for an encrypted response (credential_response_encryption) is refused, and the metadata says encryption_required: true. |
| `oid4vci.credentialLifetimeS` | `OID4VCI_CREDENTIAL_LIFETIME_S` | `2592000` | yes | How long every credential this issuer mints is valid — the `exp` of a dc+sd-jwt and a jwt_vc_json credential and the `validUntil` of an ldp_vc one. Thirty days by default. |
| `oid4vc.walletCompatibility` | `OID4VC_WALLET_COMPATIBILITY` | `false` | yes | Wallet compatibility mode: OpenID4VCI and OpenID4VP offer, sign with and accept no post-quantum or composite algorithm. ldp_vc and every other protocol are unchanged. |
| `oid4vc.bbs2023LegacyFormat` | `OID4VC_BBS2023_LEGACY_FORMAT` | `false` | yes | Makes this realm issue its ldp_vc credentials in the private format iya-sts 1.0 used, and accept a presentation in it, for a wallet that has not moved to the W3C bbs-2023 cryptosuite. Off, the default: the realm issues and accepts only W3C bbs-2023 and refuses the old format by name (`STS-VC-0181`). The old format is named `iya-bbs-2023-legacy`, never `bbs-2023`; every use is logged (`STS-VC-0182`, `STS-VC-0183`). |
| `oid4vci.credentialSigningAlgorithm` | `OID4VCI_CREDENTIAL_SIGNING_ALGORITHM` | `ES384` | yes | The JWS algorithm dc+sd-jwt and jwt_vc_json credentials are signed with — the post-quantum ones (ML-DSA, SLH-DSA and the composites) included, signed in the worker pool — and the one this realm's JOSE status lists, and the DID Configuration's Domain Linkage Credential use. The metadata's credential_signing_alg_values_supported names it, /oauth2/jwks and /.well-known/did.json publish the key, and this service's Verifier checks against it. ldp_vc is bbs-2023 and is not affected. An mso_mdoc is signed with oid4vci.mdocSigningAlgorithm, not with this algorithm. A credential already issued keeps the algorithm it was signed with. An algorithm `keys.signingAlgorithms` leaves out signs no credential, status list or Domain Linkage Credential (`STS-KEYS-0166`). |
| `oid4vci.mdocDoctype` | `OID4VCI_MDOC_DOCTYPE` | `urn:iya:sts:mdoc:identity` | yes | The docType of an mso_mdoc this realm issues. A wallet sign-in asks for this same type. The verifier's bar door uses oid4vp.expectedDoctype, which defaults to the same value. |
| `oid4vci.mdocNamespace` | `OID4VCI_MDOC_NAMESPACE` | `urn:iya:sts:mdoc` | yes | The namespace of the elements an mso_mdoc this realm issues carries. A wallet sign-in asks in this namespace. |
| `oid4vci.mdocValidityDays` | `OID4VCI_MDOC_VALIDITY_DAYS` | `365` | yes | How many days an issued mso_mdoc's Mobile Security Object is valid. |
| `oid4vci.mdocAgeThresholds` | `OID4VCI_MDOC_AGE_THRESHOLDS` | `18,21` | yes | The age_over_NN booleans computed from a person's birth date when an mso_mdoc is issued. A threshold is used only when the directory holds a birth date. |
| `oid4vci.mdocIssuingCountry` | `OID4VCI_MDOC_ISSUING_COUNTRY` | `US` | yes | The issuing_country element of an mso_mdoc this realm issues. Two uppercase letters. |
| `oid4vci.mdocIssuingAuthority` | `OID4VCI_MDOC_ISSUING_AUTHORITY` | `Iya STS` | yes | The issuing_authority element of an mso_mdoc this realm issues, and the name on the Issuing Authority CA. |
| `oid4vci.mdocSigningAlgorithm` | `OID4VCI_MDOC_SIGNING_ALGORITHM` | `ML-DSA-87` | yes | The COSE algorithm the Mobile Security Object of an mso_mdoc this realm issues is signed with, and so the key its document signer holds. ML-DSA-87 (-50) by default. ES256 (-7) stays selectable and is what an ISO/IEC 18013-5 wallet verifies; an offer may still choose ESP256 (-9) under the same key. A stock wallet will not verify ML-DSA-87. ML-DSA-44, -65 and -87 (RFC 9964, COSE -48 to -50) and the composites ML-DSA-87-ES384, ML-DSA-65-ES384, ML-DSA-65-ES256, ML-DSA-44-ES256 and ML-DSA-44-Ed25519 (draft-ietf-jose-pq-composite-sigs-07, provisional COSE -57, -56, -55, -54 and -58) may be chosen: ISO/IEC 18013-5 lists none of them, so a stock wallet will not verify such an mdoc. A post-quantum choice is signed by a document signer of that key under a second, ML-DSA-87 Issuing Authority CA, published at GET /oid4vci/mdoc-iaca after the first; the metadata names it first, before -7 and -9, and the mdoc status list is signed in it too. Refused, and nothing signed in its place, while keys.postQuantumSigning is off or oid4vc.walletCompatibility is on. |
| `oid4vci.credentialCertificateHeader` | `OID4VCI_CREDENTIAL_CERTIFICATE_HEADER` | `x5c` | yes | Whether an issued dc+sd-jwt or jwt_vc_json CREDENTIAL, and the Token Status List Token its status names, carry the certificate chain of the key that signed them. |
| `oid4vci.trustedListCertificateHeader` | `OID4VCI_TRUSTED_LIST_CERTIFICATE_HEADER` | `x5c` | yes | Whether the trusted list at /oid4vci/trusted-list carries the chain of the key that signed it. A wallet accepts the list only when that chain is in x5c and ends under a list-operator CA it holds, so `x5c` — the default — or `both`: under `x5u` or `none` the list is not served (503). |
| `oid4vci.trustedListTerritory` | `OID4VCI_TRUSTED_LIST_TERRITORY` | *(empty)* | yes | The SchemeTerritory of the trusted list at /oid4vci/trusted-list (ETSI TS 119 602 section 6.3.10): an ISO 3166-1 alpha-2 country code, or EU. |
| `oid4vci.trustedListLifetimeH` | `OID4VCI_TRUSTED_LIST_LIFETIME_H` | `24` | yes | How far after its ListIssueDateTime the trusted list's NextUpdate is (ETSI TS 119 602 section 6.3.15), and so how often it is signed again with the next sequence number: when it is within an hour (or a tenth of this) of NextUpdate, and whenever what it says changes. |
| `oid4vci.signedMetadataCertificateHeader` | `OID4VCI_SIGNED_METADATA_CERTIFICATE_HEADER` | `x5u` | yes | Whether the credential issuer metadata's `signed_metadata` names the certificate chain of the key that signed it. `x5u` — the default — is the address of the chain on this service, `/pki/chain/{scope}/{sha256}.pem`, about a hundred bytes; `x5c` is the chain inline, leaf first and the service Root last, base64 DER, several kilobytes; `both` is both and `none` neither. |
| `oid4vci.statusListTtlS` | `OID4VCI_STATUS_LIST_TTL_S` | `300` | yes | The `ttl` this realm's status lists carry, and the HTTP `max-age`: how long a verifier may keep one before fetching it again, and so how long a revocation can take to be seen elsewhere. |
| `oid4vci.statusListLifetimeS` | `OID4VCI_STATUS_LIST_LIFETIME_S` | `86400` | yes | How long after it is signed a Status List Token says it is valid (its `exp`), and a Bitstring Status List credential's `validUntil`. |
| `oid4vci.keyAttestationRequired` | `OID4VCI_KEY_ATTESTATION_REQUIRED` | `false` | yes | Require a key attestation (OpenID4VCI Appendix D) of every credential request — in a `jwt` proof's `key_attestation` header, or as the `attestation` proof type — and advertise it. Off, an attestation that is sent is still verified and recorded; what it attests is what a wallet sign-in may claim (`hwk`, `acr "mfa"`). |
| `oid4vci.keyAttestationTrustedCertificates` | `OID4VCI_KEY_ATTESTATION_TRUSTED_CERTIFICATES` | `(empty)` | yes | PEM certificates, concatenated, of the Wallet Providers whose key attestations this issuer believes: one must verify against such a key, or be signed by a certificate (its `x5c`) one of them issued. Empty trusts none. |
| `oid4vci.didHolderBinding` | `OID4VCI_DID_HOLDER_BINDING` | `(empty)` | yes | The credential configurations bound to the person's DID instead of to a key (#693): the proof's `kid` must be a `did:jwk` or `did:key` URL the person proved with their wallet, and the credential carries that DID (`cnf.kid`; `credentialSubject.id` in the W3C formats). Every copy carries the same DID, so they are linkable. Empty binds every configuration to a key. See [OpenID4VCI](oid4vci.md). |
| `oid4vci.agentCredentials` | `OID4VCI_AGENT_CREDENTIALS` | `false` | yes | Whether this issuer offers `AgentCredential` and `DelegationCredential`, about an agent of the register and a delegation to one. **Off by default.** Issued only to the agent, its owner or an administrator. It grants nothing. [OpenID4VCI](oid4vci.md#credentials-about-agents). |
| `oid4vci.proofIatWindowS` | `OID4VCI_PROOF_IAT_WINDOW_S` | `600` | yes | How far a wallet's openid4vci-proof+jwt `iat` may be from now, either way. The c_nonce is what makes a proof single use; this is what stops one minted long ago being used at all. |
| `oid4vci.cNonceTtlS` | `OID4VCI_C_NONCE_TTL_S` | `300` | yes | How long a c_nonce from the Nonce Endpoint may be quoted in a proof; `c_nonce_expires_in` says the same number. |
| `oid4vci.cNonceCacheSize` | `OID4VCI_C_NONCE_CACHE_SIZE` | `10000` | yes | How many c_nonce values from the Nonce Endpoint a trust realm holds. Past it the OLDEST is dropped: a proof quoting it is answered invalid_nonce, and the wallet fetches a new one, as OpenID4VCI section 7 has it do for an expired nonce. |
| `oid4vci.issuerDisplayName` | `OID4VCI_ISSUER_DISPLAY_NAME` | `Iya-STS Credential Issuer` | yes | The `display.name` of the credential issuer metadata — what a wallet shows as who is offering the credential. The credential configurations' own display names and colours are part of the catalogue in oid4vc/vc_issuer.ts and are not settings. |
| `oid4vci.domainLinkageLifetimeS` | `OID4VCI_DOMAIN_LINKAGE_LIFETIME_S` | `31536000` | yes | How long the Domain Linkage Credential at /.well-known/did-configuration.json says it is valid. It is signed per request, so this is the window a cached copy may be believed for. |

### OID4VP

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `oid4vp.clientId` | `OID4VP_CLIENT_ID` | `sts-verifier` | yes | The client_id this service's Verifier presents in its Authorization Request, and the `aud` the Key Binding JWT must name. |
| `oid4vp.walletUrl` *(derived)* | `OID4VP_WALLET_URL` | *(`oid4vci.walletUrl`, empty)* | yes | A WEB wallet's address: where it is set, a presentation request is also offered as a link to it, beside the `oid4vp.walletInvocation` link a wallet app opens. Falls back to the OID4VCI web wallet. |
| `oid4vp.walletInvocation` | `OID4VP_WALLET_INVOCATION` | `openid4vp` | yes | The custom URL scheme of the wallet sign-in page's "Open your wallet" link, its QR code and a verification start's `requestUri`: `openid4vp` (`openid4vp://`) or `haip-vp` (`haip-vp://`, OpenID4VC HAIP 1.0 section 5.1). A self-issued ID Token alone is always `siopv2://`. |
| `oid4vp.requestObjectCertificateHeader` | `OID4VP_REQUEST_OBJECT_CERTIFICATE_HEADER` | `x5u` | yes | Whether the Verifier's signed REQUEST OBJECT (RFC 9101, a request by reference) names the certificate chain of the key that signed it. `x5u` — the default — is the address of the chain on this service, `/pki/chain/{scope}/{sha256}.pem`, about a hundred bytes; `x5c` is the chain inline, leaf first and the service Root last, base64 DER, several kilobytes; `both` is both and `none` neither. |
| `oid4vp.kbMaxAgeS` | `OID4VP_KB_MAX_AGE_S` | `600` | yes | How old a Key Binding JWT's `iat` may be before the Verifier rejects the presentation as a replay. |
| `oid4vp.signInSelfIssued` | `OID4VP_SIGN_IN_SELF_ISSUED` | `false` | yes | Offer "Sign in with a self-issued ID" (SIOPv2) on /authn/login and the enrolment on /portal/self-issued. It signs in only the person who ENROLLED the key, in every mode. |
| `oid4vp.siopIdTokenMaxAgeS` | `OID4VP_SIOP_ID_TOKEN_MAX_AGE_S` | `300` | yes | How old a self-issued ID Token's `iat` may be (SIOPv2 section 11.1). |
| `oid4vp.clientIdPrefix` | `OID4VP_CLIENT_ID_PREFIX` | `pre-registered` | yes | How a wallet is to authenticate a SIGNED request (OpenID4VP section 5.9): pre-registered, decentralized_identifier, verifier_attestation, openid_federation, x509_san_dns or x509_hash. An unsigned request always uses redirect_uri. |
| `oid4vp.x509DnsName` | `OID4VP_X509_DNS_NAME` | *(empty)* | yes | The DNS name of the x509_san_dns Client Identifier, carried in the Verifier's certificate. It must be the Response URI's host. Empty: the host of `global.publicBaseUrl`; with neither, development takes the request's host and product refuses. |
| `oid4vp.x509SigningAlgorithm` | `OID4VP_X509_SIGNING_ALGORITHM` | `ES384` | yes | The JWS algorithm of an x509_san_dns or x509_hash Request Object, and so the realm key the Verifier's certificate is over. ML-DSA, SLH-DSA and the composite ML-DSA algorithms are offered too. |
| `oid4vp.requestObjectSigningAlgorithm` | `OID4VP_REQUEST_OBJECT_SIGNING_ALGORITHM` | `ES384` | yes | The JWS algorithm of a signed Request Object under the pre-registered, decentralized_identifier, verifier_attestation and openid_federation prefixes, post-quantum ones included. |
| `oid4vp.verifierAttestation` | `OID4VP_VERIFIER_ATTESTATION` | *(empty)* | yes | A Verifier Attestation JWT whose `cnf` is this realm's request-signing key. Empty: with the verifier_attestation prefix this realm attests itself, which only a wallet that already trusts it accepts. |
| `oid4vp.claims` | `OID4VP_CLAIMS` | `given_name,family_name` | yes | The Verifier's STARTING request, and — this is the part worth knowing — the target its Reset returns to. It is not the live list: the Verifier request tab at `/admin/vc#vc-tab-verifier-request` owns that, and copies this at startup. |
| `oid4vp.presentationRequestTtlS` | `OID4VP_PRESENTATION_REQUEST_TTL_S` | `600` | yes | How long a presentation request — its nonce, state and Request Object — may wait for a wallet's response. |
| `oid4vp.maxTransactions` | `OID4VP_MAX_TRANSACTIONS` | `5000` | yes | How many presentation requests — the bar door's and wallet sign-ins — a trust realm keeps waiting for a wallet. Past it the OLDEST is dropped, the federation.maxContexts rule: refusing instead would let anybody who can reach the request endpoint stop it working for everybody, where dropping loses one abandoned request. |
| `oid4vp.signInRegisterMaxEntries` | `OID4VP_SIGN_IN_REGISTER_MAX_ENTRIES` | `10000` | yes | How many rows the wallet sign-in register keeps per trust realm — one per credential issued for a person on a verified access token (per holder key for ldp_vc). |
| `oid4vp.walletPresentationPath` | `OID4VP_WALLET_PRESENTATION_PATH` | *(empty)* | yes | The page under `oid4vp.walletUrl` a presentation request is handed to, for a web wallet whose request page is not its root (`/vc-presentation-1.html` for the embedded debugger's). |
| `oid4vp.allowedWalletUrls` | `OID4VP_ALLOWED_WALLET_URLS` | `(empty)` | yes | IN PRODUCT MODE, the wallet URLs besides oid4vp.walletUrl that a verification start's `wallet` may name; any other is refused as an open redirect. Development accepts any URL. |
| `oid4vp.trustedIssuerCertificates` | `OID4VP_TRUSTED_ISSUER_CERTIFICATES` | `(empty)` | yes | PEM certificates, concatenated, whose keys this service's Verifier accepts an SD-JWT VC or jwt_vc_json credential signature from IN ADDITION to this realm's own issuer. Empty — the default — trusts this issuer alone, which is what it always did. A certificate is used as a KEY: no chain is built and no revocation is checked. A certificate may hold an ML-DSA, SLH-DSA or composite ML-DSA key. |
| `oid4vp.expectedVct` | `OID4VP_EXPECTED_VCT` | `urn:iya:sts:sd-jwt-vc:identity` | yes | The `vct` the Verifier requires of a presented SD-JWT VC. The default is the type this issuer mints; set it to accept a credential another issuer mints under its own type. |
| `oid4vp.mdocTrustAnchors` | `OID4VP_MDOC_TRUST_ANCHORS` | *(empty)* | yes | The Issuing Authority CA certificates (PEM) a presented mdoc's document signer must chain to. Empty trusts nobody except this realm's own IACA once one has been minted (`GET /oid4vci/mdoc-iaca`). |
| `oid4vp.expectedDoctype` | `OID4VP_EXPECTED_DOCTYPE` | `urn:iya:sts:mdoc:identity` | yes | The `docType` an `mso_mdoc` request asks for and the Verifier requires. The default is the type this realm issues (`oid4vci.mdocDoctype`). |
| `oid4vp.mdocNamespace` | `OID4VP_MDOC_NAMESPACE` | `urn:iya:sts:mdoc` | yes | The namespace an `mso_mdoc` request's claims are asked for in; `birthdate` is asked for as `birth_date` and `address` as `resident_address`. The default is the namespace this realm issues (`oid4vci.mdocNamespace`). |
| `oid4vp.maxRequestedClaims` | `OID4VP_MAX_REQUESTED_CLAIMS` | `40` | yes | The most claims the Verifier request tab at `/admin/vc#vc-tab-verifier-request` lets the Verifier's request name. |
| `oid4vp.signIn` | `OID4VP_SIGN_IN` | `true` | yes | Offer "Sign in with a wallet" on /authn/login and answer /authn/wallet: a verified presentation of a credential this realm issued — in any format `oid4vp.signInFormats` names, with a fresh holder proof — starts a session for the directory entry the credential was issued for. Any other credential still verifies and signs nobody in. See *Signing in with a wallet*. |
| `oid4vp.signInTtlS` | `OID4VP_SIGN_IN_TTL_S` | `300` | yes | How long a wallet sign-in waits for the wallet, and for the browser that started it to collect the session. |
| `oid4vp.signInPollS` | `OID4VP_SIGN_IN_POLL_S` | `3` | yes | How often the QR-code page asks whether a wallet on another device has answered: its script polls `POST /authn-api/wallet/{state}/status` every this many seconds, without reloading the page (#574; it was a `<meta>` refresh until then). The Digital Credentials API page does not poll on this clock: it waits for the browser's wallet dialog to answer. |
| `oid4vp.signInCrossDevice` | `OID4VP_SIGN_IN_CROSS_DEVICE` | `false` | yes | Offer a plain QR code on the wallet sign-in page, for a wallet the browser's Digital Credentials API cannot reach. **Off by default in both modes**: it is the one wallet path somebody can relay to a victim. |
| `oid4vp.signInFormats` | `OID4VP_SIGN_IN_FORMATS` | `dc+sd-jwt,jwt_vc_json,mso_mdoc` | yes | The credential formats a wallet sign-in asks for, in order of preference: one DCQL credential query each, and a credential set saying any one will do. Unknown names are ignored; none at all means these three. Name `ldp_vc` to ask for bbs-2023 as well. An mso_mdoc signs somebody in only when this realm issued it. |
| `oid4vp.signInDcApiResponseMode` | `OID4VP_SIGN_IN_DC_API_RESPONSE_MODE` | `dc_api.jwt` | yes | How a wallet answers through the Digital Credentials API: encrypted to a key only that sign-in holds, or `dc_api` in the clear for a wallet that cannot encrypt. |
| `oid4vp.signInClientIdPrefix` | `OID4VP_SIGN_IN_CLIENT_ID_PREFIX` | `x509_hash` | yes | The Client Identifier prefix a wallet sign-in's signed request carries (OpenID4VP 1.0 section 5.9). `x509_hash`, what OpenID4VC HAIP 1.0 requires: the wallet must trust this service's Root. `x509_san_dns`, `pre-registered`, `decentralized_identifier`, `verifier_attestation` or `openid_federation` otherwise; `oid4vp.clientIdPrefix` governs an administrator's verification. |
| `oid4vp.signInResponseMode` | `OID4VP_SIGN_IN_RESPONSE_MODE` | `direct_post.jwt` | yes | How a wallet answers a sign-in by link or QR code: `direct_post.jwt`, encrypted (HAIP 1.0 section 5.1; an unencrypted answer is refused), or `direct_post` in the clear for a wallet that cannot encrypt. |
| `oid4vp.responseEncryptionKeyAlgs` | `OID4VP_RESPONSE_ENCRYPTION_KEY_ALGS` | `HPKE-12-KE,ECDH-ES` | yes | The ephemeral keys a `direct_post.jwt` or `dc_api.jwt` request offers in `client_metadata.jwks`, in order, one per algorithm (#82). The default offers HPKE-12-KE (ML-KEM-1024 + P-384) first, so a wallet that can protect its response against a future quantum adversary does, and the P-256 `ECDH-ES` key OpenID4VC HAIP requires second. X-Wing (HPKE-10-KE) stays selectable. Leaving `ECDH-ES` out refuses every wallet that has only it; an empty list is `ECDH-ES` alone. |
| `oid4vp.statusListMaxCacheS` | `OID4VP_STATUS_LIST_MAX_CACHE_S` | `3600` | yes | The most the Verifier keeps a status list a trusted foreign issuer published, whatever its `ttl` says. Never past the list's own `exp`; 0 fetches for every presentation. |
| `oid4vp.requireStatusReference` | `OID4VP_REQUIRE_STATUS_REFERENCE` | `all` | yes | Whether a credential presented to the Verifier must name a status that resolves VALID (#165). `all` (the default, both modes) refuses any credential with none (`STS-VC-0088`) and an `ldp_vc` that withheld its `credentialStatus` (`STS-VC-0089`). `own-only` accepts a foreign credential with none — **warning:** it can never be shown revoked. `off` also accepts this realm's own, and is development only (refused on write in product, `STS-CORE-0103`, and read as `all`). |
| `oid4vp.statusOptionalIssuers` | `OID4VP_STATUS_OPTIONAL_ISSUERS` | *(empty)* | yes | SHA-256 thumbprints (hex, colon-hex or base64url) of certificates in `oid4vp.trustedIssuerCertificates` whose credentials may name no status under `all`. **Warning:** such a credential can never be shown revoked; one that names a status is still checked. |

### OpenID Federation

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `oidfed.signingAlg` | `STS_OIDFED_SIGNING_ALG` | `ES384` | yes | The algorithm of the key each realm signs its federation statements with (OpenID Federation 1.1 section 3.1.1), kept apart from the protocol signing keys. A change takes effect at the next key minted; a rotation by hand makes it at once. ES256 by default because every federation implementation verifies it; the ML-DSA keys are post-quantum, and a federation whose members verify them is one that can choose them. The seven JOSE composites (draft-ietf-jose-pq-composite-sigs: ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384, ML-DSA-44-Ed25519, ML-DSA-65-Ed25519 and ML-DSA-87-Ed448) are hybrids: a statement verifies only when its ML-DSA and traditional halves both do. |
| `oidfed.keyRotationDays` | `STS_OIDFED_KEY_ROTATION_DAYS` | `180` | yes | How long a Federation Entity Key signs before the oidfed.key-rotate job replaces it (product mode; development makes new keys at every start). |
| `oidfed.keyOverlapDays` | `STS_OIDFED_KEY_OVERLAP_DAYS` | `14` | yes | How long a next key is published before it signs, and a retired key after it stopped (11.2) — so an entity that refreshes this realm's Entity Configuration at least this often never meets a statement it cannot verify. |
| `oidfed.statementLifetimeS` | `STS_OIDFED_STATEMENT_LIFETIME_S` | `86400` | yes | The exp of the Entity Configuration and of every Subordinate Statement this realm signs: how long another entity may rely on them before fetching them again (11.1). |
| `oidfed.realmsAreSubordinates` | `STS_OIDFED_REALMS_ARE_SUBORDINATES` | `true` | yes | ON: the default realm is a Trust Anchor vouching for every other realm, and each other realm names it as its authority and trusts it — a whole federation in one service. OFF: each realm is only what its own register and oidfed.authorityHints make it. |
| `oidfed.authorityHints` | `STS_OIDFED_AUTHORITY_HINTS` | *(empty)* | yes | The Entity Identifiers of the Intermediates or Trust Anchors directly above this realm, published as authority_hints (3.1.2) beside the default realm when oidfed.realmsAreSubordinates is on. A realm that names none is a Trust Anchor. |
| `oidfed.organizationName` | `STS_OIDFED_ORGANIZATION_NAME` | *(empty)* | yes | organization_name in the federation_entity metadata (5.2.2), which the specification recommends every entity publish. Empty: omitted. |
| `oidfed.contacts` | `STS_OIDFED_CONTACTS` | *(empty)* | yes | contacts in the federation_entity metadata (5.2.2). |
| `oidfed.logoUri` | `STS_OIDFED_LOGO_URI` | *(empty)* | yes | logo_uri in the federation_entity metadata (5.2.2). |
| `oidfed.policyUri` | `STS_OIDFED_POLICY_URI` | *(empty)* | yes | policy_uri in the federation_entity metadata (5.2.2). |
| `oidfed.organizationUri` | `STS_OIDFED_ORGANIZATION_URI` | *(empty)* | yes | organization_uri in the federation_entity metadata (5.2.2). |
| `oidfed.trustMarkLifetimeS` | `STS_OIDFED_TRUST_MARK_LIFETIME_S` | `31536000` | yes | The lifetime a Trust Mark type is registered with when none is given. Every mark this service issues expires: 7.1 allows one without exp, and a mark that never expires outlives any decision to withdraw it. |
| `oidfed.clientRegistrationTypes` | `STS_OIDFED_CLIENT_REGISTRATION_TYPES` | `automatic,explicit` | yes | How a relying party with no registration here may become a client through the federation (OpenID Federation for OpenID Connect 1.1, 12): automatic — its first signed authentication request, whose client_id is its Entity Identifier — and explicit — its Entity Configuration POSTed to /oidfed/register. |
| `oidfed.registrationLifetimeS` | `STS_OIDFED_REGISTRATION_LIFETIME_S` | `86400` | yes | The longest a client registered through the federation stays registered before its Trust Chain must be resolved again — never past the chain's own expiry (12.3). |
| `oidfed.maxAuthorityHints` | `STS_OIDFED_MAX_AUTHORITY_HINTS` | `5` | yes | How many of an entity's authority_hints a resolution follows — section 18.1's defence against an entity naming hundreds to make this service fetch them. |
| `oidfed.maxChainDepth` | `STS_OIDFED_MAX_CHAIN_DEPTH` | `6` | yes | How many statements deep a resolution walks before it gives up. |
| `oidfed.maxFetchesPerResolution` | `STS_OIDFED_MAX_FETCHES_PER_RESOLUTION` | `24` | yes | The most statements one resolution fetches, whatever the hints and the depth multiply to (18.1). |
| `oidfed.fetchTimeoutMs` | `STS_OIDFED_FETCH_TIMEOUT_MS` | `5000` | yes | How long one fetch of an Entity Statement may take. |
| `oidfed.fetchMaxBytes` | `STS_OIDFED_FETCH_MAX_BYTES` | `262144` | yes | The largest Entity Statement a fetch reads. |
| `oidfed.resolveCacheS` | `STS_OIDFED_RESOLVE_CACHE_S` | `3600` | yes | How long a resolved Trust Chain is kept for the resolve endpoint, at most — never past the chain's own expiry (10.4). 0 keeps nothing, and the endpoint then answers only for this service's own realms. |
| `oidfed.resolveCacheMax` | `STS_OIDFED_RESOLVE_CACHE_MAX` | `1000` | yes | How many resolved Trust Chains a realm keeps; the oldest is dropped for a new one. |
| `oidfed.clockSkewS` | `STS_OIDFED_CLOCK_SKEW_S` | `60` | yes | The leeway on iat and exp when a federation statement is read (3.2). |
| `oidfed.listPageMax` | `STS_OIDFED_LIST_PAGE_MAX` | `50` | yes | The most entities one page of the Extended Subordinate Listing or the Entity Collection holds, whatever limit asks — the drafts' practical upper limit. |
| `oidfed.collectionCrawlS` | `STS_OIDFED_COLLECTION_CRAWL_S` | `3600` | yes | How often the oidfed.collection-crawl job walks every entity beneath the realm for the collection endpoint. 0 is off. |
| `oidfed.collectionMaxEntities` | `STS_OIDFED_COLLECTION_MAX_ENTITIES` | `500` | yes | The most entities one crawl collects; a crawl that finds more stops and says so. |
| `oidfed.collectionMaxFetches` | `STS_OIDFED_COLLECTION_MAX_FETCHES` | `100` | yes | The most subordinate lists one crawl fetches from Intermediates outside this service — each entity on them is still resolved within oidfed.maxFetchesPerResolution. |
| `oidfed.collectionMaxAgeS` | `STS_OIDFED_COLLECTION_MAX_AGE_S` | `86400` | yes | How long the entities a crawl found beyond this service are served by the collection endpoint. What the service collects without fetching is always served fresh. |
| `oidfed.collectionCacheS` | `STS_OIDFED_COLLECTION_CACHE_S` | `300` | yes | How long a process keeps what it collects without fetching, so anonymous requests do not sign statements for every realm each. A change to the realms or to the active subordinates makes it again at once. |

### Person DIDs

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `did.personPublishing` | `STS_DID_PERSON_PUBLISHING` | `false` | yes | Let a person have this realm publish a `did:web` for them from their portal's Self-issued IDs page (#1291): `did:web:<host>[:realm:<id>]:users:<rid>`, `<rid>` 128 random bits, its document at `/users/<rid>/did.json` with every version of its keys kept. It can be their preferred DID; with it on, a DID-bound credential configuration also offers `did:web` for one they proved with a wallet. Off, nothing new is published and those already published are still served. In product mode a DID is published only on a pinned `global.publicBaseUrl`. A key already enrolled for sign-in is not published (#775). Changing `global.publicBaseUrl`, or the realm's path, does not rewrite a DID already published; it keeps the host and path it was minted on, and stops resolving if that address no longer reaches this realm. [`person-dids.md`](person-dids.md). |
| `did.personCustody` | `STS_DID_PERSON_CUSTODY` | `wallet` | yes | Who holds the private key of a published DID: `wallet` (the person's wallet proves its key; the most secure), `realm` (generated and kept sealed here; can be preferred, never signs in or binds a credential) or `download` (generated, shown once, kept only as its public half; unproved until the wallet proves it). **Warning:** `realm` lets this realm act as the person, and `download` sends a private key through the browser. |
| `did.personMaxPerPerson` | `STS_DID_PERSON_MAX_PER_PERSON` | `3` | yes | How many active published DIDs one person may hold (1 to 10). Deactivated ones do not count; their addresses answer 410 Gone for good. |
| `did.personKeyAlgorithm` | `STS_DID_PERSON_KEY_ALGORITHM` | `ES384` | yes | The algorithm of a key this realm generates for a published DID in `realm` and `download` custody: `ES256`, `ES384` or `EdDSA`, or (#2694) `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` or one of the seven composite ML-DSA algorithms, an AKP key, which needs `keys.postQuantumSigning` on and is `ES384` while it is off. A wallet chooses its own key. |

### W3C VC API

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `vcApi.enabled` | `STS_VC_API_ENABLED` | `false` | yes | Serve the W3C CCG Verifiable Credentials API (VCALM) at `/vc-api` in this realm (#598): issue, prove, derive, verify, status changes and DID resolution, behind an access token carrying `vc-api:issue` or `vc-api:verify` in every mode, signing with keys of its own. **Off by default**, because it signs documents its caller wrote; off, every `/vc-api` path answers 501 — the feature is off, the URL is not wrong (as `scim.enabled` and `ssf.enabled` do). [`vc-api.md`](vc-api.md). |
| `vcApi.maxPerWindow` | `STS_VC_API_MAX_PER_WINDOW` | `600` | yes | How many `/vc-api` calls one client, and one address, may make per `security.rateLimitWindowS` window in a realm; past it, 429 with `Retry-After`. |

### Kerberos

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `krb5.enabled` | `KRB5_ENABLED` | `true` | yes | Whether this realm's KDC answers. On the service as a whole it is on, and the sockets stay bound either way. **On a TRUST REALM it decides whether that realm has a Kerberos realm at all**, and a realm is created with it OFF: turning it on is refused until the realm has a `krb5.realm` of its own that no other realm answers to, and it builds that realm's principal database. |
| `krb5.realm` | `KRB5_REALM` | `EXAMPLE.COM` | **restart** for the process — the principal database and every long-term key in it are derived from the realm at startup; **settable on a trust realm**, whose database is built when its Kerberos is turned on | The realm this KDC serves. Its lower-cased form is the domain, which is where the default service domains and the PAC's domain name come from. On a trust realm it is the name port 88 routes that realm's requests by: no two realms may answer to one name, and it cannot be changed while that realm's Kerberos is on. |
| `krb5.kdcPort` | `KRB5_KDC_PORT` | `88` | **restart** — the TCP and UDP sockets are bound when the process starts | The KDC listens on TCP and UDP alike. 88 is privileged, so a host run that is not root fails to bind it — which is recorded rather than thrown, and logged. 0 asks for any free port. |
| `krb5.servicePrincipal` | `KRB5_SERVICE_PRINCIPAL` | `HTTP/web.example.com` | **restart** for the process; **settable on a trust realm**, whose account is created when its Kerberos is turned on | The SPN the SPNEGO sign-in's acceptor holds, in the usual service/hostname form. **A trust realm that sets none derives `HTTP/web.<its own domain>`** where this is still the value shipped here, so every name in a realm's database follows that realm's domain. |
| `krb5.clockSkew` | `KRB5_CLOCK_SKEW` | `300` | yes | How far apart the KDC will let its clock and a client's be. RFC 4120 suggests five minutes and this is where KRB_AP_ERR_SKEW comes from. |
| `krb5.clockOffset` | `KRB5_CLOCK_OFFSET` | `0` | yes | Moves this KDC's clock deliberately, so a skew failure can be produced on purpose rather than by changing the machine's time. Development mode only: anything but 0 is ignored in product (the KDC runs on the machine's clock), and setting it is refused (#181). |
| `krb5.userPassword` | `KRB5_USER_PASSWORD` | `password!` | **restart** — every user's long-term keys are derived from it at startup | The password every user account here has. It is PUBLISHED as this setting on purpose: a debugger whose accounts are unusable without reading the source is worse than one that says what they are. |
| `krb5.unknownUsers` | `KRB5_UNKNOWN_USERS` | `nosuchuser,nobody` | yes | Usernames this KDC refuses to create on demand, so KDC_ERR_C_PRINCIPAL_UNKNOWN stays reachable. |
| `krb5.serviceDomains` *(derived)* | `KRB5_SERVICE_DOMAINS` | `example.com,localhost,sts,127.0.0.1` | **restart** — the service accounts are created at startup | The host domains a service principal is created on demand for. Setting it to an empty string creates nothing, which is the behaviour this service had before the setting existed. |
| `krb5.autoServicePassword` | `KRB5_AUTO_SERVICE_PASSWORD` | `auto-service-password` | **restart** — those accounts' long-term keys are derived from it at startup | One password for every service created on demand, and it is published for the same reason the user password is: it is what lets a reader decrypt a service ticket this service issued and read the PAC inside it. |
| `krb5.krbtgtPassword` | `KRB5_KRBTGT_PASSWORD` | `krbtgt-mock-password` | **restart** — the krbtgt keys are derived from it at startup | DEVELOPMENT MODE ONLY: the password the key that seals every Ticket-Granting Ticket is derived from. Product mode keys `krbtgt` at random, keeps it sealed on the directory entry `krbtgt/<REALM>@<REALM>` and ignores this setting (#169). |
| `krb5.domainSid` | `KRB5_DOMAIN_SID` | `S-1-5-21-1004336348-1177238915-682003330` | **restart** — every principal's PAC identity is built at startup | The domain SID every account's PAC is built under. A Kerberos ticket says who you are; a Windows service authorizes on the SIDs in the PAC. |
| `krb5.maxReferralHops` | `KRB5_MAX_REFERRAL_HOPS` | `5` | yes | How many trusts one cross-realm path may cross before this KDC refuses to refer it further (KDC_ERR_PATH_NOT_ACCEPTED). A direct trust is one crossing; each realm a path is referred through adds one. The trusts themselves are records in the realm's directory (`ou=kerberosTrusts`), and a path is built only through records marked transitive. |
| `krb5.crossRealmClassicDelegation` | `KRB5_CROSS_REALM_CLASSIC_DELEGATION` | `false` | yes | Whether CLASSIC constrained delegation (`appAllowedToDelegateTo` on the front end) may cross a Kerberos trust. Off by default: it is defined within one realm, and resource-based delegation (`appAllowedToActOnBehalfOf` on the target, naming `SPN@REALM`) is the kind that crosses. On, the front end's realm checks its own list before it refers the evidence and the target's realm takes it as checked, so BOTH realms must turn it on. Settable per realm. |
| `krb5.s4uRoleSubject` | `KRB5_S4U_ROLE_SUBJECT` | `user` | yes | Under S4U2Self and S4U2Proxy (classic or resource-based), whose roles the KDC checks against the role a service's entry requires (`appRequiredRole`). `user` (the default): the person the ticket is for — the PA-FOR-USER user, or the evidence ticket's client — by their whole name `user@REALM` and their filtered SIDs when they came across a trust. `service`: the service that asks, the TGT's client, which is what the KDC checked before the setting existed. Either way a refusal is `KDC_ERR_POLICY` (`STS-KRB-0039`). An ordinary TGS request is not affected. A setting because the specifications leave it open: [MS-SFU] decides only whether the service may delegate (#747). Settable per realm. |
| `krb5.requireSidFilteringInProduct` | `KRB5_REQUIRE_SID_FILTERING_IN_PRODUCT` | `true` | yes | In product mode, a Kerberos trust is used only while it filters SIDs (its `quarantined` attribute, on by default); a trust with it off refers nobody and accepts nothing (`STS-KRB-0229`). Turning this off on a realm is the operator accepting a partner's SIDs unfiltered. Development mode uses every trust whatever this says. Every PAC arriving across a trust is SID-filtered as its trust boundary says in every mode ([MS-PAC] 4.1.2.2); see [Kerberos](kerberos.md). |
| `krb5.allowPasswordTrustKeys` | `KRB5_ALLOW_PASSWORD_TRUST_KEYS` | *(true; false in product)* | yes | Whether a Kerberos trust added or rotated here may take its key from a shared password. Off in product, so a trust gets a generated key (a trust given no key source always does); turn it on for a partner that can only take a password. Refused with `STS-KRB-0270` while off. A trust that already holds a password-derived key keeps working. |
| `krb5.trustKeyGraceSeconds` | `KRB5_TRUST_KEY_GRACE_SECONDS` | `0` | yes | How long the incoming inter-realm key a trust's Rotate key replaced still opens the partner's tickets, which it goes on sealing with until its own side changes. `0` (the default) means `krb5.ticketLifetimeSeconds` plus `krb5.clockSkew`, read when the version is checked; a number is that many seconds. One previous version is kept per trust; past its grace a ticket under it is refused `KRB_AP_ERR_BADKEYVER`. |
| `krb5.spnegoAuthentication` | `KRB5_SPNEGO_AUTHENTICATION` | `true` | yes | Whether `/authn/spnego` turns a Kerberos ticket into a browser session — integrated authentication, available to every application and registered for none. With it off that endpoint answers 403 saying which setting it was. An application or a federation relationship naming the `spnego` mechanism while this is off is REPORTED on the sign-in screen rather than meeting a 403 halfway through a flow. |
| `krb5.spnegoLoginButton` | `KRB5_SPNEGO_LOGIN_BUTTON` | `true` | yes | Show a "Sign in with Kerberos" button on `/authn/login`, so a ticket can satisfy any flow already in progress — an authorization request, a `wsignin1.0`, an `AuthnRequest`, the console. Same reason `federation.loginButtons` exists, and it needs no registration at all: whether somebody can use a ticket is a fact about their machine, not about the relying party. Withheld from a request that demanded two factors, and it says so. |
| `krb5.s2kparams` | `KRB5_S2KPARAMS` | `omit` | yes | Whether PA-ETYPE-INFO2 carries s2kparams. Windows Server omits it and this service sent it, which is the one difference the captured real-DC exchange found; omit is therefore the default and send is kept so a client that reads it can be exercised. A key made at a count other than its enctype's default (`krb5.s2kIterations`) is advertised with that count whatever this says. |
| `krb5.s2kIterations` | `KRB5_S2K_ITERATIONS` | *(0; 600000 in product)* | yes | The PBKDF2 iteration count a person's new Kerberos keys are derived with, for the RFC 8009 enctypes (19 and 20). 0 is RFC 8009's own 32768. Product uses 600000, OWASP's figure for PBKDF2-HMAC-SHA256, which enctype 19 uses; enctype 20 uses the same count. A count other than the default is advertised in PA-ETYPE-INFO2's s2kparams whatever `krb5.s2kparams` says. Stored keys keep their count and are derived again, at the next version, the next time the password is set or verified here. The RFC 3962 enctypes keep 4096. See [Key management](key-management.md#approved-algorithms). |
| `krb5.s2kIterationsGraceDays` | `KRB5_S2K_ITERATIONS_GRACE_DAYS` | `90` | yes | Product mode only. After this many days from a realm's first start of 1.2.0, the KDC refuses an AS-REQ that would use a person's AES-SHA2 key derived with fewer PBKDF2 iterations than `krb5.s2kIterations` (`KDC_ERR_KEY_EXPIRED`, `STS-KRB-0268`); one verified sign-in on the web derives the key again. `0` refuses from that start. The start is recorded once per realm by the `krb5.s2k-grace` job, only where minted state persists. See [Key management](key-management.md#kerberos-keys-derived-from-a-password). |
| `krb5.servicePassword` | `KRB5_SERVICE_PASSWORD` | `service-account-password` | **restart** — the service account's long-term keys are derived from it at startup | The password of the account `krb5.servicePrincipal` names — the keytab equivalent. The account is built FROM that setting. **Product mode refuses the published default**, and an empty one, and keys the SPN at random instead, once, sealed on its application entry; a password of your own wins over that key. In development an empty password creates no account. |
| `krb5.serviceSalt` | `KRB5_SERVICE_SALT` | *(empty)* | **restart** — the service account's long-term keys are derived from it at startup | The string-to-key salt for that account. Empty means this service's convention (`EXAMPLE.COMHTTPweb`); an account in a real Active Directory is salted with its sAMAccountName, so an acceptor for a real KDC's tickets needs it set. |
| `krb5.allowSha1Enctypes` | `KRB5_ALLOW_SHA1_ENCTYPES` | `false` | **restart** — every principal's keys are made at startup | Product mode only. On, this KDC may also use enctypes 17 and 18 (AES with HMAC-SHA1-96, RFC 3962). Off, the default, product uses 19 and 20 (RFC 8009) alone. WARNING: ASVS 5.0.0 requirement 11.4.1 does not accept SHA-1 here, so turn this on only for Kerberos clients that speak nothing newer. |
| `krb5.enctypes` | `KRB5_ENCTYPES` | `18,17,20,19,23` | **restart** — every principal's supported encryption types are fixed at startup | The encryption types the KDC and acceptor use at all, strongest first. **Warning:** `23` (rc4-hmac) is deprecated by RFC 8429 and is in the default for **development mode only**, so an RC4 client can be exercised; removing it is what a hardened domain does. **In product mode `23` is always removed** (#182): the list is read without it (`STS-CORE-0106`, said once), a write naming it is refused (`STS-CORE-0103`), no RC4 key is derived, stored or put in a keytab, and a request offering only RC4 is refused `KDC_ERR_ETYPE_NOSUPP`. A number the codec does not implement stops the service at startup. |
| `krb5.kvno` | `KRB5_KVNO` | `3` | **restart** — every principal's key version is fixed at startup | The key version number every account built from a password in the configuration holds (the acceptor, and in development krbtgt and every fixture and on-demand account); for those, rotation is not modelled. It is also the STARTING kvno of a directory person's first stored keys and of a service principal created at `/admin/kerberos/principals`, and of a product realm's random krbtgt key (#169) — and those do rotate: a password change or a Rotate adds one to the stored kvno, which changing this setting later does not move. |
| `krb5.personKeys` | `KRB5_PERSON_KEYS` | `true` | yes | PRODUCT MODE ONLY. Whether a person's Kerberos keys are derived from their password when it is set or verified, and stored sealed on their own directory entry, so the KDC authenticates them with that password. Off, nothing new is derived and the KDC refuses every person naming this setting; keys already stored stay until cleared at `/admin/kerberos/principals`. The keys are password-equivalent, which is why this can be switched off. Development mode never reads it. |
| `krb5.retainedKeyVersions` | `KRB5_RETAINED_KEY_VERSIONS` | `1` | yes | How many PREVIOUS key versions a stored Kerberos key keeps after a password change or a rotation (0–10). A kept version only opens a ticket already issued under it — the KDC issues under the current kvno and pre-authentication uses the current key only. 0 keeps none: a ticket under the previous kvno is refused `KRB_AP_ERR_BADKEYVER` at once. |
| `krb5.retainedKeyTtlS` | `KRB5_RETAINED_KEY_TTL_S` | `0` | yes | How long each previous key version is kept after it stops being current. 0 means `krb5.ticketLifetimeSeconds` plus `krb5.clockSkew`, the longest a ticket under it can still be presented — and for the `krbtgt` key the longer of that and `krb5.renewLifetimeSeconds`, plus the skew. Read at every use, so shortening it ends windows at once; lengthening it never revives a version past the bound it was retired under. |
| `krb5.krbtgtRotationIntervalDays` | `KRB5_KRBTGT_ROTATION_INTERVAL_DAYS` | `180` | yes | How old a trust realm's `krbtgt` key gets before the `krb5.krbtgt-rotate` scheduler job replaces it with a new random key at the next kvno, keeping the one it replaced for the TGTs already sealed under it — and never while that window is still open. 0 switches the schedule off. Product mode only (`mode.rotatesKerberosKeys()`); a rotation by hand at `/admin/kerberos/principals` works in both. Off too while `krb5.retainedKeyVersions` is 0. |
| `krb5.serviceKeyRotationIntervalDays` | `KRB5_SERVICE_KEY_ROTATION_INTERVAL_DAYS` | `180` | yes | How old a service principal key gets before the `krb5.service-key-rotate` job replaces it at the next kvno, keeping the one it replaced for the tickets already issued (#2220). **Only the key this service made for its own acceptor is rotated.** A key whose keytab was handed to another service is reported as due on `/admin/scheduler`, and rotating it stays your act, because that service needs the new keytab. 0 switches the schedule off. Product mode only. |
| `krb5.pkinit` | `KRB5_PKINIT` | `true` | yes | Whether the KDC takes PKINIT (RFC 4556): an AS-REQ signed with a certificate this realm issued to the person — a smart-card logon certificate enrolled on their entry over ACME, EST or SCEP, or one naming them in an id-pkinit-san — with the reply key agreed by Diffie-Hellman (MODP groups 14 to 18, ECDH on P-256, P-384, P-521) or by pure ML-KEM (ML-KEM-512, ML-KEM-768, ML-KEM-1024; the editor's copy of draft-ietf-kitten-pkinit-pqc). How a person whose second factor is a security key gets a ticket in product mode. The KDC signs with a certificate from the realm's own Kerberos KDC Issuing CA, made on first use; clients trust the service Root. See [PKINIT](kerberos.md#a-certificate-as-the-pre-authentication-pkinit-179). |
| `krb5.pkinitRequireFreshness` | `KRB5_PKINIT_REQUIRE_FRESHNESS` | `true` | yes | Whether a PKINIT request must carry an RFC 8070 freshness token this KDC issued within the clock skew. **Warning:** off, a PKINIT request is held only to its own timestamp and the replay check, so an AuthPack signed in advance on a borrowed card stays usable for longer. |
| `krb5.pkinitRequirePaChecksum2` | `KRB5_PKINIT_REQUIRE_PA_CHECKSUM2` | `false` | yes | Whether a PKINIT request must carry Microsoft's paChecksum2 (MS-PKCA section 2.2.3): the request body's SHA-256, SHA-384 or SHA-512 beside RFC 4556's SHA-1 paChecksum, which stays required. A paChecksum2 that is sent is checked either way, and one over SHA-1 is refused in product. Off by default because MIT Kerberos does not send one; Windows 11 and Windows Server 2022 23H2 and later do. On, a client that does not, anonymous PKINIT included, is refused `KDC_ERR_PA_CHECKSUM_MUST_BE_INCLUDED`. |
| `krb5.pkinitLegacyKdf` | `KRB5_PKINIT_LEGACY_KDF` | `false` | yes | Whether a PKINIT client that offers no RFC 8636 KDF may have its reply key derived by RFC 4556's octetstring2key. **Warning:** that derivation binds neither the AS-REQ nor the reply into the key, leaving the request's integrity to a SHA-1 paChecksum. Only for a client too old to send supportedKDFs. |
| `krb5.pkinitKdcKeyAlgorithm` | `KRB5_PKINIT_KDC_KEY_ALGORITHM` | `ec-p384` | yes | The key the KDC signs PKINIT replies with: `ec-p256`, `ec-p384`, `rsa-2048`, `rsa-3072`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, or a hybrid composite under RFC 10082, `mldsa87-ecdsa-p384-sha512` or `mldsa65-ecdsa-p384-sha512` (signing only while `keys.postQuantumSigning` is on). Takes effect when a process next makes its KDC certificate. The default stays ec-p256: no shipping PKINIT client verifies an ML-DSA signature yet, and an ML-KEM exchange under that default is confidentiality only. |
| `krb5.anonymousPkinit` | `KRB5_ANONYMOUS_PKINIT` | `true` | yes | Whether the KDC issues RFC 8062 anonymous tickets (`kinit -n`) as FAST armor for a machine with no host keytab. An anonymous ticket is a TGT for this realm naming nobody, and the TGS refuses it. Needs `krb5.pkinit`. |
| `krb5.ticketLifetimeSeconds` | `KRB5_TICKET_LIFETIME_S` | `36000` | yes | The longest a ticket this KDC issues is valid for. |
| `krb5.renewLifetimeSeconds` | `KRB5_RENEW_LIFETIME_S` | `604800` | yes | The maximum renew-till of a ticket issued renewable, measured from its start. A requested rtime shortens it, and with no rtime the ticket takes this maximum. An rtime at or before the ticket's endtime still marks it renewable, as MIT krb5 does. RENEWABLE-OK sets the flag only when the requested endtime was shortened and the resulting renew-till is later than the endtime issued. Seven days is Active Directory's default. |
| `krb5.logonServer` | `KRB5_LOGON_SERVER` | `DC01` | yes | The LogonServer name in every PAC. |
| `krb5.pacClaims` | `KRB5_PAC_CLAIMS` | `false` | yes | Whether every ticket's PAC carries the client's claims (PAC_CLIENT_CLAIMS_INFO, [MS-PAC] 2.11): the realm's Kerberos PAC claims and the person's realm-wide roles in a TGT, and a service ticket's TGT claims with the claims of the application that registered its SPN added. Never compressed. See [PAC claims](kerberos.md#pac-claims). |
| `krb5.maxRequestBytes` | `KRB5_MAX_REQUEST_BYTES` | `131072` | yes | The most a client may send on one TCP connection to the KDC before it is closed. |
| `krb5.udpMaxReplyBytes` | `KRB5_UDP_MAX_REPLY_BYTES` | `1465` | yes | A reply larger than this over UDP is answered KRB_ERR_RESPONSE_TOO_BIG so the client retries over TCP. |
| `krb5.serviceMaxTokenBytes` | `KRB5_SERVICE_MAX_TOKEN_BYTES` | `65536` | yes | The largest AP-REQ the SPNEGO sign-in's acceptor reads. |
| `krb5.replayCacheMaxEntries` | `KRB5_REPLAY_CACHE_MAX_ENTRIES` | `10000` | yes | How many Authenticators the acceptor holds inside the replay window. When it is full the acceptor refuses a NEW Authenticator rather than forgetting one that could still be replayed. |
| `krb5.spnegoPendingTtlSeconds` | `KRB5_SPNEGO_PENDING_TTL_S` | `120` | yes | How long an unfinished request-mic SPNEGO negotiation is held between its two requests. |
| `krb5.spnegoMaxPending` | `KRB5_SPNEGO_MAX_PENDING` | `64` | yes | How many of those are held at once. |

### LDAP

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `ldap.port` | `LDAP_PORT` | `389` | **restart** — the socket is bound when the process starts | The plain LDAP listener. 389 is privileged, so a host run that is not root fails to bind it — recorded rather than thrown, and reported by GET /admin/ldap/service. |
| `ldap.tlsPort` | `LDAPS_PORT` | `636` | **restart** — the socket is bound when the process starts | The LDAPS listener, which serves the certificate the TLS module generated. It binds independently of 389, so "389 is up and 636 is not" is an ordinary outcome and each reports itself separately. |
| `ldap.autocreateUsers` | `LDAP_AUTOCREATE_USERS` | `true` | yes | When on, an entry appears at uid=<name>,ou=users,<base> the first time somebody authenticates through a protocol with no switch of its own. A federation relationship does not read this: its `fedAutocreateUsers` decides, and wins in both directions. See [Federation](federation.md#provisioning-dynamic-or-pre-provisioned). |
| `ldap.maxEntries` | `LDAP_MAX_ENTRIES` | `2000` | yes | How large the directory may grow. A ceiling rather than a target: entries appear for anybody who authenticates through any protocol here. Counted over every realm this process holds; in a request worker with `ldap.workerDirectory=postgres-lru`, over the realm's rows in the store instead. |
| `ldap.maxCertificatesPerEntry` | `LDAP_MAX_CERTIFICATES_PER_ENTRY` | `8` | yes | How many `userCertificate` values one entry may hold, counting both RFC 4522 spellings. The next certificate is refused and the entry is unchanged. A digest already stored is still a no-op. |
| `ldap.workerDirectory` | `LDAP_WORKER_DIRECTORY` | `auto` | **restart** — the directory's store is chosen when the process loads it | How every process — the front process and each request or surface worker — holds the directory. `auto` (the default, #320): `postgres-lru` wherever it can work (`persistence.mode=postgres` and a single cell) and `memory` everywhere else. `memory`: every entry, in every process. `postgres-lru`: the people and devices as a window of at most `ldap.workerCacheEntries` entries per process, the rest read from PostgreSQL when asked for — memory no longer grows with the number of people, and a miss costs one database round trip during which that process does nothing else. Requires `persistence.mode=postgres` and a single cell; set explicitly where it cannot work, the service does not start (STS-LDAP-0133). Measured: 20,000 people cost the front process 47 MB less heap windowed. |
| `ldap.workerCacheEntries` | `LDAP_WORKER_CACHE_ENTRIES` | `10000` | yes | With `ldap.workerDirectory=postgres-lru`, how many people and devices a request worker holds at once (about 2.5 KB each), the least recently read dropped first. An entry it changed and has not yet written is never dropped. |
| `ldap.workerDirectoryTimeoutMs` | `LDAP_WORKER_DIRECTORY_TIMEOUT_MS` | `2000` | yes | With `ldap.workerDirectory=postgres-lru`, how long a request worker waits for the database when it needs a directory entry it does not hold. The worker does nothing else while it waits, so this is also the longest a database outage can hold one of its requests; past it the request is refused (503, `STS-LDAP-0130`). |
| `ldap.workerDirectoryBudgetMs` | `LDAP_WORKER_DIRECTORY_BUDGET_MS` | `5000` | yes | With `ldap.workerDirectory=postgres-lru`, how long one `/admin` or `/admin-api` request may spend waiting, in all, on synchronous directory reads. A question that would pass the budget is refused (503, `STS-LDAP-0175`) and is not asked; one slow question still fails as `STS-LDAP-0130` when it exceeds its own timeout first. Other requests have no such budget. |
| `ldap.sizeLimit` | `LDAP_SIZE_LIMIT` | `500` | yes | The server-side size limit for a search, which is what produces LDAP_SIZE_LIMIT_EXCEEDED. |
| `ldap.timeLimit` | `LDAP_TIME_LIMIT` | `30` | yes | The server-side time limit for a search, in seconds, which is what produces LDAP_TIME_LIMIT_EXCEEDED; a client's own shorter timeLimit wins. The entries sent before it are the answer, marked incomplete. |
| `ldap.maxMessageBytes` | `LDAP_MAX_MESSAGE_BYTES` | `5242880` | yes | The largest LDAP message a client that has bound may send, in bytes, counted from the length its BER header declares: a connection whose next message declares more is closed before any of it is read (STS-LDAP-0227). Search results are sent by the server and do not count. 5 MiB by default, the limit every HTTP body here has. |
| `ldap.maxMessageBytesBeforeBind` | `LDAP_MAX_MESSAGE_BYTES_BEFORE_BIND` | `131072` | yes | The largest LDAP message a client may send before it has bound, in bytes: a bind, StartTLS or a root DSE search. Over it the connection is closed before any of the message is read (STS-LDAP-0227). 128 KiB by default, twice the largest Kerberos token a SASL bind can carry. Never more than ldap.maxMessageBytes in effect. |
| `ldap.plainListener` | `LDAP_PLAIN_LISTENER` | `true` (`false` in product) | **restart** — the socket is bound when the process starts | Whether the unencrypted listener on `ldap.port` starts at all. Off leaves LDAPS as the only way in — what a product deployment, whose binds are verified, wants; product mode with it on logs a warning that 389 carries passwords in the clear. In product mode, where this is left unset, it is off. |
| `ldap.selfWritableAttributes` | `LDAP_SELF_WRITABLE_ATTRIBUTES` | `telephoneNumber,mobile,homePhone,displayName,preferredLanguage,postalAddress,street,l,st,postalCode` | yes | In **product** mode, the attributes a connection bound as a person may change on that person's own entry with an LDAP modify. Every other write — another entry, any add, delete or rename, any attribute not listed — needs a connection bound as somebody holding Admin Write in the default realm, and an anonymous connection writes nothing (result code 50). `userPassword` still meets the password policy. Development authorizes no LDAP write. |
| `ldap.directoryReadableAttributes` | `LDAP_DIRECTORY_READABLE_ATTRIBUTES` | *(empty)* | yes | In **product** mode, the attributes a connection bound as a person may read on OTHER people's entries; a search filter sees these and nothing else of theirs. Empty — the default — means self-only: another person answers `noSuchObject` exactly as a missing DN. **Widening it exposes every person in the realm to every other** (usernames and addresses to phish or guess against; contact details; who the administrators are). Admin Read, Admin Write or Security Administrator reads everything in scope; credentials are never readable. Development authorizes no LDAP read. |
| `ldap.groupMembersReadable` | `LDAP_GROUP_MEMBERS_READABLE` | `false` | yes | In **product** mode, whether a person may read the member list of a group they are in (they see a group only if they are in it, and then its `cn`, `description` and `objectClass`). **On the console role groups the list names every administrator.** Development authorizes no LDAP read. |

### SCIM

**There is no setting that opens SCIM.** Every endpoint under `/scim/v2`
requires a credential in BOTH modes — one of RFC 7644 section 2's six schemes,
with the OAuth ones needing `scim:read` or `scim:write` — because those
endpoints create and DELETE accounts. `global.mode` decides whether the
credential is CHECKED; `mode.gatesScim()` is the one place the gate is decided.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `scim.enabled` | `SCIM_ENABLED` | `true` | yes | When on, the SCIM 2.0 endpoints under /scim/v2 create, read, replace, patch and delete entries in the embedded directory. On by default, like every other protocol family here. |
| `scim.maxResults` | `SCIM_MAX_RESULTS` | `200` | yes | The largest page a list or a search will return, published as filter.maxResults in the ServiceProviderConfig and used as the page size when a client asks for none. |
| `scim.bulkMaxOperations` | `SCIM_BULK_MAX_OPERATIONS` | `100` | yes | How many operations one POST /scim/v2/Bulk may carry, published as bulk.maxOperations. A request carrying more is refused with 413 and no scimType, which is a reachable negative worth having. |
| `scim.bulkMaxPayloadSize` | `SCIM_BULK_MAX_PAYLOAD_SIZE` | `1048576` | yes | The largest BulkRequest body in bytes, published as bulk.maxPayloadSize and CHECKED against that number rather than against the express body parser's service-wide 5 MB. |
| `scim.authDiscovery` | `SCIM_AUTH_DISCOVERY` | `false` | yes | Whether /ServiceProviderConfig, /ResourceTypes and /Schemas need a credential as well. Off, the default, conforms to RFC 7643 section 5 (authenticationSchemes SHOULD be readable without prior authentication); **on departs from that SHOULD**. |
| `scim.inventOnCreate` | `SCIM_INVENT_ON_CREATE` | `true` | yes | Development mode only: whether a person a SCIM client creates is filled in with the invented persona and the /admin/vc attributes the client did not send. Off, a create writes exactly what was sent. Product invents nothing either way. |
| `scim.protectAdministrators` | `SCIM_PROTECT_ADMINISTRATORS` | `true` | yes | **On by default** (#2733): `/scim/v2` refuses, from every caller, any write of a group that confers one of this service's own roles in the realm (the console's three, the groups of `roles.remotePepGroup`, `roles.xacmlUserGroup`, `roles.authzenPepGroup`, `roles.pivKeyRecoveryGroup` and `roles.agentSupervisorGroup`, and the SSF and report roles' groups) and any change or delete of the User of a console administrator or the realm's bootstrap administrator, 403. Off restores the earlier behaviour; [SCIM](scim.md#administrators-are-not-written-over-scim). |
| `scim.agents` | `SCIM_AGENTS` | `false` | yes | Whether `/scim/v2/Agents` answers, and `/ResourceTypes` and `/Schemas` list the Agent resource. **Off by default.** A write goes through the acts of `/admin-api/agents`: beside `scim:write` the caller holds ADMIN_WRITE, or owns or operates the agent; an agent is refused. The names are those of an expired individual Internet-Draft, not of a standard, and may change. [SCIM](scim.md#agents). |
| `scim.agentGovernance` | `SCIM_AGENT_GOVERNANCE` | `false` | yes | Whether an Agent over SCIM carries the extension of `draft-kushwaha-scim-agent-governance-00`: the lifecycle state with its reason, the autonomy level, and when the agent is valid. **Off by default**, and nothing without `scim.agents`. The names are an individual Internet-Draft's and may change. [Governance over SCIM](scim.md#the-governance-of-an-agent). |
| `scim.authRealm` | `SCIM_AUTH_REALM` | `SCIM` | yes | The protection space named in every WWW-Authenticate challenge, and — for HTTP Digest and HOBA — a value that is hashed or signed OVER, so changing it invalidates every credential computed against the old one. |
| `scim.scopeRead` | `SCIM_SCOPE_READ` | `scim:read` | yes | The OAuth 2.0 scope an access token must carry to read at /scim/v2 — the first scope requirement anywhere in this service. |
| `scim.scopeWrite` | `SCIM_SCOPE_WRITE` | `scim:write` | yes | The scope needed to create, replace, patch, delete or bulk. |
| `scim.authBearer` | `SCIM_AUTH_BEARER` | `true` | yes | Whether an access token is accepted, as Bearer (RFC 6750) or — when it is bound — as DPoP (RFC 9449). |
| `scim.authBasic` | `SCIM_AUTH_BASIC` | `true` | yes | In development, any username with any password except the reserved "invalid", which is refused so that a 401 stays reachable; in product mode the password is verified. RFC 7644 section 2 DISCOURAGES this scheme in those words, and it is offered anyway because it is what a provisioning client most often meets. |
| `scim.authDigest` | `SCIM_AUTH_DIGEST` | `true` | yes | RFC 7616, with SHA-256, SHA-512-256 and MD5 offered in that order and the -sess variants accepted. |
| `scim.digestPassword` | `SCIM_DIGEST_PASSWORD` | `password!` | yes | The password every username shares for HTTP Digest — the same value KRB5_USER_PASSWORD defaults to, so that there is one fact to remember rather than two. It may be delivered as a file named by SCIM_DIGEST_PASSWORD_FILE. |
| `scim.digestNonceSeconds` | `SCIM_DIGEST_NONCE_SECONDS` | `300` | yes | How long a Digest nonce stays usable. After it a credential is refused with stale=true, which RFC 7616 section 3.3 says a client should retry with the same credentials rather than prompting a person — a path most hand-written clients have never run. |
| `scim.digestMd5` | `SCIM_DIGEST_MD5` | `false` | yes | Whether Digest offers and accepts MD5 beside SHA-256 and SHA-512-256. **Warning:** MD5 is collision-broken, and RFC 7616 keeps it for backward compatibility only. Off (the default since #182), an MD5 credential is refused naming this setting. **Development mode only**: refused on write in a product realm (`STS-CORE-0103`) and ignored where it is read (`STS-CORE-0106`). **Digest itself is never offered in product mode**, whatever `scim.authDigest` says: RFC 7616 needs the server to hold each password or its digest hash, product mode holds only a scrypt hash, and the shared `scim.digestPassword` is not a credential a deployment can offer. The 401 names that password only in development. |
| `scim.maxDigestNonces` | `SCIM_MAX_DIGEST_NONCES` | `2000` | yes | How many issued Digest nonces are remembered. Forgetting a live one does not re-open a replay — its nonce-count record goes with it, so a credential naming it is refused with stale=true. |
| `scim.authHoba` | `SCIM_AUTH_HOBA` | `true` | yes | HTTP Origin-Bound Authentication (RFC 7486), the signature-based scheme RFC 7644 section 2 names and the only one of the six with no shared secret in it. Also turns POST /.well-known/hoba/register on or off. |
| `scim.hobaMaxAgeSeconds` | `SCIM_HOBA_MAX_AGE_SECONDS` | `600` | yes | The max-age published in the HOBA challenge and enforced on the signature. |
| `scim.maxHobaChallenges` | `SCIM_MAX_HOBA_CHALLENGES` | `2000` | yes | How many issued HOBA challenges are remembered; a signature over a forgotten one is refused with a fresh challenge. |
| `scim.maxHobaSeen` | `SCIM_MAX_HOBA_SEEN` | `5000` | yes | How many accepted (kid, challenge, nonce) triples are remembered for replay detection. Expired ones go first; past the bound the oldest goes **with its challenge**, so a copied signature is refused rather than accepted twice. |
| `scim.authCookie` | `SCIM_AUTH_COOKIE` | `true` | yes | Whether the browser sign-on session this service already has — the one /authn/login creates and WS-Federation shares — authenticates a SCIM request. RFC 7644 section 2 names cookies explicitly. |
| `scim.authClientCert` | `SCIM_AUTH_CLIENT_CERT` | `true` | yes | Mutual TLS, the first scheme RFC 7644 section 2 names. It applies only where the request arrived over TLS with a certificate that VERIFIED against the client truststore (`/admin/tls/trust`), so on the main port only when global.https is on. A certificate this realm issued to an **application** may do only what that application's `oauthAllowedScope` declares: `scim:read` to read and `scim:write` to write, asked on every request (`STS-SCIM-0083`). A person's certificate — one this realm issued, or one from an outside certificate authority stored in `userCertificate` on that person's entry (#1061) — may read and write the directory. |

### SCIM client

The outbound SCIM client (#552): this service pushing a realm's people and
groups to a remote SCIM 2.0 service provider. Each client — its address,
credentials, scope and groups — is an application entry, configured on
Protocols → SCIM → **Clients**; these rows are what every client in a realm
shares. Both schedules are cluster scheduler jobs. [SCIM](scim.md#the-outbound-scim-client)
is the guide.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `scimClient.attempts` | `STS_SCIM_CLIENT_ATTEMPTS` | `8` | yes | How many times one change is tried before it becomes a dead letter on its client's dead-letter queue. Only a network failure, a timeout, 429, 500, 502, 503 and 504 are retried; anything else is a dead letter at once. |
| `scimClient.timeoutMs` | `STS_SCIM_CLIENT_TIMEOUT_MS` | `15000` | yes | How long one SCIM or token request may take. |
| `scimClient.backoffMs` | `STS_SCIM_CLIENT_BACKOFF_MS` | `10000` | yes | The first retry's delay, doubled each attempt after (full jitter); a longer `Retry-After` is honoured. A retry is sent by the `scim-client.deliver` sweep. |
| `scimClient.maxBackoffMs` | `STS_SCIM_CLIENT_MAX_BACKOFF_MS` | `3600000` | yes | The ceiling of the backoff, for one delivery's retries and for a client's pause alike. |
| `scimClient.leaseMs` | `STS_SCIM_CLIENT_LEASE_MS` | `300000` | yes | How long one node holds a delivery while it sends it before another node may take it over. |
| `scimClient.sweepS` | `STS_SCIM_CLIENT_SWEEP_S` | `15` | yes | How often the cluster scheduler job `scim-client.deliver` sends what is due: new changes and retries alike. |
| `scimClient.retentionS` | `STS_SCIM_CLIENT_RETENTION_S` | `604800` | yes | How long a delivery is kept: still unsent this long after it was queued, it becomes a dead letter; a sent or dead row is removed this long after it was queued. |
| `scimClient.maxRows` | `STS_SCIM_CLIENT_MAX_ROWS` | `200000` | yes | The most delivery rows kept per realm, every client together; the oldest finished rows go first. |
| `scimClient.concurrency` | `STS_SCIM_CLIENT_CONCURRENCY` | `4` | yes | How many deliveries one sweep sends at once. Changes to one user or group are never sent concurrently. |
| `scimClient.summaryS` | `STS_SCIM_CLIENT_SUMMARY_S` | `300` | yes | How often one realm's delivery count may be logged. A dead letter or a deferred delivery is a warning; a count with neither is written only at debug. |
| `scimClient.reconcileCheckS` | `STS_SCIM_CLIENT_RECONCILE_CHECK_S` | `60` | yes | How often the cluster scheduler job `scim-client.reconcile` asks which clients are due their scheduled reconciliation. |
| `scimClient.pageSize` | `STS_SCIM_CLIENT_PAGE_SIZE` | `100` | yes | The `count` asked for per page when a reconciliation lists a service provider's resources, lowered to its `filter.maxResults`, and halved on a `tooMany`. |
| `scimClient.etagRetries` | `STS_SCIM_CLIENT_ETAG_RETRIES` | `3` | yes | How many times a PUT, PATCH or DELETE refused as stale (412, or 400 `invalidVers`) re-reads the resource and tries again before it becomes a dead letter. |
| `scimClient.allowHttp` | `STS_SCIM_CLIENT_ALLOW_HTTP` | `false` | yes | **Development mode only.** On, an `http://` base URI or token endpoint is dialled; product mode refuses plain http whatever this says (RFC 7644 section 7.2 requires TLS). |
| `scimClient.skipTlsVerification` | `STS_SCIM_CLIENT_SKIP_TLS_VERIFICATION` | `false` | yes | **Warning — development mode only.** Sends to an https service provider without verifying its certificate, so personal data and the credential go to anybody who can intercept the connection. Ignored, and logged once (`STS-SCIMC-0027`), in product mode: give the client its CA certificates instead. |
| `scimClient.caFile` | `STS_SCIM_CLIENT_CA_FILE` | *(empty)* | yes | A file of PEM CA certificates trusted for every SCIM client's service provider and token endpoint, beside the public roots and each client's own CA certificates. |

### Roles

Who holds a role, and what requires one. **A role is not a group**: a group here
grants nothing, and holding a role is what an ISSUANCE is decided on. It is also
not the three *Admin console* roles, which are directory groups granting
`/admin` and nothing else. Both halves of a role — who holds one, and which
roles an application demands — are edited on `/admin/roles` and on the
application's own page rather than in a setting.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `roles.claim` | `STS_ROLES_CLAIM` | `true` | yes | When on, every OAuth 2.0 access token, OIDC ID Token, SAML 2.0 assertion and SAML 1.1 assertion names the roles its subject holds. The BUILT-IN roles are never carried — eight of them: `EVERYBODY` and `ALL_AUTHENTICATED_USERS` are true of almost every token this service issues, so carrying them would tell a relying party nothing it did not know from holding the token, and the two group-derived ones (`REMOTE_PEPS`, `XACML_USER`) say which of this service's own XACML endpoints the holder may reach, which is nobody else's business. |
| `roles.dynamicSelection` | `STS_ROLES_DYNAMIC_SELECTION` | `true` | yes | Whether a person signing in may choose dynamic selectable roles: in a realm that defines one, the sign-in page offers a *Choose roles for this sign-in* box, and ticking it shows the roles the person's eligibility policy permits. An application's `appDynamicRoleSelection` overrides it. Off, no role is offered and a token carries no dynamically selected role. See [Dynamic selectable roles](dynamic-roles.md). |
| `roles.claimName` | `STS_ROLES_CLAIM_NAME` | `roles` | yes | What the claim is called: the JWT member name, the SAML 2.0 Attribute Name and the SAML 1.1 AttributeName. |
| `authn.unauthenticatedSessions` | `STS_AUTHN_UNAUTHENTICATED_SESSIONS` | `false` | yes | Show a third button on `/authn/login` — **Continue without signing in** — that starts a session for somebody who declines to authenticate. The session is real: it has a cookie, it satisfies a flow already in progress, tokens can be issued on it, and it appears on `/admin/sessions` in a section of its own. What it records is `authenticated: false`, so an application requiring `ALL_AUTHENTICATED_USERS` refuses it and one requiring `EVERYBODY` does not — **the only place in this service where the difference between those two built-in roles is visible**. The person is the stable `anonymous` principal, which gets a directory entry like anybody else and can therefore hold configured roles too. **Off by default**, unlike `roles.enforceIssuance` beside it, because this one changes a SCREEN: enforcement on by default changes nothing for an unedited service, and a third button on every sign-in screen would change what every existing caller's user sees. Cancel is unchanged and still answers `access_denied` without creating anything. |
| `roles.enforceIssuance` | `STS_ROLES_ENFORCE_ISSUANCE` | `true` | yes | Whether this service ASKS before it issues anything. On, each of the nine kinds of issuance is a XACML request decided by the embedded PEP against a policy; off, nothing is asked and everything is allowed. **On by default costs nothing until an application is narrowed**: one that names no required role requires `EVERYBODY`, everybody holds `EVERYBODY`, and the answer is Permit — so the machinery is always running and always visible, and turning enforcement on for an application is narrowing a list rather than switching on a subsystem that has never run. Off is the way back if a policy edit locks something out. |
| `roles.maxRoles` | `STS_ROLES_MAX` | `200` | yes | How many role entries `ou=roles` will hold, per trust realm. |
| `roles.remotePepGroup` | `STS_ROLES_REMOTE_PEP_GROUP` | `remote-peps` | yes | The directory group whose members hold the built-in `REMOTE_PEPS` role, which is what `POST /xacml/pep/register`, `GET /xacml/pep/policies`, `POST /xacml/pep/heartbeat` and `POST /xacml/pip` require. A remote Policy Enforcement Point presenting a client certificate this service VERIFIED is somebody it can NAME; membership of this group is what makes them somebody it lets IN, and the two are kept apart on purpose — **the certificate says who and the group says whether**, so a perfectly valid certificate for the wrong common name is refused while being fully authenticated. Setting it to the empty string means nobody holds the role, which closes those four endpoints to every caller including a correctly configured PEP. |
| `roles.pivKeyRecoveryGroup` | `STS_ROLES_PIV_KEY_RECOVERY_GROUP` | `piv-key-recovery` | yes | The directory group whose members hold the built-in PIV_KEY_RECOVERY role (#1955), which the access-control policy requires, beside Admin Write, to recover another person's escrowed piv-key-management key (piv.keyEscrow). That key decrypts the person's mail, so nobody holds the role until an administrator adds them to the group. Empty lets nobody recover another person's key; the holder recovers their own on the portal. |
| `roles.agentSupervisorGroup` | `STS_ROLES_AGENT_SUPERVISOR_GROUP` | *(empty)* | yes | The directory group whose members are this realm's [Agent Supervisors](agent-governance.md#the-agent-supervisor), for example `agent-supervisors`. They supervise the agents on every host that names none of its own, and the agents on no host. A host that [names its own supervisors](agent-governance.md#a-hosts-own-agent-supervisors) (*Supervisors* on the host's page, or `supervisors` in `/admin-api/agent-hosts`) has them in place of the realm's for its agents. In the user portal they place and lift holds, suspend and resume an agent or a delegation, quarantine and release an agent, and do the periodic review, as the access-control policy allows. They have no access to the admin console. Notices of holds, of quarantine and of overdue reviews go to the host's supervisors, else the realm's, else the administrators. Empty is nobody: where a host names none either, the administrators do this and are told. |
| `roles.authzenPepGroup` | `STS_ROLES_AUTHZEN_PEP_GROUP` | `authzen-peps` | yes | The directory group whose members hold the built-in AUTHZEN_PEPS role, which is what the AuthZEN Authorization API under /access/v1 requires. |
| `roles.xacmlUserGroup` | `STS_ROLES_XACML_USER_GROUP` | `xacml-users` | yes | The same arrangement for the built-in `XACML_USER` role, which is what the three XACML endpoints proper require — `GET /xacml`, `POST /xacml/pdp` and `GET /xacml/policies`. **It is a SECOND group and not the same one**, because `/xacml/pep/*` publishes the documents this service enforces its own access with and `POST /xacml/pip` publishes a named person's directory attributes; one group granting both would make admitting a caller to the XACML surface proper silently admit it to those. A person is granted the role by being put in this group — one line on `/admin/ldap/directory` or one `ldapmodify` — and it takes effect on the very next request, because membership is resolved at decision time. Setting it to the empty string closes those three endpoints to everybody, which is how to take the XACML surface away without turning `xacml.enabled` off and losing the embedded issuance and access PEPs with it. `xacml.enforceAccess` is the other way, and it opens both sets at once. |

### TOTP MFA

RFC 6238 one-time passwords — the second factor a person enrols from
`/portal/mfa` or while spending an activation link, and the only credential
this service checks besides a Kerberos ticket. Drawn on **`/admin/totp`**,
under Protocols.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `totp.issuer` | `STS_TOTP_ISSUER` | *(empty)* | yes | The name an authenticator app shows beside the account — the `issuer` of the otpauth Key Uri Format, written both as a prefix on the label and as a parameter because older apps read one and newer ones the other. **Empty means this realm's own host**, with the realm id after it where there is one, which is deliberate: two realms of one process are two identity providers, and a phone showing two accounts with the same name beside them is a list nobody can use. |
| `totp.algorithm` | `STS_TOTP_ALGORITHM` | `SHA1` | yes | RFC 6238 section 1.2 defines all three and names HMAC-SHA-1 as the default. **LEAVE IT AT SHA1 UNLESS YOU ARE TESTING EXACTLY THIS.** Several widely used authenticator apps — Google Authenticator among them — IGNORE the `algorithm` parameter in the QR code and always compute SHA-1, so any other value produces a code that scans perfectly and then generates codes this service refuses, with nothing anywhere saying why. SHA-1 is not a weakness here: this is a keyed MAC over a counter, not a collision-resistant digest. Changing it affects NEW enrolments only — an existing secret is verified with the algorithm it was enrolled under, which is the one the app was told. |
| `totp.digits` | `STS_TOTP_DIGITS` | `6` | yes | Six is what every authenticator app shows and what RFC 4226 section 5.3 recommends; eight is defined and is worth setting only to find out what a client does with it. NEW enrolments only, for the reason the digest gives. |
| `totp.period` | `STS_TOTP_PERIOD` | `30` | yes | RFC 6238 section 4.1's time step X. Thirty seconds is the default and what every app assumes. NEW enrolments only. |
| `totp.window` | `STS_TOTP_WINDOW` | `1` (`0` in product) | yes | How many steps either side of now are accepted. RFC 6238 section 5.2 recommends at most one, which is the default and makes a code good for about ninety seconds. **This one IS live** and applies to every existing enrolment — how much a deployment forgives a phone with a drifting clock is a policy rather than something the QR code told the app. Zero demands a perfectly synchronised clock and is the setting to reach for when demonstrating what happens without one. In product mode the default is 0, so a code is good for one 30-second step. |
| `totp.secretBytes` | `STS_TOTP_SECRET_BYTES` | `20` | yes | RFC 4226 section 4 requirement R6 says at least 128 bits and recommends 160, which is the 20 bytes here and the length of an HMAC-SHA-1 key. Longer is allowed and is transcribed by hand by anybody who cannot scan the QR code — 20 bytes is already 32 base32 characters. |
| `totp.enrolmentTtlMinutes` | `STS_TOTP_ENROLMENT_TTL_MINUTES` | `10` | yes | How long a secret that has been SHOWN but not yet confirmed with a code stays available. It is held in memory and never written to the directory until a code proves the app really has it — an unconfirmed secret on somebody's entry would be a second factor they cannot produce, which is a lockout rather than a control. Ten minutes is long enough to find a phone and short enough that an abandoned enrolment does not sit in memory. |

Which of these affect only NEW enrolments, why `totp.window` applies to
everybody, why `totp.algorithm` should stay `SHA1`, and why switching TOTP off
in the authentication policy leaves existing enrolments in place are under
[The TOTP settings](#the-totp-settings-and-the-two-that-behave-differently-from-the-rest)
above.

### YubiKey OTP

A YubiKey OTP slot checked on this service. [YubiKey OTP](yubiotp.md) is the guide. Enrolment is off by default. Protocols → **YubiKey OTP** (`/admin/yubiotp`) draws all three rows; until #2049 the first two were in the *TOTP MFA* group and the import switch in *Devices*. There is no signature-algorithm setting: the OTP is AES-128-ECB of one 16-byte block, and a YK-VAL signature is HMAC-SHA1. The rows below do not change either.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `yubiotp.offered` | `STS_YUBIOTP_OFFERED` | `false` | yes | Whether a person may enrol a YubiKey OTP slot, and whether an administrator may assign one or a person may claim one. Off by default. A credential already held is still checked at the one-time-code step. The AES key stays on this service, so the sign-in is `amr` `otp` and never `hwk`. |
| `yubiotp.ykval` | `STS_YUBIOTP_YKVAL` | `false` | yes | Whether `GET` and `POST /wsapi/2.0/verify` check a YubiKey OTP for a client that signed the request (YK-VAL 2.0). Off by default, and the route then answers `OPERATION_NOT_ALLOWED`. On, the client id and the HMAC-SHA1 are checked in every mode, including development. No request is sent to YubiCloud. |
| `yubiotp.allowPlaintextImport` | `STS_YUBIOTP_ALLOW_PLAINTEXT_IMPORT` | `false` | yes | Whether an administrator may import a CSV of YubiKey OTP secrets in product mode. Off by default. Development mode accepts one regardless. The secrets are sealed when the file is accepted, and the file is not kept. |

### Backup codes

Recovery codes — the way back in when the second factor is not to hand. Drawn
on **`/admin/backup-codes`**, under Protocols.

**This is the only mechanism on that console that no specification defines.**
Everything else here implements somebody's document and can be checked against
it; there is no RFC for a recovery code. What every identity provider does
converges anyway — a handful of random strings, each accepted once — so the
decisions that are left are this service's own, and `common/backup_codes.ts`
argues each of them.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `backupCodes.count` | `STS_BACKUP_CODES_COUNT` | `10` | yes | How many codes are issued. Ten is what almost every identity provider settles on: enough that losing a printed copy of one does not end the account, few enough to fit on a card in a wallet. **A set is never topped up**: generating a new one replaces the old set whole. |
| `backupCodes.length` | `STS_BACKUP_CODES_LENGTH` | `10` | yes | Out of an alphabet of thirty-two, so ten characters is fifty bits — which is the number that matters rather than the length. |
| `backupCodes.pendingTtlS` | `STS_BACKUP_CODES_PENDING_TTL_S` | `900` | yes | A set of recovery codes is generated when somebody asks to see one and is stored only when they confirm they have kept it. This is how long the generated set waits for that confirmation — in memory, or sealed in the store where several processes share one. |
| `backupCodes.groupSize` | `STS_BACKUP_CODES_GROUP_SIZE` | `5` | yes | Purely presentational: `A2CDE-FGH3J` rather than `A2CDEFGH3J`, so that a person transcribing one does not lose their place. Every door strips the dashes and the spaces back out before comparing, so a code typed either way is the same code. Zero prints it unbroken. |

How a person generates a set, why it is shown once and stored hashed, and why
none of these rows invalidates an existing set are under
[The recovery code settings](#the-recovery-code-settings-nist-sp-800-63b-4s-look-up-secrets)
above. Two more things do not fit in a cell.

* **THE ALPHABET IS THE BASE32 CHARACTERS AND IS NOT SHARED WITH `totp.*`.**
  That one is base32 because the `otpauth` URI says so — an interoperability
  requirement. This one is the same thirty-two characters because none of them
  is confusable with another: no `0` beside `O`, no `1` beside `I`. A recovery
  code is the one credential here that somebody writes on paper and types back
  months later.
* **A CODE IS NEVER A FIRST FACTOR AND NEVER THE FACTOR A SIGN-IN ASKS FOR.**
  The screen asks for whichever mechanism the person is CONFIGURED for, and
  `/authn/backup-code` is reachable only as a link out of one of those two
  screens. Holding a set does not make a second factor required of anybody.

### WebAuthn

Security keys — W3C WebAuthn Level 3 over FIDO CTAP2 — as a second factor OR as
the only credential on an account. Drawn on **`/admin/webauthn`**, under
Protocols.

What a browser does with `navigator.credentials.create()` is decided almost
entirely by the options the relying party hands it, so these rows are how a
client author asks this service for a ceremony of a particular shape — with
`attestation: "none"`, say, or a discoverable credential.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `webauthn.enabled` | `STS_WEBAUTHN_ENABLED` | `true` | yes | Whether this service offers a WebAuthn ceremony at all — the two boxes on the sign-in screen, the enrolment on `/portal/keys`, and the `/authn/webauthn` screen itself. **Turning it off does NOT remove a key somebody already enrolled**, exactly as the authentication policy's TOTP row does not remove a shared secret. What it stops is new ceremonies. |
| `webauthn.rpName` | `STS_WEBAUTHN_RP_NAME` | `Iya-STS` | yes | The `rp.name` handed to the browser — what a person and their password manager see while deciding whether to create a credential, and what a platform authenticator stores beside it. It has NO security meaning: WebAuthn binds a credential to the RP ID and to nothing else. |
| `webauthn.rpId` | `STS_WEBAUTHN_RP_ID` | *(empty)* | yes | **Empty means the host this service was reached on**, which is almost always right. A value may only WIDEN it to a registrable domain suffix of that host — `example.com` when reached at `sts.example.com` — which is WebAuthn's own rule; anything else is refused here by name in the log, because a browser refuses it with an error indistinguishable from a hardware failure. **In development mode** the host is then used instead; **in product mode the ceremony is refused**. Widening it means every host under that suffix can assert these credentials. |
| `webauthn.allowedOrigins` | `STS_WEBAUTHN_ALLOWED_ORIGINS` | *(empty)* | yes | The origins a ceremony's clientDataJSON may carry, comma-separated. **Empty derives the one origin from the address this service was reached at** (which `global.publicBaseUrl` pins); set, the list is the whole answer. |
| `webauthn.u2fAppIds` | `STS_WEBAUTHN_U2F_APP_IDS` | *(empty: off)* | yes | The legacy FIDO U2F AppIDs (https URLs) whose security keys may be imported and used as a second factor, comma-separated. **Empty, the default, is the feature off.** See [Passkeys → Moving security keys from a U2F service](passkeys.md#moving-security-keys-from-a-u2f-service-the-appid-extension). |
| `webauthn.algorithms` | `STS_WEBAUTHN_ALGORITHMS` | `ML-DSA-87,ML-DSA-65,ML-DSA-44,ES384,RS256` | yes | `pubKeyCredParams`, in preference order, as JOSE names — by default five, `ML-DSA-87`, `ML-DSA-65`, `ML-DSA-44`, `ES384`, `RS256` (#2438; certain browsers on Windows are incompatible with `ES384`, so untick it where they are in use), and any of these may be named: RFC 9964's post-quantum `ML-DSA-44` (-48), `ML-DSA-65` (-49) and `ML-DSA-87` (-50); RFC 9864's fully specified `ESP256` (-9), `ESP384` (-51), `ESP512` (-52), `Ed25519` (-19) and `Ed448` (-53), whose curve is checked against the key; `ES256`, `ES384`, `ES512`, `EdDSA`; RFC 8812's `ES256K` (-47); `PS256`, `PS384`, `PS512`, `RS256`, `RS384`, `RS512`. An authenticator takes the first it supports. A credential whose algorithm was not offered is refused (section 7.1). A name outside that table is dropped with a warning rather than sent — offering an algorithm this service cannot verify produces a credential that enrols perfectly and then fails every assertion it is ever used for. SHA-1's `RS1` (-65535) is offered (last) and accepted only while `webauthn.insecureAlgorithms` is on; `webauthn.pqcOnly` narrows the request to ML-DSA. On the **Settings** tab of `/admin/webauthn` it is a checkbox and a number per algorithm, with a **Select all** switch that obeys those two settings; a save with none ticked is refused (`STS-ADMIN-0840`). The **Metadata** tab lists what is requested, in order. A passkey profile's `registrationAlgorithms` replaces this list for its people ([Authentication](authentication.md#the-passkey-policy)). |
| `webauthn.acceptRsa2048` | `STS_WEBAUTHN_ACCEPT_RSA2048` | `false` (`true` in development) | yes | Whether an RSA passkey, and a webauthn-attestation certificate, may be 2048 bits. On keeps RFC 8230's 2048, which is what Windows Hello and a TPM attestation key are, and is the development default. Off holds them to `keys.peerRsaMinBits` (3072 in product), the product default since 1.3.0. A key under 2048 bits is refused either way. This service's own keys are not covered. |
| `webauthn.insecureAlgorithms` | `STS_WEBAUTHN_INSECURE_ALGORITHMS` | `false` | yes | **Development mode only.** On, the broken passkey algorithms — SHA-1's `RS1` (-65535) — are requested (last) and accepted at registration and sign-in. Off, `RS1` is neither requested nor accepted, even where `webauthn.algorithms` names it, and a key enrolled with it is refused at sign-in (`STS-AUTHN-0294`). Product mode refuses to set it and ignores a stored value. Per realm. |
| `webauthn.clientLearning` | `STS_WEBAUTHN_CLIENT_LEARNING` | `false` | yes | On, a passkey registration that offered ML-DSA and failed in the browser with `NotSupportedError` is counted against its client — the browser and the system by family and major version, as the passkey ceremony rows name it (`Chrome 141 on macOS 15`) — and once `webauthn.clientLearningFailures` different people have failed that way from one client within `webauthn.clientLearningWindowHours`, with none succeeding, the realm stops offering ML-DSA to that client, as a configured `clientRules` row of the passkey policy does. A registration from it that asked for ML-DSA and succeeded, or clearing it on Directory → Policies → Passkey policy, removes the entry. Never applied where a classical passkey is not allowed. Off, nothing is counted and nothing learned is applied; what was learned is kept. Per realm. |
| `webauthn.clientLearningFailures` | `STS_WEBAUTHN_CLIENT_LEARNING_FAILURES` | `3` | yes | How many different people's registrations from one client must have asked for ML-DSA and failed with `NotSupportedError`, within the window and with none succeeding, before `webauthn.clientLearning` stops offering ML-DSA to it. A person counts once however often they try. 1 to 50. |
| `webauthn.clientLearningWindowHours` | `STS_WEBAUTHN_CLIENT_LEARNING_WINDOW_HOURS` | `168` | yes | The hours a failure counts for. Older failures are forgotten, and the scheduler job `passkeys.client-learning-sweep` removes entries whose failures all aged out; a client already learned stays learned until a registration from it succeeds or it is cleared. 1 to 2160. |
| `webauthn.postQuantumAllowCredentials` | `STS_WEBAUTHN_POST_QUANTUM_ALLOW_CREDENTIALS` | `narrow` | yes | Read only while the passkey policy requires a post-quantum passkey at sign-in, and only where the selected profile's `postQuantumAllowCredentials` is `realm`. `narrow` names only the person's post-quantum (ML-DSA) passkeys in the passkey step's `allowCredentials`; a person whose device holds only their classical one sees the platform's own "no passkey found" message. `list-and-refuse` names every passkey they hold and refuses a classical one after the ceremony (`STS-AUTHN-0356`) with a page saying the application requires a post-quantum passkey and where to add one — at the cost that the person may pick a passkey that will be refused. A person holding no post-quantum passkey is told before any ceremony either way. Per realm. |
| `webauthn.pqcAlongsideClassical` | `STS_WEBAUTHN_PQC_ALONGSIDE_CLASSICAL` | `false` | yes | On, a person may hold a classical passkey and a post-quantum (ML-DSA) passkey at once, on one authenticator where it can make both: each passkey is created in a lane the person chooses — classical (`webauthn.algorithms` without ML-DSA, `ES256` and `RS256` where that leaves none) or post-quantum (ML-DSA only) — with its own user handle and exclude list. The post-quantum one is shown as `<username>+ml-dsa`, later `<username>+ml-dsa-65`, which is never a sign-in name. `webauthn.maxKeysPerPerson` counts both. Refused while `webauthn.pqcOnly` is on (`STS-AUTHN-0353`). Off, every ceremony is as it was; a post-quantum passkey already held still signs in and no new one can be created. Per realm. |
| `webauthn.pqcOnly` | `STS_WEBAUTHN_PQC_ONLY` | `false` | yes | On, only the post-quantum passkey algorithms are requested — RFC 9964's `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` that `webauthn.algorithms` names, or all three where it names none — so a new passkey must be ML-DSA. Keys already enrolled with another algorithm go on signing in. Most authenticators support no ML-DSA yet. Per realm. |
| `webauthn.userVerification` | `STS_WEBAUTHN_USER_VERIFICATION` | `required` | yes | Whether the authenticator must verify the PERSON — a PIN, a fingerprint, a face — as well as prove possession. **THIS SERVICE ALSO ENFORCES IT**, as it does the algorithms offered and the RP ID: `required` is sent to the browser and the UV flag in the signed authenticator data is then checked. **It does not change what a session CLAIMS** — a passwordless sign-in still records `amr ["hwk"]` and `acr "1"`, because RFC 8176 has no value for *the authenticator verified the user* this service could honestly assert. |
| `webauthn.attestation` | `STS_WEBAUTHN_ATTESTATION` | `direct` | yes | How much the browser is asked to say about the authenticator. `direct` is the default because this is a debugging service and the attestation object is worth looking at; a deployment with no use for the model should send `none`. What is DONE with the statement is `webauthn.attestationPolicy`; a realm that demands a trusted statement asks for `direct` whatever this says. `enterprise` is asked only for an RP ID `webauthn.attestationEnterpriseRpIds` lists, and cannot be chosen while that list is empty (`STS-AUTHN-0500`). |
| `webauthn.attestationEnterpriseRpIds` | `STS_WEBAUTHN_ATTESTATION_ENTERPRISE_RP_IDS` | *(empty)* | yes | The RP IDs, comma-separated, for which a registration asks for `enterprise` attestation (WebAuthn Level 3 section 5.4.7), read only while `webauthn.attestation` is `enterprise`. Any other RP ID is asked for `direct`, and the ceremony's row and the key's attestation record say so. Only a statement from an enterprise request has its device serial read for the passkey policy's `enterpriseSerialAttribute`. It cannot be emptied while `enterprise` is chosen (`STS-AUTHN-0500`). Per realm. |
| `webauthn.attestationPolicy` | `STS_WEBAUTHN_ATTESTATION_POLICY` | `by-mode` | yes | What a registration's attestation statement must be (#105). `verify-if-present` verifies every statement in all eight WebAuthn Level 3 section 8 formats and refuses one that does not verify; its chain is checked against the anchors below and the FIDO Metadata Service's roots, a model MDS lists must chain to its roots, a model MDS reports compromised is refused, and revocation is consulted; `none`, self attestation and an unanchored chain are accepted as untrusted. `require-trusted` refuses anything that does not chain to an anchor — and so every synced passkey. `by-mode` is `verify-if-present` in product and `off` in development. **`off` verifies nothing — WARNING: a forged statement is recorded as the authenticator's — and is development only.** |
| `webauthn.attestationTrustAnchors` | `STS_WEBAUTHN_ATTESTATION_TRUST_ANCHORS` | *(empty)* | yes | Root certificates, as PEM, an attestation certificate may chain to beside the roots MDS lists for each model — a corporate TPM CA, a vendor's root, a test root. Nothing is shipped. |
| `webauthn.attestationEvidenceTsaUrl` | `STS_WEBAUTHN_ATTESTATION_EVIDENCE_TSA_URL` | *(empty)* | yes | Optional HTTPS RFC 3161 timestamp authority for RFC 4998 evidence records. When configured together with the TSA trust anchors below, newly registered, verified and trusted classical attestations are timestamped; the service refuses that registration if the TSA cannot provide a verifiable token. |
| `webauthn.attestationEvidenceTsaTrustAnchors` | `STS_WEBAUTHN_ATTESTATION_TSA_TRUST_ANCHORS` | *(empty)* | yes | PEM trust anchors used to verify RFC 3161 timestamp tokens. Set these together with the TSA URL; tokens are accepted only when the CMS signature, timestamp imprint, chain and critical `id-kp-timeStamping` purpose verify. |
| `webauthn.attestationEvidenceHashAlgorithm` | `STS_WEBAUTHN_ATTESTATION_HASH_ALGORITHM` | `sha256` | yes | Hash algorithm for new RFC 4998 records. Raising the setting to `sha384` or `sha512` triggers RFC 4998 hash-tree renewal into a new ArchiveTimeStampChain during the daily passkey report recount; new evidence records use the selected algorithm. |
| `webauthn.passkeyHistoryDays` | `STS_WEBAUTHN_PASSKEY_HISTORY_DAYS` | `400` | yes | How many days of passkey history a realm keeps (1 to 3660). The daily passkey report recount writes one row per realm per day — people by kind, passkeys by algorithm, lane and attestation algorithm, each named passkey profile's population — which the reports application reads as the [`passkeyHistory`](reporting.md#passkeyhistory) source; the same recount removes the rows older than this. |
| `webauthn.attestationAllowedAaguids` | `STS_WEBAUTHN_ATTESTATION_ALLOWED_AAGUIDS` | *(empty)* | yes | The authenticator models a key may come from, as AAGUIDs. Set, it **requires a trusted attestation** — an AAGUID is otherwise the authenticator's claim. |
| `webauthn.attestationMinCertificationLevel` | `STS_WEBAUTHN_ATTESTATION_MIN_CERTIFICATION` | `none` | yes | The least FIDO certification level (`L1` … `L3plus`) the model must hold, from MDS status reports; anything but `none` requires a trusted attestation from a model MDS lists. |
| `webauthn.attestationRequireFips` | `STS_WEBAUTHN_ATTESTATION_REQUIRE_FIPS` | `false` | yes | Refuse a model MDS does not report as FIPS 140 certified; requires a trusted attestation from a listed model. |
| `webauthn.attestationAllowSafetynet` | `STS_WEBAUTHN_ATTESTATION_ALLOW_SAFETYNET` | `false` | yes | Whether a verified `android-safetynet` statement may count as trusted. **WARNING**: Google shut the SafetyNet Attestation API down and the format is deprecated; off records it as untrusted. |
| `webauthn.attestationAndroidSoftwareKeys` | `STS_WEBAUTHN_ATTESTATION_ANDROID_SOFTWARE` | `false` | yes | Read an `android-key` statement's origin and purpose from the software- and hardware-enforced lists, not the hardware list alone. **WARNING**: a key only Android's software vouches for may have been made by malware. |
| `webauthn.timeoutMs` | `STS_WEBAUTHN_TIMEOUT_MS` | `60000` | yes | The `timeout` in the options handed to the browser. It is a HINT and clients may clamp it. The pending step this service holds expires on its own five-minute clock regardless, so a longer timeout buys a ceremony that succeeds in the browser and is then refused here. |
| `webauthn.authenticatorAttachment` | `STS_WEBAUTHN_ATTACHMENT` | `any` | yes | Which kind of authenticator may answer — `platform` (Touch ID, Windows Hello, a screen lock) or `cross-platform` (a roaming CTAP2 key over USB, NFC or BLE). `any` sends no preference at all, because the options dictionary has no value meaning one. It is a FILTER IN THE BROWSER and not a check here. |
| `webauthn.credProps` | `STS_WEBAUTHN_CRED_PROPS` | `true` | yes | Asks the browser to report whether the credential it made is actually discoverable. It is the only way to find out — `residentKey: "preferred"` may or may not produce one and nothing in the attestation says which. The answer is recorded beside the key and decides nothing. |
| `webauthn.primaryAllowed` | `STS_WEBAUTHN_PRIMARY_ALLOWED` | `true` | yes | Whether a passkey may sign somebody in ON ITS OWN — a passwordless sign-in — asked at the sign-in for every passkey alike (a passkey has no role since #1135), beside the authentication policy's `passkey` row; the named authentication policy an application names (`appAuthnPolicy`) can narrow it further at a browser sign-in. Off, passkeys still work as a second factor, and **no passkey signs anybody in without a password, including one registered while it was on**: a person with no password needs another way in before it is turned off. While it is on, a person with no password cannot remove their last passkey (`STS-AUTHN-0070`). |
| `webauthn.mfaAllowed` | `STS_WEBAUTHN_MFA_ALLOWED` | `true` | yes | Whether a passkey may be the second factor after a password, asked at the sign-in for every passkey alike, beside the authentication policy's `securityKey` row; the named authentication policy an application names (`appAuthnPolicy`) can narrow it further at a browser sign-in. While it and that row are on, holding any passkey is holding a second factor, so product mode's password-only doors refuse that person a bare password. With this and the authentication policy's TOTP row both off, this service offers no second factor at all, which is a supported configuration and is what it did before either existed. With this and `webauthn.primaryAllowed` both off, no new passkey can be registered (`STS-AUTHN-0531`). |
| `webauthn.maxKeysPerPerson` | `STS_WEBAUTHN_MAX_KEYS` | `10` | yes | How many security keys one person may hold. Several is the ordinary case and the specification expects it — an assertion NAMES the credential that produced it, so there is none of the ambiguity two shared secrets would have. It refuses the ENROLMENT and never an authentication. |

Which of these is enforced and which are only requests to the browser, why the
four policy rows refuse an enrolment and never an authentication, and how far
the RP ID may be widened are under
[The WebAuthn settings](#the-webauthn-settings-and-the-ceremony-settings-this-service-checks)
above.

### Group claim

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `groups.claim` | `STS_GROUPS_CLAIM` | `true` | yes | When on, every OAuth 2.0 access token, OIDC ID Token, SAML 2.0 assertion and SAML 1.1 assertion this service issues carries a claim naming the directory groups the person is a member of. |
| `groups.claimName` | `STS_GROUPS_CLAIM_NAME` | `groups` | yes | What the claim is called: the JWT member name, the SAML 2.0 Attribute Name and the SAML 1.1 AttributeName. `groups` is the conventional spelling and what most relying parties look for, but `roles` and a URI are both common and both worth being able to produce. |
| `groups.claimValue` | `STS_GROUPS_CLAIM_VALUE` | `cn` | yes | Whether each value is the group's common name (`developers`) or its whole DN (`cn=developers,ou=groups,dc=example,dc=com`). |
| `groups.claimFromMemberOf` | `STS_GROUPS_CLAIM_FROM_MEMBEROF` | `false` | yes | RETIRED ON 2026-12-19 AND IGNORED. A person's own memberOf is never believed: the directory keeps it from the groups that list them, no client may write it, and a groups claim carries the groups that list a person and nothing else. |
| `groups.claimMaxBytes` | `STS_GROUPS_CLAIM_MAX_BYTES` | `4096` | yes | The most the groups claim may take in an access token or ID Token, as the JSON of its values. Past it the claim becomes an OpenID Connect Core section 5.6.2 distributed claim pointing at `/oauth2/groups`; it is never cut short. UserInfo and SAML assertions always carry the whole list. `0` turns the cap off. |

### Audit log

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `audit.maxEvents` | `AUDIT_MAX_EVENTS` | `5000` | yes | How many audit events /admin/audit keeps before the oldest are dropped. What was dropped is COUNTED and shown, so a truncated log says it was truncated rather than implying the cap is all there ever was. |
| `audit.protocolCalls` | `AUDIT_PROTOCOL_CALLS` | `true` | yes | Whether every call into a protocol endpoint gets an audit event. |
| `audit.authenticationHistoryDays` | `AUDIT_AUTHENTICATION_HISTORY_DAYS` | `30` | yes | How many days of assessed sign-ins Recent sign-ins on the user portal lists for the signed-in person. Each realm sets its own, because the value is read in the ambient realm. The console's Authentication attempts tab on a person lists every attempt the audit log still holds and does not use this window. The log's own cap can still drop older rows. |

### Audit export

The page is [Audit export](admin-console.md#audit-export--adminaudit-export). Examples for each destination are on [Audit export destinations](audit-export.md). Every row but `auditExport.allowNone` takes effect on the next run of `audit.export`. That one is read once, at startup. A delivery failure leaves the audited operation's answer as it was.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `auditExport.enabled` | `AUDIT_EXPORT_ENABLED` | `true` | yes | Whether this process delivers its own audit events to the destinations configured on Audit export. Off leaves every destination's cursor where it is. A delivery failure never fails the operation that was audited. |
| `auditExport.localDatabase` | `AUDIT_EXPORT_LOCAL_DATABASE` | `true` | no | On, the default, the audit log this service keeps in its own store counts as an audit export target, so product mode starts with no destination enabled and does not report a gap. Only a PostgreSQL or MariaDB store keeps that log across a restart; with `persistence.mode` `ldif` or `memory` it is held in memory and lost when the process stops, and it still counts. Off, product mode does not start when audit export is off or no destination is enabled, unless `auditExport.allowNone` is on. See [When there is no destination](audit-export.md#when-there-is-no-destination). |
| `auditExport.allowNone` | `AUDIT_EXPORT_ALLOW_NONE` | `false` | no | Asked only when `auditExport.localDatabase` is off. Off, the default, product mode then does not start when audit export is off or no destination is enabled. On, the service starts and reports that gap. Development mode starts either way. Any enabled destination, including a file, is enough. See [Requiring a destination outside the service](audit-export.md#requiring-a-destination-outside-the-service). |
| `auditExport.intervalS` | `AUDIT_EXPORT_INTERVAL_S` | `5` | yes | How often the `audit.export` job delivers this process's new audit events. `0` turns the job off. Each destination has its own queue, so one slow destination does not hold the others. |
| `auditExport.batch` | `AUDIT_EXPORT_BATCH` | `50` | yes | How many events one destination is offered in one run of `audit.export`. What remains waits for the next run. |
| `auditExport.timeoutMs` | `AUDIT_EXPORT_TIMEOUT_MS` | `5000` | yes | How long one delivery attempt waits for a destination to accept it. A timeout holds that destination's cursor and retries later. It keeps the event. |
| `auditExport.budgetMs` | `AUDIT_EXPORT_BUDGET_MS` | `2000` | yes | How long one run may spend on one destination. What remains waits for the next run, so a slow destination cannot hold the job. |
| `auditExport.retryInitialMs` | `AUDIT_EXPORT_RETRY_INITIAL_MS` | `1000` | yes | How long a destination waits after its first delivery failure before the next attempt. Each further failure waits longer, up to the maximum retry delay. |
| `auditExport.retryMaxMs` | `AUDIT_EXPORT_RETRY_MAX_MS` | `300000` | yes | The longest a destination waits between delivery attempts while it is failing. The delay grows from the first retry delay up to this. |
| `auditExport.retryMaxPeriodMs` | `AUDIT_EXPORT_RETRY_MAX_PERIOD_MS` | `86400000` | yes | How long a failing destination is retried before the event at the head is counted permanently failed and the cursor moves past it. Up to one batch of events behind that one are counted the same way in that run, and the destination is tried again after the first retry delay. Delivery is at least once. |
| `auditExport.allowHttp` | `AUDIT_EXPORT_ALLOW_HTTP` | `false` | yes | Whether a webhook or Splunk HEC destination may use `http`. Development mode only, and ignored in product mode, where those destinations use `https`. Every such delivery is logged. Syslog TCP is a separate transport. |
| `auditExport.skipTlsVerification` | `AUDIT_EXPORT_SKIP_TLS_VERIFICATION` | `false` | yes | WARNING. Development mode only. On sends webhook, Splunk HEC and syslog TLS without verifying the certificate of whoever answers. Every such delivery is logged. In product mode it is ignored and cannot be set. Name a private CA in the CA file setting instead. |
| `auditExport.caFile` | `AUDIT_EXPORT_CA_FILE` | `` | yes | A PEM file of CA certificates a webhook, Splunk HEC or syslog TLS destination may chain to, beside node's own CA store. Empty uses node's store alone. A file that cannot be read refuses the delivery. |
| `auditExport.allowPrivateDestinations` | `AUDIT_EXPORT_ALLOW_PRIVATE_DESTINATIONS` | `false` | yes | Whether a destination may be a loopback, link-local or private address, including RFC 6598 carrier-grade NAT (`100.64.0.0/10`). Off, product mode refuses those, and development mode still allows loopback so a test listener works. Cloud metadata addresses are refused even when this is on. |
| `auditExport.fileRoots` | `AUDIT_EXPORT_FILE_ROOTS` | *(empty; `/usr/src/sts/data/audit-export,/var/log` in product)* | yes | Absolute directories a filesystem destination may write under, separated by commas. Empty allows any absolute path an administrator names. A destination saved with another path before the product default keeps working. A relative path, a path that climbs out of its directory, and a path outside these roots are refused. |
| `auditExport.redactKeys` | `AUDIT_EXPORT_REDACT_KEYS` | `password,secret,token,authorization,client_secret,assertion,access_token,refresh_token,id_token` | yes | Detail attribute names, separated by commas, removed from every exported event. Matching is case-insensitive. A destination may name more. Passwords, tokens and assertions are on the default list. |

### Delegation

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `delegation.enabled` | `STS_DELEGATION_ENABLED` | `true` | yes | Whether the user portal offers Who may act for you (`/portal/delegate`), where a person names who may act for them (`stsMayAct`, the `may_act` claim). On by default. Off hides that page and refuses the portal's own search and change requests; a party already named stays named and is still released as `may_act`. The cap on recorded acts stays `delegation.maxRecords`; this is not a switch for that audit. |
| `delegation.maxRecords` | `DELEGATION_MAX_RECORDS` | `2000` | yes | How many delegation acts /admin/delegation keeps before the oldest are dropped. An act is one exchange in which somebody acted on somebody else's behalf — a Kerberos S4U request or forwarded ticket, a WS-Trust OnBehalfOf or ActAs, an RFC 8693 token exchange — and REFUSED attempts are recorded too. What was dropped is COUNTED and shown. |
| `delegation.defaultSemantics` | `STS_DELEGATION_DEFAULT_SEMANTICS` | `delegation` | yes | What an act is when nothing else says: the request names no semantics (a token exchange without exchange_semantics), and neither the actor's entry nor the subject's carries a default. |
| `delegation.protectedGroups` | `STS_DELEGATION_PROTECTED_GROUPS` | *(empty)* | yes | Directory groups, by cn or DN, whose members are never delegated or impersonated, in any protocol — the common form of Active Directory's Protected Users. |
| `delegation.actorRole` | `STS_DELEGATION_ACTOR_ROLE` | `DELEGATION_ACTOR` | yes | The configured role a PERSON must hold to be the actor of a delegation or an impersonation — the actor_token's subject at a token exchange, the requester of a WS-Trust OnBehalfOf / ActAs. |
| `logout.anyUser` | `LOGOUT_ANY_USER` | `true` | yes | Whether `/logout` honours a `username` naming somebody other than whoever the session cookie names. **In development mode** it grants nothing that was not already true — no password is checked at any sign-in screen there, so becoming that person takes one request — and what it buys is a headless test. **In product mode it is ignored**: a sign-out may name only the signed-in caller, because otherwise an anonymous request could end anybody's sessions and revoke their tokens. Off, `/logout` acts only on the caller's own session and 403s a request that names another name; `/admin/logout` and `/admin-api/logout` are unaffected. |
| `logout.kerberosSignOut` | `LOGOUT_KERBEROS_SIGN_OUT` | `true` | yes | Whether a logout stamps a sign-out instant on the Kerberos principal, after which a `TGS-REQ` carrying a ticket whose `authtime` is earlier is refused KDC_ERR_TGT_REVOKED (20). It does NOT stop a service ticket already in a cache — accepting one never contacts the KDC. An `AS-REQ` still succeeds and does not lift the instant: the older tickets, renewals included, stay refused until the latest could still be valid. Off, the KDC behaves exactly as it did before this feature existed. While it is on, this service's own Kerberos sign-in refuses a service ticket from before the sign-out too. |
| `logout.ldapDisconnect` | `LOGOUT_LDAP_DISCONNECT` | `true` | yes | Whether a logout closes every connection to the embedded directory, 389 and 636 alike, whose bind DN names that person. RFC 4511 section 4.2 makes the bind the authorization state of a CONNECTION, so the connection is the session. Off, they are left alone and listed on `/logout` as untouched rather than hidden. |
| `logout.maxRows` | `LOGOUT_MAX_ROWS` | `500` | yes | How many live items `/logout` lists for one person. The cap is on what is DRAWN and offered as a checkbox, never on what a termination reaches — a global logout still ends all of them. |

### AuthZEN

[AuthZEN](authzen.md#configuration) is the guide to these settings;
`authzen.tokenExchange` is the one that changes how token exchanges are decided.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `authzen.enabled` | `STS_AUTHZEN_ENABLED` | `true` | yes | When on, the AuthZEN Authorization API answers under /access/v1. Off, its routes stay REGISTERED and answer 403: the feature is off, the URL is not wrong. |
| `authzen.callerAuthentication` | `STS_AUTHZEN_CALLER_AUTHENTICATION` | `mtls` | yes | mtls, the default: a client certificate this service VERIFIES against its client truststore, resolved to the directory entry that stores it (or the person it names, for one this service issued). bearer. |
| `authzen.resolveSubjectTypes` | `STS_AUTHZEN_RESOLVE_SUBJECT_TYPES` | `user` | yes | The subject.type values whose subject.id is a person in this realm's directory, comma-separated. For those the Policy Information Point answers the subject's roles and directory attributes, and they are AUTHORITATIVE: a caller cannot send them. |
| `authzen.batchEnabled` | `STS_AUTHZEN_BATCH_ENABLED` | `true` | yes | When on, POST /access/v1/evaluations answers several access evaluations in one request (section 7), and the metadata document names it. Off, the route answers 403 and the metadata leaves it out; /access/v1/evaluation is unaffected. |
| `authzen.maxEvaluations` | `STS_AUTHZEN_MAX_EVALUATIONS` | `64` | yes | The most items one POST /access/v1/evaluations may carry. Over it the whole batch is refused 400 before any item is decided: every item is a full decision on this service's thread, and an unbounded list is a way to spend it. |
| `authzen.maxBodyBytes` | `STS_AUTHZEN_MAX_BODY_BYTES` | `262144` | yes | The largest body POST /access/v1/evaluations accepts. Over it the whole batch is refused 400 before it is read. |
| `authzen.extAuthz` | `STS_AUTHZEN_EXT_AUTHZ` | `false` | yes | When on, the main listener answers the gRPC method envoy.service.auth.v3.Authorization/Check, which Envoy and other gateways call for each request they hold. Each check becomes one AuthZEN evaluation, named by the application's gateway rules (appExtAuthzRule), and is decided by the same policies. The gateway authenticates as an AuthZEN caller does. Off, the method answers UNIMPLEMENTED. |
| `authzen.extAuthzHoldCalls` | `STS_AUTHZEN_EXT_AUTHZ_HOLD_CALLS` | `false` | yes | When on, an agent's tool call that a gateway asks about and that a person has to approve is not refused: the person is asked, and the agent is told to send the call again (MCP 2026-07-28, "input required"). The approval is good for that call alone, once. An agent that speaks an older version of MCP is refused as before. |
| `authzen.extAuthzMaxMessageBytes` | `STS_AUTHZEN_EXT_AUTHZ_MAX_MESSAGE_BYTES` | `1048576` | yes | The largest message a gateway's check may be. It holds the checked request's headers and, where the gateway sends it, its body. Over it the check is refused and not read, so set the gateway's own body limit below this. |
| `authzen.signedMetadata` | `STS_AUTHZEN_SIGNED_METADATA` | `true` | yes | When on, /.well-known/authzen-configuration carries signed_metadata (AuthZEN 1.0 section 9.1): a JWT of the same members, iss the PDP identifier, signed with the realm's key as RFC 8414's metadata is (oauth2.signedMetadataAlgorithm, oauth2.signedMetadataCertificateHeader), and verifiable with the realm's JWKS. |
| `authzen.obligationsProfile` | `STS_AUTHZEN_OBLIGATIONS_PROFILE` | `true` | yes | The AuthZEN Obligations Profile (a draft). When on, an XACML obligation is handed to the PEP in context.obligations — and a Permit carrying one answers true — ONLY when the request's context.supported_obligations lists every obligation type in the answer; the metadata advertises supported_obligations. |
| `authzen.tokenExchange` | `STS_AUTHZEN_TOKEN_EXCHANGE` | `false` | yes | The AuthZEN Binding for OAuth 2.0 Token Exchange (a draft), with this service as the PDP another authorization server asks. When on, the binding's gate tuples (`audience`, `issue:<type>:token_exchange`), scope tuples (`protected_resource`) and authorization-detail tuples (one cell of a declared type, the exchange subject only) are decided by fixed conversion rules from the same delegation settings, issuance policy and, for a detail of an enforcing application, fine-grained authorization as a local RFC 8693 exchange; the subject gate may carry `context.issuance` (`token_lifetime` and `granted_scope`, which only narrow; this PDP never sends `audience` or `claims`); and the metadata advertises the token issuance capability. Off, those tuples are ordinary questions for the root policy. |
| `authzen.searchEnabled` | `STS_AUTHZEN_SEARCH_ENABLED` | `true` | yes | When on, the three AuthZEN searches answer under /access/v1/search (subject, resource, action), and the metadata names them. A search decides each candidate this service can name with the realm's root policy and answers the permitted ones: subjects are the realm's directory people, resources its applications, APIs and delegation relationships, actions the names the policy compares action-id with. |
| `authzen.searchMaxCandidates` | `STS_AUTHZEN_SEARCH_MAX_CANDIDATES` | `1000` | yes | The most candidates one search decides. Every candidate is a full decision on this service's thread; past the cap the rest are not decided and the answer's context.incomplete says the result is partial. |
| `authzen.searchPageSize` | `STS_AUTHZEN_SEARCH_PAGE_SIZE` | `50` | yes | How many results a search answers in one page when the request names no page.limit; page.next_token continues. |
| `authzen.returnReasons` | `STS_AUTHZEN_RETURN_REASONS` | `false` | yes | When on, a decision carries a context with the XACML decision, why, any advice, and the obligations that made a Permit false. Off by default: a reason tells a caller something about the policy, and decision alone is the answer either way. |
| `authzen.accessRequests` | `STS_AUTHZEN_ACCESS_REQUESTS` | `true` | yes | The AuthZEN Access Request and Approval Profile (a draft), with its callback companion. When on, a Deny whose XACML answer carries the advice urn:sts:xacml:advice:access-request answers false with context.access_request; a PEP submits it to POST /access/v1/access-requests, an approver named by the advice decides it in the portal or the console, and an approval presented on the next evaluation reaches the root policy as trusted facts. |
| `authzen.accessRequestDenialLifetimeS` | `STS_AUTHZEN_ACCESS_REQUEST_DENIAL_LIFETIME_S` | `600` | yes | The expires_at of a requestable denial and the lifetime of its binding_token: a submission after it is refused expired_denial and the PEP evaluates again. |
| `authzen.accessRequestLifetimeS` | `STS_AUTHZEN_ACCESS_REQUEST_LIFETIME_S` | `604800` | yes | A pending access request past this is expired, by the authzen.access-requests scheduler job and at every read. A finished one is kept a day longer for the PEP to read. |
| `authzen.accessRequestMaxApprovalS` | `STS_AUTHZEN_ACCESS_REQUEST_MAX_APPROVAL_S` | `86400` | yes | The ceiling of an approval's approved_until. The policy's advice (max-approval-seconds) and the requester's requested_until may each shorten it; neither lengthens it. |
| `authzen.accessRequestEmergencyS` | `STS_AUTHZEN_ACCESS_REQUEST_EMERGENCY_S` | `3600` | yes | An emergency access request — requested_access.emergency, where the policy's advice allows it, with a context.business_justification — is approved at once for at most this long, and its approvers are mailed to review it. |
| `authzen.accessRequestRetryAfterS` | `STS_AUTHZEN_ACCESS_REQUEST_RETRY_AFTER_S` | `30` | yes | The Retry-After the task status endpoint answers while a request is pending; a PEP waits at least this long before it asks again. |
| `authzen.accessRequestMaxPending` | `STS_AUTHZEN_ACCESS_REQUEST_MAX_PENDING` | `10000` | yes | The most access requests one realm holds pending; past it a submission is refused 503 until some are decided or expire. |
| `authzen.accessRequestMaxDenials` | `STS_AUTHZEN_ACCESS_REQUEST_MAX_DENIALS` | `100000` | yes | The most requestable denials one realm records by evaluation_id (#1204). Past it a new denial is not recorded, and is still requestable by its binding_token; the access request job removes a record a day after its window. |
| `authzen.accessRequestDisplay` | `STS_AUTHZEN_ACCESS_REQUEST_DISPLAY` | `false` | yes | The Access Request and Approval Profile's display hints (#1204): a requestable denial carries access_request.display and a Task Handle carries task.display, each a title and a description. |
| `authzen.accessRequestForm` | `STS_AUTHZEN_ACCESS_REQUEST_FORM` | `false` | yes | The Access Request and Approval Profile's hosted form (#1204): a requestable denial this realm recorded carries form_url, the portal page /portal/access-request, where the denial's subject signs in and submits the access request with a justification; the PEP that was denied gets that task back when it submits the same denial. |
| `authzen.accessRequestCatalogs` | `STS_AUTHZEN_ACCESS_REQUEST_CATALOGS` | `false` | yes | The AuthZEN Access Request Catalog Profile (#1204): a recorded requestable denial whose advice lists urn:sts:xacml:advice:access-request:entitlement values carries request_catalogs_url, its Catalogs Document and Catalog Endpoint answer the caller the denial was answered to, a submission must choose one of the entitlements in requested_access.entitlement, and the approval carries it to the policy as a trusted fact. |
| `authzen.accessRequestCatalogItemFields` | `STS_AUTHZEN_ACCESS_REQUEST_CATALOG_ITEM_FIELDS` | `false` | yes | The Catalog Item members of the AuthZEN Access Request Catalog Profile section 8 (#2022): an entitlement's risk_level and owner, from the advice's entitlement-risk and entitlement-owner (value\|text), and granted: true where the subject already holds a live approval of it asked by the same caller for the same tuple. Informational for the PEP, never a decision. Needs authzen.accessRequestCatalogs. |
| `authzen.accessRequestActor` | `STS_AUTHZEN_ACCESS_REQUEST_ACTOR` | `false` | yes | The AuthZEN Actor Delegation Profile (#1204): an access request's client.actor chain is verified against the caller's own credential (one link that is the caller itself, or the act chain of its own access token) and refused otherwise, and client.source is recorded. |
| `authzen.accessRequestActorRouting` | `STS_AUTHZEN_ACCESS_REQUEST_ACTOR_ROUTING` | `false` | yes | Approval routing by an actor (#2022): where a requestable denial's advice names approver-actor-owners, the owners of each application or service account of this realm that the request's verified client.actor chain names are approvers too. Needs authzen.accessRequestActor. |
| `authzen.accessRequestBulk` | `STS_AUTHZEN_ACCESS_REQUEST_BULK` | `false` | yes | The AuthZEN Bulk Access Requests Profile (#1204): a submission with items, each carrying its own denial, is checked item by item as a single one is, and answers one Task Handle whose status aggregates its items (partial when they finished differently) and whose items each carry their own result. |
| `authzen.accessRequestBulkCallbacks` | `STS_AUTHZEN_ACCESS_REQUEST_BULK_CALLBACKS` | `false` | yes | A callback on a bulk access request (#2022): held to the caller's registered URLs, and sent once no item is pending, for the aggregate status (partial when the items finished differently), with the bundle's Task Handle and its items. Needs authzen.accessRequestBulk. |
| `authzen.accessRequestMaxBulkItems` | `STS_AUTHZEN_ACCESS_REQUEST_MAX_BULK_ITEMS` | `16` | yes | The most items one bulk access request may carry (#1204). Each counts against authzen.accessRequestMaxPending. |
| `authzen.callbackAttempts` | `STS_AUTHZEN_CALLBACK_ATTEMPTS` | `5` | yes | How many times a finished access request's callback is sent, the first included (#1202). A network error, a timeout or an HTTP 5xx is tried again after authzen.callbackBackoffS, by the authzen.access-requests job. |
| `authzen.callbackBackoffS` | `STS_AUTHZEN_CALLBACK_BACKOFF_S` | `60` | yes | How long to wait after the first failed access request callback before the next attempt (#1202). Each later wait is twice the one before it, up to a day. |
| `authzen.externalPdp` | `STS_AUTHZEN_EXTERNAL_PDP` | `false` | yes | The AuthZEN Binding for OAuth 2.0 Token Exchange, direction B: before this authorization server issues an OAuth access token for an RFC 8693 exchange, it asks the external PDP named by authzen.externalPdpUrl. |
| `authzen.externalPdpUrl` | `STS_AUTHZEN_EXTERNAL_PDP_URL` | *(empty)* | yes | The absolute https address of the external PDP's POST /access/v1/evaluations. An administrator configures it, and a request cannot name it. |
| `authzen.externalPdpTimeoutMs` | `STS_AUTHZEN_EXTERNAL_PDP_TIMEOUT_MS` | `5000` | yes | How long to wait for the external PDP, in milliseconds. A timeout refuses the exchange. |
| `authzen.externalPdpClientCertFile` | `STS_AUTHZEN_EXTERNAL_PDP_CLIENT_CERT_FILE` | *(empty)* | yes | The PEM file this authorization server presents to the external PDP. Mutual TLS is the only mode, and the PDP admits the certificate as an AUTHZEN_PEPS caller. |
| `authzen.externalPdpClientKeyFile` | `STS_AUTHZEN_EXTERNAL_PDP_CLIENT_KEY_FILE` | *(empty)* | yes | The PEM file of the client certificate's private key. The file is read when the PDP is dialled. |
| `authzen.externalPdpCaFile` | `STS_AUTHZEN_EXTERNAL_PDP_CA_FILE` | *(empty)* | yes | An optional PEM file of CA certificates used instead of the default roots to verify the external PDP. Empty uses those roots. |

### User-Managed Access

[User-Managed Access](uma.md#configuration) is the guide to these settings;
`uma.enabled` is the switch.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `uma.enabled` | `STS_UMA_ENABLED` | `false` | yes | When on, the UMA 2.0 protection API answers under `/uma`, the token endpoint performs and advertises the `urn:ietf:params:oauth:grant-type:uma-ticket` grant, and `/.well-known/uma2-configuration` is served. Off by default: a new way in is something a realm turns on. |
| `uma.authorizationPolicy` | `STS_UMA_AUTHORIZATION_POLICY` | `uma-authorization` | yes | The name of the ou=policies entry that decides the REALM's layer of every UMA permission: which resource servers, clients and claim issuers may take part, and that a requesting party must be known. |
| `uma.ticketLifetimeS` | `STS_UMA_TICKET_LIFETIME_S` | `300` | yes | How long a permission ticket (Federated Authorization section 4) may be presented at the token endpoint. Every need_info, request_submitted and request_denied answer ROTATES the ticket, so a client that keeps asking never presents one older than this; a ticket is spent once across the cluster. |
| `uma.rptLifetimeS` | `STS_UMA_RPT_LIFETIME_S` | `600` | yes | How long a requesting party token lives. SHORT ON PURPOSE: an RPT's permission is what the owner allowed when it was issued, and a short life bounds how long a withdrawn share is still honoured by a resource server that does not introspect. |
| `uma.rptRefreshToken` | `STS_UMA_RPT_REFRESH_TOKEN` | `false` | yes | Whether the uma-ticket grant answers with a refresh token beside the RPT. OFF BY DEFAULT (rcbj's decision 4 on #1168): the Grant specification forbids an authorization assessment at refresh, this service re-decides every refresh, and an RPT that cannot be re-decided had better be short-lived instead. |
| `uma.pctLifetimeS` | `STS_UMA_PCT_LIFETIME_S` | `2592000` | yes | How long a persisted claims token (PCT) keeps the claims gathered about a requesting party for one client. A PCT is a handle stored by digest, bound to the client and the requesting party, revocable at /oauth2/revoke with token_type_hint=pct, and ended by a sign-out of everything. |
| `uma.partialRpt` | `STS_UMA_PARTIAL_RPT` | `true` | yes | When on (rcbj's decision 3 on #1168), a ticket asking several permissions of which some are granted and others refused is answered with an RPT carrying the granted subset — the Grant specification's partial-RPT option — and request_denied only when none is. |
| `uma.ownerAlfaEditing` | `STS_UMA_OWNER_ALFA_EDITING` | `false` | yes | When on, /portal/shared lets a resource owner edit their whole UMA document as ALFA, beside the share form. OFF BY DEFAULT (rcbj's decision 2 on #1168): a rule the form did not write is then drawn read-only as a custom rule. |
| `uma.requestingPartyAttributes` | `STS_UMA_REQUESTING_PARTY_ATTRIBUTES` | `uid,mail,memberOf` | yes | The attributes of a requesting party's directory entry the Policy Information Point answers for the resource OWNER's layer, comma-separated: what a person's own rule may read about a stranger. |
| `uma.pendingLifetimeS` | `STS_UMA_PENDING_LIFETIME_S` | `86400` | yes | How long a request_submitted request waits on /portal/shared for the owner's answer. Unanswered past it, the client's next poll is request_denied. |
| `uma.maxPendingPerOwner` | `STS_UMA_MAX_PENDING_PER_OWNER` | `50` | yes | The most requests waiting for one owner's answer at a time. Past it a further request_submitted is answered request_denied rather than queued: an unbounded queue is a way for a stranger to fill a person's portal. |
| `uma.maxOwnerPolicyBytes` | `STS_UMA_MAX_OWNER_POLICY_BYTES` | `262144` | yes | The largest XACML document a resource owner's policy may be, in bytes. A share that would take it past the bound is refused and the document left as it was. |
| `uma.maxOwnerRules` | `STS_UMA_MAX_OWNER_RULES` | `500` | yes | The most Rules a resource owner's document may hold: its own owner-self rule, one per share, and one per approval given. A share that would take it past the bound is refused. |
| `uma.maxResourcesPerOwner` | `STS_UMA_MAX_RESOURCES_PER_OWNER` | `1000` | yes | The most resources registered on one owner's behalf, across every resource server. A registration past it is refused: a resource server with a protection API token could otherwise register without bound in somebody's name. |
| `uma.maxResourceScopes` | `STS_UMA_MAX_RESOURCE_SCOPES` | `64` | yes | The most resource_scopes one registered resource may carry. A scope is a string and is never dialled: a scope description document the specification allows a scope to name is not fetched. |

### SPIFFE

**There is no setting that opens the SPIRE Server API.** Its TCP port is bound
as mutual TLS, always, because what comes out of that surface is a credential another service
will believe. Every method is authorized against SPIRE's own per-method table,
which `GET /spiffe` publishes in full. **The Workload API is deliberately not on
that list and must never be**: its specification says it MUST NOT authenticate a
caller, because a workload has no root of trust until that call gives it one.
What it lacks there is ATTESTATION, not authentication, and no mode changes it.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `spiffe.enabled` | `STS_SPIFFE_ENABLED` | `true` | yes | Whether the three SPIFFE surfaces answer. |
| `spiffe.trustDomain` | `STS_SPIFFE_TRUST_DOMAIN` | `example.org` | **restart**, and **settable on a REALM** — the process's authorities are generated at startup and every certificate they hold names this trust domain; a realm is created with SPIFFE off and builds its own when it is turned on | The trust domain this service is the issuing authority for: the authority part of every SPIFFE ID it mints, so spiffe://example.org/… by default. A realm created here is given **its own DNS domain** as its trust domain, the way it is given an entityID of its own. Set it on a realm to name that realm's trust domain outright. Once a realm's authorities are built the name is fixed, and a later change is reported as drift on `/admin/spiffe` rather than acted on. |
| `spiffe.x509KeyType` | `STS_SPIFFE_X509_KEY_TYPE` | `ec-p384` | **restart** — the X.509 authority is generated with this key type at startup | The key the trust domain's X.509 authority is generated with, and therefore the key type of every X509-SVID it signs. EC P-384 by default. SPIRE and the X509-SVID specification recommend P-256, which stays selectable. |
| `spiffe.jwtKeyType` | `STS_SPIFFE_JWT_KEY_TYPE` | `ec-p384` | **restart** — the JWT authority is generated with this key type at startup | The key the trust domain's JWT authority is generated with, which decides the `alg` of every JWT-SVID: ES256, ES384, ES512 or RS256. |
| `spiffe.caTtl` | `STS_SPIFFE_CA_TTL` | `86400` | **restart** — the authority certificate is issued for this long at startup | How long the X.509 authority's own certificate is valid. |
| `spiffe.svidTtl` | `STS_SPIFFE_SVID_TTL` | `3600` | yes | The default lifetime of an X509-SVID. A registration entry may name its own and that wins; this is what an entry with no `x509SvidTtl` gets. |
| `spiffe.jwtSvidTtl` | `STS_SPIFFE_JWT_SVID_TTL` | `300` | yes | The default lifetime of a JWT-SVID. Much shorter than the X.509 one on purpose and in both SPIRE and here: a JWT-SVID is a bearer credential — whoever holds it can present it — where an X509-SVID is bound to a private key. |
| `spiffe.refreshHint` | `STS_SPIFFE_REFRESH_HINT` | `300` | yes | The `spiffe_refresh_hint` published in the bundle: how often a consumer should come back for it. |
| `spiffe.svidSubject` | `STS_SPIFFE_SVID_SUBJECT` | `C=US,O=SPIRE` | yes | The X.501 subject written into every X509-SVID. The SPIFFE ID is in a URI subjectAltName and IS the identity; this is decoration, and it is SPIRE's own value by default so that an SVID from here looks like one from there. |
| `spiffe.caSubject` | `STS_SPIFFE_CA_SUBJECT` | `CN=iya-sts SPIFFE {kind} ({trustDomain}),O=iya-sts` | yes | The subject of a CA this service builds for SPIFFE itself — the self-signed fallback authority and every downstream CA. `{kind}` is `CA` or `downstream CA`. A realm under the certificate authority takes its Issuing CA's subject from `/admin/pki`. |
| `spiffe.retainedAuthorities` | `STS_SPIFFE_RETAINED_AUTHORITIES` | `4` | yes | How many authorities a rotation keeps published (self-signed X.509 and JWT), the new one included. At least 2. |
| `spiffe.agentSvidTtl` | `STS_SPIFFE_AGENT_SVID_TTL` | `0` | yes | The lifetime of an agent's X509-SVID from AttestAgent and RenewAgent. `0` means `spiffe.svidTtl`. |
| `spiffe.autoCreateEntries` | `STS_SPIFFE_AUTOCREATE_ENTRIES` | `true` | yes | THIS IS THE SETTING THAT MAKES SPIFFE PERMISSIVE. |
| `spiffe.requireSecurityHeader` | `STS_SPIFFE_REQUIRE_SECURITY_HEADER` | `true` | yes | The Workload Endpoint specification says a client MUST send `workload.spiffe.io: true` on every call and a server MUST refuse one without it. Off is development mode only: product always requires the header and refuses turning it off (#181). |
| `spiffe.trustLocalSocket` | `STS_SPIFFE_TRUST_LOCAL_SOCKET` | `true` | yes | A real SPIRE server trusts its private Unix socket outright — the access control is the socket's filesystem permissions — and a caller there is the `local` entity, which may do everything an admin may and two things an admin may not. In product mode the boundary is VERIFIED per connection: a 0600 socket in a private directory, and a caller whose kernel uid is the service's own. |
| `spiffe.adminIds` | `STS_SPIFFE_ADMIN_IDS` | *(empty)* | yes | SPIFFE IDs whose holders are administrators of the SPIRE Server API, separated by commas or spaces — SPIRE's own `admin_ids`, and like SPIRE's it needs NO registration entry behind it. |
| `spiffe.clockSkew` | `STS_SPIFFE_CLOCK_SKEW` | `60` | yes | How far out a caller's clock may be when its X509-SVID is checked for validity. |
| `spiffe.attestWorkloads` | `STS_SPIFFE_ATTEST_WORKLOADS` | `true` | yes | ON, a Workload API caller is answered with the registration entries whose selectors match what this service observed about it, which is what a real agent does. OFF (every entry to every caller) is DEVELOPMENT MODE ONLY. |
| `spiffe.acceptAssertedSelectors` | `STS_SPIFFE_ACCEPT_ASSERTED_SELECTORS` | `false` | yes | OFF by default, and it is the one setting here that is not attestation of any kind. DEVELOPMENT MODE ONLY: never believed in product, and refused there on write. |
| `spiffe.maxEntries` | `STS_SPIFFE_MAX_ENTRIES` | `500` | yes | How many entries may live under ou=spiffe. Past it a new one is REFUSED and the SVID request that would have created it is answered without one — the registry is a directory container and a container has a size, the same cap ou=applications has. |
| `spiffe.maxAgents` | `STS_SPIFFE_MAX_AGENTS` | `200` | yes | How many attested agents are held. The agent id comes off whatever the caller sent, so any caller can invent one; past the cap the oldest is dropped rather than the newest refused, because an agent that cannot attest is an agent that cannot do anything at all. |
| `spiffe.maxFederatedBundles` | `STS_SPIFFE_MAX_FEDERATED_BUNDLES` | `32` | yes | How many foreign trust domains' bundles are held. They are PASTED IN and never fetched — see /spiffe — so this bounds what an operator or the SPIRE Server API can add, not what any polling loop could accumulate. |
| `spiffe.joinTokenTtl` | `STS_SPIFFE_JOIN_TOKEN_TTL` | `600` | yes | A join token's lifetime when CreateJoinToken names none. |
| `spiffe.nodeAttestors` | `STS_SPIFFE_NODE_ATTESTORS` | `join_token` | yes | The node attestors AttestAgent accepts in this realm. Each is verified; a type not listed, or not one this server can verify, is refused with FAILED_PRECONDITION. |
| `spiffe.attestationChallengeTimeout` | `STS_SPIFFE_ATTESTATION_CHALLENGE_TIMEOUT` | `30` | yes | Seconds AttestAgent waits for a challenge_response once an attestor has challenged. |
| `spiffe.x509popMode` | `STS_SPIFFE_X509POP_MODE` | external_pki | yes | x509pop `mode`: external_pki verifies against `spiffe.x509popCaBundle`; spiffe against this realm's own SPIFFE bundle. |
| `spiffe.x509popCaBundle` | `STS_SPIFFE_X509POP_CA_BUNDLE` | (empty) | yes | PEM trust anchors for x509pop (SPIRE's ca_bundle_path). Empty refuses every x509pop agent. |
| `spiffe.x509popSpiffePrefix` | `STS_SPIFFE_X509POP_SPIFFE_PREFIX` | `/spire-exchange/` | yes | spiffe mode: the X509-SVID path must start with it. |
| `spiffe.x509popAgentPathTemplate` | `STS_SPIFFE_X509POP_AGENT_PATH_TEMPLATE` | (empty) | yes | SPIRE's agent_path_template; empty is SPIRE's default for the mode. Field references and sprig string/hash functions; other Go template syntax is refused. |
| `spiffe.x509popMaxIntermediates` | `STS_SPIFFE_X509POP_MAX_INTERMEDIATES` | `4` | yes | Most intermediates an x509pop attestation may carry. |
| `spiffe.x509popMaxRsaKeySize` | `STS_SPIFFE_X509POP_MAX_RSA_KEY_SIZE` | `8192` | yes | Largest RSA key accepted on any x509pop certificate. |
| `spiffe.x509popVerifyClientIp` | `STS_SPIFFE_X509POP_VERIFY_CLIENT_IP` | `false` | yes | The agent's address must be an IP SAN of its leaf. |
| `spiffe.x509popGroupTemplate` | `STS_SPIFFE_X509POP_GROUP_TEMPLATE` | (empty) | yes | Renders a `group:` selector when the result is in `spiffe.x509popAllowedGroups`. |
| `spiffe.x509popAllowedGroups` | `STS_SPIFFE_X509POP_ALLOWED_GROUPS` | (empty) | yes | The groups `spiffe.x509popGroupTemplate` may produce. |
| `spiffe.sshpopCertAuthorities` | `STS_SPIFFE_SSHPOP_CERT_AUTHORITIES` | (empty) | yes | SSH host CAs in authorized_keys form, one per line. Empty refuses every sshpop agent. |
| `spiffe.sshpopCanonicalDomain` | `STS_SPIFFE_SSHPOP_CANONICAL_DOMAIN` | (empty) | yes | The first principal must end in it; the Hostname is the principal without it. |
| `spiffe.sshpopAgentPathTemplate` | `STS_SPIFFE_SSHPOP_AGENT_PATH_TEMPLATE` | (empty) | yes | SPIRE's agent_path_template for sshpop. |
| `spiffe.sshpopVerifyClientIp` | `STS_SPIFFE_SSHPOP_VERIFY_CLIENT_IP` | `false` | yes | The agent's address must be in the certificate's source-address critical option. |
| `spiffe.allowWeakAttestation` | `STS_SPIFFE_ALLOW_WEAK_ATTESTATION` | *(on; off in product)* | yes | Whether the sshpop and tpm_devid node attestors accept a signature over SHA-1 and an RSA key under 2048 bits. A SPIRE agent whose SSH host key is RSA signs over SHA-1, so turn this on for it, or give the host an ECDSA or Ed25519 host key and certificate. |
| `spiffe.tpmDevidCaBundle` | `STS_SPIFFE_TPM_DEVID_CA_BUNDLE` | (empty) | yes | PEM anchors for tpm_devid DevID certificates. Empty refuses every tpm_devid agent. |
| `spiffe.tpmEndorsementCaBundle` | `STS_SPIFFE_TPM_ENDORSEMENT_CA_BUNDLE` | (empty) | yes | PEM anchors for TPM endorsement key certificates. Empty refuses every tpm_devid agent. |
| `spiffe.k8sPsatClusters` | `STS_SPIFFE_K8S_PSAT_CLUSTERS` | (empty) | yes | k8s_psat clusters as JSON: allow list, audience, apiServer, caFile, tokenFile, label keys. The bearer token is always a FILE; no apiServer means in-cluster. |
| `spiffe.httpChallengeAllowedDnsPatterns` | `STS_SPIFFE_HTTP_CHALLENGE_ALLOWED_DNS_PATTERNS` | (empty) | yes | Regular expressions a host name must match BEFORE it is resolved or dialled. Empty refuses every http_challenge agent (stricter than SPIRE). |
| `spiffe.httpChallengeRequiredPort` | `STS_SPIFFE_HTTP_CHALLENGE_REQUIRED_PORT` | `0` | yes | The one port allowed; 0 allows any. |
| `spiffe.httpChallengeAllowNonRootPorts` | `STS_SPIFFE_HTTP_CHALLENGE_ALLOW_NON_ROOT_PORTS` | `true` | yes | Off, only ports below 1024. |
| `spiffe.httpChallengeTofu` | `STS_SPIFFE_HTTP_CHALLENGE_TOFU` | `true` | yes | A host name attests once until its agent is deleted. |
| `spiffe.httpChallengeVerifyClientIp` | `STS_SPIFFE_HTTP_CHALLENGE_VERIFY_CLIENT_IP` | `false` | yes | The agent's address must be one its host name resolves to. |
| `spiffe.awsIidPartition` | `STS_SPIFFE_AWS_IID_PARTITION` | `aws` | yes | The partition for the assume-role ARN. |
| `spiffe.awsIidAssumeRole` | `STS_SPIFFE_AWS_IID_ASSUME_ROLE` | (empty) | yes | A role name assumed in each node's account. Access keys are never a setting — the SDK chain supplies them. |
| `spiffe.awsIidSkipBlockDevice` | `STS_SPIFFE_AWS_IID_SKIP_BLOCK_DEVICE` | `false` | yes | Skip the root-volume / first-interface attach-time check. |
| `spiffe.awsIidDisableInstanceProfileSelectors` | `STS_SPIFFE_AWS_IID_DISABLE_INSTANCE_PROFILE_SELECTORS` | `false` | yes | No iamrole: selectors, and no IAM call. |
| `spiffe.awsIidLocalValidAccountIds` | `STS_SPIFFE_AWS_IID_LOCAL_VALID_ACCOUNT_IDS` | (empty) | yes | Accounts exempt from the block device check. |
| `spiffe.awsIidAgentPathTemplate` | `STS_SPIFFE_AWS_IID_AGENT_PATH_TEMPLATE` | (empty) | yes | SPIRE's agent_path_template for aws_iid. |
| `spiffe.awsIidVerifyOrganization` | `STS_SPIFFE_AWS_IID_VERIFY_ORGANIZATION` | (empty) | yes | JSON: an AWS Organizations check, or an account list. |
| `spiffe.awsIidEksClusterNames` | `STS_SPIFFE_AWS_IID_EKS_CLUSTER_NAMES` | (empty) | yes | EKS clusters the instance must be a node of. |
| `spiffe.awsIidEndpoint` | `STS_SPIFFE_AWS_IID_ENDPOINT` | (empty) | yes | An endpoint every AWS client is pointed at instead. |
| `spiffe.gcpIitProjectIdAllowList` | `STS_SPIFFE_GCP_IIT_PROJECT_ID_ALLOW_LIST` | (empty) | yes | Projects allowed; required. |
| `spiffe.gcpIitAgentPathTemplate` | `STS_SPIFFE_GCP_IIT_AGENT_PATH_TEMPLATE` | (empty) | yes | SPIRE's agent_path_template for gcp_iit. |
| `spiffe.gcpIitUseInstanceMetadata` | `STS_SPIFFE_GCP_IIT_USE_INSTANCE_METADATA` | `false` | yes | Read the instance from Compute Engine for tag/label/metadata selectors. |
| `spiffe.gcpIitAllowedLabelKeys` | `STS_SPIFFE_GCP_IIT_ALLOWED_LABEL_KEYS` | (empty) | yes | Instance labels made selectors. |
| `spiffe.gcpIitAllowedMetadataKeys` | `STS_SPIFFE_GCP_IIT_ALLOWED_METADATA_KEYS` | (empty) | yes | Instance metadata made selectors. |
| `spiffe.gcpIitMaxMetadataValueSize` | `STS_SPIFFE_GCP_IIT_MAX_METADATA_VALUE_SIZE` | `128` | yes | Longest allowed metadata value. |
| `spiffe.gcpIitServiceAccountFile` | `STS_SPIFFE_GCP_IIT_SERVICE_ACCOUNT_FILE` | (empty) | yes | A service account key FILE; empty uses application default credentials. |
| `spiffe.gcpIitCertsUrl` | `STS_SPIFFE_GCP_IIT_CERTS_URL` | Google's | yes | Where Google publishes the identity-token certificates. |
| `spiffe.azureImdsTenants` | `STS_SPIFFE_AZURE_IMDS_TENANTS` | (empty) | yes | azure_imds tenants as JSON: tenantId, tokenAuth (a token FILE), allowed VM tags, subscriptions. No app secret is ever a setting. |
| `spiffe.azureImdsAgentPathTemplate` | `STS_SPIFFE_AZURE_IMDS_AGENT_PATH_TEMPLATE` | (empty) | yes | SPIRE's agent_path_template for azure_imds. |
| `spiffe.azureImdsAllowedMetadataDomains` | `STS_SPIFFE_AZURE_IMDS_ALLOWED_METADATA_DOMAINS` | `metadata.azure.com` | yes | Domains the attested document's signing certificate must name. |
| `spiffe.azureImdsTrustBundle` | `STS_SPIFFE_AZURE_IMDS_TRUST_BUNDLE` | (empty) | yes | Extra PEM roots beside the DigiCert roots SPIRE embeds. |
| `spiffe.azureImdsIntermediateHost` | `STS_SPIFFE_AZURE_IMDS_INTERMEDIATE_HOST` | `www.microsoft.com` | yes | The only host a CA Issuers URL may name. |
| `spiffe.azureImdsDiscoveryUrl` | `STS_SPIFFE_AZURE_IMDS_DISCOVERY_URL` | Microsoft's | yes | Where a tenant domain's ID is looked up. |
| `spiffe.workloadAttestors` | `STS_SPIFFE_WORKLOAD_ATTESTORS` | `unix` | yes | Workload attestors run for a Workload API Unix-socket connection and a SPIFFE Broker API process reference: unix, docker, k8s, systemd. Once per connection; every call checks the process is unchanged; a failing attestor refuses the connection. TCP callers are never attested. `systemd` needs the optional package `dbus-next`, and a realm naming it without that package refuses every connection. |
| `spiffe.workloadProcRoot` | `STS_SPIFFE_WORKLOAD_PROC_ROOT` | `/proc` | yes | Where a caller's process is read. A peer in another pid namespace is attested on its kernel uid and gid only. |
| `spiffe.unixDiscoverWorkloadPath` | `STS_SPIFFE_UNIX_DISCOVER_WORKLOAD_PATH` | `false` | yes | unix: add `path:` and `sha256:` for the caller's executable. |
| `spiffe.unixWorkloadSizeLimit` | `STS_SPIFFE_UNIX_WORKLOAD_SIZE_LIMIT` | `0` | yes | unix: 0 hashes any size, above 0 refuses a larger executable, -1 emits no `sha256:`. |
| `spiffe.dockerSocketPath` | `STS_SPIFFE_DOCKER_SOCKET_PATH` | `unix:///var/run/docker.sock` | yes | docker: the Engine API socket. |
| `spiffe.dockerApiVersion` | `STS_SPIFFE_DOCKER_API_VERSION` | (empty) | yes | docker: the Engine API version; empty is the Engine's default. |
| `spiffe.dockerPodmanSocketPath` | `STS_SPIFFE_DOCKER_PODMAN_SOCKET_PATH` | `unix:///run/podman/podman.sock` | yes | docker: the rootful Podman API socket, asked when a container's cgroup says `libpod` (#170). |
| `spiffe.dockerPodmanSocketPathTemplate` | `STS_SPIFFE_DOCKER_PODMAN_SOCKET_PATH_TEMPLATE` | `unix:///run/user/%d/podman/podman.sock` | yes | docker: the rootless Podman socket; `%d` is the uid of the container's `user-<uid>.slice`, exactly once. |
| `spiffe.dockerUseRootlessPodman` | `STS_SPIFFE_DOCKER_USE_ROOTLESS_PODMAN` | `false` | yes | docker: attest rootless Podman containers. **WARNING**: that socket is in the caller's own runtime directory and answers what the caller likes; pair its entries with `unix:uid` or `unix:user`. Off, a rootless container gets no docker selectors. |
| `spiffe.dockerSigstoreEnabled` | `STS_SPIFFE_DOCKER_SIGSTORE_ENABLED` | `false` | yes | docker: require a cosign image signature that verifies, with its Rekor bundle, and add SPIRE's `image-signature…` selectors. A signature that does not verify refuses the connection (#170). |
| `spiffe.dockerSigstorePublicKeyFiles` | `STS_SPIFFE_DOCKER_SIGSTORE_PUBLIC_KEY_FILES` | (empty) | yes | docker sigstore: cosign public key FILES (ECDSA, RSA, Ed25519, ML-DSA, SLH-DSA, composite). |
| `spiffe.dockerSigstoreTrustedRootFile` | `STS_SPIFFE_DOCKER_SIGSTORE_TRUSTED_ROOT_FILE` | (empty) | yes | docker sigstore: a pinned sigstore `trusted_root.json` FILE — Fulcio CAs, Rekor and CT log keys — used while TUF is off. |
| `spiffe.dockerSigstoreAllowedIdentities` | `STS_SPIFFE_DOCKER_SIGSTORE_ALLOWED_IDENTITIES` | (empty) | yes | docker sigstore: `issuer=subject` pairs a keyless signer must match (regular expressions where they hold one of SPIRE's characters, unanchored as cosign's). Empty admits no keyless signer. |
| `spiffe.dockerSigstoreSkippedImages` | `STS_SPIFFE_DOCKER_SIGSTORE_SKIPPED_IMAGES` | (empty) | yes | docker sigstore: repository digests attested without verification. |
| `spiffe.dockerSigstoreAllowedRegistries` | `STS_SPIFFE_DOCKER_SIGSTORE_ALLOWED_REGISTRIES` | (empty) | yes | docker sigstore: the registry hosts (and token realms, and blob redirect hosts) signatures are fetched from; the image names the registry, so none other is dialled. Empty refuses every registry. Docker Hub is `index.docker.io`. |
| `spiffe.dockerSigstoreRegistryAuthFile` | `STS_SPIFFE_DOCKER_SIGSTORE_REGISTRY_AUTH_FILE` | (empty) | yes | docker sigstore: a Docker `config.json` FILE of registry credentials; empty is anonymous. |
| `spiffe.dockerSigstoreSkipTlog` | `STS_SPIFFE_DOCKER_SIGSTORE_SKIP_TLOG` | `false` | yes | docker sigstore: skip the Rekor transparency log. **WARNING**: a signature never logged — a stolen key's, or a keyless one past its certificate — then verifies. |
| `spiffe.dockerSigstoreIgnoreSct` | `STS_SPIFFE_DOCKER_SIGSTORE_IGNORE_SCT` | `false` | yes | docker sigstore: do not require the keyless certificate's embedded SCT. **WARNING**: a Fulcio certificate never logged is then accepted. |
| `spiffe.dockerSigstoreIgnoreAttestations` | `STS_SPIFFE_DOCKER_SIGSTORE_IGNORE_ATTESTATIONS` | `false` | yes | docker sigstore: do not require in-toto attestations; off (SPIRE's default) refuses an image that has none. |
| `spiffe.dockerSigstoreTufUrl` | `STS_SPIFFE_DOCKER_SIGSTORE_TUF_URL` | `https://tuf-repo-cdn.sigstore.dev` | yes (per process) | docker sigstore: the TUF repository the trust root is refreshed from. |
| `spiffe.dockerSigstoreTufRootFile` | `STS_SPIFFE_DOCKER_SIGSTORE_TUF_ROOT_FILE` | (empty) | yes (per process) | docker sigstore: the TUF `root.json` FILE first trusted; empty turns TUF off. A refresh that fails keeps the last verified set. |
| `spiffe.dockerSigstoreTufRefreshS` | `STS_SPIFFE_DOCKER_SIGSTORE_TUF_REFRESH_S` | `86400` | yes (per process) | docker sigstore: how often the scheduler job `spiffe.sigstore-tuf-refresh` runs; 0 is off. |
| `spiffe.k8sKubeletReadOnlyPort` | `STS_SPIFFE_K8S_KUBELET_READ_ONLY_PORT` | `0` | yes | k8s: above 0, the pod list is read over plain HTTP on loopback. |
| `spiffe.k8sKubeletSecurePort` | `STS_SPIFFE_K8S_KUBELET_SECURE_PORT` | `0` | yes | k8s: the kubelet's secure port, dialled; 0 is its own 10250. |
| `spiffe.k8sNodeName` | `STS_SPIFFE_K8S_NODE_NAME` | (empty) | yes | k8s: the kubelet host; empty reads the next setting's variable, and with neither the kubelet is 127.0.0.1 checked for its chain only. |
| `spiffe.k8sNodeNameEnv` | `STS_SPIFFE_K8S_NODE_NAME_ENV` | `MY_NODE_NAME` | yes | k8s: the environment variable holding the node name. |
| `spiffe.k8sCertificateFile` | `STS_SPIFFE_K8S_CERTIFICATE_FILE` | (empty) | yes | k8s: client certificate FILE for the kubelet; empty uses a token. |
| `spiffe.k8sPrivateKeyFile` | `STS_SPIFFE_K8S_PRIVATE_KEY_FILE` | (empty) | yes | k8s: its private key FILE. |
| `spiffe.k8sUseAnonymousAuthentication` | `STS_SPIFFE_K8S_USE_ANONYMOUS_AUTHENTICATION` | `false` | yes | k8s: no token and no certificate. |
| `spiffe.k8sTokenFile` | `STS_SPIFFE_K8S_TOKEN_FILE` | (empty) | yes | k8s: bearer token FILE; empty is the in-cluster service account's. |
| `spiffe.k8sSkipKubeletVerification` | `STS_SPIFFE_K8S_SKIP_KUBELET_VERIFICATION` | `false` | yes | k8s: do not verify the kubelet's certificate (SPIRE's `skip_kubelet_verification`). **Development only** since #171: product mode ignores it (`STS-SPIFFE-0116`) and refuses to set it (`STS-CORE-0103`). |
| `spiffe.k8sKubeletCaFile` | `STS_SPIFFE_K8S_KUBELET_CA_FILE` | (empty) | yes | k8s: the kubelet's CA FILE; empty is the in-cluster `ca.crt`. |
| `spiffe.k8sMaxPollAttempts` | `STS_SPIFFE_K8S_MAX_POLL_ATTEMPTS` | `60` | yes | k8s: pod list reads before a missing container fails. |
| `spiffe.k8sPollRetryIntervalMs` | `STS_SPIFFE_K8S_POLL_RETRY_INTERVAL_MS` | `500` | yes | k8s: between those reads. |
| `spiffe.k8sDisableContainerSelectors` | `STS_SPIFFE_K8S_DISABLE_CONTAINER_SELECTORS` | `false` | yes | k8s: pod selectors only. |
| `spiffe.k8sEnableNamespaceLabels` | `STS_SPIFFE_K8S_ENABLE_NAMESPACE_LABELS` | `false` | yes | k8s: add `ns-label:` selectors from the API server. |
| `spiffe.maxJoinTokens` | `STS_SPIFFE_MAX_JOIN_TOKENS` | `256` | yes | Unspent, unexpired join tokens a realm holds. At the bound a NEW token is refused with RESOURCE_EXHAUSTED; a token already handed to an agent is never evicted. |
| `spiffe.maxPageSize` | `STS_SPIFFE_MAX_PAGE_SIZE` | `1000` | yes | The cap on `page_size` for every SPIRE Server API `List*` method. |
| `spiffe.maxRecordedConnections` | `STS_SPIFFE_MAX_RECORDED_CONNECTIONS` | `512` | yes (per process — a realm may not carry it) | How many mTLS connections are remembered so an X509-SVID is one authentication per connection rather than per call. |
| `spiffe.bundlePath` | `STS_SPIFFE_BUNDLE_PATH` | `/spiffe/bundle` | **restart** — the route is registered once, at startup, by `common/protocol_stack.ts`, in the route order | Where the trust bundle is published. A real federation partner is configured with this URL and polls it. |
| `spiffe.workloadSocketEnabled` | `STS_SPIFFE_WORKLOAD_SOCKET_ENABLED` | `true` | **restart** — the listener is bound when the process starts | Whether the Workload API is served on a Unix domain socket. ON by default because that is what SPIFFE_ENDPOINT_SOCKET means to every real client — go-spiffe, spiffe-helper, the SPIRE agent — so without it nothing connects unconfigured. |
| `spiffe.workloadSocket` | `STS_SPIFFE_WORKLOAD_SOCKET` | `/tmp/spire-agent/public/api.sock` | **restart** — the listener is bound when the process starts | Where that socket lives. SPIRE's own default path, so a client that was pointed at a SPIRE agent needs no change. |
| `spiffe.workloadPort` | `STS_SPIFFE_WORKLOAD_PORT` | `8092` | **restart** — the listener is bound when the process starts | The Workload API over TCP, which the Workload Endpoint specification permits (tcp://host:port) only where the network authenticates the source address, and which is how this is reached from another container or from a host that cannot share the socket. 0 turns it off and leaves the Unix socket alone. **In product mode the port is not bound unless `spiffe.workloadTcpSourceAuthenticated` is on** (`STS-SPIFFE-0120`, #166). An AWS cluster does not publish this port; a workload there runs a local agent ([SPIFFE](spiffe.md#a-workload-agent-beside-the-workload)). |
| `spiffe.workloadTcpSourceAuthenticated` | `STS_SPIFFE_WORKLOAD_TCP_SOURCE_AUTHENTICATED` | `false` | **restart**, and **settable on a REALM** — it decides whether the port is bound | **Product mode only.** Declares the SPIFFE Workload Endpoint specification's section 3 condition for TCP: that the network lets this server strongly authenticate a workload by its source IP address (a pod network with anti-spoofing, a host-only bridge). Without it product does not serve the Workload API over TCP; with it, a wildcard `spiffe.grpcHost` is still refused (`STS-SPIFFE-0121`) — name the address you vouch for. **WARNING**: every host that reaches the port from an address an entry selects (`peer:<address>`) is issued that entry's SVIDs, so an address that can be spoofed, shared behind a NAT or reassigned hands the identity to whoever holds it. Development serves TCP whatever this says. |
| `spiffe.serverPort` | `STS_SPIFFE_SERVER_PORT` | `8181` | **restart** — the listener is bound when the process starts | The SPIRE Server API — Entry, Agent, Bundle, SVID, TrustDomain and Debug — over gRPC. |
| `spiffe.serverSocketEnabled` | `STS_SPIFFE_SERVER_SOCKET_ENABLED` | `false` | **restart** — the listener is bound when the process starts | Whether the SPIRE Server API is also served on a Unix socket, which is where a real spire-server keeps its administrative API. |
| `spiffe.serverSocket` | `STS_SPIFFE_SERVER_SOCKET` | `/tmp/spire-server/private/api.sock` | **restart** — the listener is bound when the process starts | Where that socket lives when it is on. SPIRE's own default path, for the same reason the Workload API's is. |
| `spiffe.brokerPort` | `STS_SPIFFE_BROKER_PORT` | `0` | **restart**, and **settable on a REALM** — a realm's listener is bound when its SPIFFE is turned on | The SPIFFE Broker API (#170) over gRPC with mutual TLS on `spiffe.grpcHost`. A broker presents an X509-SVID naming it in `spiffe.brokers` and asks for the SVIDs of a workload it references — a process id or a Kubernetes pod — which this service attests. 0 binds nothing. |
| `spiffe.brokers` | `STS_SPIFFE_BROKERS` | *(empty)* | yes | The brokers: `<SPIFFE ID>=<types>` entries separated by spaces, the types from `pid`, `k8s` and `*`. Managed on `/admin/spiffe/brokers`. **WARNING**: the endpoint is TCP and a process id means something only on this host — allow `pid` only to a broker on it. |
| `spiffe.grpcHost` | `STS_SPIFFE_GRPC_HOST` | `0.0.0.0` | **restart**, and **settable on a REALM** — a realm's listeners are bound when its SPIFFE is turned on | The address every TCP gRPC listener binds — the Workload API's, the SPIRE Server API's and the SPIFFE Broker API's. 0.0.0.0 is every interface, which is what a container needs; 127.0.0.1 confines them to the machine this runs on. **THIS IS THE ROW THAT KEEPS TWO REALMS APART**: each takes an address of its own and keeps the ports, because the endpoint address is the only thing a SPIFFE client has to name a tenant with. A realm left on the wildcard collides with the default realm's listeners, and the refusal says so by name. |

### Shared Signals: SSF, CAEP and RISC

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `ssf.authBasic` | `STS_SSF_AUTH_BASIC` | `true` | yes | Whether the Shared Signals endpoints accept HTTP Basic. Development accepts any name with any password but `invalid`; product mode verifies it against the person's hashed `userPassword`. A Basic principal holds both the read and the write scope either way — turn this off to enforce `ssf.read` and `ssf.manage` for every caller. |
| `ssf.authClientCert` | `STS_SSF_AUTH_CLIENT_CERT` | `true` | yes | Whether the Shared Signals endpoints accept a receiver authenticated by its TLS client certificate, with no `Authorization` header, and publish `urn:ietf:rfc:8705` in `authorization_schemes`. Only a certificate this realm issued to an application, and which the application still holds, is taken; the receiver is that application, and it holds the scopes its `oauthAllowedScope` declares and its `SSF_READ` / `SSF_MANAGE` roles authorize. See [Shared Signals](shared-signals.md). |
| `ssf.internalReceivers` | `STS_SSF_INTERNAL_RECEIVERS` | `true` | **restart** — the three streams are seeded as ssf/ssf.ts is required and again as each realm is built, so turning this off in place would leave the streams that already exist and turning it on would create none | Whether this service seeds a Shared Signals stream for its OWN admin console, user portal and reports application (#1042), so that each takes delivery of every CAEP and RISC event — collecting them over RFC 8936 poll from this service's own /ssf/poll every ssf.internalPollMs (#771) — and draws what arrived at /admin/signals and /portal/signals; the reports application answers its own at GET /report-api/signals and draws no page of it (#1090). |
| `ssf.internalPollMs` | `STS_SSF_INTERNAL_POLL_MS` | `1000` | yes | How often this service's own admin console and user portal collect what their streams hold, over RFC 8936 poll from /ssf/poll (the ssf.internal-poll scheduler job), up to ssf.pollMaxEvents SETs to a request. |
| `ssf.announcementPollMs` | `STS_SSF_ANNOUNCEMENT_POLL_MS` | `5000` | yes | How often each open tab of the admin console, the user portal and the reports application asks its own API for announcements its receiver has taken in (#1086). |
| `ssf.announcementKeepS` | `STS_SSF_ANNOUNCEMENT_KEEP_S` | `60` | yes | How long each of this service's three receivers keeps an announcement it took in for its tabs to collect (#1086). A tab shows only what arrived after it signed in, so this is not how long a late tab can see one; it only has to outlast a tab's check interval and a slow poll. |
| `ssf.announcementMaxChars` | `STS_SSF_ANNOUNCEMENT_MAX_CHARS` | `500` | yes | The most characters a broadcast announcement may hold (#1086). It is plain text; a longer one is refused. |
| `ssf.maxStreams` | `STS_SSF_MAX_STREAMS` | `25` | yes | How many streams one RECEIVER — one authenticated owner — may hold in a trust realm. It was per realm until 2026-09-22 (#144), which let one receiver use up every other receiver's allowance. |
| `ssf.foreignPollS` | `STS_SSF_FOREIGN_POLL_S` | `30` | yes | How often the ssf.foreign-poll scheduler job polls every federation relationship whose partner's Shared Signals stream is a poll stream (RFC 8936) (#153, #373). |
| `ssf.foreignPollMaxEvents` | `STS_SSF_FOREIGN_POLL_MAX_EVENTS` | `50` | yes | The maxEvents this realm asks a federation partner for in one RFC 8936 poll. |
| `ssf.foreignPollMaxRounds` | `STS_SSF_FOREIGN_POLL_MAX_ROUNDS` | `5` | yes | How many polls one run makes while the partner says moreAvailable, before leaving the rest to the next run; one more acknowledges what the last received. |
| `ssf.foreignInboxMax` | `STS_SSF_FOREIGN_INBOX_MAX` | `500` | yes | The most Security Event Tokens from federation partners kept per realm, the oldest dropped first. |
| `ssf.foreignTimeoutMs` | `STS_SSF_FOREIGN_TIMEOUT_MS` | `10000` | yes | How long one request to a federation partner's Shared Signals — discovery, its token endpoint, stream management, a poll — may take. |
| `ssf.actOnSignalsInDevelopment` | `STS_SSF_ACT_ON_SIGNALS_IN_DEVELOPMENT` | `false` | yes | Do what the `signal-response` policy permits with a verified received signal in development mode too — the console, the portal and the reports application revoking their own client's tokens for the person named, and a federation partner's events ending sessions, blocking sign-ins or setting a device's compliance (#373). Product always does; an unverified signal is never acted on. |
| `ssf.signalsRevokeGrants` | `STS_SSF_SIGNALS_REVOKE_GRANTS` | `true` | yes | A verified CAEP or RISC event from a federation partner that the `signal-response` policy answers with `signal-revoke-grants` — by default a sign-in partner's `session-revoked`, `account-disabled`, `account-purged` and `credential-compromise` — revokes every GNAP grant the person approved and every OAuth grant, token and authorization code held for them; for a `session-revoked`, only what was issued on the sessions that partner started (#432). **Off**, the reaction is recorded as skipped and nothing is revoked: a compromised account at the partner then keeps the grants it gave here until they are revoked by hand. |
| `ssf.legacySubClaim` | `STS_SSF_LEGACY_SUB_CLAIM` | `false` | yes | DEVELOPMENT MODE ONLY: ignored in product mode where it is read (logged once, STS-CORE-0106), and turning it on there is refused (STS-CORE-0103). |
| `ssf.breakSetSignature` | `STS_SSF_BREAK_SET_SIGNATURE` | `false` | yes | DEVELOPMENT MODE ONLY: ignored in product mode where it is read (logged once, STS-CORE-0106), and turning it on there is refused (STS-CORE-0103). |
| `ssf.pushAllowHttp` | `STS_SSF_PUSH_ALLOW_HTTP` | `false` | yes | Push to an `http://` receiver, in development mode only; product refuses plain http whatever it says (`STS-SSF-0108`). This service's own receivers are exempt. |
| `ssf.pushSkipTlsVerification` | `STS_SSF_PUSH_SKIP_TLS_VERIFICATION` | `false` | yes | **Development only.** Push without verifying the receiver's certificate. Product ignores it (`STS-SSF-0109`) and refuses to set it (`STS-CORE-0103`). |
| `ssf.pushCaFile` | `STS_SSF_PUSH_CA_FILE` | `` | yes | A PEM file of CA certificates a receiver may chain to, beside node's store. |
| `ssf.pushTimeoutMs` | `STS_SSF_PUSH_TIMEOUT_MS` | `10000` | yes | How long to wait for a receiver to answer a push. Nothing is WAITING on it the way a browser waits on a federated sign-in, so it is longer than federation's — but it is still bounded, because a receiver that never answers would otherwise hold a socket and a queued event indefinitely. |
| `ssf.pushMaxResponseBytes` | `STS_SSF_PUSH_MAX_RESPONSE_BYTES` | `65536` | yes | How much of a receiver's answer to a push is read before the push counts as failed. |
| `ssf.pushRetries` | `STS_SSF_PUSH_RETRIES` | `0` | yes | How many times a failed push is tried again. `0` is what this service always did. Only a connection failure, a timeout, a 5xx or a 429 is retried — never a receiver's 400 refusal. |
| `ssf.pushRetryDelayMs` | `STS_SSF_PUSH_RETRY_DELAY_MS` | `1000` | yes | The wait before a retry, times the attempt number. |
| `ssf.pushConcurrency` | `STS_SSF_PUSH_CONCURRENCY` | `8` | yes | How many pushes one process makes at once; the rest wait in order. `0` removes the cap. **Per process, not per cluster**: N nodes of P processes push up to N×P× this at once. |
| `ssf.pushBacklog` | `STS_SSF_PUSH_BACKLOG` | `2000` | yes | How many pushes to one receiver may wait for a slot; each receiver has its own queue and a freed slot goes to them in turn, so a flood toward one delays no other. Past it the SET goes to the stream's dead-letter queue instead of being pushed. Per process, like the cap. |
| `ssf.deadStreamTimeoutS` | `STS_SSF_DEAD_STREAM_TIMEOUT_S` | `300` | yes | A push stream whose pushes have all failed for this long is declared **dead**: nothing more is pushed, its SETs go to its dead-letter queue, and one is pushed as a probe each period — a success revives it (so does `POST /admin-api/ssf/revive`). `0` turns it off. |
| `ssf.deadLetterRetentionS` | `STS_SSF_DEAD_LETTER_RETENTION_S` | `3600` | yes | How long an undeliverable SET is kept on its stream's dead-letter queue, with the reason, for inspection on `/admin/ssf` and counted on Monitoring → Shared Signals → Dead letters (`/admin/ssf/dead-letters`). |
| `ssf.deadLetterMaxPerStream` | `STS_SSF_DEAD_LETTER_MAX_PER_STREAM` | `1000` | yes | The most dead letters one stream keeps; past it the oldest is deleted. |
| `ssf.deadLetterSweepS` | `STS_SSF_DEAD_LETTER_SWEEP_S` | `60` | yes | How often each process deletes expired dead letters, probes due dead streams and logs **one** summary line of what could not be delivered — never a line per SET. |
| `ssf.enabled` | `STS_SSF_ENABLED` | `true` | yes | When on, the Shared Signals Framework endpoints under /ssf agree streams, deliver Security Event Tokens and receive them. On by default, like every other protocol family here. |
| `ssf.issuer` | `STS_SSF_ISSUER` | *(empty)* | yes | The `iss` of every SET this service transmits and of the transmitter configuration metadata. EMPTY means "this realm's base URL", which is the right answer almost always and is why it is the default — a receiver matches the `iss` of an arriving SET against the issuer it discovered, so the two have to be the same string and deriving both from the request is how they stay so. |
| `ssf.signingAlgorithm` | `STS_SSF_SIGNING_ALGORITHM` | `RS256` | yes | Which JWS algorithm every Security Event Token is signed with. It goes through the same signer every other JWT here does, so the whole table is available — RS256 and the PS/ES families, EdDSA, and the POST-QUANTUM ones: ML-DSA-44/65/87 (FIPS 204), SLH-DSA (FIPS 205) and the seven composite ML-DSA + traditional algorithms. |
| `ssf.setCertificateHeader` | `STS_SSF_SET_CERTIFICATE_HEADER` | `x5u` | yes | Whether a SECURITY EVENT TOKEN — SSF's own, CAEP's and RISC's, pushed or polled — names the certificate chain of the key that signed it. A receiver that cannot reach this service back can use only `x5c`. |
| `ssf.deliveryMethods` | `STS_SSF_DELIVERY_METHODS` | `urn:ietf:rfc:8935,urn:ietf:rfc:8936` | yes | Which of SSF's two delivery methods this transmitter will agree to, published in delivery_methods_supported and enforced at stream creation. |
| `ssf.defaultSubjects` | `STS_SSF_DEFAULT_SUBJECTS` | `ALL` | yes | Published as default_subjects, and it decides what an EMPTY subject list means: with ALL, a stream that names no subjects is about EVERYBODY, naming one narrows it to the named subjects, and removing the last one widens it back to everybody; with NONE it is about nobody until a subject is added. |
| `ssf.personStreamsSelfOnly` | `STS_SSF_PERSON_STREAMS_SELF_ONLY` | `true` | yes | A stream created with a person's own credential (an access token a client obtained for them, or their name and password over Basic) carries only events about that person, whatever its subject list and `ssf.defaultSubjects` say, and Add Subject naming anybody else is refused with 403. Off, such a stream is treated like a client's. |
| `ssf.applicationStreamScope` | `STS_SSF_APPLICATION_STREAM_SCOPE` | `active-sessions` | yes | A stream an application owns (its client credentials, GNAP key or certificate — not a person's token) carries a CAEP or RISC event about a person only while that person has an **active session on that application**: a live sign-on session it is a relying party of (OpenID Connect / OAuth client, SAML 2.0 or 1.1 service provider, WS-Federation relying party), or a live GNAP grant the person approved to it. The event that ends such a session still reaches it. Events with no subject, and events about an application, device or anything else that is not a person, are not filtered. Add Subject naming a person with no active session on the application is refused with 403. `all` is the behaviour before 1.2.0: every person in the realm. |
| `ssf.streamStatusOnCreate` | `STS_SSF_STREAM_STATUS_ON_CREATE` | `enabled` | yes | SSF does not say, so this is a choice and it is worth knowing which one was made: a stream here is ENABLED the moment it is created, which is the permissive answer this service gives everywhere. |
| `ssf.minVerificationInterval` | `STS_SSF_MIN_VERIFICATION_INTERVAL` | `60` | yes | Published on every stream configuration as min_verification_interval: how often this transmitter is willing to be asked for a verification event. |
| `ssf.verificationRateLimit` | `STS_SSF_VERIFICATION_RATE_LIMIT` | `false` | yes | OFF by default, and the pair with the row above is the point: this service PUBLISHES an interval and does not hold callers to it, so a receiver can verify as often as it likes while still seeing a realistic value in the stream configuration. |
| `ssf.criticalSubjectMembers` | `STS_SSF_CRITICAL_SUBJECT_MEMBERS` | *(empty)* | yes | Published as critical_subject_members: the members of a COMPLEX subject a receiver of this transmitter's events MUST understand. The seven SSF 1.0 section 3.3 defines are user, device, session, application, tenant, org_unit and group, and an additional member name may be listed too. |
| `ssf.eventsSupported` | `STS_SSF_EVENTS_SUPPORTED` | `https://schemas.openid.net/secevent/ssf/event-type/verification,https://schemas.openid.net/secevent/ssf/event-type/stream-updated` | yes | Which of SSF'S OWN TWO event types this transmitter will agree to deliver. It is not the whole offered list any more: SSF is a PIPE and the vocabularies over it have settings of their own, so CAEP's eight are governed by caep.eventsSupported and the two lists are unioned into the events_supported a receiver discovers and into the intersection with events_requested that becomes events_delivered. |
| `ssf.pushDelivery` | `STS_SSF_PUSH_DELIVERY` | `true` | yes | Whether this service may POST a Security Event Token OUT, to the delivery endpoint a receiver named on its stream. This was the SECOND outbound request in this service and a weaker case than federation's: RFC 8935 push IS the receiver telling the transmitter where to post, so the URL is caller-supplied by construction. ssf/ssf_http.ts argues it rather than citing federation. |
| `ssf.pushAllowedHosts` | `STS_SSF_PUSH_ALLOWED_HOSTS` | *(empty)* | yes | Host names this service will push to. EMPTY MEANS ANY, which is the default and the one deliberate looseness in the outbound path — it is what makes this usable for testing. |
| `ssf.inactivityTimeoutS` | `STS_SSF_INACTIVITY_TIMEOUT_S` | `0` | yes | SSF 1.0 section 8.1.1's `inactivity_timeout`: a stream whose receiver has made no management call about it (and, for a poll stream, no poll) for this long is dealt with as `ssf.inactivityAction` says. `0`, the default, is no timeout. It is off by default because a push receiver never calls back. |
| `ssf.inactivityAction` | `STS_SSF_INACTIVITY_ACTION` | `pause` | yes | `pause`, `disable` or `delete`. A pause or disable is announced with a stream-updated event before the stream stops. |
| `ssf.personStreamInactivityTimeoutS` | `STS_SSF_PERSON_STREAM_INACTIVITY_TIMEOUT_S` | `86400` | yes | The inactivity_timeout of a stream a PERSON owns (created with an access token issued for them, or their name and password) and collects by RFC 8936 poll — what a browser receiver makes — when neither its owning application nor ssf.inactivityTimeoutS sets one (#1094). |
| `ssf.personStreamInactivityAction` | `STS_SSF_PERSON_STREAM_INACTIVITY_ACTION` | `delete` | yes | What ssf.personStreamInactivityTimeoutS does to a person's idle poll stream (#1094). Delete, the default, frees the place it holds under ssf.maxStreams; the browser receiver makes a new one when the person comes back. |
| `ssf.verificationEveryS` | `STS_SSF_VERIFICATION_EVERY_S` | `0` | yes | Sends every enabled stream a transmitter-initiated verification event (no `state`) when it has had none for this long. `0` sends none on a schedule. |
| `ssf.streamMaintenanceSweepS` | `STS_SSF_STREAM_MAINTENANCE_SWEEP_S` | `60` | yes | How often the `ssf.stream-maintenance` scheduler job applies the two settings above. |
| `ssf.maxSubjectsPerStream` | `STS_SSF_MAX_SUBJECTS_PER_STREAM` | `100` | yes | How many subjects one stream may name before Add Subject is refused. Same reasoning as the row above. |
| `ssf.maxQueuedEvents` | `STS_SSF_MAX_QUEUED_EVENTS` | `200` | yes | How many undelivered SETs one stream holds. Past it the OLDEST is dropped and the stream's log says so — not the newest, because a receiver that has stopped reading most wants what has happened lately, and a queue that refused new events would make a transmitter stop recording because a receiver stopped listening. |
| `ssf.pollMaxEvents` | `STS_SSF_POLL_MAX_EVENTS` | `20` | yes | The most SETs one RFC 8936 poll returns, whatever the receiver's maxEvents asked for. The response says moreAvailable so a receiver knows to come back — a client that ignores that member and assumes one poll drains the queue is a common enough defect to be worth being able to produce on demand: set this to 1. |
| `ssf.maxReceivedEvents` | `STS_SSF_MAX_RECEIVED_EVENTS` | `200` | yes | How many delivered SETs each of this service's own receivers (the console's, the portal's and the reports application's) keeps in its inbox, per realm; the oldest are dropped past this. |
| `ssf.maxStreamLogEntries` | `STS_SSF_MAX_STREAM_LOG_ENTRIES` | `200` | yes | How many lines of its own history a stream keeps for /admin/ssf. It is prose for a person and nothing reads it back; the cap exists because a stream nobody deletes would otherwise grow without bound in a process that never restarts. |
| `ssf.authScopeRead` | `STS_SSF_AUTH_SCOPE_READ` | `ssf.read` | yes | This service's name for the scope that reads a stream configuration, its status or the poll queue. The default is the CAEP Interoperability Profile name ssf.read, which is always accepted even when this is renamed. |
| `ssf.authScopeWrite` | `STS_SSF_AUTH_SCOPE_WRITE` | `ssf.manage` | yes | This service's name for the scope that creates, updates or deletes a stream, adds or removes a subject, changes a status or asks for a verification event. |
| `ssf.receiveRequireSignature` | `STS_SSF_RECEIVE_REQUIRE_SIGNATURE` | `false` | yes | OFF by default, which is this service's ordinary posture and is exactly right for a debugger: an event whose signature fails is ACCEPTED and reported as failing, so a person can see what arrived and why it did not verify. |
| `caep.enabled` | `STS_CAEP_ENABLED` | `true` | yes | When on, this transmitter offers CAEP's eight session event types, tracks the CAEP state of every session it holds, and reports both on /admin/caep-sessions. |
| `caep.autoEmit` | `STS_CAEP_AUTO_EMIT` | `true` | yes | THE SETTING THAT CHANGES WHAT THIS SERVICE IS. With it on, a sign-in emits session-established, an authorization request answered from a session that already existed emits session-presented, and a sign-out emits session-revoked — on every stream that asked for the type and whose subjects cover that session, with nobody having typed anything. |
| `caep.autoEmitTypes` | `STS_CAEP_AUTO_EMIT_TYPES` | `session-established,session-presented,session-revoked,credential-change,assurance-level-change,token-claims-change,risk-level-change,device-compliance-change` | yes | The SHORT NAMES of the CAEP events this service emits by itself, out of the eight acts it can actually observe. |
| `caep.eventsSupported` | `STS_CAEP_EVENTS_SUPPORTED` | `session-revoked,session-established,session-presented,token-claims-change,credential-change,assurance-level-change,device-compliance-change,risk-level-change` | yes | Which of CAEP's eight this transmitter will agree to deliver, unioned with ssf.eventsSupported into the events_supported a receiver discovers. |
| `caep.assuranceNamespace` | `STS_CAEP_ASSURANCE_NAMESPACE` | `NIST-AAL` | yes | Which scale an assurance-level-change event's levels are on, when the caller does not say. CAEP makes `namespace` REQUIRED on that event and the reason is that the event is useless without it: "aal2" means nothing until you know it is NIST's. |
| `caep.defaultRiskLevel` | `STS_CAEP_DEFAULT_RISK_LEVEL` | `MEDIUM` | yes | What a risk-level-change event says when the caller does not. LOW, MEDIUM or HIGH, UPPER CASE — which is CAEP's own spelling and is the opposite of the complex subject's lower-case member names, a difference that catches everybody once. |
| `caep.reasonLanguage` | `STS_CAEP_REASON_LANGUAGE` | `en` | yes | The BCP 47 tag this service keys its reason messages under. Those two members are OBJECTS keyed by a language tag rather than strings, which is the commonest mistake in the whole profile — a receiver indexing by language reads nothing from a string and reports no error — so this service always sends the object shape and this is the key it uses. |
| `caep.includeReasons` | `STS_CAEP_INCLUDE_REASONS` | `true` | yes | Whether an automatically emitted event carries the two reason members saying why. Both are optional in CAEP, so turning this off is how a receiver that assumes a reason is always there gets to fail in a test rather than in production. |
| `caep.maxSessionsTracked` | `STS_CAEP_MAX_SESSIONS_TRACKED` | `200` | yes | How many sessions the CAEP register holds before the oldest is dropped. The register is what /admin/caep-sessions draws and it outlives the SESSION it describes on purpose — a revoked session is gone from the session store and its row is the only remaining evidence that it was revoked at all, which is the question that page exists to answer. |
| `caep.eventsPerSession` | `STS_CAEP_EVENTS_PER_SESSION` | `25` | yes | How many recent events a CAEP register row lists; the per-type counts beside it never forget. |
| `caep.historyPerSession` | `STS_CAEP_HISTORY_PER_SESSION` | `10` | yes | How many credential changes a CAEP row keeps. |
| `caep.omitEventTimestamp` | `STS_CAEP_OMIT_EVENT_TIMESTAMP` | `false` | yes | THE DELIBERATE DEFECT FOR THIS PROFILE, and the one that is not a defect at all — which is what makes it worth having. `event_timestamp` is OPTIONAL in CAEP 1.0 section 2, so an event without one is perfectly conforming, and every receiver that assumes it is there breaks on a transmitter that omits it. |
| `risc.eventsPerAccount` | `STS_RISC_EVENTS_PER_ACCOUNT` | `25` | yes | How many recent events a RISC register row lists. |
| `risc.historyPerAccount` | `STS_RISC_HISTORY_PER_ACCOUNT` | `10` | yes | How many credential-compromise and identifier-change records a RISC row keeps, each. |
| `risc.enabled` | `STS_RISC_ENABLED` | `true` | yes | When on, this transmitter offers RISC's fourteen account event types, tracks the RISC state of every account it has been told anything about, and reports both on /admin/risc-accounts. |
| `risc.autoEmit` | `STS_RISC_AUTO_EMIT` | `true` | yes | With it on, a person deleted from the directory emits account-purged, `active` going false or true emits account-disabled or account-enabled, and a changed mail or telephone number emits identifier-changed — on every stream that asked for the type and covers that account, with nobody having typed anything. |
| `risc.autoEmitTypes` | `STS_RISC_AUTO_EMIT_TYPES` | `account-purged,account-disabled,account-enabled,identifier-changed,identifier-recycled,account-credential-change-required,recovery-information-changed,recovery-activated,credential-compromise,opt-out-initiated,opt-out-cancelled,opt-out-effective,opt-in` | yes | The SHORT NAMES of the RISC events this service emits by itself, out of the fourteen acts it can observe (every one since 2026-09-26, #164). |
| `risc.recycleWindowDays` | `STS_RISC_RECYCLE_WINDOW_DAYS` | `365` | yes | How long after an account released an email address or phone number another account taking it is reported as RISC `identifier-recycled` (#146). Bounded by `risc.maxAccountsTracked` too. `0` reports nothing. |
| `risc.optOutDelayHours` | `STS_RISC_OPT_OUT_DELAY_HOURS` | `24` | yes | How long an account holder's opt-out on `/portal/signals` stays in `opt-out-initiated` before the `risc.opt-out-effective` scheduler job makes it effective (RISC section 2.8, #146). |
| `risc.eventsSupported` | `STS_RISC_EVENTS_SUPPORTED` | `account-credential-change-required,account-purged,account-disabled,account-enabled,identifier-changed,identifier-recycled,credential-compromise,opt-in,opt-out-initiated,opt-out-cancelled,opt-out-effective,recovery-activated,recovery-information-changed,sessions-revoked` | yes | Which of RISC's fourteen this transmitter will agree to deliver, unioned with ssf.eventsSupported and caep.eventsSupported into the events_supported a receiver discovers. |
| `risc.subjectFormat` | `STS_RISC_SUBJECT_FORMAT` | `iss_sub` | yes | WHICH RFC 9493 FORMAT this service composes an account subject in — iss_sub, email, account, opaque, uri, did, phone_number or aliases (an iss_sub and, where there is one, an email); a format the person's entry holds no real value for is sent as iss_sub — and it is the most consequential setting in this group. |
| `risc.honourOptOut` | `STS_RISC_HONOUR_OPT_OUT` | `true` | yes | RISC section 2.8 gives an account three opt-out states, and the middle one exists to stop a hijacker silencing the events that would report them: opt-out-initiated KEEPS EXCHANGING for a while. |
| `risc.googleSubjectType` | `STS_RISC_GOOGLE_SUBJECT_TYPE` | `false` | yes | THE DELIBERATE DEFECT FOR THIS PROFILE, and it is the one the specification itself names. RISC 1.0 section 3.1 records that Google's production RISC transmitter spells the subject identifier's discriminator `subject_type` rather than `format`, says the usage is deprecated and that new services MUST NOT use it. |
| `risc.reasonLanguage` | `STS_RISC_REASON_LANGUAGE` | `en` | yes | The BCP 47 tag this service keys the two reason members under on a credential-compromise event, which is the only one of the fourteen that has them. |
| `risc.includeReasons` | `STS_RISC_INCLUDE_REASONS` | `true` | yes | Whether a credential-compromise event carries the two reason members. Both are optional, so turning this off is how a receiver that assumes a reason is always there gets to fail in a test rather than in production. |
| `risc.omitEventTimestamp` | `STS_RISC_OMIT_EVENT_TIMESTAMP` | `false` | yes | The same deliberate-and-conforming omission caep.omitEventTimestamp produces, on the one RISC event that defines the member. It matters differently here: RISC words event_timestamp as when the transmitter DISCOVERED the compromise rather than when it happened, so a receiver reading it as an occurrence time dates the incident from the wrong end whether or not it is sent. |
| `risc.maxAccountsTracked` | `STS_RISC_MAX_ACCOUNTS_TRACKED` | `200` | yes | How many accounts the RISC register holds before the oldest opted-in row is dropped. A row whose holder opted out is never dropped (#260): the register stays over the cap instead and logs STS-SSF-0130. |

### Risk

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `risk.listsMatchSpecialPurpose` | `STS_RISK_LISTS_MATCH_SPECIAL_PURPOSE` | `true` | yes | On, the Tor list and the operator deny list match a loopback, private, link-local or reserved address exactly as the list says. The reputation list never does, whatever this says (#3003: FireHOL level 1 lists the bogons). Off sets those matches aside and records it on the assessment — for a service tested on one machine, or where every person arrives through one private bridge, NAT or proxy address (#226). Monitoring → Risk. |
| `risk.accountFailureThreshold` | `STS_RISK_ACCOUNT_FAILURE_THRESHOLD` | `5` | yes | How many refused passwords for one person in the last hour put the account-failures signal on their next sign-in. |
| `risk.networkFailureThreshold` | `STS_RISK_NETWORK_FAILURE_THRESHOLD` | `20` | yes | How many refused passwords from one network (the address prefix risk scoring groups by) in the last hour put the network-failures signal on every sign-in from it. |
| `risk.geoMinimumCount` | `STS_RISK_GEO_MINIMUM_COUNT` | `3` | yes | The fewest distinct people a place is numbered with on Monitoring → Geolocation and `GET /admin-api/geolocation` (#255). A continent, country or total with fewer is shaded but carries no number; a city with fewer is neither drawn nor listed, and is counted in its country's "other cities" line. 1 numbers every place, which can identify a person by where they signed in from. Monitoring → Risk. |
| `risk.datasetsDirectory` | `STS_RISK_DATASETS_DIRECTORY` | *(empty)* | yes | A directory the `risk.dataset-directory` job imports risk datasets from: each `<name>.json` manifest names a dataset, a format and the file beside it. How a GeoIP dataset of millions of rows arrives — an operator pipeline puts it there; this service fetches nothing. Empty turns the job off. |
| `risk.datasetsDirectoryScanS` | `STS_RISK_DATASETS_DIRECTORY_SCAN_S` | `300` | yes | How often that directory is read. A version already recorded is never loaded twice. |
| `risk.uploadDirectory` | `STS_RISK_UPLOAD_DIRECTORY` | `./data/risk-uploads` | yes | Where an uploaded dataset file is written while it is imported, and where a [report](reporting.md#where-a-job-is-built) job is built before it is stored. Each file is deleted when its import or job ends. Relative to the package root. Every stack this repository ships mounts a volume here. Give it room for the largest file you upload (compressed), and for `report.asyncMaxBytes` for each report job running at once. |
| `risk.uploadMaxBytes` | `STS_RISK_UPLOAD_MAX_BYTES` | `2147483648` | yes | The largest file an upload may be, as sent. A declared length over it is refused before anything is read. |
| `risk.maxSkippedLinesPercent` | `STS_RISK_MAX_SKIPPED_LINES_PERCENT` | `10` | yes | A dataset file in which more than this percentage of its non-comment lines are not rows of the format is refused, and nothing of it is kept. 100 accepts any file that holds at least one row, which is what this service did before. WARNING: at 100 a file of the wrong kind can be loaded as long as one line happens to parse. |
| `risk.expandedMaxBytes` | `STS_RISK_EXPANDED_MAX_BYTES` | `8589934592` | yes | The most a `.gz` or `.zip` dataset file may expand to, from any door. Past it the version is refused as a decompression bomb. |
| `risk.expansionMaxRatio` | `STS_RISK_EXPANSION_MAX_RATIO` | `100` | yes | The most a compressed dataset file may expand per byte stored, once past 16 MiB. |
| `risk.importStallMinutes` | `STS_RISK_IMPORT_STALL_MINUTES` | `15` | yes | A version still loading with no progress for this long is refused by the `risk.stalled-imports` job, and an upload file untouched this long is deleted by `risk.upload-cleanup`. (A report build file is deleted by `report.build-cleanup` once it is untouched for `report.asyncMaxMs` plus fifteen minutes.) |
| `risk.uploadSweepS` | `STS_RISK_UPLOAD_SWEEP_S` | `60` | yes | How often those jobs run, and `report.build-cleanup` with them. Keep it well under `risk.importStallMinutes`. |
| `risk.uploadsInProgressPerPerson` | `STS_RISK_UPLOADS_IN_PROGRESS_PER_PERSON` | `2` | yes | How many dataset uploads one administrator may have in progress at once, on every node together, from the moment the file begins until its import ends. A further one is refused before a byte is stored (`STS-RISK-0059`, HTTP 429). |
| `risk.uploadBytesInProgressPerPerson` | `STS_RISK_UPLOAD_BYTES_IN_PROGRESS_PER_PERSON` | `4294967296` | yes | The most bytes one administrator's uploads in progress may count between them. Each counts its declared length, or `risk.uploadMaxBytes` without one. |
| `risk.uploadsInProgressPerRealm` | `STS_RISK_UPLOADS_IN_PROGRESS_PER_REALM` | `4` | yes | The same count for everybody uploading through one realm. |
| `risk.uploadBytesInProgressPerRealm` | `STS_RISK_UPLOAD_BYTES_IN_PROGRESS_PER_REALM` | `8589934592` | yes | The same bytes for everybody uploading through one realm. Size `risk.uploadDirectory` for it. |
| `risk.datasetShrinkLimitPercent` | `STS_RISK_DATASET_SHRINK_LIMIT_PERCENT` | `50` | yes | A new version with this many percent fewer rows than the active one is refused and the active one stays — a truncated download looks exactly like a smaller dataset. |
| `risk.supersededRetentionDays` | `STS_RISK_SUPERSEDED_RETENTION_DAYS` | `30` | yes | How long a superseded version's rows are kept for rollback; GeoLite2's licence says thirty. |
| `risk.maxVersionsKept` | `STS_RISK_MAX_VERSIONS_KEPT` | `8` | yes | How many versions of one dataset stay kept: the active one, superseded ones and ones ready to activate. The oldest superseded version is dropped first, then the oldest ready one. An upload is still accepted. Loading, refused and deleted versions are outside the count. |
| `risk.geoStaleAfterDays` | `STS_RISK_GEO_STALE_AFTER_DAYS` | `45` | yes | How old a geolocation or ASN version may be before it counts for nothing. Stale data never refuses a sign-in. |
| `risk.ipListStaleAfterHours` | `STS_RISK_IP_LIST_STALE_AFTER_HOURS` | `24` | yes | The same for a Tor exit or reputation list; an operator's own lists are never stale. |
| `risk.recordFailures` | `STS_RISK_RECORD_FAILURES` | `true` | yes | Whether every refused password, at every door that checks one, is recorded with the person (or a keyed digest of a name that matched nobody), the network and the code — in the database only where the address can be sealed. |
| `risk.failureRetentionDays` | `STS_RISK_FAILURE_RETENTION_DAYS` | `30` | yes | How long a recorded failure is kept. |
| `risk.assessSignIns` | `STS_RISK_ASSESS_SIGN_INS` | `true` | yes | Whether every sign-in that starts or re-authenticates a session is scored — the Freeman et al. model plus the evaluators — recorded on Monitoring → Risk, and its facts handed to the issuance policy with every session and token that rests on it (#62 P3). Off, the policy decides on roles alone. |
| `risk.enforceInDevelopment` | `STS_RISK_ENFORCE_IN_DEVELOPMENT` | `false` | yes | Enforce the issuance policy's risk decisions in development mode too. Product mode always enforces them; development records them and lets the issuance through. |
| `risk.refuseProtectedHighWithoutStepUp` | `STS_RISK_REFUSE_PROTECTED_HIGH_WITHOUT_STEP_UP` | `false` | yes | OFF BY DEFAULT. On, an authentication at HIGH risk for an application risk may never lock out (`neverLockOut`, the admin console by default) by a person who holds no second factor is REFUSED (STS-RISK-0058) instead of permitted with the alarm (STS-RISK-0038); MEDIUM keeps the alarm. |
| `risk.standingValidMinutes` | `STS_RISK_STANDING_VALID_MINUTES` | `720` | yes | How long a person's last assessed risk stands in for an issuance with no session to read it from — a Kerberos ticket, a WS-Trust token. |
| `risk.standingCacheSize` | `STS_RISK_STANDING_CACHE_SIZE` | `20000` | yes | How many people's standing each process holds; full, the oldest is dropped, which decides that person's next sessionless issuance on roles alone. |
| `risk.mediumScorePercent` | `STS_RISK_MEDIUM_SCORE_PERCENT` | `300` | yes | The score, in hundredths, from which a sign-in is MEDIUM (300 is a score of 3: Freeman et al.'s calibrated threshold, not 1; see [Risk scoring](risk-scoring.md#levels)). |
| `risk.highScorePercent` | `STS_RISK_HIGH_SCORE_PERCENT` | `1000` | yes | The score, in hundredths, from which a sign-in is HIGH. |
| `risk.minimumHistory` | `STS_RISK_MINIMUM_HISTORY` | `5` | yes | How many earlier sign-ins a person needs before the model scores them. Fewer are UNSCORED, as a first sign-in is, and the new-device and new-tls-stack signals wait for the same history: with one or two sign-ins the model is mostly the population's prior, and a new person's second sign-in would read as MEDIUM. |
| `risk.populationUsersCacheS` | `STS_RISK_POPULATION_USERS_CACHE_S` | `60` | yes | How long risk scoring keeps the number of people who have signed in to a realm — the denominator of the model's smoothing term — before counting them again. |
| `risk.signalFactors` | `STS_RISK_SIGNAL_FACTORS` | *(empty)* | yes | Factors over the built-in ones, as `signal=factor`, comma-separated (`tor-exit=8,new-device=1.5`): what Monitoring → Risk Scoring's calibration suggests, applied without a release. An entry `federation:<relationship id>=<factor>` weights one federation relationship's sign-ins (#565). A bad entry is ignored and logged (`STS-RISK-0026`). |
| `risk.networkSignupThreshold` | `STS_RISK_NETWORK_SIGNUP_THRESHOLD` | `10` | yes | How many accounts federated sign-ins from one network may create in the last hour before the network-signups signal is put on every sign-in from it (#565). Not counted for an address on the realm's operator allow list. |
| `risk.calibrationMediumPercent` | `STS_RISK_CALIBRATION_MEDIUM_PERCENT` | `5` | yes | The share of sign-ins the calibration report aims to have at MEDIUM or worse; it suggests the score that share reaches. Advice only. |
| `risk.calibrationHighPercent` | `STS_RISK_CALIBRATION_HIGH_PERCENT` | `1` | yes | The same, for HIGH. |
| `risk.assessmentRetentionDays` | `STS_RISK_ASSESSMENT_RETENTION_DAYS` | `90` | yes | How long an assessment is kept. |
| `risk.historyRetentionDays` | `STS_RISK_HISTORY_RETENTION_DAYS` | `180` | yes | How long the model remembers a value nobody has signed in with since — an address, a network, a device. |
| `risk.fingerprinting` | `STS_RISK_FINGERPRINTING` | `false` | yes | OFF BY DEFAULT (#62 P6). The sign-in screen runs FingerprintJS (MIT; it sends nothing) and the service keeps a keyed digest of the browser's identifier, scoring a browser the person never used as `new-device`. Personal data: complete the privacy impact assessment in [Risk scoring](risk-scoring.md) first. |
| `risk.breachCheck` | `STS_RISK_BREACH_CHECK` | `on` | yes | In product mode, refuse a password known from a data breach: a password on the bundled lists (the ten thousand most common passwords, and the ten thousand most common of 12 characters or more) is refused without asking anybody (#3040), and any other password's SHA-1's first five characters go to the Pwned Passwords range API (k-anonymity) and the match is made here (#62 P6). An unreachable API sets the password unchecked unless `risk.breachCheckFailClosed` is on. |
| `risk.breachCheckFailClosed` | `STS_RISK_BREACH_CHECK_FAIL_CLOSED` | `false` | yes | OFF BY DEFAULT IN EVERY MODE (#3040). On, a password being set while the range API does not answer is refused with a request to try again (`STS-AUTHN-0646`) instead of being set unscreened (`STS-AUTHN-0224`): nobody can set a password during an outage. The bundled list is checked either way. |
| `risk.breachCheckAtSignIn` | `STS_RISK_BREACH_CHECK_AT_SIGN_IN` | `true` | yes | Also check a correct password at the sign-in screen, and make a breached one be changed before the sign-in finishes. |
| `risk.breachApiUrl` | `STS_RISK_BREACH_API_URL` | `https://api.pwnedpasswords.com/range/` | yes | Where the prefix is sent — a mirror keeps the check inside your network. Through the outbound rules (`federation.outbound`): this setting admits its own host for this request whether or not `security.outboundAllowedHosts` names it; another call to that host needs an entry, and a private address only when the list admits it, so a mirror inside your network needs its address on the list. A refused request sets the password unscreened (`STS-AUTHN-0224`). |
| `risk.breachCacheMinutes` | `STS_RISK_BREACH_CACHE_MINUTES` | `60` | yes | How long a prefix's answer is reused. |
| `risk.breachCacheSize` | `STS_RISK_BREACH_CACHE_SIZE` | `5000` | yes | How many prefix answers each process keeps. |
| `risk.breachTimeoutMs` | `STS_RISK_BREACH_TIMEOUT_MS` | `3000` | yes | How long a password being set waits for the range API. |
| `risk.mdsTrustAnchors` | `STS_RISK_MDS_TRUST_ANCHORS` | *(empty)* | yes | The certificates a FIDO MDS3 BLOB's signing chain must end at (#62 P5), as PEM; empty uses the FIDO root, GlobalSign Root CA - R3, from node's own root store — nothing FIDO-specific is shipped. |
| `risk.mdsAcceptRsa2048` | `STS_RISK_MDS_ACCEPT_RSA2048` | `false` (`true` in development) | yes | Holds the FIDO MDS3 BLOB's signature, and its signing certificate's key, to the 2048-bit RSA floor of RFC 7518 rather than to `keys.peerRsaMinBits`. FIDO signs the BLOB with an RSA-2048 key. On, the real BLOB loads in product mode. Off, the product default since 1.3.0, holds it to `keys.peerRsaMinBits`, and FIDO's current BLOB is then refused. Development stays on. A key under 2048 bits is refused either way. |
| `risk.mdsStaleGraceDays` | `STS_RISK_MDS_STALE_GRACE_DAYS` | `7` | yes | How long past its own `nextUpdate` the active MDS3 BLOB still answers; after it no authenticator's status is known. |
| `risk.mdsUrl` | `STS_RISK_MDS_URL` | *(empty)* | yes | Where the `risk.mds-refresh` job downloads the MDS3 BLOB from (#105; FIDO's is `https://mds3.fidoalliance.org/`). Empty dials nobody. Fetched through the outbound rules (`federation.outbound`, https, no redirect): this setting admits its own host for this download whether or not `security.outboundAllowedHosts` names it; another call to that host needs an entry, and a private address only when the list admits it; a refused download fails the job (`STS-RISK-0027`). It is imported only under a recorded acceptance of `fido-mds3`'s terms, after the full verification; a serial not above the active one is left alone. |
| `risk.mdsRefreshS` | `STS_RISK_MDS_REFRESH_S` | `86400` | yes | How often the job downloads it; hourly once the active BLOB is past its `nextUpdate`. |
| `risk.mdsMaxBytes` | `STS_RISK_MDS_MAX_BYTES` | `33554432` | yes | The most the job reads of a BLOB. |
| `risk.rescoreEveryS` | `STS_RISK_RESCORE_EVERY_S` | `300` | yes | How often the `risk.rescore` job re-checks every live sign-on session against the datasets and the failure history, raising (never lowering) one that became riskier (#62 P4). |

### XACML

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `xacml.enforceAccess` | `STS_XACML_ENFORCE_ACCESS` | `true` | yes | Whether the admin console, the management API, the User Portal, SCIM and the SPIRE Server API ask the embedded PDP before letting a subject through. |
| `xacml.accessPolicy` | `STS_XACML_ACCESS_POLICY` | `access-control` | yes | The policy the embedded access PEP evaluates. A repository entry of this name in `ou=policies` OVERRIDES the built-in one, which is how a deployment writes its own; deleting that entry puts the built-in one back. |
| `xacml.enabled` | `STS_XACML_ENABLED` | `true` | yes | When on, the XACML 3.0 endpoints under /xacml answer. Turning it off leaves the routes REGISTERED and makes them answer 501 rather than 404 — the feature is off, the URL is not wrong. |
| `conditionalAccess.enabled` | `STS_CONDITIONAL_ACCESS_ENABLED` | `false` | yes | OFF BY DEFAULT. When on, this realm enforces its conditional access policies in both development and product mode. There is no development-observe switch. A report-only or audit-only policy still does not enforce. Off, an issuance the role policy allowed is unchanged. The switch is a setting of the XACML group, drawn on /admin/xacml. There is no conditional-access page. |
| `conditionalAccess.maxPolicies` | `STS_CONDITIONAL_ACCESS_MAX_POLICIES` | `200` | yes | How many conditional access policies one realm may hold, as xacml.maxPolicies bounds the XACML repository and for its reason: every policy is compiled and asked on every issuance, and a caller that can save without bound can make every sign-in slow. Reaching it refuses the save or the whole import and changes nothing; it never evicts. |
| `conditionalAccess.signalTtlMinutes` | `STS_CONDITIONAL_ACCESS_SIGNAL_TTL_MINUTES` | `1440` | yes | How long, in minutes, a Shared Signals event recorded for a person is a fact a conditional access policy reads (signal.type). Checked when a decision reads it, so an older signal is never answered; the sweep job drops it afterwards. An administrator clears one person's signals sooner with POST /admin-api/conditional-access/clear. |
| `xacml.maxPolicies` | `STS_XACML_MAX_POLICIES` | `200` | yes | How many entries may live under ou=policies. The same kind of limit ou=federations and ou=applications carry, and for the same reason: this directory is in memory in the default persistence mode, and a caller that can create entries without bound can exhaust it. |
| `xacml.maxApplicationPolicies` | `STS_XACML_MAX_APPLICATION_POLICIES` | `500` | yes | How many applications' own fine-grained authorization policies (entries under `ou=policies` carrying `xacmlApplication`, orphaned ones included) the repository may hold. They do not count against `xacml.maxPolicies`, which bounds the policies administrators write. The default is `applications.max`'s default; raise the two together. Past it a policy is not created (`STS-FGA-0024`); see [Application-scoped fine-grained authorization](fga.md#configuration). |
| `xacml.returnPolicyIdList` | `STS_XACML_RETURN_POLICY_ID_LIST` | `false` | yes | A request asks for the list of policies that applied by setting ReturnPolicyIdList; turning this on returns it whether or not the request asked. |
| `xacml.remotePeps` | `STS_XACML_REMOTE_PEPS` | `true` | yes | When on, the three endpoints under /xacml/pep answer: a remote PEP registers, PULLS the policy repository, and reports what it has enforced. |
| `xacml.pepRequireCertificate` | `STS_XACML_PEP_REQUIRE_CERTIFICATE` | `true` | yes | ON by default. It was once the ONE refusal in this family; every /xacml endpoint asks for a certificate now, and what this setting still governs is the REGISTRATION specifically — it writes an entry, it is what the console lists, and it is the address a nudge is sent to, so "which PEP is this" is exactly the question there and a client certificate is the answer. |
| `xacml.pepAuthentication` | `STS_XACML_PEP_AUTHENTICATION` | `token` | yes | Which credential a remote PEP may present at `/xacml/pep/*`, `POST /xacml/pip` and, for its AuthZEN forward, `/access/v1`: `token` (the default since 1.1.0: a DPoP-bound access token from `sts-remote-pep` only; a client certificate alone is refused, `STS-XACML-0289`), `either` (the token or a client certificate this service verifies; a token, where one is sent, decides), or `certificate` (the certificate only; the `Authorization` header is not read). The PEP's entry must hold `REMOTE_PEPS` either way; see [Instead of a certificate](remote-pep.md#instead-of-a-certificate-a-dpop-bound-access-token) and [Upgrading a deployment whose PEPs use a certificate](remote-pep.md#upgrading-a-deployment-whose-peps-use-a-certificate). **Upgrading from 1.0.0: the upgrade script (`postgres/upgrade-1.0.0.sql`, `mariadb/upgrade-1.0.0.sql`) stores `either` in every realm that has a registered remote PEP and no value of its own; move each to `token` once its PEPs run on their keys. Without the script (the LDIF store), set `either` yourself.** An appconfig file of your own layered over a new image must carry it. |
| `xacml.pepPlainHttpProxyListeners` | `STS_XACML_PEP_PLAIN_HTTP_PROXY_LISTENERS` | `false` | yes | OFF by default, and read only in product mode, where a listener defined on a remote PEP's page (#1760) that serves its reverse proxy over plain HTTP is refused (STS-XACML-0249): the proxy is where a browser signs in and carries its session cookie, so in the clear it is right only when something in front of it terminates TLS — a fact about the deployment only an administrator can state, which is what turning this on states. |
| `xacml.pipMaxPerWindow` | `STS_XACML_PIP_MAX_PER_WINDOW` | `600` | yes | How many POST /xacml/pip queries one enforcement point — and one address — may make in a security.rateLimitWindowS window. IT IS ITS OWN NUMBER RATHER THAN security.rateLimitPerIdentity, and that is the point: that setting is FIVE, because it guards a SIGN-IN, where five attempts a minute is generous and a sixth is somebody guessing. |
| `xacml.pipMaxDesignators` | `STS_XACML_PIP_MAX_DESIGNATORS` | `50` | yes | How many attribute designators one POST /xacml/pip query may name. The endpoint walks the list the caller supplies on the thread every socket here is answered on, so the list is bounded; a query over it is refused whole, with the number. |
| `xacml.maxPeps` | `STS_XACML_MAX_PEPS` | `50` | yes | How many entries may live under ou=peps, for the same reason xacml.maxPolicies bounds ou=policies: this directory is in memory in the default persistence mode and a caller that can create entries without bound can exhaust it. |
| `xacml.pepStaleAfterS` | `STS_XACML_PEP_STALE_AFTER_S` | `300` | yes | A remote PEP heartbeats; this is how long since the last one before the console calls it stale. It changes NOTHING this service does — no entry is removed, no nudge is withheld — it is purely what the word "stale" means on the page. |
| `xacml.pepNotify` | `STS_XACML_PEP_NOTIFY` | `true` | yes | THE NUDGE IS AN OPTIMISATION AND NEVER THE MECHANISM. A remote PEP PULLS on its own interval; when a policy changes, this service additionally POSTs a few bytes to each registered PEP that gave a notify URL, saying only "something changed, pull now". |
| `xacml.pepNotifyAllowedHosts` | `STS_XACML_PEP_NOTIFY_ALLOWED_HOSTS` | *(empty)* | yes | Host names this service will nudge. EMPTY MEANS ANY, which is the default and matches ssf.pushAllowedHosts exactly — a deployment reachable by anybody it does not trust sets the list, and every other host is refused BY NAME on the PEP's own row. |
| `xacml.pepNotifyAllowHttp` | `STS_XACML_PEP_NOTIFY_ALLOW_HTTP` | `false` | yes | RETIRED ON 2026-11-14 AND IGNORED. A nudge is sent over https only, in every mode, so an http:// notify URL is reported unusable on the PEP's row and the PEP converges by polling. |
| `xacml.pepNotifySkipTlsVerification` | `STS_XACML_PEP_NOTIFY_SKIP_TLS_VERIFICATION` | `false` | yes | RETIRED ON 2026-11-14 AND IGNORED. A nudge always verifies the PEP's certificate: against the realm's Remote PEP listeners (pep-tls) Issuing CA, which issues a PEP's HTTPS listener certificate, and against xacml.pepNotifyCaFile and node's own store. |
| `xacml.pepNotifyCaFile` | `STS_XACML_PEP_NOTIFY_CA_FILE` | *(empty)* | yes | A PEM file of CA certificates a PEP's notify listener may chain to, BESIDE the realm's Remote PEP listeners (pep-tls) Issuing CA and node's own CA store. |
| `xacml.pepNotifyTimeoutMs` | `STS_XACML_PEP_NOTIFY_TIMEOUT_MS` | `2000` | yes | How long to wait for a PEP to answer a nudge. SHORTER THAN SSF'S TEN SECONDS ON PURPOSE, and the reason is the thing that makes a nudge a nudge: a lost push is a lost event, so SSF waits; a lost nudge costs one polling interval of latency and nothing at all, so waiting is the expensive mistake. |
| `xacml.signalResponsePolicy` | `STS_XACML_SIGNAL_RESPONSE_POLICY` | `signal-response` | yes | The policy asked, when this service's own console or portal receives a verified CAEP or RISC event, whether it ends that surface's own sessions for the person named. Built in; a realm's entry of this name overrides it. |
| `xacml.riskResponsePolicy` | `STS_XACML_RISK_RESPONSE_POLICY` | `risk-response` | yes | The policy asked, once per reaction, what happens when a person's risk level changes: a CAEP risk-level-change, everything they hold ended, a RISC credential-compromise, the account disabled. Built in; a realm's entry of this name overrides it. |
| `xacml.issuancePolicy` | `STS_XACML_ISSUANCE_POLICY` | `role-issuance` | yes | The directory entry name of the policy the EMBEDDED PEP evaluates for this service's own issuance decisions. It is deliberately NOT the repository root: the root answers questions about somebody else's boundary — that is what a PDP is for and what /xacml/pdp and every remote PEP ask it — and this one answers a question about THIS service. |

### Persistence store

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `persistence.mode` | `STS_PERSISTENCE_MODE` | `memory` | **restart** — the store is opened and READ before the HTTP listener binds, so a mode changed at runtime would leave a service whose directory came from one place and whose writes went to another | Where the embedded directory, the trust realm registry and the runtime setting changes are written down. `memory` writes nothing. `ldif` writes an RFC 2849 file per realm plus two JSON files into `dataDir` and needs no database. `postgres` writes six tables. What this service MINTS — sessions, tokens, codes, artifacts, Kerberos principals, the replay caches, the counters and the audit log — is persisted in PRODUCT mode on a database store (`postgres` or `mariadb`) and in no other configuration, each row encrypted under the same key-encryption key as the signing keys; development mode persists none of it, because the signing key is regenerated on every start there. See [Persistence](#persistence) above. `mariadb` (#677) is the same store on MariaDB (`mariadb/schema.sql`): `persistence.databaseUrl` is a `mariadb://` address, the `mysql2` package must be in the image (`STS_CLOUD_SDKS`), and what needs PostgreSQL itself — cells, the bulk import, the directory window, the risk dataset installer — is refused. |
| `persistence.sqlDialect` | `STS_PERSISTENCE_SQL_DIALECT` | `native` | **restart** — the store driver chooses its statements when it is built | Which statements a `postgres` store sends to coordinate several processes: the claims, leases, counters, rate windows, budgets, write fences, the cluster join lock, the heartbeat and the change-log trim. `native` is PostgreSQL's own (conditional upserts, advisory locks, `LISTEN`/`NOTIFY`) and is what production runs. `portable` is the statements a second database engine runs (inserts that do nothing on a duplicate, row locks in `sts_cluster_locks`, and no change notification, so the change log is polled every second unless `persistence.pollInterval` is set); it exists so the test suite can prove that code on PostgreSQL. |
| `persistence.metricsTimeoutMs` | `STS_PERSISTENCE_METRICS_TIMEOUT_MS` | `5000` | yes | How long any one statement behind /admin/database may run, as PostgreSQL's own statement_timeout on the single connection that page borrows. |
| `persistence.dataDir` | `STS_PERSISTENCE_DATA_DIR` | `./data` | **restart** — same reason | Where `ldif` mode writes. A relative path resolves against the package root rather than the working directory, for the reason `CONFIG_FILE` does. Ignored in the other two modes. In a container this is what a volume mounts over. |
| `persistence.databaseUrl` | `STS_DATABASE_URL` | `postgres://sts:sts@localhost:5432/sts` | **restart** — the connection pool is opened before the listener binds | The connection string `postgres` mode dials. **The default names an OWNER and the compose stack does not**: the default is for a local database with nothing in it, which this service builds for itself, while the stack dials the least-privileged `sts_app` that `postgres/schema.sql` created — see *Building the schema*. The default is a LOCAL DEVELOPMENT one matching the Postgres service in this repository's `docker-compose.yml` (user, password and database all `sts`), so turning persistence on against a local database is one setting rather than two. **It is never dialled unless `persistence.mode` is `postgres`**, which is not the default, so it is inert on an ordinary run. The compose stack sets this variable itself with `postgres` as the host, that being the service name on its network. It carries a password, so this service never echoes it back — `/admin/persistence` reports the host, port, database and user parsed out of it. |
| `persistence.poolSize` | `STS_PERSISTENCE_POOL_SIZE` | `0` | **restart** | Database connections per process. 0 is twice the node's request workers, never fewer than four. |
| `persistence.poolWaitMs` | `STS_PERSISTENCE_POOL_WAIT_MS` | `5000` | **restart** | How long a caller waits for a free connection before it fails. |
| `persistence.connectTimeoutMs` | `STS_PERSISTENCE_CONNECT_TIMEOUT_MS` | `5000` | **restart** | How long a new database connection may take to be made. |
| `persistence.idleTimeoutMs` | `STS_PERSISTENCE_IDLE_TIMEOUT_MS` | `30000` | **restart** | How long an idle connection stays in the pool. |
| `persistence.statementTimeoutMs` | `STS_PERSISTENCE_STATEMENT_TIMEOUT_MS` | `300000` | **restart** | The longest an ordinary statement may run before the server cancels it (`STS-STORE-0178`). 0 for none. The start's migrations and restore and the online index builds are not under it. |
| `persistence.blockReportMs` | `STS_PERSISTENCE_BLOCK_REPORT_MS` | `5000` | yes (per process) | When a thread's event loop (the front process or one request worker) was blocked for longer than this many milliseconds in a 10-second window, the log names what that thread had in flight (each request's method and path, without its query string, and each scheduler job body with its realm) and the longest that finished in the window (`STS-STORE-0192`). It is a diagnostic on a log line and decides nothing. 0 turns the list off (#2614). |
| `persistence.atomicUnits` | `STS_PERSISTENCE_ATOMIC_UNITS` | `true` | yes (per process) | Each HTTP request, LDAP operation and KDC exchange is one unit of work. When it fails (an exception, a 5xx answer, an LDAP or KDC failure) everything it changed in memory is put back, and the store is brought back to match; a refusal the operation chose (a 4xx) keeps what it wrote. An operation that changed what another, still running operation had changed waits for that one, and is put back and answered 503 with Retry-After when that one fails (`STS-STORE-0194`, `STS-STORE-0195`). Off restores the earlier behaviour, where only a value the store refused was put back, and is meant as a way back for one release (#1590). |
| `persistence.unitDependencyWaitMs` | `STS_PERSISTENCE_UNIT_DEPENDENCY_WAIT_MS` | `5000` | yes (per process) | How long an operation that changed something another, still running operation had changed waits for that one to finish before it is answered. Past it, the operation is put back and answered 503 with Retry-After (`STS-STORE-0196`). 0 does not wait. Applies while `persistence.atomicUnits` is on (#1590). |
| `persistence.databaseTlsRejectUnauthorized` | `STS_DATABASE_TLS_REJECT_UNAUTHORIZED` | `true` | **restart** — the connection pool is opened before the listener binds | Whether the PostgreSQL server's certificate must verify, chain and host name. **On by default, in every mode** (since 2026-10-12). The trust anchors are `persistence.databaseTlsCaFile` when set, and the process's default trust store (with `NODE_EXTRA_CA_CERTS`) otherwise. **Turning it off leaves the database server unauthenticated**: the connection is still encrypted (it is never dialled in the clear, #273), but anything that answers at the database's address can impersonate it and read and write every row. It decides only for a URL whose `sslmode` is unset, `require` or `prefer`; `verify-full` and `verify-ca` verify whatever it says. See [Persistence](persistence.md#the-compose-database-is-tls-and-the-service-verifies-it). |
| `persistence.databaseTlsCaFile` | `STS_DATABASE_TLS_CA_FILE` | *(empty)* | **restart** — the connection pool is opened before the listener binds | A PEM file of CA certificates trusted for the database connections **only**, in place of the default trust store for them — or a directory, every `.crt` and `.pem` in it read. Empty uses the default trust store. A file named and unreadable, or holding no certificate, stops the service at start (`STS-STORE-0079`). The compose stacks set it to the certificate their postgres container shares. |
| `persistence.databaseTlsClientCertFile` | `STS_DATABASE_TLS_CLIENT_CERT_FILE` | *(empty)* | **restart** — the connection pool is opened before the listener binds | A PEM client certificate the service presents to the database (the leaf first, then any intermediates), set with `persistence.databaseTlsClientKeyFile`. The database may authenticate the connection by the certificate alone (PostgreSQL's `cert` method, MariaDB's `REQUIRE X509`) with no password, or by the certificate and the password (`clientcert=verify-full`). **Empty, the default, presents none.** Both files are read again every `persistence.databasePasswordRefreshS`, so a renewed certificate is used for new connections without a restart. In product the file must be under `security.fileRoots`. A file that cannot be read, or a key that is not the certificate's, stops the service at start (`STS-STORE-0180`). See [Persistence](persistence.md#a-client-certificate-for-the-database). |
| `persistence.databaseTlsClientKeyFile` | `STS_DATABASE_TLS_CLIENT_KEY_FILE` | *(empty)* | **restart** — the connection pool is opened before the listener binds | The unencrypted PEM private key of `persistence.databaseTlsClientCertFile`, readable by the service only, never logged or shown. Set both or neither. |
| `persistence.globalDatabaseUrl` | `STS_GLOBAL_DATABASE_URL` | *(empty)* | **restart** — the global tier is opened and restored before the listener binds | The connection string of the GLOBAL tier's one writable database, used for every global write (a realm, a setting, an application, a key) from every cell. |
| `persistence.globalDatabaseReadUrl` | `STS_GLOBAL_DATABASE_READ_URL` | *(empty)* | **restart** — the global tier is opened and restored before the listener binds | The global database's read replica in THIS cell's region, which every read of the global tier uses — the restore at start and every pull of the global change log. |
| `persistence.globalDatabasePasswordProvider` | `STS_GLOBAL_DATABASE_PASSWORD_PROVIDER` | `none` | **restart** — the connection pool is opened before the listener binds | `persistence.databasePasswordProvider`, for the global tier's two connection strings. The password is put into both. |
| `persistence.globalDatabasePasswordRef` | `STS_GLOBAL_DATABASE_PASSWORD_REF` | *(empty)* | **restart** — read once at startup, before the pool is opened | Where the global database password is, in whichever provider `persistence.globalDatabasePasswordProvider` names. Empty means the key-encryption key's location, with `persistence.globalDatabasePasswordField` telling the two apart. |
| `persistence.globalDatabasePasswordField` | `STS_GLOBAL_DATABASE_PASSWORD_FIELD` | `globalDatabasePassword` | **restart** — read once at startup, before the pool is opened | The member of a JSON secret that holds the global database password; `password` for the shape AWS Secrets Manager writes for a database credential. |
| `persistence.globalDatabasePasswordRegion` | `STS_GLOBAL_DATABASE_PASSWORD_REGION` | *(empty)* | **restart** — read once at startup | The AWS region the global database password is read from — this cell's region, where its Secrets Manager replica is. Empty means the key-encryption key's region. |
| `persistence.databasePasswordProvider` | `STS_DATABASE_PASSWORD_PROVIDER` | `none` | **restart** — the pool is opened before the listener binds | Read the database password from a secret store at startup and inject it into `persistence.databaseUrl` instead of the password that string carries. The five providers are `keys.kekProvider`'s and the mechanism is the same one: `file`, `aws`, `gcp`, `azure`, `vault`. `none` changes nothing — the connection string is dialled exactly as written. **A read that fails stops the service**, like any other store that was configured and cannot be opened. |
| `persistence.databasePasswordRef` | `STS_DATABASE_PASSWORD_REF` | *(empty)* | **restart** | Where the password is in that provider: a path for `file`, a name or ARN for `aws`, a resource name for `gcp`, a secret name for `azure`, a read path for `vault`. **Empty means the same place as the key-encryption key** (`keys.kekFile` / `keys.kekRef`) — one mounted file or one cloud secret holding both, which is the arrangement most deployments want. A SHARED location holding something that is not a JSON object is refused rather than read: what is there is the key itself, and handing that to a database as a password is the mistake the refusal exists to prevent. |
| `persistence.databasePasswordField` | `STS_DATABASE_PASSWORD_FIELD` | `databasePassword` | **restart** | The member to take when the stored secret is a JSON object — `{"kek": "…", "databasePassword": "…"}` in one file, or the `{"username": …, "password": …}` shape AWS Secrets Manager writes for a database credential (set it to `password` for one of those). A secret of its own that is not JSON is taken whole; empty takes the value whole even where it is JSON. |
| `persistence.databasePasswordVault` | `STS_DATABASE_PASSWORD_VAULT` | *(empty)* | **restart** | The Vault endpoint or Key Vault URL the database password is read from. **Empty means the key-encryption key's store** (`keys.kekVault`), which is the arrangement most deployments want. |
| `persistence.databasePasswordRegion` | `STS_DATABASE_PASSWORD_REGION` | *(empty)* | **restart** | The AWS region for the database password. Empty means `keys.kekRegion`. |
| `persistence.databasePasswordToken` | `STS_DATABASE_PASSWORD_TOKEN` | *(empty)* | **restart** | A Vault token for the database password. Empty means `keys.kekToken`; ignored where a client certificate is configured. |
| `persistence.databasePasswordWriteCredential` | `STS_DATABASE_PASSWORD_WRITE_CREDENTIAL` | *(empty)* | **restart** — read once, when the database login's rotation is set up at start | The credential the service's own database password is pushed to its secret store with when it rotates (a Vault token, an AWS, GCP or Azure credential): the write credential of the `sts-database-password` secret destination. **Empty, the default, sets up no rotation.** The OpenBao seeder delivers one as a start-up secret (`STS_BAO_DATABASE_ROTATION`); it may also be given as `STS_DATABASE_PASSWORD_WRITE_CREDENTIAL_FILE`. A secret: never shown. See [Persistence](persistence.md#rotating-the-database-password). |
| `persistence.databasePasswordRefreshS` | `STS_DATABASE_PASSWORD_REFRESH_S` | `3600` | yes | How often each process reads the database password again from its secret store. A changed password is used for new connections without a restart; it is also read again when the database refuses a login. 0 reads it only at start and after a refused login. |
| `persistence.writeDelay` | `STS_PERSISTENCE_WRITE_DELAY` | `1500` | yes | How long a change waits before the `ldif` files are rewritten, so a burst — a realm build writes thirteen entries — costs one file write. What it risks is that many milliseconds of writes on a `kill -9`, which no process can trap; SIGTERM and SIGINT flush first. **Postgres ignores it** and uses 0: the unit of writing there is a transaction, so every change made while handling one request commits as one transaction the moment that request is done. |
| `persistence.changeLogRetentionS` | `STS_PERSISTENCE_CHANGE_LOG_RETENTION_S` | `3600` | yes | How long a row of `sts_changes` is kept at least. A row is removed only when older than this AND below the lowest position every process still reading the change log has reported; a reader silent this long, or whose cluster node is gone, is taken to be gone. A value under 60 is taken as 60, because a write whose COMMIT answer was lost is checked by finding its row in the log (#1590). `0` never trims. |
| `persistence.realms` | `STS_PERSISTENCE_REALMS` | `true` | **restart** — the realm rows are restored before the listener binds | Whether trust realm definitions — names, descriptions and per-realm settings — are written down beside the directory. Turning it off is a half-persisted service rather than a smaller one: a realm holds its own directory, so its entries would be stored with no realm to restore them into, and the next run's first write would remove them. |
| `persistence.appconfig` | `STS_PERSISTENCE_APPCONFIG` | `true` | **restart** — the saved overrides are applied before the listener binds | Whether a setting changed through the console or the management API survives a restart. It adds NO LAYER: the saved values are re-applied at startup through the same `setOverride()` a caller uses, so the five layers above are unchanged and a runtime override is simply durable. Only a runtime-changeable setting can be saved, because only one can be set — which is what makes applying them after every module has loaded safe. |
| `persistence.minted` | `STS_PERSISTENCE_MINTED` | `true` | **restart** — the minted rows are restored before the listener binds, so turning this on or off part-way through a run would leave a process writing rows it never read | Whether the things this service MINTS — sessions, access, ID and refresh tokens, authorization codes, pre-authorized codes, SAML artifacts, Kerberos principals and tickets, the replay caches, the counters and the audit log — survive a restart. |
| `persistence.mintedRetention` | `STS_PERSISTENCE_MINTED_RETENTION` | `604800000` | yes | How long a row of a SHORT-LIVED persisted store — a nonce, a code, a pending flow, an in-flight transaction (`retain: 'age'`) — that carries NO expiry of its own is kept. |
| `persistence.coordinate` | `STS_PERSISTENCE_COORDINATE` | `true` | **restart** — the change log's high-water mark is taken once the store has been restored, so starting or stopping part-way through a run would leave a process applying changes from a point it was never at | Whether this process applies changes other processes committed to the same store. ON, and it needs a database store (postgres or MariaDB): every change is written to a monotonic log INSIDE the transaction that made it, and each process reads what it has not yet applied. |
| `persistence.pollInterval` | `STS_PERSISTENCE_POLL_INTERVAL` | `5000` | yes | How often this process asks the change log what other processes have committed. This is the CONTRACT and the LISTEN/NOTIFY nudge is only an optimisation over it, so this is the worst-case convergence lag when a notification is lost — a dropped listener, a database restart — and the typical lag is a few milliseconds. |

### Key material and signing algorithms

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `keys.vaultClientCert` | `STS_KEYS_VAULT_CLIENT_CERT` | *(empty)* | **restart** | A PEM certificate this service presents to Vault or OpenBao, authenticating through the `cert` auth method instead of with a token. Set with `keys.vaultClientKey`. **The certificate should be issued BY the store** — that is what makes the identity the store's to grant and revoke rather than a file somebody copied in. The stack this repository ships does exactly that; see `openbao/`. |
| `keys.vaultClientKey` | `STS_KEYS_VAULT_CLIENT_KEY` | *(empty)* | **restart** | The private key for that certificate. Read at startup, never logged. |
| `keys.vaultCaCert` | `STS_KEYS_VAULT_CA_CERT` | *(empty)* | **restart** | What this service verifies the store's TLS listener against. **A different question from who signed the client certificate**, and usually a different certificate: one is the connection, the other is the identity. |
| `keys.vaultCertRole` | `STS_KEYS_VAULT_CERT_ROLE` | *(empty)* | **restart** | Which `auth/cert` role to log in against. Empty lets the store try every trusted certificate, which is what a store with one of them wants. |
| `keys.vaultCertAuthMount` | `STS_KEYS_VAULT_CERT_AUTH_MOUNT` | `cert` | **restart** | Where the `cert` auth method is mounted; the login goes to `auth/<this>/login`. A value that is not a plain path is refused rather than put into a request. |
| `keys.kekField` | `STS_KEYS_KEK_FIELD` | `value` | **restart** — read once at startup | Which field of a HashiCorp Vault secret holds the key. Both KV engine versions are handled without a setting — v2 nests the data one level deeper than v1 and the answer is unwrapped by shape, because a deployment usually does not know which engine it is on. |
| `keys.kekToken` | `STS_KEYS_KEK_TOKEN` | *(empty)* | **restart** — read once at startup | A HashiCorp Vault token, when one is not coming from the environment. Empty is the ordinary case: the SDK reads VAULT_TOKEN, which is what an agent sidecar or an auth method writes. |
| `keys.storeProbeTimeoutMs` | `STS_KEYS_STORE_PROBE_TIMEOUT_MS` | `5000` | yes | How long any one probe behind /admin/secrets may wait for a secret store to answer. Every one of them is a READ of metadata — a stat of the key file, a sys endpoint, a KV version history, a DescribeSecret — and none of them ever fetches a secret value. |
| `keys.kekMaxAgeDays` | `STS_KEYS_KEK_MAX_AGE_DAYS` | `365` | yes | How long the current key-encryption key may be in use before the daily `keys.kek-age` job rotates it. 0 leaves that rotation to you: `keys.kek-rotate-now`, or a new key in `keys.kek*` with the old one in `keys.previousKek*`. Above 0, a key in a key management service that exposes rotate is rotated once this process has seen it for that many days. A key read into the process, and a PKCS#11 key, are not rotated; the job logs `STS-KEYS-0219` and leaves the key. The first time a key is seen starts the clock, and a successful rotation starts it again. |
| `keys.source` | `STS_KEYS_SOURCE` | `auto` | **restart** — the signing keys are loaded once, before the listener binds; changing where they come from after that would mean a running service holding keys from one source and reporting another | `auto` follows the MODE — generated in development, persisted in product — and is what almost every deployment wants. The other two override it. |
| `keys.plaintextRetention` | `STS_KEYS_PLAINTEXT_RETENTION` | `timed` | yes | THREE WORDS RATHER THAN A FLAG, because the middle one is the default and a boolean could only have reached two of them. `timed` decrypts a realm's signing key on first use and purges it once it has gone unused for `keys.plaintextTtlS`. |
| `keys.plaintextTtlS` | `STS_KEYS_PLAINTEXT_TTL_S` | `300` | yes | Under `keys.plaintextRetention: timed`, how long a decrypted signing key may sit unused before it is dropped. The clock restarts on every use, so a busy realm keeps its key and an idle one lets it go. |
| `keys.dataKeyIdleS` | `STS_KEYS_DATA_KEY_IDLE_S` | `300` | yes (per process) | How long a data encryption key may go unused in a process before it is dropped from that process's memory; it is unwrapped again under the key-encryption key at its next use. |
| `keys.caKeyIdleS` | `STS_KEYS_CA_KEY_IDLE_S` | `60` | yes | The certificate authority's private keys (the Root, each Intermediate and Issuing CA), and those kept with it (the SSH user authorities', pinned signers' and the Certificate Workbench's), are held sealed in each process's memory and unsealed for the signature that needs one. An unsealed key is kept this many seconds after its last use, then sealed again (its bytes zeroed); 0 unseals the key for every signature. A key in an HSM is never in memory. See [Keys in memory](key-management.md#keys-in-memory). |
| `keys.secureHeapBytes` | `STS_KEYS_SECURE_HEAP_BYTES` | `67108864` | **restart** — node takes --secure-heap when a process starts: the front process restarts itself with it before it loads anything, and every request worker thread shares it | The size of the arena OpenSSL keeps the private keys it parses in (node's --secure-heap): guard-paged, left out of a core dump, zeroed when freed, and locked in memory where RLIMIT_MEMLOCK allows. |
| `keys.pkcs11Module` | `STS_KEYS_PKCS11_MODULE` | *(empty)* | **restart** | The PKCS#11 module that `keys.kekProvider=pkcs11` and HSM signing keys load: `yubihsm_pkcs11.so` for a YubiHSM 2 (with `yubihsm-connector`), `libsofthsm2.so` for SoftHSM2. It needs the `pkcs11js` package. See [Keys in a hardware security module](hsm.md). |
| `keys.pkcs11Mechanism` | `STS_KEYS_PKCS11_MECHANISM` | `auto` | **restart** | How the HSM wraps a data key. `auto` uses `CKM_AES_GCM`, then `CKM_AES_KEY_WRAP_PAD`, then the YubiHSM's `CKM_YUBICO_AES_CCM_WRAP`, whichever the module offers first. A data key that is already wrapped still unwraps after a change. |
| `keys.pkcs11GenerateKey` | `STS_KEYS_PKCS11_GENERATE_KEY` | `false` | **restart** | On, the service makes the HSM key-encryption key at the first start (AES-256, not extractable). Only the front process makes it. In a cluster, make the key with the HSM's tool instead. |
| `keys.pkcs11Sessions` | `STS_KEYS_PKCS11_SESSIONS` | `4` | **restart** | The most PKCS#11 sessions each process keeps open on a token. A YubiHSM 2 has 16 sessions across all processes and nodes. |
| `keys.pkcs11TimeoutMs` | `STS_KEYS_PKCS11_TIMEOUT_MS` | `60000` | **restart** | How long an HSM operation, and the wait for a session, may take before it is refused (`STS-KEYS-0216`). 0 for no limit. |
| `keys.pkcs11QueueLimit` | `STS_KEYS_PKCS11_QUEUE_LIMIT` | `1000` | **restart** | How many HSM operations may wait for a session of one token in one process. One past it is refused (`STS-KEYS-0215`). |
| `keys.storeTimeoutMs` | `STS_KEYS_STORE_TIMEOUT_MS` | `30000` | yes | How long one attempt of a call to OpenBao or Vault or a cloud key or secret service may wait, given to each SDK as its own timeout. |
| `keys.storeAttempts` | `STS_KEYS_STORE_ATTEMPTS` | `3` | yes | Attempts in all for such a call: the cloud SDKs' own retry bound, and for OpenBao or Vault a call with no answer, a 5xx or a 429 made again (`STS-KEYS-0214`). |
| `keys.kekRegion` | `STS_KEYS_KEK_REGION` | *(empty)* | **restart** — read once at startup | The AWS region for Secrets Manager and AWS KMS. Empty uses the SDK's own resolution (AWS_REGION, the shared config file, the instance metadata service), which is what an in-cluster deployment relies on. |
| `keys.pkcs11PinProvider` | `STS_KEYS_PKCS11_PIN_PROVIDER` | `none` | **restart** | Where the token PIN is read from: `file`, `aws`, `gcp`, `azure` or `vault`, never a setting's value. For a YubiHSM 2, the PIN is the authentication key's id in four hex digits followed by its password. A JSON object of PINs keyed by token label serves several tokens. |
| `keys.pkcs11PinRef` | `STS_KEYS_PKCS11_PIN_REF` | *(empty)* | **restart** | Where the PIN is in that provider. |
| `keys.pkcs11PinField` | `STS_KEYS_PKCS11_PIN_FIELD` | *(empty)* | **restart** | The member of a JSON secret that holds the PIN. Empty means the whole value is the PIN. |
| `keys.signingKeyStore` | `STS_KEYS_SIGNING_KEY_STORE` | `software` | yes, per realm | `pkcs11` makes the realm's classical signing keys (RS256, XML, and the curve keys the module can make) in the HSM, where they cannot be extracted, and signs there. Post-quantum keys always stay in software. It applies to key sets made or rotated after the change, and needs a keystore that persists. |
| `keys.signingKeyToken` | `STS_KEYS_SIGNING_KEY_TOKEN` | *(empty)* | **restart** | The PKCS#11 URI of the token that signing keys are made on (`pkcs11:token=<label>`). Every process opens it at start. |
| `keys.pkcs11SynchronousSign` | `STS_KEYS_PKCS11_SYNCHRONOUS_SIGN` | `false` | yes, per realm | Off, the default: nothing done with a realm's key in the HSM waits on the event loop. Every door (a JWS or access token, an XML signature, a SAML assertion, a WS-Federation response, a WS-Trust token, an XML or JWE decryption, a key set's certificates) uses the binding's asynchronous `C_SignAsync`, `C_DecryptAsync` and `C_DeriveKeyAsync`. A blocking call is refused (`STS-KEYS-0209`): what a module with no asynchronous call gets. On, the opt-in to blocking calls: such a module calls `C_Sign`, `C_Decrypt` or `C_DeriveKey` and the event loop waits for the token. See [Keys in a hardware security module](hsm.md). |
| `keys.pkcs11CompositeKeys` | `STS_KEYS_PKCS11_COMPOSITE_KEYS` | `false` | yes, per realm | Off, the default: every composite ML-DSA key is made in software. On, an ML-DSA-87-ES384 or ML-DSA-65-ES384 key is made in the HSM as two token keys, an ML-DSA key and an EC P-384 key, under one reference: each half signs there and the composite signature is assembled from the two, and no private half leaves the token. It covers a realm's published composite keys where keys.signingKeyStore is `pkcs11`, and a certificate authority key of one of those algorithms where pki.caKeysInHsm puts CA keys in the token. The token must offer CKM_ML_DSA with a context string (CK_SIGN_ADDITIONAL_CONTEXT) through a binding that can pass one; where it cannot (`STS-KEYS-0291`) the key is made in software and the log says why. It applies to a key made after the change. See [Keys in a hardware security module](hsm.md). |
| `keys.cellKekProvider` | `STS_CELL_KEK_PROVIDER` | `none` | **restart** — the key is read once, before the store is restored | The provider of THIS CELL's key-encryption key, which seals what the cell stores of its own (#98). Five providers, as `keys.kekProvider`, and `pkcs11`, the cell's own HSM. |
| `keys.cellKekRef` | `STS_CELL_KEK_REF` | *(empty)* | **restart** — read once at startup | Where the cell key is, in the provider `keys.cellKekProvider` names: a path, an ARN, a resource or a Vault read path. It must NOT be the service key's location; that is refused. |
| `keys.cellKekField` | `STS_CELL_KEK_FIELD` | *(empty)* | **restart** — read once at startup | The member of a JSON secret that holds the cell key. Empty takes the value whole, as `keys.kekField` does. |
| `keys.cellKekRegion` | `STS_CELL_KEK_REGION` | *(empty)* | **restart** — read once at startup | The AWS region the cell key is read from — the cell's own. Empty uses the SDK's own resolution (AWS_REGION and the rest), NOT `keys.kekRegion`: the cell key has no fallback of any kind. |
| `keys.cellKekVault` | `STS_CELL_KEK_VAULT` | *(empty)* | **restart** — read once at startup | The Azure Key Vault URL (https://&lt;name>.vault.azure.net) or the HashiCorp Vault endpoint the cell key is read from — the cell's own. Empty uses NOTHING of `keys.kekVault`: the cell key has no fallback of any kind, so the `azure` provider refuses to read it without this. |
| `keys.dataKeyRotationDays` | `STS_KEYS_DATA_KEY_ROTATION_DAYS` | `365` | yes (per process) | How long a data encryption key seals new values before the keys.data-key-rotate job replaces it with a new one; the re-encryption job then re-seals what the old one sealed. |
| `keys.directoryCipher` | `STS_KEYS_DIRECTORY_CIPHER` | `aes-256-gcm` | yes (per process) | The cipher of the data encryption keys that seal values stored on directory entries (private keys, client secrets, authenticator secrets, recovery codes and the rest). |
| `keys.dataKeyActivationLeadSeconds` | `STS_KEYS_DATA_KEY_ACTIVATION_LEAD_SECONDS` | `300` | yes (per process) | How long a rotated data encryption key is published before values are sealed under it, so every process and every node holds it before anything sealed under it is read. |
| `keys.dataKeyMaxEncryptions` | `STS_KEYS_DATA_KEY_MAX_ENCRYPTIONS` | `2147483648` | yes (per process) | How many values one AES-GCM data encryption key may seal. Random 96-bit IVs are safe for at most 2^32 encryptions under one key (NIST SP 800-38D section 8.3), so the default is half of that, 2^31, and this setting cannot be raised past 2^32 less 2^24, the room left for the few values a process may seal while its next reservation is on its way. |
| `keys.dataKeyEncryptionBlock` | `STS_KEYS_DATA_KEY_ENCRYPTION_BLOCK` | `16384` | yes (per process) | How many encryptions under one data encryption key a process reserves in the store at once, against keys.dataKeyMaxEncryptions. A larger block is fewer writes of the data-key row; what a process reserved and did not use is counted as used. |
| `keys.dataKeyRetireAfterDays` | `STS_KEYS_DATA_KEY_RETIRE_AFTER_DAYS` | `7` | yes (per process) | How long a replaced data encryption key is kept after its successor became current. It is destroyed only after this AND once nothing in the store is sealed under it; destruction cannot be undone. |
| `keys.previousKekProvider` | `STS_PREVIOUS_KEK_PROVIDER` | `none` | **restart** — the key is read once, before the store is restored | To rotate the key-encryption key: point keys.kek\* at the NEW key and this at the OLD one, and start. Every data encryption key still wrapped under the old key is re-wrapped under the new one and written back; once every node has started that way, set this back to none. |
| `keys.previousKekRef` | `STS_PREVIOUS_KEK_REF` | *(empty)* | **restart** — read once at startup | Where the previous key is, in the provider keys.previousKekProvider names: a path, an ARN, a resource or a Vault read path. It has no fallback. |
| `keys.previousKekField` | `STS_PREVIOUS_KEK_FIELD` | *(empty)* | **restart** — read once at startup | The member of a JSON secret that holds the previous key. Empty takes the value whole. |
| `keys.previousKekRegion` | `STS_PREVIOUS_KEK_REGION` | *(empty)* | **restart** — read once at startup | The AWS region the previous key is read from. Empty uses the SDK's own resolution. |
| `keys.previousKekVault` | `STS_PREVIOUS_KEK_VAULT` | *(empty)* | **restart** — read once at startup | The Azure Key Vault URL or the HashiCorp Vault endpoint the previous key is read from. It has no fallback. |
| `keys.previousCellKekProvider` | `STS_PREVIOUS_CELL_KEK_PROVIDER` | `none` | **restart** — the key is read once, before the store is restored | To rotate this cell's key-encryption key: point keys.cellKek\* at the NEW key and this at the OLD one, and start. Every data encryption key of this cell still wrapped under the old key is re-wrapped under the new one and written back; once every node of the cell has started that way, set this back to none. |
| `keys.previousCellKekRef` | `STS_PREVIOUS_CELL_KEK_REF` | *(empty)* | **restart** — read once at startup | Where the previous cell key is, in the provider keys.previousCellKekProvider names: a path, an ARN, a resource or a Vault read path. It has no fallback. |
| `keys.previousCellKekField` | `STS_PREVIOUS_CELL_KEK_FIELD` | *(empty)* | **restart** — read once at startup | The member of a JSON secret that holds the previous cell key. Empty takes the value whole. |
| `keys.previousCellKekRegion` | `STS_PREVIOUS_CELL_KEK_REGION` | *(empty)* | **restart** — read once at startup | The AWS region the previous cell key is read from. Empty uses the SDK's own resolution. |
| `keys.previousCellKekVault` | `STS_PREVIOUS_CELL_KEK_VAULT` | *(empty)* | **restart** — read once at startup | The Azure Key Vault URL or the HashiCorp Vault endpoint the previous cell key is read from. It has no fallback. |
| `keys.kidFormat` | `STS_KEYS_KID_FORMAT` | `internal` | yes, per realm | What the `kid` header of every JWT the realm signs names its key by: `internal` is this service's own opaque `sts-…` name; `jwk-thumbprint-uri` is the RFC 9278 JWK Thumbprint URI, `urn:ietf:params:oauth:jwk-thumbprint:sha-256:<RFC 7638 thumbprint>`. **While it is on, the JWKS lists every signing key twice**, under both names, so tokens signed before the switch still verify; turning it off again drops the second entries. It names the key, not its certificate — that is `x5c`/`x5u` ([PKI](pki.md)). |
| `keys.kekProvider` | `STS_KEYS_KEK_PROVIDER` | `file` | **restart** — the key-encryption key is read once, at startup, before the signing keys are decrypted | Where the key-encryption key that wraps every data encryption key is. `file`, `aws`, `gcp`, `azure` and `vault` READ a 32-byte key into this process from a mounted file or a secret store; `file` is the default because it needs nothing. |
| `keys.signerModel` | `STS_KEYS_SIGNER_MODEL` | `per-algorithm` | yes, per realm | How the realm's signing keys are divided (#68). `per-algorithm` is one key per JWS algorithm, shared by every JOSE use, and one RSA key for XML. `hybrid-groups` gives each of five signer groups (OAuth/OIDC tokens, verifiable credentials, Security Event Tokens, WS-Trust and GNAP, XML) keys of its own: RSA-3072, P-256 and P-384, each certified together with an ML-DSA key (65, 44, 87) in one hybrid certificate (ITU-T X.509 clause 9.8), and SLH-DSA-SHA2-128s alone — 35 key pairs, made in the background when the realm is switched or the service starts. Every key is a key pair of its own; the certificate is what is shared. A JOSE signature made for a group's use signs with that group's key for its algorithm (RS*/PS* → RSA-3072, ES256, ES384, ML-DSA-44/65/87, SLH-DSA-SHA2-128s); any other algorithm still signs with the per-algorithm key. The JWKS publishes the JOSE groups' keys after the per-algorithm ones — classical keys with their hybrid certificate in `x5c`, a partnered ML-DSA key without. Every XML signature (SAML 2.0 and 1.1, WS-Federation, WS-Trust, federation, signed metadata) signs with the `xml` group's RSA-3072 key and carries its hybrid certificate; that key also decrypts what a partner encrypts to it. Group keys rotate with `signing.rotationIntervalDays` (the `credentials` group with `signing.credentialRotationIntervalDays`), one unit per certificate: a hybrid pair's two keys are minted, published, promoted and retired together. `saml.signatureAlgorithm` can then also name the XML group's ECDSA and post-quantum keys. |
| `keys.credentialSigner` | `STS_KEYS_CREDENTIAL_SIGNER` | `dedicated` | yes, per realm | Which key signs the realm's `dc+sd-jwt` and `jwt_vc_json` credentials and their Token Status List Tokens (#1880). `dedicated` is a key of their own per algorithm family, used for nothing else, under a certificate whose subjectAltName names every issuer identifier the realm answers to as a URI, with `id-kp-documentSigning` (RFC 9336), no DNS name and no TLS usage. The certificate is re-issued when those identifiers change. `realm-key` signs with the realm's general JOSE key, as 1.0.0 did. See [The credential-signing certificate](verifiable-credentials.md#the-credential-signing-certificate). |
| `keys.credentialSignerRotationIntervalDays` | `STS_KEYS_CREDENTIAL_SIGNER_ROTATION_INTERVAL_DAYS` | `365` | yes, per realm | How long a dedicated credential signer's key signs before `keys.credential-signer-rotate` makes the next key of its family (#2220). The key it replaces signs nothing more and stays published, so every credential it signed goes on verifying. Counted from when the job first saw the key. 0 switches the schedule off. Product mode only. |
| `keys.encryptionKemAlgs` | `STS_KEYS_ENCRYPTION_KEM_ALGS` | *(empty)* | yes, per realm | The ML-KEM and HPKE JWE algorithms the realm holds a **decryption** key for (#82): one key pair per algorithm, published in the realm's JWKS (`use: enc`, with its `alg`) and advertised in `request_object_encryption_alg_values_supported` and `assertion_encryption_alg_values_supported`, so a client can encrypt a request object, an RFC 7523 / 7522 assertion or an OID4VCI Credential Request with post-quantum or PQ/T hybrid key establishment. `HPKE-10-KE` is X-Wing (ML-KEM-768 + X25519). **Empty by default, and an administrator's choice** — see [Post-quantum key establishment](post-quantum-encryption.md): every one of these algorithms is from an Internet-Draft. The [Iya authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms) accept an AKP key. A JOSE library outside that set may reject the whole JWK Set, so publishing one stays an administrator's choice. Encrypting *to* a client that registered one of these algorithms needs nothing here. |
| `keys.encryptionKeyRotationIntervalDays` | `STS_KEYS_ENCRYPTION_KEY_ROTATION_INTERVAL_DAYS` | `180` | yes, per realm | How long the request object encryption keys, the OpenID4VCI request-encryption key and the KEM decryption keys are kept before `keys.encryption-key-rotate` replaces them (#2220). The new key is published at once. Counted from when the job first saw the key. 0 switches the schedule off. Product mode only. |
| `keys.encryptionKeyOverlapDays` | `STS_KEYS_ENCRYPTION_KEY_OVERLAP_DAYS` | `30` | yes, per realm | How long a replaced request decryption key still opens what a client encrypted to it before it read the new one. It is published nowhere meanwhile. |
| `keys.offerKemEncryption` | `STS_KEYS_OFFER_KEM_ENCRYPTION` | `false` | yes, per realm | Whether the realm OFFERS the ML-KEM and HPKE JWE algorithms for encrypting to a client (#82): in `id_token_`, `userinfo_`, `authorization_` and `introspection_encryption_alg_values_supported`, in OID4VCI's `credential_response_encryption`, and at registration. **Off by default**, because the OpenID conformance suite, and some client libraries other than the [Iya authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms), reject a discovery list naming algorithms they do not know. With it off, a client that registered one while it was on is refused its next encrypted response, never sent it in the clear. See [Post-quantum key establishment](post-quantum-encryption.md). |
| `keys.postQuantumSigning` | `STS_KEYS_POST_QUANTUM_SIGNING` | `true` | yes, per realm | Whether the realm signs, publishes and verifies the post-quantum and composite JWS algorithms (ML-DSA, SLH-DSA, composite ML-DSA). **On by default.** Off: no post-quantum signing key in `/oauth2/jwks` or the DID document (standby, pinned and signer-group keys included); no post-quantum algorithm in any `*_alg_values_supported` or `*_alg_values` list of the discovery, RFC 8414, OpenID Federation, OpenID4VCI and OpenID4VP documents; a JWS signed with one refused wherever the realm verifies one (`STS-KEYS-0157`); a registration naming one refused as an algorithm the realm does not offer; and a signature one would still need — a client registered while it was on, a configured credential or HTTP message signature algorithm — refused rather than made with an unpublished key (`STS-KEYS-0158`). For clients and test suites whose JOSE libraries cannot parse an AKP key or lack these algorithms, the OpenID conformance suite among them. The [Iya authentication libraries](authentication-libraries.md#signature-and-encryption-algorithms) accept an AKP key and verify these algorithms. **Not changed:** COSE (passkeys), XML signatures, TLS, certificate algorithms, the ML-KEM encryption keys, the ML-DSA alternative key a `hybrid-groups` certificate carries in `x5c`, and `oidfed.signingAlg` (keep it classical in such a realm: its own ML-DSA statements would still be signed, and others' refused). See [Post-quantum signing, switched off](oauth-oidc.md#post-quantum-signing-switched-off). |
| `keys.eddsaSigning` | `STS_KEYS_EDDSA_SIGNING` | `false` | yes, per realm | Whether the realm signs with EdDSA (Ed25519, Ed448) and publishes its `kty: OKP` signing keys. **Off by default** (#1292), because the OpenID conformance suite cannot parse an OKP key in a JWK Set. Off: no OKP signing key in `/oauth2/jwks`; EdDSA not in the ID Token, UserInfo, introspection or JARM signing lists of discovery; a client cannot register it for those responses; and such a signature still asked for (a client registered while it was on, or an SSF, WS-Trust or Provider Commands algorithm naming EdDSA) is refused (`STS-KEYS-0165`). **Not changed:** EdDSA signed by a client (client assertions, DPoP proofs, request objects, wallet proofs) is still verified and advertised as accepted; an algorithm an operator configures (`oauth2.accessTokenSigningAlg`, `oidfed.signingAlg`, `oid4vci.credentialSigningAlgorithm`) still signs, so keep it off EdDSA here. See [EdDSA signing, off by default](oauth-oidc.md#eddsa-signing-off-by-default). |
| `keys.signingAlgorithms` | `STS_KEYS_SIGNING_ALGORITHMS` | *(empty)* | yes, per realm | The JWS algorithms the realm signs with and publishes keys for. **Empty, the default, leaves every algorithm the realm otherwise has**, less `ES256K` in product mode, where secp256k1 is used only when listed. A list must include `RS256`, which OpenID Connect Discovery requires. With a list: no signing key for an unlisted algorithm in `/oauth2/jwks` (an RSA key serves every RS and PS algorithm, so it stays); an unlisted algorithm is not in the ID Token, UserInfo, introspection or JARM signing lists of discovery; a client cannot register one for those responses; a signature still asked for with one is refused (`STS-KEYS-0166`); and an unlisted `oauth2.accessTokenSigningAlg` signs with RS256. A credential is refused while `oid4vci.credentialSigningAlgorithm` (default `ES384`) names an unlisted algorithm. `keys.postQuantumSigning` and `keys.eddsaSigning` still apply. What the realm accepts from clients does not change. See [Limiting a realm to named signing algorithms](oauth-oidc.md#limiting-a-realm-to-named-signing-algorithms). |
| `keys.pqcOnly` | `STS_KEYS_PQC_ONLY` | `false` | yes, per realm | Whether this realm signs ONLY with post-quantum algorithms, on JOSE, COSE, XML and Data Integrity. **Off by default.** On: each signing list narrows to its post-quantum algorithms, or to all of them where it names none, and a signature in a classical one is refused. What this realm ACCEPTS does not change. **RS256 stays for ID Tokens**, because OpenID Connect Discovery requires it, and is used only for a client that registered it or registered no algorithm. Certificate algorithms and DKIM are not changed. It cannot be on while `keys.postQuantumSigning` is off. A relying party that cannot verify ML-DSA cannot read what this realm signs. Every [Iya authentication library](authentication-libraries.md#signature-and-encryption-algorithms) can; a relying party outside that set may not. |
| `keys.peerRsaMinBits` | `STS_KEYS_PEER_RSA_MIN_BITS` | `2048` (`3072` in product) | yes, per realm | The smallest RSA key this realm accepts from somebody else: a JWS (a client assertion, a DPoP proof, a request object, a partner's ID Token), an HTTP message signature, a certificate it relies on, and the smallest RFC 3526 group PKINIT agrees a key over. 2048 to 16384. **An installation upgraded from 1.1.x keeps 2048**: the upgrade script stores it. WebAuthn passkeys and webauthn-attestation certificates follow `webauthn.acceptRsa2048`: off holds them to this floor, and on keeps RFC 8230's 2048. This service's own keys stay at 2048. XML signatures have their own floor, `saml.xmlSignatureMinRsaBits`. See [Peers' RSA keys](key-management.md#peers-rsa-keys). |
| `keys.peerRsaHonourGrandfathered` | `STS_KEYS_PEER_RSA_HONOUR_GRANDFATHERED` | *(follows `saml.xmlSignatureRsaHonourGrandfathered`)* | yes, per realm | Whether a peer RSA key of at least 2048 bits that was already registered when 1.2.0 first ran in the realm (a JWK on an application, a certificate on a partner or a person) keeps verifying under `keys.peerRsaMinBits`. Until the realm's record is made, every such key is honoured; a new registration never is. See [Peers' RSA keys](key-management.md#peers-rsa-keys). |
| `keys.storedCertificateRsaFloor` | `STS_KEYS_STORED_CERTIFICATE_RSA_FLOOR` | `true` | yes, per realm | Whether storing an outside certificate on a person or an application (`add-certificate`, on the console or `/admin-api`) refuses one whose RSA key is under `keys.peerRsaMinBits` or `saml.xmlSignatureMinRsaBits`, the floors it meets at a certificate sign-in and on a signed WS-Trust request (`STS-ADMIN-1102`). Off stores it as before, and each use still refuses it. A certificate already stored is never re-judged. |
| `keys.retainApplicationAssertionPrivateKey` | `STS_KEYS_RETAIN_APPLICATION_ASSERTION_PRIVATE_KEY` | `false` | yes, per realm | Whether an application's issued RFC 7523 or RFC 7522 assertion private key is stored on its entry, sealed, as well as handed to the operator once. Off, the default in every mode since 1.3.0: the entry stores an empty private key and the issue answer carries the key once, so one holder has it. On restores the sealed copy on the entry and the answer does not repeat it. A key already stored stays until it is replaced. This service's own console, portal and debugger keys are always stored. A person's issued key is unchanged. |
| `keys.acceptedSigningAlgorithms` | `STS_KEYS_ACCEPTED_SIGNING_ALGORITHMS` | *(empty)* | yes, per realm | The JWS algorithms this realm accepts from anybody: client assertions, DPoP proofs, request objects, wallet proofs, federation statements, its own tokens. **Empty, the default, accepts everything each use case otherwise does**, except ES256K in product mode: secp256k1 is not an approved curve, so it is accepted there only where this list or `keys.signingAlgorithms` names it, and an XML signature on that curve follows the same rule. A signature in an unlisted algorithm is refused before any key operation. A list must include everything `keys.signingAlgorithms` lists, and RS256 where that is empty, or the realm refuses its own tokens. The HS rows are what `client_secret_jwt` uses; leave them out only if no client does. |
| `cose.algorithms` | `STS_COSE_ALGORITHMS` | *(empty)* | yes, per realm | The COSE algorithms this realm signs status-list CWTs and `vc+cose` credentials with, in order. **Empty, the default, leaves what each use case does today.** A hybrid (`ML-DSA-87-ES384`, `ML-DSA-65-ES384`) is signed with only where this list names it and `keys.postQuantumSigning` is on, and only by the VC API's hybrid `vc+cose` issuers: mdoc and the status-list CWTs never use one. Passkeys are not governed here: see `webauthn.algorithms`. |
| `cose.acceptedAlgorithms` | `STS_COSE_ACCEPTED_ALGORITHMS` | *(empty)* | yes, per realm | The COSE algorithms this realm accepts in an mdoc's IssuerAuth and DeviceAuth, a status-list CWT and a `vc+cose` credential. **Empty, the default, accepts what each already does**, which a specification may narrow further: an mdoc never takes RSA. In product mode ES256K (-47) is accepted only where this list names it, because secp256k1 is not an approved curve. Passkeys are not governed here. |
| `saml.signatureAlgorithms` | `STS_SAML_SIGNATURE_ALGORITHMS` | *(empty)* | yes, per realm | The XML signature algorithms this realm may sign with, in order. **Empty, the default, leaves `saml.signatureAlgorithm` free.** `saml.signatureAlgorithm` remains the one chosen and must be within the list. An algorithm this realm holds no XML key for falls back to the first listed one it does. |
| `saml.acceptedSignatureAlgorithms` | `STS_SAML_ACCEPTED_SIGNATURE_ALGORITHMS` | *(empty)* | yes, per realm | The XML SignatureMethods this realm accepts, on SP requests and metadata, RFC 7522 assertions, partner assertions and WS-Security. **Empty, the default, accepts everything it otherwise verifies**, except that product mode refuses a weak method (RIPEMD-160, SHA-224, SHA3-224) unless this list names it. `saml.allowSha1Signatures` still decides SHA-1, and a listed SHA-1 method is refused while it is off. |
| `saml.acceptedDigestAlgorithms` | `STS_SAML_ACCEPTED_DIGEST_ALGORITHMS` | *(empty)* | yes, per realm | The XML DigestMethods this realm accepts. **Empty, the default, accepts every one it computes**, except that product mode refuses a weak digest (RIPEMD-160, SHA-224, SHA3-224) unless this list names it. `saml.allowSha1Signatures` still decides SHA-1. |
| `vc.cryptosuites` | `STS_VC_CRYPTOSUITES` | *(empty)* | yes, per realm | The W3C Data Integrity cryptosuites this realm signs with, in order: VC API issuance, the Bitstring status list, zcap and bbs-2023. **Empty, the default, leaves what each use case does today.** A pairing-based suite (bbs-2023) is signed only where this list names it. |
| `vc.acceptedCryptosuites` | `STS_VC_ACCEPTED_CRYPTOSUITES` | *(empty)* | yes, per realm | The W3C Data Integrity cryptosuites this realm accepts: holder proofs, VC API verification, zcap and bbs-2023 derived proofs. **Empty, the default, accepts what each already does**, except a pairing-based suite (bbs-2023), which is accepted only where this list names it. |
| `pki.acceptedSignatureAlgorithms` | `STS_PKI_ACCEPTED_SIGNATURE_ALGORITHMS` | *(empty)* | yes, per realm | The signature algorithms this realm accepts on a certificate in a path it validates, naming the row and not the OID. **Empty, the default, accepts everything path validation otherwise does**, which SHA-1 and MD5 are not. Listing too little refuses this realm's own hierarchy, so include what `pki.signatureAlgorithm` issues with. |
| `oauth2.httpSignatureAcceptedAlgorithms` | `STS_OAUTH2_HTTP_SIGNATURE_ACCEPTED_ALGORITHMS` | *(empty)* | yes, per realm | The RFC 9421 HTTP Message Signature algorithms this realm accepts, from OAuth clients and GNAP clients alike. **Empty, the default, accepts every one it verifies.** A signature in an unlisted algorithm is refused before any key operation. |
| `keys.jwksCertificateUrl` | `STS_KEYS_JWKS_CERTIFICATE_URL` | `false` | yes, per realm | Whether `/oauth2/jwks` names each key's certificate chain with `x5u` (RFC 7517 section 4.6) instead of carrying it in `x5c`. **Off by default.** The address is `/pki/chain/{scope}/{sha256}.pem`. A key whose chain that address cannot serve keeps its `x5c`. A token's own `x5c` or `x5u` header is unaffected. See [Naming a published key's certificates by URL](oauth-oidc.md#naming-a-published-keys-certificates-by-url). |
| `secrets.allowLocalSecrets` | `STS_SECRETS_ALLOW_LOCAL_SECRETS` | `false` | no | Off, the default, product mode takes its key-encryption keys (`keys.kekProvider`, `keys.cellKekProvider`) from a secret store or a key management service, and a database password from a secret store; a key-encryption key in a file, or a database password in a file or in the connection string, stops the service. On, those are accepted, which leaves the secret on the host. A previous key-encryption key may be a file either way. Development mode accepts them whatever this says. |
| `keys.kekTransitMount` | `STS_KEYS_KEK_TRANSIT_MOUNT` | `transit` | **restart** — the key-encryption key is reached once, at startup | Where the Transit secrets engine is mounted, for keys.kekProvider (or keys.previousKekProvider) `vault-transit`. A plain path; anything else is refused. |
| `keys.kekFile` | `STS_KEYS_KEK_FILE` | `/run/secrets/sts-kek` | **restart** — read once at startup | The path the `file` provider reads. At least 32 bytes, as raw bytes, hex or base64 — `openssl rand -base64 32 > /run/secrets/sts-kek`. |
| `keys.kekRef` | `STS_KEYS_KEK_REF` | *(empty)* | **restart** — read once at startup | What the cloud providers name the secret by: an AWS Secrets Manager name or ARN, a GCP resource name (projects/&lt;p>/secrets/&lt;s>, with /versions/latest added when no version is given), an Azure Key Vault secret name, or a HashiCorp Vault read path. |
| `keys.kekVault` | `STS_KEYS_KEK_VAULT` | *(empty)* | **restart** — read once at startup | The Azure Key Vault URL (https://&lt;name>.vault.azure.net, or a Managed HSM's, for `azure` and `azure-keys`) or the HashiCorp Vault endpoint. Empty lets the Vault SDK fall back to VAULT_ADDR, which is what an agent sidecar sets. |

### Devices

The device register (#164): every phone, computer and host this realm knows,
owned by a person or by an application, and the keys each is recognised by.
[Devices](devices.md) is the guide; Protocols → **Device registration**
(`/admin/device-registration`) draws these rows. `devices.maxPerPerson` was
`oauth2.maxDevicesPerPerson` until 2026-09-26.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `devices.maxPerPerson` | `STS_DEVICES_MAX_PER_PERSON` | `20` | yes | How many device entries (ou=devices) one person owns. A Native SSO sign-in from a device not seen before makes one; at the bound it replaces the person's least recently used device whose sign-on session has ended — or, failing that, their least recently used one. An administrator's registration at the bound is refused instead (STS-DEVICE-0002). |
| `devices.maxPerApplication` | `STS_DEVICES_MAX_PER_APPLICATION` | `1000` | yes | How many device entries one application entry owns — a workload or server host registering the machines it runs on. A registration at the bound is refused (STS-DEVICE-0003); nothing is replaced to make room. |
| `devices.maxKeysPerDevice` | `STS_DEVICES_MAX_KEYS_PER_DEVICE` | `10` | yes | How many keys (a certificate, a JWK or DPoP key, a linked WebAuthn credential) one device holds. The Native SSO secret is not counted. A key past it is refused (STS-DEVICE-0006). |
| `devices.eventsKept` | `STS_DEVICES_EVENTS_KEPT` | `5000` | yes | How many device creations, removals, evictions and compliance changes this realm keeps for Monitoring → Devices. The oldest is dropped when a new one is recorded past it. |
| `devices.complianceFeedMaxReports` | `STS_DEVICES_COMPLIANCE_FEED_MAX_REPORTS` | `500` | yes | The most device reports one POST /admin-api/device-compliance (the MDM or posture feed, under the device:compliance scope) may carry. A larger batch is refused whole (STS-DEVICE-0034) rather than applied in part, so a feed knows to split it. |
| `devices.challengeTtlSeconds` | `STS_DEVICES_CHALLENGE_TTL_SECONDS` | `300` | yes | How long a challenge /portal/devices issues for a key proof, an Android Key Attestation or an Apple App Attest statement may be answered. It is answered once, by the session it was issued to. |
| `devices.maxChallenges` | `STS_DEVICES_MAX_CHALLENGES` | `10000` | yes | How many unanswered enrolment challenges this realm holds. One session holds at most one per purpose; past this the oldest is dropped when a new one is issued. |
| `devices.androidAttestationTrustAnchors` | `STS_DEVICES_ANDROID_ATTESTATION_TRUST_ANCHORS` | *(empty)* | yes | The roots an Android Key Attestation chain must end at, as a PEM bundle. Empty — the default — uses Google's two published hardware attestation roots, shipped in common/pki_device_anchors.json and pinned there by SHA-256. Set, it REPLACES them. |
| `devices.androidMinimumSecurityLevel` | `STS_DEVICES_ANDROID_MINIMUM_SECURITY_LEVEL` | `trusted-environment` | yes | The KeyMint security level an attested Android key must have: a TEE (`trusted-environment`) or a separate secure element (`strongbox`). A SOFTWARE key is never attested, whatever this says. |
| `devices.androidStatusUrl` | `STS_DEVICES_ANDROID_STATUS_URL` | `https://android.googleapis.com/attestation/status` | yes | Where the `devices.android-status-refresh` job downloads Google's Android key attestation status list from (#256): Google's own address by default. Fetched through the outbound rules (`federation.outbound`, https, no redirect, a cap of its own): this setting admits its own host for this download whether or not `security.outboundAllowedHosts` names it; another call to that host needs an entry, and a private address only when the list admits it. A refused download fails the job (`STS-RISK-0046`). Empty dials nobody; the list can still be uploaded on Monitoring → Risk. |
| `devices.androidStatusRefreshS` | `STS_DEVICES_ANDROID_STATUS_REFRESH_S` | `86400` | yes | How often `devices.android-status-refresh` downloads the list from `devices.androidStatusUrl`: daily by default. A list identical to the active one is not loaded again. |
| `devices.androidStatusMaxBytes` | `STS_DEVICES_ANDROID_STATUS_MAX_BYTES` | `16777216` | yes | The most the job reads of the list before it stops. Google's is a JSON document that grows as it revokes; it has a cap of its own rather than `federation.maxResponseBytes`, which is sized for a token response. |
| `devices.androidStatusStaleHours` | `STS_DEVICES_ANDROID_STATUS_STALE_HOURS` | `48` | yes | How long after it was loaded the active list still says anything. Past it the list is stale, and an Android chain is recorded with its revocation UNCHECKED, as with no list at all — which `devices.androidRevocationRequired` decides the consequence of. |
| `devices.androidRevocationRequired` | `STS_DEVICES_ANDROID_REVOCATION_REQUIRED` | `false` | yes | OFF BY DEFAULT. Off, an Android attestation whose revocation could not be checked — no list, a stale one — is still recorded as attested, with the reason. On, in PRODUCT mode, such a chain is recorded as self-asserted, which product refuses for a device key and which makes a WebAuthn statement untrusted. WEAKER OFF: a leaked batch key goes unnoticed while the list cannot be read; on, an install that cannot reach Google attests no Android key. |
| `devices.appleAppAttestTrustAnchors` | `STS_DEVICES_APPLE_APP_ATTEST_TRUST_ANCHORS` | *(empty)* | yes | The root an App Attest certificate chain must end at, as a PEM bundle. Empty — the default — uses the Apple App Attestation Root CA, shipped in common/pki_device_anchors.json and pinned by SHA-256. Set, it REPLACES it. |
| `devices.appleAppAttestAppIds` | `STS_DEVICES_APPLE_APP_ATTEST_APP_IDS` | *(empty)* | yes | The apps whose App Attest keys this realm registers, as TEAMID.bundle.id, comma-separated: the authenticator data's RP ID hash must be the SHA-256 of one. Empty — the default — accepts no App Attest statement at all. |
| `devices.appleAppAttestAllowDevelopment` | `STS_DEVICES_APPLE_APP_ATTEST_ALLOW_DEVELOPMENT` | `false` | yes | Accept a key attested in App Attest's DEVELOPMENT environment (AAGUID `appattestdevelop`), which Apple issues to builds signed for development. Off: only the production environment (`appattest`). |
| `devices.tpmTrustAnchors` | `STS_DEVICES_TPM_TRUST_ANCHORS` | *(empty)* | yes | The roots a TPM Attestation Key certificate must chain to — a TPM manufacturer's EK or AK CA, or the enterprise CA that certified the AK — as a PEM bundle. Nothing is shipped: there are dozens of manufacturers and an operator knows which it buys. Empty verifies no TPM key attestation, so EST and SCEP device keys are self-asserted (and refused in product). |
| `devices.lastUsedResolutionSeconds` | `STS_DEVICES_LAST_USED_RESOLUTION_SECONDS` | `60` | yes | A recognised device's last-used time is written to the directory at most this often, so a busy device is not a directory write on every token request. 0 writes it on every recognition. |
| `devices.expectRegistered` | `STS_DEVICES_EXPECT_REGISTERED` | `false` | yes | On, risk scoring's unregistered-device signal (x2) fires for ANY person whose sign-in no registered device of theirs proved. Off — the default — only for a person who has registered a device. It waits for risk.minimumHistory, as new-device does. |
| `devices.requireCompliantDevice` | `STS_DEVICES_REQUIRE_COMPLIANT_DEVICE` | `false` | yes | OFF BY DEFAULT IN BOTH MODES. On, the issuance policy refuses anything that did not come from the subject's own (or an application's) registered device, compliant and not compromised (STS-DEVICE-0037). The console and the portal are exempt in the built-in policy. |
| `devices.requireCompliantDeviceForAdmin` | `STS_DEVICES_REQUIRE_COMPLIANT_DEVICE_FOR_ADMIN` | `auto` | yes | `auto`, `on` or `off`; `auto` is ON IN PRODUCT and off in development. A person's token to the admin console, or one carrying an `admin:*` scope, is issued only from a compliant registered device of their own (STS-DEVICE-0054). Programs are never asked. The requirement is armed in a realm the first time a console administrator signs in from a compliant device, so a realm with none is not locked out. See [Devices](devices.md). |
| `devices.adminRequirementArmAfterDays` | `STS_DEVICES_ADMIN_REQUIREMENT_ARM_AFTER_DAYS` | `0` | yes | 0 (THE DEFAULT) IS OFF. Above 0, while `devices.requireCompliantDeviceForAdmin` is in force and not yet armed, the first console administrator admitted starts a window of this many days (0–365), and when it closes the requirement arms whether or not anybody has proven a compliant device; Directory > Devices shows the time left. The way back in for a realm it locks out is the management credential through `/admin-api`. |
| `devices.compliantDeviceAttested` | `STS_DEVICES_COMPLIANT_DEVICE_ATTESTED` | `false` | yes | On, a device counts as a compliant registered device — for the rule above and for the `urn:sts:acr:compliant-device` acr — only when it is also attested. |
| `devices.refuseCompromised` | `STS_DEVICES_REFUSE_COMPROMISED` | `true` | yes | ON BY DEFAULT. The issuance policy refuses anything asked for from a registered device marked compromised, for every application (STS-DEVICE-0038). Off, a compromised device is only a risk signal. |
| `devices.browserDevices` | `STS_DEVICES_BROWSER_DEVICES` | `true` | yes | On — the default — a person may choose "Remember this browser" at sign-in or on /portal/devices, and the browser is registered as a device recognised by a cookie holding a token this realm signed and encrypted with keys used for nothing else. |
| `devices.browserTokenLifetimeDays` | `STS_DEVICES_BROWSER_TOKEN_LIFETIME_DAYS` | `180` | yes | How long a remembered browser's cookie and the token in it live. The token is issued again — with the next generation — at every sign-in the browser is recognised at, so this is how long a browser may go UNUSED before it is forgotten. |
| `devices.browserReissueGraceSeconds` | `STS_DEVICES_BROWSER_REISSUE_GRACE_SECONDS` | `60` | yes | For this long after a remembered browser's token is issued again, the token it replaced is still accepted: two tabs signing in at once each carry the older cookie. |
| `devices.browserTokenCertificateHeader` | `STS_DEVICES_BROWSER_TOKEN_CERTIFICATE_HEADER` | `x5u` | yes | Whether a remembered browser's device token names the chain of the key that signed it. Only this service ever reads the token, and it travels in a cookie of at most about 4 KB, so `x5c` (several kilobytes) makes the token too large and it is not issued (STS-DEVICE-0043). |

### Hardware tokens

The hardware-token register (#1955) and what a credential on a token proves.
[Hardware tokens](hardware-tokens.md) is the guide; Protocols → **Hardware
tokens** (`/admin/hardware-tokens-settings`) draws this row. The tokens
themselves are Directory → Hardware tokens. Until #2049 the row was in the
*Devices* group; its key, variable and default did not change.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `hardwareTokens.offered` | `STS_HARDWARE_TOKENS_OFFERED` | `true` | yes | Whether the user portal offers the Hardware tokens tab of Tokens and keys (`/portal/tokens-and-keys`) to a person who holds none. On by default. A token already on the entry stays, and `hardwareTokens.hardwareClaims` still says what a sign-in may claim. This is not an authentication-policy mechanism. |
| `hardwareTokens.hardwareClaims` | `STS_HARDWARE_TOKENS_HARDWARE_CLAIMS` | `inference` | yes | What lets a PKINIT sign-in claim a hardware-bound key (the pkinit-hardware indicator and amr hwk). `inference`, the default and the behaviour before #1955: a smart-card logon certificate whose key this service did not generate, or recorded attestation evidence. `evidence`: only a key a hardware token's attestation covers, and a passkey earns hwk only where its attestation was verified and trusted (swk otherwise). A certificate sign-in over TLS earns hwk, and sc for a key on a smart card, only from evidence in either case, and only for the certificate's holder. |

### PIV

PIV and CAC smart cards and the YubiKey PIV attestation a slot certificate is
issued against. [Hardware tokens](hardware-tokens.md#piv-key-attestation) is
the guide; Protocols → **PIV** (`/admin/piv`) draws these rows. Until #2049
they were in the *Devices* group; keys, variables and defaults did not change.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `piv.offered` | `STS_PIV_OFFERED` | `true` | yes | Whether the user portal offers the PIV tab of Tokens and keys (`/portal/tokens-and-keys`). On by default. A PIV certificate already on the entry stays. Sign-in with a smart card is the authentication policy (`smartCard`, `smartCardCardAuth`) and `piv.cardAuthSignIn`, not this switch. |
| `piv.attestationAnchors` | `STS_PIV_ATTESTATION_ANCHORS` | *(empty)* | yes | The roots a YubiKey PIV key attestation must chain to, as a PEM bundle. Empty uses the two Yubico publishes (Yubico PIV Root CA Serial 263751, and Yubico Attestation Root 1 for firmware 5.7.4 and later), shipped in common/pki_piv_anchors.json and pinned there by SHA-256, with Yubico's PIV intermediates. A certificate here replaces the shipped roots. |
| `piv.requireAttestation` | `STS_PIV_REQUIRE_ATTESTATION` | `false` | yes | On, a request for a piv-auth, piv-sign, piv-key-management or piv-card-auth certificate is refused unless it carries a YubiKey PIV attestation that verifies (STS-PIV-0010). An escrowed piv-key-management key from EST /serverkeygen is the exception: this service generated it. Off, the default, such a request without one is issued with no hardware evidence; a request that carries one that does not verify is refused either way. |
| `piv.pinPolicy` | `STS_PIV_PIN_POLICY` | `any` | yes | What the attestation's PIN policy must be at least. `once`: the PIN once per session (a Bio key's match-once counts); `always`: the PIN before every use (match-always counts). `any`, the default, holds no PIN policy. A key whose attestation is weaker is refused (STS-PIV-0011). |
| `piv.touchPolicy` | `STS_PIV_TOUCH_POLICY` | `any` | yes | What the attestation's touch policy must be at least. `cached`: a touch, remembered for 15 seconds; `always`: a touch for every use. `any`, the default, holds none. A key whose attestation is weaker is refused (STS-PIV-0012). |
| `piv.cardAuthSignIn` | `STS_PIV_CARD_AUTH_SIGN_IN` | `false` | yes | A piv-card-auth (slot 9e) key works without a PIN, for physical access, so its certificate is refused at the TLS sign-in and at PKINIT (STS-PIV-0013) unless this is on. A slot 9e key is certified under piv-card-auth only (STS-PIV-0037), and never earns hwk or sc. |
| `piv.keyEscrow` | `STS_PIV_KEY_ESCROW` | `false` | yes | On, EST /serverkeygen for the piv-key-management profile keeps the generated private key, sealed under the key-encryption key, so the holder (on the portal, after a fresh sign-in) or an administrator holding the PIV key recovery role can recover it and decrypt old mail after a card is lost. Refused where no key-encryption key is held (STS-PIV-0020). An escrowed key is never hardware evidence. Off, the default, /serverkeygen refuses the piv-key-management profile (STS-PIV-0021), so a 9d key is generated on the card and kept nowhere else. |
| `piv.externalIssuers` | `STS_PIV_EXTERNAL_ISSUERS` | *(empty)* | yes | The issuing CAs whose PIV or CAC card certificates sign a person in by the FIPS 201 card UUID: a client certificate one of these issued directly, asserting a policy in piv.externalPolicyOids and carrying exactly one urn:uuid subjectAltName, maps to the one person whose stsPivCardUuid holds that UUID. Never by its name, and no entry is created. The CA must also be in a client truststore, or the handshake refuses it first. Empty, the default, maps nothing. |
| `piv.externalPolicyOids` | `STS_PIV_EXTERNAL_POLICY_OIDS` | `2.16.840.1.101.3.2.1.3.13,2.16.840.1.101.3.2.1.3.18` | yes | The certificate policies, one of which an outside card's certificate must assert to be mapped by its card UUID: by default id-fpki-common-authentication (the Federal PKI Common Policy's PIV Authentication) and id-fpki-certpcy-pivi-hardware (PIV-I). Add a CAC issuer's own hardware policies here. |

### OATH tokens

Counter-based one-time codes (RFC 4226) and the vendor tokens imported from
their PSKC seed files (RFC 6030). [One-time code tokens](one-time-code-tokens.md)
is the guide; Protocols → **OATH tokens** (`/admin/oath-tokens`) draws these
rows. Until #2049 the `hotp.*` rows were in the *TOTP MFA* group and the PSKC
one in *Devices*; keys, variables and defaults did not change.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `hotp.digits` | `STS_HOTP_DIGITS` | `6` | yes | How many digits a NEW counter-based token enrolment (RFC 4226) produces: a YubiKey OTP slot programmed from the portal takes 6 or 8. A token imported from its vendor's PSKC file keeps the length the file names. |
| `hotp.window` | `STS_HOTP_WINDOW` | `10` | yes | RFC 4226 section 7.4's look-ahead: how many presses of a counter-based token that never reached this service are forgiven. A code at the stored counter or up to this many after it is accepted, and the counter moves past it; a code before it never is. Zero accepts only the next code. Live, for every enrolment. |
| `hotp.resyncWindow` | `STS_HOTP_RESYNC_WINDOW` | `100` | yes | How far ahead two CONSECUTIVE codes are searched for when a person resynchronises a token that fell out of the look-ahead (RFC 4226 section 7.4). Two codes in a row are far harder to guess than one, which is what makes the larger search safe. Live. |
| `pskc.allowPlaintextImport` | `STS_PSKC_ALLOW_PLAINTEXT_IMPORT` | `false` | yes | Whether an administrator may import a PSKC seed file (RFC 6030) whose token secrets are NOT encrypted, in product mode. Off by default: such a file has been a list of working second factors on every disk and mailbox it passed through, and a vendor can encrypt it under a pre-shared key or a password (sections 6.1 and 6.2). Development mode accepts one regardless. |

### SSH user certificates

The realm's OpenSSH user certificate authority. [PKI](pki.md#openssh-user-certificates)
is the guide; Protocols → **SSH user certificates** (`/admin/ssh-user-ca`)
draws these rows. Until #2049 they were in the *PKI* group, and they keep their
`pki.` keys, variables and defaults.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `pki.sshUserCaOffered` | `STS_PKI_SSH_USER_CA_OFFERED` | `true` | yes | Whether the user portal offers the SSH tab of Tokens and keys (`/portal/tokens-and-keys`), so a person may ask this realm's SSH user CA for a certificate. On by default. A certificate already issued stays valid until it expires. SPIFFE SSHPOP is a different surface and has no portal page. |
| `pki.sshUserCaAlgorithms` | `STS_PKI_SSH_USER_CA_ALGORITHMS` | `ssh-mldsa-65,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-256,rsa-sha2-512` | yes | Which algorithms the SSH user certificate authority may sign with, in preference order. On **Protocols → PKI** (`/admin/pki`) each name is a checkbox and an order number. The published OpenSSH `TrustedUserCAKeys` line is the first classical name, or `ssh-ed25519` when the list names only `ssh-mldsa-65`. `ssh-mldsa-65` is this service's wire name for raw ML-DSA-65 and is a second authority, left off that line and published at `GET /pki/ssh-user-ca/{scope}?algorithm=ssh-mldsa-65`. Stock OpenSSH cannot verify an ML-DSA certificate yet. `ssh-rsa` (SHA-1) is absent from the list. The ML-DSA authority is created only when this runtime can generate the key. See [PKI](pki.md#openssh-user-certificates). |
| `pki.sshUserCaPqcOnly` | `STS_PKI_SSH_USER_CA_PQC_ONLY` | `false` | yes | When on, a new SSH user certificate is signed by the ML-DSA authority only. Stock OpenSSH cannot verify an ML-DSA certificate yet, so only a server built to verify `ssh-mldsa-65` accepts it. The published `TrustedUserCAKeys` line stays classical; the ML-DSA key is at `GET /pki/ssh-user-ca/{scope}?algorithm=ssh-mldsa-65`. When the realm has no ML-DSA authority the request is refused (`STS-PKI-0297`) and no classical certificate is issued. Certificates already issued keep verifying. Cannot be on while `pki.sshUserCaPqcAlongsideClassical` is on (`STS-PKI-0296`). Off by default. |
| `pki.sshUserCaPqcAlongsideClassical` | `STS_PKI_SSH_USER_CA_PQC_ALONGSIDE_CLASSICAL` | `false` | yes | When on, a new SSH user certificate is issued twice when the ML-DSA authority exists: the classical certificate and an ML-DSA certificate beside it. Cannot be on while `pki.sshUserCaPqcOnly` is on (`STS-PKI-0296`). Off by default. |
| `pki.sshSoftwareLifetimeSeconds` | `STS_PKI_SSH_SOFTWARE_LIFETIME_SECONDS` | `300` | yes | The longest lifetime, in seconds, an SSH user certificate may be issued with for a key no verified hardware evidence covers: a plain key, or an sk- security key sent without a trusted attestation. The request may ask for less. Five minutes by default. |
| `pki.sshHardwareLifetimeSeconds` | `STS_PKI_SSH_HARDWARE_LIFETIME_SECONDS` | `3600` | yes | The longest lifetime, in seconds, an SSH user certificate may be issued with for a key verified hardware evidence covers: an sk- security key whose attestation verified and is trusted, or a key an attested PIV certificate certifies. The request may ask for less. One hour by default, which is also the most. |
| `pki.sshUserCertificateExtensions` | `STS_PKI_SSH_USER_CERTIFICATE_EXTENSIONS` | `permit-X11-forwarding,permit-agent-forwarding,permit-port-forwarding,permit-pty,permit-user-rc` | yes | The OpenSSH certificate extensions (PROTOCOL.certkeys) a new SSH user certificate carries, comma-separated. The default is ssh-keygen's own set; a certificate with none lets its holder sign in without a terminal, forwarding or rc file. no-touch-required may be added too. A name OpenSSH does not define is dropped. |
| `pki.sshGroupPrincipals` | `STS_PKI_SSH_GROUP_PRINCIPALS` | *(empty)* | yes | The directory groups whose common names a member may ask for as an SSH certificate principal, comma-separated, each still decided by the access-control policy (resource ssh-user-ca, action issue-ssh-principal). Empty, the default, is none: a certificate names only the person's uid, since a group grants nothing by being a group. A group whose name is a person's uid, or a system account such as root, is refused whatever this says. |

### OpenPGP

A person's OpenPGP key, the Web Key Directory and encrypted mail.
[OpenPGP keys and encrypted mail](openpgp.md) is the guide; Protocols →
**OpenPGP** (`/admin/openpgp-settings`) draws these rows. Directory → OpenPGP
keys (`/admin/openpgp`) shows one person's key and draws no setting.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `openpgp.offered` | `STS_OPENPGP_OFFERED` | `true` | yes | Whether the user portal offers an OpenPGP key and the Web Key Directory opt-in on Tokens and keys (`/portal/tokens-and-keys`). On by default. A key already on the entry stays, and S/MIME stays with the mail channel. `openpgp.wkd` is whether the directory is published, and it stays off until set. |
| `openpgp.wkd` | `STS_OPENPGP_WKD` | `false` | yes | Answer the Web Key Directory (draft-koch-openpgp-webkey-service) for this realm's mail domains: /.well-known/openpgpkey/<domain>/hu/<hash> (the advanced method, on openpgpkey.<domain>) and /.well-known/openpgpkey/hu/<hash> (the direct method), and each one's policy file. Only the key of a person who opted in on the portal is answered. Off by default. |
| `openpgp.wkdDomains` | `STS_OPENPGP_WKD_DOMAINS` | *(empty)* | yes | The mail domains this realm's Web Key Directory answers for, comma-separated. Empty, the default, is the realm's own DNS domain. A request with no realm in its path is answered by the realm that serves its domain, the default realm first. |
| `openpgp.algorithms` | `STS_OPENPGP_ALGORITHMS` | `ML-DSA-87+Ed448,SLH-DSA-SHAKE-128s,SLH-DSA-SHAKE-128f,SLH-DSA-SHAKE-256s,ML-KEM-1024+X448,ed448,ecdsa/nistP384,ecdsa/nistP521,rsaSign,rsaEncryptSign,x448,ecdh/nistP384,ecdh/nistP521,rsaEncrypt` | yes | The OpenPGP algorithms a key may use, in preference order. RFC 9980 post-quantum algorithms first: ML-DSA-65+Ed25519 and ML-DSA-87+Ed448 sign, as do SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f and SLH-DSA-SHAKE-256s on a v6 key; ML-KEM-768+X25519 and ML-KEM-1024+X448 encrypt. Then the classical names: ed25519, ed448, eddsaLegacy/ed25519Legacy, ecdsa on nistP256, nistP384 and nistP521, rsaSign and rsaEncryptSign, x25519, x448, ecdh on curve25519Legacy and the same NIST curves, and rsaEncrypt. A name absent from this list is refused at registration and at verification (STS-OPENPGP-0004). The default leaves out Ed25519, P-256, X25519 and a hybrid whose classical half is one of those; those names stay selectable. |
| `openpgp.minRsaBits` | `STS_OPENPGP_MIN_RSA_BITS` | `3072` | yes | The shortest RSA key, primary or subkey, an OpenPGP registration accepts. Ed25519, Ed448, ECDSA and ECDH on P-256, P-384 and P-521, X25519 and X448, the RFC 9980 composites ML-DSA-65+Ed25519, ML-DSA-87+Ed448, ML-KEM-768+X25519 and ML-KEM-1024+X448, and SLH-DSA-SHAKE-128s, SLH-DSA-SHAKE-128f and SLH-DSA-SHAKE-256s on a v6 key, are accepted when openpgp.algorithms names them. DSA, ElGamal and the Brainpool curves never are (STS-OPENPGP-0004). |
| `openpgp.requireAttestation` | `STS_OPENPGP_REQUIRE_ATTESTATION` | `false` | yes | On, an OpenPGP key is registered only with a YubiKey attestation of every key of it that signs or is encrypted to (STS-OPENPGP-0047), so only a key generated on such a device can be registered. Off, the default, a key without one is registered with no hardware evidence; an attestation that is sent and does not verify is refused either way. A key already registered is not judged again. |
| `openpgp.attestationAnchors` | `STS_OPENPGP_ATTESTATION_ANCHORS` | *(empty)* | yes | The roots a YubiKey OpenPGP key attestation must chain to, as a PEM bundle. Empty uses the two Yubico publishes (Yubico OpenPGP Attestation CA, and Yubico Attestation Root 1 for firmware 5.7.4 and later), shipped in common/pki_openpgp_anchors.json and pinned there by SHA-256. A certificate here replaces the shipped roots. |
| `openpgp.pqcOnly` | `STS_OPENPGP_PQC_ONLY` | `false` | yes | On, a newly registered key must use a post-quantum algorithm that openpgp.algorithms names: ML-DSA-65+Ed25519, ML-DSA-87+Ed448 or one of the three SLH-DSA algorithms for the signing key, and ML-KEM-768+X25519 or ML-KEM-1024+X448 when it has an encryption key. It narrows registration only: a classical key already registered still verifies and still receives mail. Cannot be on while openpgp.pqcAlongsideClassical is (STS-OPENPGP-0027). Off by default. |
| `openpgp.pqcAlongsideClassical` | `STS_OPENPGP_PQC_ALONGSIDE_CLASSICAL` | `false` | yes | On, a newly registered key must carry both a post-quantum algorithm and a separate classical one. A composite name such as ML-DSA-65+Ed25519 counts as post-quantum only, so the classical half is another key, for example an Ed25519 or X25519 subkey beside it. A key already registered is left as it is. Cannot be on while openpgp.pqcOnly is (STS-OPENPGP-0027). Off by default. |
| `openpgp.challengeLifetimeS` | `STS_OPENPGP_CHALLENGE_LIFETIME_S` | `600` | yes | How long the challenge a person signs with gpg --clearsign to register an OpenPGP key stays good. It is spent once, and a person has one at a time. |
| `openpgp.signatureSkewS` | `STS_OPENPGP_SIGNATURE_SKEW_S` | `300` | yes | How far the signing computer's clock may be from this service's: a proof signed earlier than the challenge was issued, or later than now, by more than this is refused (STS-OPENPGP-0010). |

### Attribute sources

The operators' SQL databases a realm reads people's attributes from, onto
their directory entries (#94). The sources themselves are a register, drawn
and edited on Directory → **Attribute sources** (`/admin/attribute-sources`);
these two settings bound them. [Attribute sources](attribute-sources.md) is
the guide.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `attributeSources.hostPatterns` | `STS_ATTRIBUTE_SOURCES_HOST_PATTERNS` | *(empty)* | yes | The database hosts this realm's sources may connect to, comma-separated, `*` for any run of characters. **Empty allows any host**, and a realm administrator manages their realm's sources, so an empty list lets them make this service connect to any host its network reaches. Only a service administrator may change it. |
| `attributeSources.refreshBatch` | `STS_ATTRIBUTE_SOURCES_REFRESH_BATCH` | `200` | yes | How many people each source reads per run of the scheduled refresh. |
| `attributeSources.poolSize` | `STS_ATTRIBUTE_SOURCES_POOL_SIZE` | `4` | yes | Connections each process keeps to one attribute source. |

### Mail

The one outbound mail channel (#63): the transport this service sends through,
which a trust realm may override, its secrets (each a provider, a location and
a field, read through `common/secrets.js` — never a value here), the outbox the
`mail.deliver` job sweeps, the ceilings, and the uses built on it.
[Mail](mail.md) is the operator's guide; Server configuration →
**Mail** (`/admin/mail`) draws these rows. In product mode `mail.transport`
`default` is the one transport whose settings are configured, and off when
none is or more than one is ([Mail](mail.md#default-in-product-mode)).

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `mail.transport` | `STS_MAIL_TRANSPORT` | `default` | yes | How a message this service sends leaves it. |
| `mail.from` | `STS_MAIL_FROM` | *(empty)* | yes | The address every message is sent from. |
| `mail.fromName` | `STS_MAIL_FROM_NAME` | *(empty)* | yes | The display name beside the From address. |
| `mail.smtpPreset` | `STS_MAIL_SMTP_PRESET` | `custom` | yes | A known relay, which fills in the host (and port) when mail.smtpHost is empty. |
| `mail.smtpHost` | `STS_MAIL_SMTP_HOST` | *(empty)* | yes | The relay's host name. |
| `mail.smtpPort` | `STS_MAIL_SMTP_PORT` | `587` | yes | The relay's port: 587 for STARTTLS (submission), 465 for implicit TLS (submissions, RFC 8314). |
| `mail.smtpTls` | `STS_MAIL_SMTP_TLS` | `starttls` | yes | How the connection is protected. |
| `mail.smtpCaFile` | `STS_MAIL_SMTP_CA_FILE` | *(empty)* | yes | A PEM file of the CA certificate(s) the relay's certificate must chain to. |
| `mail.smtpServerName` | `STS_MAIL_SMTP_SERVER_NAME` | *(empty)* | yes | The name the relay's certificate must carry, when it is not mail.smtpHost (an address, or a name behind a load balancer). |
| `mail.smtpAuth` | `STS_MAIL_SMTP_AUTH` | `none` | yes | SMTP AUTH (RFC 4954) after TLS is up: `plain` or `login` with mail.smtpUser and the password secret, `xoauth2` with an OAuth 2.0 bearer (the secret holds either an access token or a JSON object with clientId, clientSecret, refreshToken and accessUrl). |
| `mail.smtpUser` | `STS_MAIL_SMTP_USER` | *(empty)* | yes | The SMTP AUTH username (or the XOAUTH2 mailbox). |
| `mail.smtpPasswordProvider` | `STS_MAIL_SMTP_PASSWORD_PROVIDER` | `none` | yes | The secret store the SMTP AUTH password (or XOAUTH2 credential) is read from — the providers keys.kekProvider offers, through common/secrets.js. |
| `mail.smtpPasswordRef` | `STS_MAIL_SMTP_PASSWORD_REF` | *(empty)* | yes | A path for `file`, a name or ARN for `aws`, a resource name for `gcp`, a secret name for `azure`, a read path for `vault`. |
| `mail.smtpPasswordField` | `STS_MAIL_SMTP_PASSWORD_FIELD` | *(empty)* | yes | The member of a JSON value to take. |
| `mail.smtpClientCertFile` | `STS_MAIL_SMTP_CLIENT_CERT_FILE` | *(empty)* | yes | A PEM certificate this service presents to the relay, for a relay that authenticates its clients by certificate. |
| `mail.smtpClientKeyFile` | `STS_MAIL_SMTP_CLIENT_KEY_FILE` | *(empty)* | yes | The PEM private key of mail.smtpClientCertFile, as a mounted file the way a listener's key is. |
| `mail.dkimDomain` | `STS_MAIL_DKIM_DOMAIN` | *(empty)* | yes | The d= of a DKIM-Signature (RFC 6376) this service puts on every message it sends through the SMTP transport. |
| `mail.dkimSelector` | `STS_MAIL_DKIM_SELECTOR` | *(empty)* | yes | The s= of the signature: the public key is published at <selector>._domainkey.<domain>. |
| `mail.dkimAlgorithm` | `STS_MAIL_DKIM_ALGORITHM` | `rsa-sha256` | yes | `rsa-sha256` (RFC 6376; a 2048-bit key or larger, per RFC 8301) or `ed25519-sha256` (RFC 8463). |
| `mail.dkimKeyProvider` | `STS_MAIL_DKIM_KEY_PROVIDER` | `none` | yes | The secret store the PEM private key of the DKIM selector is read from. |
| `mail.dkimKeyRef` | `STS_MAIL_DKIM_KEY_REF` | *(empty)* | yes | Its location in that store; empty means the key-encryption key's, with mail.dkimKeyField naming the member. |
| `mail.dkimKeyField` | `STS_MAIL_DKIM_KEY_FIELD` | *(empty)* | yes | The member of a JSON value to take. |
| `mail.dkimNextSelector` | `STS_MAIL_DKIM_NEXT_SELECTOR` | *(empty)* | yes | To rotate the DKIM key: the new key's selector. The DNS record to publish is logged when the transport is built. See [Mail](mail.md#rotating-the-dkim-key). |
| `mail.dkimNextKeyField` | `STS_MAIL_DKIM_NEXT_KEY_FIELD` | *(empty)* | yes | The member of the DKIM key's secret that holds the next key. Empty means `dkimNextKey`. |
| `mail.dkimSwitchAt` | `STS_MAIL_DKIM_SWITCH_AT` | *(empty)* | yes | When signing moves to the next selector (ISO 8601), and only once DNS publishes its key. Empty never switches. |
| `mail.sesRegion` | `STS_MAIL_SES_REGION` | *(empty)* | yes | The AWS region of the SES v2 endpoint (and of the `aws-ses-smtp` preset). |
| `mail.sesConfigurationSet` | `STS_MAIL_SES_CONFIGURATION_SET` | *(empty)* | yes | An SES configuration set to send under, for its event destinations and suppression settings. |
| `mail.acsEndpoint` | `STS_MAIL_ACS_ENDPOINT` | *(empty)* | yes | https://<resource>.communication.azure.com — used with mail.acsAuth `managed-identity`. |
| `mail.acsAuth` | `STS_MAIL_ACS_AUTH` | `managed-identity` | yes | `managed-identity` (the default, and the one with no secret to hold) authenticates with @azure/identity's DefaultAzureCredential against mail.acsEndpoint. |
| `mail.acsConnectionStringProvider` | `STS_MAIL_ACS_CONNECTION_STRING_PROVIDER` | `none` | yes | The secret store the Communication Services connection string is read from, when mail.acsAuth is `connection-string`. |
| `mail.acsConnectionStringRef` | `STS_MAIL_ACS_CONNECTION_STRING_REF` | *(empty)* | yes | Its location; empty means the key-encryption key's. |
| `mail.acsConnectionStringField` | `STS_MAIL_ACS_CONNECTION_STRING_FIELD` | *(empty)* | yes | The member of a JSON value to take. |
| `mail.gmailSender` | `STS_MAIL_GMAIL_SENDER` | *(empty)* | yes | The Workspace mailbox the service account impersonates (domain-wide delegation of the gmail.send scope). |
| `mail.gmailKeyProvider` | `STS_MAIL_GMAIL_KEY_PROVIDER` | `none` | yes | The secret store the service account's JSON key (client_email and private_key) is read from. |
| `mail.gmailKeyRef` | `STS_MAIL_GMAIL_KEY_REF` | *(empty)* | yes | Its location; empty means the key-encryption key's. |
| `mail.gmailKeyField` | `STS_MAIL_GMAIL_KEY_FIELD` | *(empty)* | yes | The member of a JSON value to take. |
| `mail.deliverS` | `STS_MAIL_DELIVER_S` | `15` | yes | How often the scheduler job `mail.deliver` sends every message that is due — a retry whose backoff has passed, a lease that lapsed, a row restored after a restart. |
| `mail.attempts` | `STS_MAIL_ATTEMPTS` | `5` | yes | How many times one message is tried before it becomes a DEAD LETTER. |
| `mail.backoffS` | `STS_MAIL_BACKOFF_S` | `60` | yes | The wait before the second attempt, doubling after each. |
| `mail.timeoutMs` | `STS_MAIL_TIMEOUT_MS` | `30000` | yes | How long one attempt may take, connection and TLS included — for Azure, the whole long-running send. |
| `mail.leaseMs` | `STS_MAIL_LEASE_MS` | `120000` | yes | How long a node holds the claim on one attempt. |
| `mail.concurrency` | `STS_MAIL_CONCURRENCY` | `4` | yes | How many messages one process sends at once, from a sweep and on the first attempt after a message is queued. |
| `mail.retentionS` | `STS_MAIL_RETENTION_S` | `604800` | yes | How long a row stays in the outbox after it was queued, finished or not: a message still pending this long is dead-lettered, and a finished one is removed. |
| `mail.maxRows` | `STS_MAIL_MAX_ROWS` | `10000` | yes | The cap on the outbox, per realm: the oldest FINISHED row is dropped first, and a pending one never. A message that would take the pending rows past it is refused (`STS-MAIL-0244`). |
| `mail.ratePerRecipient` | `STS_MAIL_RATE_PER_RECIPIENT` | `20` | yes | The ceiling on messages to one person in mail.rateWindowS, whatever their category — so that a storm of risk events or an attacker pressing a button cannot turn this service into a mail cannon. |
| `mail.ratePerCategory` | `STS_MAIL_RATE_PER_CATEGORY` | `5` | yes | The ceiling on one category (security, account, notification) to one person in mail.rateWindowS. |
| `mail.rateWindowS` | `STS_MAIL_RATE_WINDOW_S` | `3600` | yes | The window both ceilings count over. |
| `mail.dedupWindowS` | `STS_MAIL_DEDUP_WINDOW_S` | `600` | yes | A notice that names what it is about (the same act on the same account) is sent once in this window, however many doors reported it. |
| `mail.encryptionRequired` | `STS_MAIL_ENCRYPTION_REQUIRED` | *(empty)* | yes | The messages, by template id (password-reset, account-activation, sign-in-code, sign-in-link, credential-compromised and the rest of Monitoring → Mail's list), that are sent only encrypted — PGP/MIME to the person's OpenPGP key or S/MIME to their certificate, as they chose on the portal. |
| `mail.smimeContentEncryption` | `STS_MAIL_SMIME_CONTENT_ENCRYPTION` | `aes256-gcm` | yes | How mail encrypted to a person's S/MIME certificate is encrypted: `aes256-gcm` sends an RFC 5083 AuthEnvelopedData under AES-256-GCM (`smime-type=authEnveloped-data`); `aes256-cbc` sends the AES-256-CBC EnvelopedData sent before 1.2.0, for a mail client that cannot read AuthEnvelopedData. WARNING: CBC has no integrity protection, and while this is `aes256-cbc` in product mode ASVS 5.0.0 requirement 11.3.3 is not met, which `/admin/mode` reports. |
| `mail.selfServiceReset` | `STS_MAIL_SELF_SERVICE_RESET` | `true` | yes | Offer "Forgot your password?" on the sign-in screen and at /portal/forgot-password: a person names their account and a single-use /portal/reset-password link is mailed to the address on its entry. |
| `mail.resetRequiresVerifiedAddress` | `STS_MAIL_RESET_REQUIRES_VERIFIED_ADDRESS` | `true` | yes | Mail a self-service reset link only to an address the person has VERIFIED (a link they followed from it). |
| `mail.resetRequiresBackupCode` | `STS_MAIL_RESET_REQUIRES_BACKUP_CODE` | `true` | yes | The forgot-password form asks for the username, the verified address on the account AND one of the person's recovery codes, and mails a reset link only when all three are right — the code is spent then (#64). Every combination is answered with the same sentence. **Turning it off is a weaker setting**: the form goes back to one field, and a reset is then as strong as the mailbox. |
| `mail.verificationTtlMinutes` | `STS_MAIL_VERIFICATION_TTL_MINUTES` | `1440` | yes | How long an address verification link works. |
| `mail.securityNotices` | `STS_MAIL_SECURITY_NOTICES` | `true` | yes | Tell a person, at the address on their entry, when their account is disabled, their sessions are ended by an administrator, their password is changed or reset, their credential is marked compromised or recovery is started. |
| `mail.credentialChangeNotices` | `STS_MAIL_CREDENTIAL_CHANGE_NOTICES` | `true` | yes | Tell a person when a passkey or security key, an authenticator app, an app password, a one-time code or YubiKey OTP token, a set of recovery codes, a certificate, a certificate sign-in binding, an S/MIME certificate, an OpenPGP key, a self-issued ID key, a HOBA key, a link to a partner that signs them in or, where people sign in with a wallet, a credential in their wallet is added or removed, by whom and when. |
| `mail.notifyAdministrators` | `STS_MAIL_NOTIFY_ADMINISTRATORS` | `true` | yes | When the SERVICE, not a person, marks a credential compromised or disables an account (risk scoring), also mail every member of the realm's Admin Write roster that has an address. |
| `mail.signInAlerts` | `STS_MAIL_SIGN_IN_ALERTS` | `true` | yes | Tell a person when a sign-in to their account succeeds looking unusual — from a country they have not signed in from before or a Tor exit, at any risk level; from a device or browser they have not used before, another anonymising network, after refused passwords, or at a risk level unusual for the account, at or above mail.signInAlertLevel — with when, roughly where, with what and how, and a link to their recent sign-ins; when passwords are refused for their account as many times as the sign-in limit allows (security.rateLimitPerIdentity in security.rateLimitWindowS), whether or not anybody then signs in; and when a sign-in gets past its first factor and its second factor is refused, at most once in mail.secondFactorAlertWindowS. Nothing is sent while security notices are off or no transport is configured. |
| `mail.signInAlertLevel` | `STS_MAIL_SIGN_IN_ALERT_LEVEL` | `MEDIUM` | yes | The lowest risk level a successful sign-in must reach for a new device, an anonymising network other than Tor, refused passwords just before or an unusual risk to be told to the person. At LOW those are told whatever the score; at MEDIUM, the default, when the risk engine thinks the sign-in unusual; at HIGH only when it thinks it very likely not the person's. A country the person has not signed in from before, and a Tor exit, are told at any level, an unscored sign-in included; a country is new only once the person has risk.minimumHistory sign-ins. |
| `mail.signInAlertWindowS` | `STS_MAIL_SIGN_IN_ALERT_WINDOW_S` | `86400` | yes | How long a kind of sign-in alert — a new device, a new country, an anonymising network, refused passwords — is told at most once to a person. The outbox is the record, so a window longer than mail.retentionS is that long. |
| `mail.secondFactorAlertWindowS` | `STS_MAIL_SECOND_FACTOR_ALERT_WINDOW_S` | `3600` | yes | How long after a person is told that a sign-in got past its first factor and was refused at the second before another such refusal is told to them: at most one message in this window, however many second factors are refused, so a person who knows the password cannot fill its owner's mailbox. The outbox is the record, so a window longer than mail.retentionS is that long. Sent only while mail.signInAlerts is on. |
| `mail.expiryReminders` | `STS_MAIL_EXPIRY_REMINDERS` | `true` | yes | Remind a person, at the address on their entry, before a certificate they hold expires: one issued over ACME, EST or SCEP, a PIV smart card certificate, an S/MIME certificate, a TLS client certificate, or one stored for certificate sign-in. Each is told once at each of mail.expiryReminderDays, every certificate due in one message, with when it expires and how to renew it. Nothing is sent while security notices are off or no transport is configured. |
| `mail.expiryReminderDays` | `STS_MAIL_EXPIRY_REMINDER_DAYS` | `30,7,1` | yes | How many days before a certificate expires its holder is reminded, one reminder at each, from 90, 60, 45, 30, 21, 14, 10, 7, 5, 3, 2 and 1. A certificate first seen inside one of them is told at the nearest, and never at a step it has already passed. |
| `mail.expiryReminderKinds` | `STS_MAIL_EXPIRY_REMINDER_KINDS` | `certificate,piv,smime,tls-client,signin-certificate` | yes | Which kinds of certificate an expiry reminder names. A kind left out is still followed, so putting it back reminds at its next step. |

### Reporting

The caps on the reports application (#956). A trust realm may override any of
them. Server configuration (`/admin/config`) draws the group; the application
itself is `/report`, and [Reports](reporting.md) is the operator's guide.
Who is issued `report:use` and `report:admin` is not a setting: the native
roles `REPORT_USE` and `REPORT_ADMIN`, held through the seeded groups
`report-users` and `report-admins` or as a member, decide it
([Reports](reporting.md#who-can-open-it)).

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `report.syncMaxRows` | `REPORT_SYNC_MAX_ROWS` | `500` | yes | The most rows a synchronous report may return. A larger limit is refused in sync mode and becomes a job in auto. |
| `report.syncMaxBytes` | `REPORT_SYNC_MAX_BYTES` | `1000000` | yes | The most bytes a synchronous report may return. A result over this is refused rather than sent in part. |
| `report.syncMaxMs` | `REPORT_SYNC_MAX_MS` | `10000` | yes | How long a synchronous report may run. Past this the call is refused rather than answered with a partial body. |
| `report.asyncMaxMs` | `REPORT_ASYNC_MAX_MS` | `120000` | yes | How long a report job may run. Past this the job fails rather than storing a partial result. |
| `report.asyncMaxRows` | `REPORT_ASYNC_MAX_ROWS` | `100000` | yes | The most rows a report job may write. A query that asks for more is refused in every mode. |
| `report.asyncMaxBytes` | `REPORT_ASYNC_MAX_BYTES` | `32000000` | yes | The most bytes a report job may store. A result over this fails the job rather than being truncated. |
| `report.pdfMaxRows` | `REPORT_PDF_MAX_ROWS` | `2000` | yes | The most rows a PDF report may hold. A larger query is refused and asked to use CSV. |
| `report.pdfMaxPages` | `REPORT_PDF_MAX_PAGES` | `100` | yes | The most pages a PDF report may hold. Past this the result is refused and asked to use CSV. |
| `report.maxConcurrentPerRealm` | `REPORT_MAX_CONCURRENT_PER_REALM` | `2` | yes | How many report jobs one realm may have running at once. A further submission is refused until one finishes. |
| `report.maxConcurrentPerSubject` | `REPORT_MAX_CONCURRENT_PER_SUBJECT` | `1` | yes | How many report jobs one person may have running at once. |
| `report.actsPerSubject` | `REPORT_ACTS_PER_SUBJECT` | *(0; 240 in product)* | yes | How many expensive acts one caller of the Reports API may make in a `report.actWindowS` window: an ad hoc query or preview, a job queued, a saved definition run, a result downloaded. Counted by the token's subject, not by address. Past it such an act is refused with 429 and `Retry-After` until the window passes; the lists and definitions can still be read. 0 means no limit, which is the development default. Product mode defaults to 240. |
| `report.actWindowS` | `REPORT_ACT_WINDOW_S` | `600` | yes | The window `report.actsPerSubject` is counted in, in seconds. A fixed window, as every rate limit here is. |
| `report.burstActsPerSubject` | `REPORT_BURST_ACTS_PER_SUBJECT` | *(0; 10 in product)* | yes | How many expensive acts one caller of the Reports API may make in a `report.burstWindowS` window, beside `report.actsPerSubject`: the bound on how fast, where that one is the bound on how many. Past it such an act is refused with 429 and `Retry-After` for the few seconds left. It applies only while `report.actsPerSubject` is on. 0 means no burst bound, which is the development default. Product mode defaults to 10. |
| `report.burstWindowS` | `REPORT_BURST_WINDOW_S` | `10` | yes | The window `report.burstActsPerSubject` is counted in, in seconds. A fixed window, as every rate limit here is. A value longer than `report.actWindowS` is counted as that window. |
| `report.artifactsPerPerson` | `REPORT_ARTIFACTS_PER_PERSON` | `20` | yes | How many finished report results one person may hold at once, jobs queued and running counted with them. Past it a new job is refused (`quota_exceeded`, HTTP 429, `STS-REPORT-0063`) until one expires. |
| `report.artifactBytesPerPerson` | `REPORT_ARTIFACT_BYTES_PER_PERSON` | `256000000` | yes | The most bytes one person's finished report results may hold. A job is refused when they already hold this much, and a result that would pass it is not stored and its job fails. |
| `report.artifactRetentionS` | `REPORT_ARTIFACT_RETENTION_S` | `86400` | yes | How long a finished report's bytes stay available to download. After this the result is gone. |
| `report.jobRetentionS` | `REPORT_JOB_RETENTION_S` | `604800` | yes | How long a finished report job's row stays in the list. A job that is still running is not removed. |

### Transactions

One registry for the installation (#2447). A trust realm cannot override
these: an identifier is redeemed once for every realm. The one exception is
`transactions.enforce`, which each realm sets for itself (#2491): it only
decides what a call without an identifier does. Server configuration
(`/admin/config`) draws the group. [Transaction replay protection](transactions.md)
is how the user portal uses it.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `transactions.defaultTtlS` | `STS_TRANSACTIONS_DEFAULT_TTL_S` | `600` | yes | How long a new transaction identifier stays usable when the caller names no lifetime. A shorter ask is raised to 60 seconds. A longer ask is cut to `transactions.maxTtlS`. |
| `transactions.maxTtlS` | `STS_TRANSACTIONS_MAX_TTL_S` | `3600` | yes | The longest lifetime a caller may ask for a transaction identifier. An ask above it is cut to it. The default lifetime is also cut to it. |
| `transactions.bodyRetentionS` | `STS_TRANSACTIONS_BODY_RETENTION_S` | `86400` | yes | How long a finished transaction keeps the operation it names and who it was for. After this the row becomes a hash tombstone. A redemption that is still pending is never selected. |
| `transactions.tombstoneRetentionS` | `STS_TRANSACTIONS_TOMBSTONE_RETENTION_S` | `31622400` | yes | How long the hash of a used transaction identifier is kept after its body is gone. 31622400 seconds is 366 days. After this a later presentation is unknown rather than a replay. |
| `transactions.maxLive` | `STS_TRANSACTIONS_MAX_LIVE` | `100000` | yes | How many live transaction rows each realm may hold. A live row is still issued and unexpired, or redeemed and still pending; a completed, failed or unknown row is not live. Past it a new identifier in that realm is refused with 503 and `Retry-After`, and other realms are not affected. An issued identifier is never deleted to make room. |
| `transactions.maxTombstones` | `STS_TRANSACTIONS_MAX_TOMBSTONES` | `5000000` | yes | How many transaction tombstones the registry keeps. The daily tombstone sweep deletes the oldest beyond it. A used identifier whose tombstone is gone is refused as unknown rather than as a replay. |
| `transactions.pendingRetireS` | `STS_TRANSACTIONS_PENDING_RETIRE_S` | `900` | yes | How long a redeemed transaction may stay pending before the `transactions.retire-pending` job records its outcome as unknown. The identifier stays used. |
| `transactions.createsPerSubject` | `STS_TRANSACTIONS_CREATES_PER_SUBJECT` | `60` | yes | How many transaction identifiers one subject may create in a `transactions.createWindowS` window. 0 turns this budget off. It does not turn redemption off. |
| `transactions.createWindowS` | `STS_TRANSACTIONS_CREATE_WINDOW_S` | `60` | yes | The window `transactions.createsPerSubject` is counted in, in seconds. |
| `transactions.enforce` | `STS_TRANSACTIONS_ENFORCE` | `warn` (`on` in product) | yes | What a marked operation does when its call carries no `Iya-Transaction-ID`, in this realm. `on` refuses it with 400 `transaction_required`; `warn` runs it and records `transaction.missing` in the audit log; `off` asks for no identifier. A sent identifier is held to every rule unless this is `off`. `on` is the default of a new product install, and `warn` of a development one. A store upgraded from 1.1.x keeps `warn`, which `upgrade-1.1.0.sql` stores, so callers written before 1.2.0 keep working; find them in the audit log, then set `on`. |

### Cluster

Several containers against one PostgreSQL store. Most of the cluster's
settings are read when a node joins and are argued on Server configuration →
**Cluster** (`/admin/cluster`), and
[How the cluster works](cluster-concepts.md#the-settings) lists them. This is
the one that belongs to the pages that show every node.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `cluster.mode` | `STS_CLUSTER_MODE` | `auto` | **restart** — a node joins the cluster, and in active-passive mode waits for the service lease, before anything is restored from the store or any listener binds | How several copies of this service against ONE database store (postgres or MariaDB) behave. `off`: nothing is coordinated beyond the change log, which is correct for one container and gives wrong answers silently for two. |
| `cluster.nodeName` | `STS_CLUSTER_NODE_NAME` | *(empty)* | **restart** — the name is written on the membership row when the node joins | What /admin/cluster calls this node. Empty means the host name, which in a container is the container id. |
| `cluster.nodeSnapshotRetentionHours` | `STS_CLUSTER_NODE_SNAPSHOT_RETENTION_HOURS` | `24` | yes | How long Monitoring → Worker Pools and → Node Health keep showing a node that is no longer a live cluster member, from its last snapshot; the hourly `cluster.node-snapshot-purge` job then deletes it. A live member's row is never deleted, and nothing is deleted while membership cannot be read. |
| `cluster.heartbeatMs` | `STS_CLUSTER_HEARTBEAT_MS` | `2000` | **restart** — the heartbeat timer is started when the node joins | How often a node renews its membership row and every lease it holds, in one statement. It must be well under cluster.nodeTtlMs — a third or less — or one slow round trip costs a node its membership. |
| `cluster.nodeTtlMs` | `STS_CLUSTER_NODE_TTL_MS` | `30000` | **restart** — the lifetime is written with every heartbeat and checked by every fenced write | How long a membership row and a lease stay valid after their last renewal, by the DATABASE's clock. It is the longest a crashed node's leases block a takeover, and the longest a node that cannot reach the store keeps serving before it exits. |
| `cluster.acceptMissingCapabilities` | `STS_CLUSTER_ACCEPT_MISSING_CAPABILITIES` | *(empty)* | **restart** — the capability check runs once, when the node joins | Active-active mode refuses to start while a capability it depends on is missing from this build. Each one is a known way two nodes disagree — a single-use value accepted twice, a signing key one node does not publish — and /admin/cluster lists them with the section of issue #46 that describes the failure. |
| `cluster.secretRotationDays` | `STS_CLUSTER_SECRET_ROTATION_DAYS` | `90` | yes | How often each shared secret that is a key (CSRF, ACME nonce, Shared Signals receiver, OpenID Federation page, sign-out result, DBSC) is rotated. The pairwise subject and bootstrap name secrets never rotate. 0 turns it off. |
| `cluster.secretOverlapS` | `STS_CLUSTER_SECRET_OVERLAP_S` | `86400` | yes | How long a rotated shared secret is still accepted. |

### Cells

Cells (#98): several deployments of this service, each holding its own people in its own jurisdiction, and the channel between them. Server configuration (`/admin/config`) draws the group.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `cells.id` | `STS_CELL_ID` | *(empty)* | **restart** — which cell a process belongs to decides which database it restores from and which people are resident here | The id of the cell this container belongs to — a short lower-case name such as `usw2` (`[a-z0-9]{1,16}`). EMPTY, the default, is SINGLE-CELL MODE: the whole service is one deployment and every store is in one database, exactly as before cells existed. |
| `cells.jurisdiction` | `STS_CELL_JURISDICTION` | *(empty)* | **restart** — the jurisdiction is part of every transfer decision this process makes | The legal boundary this cell sits in: a lower-case code (`us`, `ca`, `eu`, `sg`, `id`). Personal data homed here is never replicated outside it, and every question of whether a session or an attribute may be held somewhere else is asked of the issuance policy in terms of it. |
| `cells.peers` | `STS_CELL_PEERS` | *(empty)* | **restart** — the inter-cell channel dials these addresses and trusts these ids from the moment the process starts | Every OTHER cell of this service, as a JSON array of `{"id", "jurisdiction", "url"}` — `url` being that cell's inter-cell address, `https://<internal address>:8446`. |
| `cells.port` | `STS_CELL_PORT` | `8446` | **restart** — the inter-cell listener binds once, from listen() | The port the inter-cell channel listens on — mutual TLS, a leaf from the process's `cell` Issuing CA, and a peer accepted only when its certificate names a cell in `cells.peers`. |
| `cells.hostname` | `STS_CELL_HOSTNAME` | *(empty)* | **restart** — the inter-cell certificate is issued with this name when the listener binds | The private DNS name the OTHER cells dial this one at — the host of this cell's entry in their `cells.peers`. Each node's inter-cell certificate carries it, so a peer that dialled the name can check it. |
| `cells.consoleUrl` | `STS_CELL_CONSOLE_URL` | *(empty)* | **restart** — the console client's redirect addresses are registered for it when the service starts | The public origin that reaches THIS cell's load balancer and no other — `https://<cell>.<public name>` on an AWS deployment — so an administrator can open this cell's own console from another cell's. |
| `cells.relayTimeoutMs` | `STS_CELL_RELAY_TIMEOUT_MS` | `10000` | yes (per process) | How long a request relayed to another cell, or a call on the inter-cell channel, may take before it is answered as the other cell being unreachable (and handled as `cells.homeUnreachable` says). |
| `cells.maxAnswerBytes` | `STS_CELL_MAX_ANSWER_BYTES` | `16777216` | yes (per process) | The most a synchronous call to another cell may answer. Past it the connection is closed and the call fails (STS-CELL-0212). |
| `cells.deliveryAttempts` | `STS_CELL_DELIVERY_ATTEMPTS` | `12` | yes (per process) | How many times a revocation or a changed projection owed to another cell is tried before it is dead-lettered (it is retried by hand from /admin/deliveries). |
| `cells.deliveryBackoffMs` | `STS_CELL_DELIVERY_BACKOFF_MS` | `2000` | yes (per process) | The wait before the second attempt of an inter-cell delivery; it doubles for each attempt after. |
| `cells.deliveryRetentionS` | `STS_CELL_DELIVERY_RETENTION_S` | `86400` | yes (per process) | How long an inter-cell delivery may stay pending before it is dead-lettered whatever its attempt count. |
| `cells.deliveryMaxRows` | `STS_CELL_DELIVERY_MAX_ROWS` | `100000` | yes (per process) | The most inter-cell deliveries a realm holds; the oldest finished ones make room first. |
| `cells.deliveryConcurrency` | `STS_CELL_DELIVERY_CONCURRENCY` | `8` | yes (per process) | How many inter-cell deliveries a sweep attempts at once. |
| `cells.deliverySummaryS` | `STS_CELL_DELIVERY_SUMMARY_S` | `300` | yes (per process) | How often one realm's inter-cell delivery count may be logged. A dead letter or a deferred delivery is a warning; a count with neither is written only at debug. |
| `cells.deliverySweepS` | `STS_CELL_DELIVERY_SWEEP_S` | `30` | yes (per process) | How often the sweep job attempts every inter-cell delivery that is due. |
| `cells.homeUnreachable` | `STS_CELL_HOME_UNREACHABLE` | `fail-closed` | yes | `fail-closed`, the default (#98 D6): a person homed in a cell this one cannot reach cannot sign in, refresh a token or step up until it answers; a session already held here goes on until its next check against home. |
| `cells.failOpenGraceS` | `STS_CELL_FAIL_OPEN_GRACE_S` | `900` | yes | With `cells.homeUnreachable=fail-open`, how long after home last confirmed a subject a session held here may still be refreshed without it. Ignored in `fail-closed`. |
| `cells.subjectCheckS` | `STS_CELL_SUBJECT_CHECK_S` | `60` | yes | A session held away from its subject's home asks home for the subject's state (disabled, password or factor changed, revoked) on every refresh, token exchange and step-up, and ALSO whenever it is used after this many seconds without an answer. |
| `cells.homeCell` | `STS_CELL_HOME_CELL` | *(empty)* | yes | The cell a person created in this realm is homed in when nothing says otherwise (#98 D1: the home is per PERSON, and this is the realm's default). |
| `cells.jurisdictions` | `STS_CELL_JURISDICTIONS` | *(empty)* | yes | Which jurisdictions this realm may place a person in. Empty means any jurisdiction the service has a cell in. |
| `cells.permittedTransfers` | `STS_CELL_PERMITTED_TRANSFERS` | *(empty)* | yes | The loosenings of the strict default (#98 D4): each entry is `<home>><serving>` — `us>ca` means a session of a person homed in `us` may be HELD in a `ca` cell, with the person's attributes (never a credential) projected there for as long as it lasts. |
| `cells.hardGeofence` | `STS_CELL_HARD_GEOFENCE` | `false` | yes | Off, the default: a person reaching a cell outside their home jurisdiction is served by relaying to home. On: they are REFUSED there with a page saying the service cannot be used from this location, for a realm whose law forbids even carrying the traffic. |

### Signing keys

The scheduled rotation of a realm's signing keys. Server configuration (`/admin/config`) draws the group.

| Appconfig key | Environment variable | Default | Change while running? | What it does |
|---|---|---|---|---|
| `signing.rotationIntervalDays` | `STS_SIGNING_ROTATION_INTERVAL_DAYS` | `90` | yes | How long a signing key stays CURRENT before the scheduler promotes the NEXT key of its unit — (realm, use case, algorithm): the JOSE and XML RSA keys, each curve key and each post-quantum key — and mints a new next one. |
| `signing.credentialRotationIntervalDays` | `STS_SIGNING_CREDENTIAL_ROTATION_INTERVAL_DAYS` | `365` | yes | How long the key verifiable credentials are signed with (oid4vci.credentialSigningAlgorithm) works before its next key is promoted, in product mode. |
| `signing.retiredKeyGraceDays` | `STS_SIGNING_RETIRED_KEY_GRACE_DAYS` | `0` | yes | How long a key that was just replaced goes on VERIFYING what it signed — and, for an RSA key, decrypting what was encrypted to it — before `signing.retire` drops it and revokes its certificate with reason superseded. |
| `signing.revokedKeyGraceLimitHours` | `STS_SIGNING_REVOKED_KEY_GRACE_LIMIT_HOURS` | `24` | yes | The longest a signing key whose certificate was revoked for any reason but keyCompromise goes on verifying the tokens it signed. After it the key is withdrawn and the sessions still holding its tokens are ended. A keyCompromise revoke withdraws the key at once. |

### Scheduler

Every periodic job in the service runs on the one scheduler
(`cluster/scheduler.ts`), and Monitoring → **Scheduler** (`/admin/scheduler`)
lists every job and its recent runs. These two bound how many runs it keeps.

| Setting | Environment | Default | Change while running | What it does |
|---|---|---|---|---|
| `scheduler.enabled` | `STS_SCHEDULER_ENABLED` | `true` | yes (per process) | Whether the scheduler runs any job at all. OFF, nothing periodic happens anywhere — no session is ended when it expires until somebody presents it, no directory copy of a CRL is refreshed — and /admin/scheduler says so on every row. |
| `scheduler.tickS` | `STS_SCHEDULER_TICK_S` | `15` | yes (per process) | The scheduler's leader asks, this often, which jobs are due and which manual runs are queued. It is the most a job is late by, and the most a Run now waits before it starts. |
| `scheduler.runHistoryCount` | `STS_SCHEDULER_RUN_HISTORY_COUNT` | `100` | yes (per process) | How many of each job's most recent finished runs are kept, in each trust realm it runs in, whatever their age. A run is kept if it is one of these OR it ended within `scheduler.runHistoryHours` — whichever keeps more — and the latest run of every job is always kept. The `scheduler.history` job deletes the rest in batches every ten minutes, and a start does not read back a run past the bound (#338). |
| `scheduler.runHistoryHours` | `STS_SCHEDULER_RUN_HISTORY_HOURS` | `1` | yes (per process) | Every run that ended within this many hours is kept, a failed one included, beside each job's last `scheduler.runHistoryCount` runs. A job that runs every minute therefore keeps an hour of runs in each realm it runs in, or its last `scheduler.runHistoryCount` if that is more. 0 keeps the count alone. (24 until 2026-10-21.) |
| `scheduler.disabledJobs` | `STS_SCHEDULER_DISABLED_JOBS` | *(empty)* | yes (per process) | Job ids, comma-separated, that the scheduler does not run — on their schedule or by hand. Every registered job is listed on /admin/scheduler with its id, and one named here is drawn as off with this setting as the reason. |
| `scheduler.runTimeoutS` | `STS_SCHEDULER_RUN_TIMEOUT_S` | `600` | yes (per process) | A run still going after this long is recorded as failed (STS-SCHED-0002), its claim is given back, and anything it does afterwards is fenced out. |
| `scheduler.maxConcurrentRuns` | `STS_SCHEDULER_MAX_CONCURRENT_RUNS` | `0` | yes (per process) | How many scheduled or manual runs the leader has going at once, across every job and trust realm. 0, the default, is two runs, or one fewer than the request worker threads (workers.requestCount) when that is more, so one worker is left answering requests with no job on it. |
| `scheduler.niceBusyThreshold` | `STS_SCHEDULER_NICE_BUSY_THRESHOLD` | `8` | yes (per process) | How many requests a request worker may have in flight before a patient scheduled cluster run waits for it. The leader hands each run to the least-loaded worker, and holds a run of a job whose nice is above 0 while even that worker has this many. |
| `scheduler.niceLagMs` | `STS_SCHEDULER_NICE_LAG_MS` | `200` | yes (per process) | The event-loop delay, in milliseconds (the 99th percentile of a worker's last ten-second report), at which a request worker counts as busy and a patient scheduled cluster run waits for it. |
| `scheduler.niceMaxDeferS` | `STS_SCHEDULER_NICE_MAX_DEFER_S` | `300` | yes (per process) | The longest, in seconds, any scheduled cluster run is held while every request worker is busy. A job is held for its share of this, nice / 19 of it, and never more than half its interval; past that it runs whatever the load. |
