---
title: Applications
---

# Applications

An **application** is protocol-independent. Whichever protocol it spoke,
it is one entry under the realm's `ou=applications`. How that entry
sits beside a user is the
[Directory](directory.md#an-application) chapter. The admin console's
**Directory → Applications** and `/admin-api/applications` are that
entry. A [user](people.md) is a different entry, under `ou=users`, and
a group is a different entry again.

The application is the other party of a sign-in. The
[session](sessions.md) belongs to the user. Every protocol names this
same entry: as the client, the audience or the service a token, an
assertion or a ticket was issued for. The user's subject stays the
user's.

## What an application is here

```
dc=example,dc=com
├── ou=users          people
├── ou=groups         groups, which grant nothing by being groups
│                     (a token can carry them, see groups.claim)
└── ou=applications   OAuth clients, OIDC relying parties, SAML 2.0 and 1.1
                      service providers, WS-Federation applications, WS-Trust
                      relying parties, the OpenID4VP verifier, Kerberos services
```

The entries are the registry. Every protocol endpoint that checks a
client's configuration reads it from these entries, so an `ldapmodify`
of one is a configuration change. Nothing caches them.
[The directory is the source of truth](#the-directory-is-the-source-of-truth).

## One application, one entry

The entry appears when an identifier is accepted, when an administrator
or `POST /oauth2/register` creates it, when an LDAP add writes it under
`ou=applications`, or when this service seeds one of its own surfaces
at startup. Which acceptance records it is
[One entry per identifier](#one-entry-per-identifier).

The **identifier** is `appIdentifier`: the name exactly as it was
presented. Matching keeps case, so `Acme` and `acme` are two entries.
The identifier is not folded, and it carries no protocol prefix. An
application that arrives under one identifier in two protocols is one
entry that has been seen in both.

The distinguished name is
`cn=<the filing name>,ou=applications,<the realm's base>`. The filing
name is the identifier when that identifier is at most 64 characters.
Past that, `cn` is `app-` and the first twelve hexadecimal digits of
the identifier's SHA-256, and `appIdentifier` stays the whole name. A
search for the application uses `appIdentifier`.

A client ID may differ from the identifier: `oauthClientId` on the entry
lists it. An OAuth 2.0 or OpenID Connect request that names the
application by that client ID is asked for what the entry sets:
`appRequiredRole`, `appAuthnPolicy` and `appFederationRelationship`.
Where another entry has that name as its identifier, it answers instead,
unless nobody registered it or its own `oauthClientId` lists only other
names. SAML, WS-Federation, WS-Trust, Kerberos and GNAP name an
application by its identifier. A person without the required role is
told so at the sign-in screen, which names the role. In a session that
is already open the application is answered `access_denied`, and so is a
client that asks for a token for itself. A session on a mechanism the
policy does not allow is sent to sign in again.

In product mode such an application is now served with its own redirect
URIs, grant types and credentials, which it was not before, and these
settings now apply to it too. Before an upgrade, list the applications
that have a client ID, and look at those whose `oauthClientId` is not
their `appIdentifier`. Delete the ones that should not be in use. Bind as
a person who holds Admin Read in that realm, or as an administrator of the
default realm. In product mode anyone else gets an empty answer, not an
error:

```
ldapsearch -H ldaps://<host> -D "<your DN>" -W \
  -b "ou=applications,<the realm's base>" \
  "(oauthClientId=*)" \
  appIdentifier oauthClientId appRequiredRole appAuthnPolicy \
  appFederationRelationship
```

Each [trust realm](trust-realms.md) has its own applications. The same
identifier in two realms is two entries.

In development mode an identifier nobody has registered is accepted,
and the entry is recorded. Product mode refuses an application nobody
registered.
[Development and product mode](#development-and-product-mode). Past
`applications.max` a further entry is refused.
[Configuration](#configuration).

## The names

| Name | What it is |
|---|---|
| Identifier | `appIdentifier`. The key. What the registry lists the entry under. |
| Filing name | `cn`. The identifier, or `app-` and twelve hexadecimal digits when the identifier is longer than 64 characters. The RDN. |
| Display name | `appName`. What a page calls it. With none stored, the identifier is the name. It selects no entry. |
| Protocol name | the attribute that family looks up: `oauthClientId`, `samlEntityId`, `wsfedRealm`, `wstrustAppliesTo`, `krb5ServicePrincipalName`, `oid4vpClientId`, and the others on [LDAP schema](ldap-schema.md#applications-ouapplications). Usually the identifier. A second value is another name this entry answers to, matched exactly. |
| Audience | `oauthAudience`. An `aud` a token for this application carries. It is declared. A sighting never writes it. |
| Application subject | `urn:sts:application:<identifier>`. The name on a certificate this realm issues the application, and the subject of a signal about the application. |
| DID | `did:web:<host>:applications:<identifier>` when that family is declared. [A DID describing an application](#a-did-describing-an-application). |

`/admin/applications` is one row per application, keyed on the
identifier. A lookup by a protocol name matches the characters that
were stored. Two entries that list the same `oauthClientId` are a
mistake: the lookup finds the first, and the overlap is recorded.

An entry whose kind is `oauth2-resource-server`, and which has no
`oauth2-client` kind beside it, is an audience. The authorization
server refuses that `client_id` at the authorization, token, and the
other client endpoints, in every mode.
[The applications that are this service](#the-applications-that-are-this-service).

## Registration and a sighting

A sighting and a registration are two acts, and both can leave a fact
on the same entry.

* A **sighting** is this service recording an identifier it accepted.
  In development that writes the entry. It does not register the
  application. An `ldapmodify` of that entry changes its configuration
  and leaves it unregistered.
* A **registration** is somebody creating it. `appRegisteredBy` says
  which door: `administrator` (the console or the management API),
  `rfc7591`, `startup`, or `ldap:<the bound DN>`. An unbound add, which
  only development allows, is recorded as `ldap`. An add that already
  carries `appRegisteredBy` keeps that value. Only an add stamps it.

Product mode serves an application only when it is registered.

**Revoke registration** keeps the entry and its history.
`appRegistered` becomes `FALSE`, and the client secret and the
registration access token are removed. It ends any registration a client made
for itself: `rfc7591`, `oidfed-automatic` or `oidfed-explicit`.
In product mode the client is then refused at the authorization, token,
introspection, device authorization and CIBA endpoints; revocation still
answers it. An OpenID Federation client can
[register again](oidfed.md#client-registration-through-the-federation).
**Forget** removes the entry.
[The console page and the API](#the-console-page-and-the-api).

A family the application is **declared** for is `appAllowedProtocol`.
A family it has been **seen** in is `appProtocol`. In product mode an
issuance through a family the application is not declared for is
refused. An application declared for nothing is refused nothing.
[Declared families and recorded ones](#declared-families-and-recorded-ones).

**Declared** configuration is what the checks read: redirect URIs,
grant types, scopes, the secret, whether the client is public or
confidential. It is editable. **Derived** facts are what happened: the
counters, the first and last sighting, the kinds it has been seen as.
The console and the API refuse a write of a derived fact.
[Declared and derived](#declared-and-derived).
[What the checks read](#what-the-checks-read).

### The client secret

`oauthClientSecret` is stored on the entry, one record per secret, each
with its own expiry, sealed at rest where keys persist. In product mode
a search of the directory never returns it, nor the registration access
token. The console shows a secret to an administrator. The audit log
never records the value.

On **New application**, **Lifetime (days)** beside **Generate Secret**
takes a whole number of days from 0 to 730. 0 means the secret never
expires. Leave it empty and the secret uses
`oauth2.clientSecretLifetimeDays`. The lifetime applies to the secret
in the box, whether it was generated or typed. A lifetime with no
secret is refused. With the API, send `lifetimeDays` on
`POST /admin-api/applications/create` beside
`fields.oauthClientSecret`. A later secret is added on the
application's **Credentials** tab, which takes the same field.
[The schema, and what "schema" means here](#the-schema-and-what-schema-means-here).

### Automatic rotation

A client secret expires `oauth2.clientSecretLifetimeDays` after it is made, and
the daily `oauth2.client-secret-expiry` job warns
`oauth2.clientSecretExpiryWarningDays` ahead. That is all it does for most
applications, because delivering a new secret needs the client's help.

An application named in `oauth2.clientSecretAutoRotate` is **rotated** by that
job once its primary secret expires within
`oauth2.clientSecretAutoRotateDays` (30). A new secret is added and the old one
still authenticates for `oauth2.clientSecretOverlapS`, exactly as **Rotate
secret** does. The setting is per realm, and each entry names how the client
gets the new secret:

* `client_id=destination/secret-name` pushes the new secret to that
  [secret destination](#a-secret-push-destination) **before** it is
  committed. A push that fails rotates nothing, is audited with
  `STS-REG-0375`, and is tried again the next day while the old secret still
  works. The client reads its secret from that secrets manager.
* `client_id` alone relies on RFC 7592: the client reads its configuration
  (`GET` on its `registration_client_uri`, with its registration access
  token) inside the overlap and finds the new `client_secret` there.

A secret that never expires is never rotated. `sts-api-client` is never
rotated by the job.

### The management API client's secret

`sts-api-client`'s secret is pinned by `adminApi.clientSecret`
(`ADMIN_API_CLIENT_SECRET`). It now has an expiry like every other secret: a
newly seeded entry's secret expires after `oauth2.clientSecretLifetimeDays`,
and the expiry job warns ahead of it. An entry seeded by an earlier release
keeps the expiry it has. There are two ways to rotate it, each with an
overlap of `oauth2.clientSecretOverlapS`:

* **Rotate secret** on the console, or `rotate-secret` on `/admin-api`. The
  answer carries the new secret and the time the old one stops working. Set
  `adminApi.clientSecret` to the new secret and restart every node before
  then.
* Change `adminApi.clientSecret` and restart. At start, a value the entry does
  not hold is added as a new secret, and the secrets it replaces still
  authenticate for the overlap.

**Regenerate** is still refused while the setting pins the secret
(`STS-REG-0061`), because it would remove the secret every token for
`/admin-api` is minted with, at once.

## What a second name leaves unchanged

A protocol name, a display name, an audience and a DID are further
names of the same entry. The identifier stays the key.

| | Stays |
|---|---|
| The entry | one entry, however many protocol names it holds |
| The key | `appIdentifier` |
| A token about a person | the person's `sub`, `urn:uuid:<their entryUUID>`. This entry's identifier is the client or the audience on that token. |
| The application's own subject | `urn:sts:application:<identifier>` |
| The directory address | `cn=<filing name>,ou=applications,<the realm's base>` |
| Another realm | its own entry, with its own identifier |

## Where an application is visible

* **Directory → Applications**, `/admin/applications`, and
  `GET /admin-api/applications`. The list is the entries, including one
  created before anything has connected to it.
  [The console page and the API](#the-console-page-and-the-api).
* The directory, under the realm's `ou=applications`.
  `GET /admin/ldap/applications` lists the entries and publishes the
  schema. `?format=json` is the machine-readable form.
* [`/portal/applications`](user-facing-pages.md#the-user-portal), the
  applications a signed-in person may use.
* `POST /oauth2/register`, which writes an entry.
  [Software statements](#software-statements-rfc-7591-section-23).
* This service's own surfaces, seeded at startup when the identifier
  is free.
  [The applications that are this service](#the-applications-that-are-this-service).

## Features

What an application is sits
[above](#what-an-application-is-here). The sections below are the
mechanism: which sighting writes the entry, what each check reads, and
the settings on the page.

### One entry per identifier

An entry appears the first time an identifier is **accepted**:

* a `client_id` at the authorization or token endpoint;
* a `wtrealm` on a `wsignin1.0` response (in development: product signs in
  only a registered relying party);
* an `AppliesTo` on an issued WS-Trust token (likewise);
* a Kerberos service principal name on a TGS-REP, **and again when a ticket
  for it is accepted**;
* the OpenID4VP Verifier's own `client_id`.

The key is the identifier verbatim, not lower-cased and not namespaced by
protocol. An application that appears under one name in two protocols is
**one entry with two kinds**, not two entries.

The Kerberos service recorded at both ends is still one entry: both halves
write `SPN@REALM` — or, where an application lists that SPN on
`krb5ServicePrincipalName`, that application, which IS the Kerberos service
(#2668), so no second entry appears beside it. The acceptor's half is the only one that fires for a ticket
**another KDC issued** — a real Active Directory, for example — so the service
a client presented that ticket to is recorded too.

One sighting can name **more than one kind at once**, because some
applications really are two things in one request. A `wtrealm` is a
WS-Federation application *and* the audience of the SAML 1.1 or 2.0 assertion
it was handed. An `AppliesTo` handed a SAML 2.0 assertion is a WS-Trust
relying party *and* that assertion's service provider. This is the same rule
that makes `alice`, `alice@REALM` and her `urn:uuid:<entryUUID>` subject one
person on `/admin/users`, and it is what [federation](federation.md) needs: a
relying party that federates over both OIDC and SAML is one relationship.

Each protocol records its application where it accepts it, not at a shared
funnel. The user side has one funnel; this side cannot, because in the
authorization code flow the person is authenticated by the sign-in service,
which knows nothing about OAuth and never reads a `client_id`. So each protocol
records its own application at the point it decides that application is real.

### The directory is the source of truth

Nothing shadows these entries in memory. Every query is a directory read, and
nothing is cached. Three things follow.

**An `ldapmodify` is a configuration change.** Add a value to
`oauthRedirectUri` on a client's entry and the next authorization request is
matched against it — no restart, no reload.

**A true-or-false attribute is checked over LDAP as it is on the console.** An
add or a modify that gives one a value that is neither is refused with
`constraintViolation` (19), and nothing is stored. `TRUE` and `FALSE` are taken
in any case and kept as written; an attribute that overrides a setting also
takes the words the setting does (`yes`, `no`, `on`, `off`, `1`, `0`). The
attribute holds one value, so change it with a `replace`: an `add` beside a value
already there is refused. An entry that already holds a wrong value can still be
changed, and the value can be replaced or deleted.

**A subject type and a step-up requirement are checked over LDAP as they are on
the console.** An add or a modify that gives `oauthSubjectType`,
`oauthStepUpAcrValues` or `oauthStepUpMaxAge` a value the console does not take
is refused with `constraintViolation` (19), and nothing is stored. The subject
type is `public`, `pairwise` or `ephemeral`, in lower case; the `acr` values are
printable ASCII with no double quote or backslash, separated by spaces; the
maximum age is a whole number of seconds. Each attribute holds one value, under
its own name with no option such as `;binary`, so change it with a `replace`: an
`add` beside a value already there is refused. An entry that already holds
another value can still be changed, and the value can be replaced or deleted. An
entry that holds several values keeps them in their order: a `replace` may leave
some out, and may not reorder them. One rule of the console's is not asked here,
because it is about several attributes and an LDIF may write them in any order:
a pairwise client whose redirect URIs are on several hosts needs an
`oauthSectorIdentifierUri`, and is refused its tokens until it has one.
No other attribute's value is checked this way over LDAP, except that a private
key is refused where others could read it.

**A stored `oauthSubjectType` that is not a subject type stops issuance about
people.** An empty value is `public`, and `public` is read in any case. For any
other value than `public`, `pairwise` or `ephemeral`, Iya-STS cannot say which
`sub` the client should be told, so nothing about a person is issued to that
client until the value is corrected or cleared. A token about the client itself
still is: the `client_credentials` grant, with no ID Token, and a GNAP grant
approved with nobody asked. Such a token says nothing of any person. In
development mode, an attribute selected for access tokens is still in it, with
an invented value. An agent's client is refused those too. The attribute takes
one value. Several on an entry that mean different types, `pairwise` beside an
empty one included, are treated the same way; several that all mean `public`,
such as `public` beside `Public`, are `public`. The client is answered
`unauthorized_client`; `invalid_token` at UserInfo and the groups endpoint;
`request_denied` by GNAP; and `credential_request_denied` at the OpenID4VCI
credential endpoints. **What the client holds is not revoked, and works again
once the value is corrected**: its access and refresh tokens, a device code, a
GNAP grant with the approval given to it, and a deferred credential. An
authorization code is the exception: it is spent when it is first presented,
whatever the answer, so a person whose code was presented meanwhile signs in
again. Only where `oauth2.codeReplayIdempotent` is on and in force does a
refused first presentation leave the code good for the rest of its lifetime.
Sign-out, revocation and introspection go on as usual. So do Shared Signals
events, except `session-established`, `session-presented` and `account-enabled`,
which only announce access and are not sent to that client. A client Iya-STS
hosts is held to this too: a wrong value on `sts-admin-console`, for example,
closes the console until the value is corrected over LDAP or through
`/admin-api` with another client's token. The log names the application and the
value under `STS-REG-0396`, once in each process and again if a corrected value
comes back, and each refusal is recorded under `STS-OAUTH-1133`; events that are
not sent are recorded there the same way, once for a stream and value. A value
stored under an attribute option, such as `oauthSubjectType;binary`, counts as a
value beside the attribute's own, and the application's page does not show it.
To remove it over LDAP, delete `oauthSubjectType;binary` by that name: a
`replace` of `oauthSubjectType` leaves it. The next write Iya-STS itself makes
to the entry removes it too, a change on the application's page or a use of the
client that is recorded there, and the client is then served by the attribute's
own value. The page shows the value held beside the ones the attribute takes.
**Choose the correction with care:**
`public` keeps the `sub` a client served as public already holds, and `pairwise`
or `ephemeral` gives its users another one.

**RFC 7591 registrations live here too.** `POST /oauth2/register` writes an
entry, and RFC 7592's read, update and delete operate on it. The whole
registration document is kept verbatim in `appRegistrationJson`, because RFC
7591 permits arbitrary metadata and no fixed set of attributes can hold it. When
the record is rebuilt, that document is the *starting point*, and every member
that has an attribute of its own is then overwritten from the attribute. An
operator who edits `oauthRedirectUri` is therefore never ignored by the check
that reads it.

**An LDAP add registers the application.** In product mode an application is
served only when somebody registered it — `appRegisteredBy` on its entry:
`administrator` (the console or the management API), `rfc7591`, `startup`, or
`ldap:<bound DN>` for an `ldapadd` under `ou=applications` (`ldap` alone for an
unbound add, which only development allows). An add whose author included
`appRegisteredBy` keeps that value. Only an add stamps it: an `ldapmodify` of
an entry a development sighting filed changes its configuration and does not
register it, and a sighting never registers anything.

The states of an application are in
[Object lifecycles](object-lifecycles.md#application).

**Deleting a registration keeps the entry.** `appRegistered` becomes `FALSE`,
the `client_secret` and the registration access token are removed, and the
history stays. The registry records what this service has *seen*; losing the
fact that an application was ever here because its registration was withdrawn
would lose history, not configuration.

### What the checks read

The checks read the **attributes**, never the registration document, through
one function (`clientConfigOf()`). The exact-match redirect-URI check, whether
a client is public or confidential, the client-secret check, the scopes a
client may be issued (`oauthAllowedScope`), consent, delegated permissions and
the CORS allowlist all resolve to attributes on an entry — and so do how its
ID Tokens, UserInfo responses and JARM responses are signed and encrypted and
its `default_acr_values` / `default_max_age` (#290; [the
table](configure-oidc-flows.md#two-things-to-know-first)). It does not matter
whether a registration, a console form, the management API or `ldapmodify` put
them there. `appRegistered` records *how* an application got here, not whether
what it holds counts.

That makes one `client_id` able to exercise both halves of RFC 6749 section
2.1.1 without a restart: make `oauthTokenEndpointAuthMethod` hold `none` alone
(it may hold several methods, but never `none` beside another) and the
client becomes public — PKCE is required of it and its secret is no longer
checked — and set it back and it is confidential again.

Which of these checks are enforced depends on the mode: product mode implies
[RFC 9700 mode](oauth-security.md) and enforces all of them; see
[Development and product mode](#development-and-product-mode) below.

### Software statements (RFC 7591 section 2.3)

A registration may carry a `software_statement`: a signed JWT of client
metadata, vouched for by whoever publishes the software rather than by the
installation registering it. **A trusted statement's claims take precedence
over the registration's own JSON** (section 3.1.1), and the statement comes
back unmodified in the response (section 3.2.1).

```
POST /oauth2/register
  { "software_statement": "eyJhbGciOiJSUzI1NiIsInR5cCI6InNvZnR3YXJl…",
    "client_name": "Acme Mobile" }

201 { "redirect_uris": ["com.acme.mobile:/oauth2/cb"],   <- from the statement
      "client_name": "Acme Mobile",                      <- from the JSON
      "software_statement": "eyJhbGciOiJSUzI1NiIsInR5cCI6InNvZnR3YXJl…",
      "client_id": "sts-client-…", … }
```

**Who is trusted is declared**, the same way an RFC 7523 assertion issuer is:

* **This realm itself**, for a statement issued from an application's own page
  (*Software statements → Issue a statement*) or with
  `POST /admin-api/applications/issue-software-statement`. It is typed
  `software-statement+jwt`, names as issuer the address the request arrived
  on, names the application in `sub`, and is signed with the realm's key — so
  in development mode, where the key is regenerated at each start, it stops
  verifying at the next restart.
* **An application that declares the issuer** in
  `oauthSoftwareStatementIssuer` — the software publisher. Its statements
  verify against its `jwks`, its RFC 7523 key pair from `/admin/pki`, or an
  `x5c` this realm issued to it.

Everything else is refused **in every mode**. A document that is not a JWS, is
unsigned or HMAC-signed, names no `iss`, does not verify, has expired, is
addressed (`aud`) to another server, or is one of this realm's *other* JWTs is
`invalid_software_statement`. An issuer nothing declares is
`unapproved_software_statement`. `oauth2.softwareStatementRequireTrustedIssuer`
turns the second refusal off; a statement accepted that way is recorded as
unverified, and its claims lose to the JSON.

**In product mode a trusted statement is a second way through a closed
endpoint.** With `oauth2.openRegistration` off, a registration carrying one is
accepted while `oauth2.softwareStatementOpensRegistration` is on (the default),
and `registration_endpoint` stays in the discovery documents. A client admitted
that way must present a trusted statement from the same issuer with every RFC
7592 update, so it cannot `PUT` away the metadata the statement fixed.
`oauth2.softwareStatementRequired` demands a statement on every registration.

**A statement is not spent.** Section 2.3 expects every copy of the software to
present the same one, so no `jti` history is kept. The entry records how a
statement let a client in, as `appSoftwareStatementIssuer`,
`appSoftwareStatementTrusted` and `appSoftwareStatementPublisher`.

The rest of dynamic registration — the OpenID Connect Registration rules it
applies, RFC 7592 updates — is on
[OAuth 2.0 and OpenID Connect](oauth-oidc.md#dynamic-registration-and-software-statements).

### The applications that are this service

Every other entry arrives because somebody *presented* an identifier. This
service's own surfaces never are presented from outside, so they are seeded at
startup, under `ou=applications` with everything else:

| Entry | What it is | Realms |
|---|---|---|
| `sts-admin-console` | The admin console at `/admin`: a PUBLIC client on the authorization code grant with PKCE, its tokens always DPoP-bound and audienced to the realm's `/admin-api`, redirect URI `/admin/callback` | every realm |
| `sts-user-portal` | The user portal at `/portal`: a PUBLIC client on the authorization code grant with PKCE, its tokens DPoP-bound and audienced to the realm's `/account-api`, redirect URI `/portal/callback` | every realm |
| `sts-report` | The reports application at `/report`: a PUBLIC client on the authorization code grant with PKCE, its tokens DPoP-bound and audienced to the realm's `/report-api` | every realm |
| `sts-remote-pep` | The client a [remote XACML PEP](xacml.md) presents its RFC 7523 self-assertion through, for a token to push its decision records | every realm |
| `sts-api-client` | The client a program calls this service's own APIs as: a confidential OAuth client on `client_credentials`, with `client_secret_basic`, no redirect URI, the delegated permission grants below, and a member of the `ADMIN_READ`, `ADMIN_WRITE`, `SECURITY_ADMIN` and `REPORT_USE` roles. It calls the [management API](management-api.md#getting-a-token) and the [reports API](reporting.md#from-another-program) | every realm |
| `sts-management-api` | The [management API](management-api.md), `/admin-api`, as an OAuth 2.0 resource. Until 2026-10-29 this identifier was the client that `sts-api-client` is now | every realm |
| `sts-account-api` | The [account API](account-api.md), `/account-api`, as an OAuth 2.0 resource: the user portal's only door | every realm |
| `sts-report-api` | The [reports API](reporting.md), `/report-api`, as an OAuth 2.0 resource | every realm |
| `sts-authzen-api` | The [AuthZEN Authorization API](authzen.md), `/access/v1`, as an OAuth 2.0 resource | every realm |
| `sts-xacml-pep-api` | The remote PEP API, `/xacml/pep` and `POST /xacml/pip`, as an OAuth 2.0 resource | every realm |
| `sts-uma-protection-api` | The UMA 2.0 protection API, `/uma`, as an OAuth 2.0 resource | every realm |
| `sts-resource` | The default resource, `<issuer base>/resource`: the audience a token gets when its request names no `resource`, which UserInfo, SCIM, Shared Signals, OpenID4VCI and Grant Management accept | every realm |
| `sts-debugger-ui` | The [embedded protocol debugger](admin-console.md#the-embedded-protocol-debugger) — its UI and its api, one confidential relying party. Until #1717 its api was a second entry, `sts-debugger-api`; a start removes a seeded copy of that entry from an older install | default realm, whether or not the debugger is embedded |

They are **full RFC 7591 registrations rather than labels**, and they are
load-bearing. `/admin`, `/portal` and the debugger are relying parties of this
service's own authorization server: an unauthenticated request is sent to
`/oauth2/authorize` with the entry's `client_id`, comes back to its redirect
URI with a code, and the code is redeemed at `/oauth2/token`. The console,
the portal and the reports application sign in in the browser as public
clients, with PKCE and DPoP-bound tokens; the debugger authenticates with
`private_key_jwt`, using a key this service issued it; `sts-api-client` has a
`client_secret`. Each client entry also
carries a registration access token, so `GET /oauth2/register/sts-admin-console`
returns the registration to whoever holds it. RFC 9700 mode checks these
clients by the same rules as anybody else's.

**`sts-management-api`, `sts-account-api`, `sts-report-api`, the other
`-api` entries above and `sts-resource` are not clients.** Each represents one of this service's own
APIs as an OAuth 2.0 resource: it holds the audience a token for that API
names, in `oauthAudience` (the realm's base address followed by the API's
path; the default realm's management API also holds `adminApi.audience`).
Their kind is `oauth2-resource-server`, shown on `/admin/applications` as
*OAuth 2.0 resource server*. They carry no secret, no grant type and no
redirect URI, and **the authorization server refuses the client_id of an
entry of that kind** (one that is not also an `oauth2-client`) at the
authorization, token, PAR, introspection, revocation, device authorization
and CIBA endpoints, in every mode, with `invalid_client` (`STS-OAUTH-0985`).
To call one of these APIs, use a client application configured for it, such
as `sts-api-client`, or create one of your own.

**The three APIs also define their scopes, and a client holds a delegated
permission grant of each one it may ask for.**
`sts-management-api` defines `admin:read`, `admin:write`,
`admin:security`, `admin:console`, `owner:read`, `owner:write` and
`xacml:pep-audit`; `sts-account-api` defines `account:manage`,
`account:read` and `ssh:certificate`; `sts-report-api` defines
`report:use`, `report:admin` and `report:read`. Each is a delegated
permission under a fixed base, `urn:sts:admin-api:`, `urn:sts:account-api:`
or `urn:sts:report-api:`, so the permission `admin:read` is
`urn:sts:admin-api:admin:read` whatever host name the service is reached by.
**A delegated permission grant of the permission is the client's half** of
being issued the
scope: listing one of these words in `oauthAllowedScope` does not declare
it. A client still asks for the bare word with `resource` naming the API.
The roles that authorize each scope (`ADMIN_READ`, `REPORT_USE` and the
rest) are the subject's half, as before. (A delegated permission grant is
configuration on the client's application entry, `oauthDelegatedPermission`;
it is not an OAuth authorization grant or `grant_type`, and not a Grant
Management grant.) The seeded clients hold the delegated permission grants
they use:

| Client | Delegated permission grants |
|---|---|
| `sts-admin-console` | `admin:read`, `admin:write`, `admin:security`, `admin:console` |
| `sts-user-portal` | `account:manage`, `account:read`, `owner:read`, `owner:write` |
| `sts-report` | `report:use`, `report:admin`, `report:read` |
| `sts-remote-pep` | `xacml:pep-audit`, and `xacml:pep` and `authzen:evaluate` on their own APIs |
| `sts-api-client` | `admin:read`, `admin:write`, `admin:security`, `report:use` |

On the client's **Configuration → OAuth 2.0 / OpenID Connect** sub-tab, the
`oauthAllowedScope` list also shows each scope a delegated permission grant
declares, marked with a key icon. These entries are read-only: their tooltip
names the permission and the application that defines it, and their link
opens the Permissions tab, where the delegated permission grant itself is
changed. They are not stored in `oauthAllowedScope`.

Give a client a delegated permission grant on its **Permissions** tab
([Admin console → Delegated permissions](admin-console.md#delegated-permissions))
or with `POST /admin-api/permissions/grant-permission`
(`{"client": "<id>", "permission": "urn:sts:admin-api:admin:read"}`).

The console, portal and debugger entries carry `oauthGlobalConsent` for
`openid`, `profile`, `email` and `offline_access` (and the debugger's
permission), so a person is not asked whether they consent to this service
reading their own profile. It is an attribute rather than an exemption, so an
operator who wants the consent screen removes the values.

The `sts-admin-console` entry is the client the console signs in *as*; it does
not make anybody an administrator. The [console roles](admin-console.md#who-may-use-the-console)
decide that.

**They are seeded only where the identifier is free,** so an entry that is
already there is left as it is and an edit of it survives a restart.
**The entry cannot be deleted.** Forgetting one through the console or
`POST /admin-api/applications/forget`, deleting or renaming its directory
entry, or removing its `appIdentifier`, is refused (STS-REG-0380). Redirect
URIs, the secret, scopes and the other attributes can still be changed, and
withdrawing its dynamic registration leaves the entry. In the default
`memory` persistence mode nothing is written down, so the next start seeds
an identifier that is free again; with a store on, the directory that was
written down replaces the seeded one, so an edit of an existing entry
survives the restart. `applications.seedInternal` turns seeding off, and
takes effect at the next start. It does not make the names deletable. A
name that was never seeded is still "no such application". The management
API's default-realm secret is pinned by `adminApi.clientSecret` where that
is set. `sts-debugger-api` is not one of these: a start still removes a
seeded copy of that retired name.

### The schema, and what "schema" means here

`node-ldapjs` has **no schema subsystem**: it is protocol machinery — messages,
filters, DN parsing, a client and a server. So the applications schema is
defined by this service, published on `/admin/ldap/applications`, and
**enforced by nothing in LDAP** — a vocabulary, not a constraint, like the rest
of this schemaless directory. See [LDAP](ldap.md) and
[LDAP schema](ldap-schema.md).

Where a standard name exists it is used. `applicationProcess` (RFC 4519) is the
one registered object class that fits an application, and it brings `cn` and
`description`. No registered LDAP schema has a `client_id`, a set of redirect
URIs, an `entityID` or a service principal name, because products that store
OAuth clients keep them in their own databases. So `stsApplication` is this
service's own class, and its attributes are this service's own names, as
`x509subject`, `didSubject` and `authnMethod` are on the user entries.

**The published table is the definition.** The entry is built by walking it,
and an attribute that is not in it is refused when this service writes it.
`multi` accumulates a repeat and `single` is assigned, which stops a counter
growing a value per sign-in. Beside the identity and the counters
(`appAuthentications`, `appSessions`, `appUsers`) sit the protocol-specific
attributes: `oauthClientId`, `oauthRedirectUri`, `oauthGrantType`,
`oauthTokenEndpointAuthMethod`, `oauthConfidential`, `samlEntityId`,
`samlAssertionConsumerService`, `wsfedRealm`, `wsfedReplyUrl`,
`wstrustAppliesTo`, `krb5ServicePrincipalName`, `oid4vpClientId`,
`federationPartnerId`, `ldapBindDn`, `scimClientId`, `spiffeWorkloadId`, and
more for the features that read them (`oauthAllowedScope`, `appCorsOrigin`,
`oauthPermission`, `oauthGlobalConsent` and the rest — the published table is
the full list). The registry writes `oauthConfidential` from
`oauthTokenEndpointAuthMethod`.

**Every protocol family has an identifier attribute, and all but one
accumulate.** Fourteen families share eleven attributes: OAuth 2.0, OpenID
Connect and OpenID4VCI share `oauthClientId` (a relying party *is* an OAuth
client, and a wallet authenticates as one), and both SAML profiles share
`samlEntityId`, because those specifications share the identifier and two
attributes for one fact would be two spellings that disagree. They are `multi`
because one application legitimately answers to two `client_id`s or two SPNs,
one per environment. The exception is mutual TLS's
`oauthTlsClientAuthSubjectDn`, which stays single-valued because RFC 8705
section 2.1 matches a certificate against "the single expected subject", and a
client registers at most one of the five subject parameters.

**Four of them are declaration only.** Nothing in this service writes
`federationPartnerId`, `ldapBindDn`, `scimClientId` or `spiffeWorkloadId`: LDAP
and SCIM authenticate the *caller* rather than an application identifier,
SPIFFE files identities under `ou=spiffe`, and a federation relationship lives
under `ou=federations`. They exist because *what is this application called
when it talks to us that way* is a fact an operator has, and a value in one
grants nothing.

**The client secret is stored on the entry.** `oauthClientSecret` and
`appRegistrationAccessToken` hold credentials this service minted. That is the
same decision the development Kerberos password settings make: a
test service whose accounts are unusable without reading the source is worse
than one that says what they are. Be precise about the cost: wherever the
secret is checked, anyone who can read it can authenticate as that client. In
product mode an LDAP search never returns it — credential attributes are
withheld from every reader of the socket — and the console shows it to an
administrator only, marked as a credential. It is never written to the audit
log.

**A new application's first secret can be given its expiry when you create
it.** On **New application**, **Lifetime (days)** sits beside **Generate
Secret**. It takes whole days from 0 to 730, and 0 means the secret never
expires. Leave it empty to use `oauth2.clientSecretLifetimeDays`. The lifetime
applies to the secret in the box, whether you generated it or typed it. A
lifetime with no secret is refused. With the API, send `lifetimeDays` to
`POST /admin-api/applications/create` beside `fields.oauthClientSecret`. Later
secrets are added on the application's **Credentials** tab, whose form takes
the same field.

**`appSessions` and `appUsers` are counts, not lists.** The ids themselves are
deliberately not on the entry — an application used by two thousand people
would otherwise carry two thousand values — so the count increments when the id
differs from the *last* one recorded. That is right for the ordinary case and
undercounts somebody alternating between two applications.

### Declared and derived

An entry holds two kinds of fact, and the line between them decides what may
be changed from the console and the API.

* **Declared** is what this application is allowed to do: its redirect URIs,
  grant types, scopes, secret, whether it is confidential, the protocol
  families it is for. It is configuration, it is what the checks read, and it
  is editable.
* **Derived** is what happened: the counters, the first and last sighting, the
  kinds and protocols it has been seen in, the redirect URIs it actually used.

A form that could rewrite the derived facts would make the page lie about the
service's own behaviour, in a way indistinguishable from the recording being
broken, so the console and the API refuse them with a list of what is not
editable. `ldapmodify` still reaches every attribute: an operator with an LDAP
client is doing something deliberate, and refusing it *there* is not the same
as not offering it here.

### The console page and the API

`/admin/applications` (**Directory → Applications**) is the other side of
`/admin/users`: that page lists every identity that has authenticated here, and
this one lists what they authenticated *to*. Filter by identifier or name and
by kind, page with `?page=` and `?per=`, and `?application=<id>` drills into
one: every attribute of its directory entry with what the published schema says
each attribute *is*, paged under `?attributesPage=`. `?format=json` returns the
same data, and `GET /admin-api/applications` is the same view with the same
parameters — and one more, `exclude` (repeatable), the identifiers to leave
out of the match before it is paged.

**Finding the other application of a delegation.** On an application's
Configuration tab, *Every protocol*, the `appAllowedToDelegateTo` and
`appAllowedToActOnBehalfOf` cells each carry a search: the same match as this
page's filter (a substring of the identifier or the name), five results a page
with Previous and Next, leaving out the application itself and what the list
already holds, and an **Add** beside each result that puts its identifier in
the list (written by the tab's Save). `appDelegationSubjectGroup` has the same
search over the realm's **groups** — the Groups page's match (a substring of the
DN or the name), backed by `GET /admin-api/groups`, which takes `exclude` too
(group DNs, compared as LDAP compares a DN) — and Add puts the group's DN in the
list. Each cell grows to show its search while you work in it and shrinks back
when you move to another field. Neither application list
may name the application itself — its identifier, an identifier it answers to,
or an audience it registered: the console and the API refuse that value
(`STS-REG-0335`), since both lists name the *other* party of a delegation.

`appMayAct` — the ONE party, a person or another application, that may act
for this application — has the same search, with a toggle between **people**
(the Users page's match, `GET /admin-api/users`, whose rows carry each person's
entry `dn`) and **applications** (as above, leaving out the application
itself). **Use** replaces the field's one value with the chosen entry's DN,
the form the attribute holds and `may_act` is resolved from; a person with no
directory entry has no DN and cannot be chosen. An `appMayAct` naming the
application's own entry is refused too (`STS-REG-0335`).

**"Every attribute" is meant literally.** The drill-down shows the whole entry,
including the operational attributes `createTimestamp` and `modifyTimestamp`
and anything an `ldapmodify` wrote by hand.

The DN is published as **`entryDN`** — RFC 5020's name, and the name an
`ldapsearch` filter matches it by here — and it is **computed on every read
rather than stored**. A stored copy would be a second definition of the same
fact, and the one that goes stale when somebody renames an entry. It appears at
the top of the drill-down, on every row of the list, on
`/admin/ldap/applications`, and as `dn` on every application in the API's
reply, because the DN is the address an `ldapsearch` or `ldapmodify` is aimed
at. Attribute names come back **canonically spelled** — `oauthClientId`, not
`oauthclientid` ([LDAP](ldap.md)).

Both the page and the API **write**: `create`, `set`, `add`, `remove`,
`revoke-registration`, `export-ldif`, `import-ldif` and `forget`, as forms
on the page and as
`POST /admin-api/applications/{action}`. Every action calls the same function
in `applications.js` that a protocol endpoint and an `ldapmodify` reach, against
the same entries, so a form post and an `ldapmodify` are one act arriving by
two routes, each visible to the other immediately.

* **`create` configures a relying party before it connects.** Without it, the
  only ways to give an unregistered client its own redirect URIs would be
  `/oauth2/register` or the global `oauth2.redirectUris` setting. The entry
  records that it was created by hand.
* **`revoke-registration`** keeps the entry and its history, and takes away
  only the registration, the secret and the registration access token. The
  answer names the kind of registration, how the client can come back, and
  what keeps it out for good. An application that an administrator, an LDAP
  client or the seeding also registered stays registered. When another
  registered application lists the same client ID, the answer names it: that
  application then answers for the client ID, with its own credentials,
  required role and authentication policy.
* **`forget` is the one operation that loses a fact**, which is why it is
  separate from `revoke-registration`, and it refuses a seeded application
  of this service (STS-REG-0380).
* **Both end what the client holds**, in every mode: its grants, refresh
  tokens, access tokens and authorization codes from before. A refresh token or
  a code is refused, introspection answers `active: false`, and UserInfo, the
  groups endpoint, SCIM, the OpenID4VCI and VC API endpoints, Grant Management,
  the Shared Signals endpoints, UMA, Transaction Tokens, the management,
  account and reports APIs, AuthZEN, the remote PEP's endpoints and Envoy
  external authorization refuse the access token; a device code, a CIBA
  request, a pushed request or an UMA persisted claims token made before is
  refused, and so is an exchange of a token issued before, an ID Token
  included. That holds also once the client registers again under the same
  client ID or an entry is made again under the same name. A token issued
  within a minute after it counts as issued before, unless the client has
  registered again since. A client ID that another application also lists ends
  too, whichever application answers for it. Renewing a registration ends
  nothing.
* **What another application was issued from its tokens ends with them.** A
  token exchange of one of its tokens by another client, a Native SSO
  exchange of its ID Token, its ID Token presented as an UMA claim token or a
  GNAP user assertion, a GNAP token derived from one of its tokens (RFC
  9767), an identity assertion issued from a token that descends from it or
  for an agent whose own token does, and every further step of work continued
  from such an assertion: what those issue ends with it, renewals included, and so does what is
  issued from that in turn. It stays ended once it registers again; what
  another client gets from a token issued to it since is not affected. A
  token may descend from at most 16 applications, and an issuance that would
  go past that is refused (STS-OAUTH-1063). At an upgrade, tokens another
  client got from its tokens before the upgrade carry no such list and run
  until they expire.
* **Who can read that list.** By default it is the claim
  `sts_origin_clients` of the access token or ID Token, which a resource
  server or relying party holding the token can read: the client IDs it
  descends from and when. With `oauth2.sealOriginClients` on, it is the claim
  `sts_oc` instead, encrypted under the realm's refresh-token encryption keys,
  which only this service can read; one that does not decrypt is treated as
  ended. Either form is read whatever the setting says, so changing it
  strands no token already issued. To encrypt it for one application only, set
  `oauthSealOriginClients` to `TRUE` on that application. It covers identity
  assertions for an authorization server outside the realm, both those issued
  to the application and those that list it. See
  [Cross-domain agent delegation](cross-domain-agents.md).
* **The record of an end is kept** until nothing issued before it can still
  be good, and a realm holds at most `applications.tokenEndsMax` of them.
  While it holds that many, a registration a client makes for itself, through
  RFC 7591 or an OpenID Federation, is refused with `temporarily_unavailable`
  until the oldest are removed. A withdrawal or a deletion is never refused.
* **WS-Trust decryption key pair** (`issue-wstrust-decryption-key`,
  `upload-wstrust-decryption-key`, `remove-wstrust-decryption-key`, #1668)
  is on the **Credentials** tab of a WS-Trust relying party, and of any
  application already holding one: the certificate a request for the
  application is encrypted to in place of the realm's, with its subject,
  issuer, serial, validity, SHA-256 and `#ThumbprintSHA1` thumbprints and a
  **Download the certificate (PEM)** link; **Issue a key pair** from the
  realm's certificate authority (`CN=<application>-encrypt`, the
  `key-encipherment` profile, `rsa-3072`, `ec-p256`, `ec-p384`,
  `ml-kem-512`, `ml-kem-768` or `ml-kem-1024`); a box for a PEM
  certificate and its private key with **Upload the key pair**; and
  **Remove the key pair**. The private key is never shown or answered.
  `credentials.wstrustDecryption` of `GET /admin-api/applications?application=`
  is the same state. [Configuring WS-Trust](configure-ws-trust.md#an-applications-own-decryption-key-pair)
  has the steps and every refusal.
* **Stored certificates** (`add-certificate`, `remove-certificate`) are on
  the **Credentials** tab of every application, whatever it is declared for:
  what the entry stores in `userCertificate` — subject, issuer, validity and
  SHA-256 — with **Remove** per row, and a box to paste one more (PEM, the
  leaf only) and **Store** it. A certificate from an outside certificate
  authority in the client truststore authenticates the application only
  while it is stored on its entry and no other — a Shared Signals receiver
  presenting one, for example
  ([TLS](tls.md#a-certificate-from-an-outside-certificate-authority)). It is
  the person's **Stored certificates** block, for an application:
  `POST /admin-api/applications/add-certificate`
  `{"application":"my-ssf-receiver","certificate":"-----BEGIN CERTIFICATE-----…"}`
  and `remove-certificate` `{"application":"…","sha256":"…"}` are the same
  acts, and `credentials.stored` of `GET /admin-api/applications?application=`
  is the list. Refused: anything that is not one X.509 certificate
  (`STS-ADMIN-0897`), a certificate already stored on another entry
  (`STS-ADMIN-0899`), removing one the entry does not store
  (`STS-ADMIN-0900`), and an identifier the registry does not hold
  (`STS-ADMIN-0906`). Each change sends a CAEP `credential-change` of type
  `x509` under the application's own subject. RFC 8705's `tls_client_auth`
  at the token endpoint does not read it; that keeps its own registered
  subject.
* **The Fine-grained authorization tab** (`fga-enable`, `fga-disable`,
  `fga-create-policy`, `fga-reset-policy`) and the **Access types** tab's
  XACML mapping (`set-access-type-row`, `remove-access-type-row`,
  `set-not-for-policy`) are described in
  [Fine-grained authorization](fga.md#the-console-and-the-api).

The page marks `oauthClientSecret` and `appRegistrationAccessToken` as
credentials where it prints them. Two counting caveats are on the page:
`Sessions` and `Users` count *changes* rather than distinct sets, and `?kind=`
does not partition the list, because a record commonly carries two kinds.

### Exporting and importing an application as LDIF

An application's page has an **Import / Export** tab (Admin Write). It
moves one application between realms, or between two deployments of this
service, as an [RFC 2849](https://www.rfc-editor.org/rfc/rfc2849) LDIF file
of one record — the entry's DN, its object classes and its attributes,
canonically spelled.

**Export** writes what an administrator can *declare* on the entry and
nothing this service *derived*: no `appFirstSeen`, `appLastSeen`, observed
protocols, counters, timestamps or `entryDN`. The comments at the top of the
file name the realm it came from and, when credentials were left out, which
ones.

* **By default no credential material is exported.** The client secret, the
  registration access token, the RFC 7523 and RFC 7522 assertion private
  keys, the DID private keys, a secret push destination's write credential
  and a GNAP symmetric key are all left out.
* **Include credential material** puts them in the file **unencrypted**.
  A value this service seals at rest is opened first, so the file holds
  the secret itself. Treat it as you would the secrets, and delete it once
  it has been imported. The export's audit row (`application.export`)
  names which attributes were exported and never a value.
* **Some credentials are never exported**, with or without the option:
  Kerberos service keys, an enrolled certificate's private key, an ACME
  External Account Binding key, a SCEP challenge and a GNAP macaroon key.
  Each is minted by its own subsystem in the realm that holds it, and a
  copy in another realm would be a credential nobody issued there. Make
  them again where the application is imported.

**Import** takes a file (or pasted LDIF) of exactly one application entry —
a DN of the form `cn=…,ou=applications,…` carrying `appIdentifier` — and
creates the application **in the realm the console is in**. The DN's
suffix may be another realm's: only its shape is read.

* **An existing identifier is refused** (`STS-REG-0349`). An import never
  overwrites; delete the application first, or edit the file's
  `appIdentifier`.
* **A derived attribute is refused** (`STS-REG-0350`), and so is an
  attribute this registry has no row for or a credential that is never
  exported (`STS-REG-0351`). Nothing is created when a file is refused.
* A credential in the file is stored as the same value typed on the
  console would be, sealed where the realm seals credentials. Several
  client secrets keep their ids and expiries.
  The import writes an `application.import` audit row with no value in it.

The API is `POST /admin-api/applications/export-ldif`
(`{"application": "…", "credentials": true}`, answering the LDIF as `ldif`
and as a file) and `POST /admin-api/applications/import-ldif`
(`{"ldif": "…"}`).

### `/admin/applications/new`

`create` also has a page of its own. Name a `client_id`, `wtrealm`,
`AppliesTo`, entityID or service principal name that has never connected, tick
the **protocol families** it is declared for, and fill in **what each protocol
will call it** and **where its responses go back to**.

The families are a closed list of fourteen: OAuth 2.0, OpenID Connect, SAML
2.0, SAML 1.1, WS-Federation, WS-Trust, Kerberos v5, OpenID4VCI, OpenID4VP,
Federation, LDAP, SCIM 2.0, SPIFFE and TLS / mutual TLS. They land on
`appAllowedProtocol`; the identifiers and addresses land on the schema's own
attributes. `GET /admin-api/applications/new` returns the same vocabulary as
JSON, so a caller can read what a create will accept from the service.
`POST /admin-api/applications/create` takes the families as `protocols` and the
attributes as `fields`, keyed by attribute name.

**Eleven identifier fields cover the fourteen families, and four fields take
the address a browser is sent back to.** The console prints what each one is
for under the field:

* `oauthRedirectUri` — OAuth 2.0, OpenID Connect and OpenID4VCI. The
  browser returns here with the code, the tokens or the error. Those
  specifications call it `redirect_uri`, and OpenID4VCI uses the same list.
* `samlAssertionConsumerService` — where the browser is sent back with the
  SAML response. SAML 2.0's assertion consumer service, and the address
  SAML 1.1 posts the assertion to.
* `wsfedReplyUrl` — where the browser is sent back with the sign-in
  response. WS-Federation calls it `wreply`.
* `gnapFinishUri` — where the browser is sent, or a finish push is
  delivered, when the person finishes approving a grant. GNAP's
  interaction finish URI.

Two further addresses are returns of a different kind, and the form says
so: `oauthPostLogoutRedirectUri` is where the browser goes after sign-out
(`post_logout_redirect_uri`), and `oauthClaimsRedirectUri` is where it goes
after claims are gathered for a UMA permission ticket
(`claims_redirect_uri`). `samlSingleLogoutService` and `wsfedSignOutUri`
are where a logout is sent, not where a sign-in returns.

Multi-valued fields take **one value per line** — newline
separated, not comma separated, since a redirect URI may legally contain a
comma and may not contain a newline.

**The identifier is what each ticked family calls it, unless you say
otherwise (#393).** The simplified form asks for the identifier once and does
not draw `oauthClientId`, `samlEntityId`, `wsfedRealm`, `wstrustAppliesTo`,
`krb5ServicePrincipalName`, `oid4vpClientId`, `federationPartnerId`,
`scimClientId`, `ssfReceiverId` or `gnapInstanceId` again: a create that leaves
one empty writes the identifier into it, which is what the entry would have
held had the application arrived on its own. *Show every field* still draws
each one as a list, for an application that answers to a different name or to
several — a list typed there is the whole list, and the identifier is not
added beside it. A later save that ticks a new family fills that family's
attribute the same way, once; clearing it afterwards keeps it cleared. Three
identifier attributes are a different kind of name and are never filled:
`oauthTlsClientAuthSubjectDn` (a certificate subject), `ldapBindDn` and
`spiffeWorkloadId`. The display **name** is optional too: with none given the
identifier is the name.

**The entry lands in the trust realm the console is showing**, at that
realm's `ou=applications`. An `ldapsearch` under that realm's base DN sees it;
another realm's registry has never heard of it.

The page posts `action=create` to `/admin/applications`, the same action the
short row at the foot of the list posts. That inline row still takes an
identifier and a name, for somebody already looking at the list.

#### Importing a protected resource's metadata (RFC 9728)

Tick *Use a protected resource metadata document* and paste the JSON, upload
the file, or name the URL it is published at (usually
`https://<host>/.well-known/oauth-protected-resource`). The page shows the
document in three tabs — the raw JSON, a table of its values, and the fields
read from it, editable — and fills in the create form:

* the document's `resource` as the default **name**, as
  `oauthPermissionBaseUri` and as `oauthAudience`;
* one **permission** per `scopes_supported` value, with the resource prefix
  taken off (`https://api.example.com/read` under `https://api.example.com` is
  `read`);
* a **client_id** generated at random, as the **identifier** — it is the
  entry's `oauthClientId` too, so the form does not ask for it twice;
* OAuth 2.0 ticked.

Nothing is created until **Create** is pressed. The document is kept on the
entry as `oauthResourceMetadata`, and `oauthResourceMetadataUrl` where it was
fetched.

* **Its `authorization_servers` are compared with this realm's.** Each one that
  is an issuer this realm publishes is shown green; one that is not is a
  warning, and the application can still be created.
* **A fetch follows the federation outbound policy** — `federation.outbound`,
  https with the certificate verified (#171), no redirects,
  `federation.maxResponseBytes`, `federation.outboundTimeoutMs` — and needs
  Admin Write, because the URL is one an administrator names.
* **In product mode** a private, loopback, link-local or reserved address is
  dialled and the connection pinned to the address that was checked, when
  `security.outboundAllowedHosts` admits it. A literal public IP address and a
  cloud metadata address are refused. A document whose `resource` is not the
  identifier its well-known URL was built from (section 3.3), or is not https,
  is refused. Development mode reports both and imports anyway. A malformed
  document is refused in both modes.
* `signed_metadata` is decoded and shown, and **not verified or applied** —
  this service holds no key for the resource.

`POST /admin-api/applications/load-resource-metadata` does the same for a JSON
caller (`document` or `url`) and returns the proposed application in `plan`;
the create is then `POST /admin-api/applications/create` with those values.

#### Resource Authorization Server

`oauthResourceAuthorizationServer` maps the application to an authorization
server, by that profile's id. It is on the OAuth 2.0 / OpenID Connect tab, in
the advanced view. The dropdown lists the realm's default authorization server
and each profile configured as a Resource Authorization Server, showing the
profile's name and storing its id.

An empty value and the stored id `default` are the realm's default
authorization server. A stored id that is not `default` names that profile
even after the profile has been removed. Nothing else is treated as the
default server.

An access token whose audience names the application — its identifier, its
client id, its `oauthAudience`, or its permission base — is issued only by
that authorization server. The client's own names are included. The same
question is asked when an identity assertion is redeemed, and the assertion
is not spent when the answer is no. An identity assertion that names a
resource is issued only when `audience` is the issuer of the one authorization
server those resources map to. A request that names no resource is unchanged.
An audience or a resource that names no registered application is not refused
for this mapping.

The refusal is `invalid_target`. The mapping is not a member of protected
resource metadata: that document still lists the authorization servers an
administrator configured for one resource.

**Upgrade impact.** A token for an application mapped to the default
authorization server, including this service's own APIs, is refused at a
named authorization server. Ask the server the application maps to.

#### Declared families and recorded ones

**`appAllowedProtocol` and `appProtocol` must not be read as one thing.** The
first is declared and editable; the second is what happened, accumulated by the
endpoints, and refused to every form. The drill-down shows them side by side
under *Protocol families*, with a **Declared** column and a **Recorded** one.
The match between them is made on the entry's *kinds* rather than on protocol
labels, because a federation partner's sighting is recorded under whichever
protocol its relationship speaks and would be indistinguishable by label from
an ordinary OAuth client's.

*Recorded* is not the same as *has authenticated*:
`POST /admin-api/applications/create` and the **Register** buttons on
`/admin/saml2` and `/admin/saml11` take a `kind`, so a hand-made entry can be
recorded in a family it has never connected in. The Authentications count
answers that question. Five families — LDAP, SCIM, SPIFFE, mutual TLS and
OpenID4VCI — have no kind at all, because this service records no application
identifier in them; those rows say *never recorded here* rather than *no*.

**Declaring a family grants nothing, and in product mode it refuses the
rest.** In product mode the issuance policy refuses an issuance through a
family the application is not declared for: an application declared for SAML
2.0 alone is refused an access token at `/oauth2/token`, and one declared for
OAuth 2.0 alone is refused an ID Token (an access token is OAuth 2.0's, OpenID
Connect's, OpenID4VCI's and mutual TLS's; an ID Token is OpenID Connect's
alone). In development nothing is refused, and an application declared for
nothing is refused nothing in either mode. The issuance policy's
`decideProtocols` answer turns the rule off. Separately, SAML 2.0 in product
mode: the per-service-provider
paths `/saml2/metadata/{sp}`, `/saml2/sso/{sp}` and `/saml2/slo/{sp}` answer
only for a registered service provider — an entry of that kind, or one declared
for SAML 2.0 (#112) — see [SAML 2.0 Web Browser SSO](saml2-sso.md). What
otherwise takes effect is the configuration underneath: redirect URIs, grant
types, scopes and the secret.

### A DID describing an application

Tick **Decentralized Identifier (DID)** among an application's protocol
families and this service advertises a W3C DID for it:

* **The DID** is a `did:web` under the realm's address:
  `did:web:<host>[:realm:<id>]:applications:<identifier>`. Characters a
  `did:web` component cannot hold (such as `:` and `/` in a URN identifier) are
  percent-encoded.
* **The document** is served at
  `<base>/applications/<identifier>/did.json` (`application/did+json`,
  `no-store`). It is answered only once the application has a key; until then
  it is a 404.
* **Its contents** are three attributes, on the application's
  *Decentralized Identifier (DID)* configuration tab:
  * `didPublicKeyJwk`: the public keys, each a JsonWebKey2020 method named
    `<did>#<kid>` under `authentication` and `assertionMethod`. A value with a
    private member is refused. A post-quantum key is an AKP JWK (RFC 9964)
    naming ML-DSA-44, ML-DSA-65 or ML-DSA-87, or one of the seven JOSE
    composites (ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384,
    ML-DSA-87-ES384, ML-DSA-44-Ed25519, ML-DSA-65-Ed25519 and
    ML-DSA-87-Ed448, #2685); paste one, or generate one (below).
  * `didService`: `<type>|<https URL>`, each a `service` entry.
  * `didAlsoKnownAs`: absolute URIs.
* **Generate a key pair** on that tab, or call
  `POST /admin-api/applications/generate-did-key` with an `algorithm`:
  ES256 (the default), ES384 or EdDSA, or a post-quantum one (#2714) —
  ML-DSA-44, ML-DSA-65 or ML-DSA-87, or one of the seven JOSE composites
  above. The public key is added to the document. The private key is shown
  once, as a JWK and as PKCS#8 PEM, and kept by this service sealed (like an
  application's RFC 7523 key pair) so it can sign the application's Domain
  Linkage Credentials. Tick *replace* to make the new key the only one.
  A post-quantum key is an AKP JWK (RFC 9964): its `kid` is the RFC 7638
  thumbprint over `alg`, `kty` and `pub`, its private JWK's `priv` is the
  32-octet ML-DSA seed (a composite's is the seed followed by the classical
  private key), and its PEM holds the same seed — RFC 9881's `seed` form for
  ML-DSA, the composite draft's raw private key for a composite. The page
  offers the post-quantum algorithms only while `keys.postQuantumSigning` is
  on; while it is off, a request for one is **refused**
  (`STS-ADMIN-0837`) and nothing changes, rather than made as ES256.
  Two generations for one application at the same moment, on two workers or
  two nodes, both keep their keys: the write is checked against the store
  and, when another one landed first, made again on top of it. If that keeps
  happening the request is refused (`STS-ADMIN-0837`) and its key is not
  kept.
* **Domain linkage.** For each `LinkedDomains` service, *Download
  did-configuration.json* (or `POST
  /admin-api/applications/sign-domain-linkage` with the `origin`) signs a
  DIF Domain Linkage Credential with a kept key. Host the file at
  `https://<origin>/.well-known/did-configuration.json`: it proves the DID
  and the origin are one party. It is good for
  `oid4vci.domainLinkageLifetimeS` (a year by default). A key pasted in by
  hand has no private half here and cannot sign one. A post-quantum kept key
  signs it with its own algorithm (`alg` ML-DSA-65, ML-DSA-65-ES384 and so
  on). While `keys.postQuantumSigning` is off a post-quantum kept key signs
  nothing: a classical kept key signs instead, and with none the request is
  refused (`STS-VC-0115`).

The DID follows the address the service is reached on; pin
`global.publicBaseUrl` so it does not change with the host name.

### A secret push destination

An application declared for **Secret push destination** is not a client: it
is a secrets manager this service writes a service account's rotated
password to. Its location appears in the application's configuration; its
write credential is set on **Directory → Secret destinations**, where it is
never shown again. See [Secret push destinations](secret-destinations.md).

### An outbound SCIM client

An application declared for **SCIM client (outbound provisioning)**
(`scim-client`) is not a client of this service either: it is a remote SCIM
2.0 service provider this service PUSHES the realm's people and groups to
(#552). Its address, authentication, scope, groups and deprovisioning are
attributes of the entry (`scimClientBaseUrl`, `scimClientAuthMethod`,
`scimClientScopeMode` and the rest), and its three credentials
(`scimClientPassword`, `scimClientOAuthClientSecret`,
`scimClientTlsPrivateKey`) are sealed on it and never shown. Create and edit
one on Protocols → SCIM → **Clients**, or with
`POST /admin-api/scim/clients/add-client`, rather than by hand: that form
checks the definition as a whole. Nothing is issued through this family. See
[The outbound SCIM client](scim.md#the-outbound-scim-client).

In a service deployed as [cells](cells.md) two more attributes apply (#553):
`scimClientJurisdiction`, the jurisdiction the service provider is in, which
each person's home cell puts to the issuance policy before it pushes them;
and `scimClientCells`, the cells that push to it (empty is every cell). Both
are ignored in a service that is one cell. `scimClientMaxRequestsPerSecond`
holds any client to a request rate (empty or 0 is no limit), split across the
cells that push. See
[In a service deployed as cells](scim.md#in-a-service-deployed-as-cells).

### Certificate enrollment (ACME, EST, SCEP)

ACME, EST and SCEP are three protocol families an application may be
declared for. In product mode an application is issued a certificate only
over a family it is declared for. An application declared for nothing is
not refused, in either mode.

The application's *Certificate enrollment* configuration tab overrides the
realm's settings for that application alone. A value set there replaces the
realm's, in either direction; an empty field leaves the realm's in force:

| Attribute | Overrides | What it does |
|---|---|---|
| `acmeAllowedProfiles`, `estAllowedProfiles`, `scepAllowedProfiles` | `<family>.allowedProfiles` | The profiles it may be issued, in place of the realm's list. The CA, OCSP and KDC profiles are never issued. |
| `acmeDefaultProfile`, `estDefaultProfile`, `scepDefaultProfile` | `<family>.defaultProfile` | The profile used when a request names none. |
| `acmeCertificateLifetimeDays`, `estCertificateLifetimeDays`, `scepCertificateLifetimeDays` | `<family>.certificateLifetimeDays` | Its certificates' lifetime, longer or shorter than the realm's. No certificate outlives its Issuing CA. |
| `enrollMaxCertificates` | `pki.enrollmentMaxCertificatesPerEntry` | How many certificates it may hold, higher or lower than the realm's. |
| `estBasicAuthentication`, `estCertificateAuthentication` | `est.basicAuthentication`, `est.certificateAuthentication` | TRUE accepts and FALSE refuses that EST authentication method when the application authenticates itself, whatever the realm says. |
| `estServerKeyGeneration` | `est.serverKeyGeneration` | TRUE allows and FALSE refuses `/serverkeygen` for its certificates, whatever the realm says. |

A refusal is the protocol's own error: an ACME problem document, an EST
HTTP status, a SCEP `failInfo`.

**Its certificates, on its own page.** For an application declared for
ACME, EST or SCEP, the **Credentials** tab and the **Certificate
enrollment** configuration tab both show:

* the rules in force for it: profiles, default profile, lifetime,
  certificate cap and EST's switches, each marked as the application's own
  or the realm's;
* every certificate it was issued over the three protocols, with its
  profile, serial, names, dates and status, a **PEM** download and a
  **Revoke** button;
* for ACME, its External Account Binding keys, with **Create an EAB key**
  and **Delete**;
* for EST, **Issue** a certificate with a server-generated key;
* for SCEP, its challenge passwords, with **Create a challenge** and
  **Delete**;
* its registered host names, with **Add** and **Remove**.

Each control posts to the protocol's own console action, so each has the
same `/admin-api` operation as on the protocol's page. A one-time secret (an
HMAC key, a challenge, a private key) is shown once on the page the action
answers with, which links back to the application. `GET
/admin-api/applications?application=<id>` returns the same facts as
`certificateEnrollment`, with no secret.

### Custom claims, SAML attributes and token lifetimes

The realm's **Token lifetimes**, **Custom claims**, **UserInfo claims**,
**Custom SAML attributes** and **Credential claims** pages (under Protocols) apply to every
application. An application can override them on its own configuration tabs
(**Directory → Applications → the application → Configuration**):

| Tab | Section | What it overrides |
|---|---|---|
| OAuth 2.0 / OpenID Connect | **Token lifetimes** | Shows the access token, ID Token, refresh token and refresh-idle lifetimes in force for this client, and the maximum authentication age, whether each is its own or the realm's, and the realm page's warnings. The overrides are the `oauthAccessTokenTtlS`, `oauthIdTokenTtlS`, `oauthRefreshTokenTtlS`, `oauthRefreshIdleSeconds` and `oauthMaxAuthAgeS` fields on the same tab. The clock skew stays realm-wide. The maximum authentication age is not a token lifetime: **Protocols → OAuth 2.0 / OIDC → Token lifetimes** draws it below the lifetimes, with the rest of its group. The admin console, the user portal and the reports application keep their own age, refresh lifetime and refresh idle: the shorter of each and the realm's matching limit is what is enforced, a change is confirmed, and clearing one or storing 0 is refused (#825). |
| OAuth 2.0 / OpenID Connect | **Custom claims** | The access token, ID Token and UserInfo claims for this client. |
| GNAP | **Custom claims** | The claims a `jwt-signed` access token, and the JWT inside a `jwt-encrypted` one, carry for this client instance (`gnap_access_token`), besides the protocol's own. Macaroon, biscuit and zcap do not carry them. The set has no combine control of its own: the application's rows are added to the realm's and win by name. |
| SAML | **Custom SAML attributes** | The SAML 2.0 attributes (with an optional NameFormat) and SAML 1.1 attributes (with a namespace) for this audience. |
| Verifiable Credentials | **Credential claims** | The directory attributes a credential issued to this OpenID4VCI client carries (see below). |

**An application's claims are added to the realm's, and win by name.** The
realm's claims still go out. Where the application and the realm name the
same claim, the application's value is issued. An application with no claims
of its own gets exactly the realm's set. Each section lists the claims in
force, marked as the application's own or the realm's, with **Remove** on the
application's rows and a form to set one.

A row is either a typed value, with the same `${…}` placeholders as the
realm's page, or a directory attribute of the person (every value or the
first, and a JSON type for the token sets). Rows follow the realm's rules: a
name the protocol sets itself (`sub`, `iss`, `exp`…), an attribute that may
not be released, or an unknown type is refused (`STS-REG-0206`). So is a set
whose protocol the application is not declared for.

Which application a claim applies to: for tokens and UserInfo, the client
(`client_id`); for a GNAP access token, the client instance identifier; for
SAML, the audience (the service provider's entityID, or a WS-Federation or
WS-Trust relying party). These are the same keys its other per-application
settings use. A protocol name (`access`, `flags`, `label`, `grant_id`, and
the JWT names such as `sub` and `username`) cannot be overridden. `uid` can.

The management API: `POST /admin-api/applications/set-custom-claim` (with
`set` = `access_token`, `id_token`, `userinfo`, `saml2`, `saml11`,
`kerberos-pac` or `gnap_access_token`, and `name`, plus `value`, or
`attribute` with `multi` and `type`) and
`POST /admin-api/applications/remove-custom-claim`. `GET
/admin-api/applications?application=<id>` returns `customClaims` and
`tokenLifetimes`.

#### Directory attributes and credential claims

Under the rows, each of those sections also draws the realm's **ticked
catalogue of directory attributes** for that set — the attributes the realm's
Custom claims, UserInfo claims and Custom SAML attributes pages tick — and the
**Verifiable Credentials** sub-tab draws the realm's **Credential claims**
selection for an application declared for OpenID4VCI. The GNAP **Custom
claims** section has the rows and not this catalogue. A GNAP access-token JWT
does not gain the ticked directory attributes, the groups claim or the roles
claim.

**A selection is a whole set, so the application's replaces the realm's.**
While the application has none of its own, the realm's selection is in force
and its boxes are ticked. Tick the boxes this application should carry and
press **Save this application's selection**: from then on the realm's
selection is not used for it, so an attribute the realm ticks can be dropped
as well as one added, and saving with every box unticked issues none.
**Use the realm's selection** takes the application's off again. A typed or
attribute row above still wins over a selected attribute of the same name. Both
rules can be changed per token type: see *How the realm's set and the
application's own combine*, below.

**On the OAuth 2.0 / OpenID Connect sub-tab the three sets are one table**
(#1144): a row per directory attribute, and a column of checkboxes each for
the **Access token**, the **ID Token** and **UserInfo**. Each column's
header says whether the realm's selection or the application's own is in
force; a small **realm** mark beside a box says the realm's selection ticks
that attribute for that column (its tooltip says so). Tick what each should
carry and press **Save** once: **a column whose ticks you did not change
keeps the realm's selection**, and a changed column becomes the
application's own, replacing the realm's for that column. A column holding
its own selection has a **Use the realm's selection** button in its header.
Below the table, what each of the three would carry for the previewed person,
under a heading each. The SAML 2.0, SAML 1.1 and Verifiable Credentials
sub-tabs keep one table for their one set.

| Set | Applies to |
|---|---|
| Access token, ID Token, UserInfo | tokens and UserInfo answered to this client (`client_id`) |
| SAML 2.0, SAML 1.1 | assertions for this audience |
| Credential claims | Verifiable Credentials issued on an access token issued to this client |

The credential issuer metadata still advertises the realm's selection: it is
one document for every client. A wallet asking for particular claims is held
to what the metadata advertises, and then given those this client's selection
holds.

Each section previews what its selection would carry for one person
(**Preview for**): you, the signed-in administrator, unless you type another
username. If the realm's directory holds no person of that name, a note above
the table says so — nothing shown for them is theirs. An unknown attribute, or a set whose
protocol the application is not declared for, is refused (`STS-REG-0215`).

The management API: `POST /admin-api/applications/set-claim-attributes`
(with `set` = `access_token`, `id_token`, `userinfo`, `saml2`, `saml11` or
`credential`, and `attributes`, a list of catalogue names from `GET
/admin-api/claims`) and `POST
/admin-api/applications/inherit-claim-attributes`. The OAuth table's one Save
is `POST /admin-api/applications/set-claim-selections`, with any of
`access_token`, `id_token` and `userinfo`, each the whole list for that set:
a set sent with exactly the selection in force is left as it is (still the
realm's, if it was inheriting), a changed one becomes the application's own,
and a set not sent is not touched. Its answer lists each set sent, with
`changed`, `inherited` and the `attributes` in force. `GET
/admin-api/applications?application=<id>&claimsUser=<person>` returns
`claimSelections`.

#### How the realm's set and the application's own combine

The two rules above — rows **added** and winning by name, a selection
**replacing** the realm's — are the default. Each application can choose
another, per token type, in the **Claims in tokens** section of its OAuth 2.0
/ OpenID Connect sub-tab (`oauthClaimsCombineAccessToken`,
`oauthClaimsCombineIdToken`, `oauthClaimsCombineUserinfo`) and the
**Attributes in assertions** section of its SAML sub-tab
(`saml2ClaimsCombine`, `saml11ClaimsCombine`). One choice covers the rows and
the ticked attributes of that set:

| Value | What the token carries |
|---|---|
| *(unset)* | The realm's rows with the application's added (its own winning by name); the application's selection in place of the realm's. |
| `application` | Only the application's own rows and selection. |
| `union` | The realm's and the application's, its own winning by name. |
| `intersection` | Only the claims both name, with the application's value. |
| `realm` | Only the realm's. |

An application that holds no rows or selection of its own gets the realm's
whatever it chose. A value outside the four is refused (`STS-REG-0203`). The
Kerberos PAC set has no choice: a service ticket's claims are merged inside
the KDC.

#### Identity claims a resource server wants in its access tokens

OpenID Connect's `profile`, `email`, `address` and `phone` scopes ask for
**access** to a person's claims, which [OpenID Connect Core 1.0 section
5.4](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims)
returns from the **UserInfo endpoint** (and in the ID Token only when the
response issues no access token). They are not an access-token claim set:
[RFC 9068 section 2.2.2](https://www.rfc-editor.org/rfc/rfc9068#section-2.2.2)
leaves the identity claims of a JWT access token to the authorization server,
by client, scope and resource. So an access token carries none of them unless
the **resource server** it is addressed to asks:

* **`oauthAccessTokenClaim`** (multi-valued, on the resource server's entry):
  the section 5.4 claims it wants — `name`, `email`, `preferred_username`,
  `address` and the rest. A token addressed to it (one of its `oauthAudience`
  values, or its `client_id` named as a scope) carries each one **only when
  the scope that covers it was granted**: `email` needs `email`, `name` needs
  `profile`. The scope is read as granted, not as it appears on the token
  (RFC 9068's audience plan takes the OpenID Connect scopes off a token for an
  API). A claim outside section 5.4 is refused (`STS-REG-0203`); ask for it
  as one of the client's custom claims instead.
* **A token for several resource servers** carries only the claims **every**
  one of them declared, so none receives an attribute it did not ask for.
* **`oauthAccessTokenClaimsCombine`** (on the resource server's entry): how
  the declared claims combine with the client's own access-token claims (the
  realm's and the client's, combined as above) — `union` (the default),
  `intersection` (only claims both carry), `client` (ignore the declaration)
  or `resource` (only the declared claims). Where both carry a claim, the
  client's value is kept. Resource servers that disagree are combined by
  `intersection`.

**`preferred_username` is no longer on every person's access token.** It is a
`profile` claim, so it is issued as the others are: when a resource server
declares it and `profile` was granted. `username`, this service's own claim,
is unchanged.

**Nothing that was not granted is released, from any layer.** A section 5.4
claim in a realm's or an application's configured access token, ID Token or
UserInfo set — a ticked `mail`, a typed `email` — goes out only when its scope
was granted. A claim the client named in a [section
5.5](https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter)
`claims` request is its own grant and passes, and a claim no scope covers
(`groups`, `roles`, a typed `tenant`) is not affected. A GNAP subject
assertion's ID Token is issued on no scope, so it carries none of these
claims.

All seven fields are ordinary configuration fields: set them from the
application's page, `POST /admin-api/applications/update-fields`, or `set` (or
`add` / `remove` for `oauthAccessTokenClaim`) with `attribute:` the field.

#### Claims mapped to a resource server's own scopes

A resource server's **Scope claims** tab maps each permission it exposes —
its own custom scopes, `oauthPermission` under `oauthPermissionBaseUri` (the
Permissions tab) — to directory attributes from the realm's claim catalogue.
An access token **addressed to it** on which a permission was **granted**
carries the person's values of that permission's attributes, under the
catalogue's claim names (`mail` is `email`, `givenName` is `given_name`). The
token's audience decides which application's mappings apply: a scope naming
one of its permissions addresses the token to its base URI, and a token sent
there with `resource` or an `audience` is looked up the same way.

* **Granting the permission is the grant of its claims**, a standard OpenID
  Connect claim included: `hr.read` mapped to `mail` puts `email` on the
  token without the `email` scope. A permission that was not granted carries
  nothing.
* The mapped claims join the claims the resource server declares
  (`oauthAccessTokenClaim`) and combine with the client's as
  `oauthAccessTokenClaimsCombine` says. On a token for several resource
  servers only the claims every one of them wants go in.
* A permission removed from the application keeps its mapping on the entry
  but maps nothing; the tab lists it as stale and the next save drops it.

Tick the attributes under a permission and press **Save the claims of …**;
**Clear** takes the mapping off. The whole map is one JSON object on the entry,
`oauthPermissionClaims` (`{"hr.read": ["mail", "departmentNumber"]}`). A
permission the application does not expose, an attribute the catalogue does
not hold, or an application not declared for OAuth 2.0 or OpenID Connect is
refused (`STS-REG-0344`); a stored value that is not a JSON object is ignored
at issuance (`STS-REG-0343`).

The management API: `POST /admin-api/applications/set-permission-claims`
(`application`, `permission`, `attributes`) and `POST
/admin-api/applications/clear-permission-claims` (`application`,
`permission`). `GET /admin-api/applications?application=<id>` returns the
tab's data in `page.permissionClaims`.

### CORS: which pages may read an answer

CORS is an **allowlist on every path**, in both modes. An application's
**`appCorsOrigin`** — a list of exact origins such as
`https://spa.example.com`, no path, no wildcard — is where a third-party origin
goes. An origin is echoed back when:

| The request | The origin must be |
|---|---|
| comes from this service's own origin — the address it was made to, `global.publicBaseUrl`, the embedded debugger, or `global.corsOrigins` | nothing more: always allowed |
| **names a client** — a `client_id` in the query or body, a `client_assertion`'s `sub`, `/oauth2/register/{client_id}`, a Basic user name, a JWT access token's `client_id` or `azp`, a GNAP instance reference | listed in **that application's** `appCorsOrigin`. A name no application answers to gets no CORS header at all, so a page sees a CORS error rather than `invalid_client` |
| **names no client** — discovery, a JWKS, a DID document, credential issuer metadata, and **every preflight** (which carries no body and no `Authorization`) | listed by **any** application in the realm |
| names a client that [describes itself](oauth-oidc.md#clients-that-describe-themselves-client-id-metadata-documents) | the origin of its `client_id` or of one of its redirect URIs, or listed as above |
| reads the metadata documents or the JWKS, or is a preflight for the token, pushed authorization, revocation or UserInfo endpoint, in a realm where `oauth2.clientIdMetadataDocuments` is on | nothing more: any origin |

**An empty list allows no third-party origin.**

* Nothing sends `Access-Control-Allow-Credentials`.
* The answer exposes `WWW-Authenticate`, `DPoP-Nonce`, `Location`, `Link`,
  `Replay-Nonce` and `Retry-After`.
* Every response carries `Vary: Origin`.
* A navigation (a SAML or WS-Federation form post) is left alone.
* In RFC 9700 mode `/oauth2/authorize` gets no CORS header for anyone.

Values are stored normalised (`HTTPS://App.Example.com:443/` is held as
`https://app.example.com`), and a path, `*`, `null` or a user name is refused
(`STS-REG-0150`). Set it from the application's page,
`POST /admin-api/applications/add` with `attribute: appCorsOrigin`, or
`ldapmodify`; RFC 7591 registration has no member for it. A withheld header is
logged as `STS-HTTP-0019` (a preflight), `STS-HTTP-0020` (no client named),
`STS-HTTP-0021` (unknown client) or `STS-HTTP-0022` (the client does not list
the origin).

### Sign-in mechanisms: how its people may sign in

**`appAuthnPolicy`** names the [named authentication
policy](authentication.md#named-authentication-policies) an application's
people sign in under, unless one of a person's groups names a policy of
lower precedence (`stsAuthnPolicy`), which then applies to that person. It is a choice on the application's Configuration tab
(*Every protocol*): `default` (or empty), the realm's authentication policy
as it is, or one of the realm's named policies. The policy's **first-factor
list** is the list of mechanisms the application's people may sign in to it
with (until #1148 the application held it itself, as `appAuthnMechanism`):

| Mechanism | A session satisfies it when |
|---|---|
| `password` | this service checked a password |
| `password-mfa` | this service checked a password and a second factor |
| `webauthn` | a security key (WebAuthn) answered |
| `spnego` | a Kerberos ticket signed the person in at `/authn/spnego` |
| `wallet` | a wallet presentation signed the person in at `/authn/wallet` |
| `federation` | a federation partner signed the person in |

**None listed, or `default`, allows every mechanism.** With some listed it is
**enforced, in both modes, at every browser sign-in to the application**: OAuth
2.0 / OpenID Connect's authorization endpoint, SAML 2.0 (solicited and
identity-provider-initiated), SAML 1.1 and WS-Federation. The issuance policy's
`authn-mechanism` rule decides it (`decideAuthnMechanisms` on the
`role-issuance` template). It compares the mechanisms the person's session
satisfies with the ones the application allows:

* **A session that satisfies none is re-prompted, not refused.** The person
  is sent to sign in again, and the screen offers only the allowed
  mechanisms. Since that screen accepts nothing else, the person comes back
  with a session that satisfies one, or cancels (`access_denied` at the
  authorization endpoint). SAML 2.0, SAML 1.1 and WS-Federation make the trip
  once anyway, and refuse a request that comes back still unmet
  (`STS-SAML-0100`, `STS-SAML-0102`, `STS-WSFED-0018`); SAML 2.0's
  `IsPassive` is refused at once. `prompt=none` is answered `login_required`
  (`STS-OAUTH-0946`).
* **A sign-in made with a mechanism the application does not allow is
  refused at the sign-in door** (`STS-AUTHN-0298`), and the screen is drawn
  again naming the ones it does.
* **One listed is also where the sign-in goes**: straight to
  `/authn/spnego`, `/authn/wallet` or the partner, or the screen in the shape
  named. Several listed draw the screen with only those offered. A mechanism
  this service has switched off (`spnego` while `krb5.spnegoAuthentication`
  is off, `wallet` while `oid4vp.signIn` is off) is named on the screen and
  not offered.

Browser authentication only. The password grant, WS-Trust, an LDAP bind,
the token endpoint and SAML 2.0's attribute query are not covered. Edit the
lists on Directory → Policies → *Authentication policy*. Point the
application at a policy from its page, `POST
/admin-api/applications/update-fields`, or `set` with
`attribute: appAuthnPolicy`. A value that is neither `default` nor a policy
the realm holds is refused (`STS-REG-0203`). A name written past the console
that no policy holds allows no mechanism at all (`STS-AUTHN-0536`).

### Second factors: which ones its people may use

The **second-factor list** of the policy `appAuthnPolicy` names is the list
of second factors an application's people may use (until #1148 the
application held it itself, as `appMfaMechanism`):

| Second factor | A session gave it when |
|---|---|
| `securityKey` | a security key (WebAuthn) answered after a first factor |
| `totp` | an authenticator app's one-time code was checked |
| `recoveryCode` | one of the person's recovery codes was spent |
| `emailCode` | an emailed six-digit code was checked |
| `emailLink` | an emailed sign-in link was followed |
| `password` | the person's password was checked after a wallet sign-in |
| `wallet` | a wallet presentation was checked after a password |

**None listed, or `default`, leaves the realm's authentication policy as it
is.** With some listed:

* **It only narrows.** The realm's policy (Directory > Policies) is asked
  first. A second factor the realm has switched off stays off for every
  application, and an emailed one is never offered while the realm cannot
  send mail.
* **It says which second factors, never whether one is needed.** That is
  still the realm's, the account's and risk's. A person signed in on one
  factor is not asked for a second because of this list.
* **The sign-in screen asks only for an allowed second factor.** A person who
  holds several is asked for one the application allows, and the links to
  the others are not drawn.
* **A person who holds none of the allowed ones is offered one to set up** (a
  security key or an authenticator app, where listed). If they hold some
  other second factor, they give it first, and only then are offered the
  set-up. Offering it before would let anybody who knows the password skip
  the factor the account already has. If neither a security key nor an
  authenticator app is listed, or the realm allows neither to be set up, the
  sign-in is refused (`STS-AUTHN-0306`).
* **A second factor demanded and not allowed is refused.** A security key
  the relying party demanded (`acr_values`, `wauth`), or a step-up on risk,
  that the list leaves the person nothing to answer with is refused
  (`STS-AUTHN-0307`): a step-up never enrols one.
* **A session that gave a second factor not allowed is re-prompted**, in
  both modes, at every browser sign-in to the application, exactly as for
  sign-in mechanisms: OAuth's authorization endpoint (`STS-OAUTH-0952`;
  `prompt=none` is `login_required`, `STS-OAUTH-0953`), SAML 2.0
  (`STS-SAML-0106`, then `STS-SAML-0107`), SAML 1.1 (`STS-SAML-0108`, then
  `STS-SAML-0109`) and WS-Federation (`STS-WSFED-0022`, then
  `STS-WSFED-0023`). The issuance policy's `mfa-mechanism` rule decides it
  (`decideMfaMechanisms` on the `role-issuance` template).

Browser authentication only, as for sign-in mechanisms, and set the same
way: the list on the named policy, the policy named by `appAuthnPolicy`.

### What it has been seen doing

Some attributes are written by this service as requests arrive, never by an
administrator. The application's page shows each one read-only, beside the
setting it shadows:

- **Configuration → OAuth 2.0 / OpenID Connect**, at the top:
  `oauthGrantTypeObserved`, `oauthResponseTypeObserved`,
  `appRedirectUriObserved`, `oauthScope` (the scopes it asked for) and
  `appAuthorizationServer`.
- **Configuration → SAML**, at the top of each family's panel:
  `samlNameIdFormat` and `samlResponseBinding`. SAML 2.0 also shows the last
  AuthnRequest (whether it was signed, and what checking the signature
  found), and the certificate it carried when that is not a registered one,
  by subject and SHA-256 thumbprint. SAML 1.1 and SAML 2.0 record the two
  lists in the same attributes, so both panels show what either profile asked
  for.
- **Overview**: Authentications, Sessions, People and Last person, after
  Last seen.

Each list is one line: the attribute's name, then each value with a check
mark. A value that is not on the list declared beside it carries a warning
mark instead: a grant or response type outside a non-empty `oauthGrantType` or
`oauthResponseType`, a redirect URI that is not in `oauthRedirectUri`, or a
scope outside a non-empty `oauthAllowedScope`. A line shows ten values and
then **+N more**, which links to the **Directory entry** tab, where every
value is listed.

A value cannot be added to `oauthScope` through the console or `/admin-api`
(`STS-REG-0361`); what a client may be issued is `oauthAllowedScope`. A value
can still be removed.

**The token response types an application may use** are a list of their own,
`oauthAllowedTokenResponseTypes` (#1296): a checkbox each for `token`,
`code token`, `id_token token` and `code id_token token`, empty by default.
Where RFC 9700 mode is in force — product mode always — and the realm waives
section 2.1.2 (`oauth2.allowImplicitTokenResponses`), the authorization
endpoint honours one of those four only for an application that lists it.
The OAuth block shows the enabled ones, each with a warning mark, and a
sentence saying whether this realm honours them, with RFC 9700's reason for
not using them. A value can be added only while the realm allows these types
(`STS-REG-0364`); a value can always be removed. The application's owner may
set it too. See [the implicit grant](oauth-security.md#the-implicit-grant-section-212).

**The response modes an application may use** are `oauthResponseMode`: a
checkbox each for `query`, `fragment`, `form_post` and JARM's `jwt`,
`query.jwt`, `fragment.jwt` and `form_post.jwt`. With a list, the
authorization endpoint answers any other mode `unauthorized_client`
(`STS-OAUTH-1016`). A request that names no mode is judged by its response
type's default, `query` for `code` and `fragment` otherwise.

The list is filled in for you when a client is created with response types:
on the console or through `POST /admin-api/applications/create` when
`oauthResponseType` is given and `oauthResponseMode` is not, by a dynamic
(RFC 7591) or OpenID Federation registration, and for this service's own
seeded clients. It is derived from the response types:

| The client declares | It may use |
|---|---|
| `code` or `none` only | `query`, `form_post`, `jwt`, `query.jwt`, `form_post.jwt` |
| only types carrying `token` or `id_token` | `fragment`, `form_post`, `jwt`, `fragment.jwt`, `form_post.jwt` |
| both kinds | all seven |
| no response type | nothing is filled in; in product an empty list is judged as `code`'s |

`form_post` and the JARM modes are always included: they carry the same
response no less safely than the default mode, and no registration member
lets a client ask for them. When an administrator or an RFC 7592 update
changes the response types of a client whose list is still the derived one,
the list is derived again; a list you edited is left as you wrote it.

**Clients stored before this was added keep an empty list, and in product
mode an empty list is derived when the client asks.** Nothing stored changes:
at the authorization endpoint (and for a pushed request), an empty list is
judged as the list the table above would give the client's response types,
with `code` standing in where it declares none — even for a client that
declared the `implicit` grant, or while `oauth2.allowUndeclaredGrants` is on.
Declare the response types of any client that uses implicit or hybrid
responses. A `code` client stored before
1.2.0 that asks for `response_mode=fragment` is therefore refused
`unauthorized_client` (`STS-OAUTH-1016`) after the upgrade, and the same
request with `query`, `form_post` or a JARM mode is answered as before. The
console, the portal and the reports application are this service's own
clients: an empty list of theirs is filled at start with the modes they sign
in with, `fragment` among them, and a list you wrote is left as it is. The OAuth block of such a client says
which modes its empty list stands for ("derived from the response types").

To restore the old answer for a deployment that needs it while you write the
lists, turn on `oauth2.emptyResponseModesMeanAny` for the realm; the OAuth
block then says "any response mode". Development mode always lets an empty
list mean any mode. Tighten a client for good by ticking the modes it uses.
See [in-browser communication](oauth-security.md#in-browser-communication-section-417).

In the `oauthGrantType` checkboxes, a grant named by a URN is labelled by its
last two sections (`grant-type:token-exchange`). Its tooltip gives the full
name and what the grant is.

### The passkey policy that applies to it

An application names its passkey policy in **`appPasskeyPolicy`**, a field of
its Configuration tab, *Every protocol*: `default`, or a named passkey policy
of the realm (Directory → Policies). Nothing else is accepted.

The tab ends with a read-only **Passkey policy** card. It says which policy a
sign-in to the application gets before the person is known, with its
precedence and a link to it on Directory → Policies. Where the application
names a policy the realm does not hold (written by hand with an LDAP client),
the card warns that the `default` passkey policy applies instead.

**A policy one of the person's groups names can still win for that person.**
Where a group the person is in names a policy with a lower precedence, it
applies to them instead. The card says how many named passkey policies are
named by a group. See
[the passkey policy](authentication.md#the-passkey-policy).

The API answer is `page.passkeyPolicies` on
`GET /admin-api/applications?application=<id>`: `named`, `missing`,
`applies`, `precedence`, `groupPolicies` and `link`.

### The locale policy it names

An application names its locale policy in **`appLocalePolicy`**, a field of
the same tab: `default`, or a named locale policy of the realm. Nothing else
is accepted. It decides the language the application's pages fall back to
when nobody names one a catalog answers, and the language a person it causes
to be created is given. Once the person is known, a locale policy one of their
groups names competes with it on precedence. See [the locale
policy](languages.md#named-profiles-for-applications-and-groups).

### The post-login activity policy that applies to it

An application names its post-login activity policy in
**`appPostLoginPolicy`**, a field of the same *Every protocol* sub-tab:
`default`, or a named post-login profile of the realm. A sign-in to the
application ranks it against the profiles the person's groups name, the
lowest precedence winning; a named profile with its activity off, named
here, keeps a sign-in to this application from being asked. It is read at
the sign-in only: a started activity's reminder mails and the progress
report go by the person's groups. See
[post-login activities](post-login-activities.md#which-profile-applies-groups-and-applications-name-it).

### The password policy that applies to it

An application names its password policy in **`appPasswordPolicy`**, a field
of the same *Every protocol* sub-tab: `default`, or a named password policy
of the realm. Nothing else is accepted. It holds a password chosen while
somebody is signing in to this application, ranked against the policies the
person's groups name in `stsPasswordPolicy`. A password set with no
application in hand — the portal, a reset link, the console, an LDAP write —
does not read this field. See
[Policies](policies.md#password-policy) and
[Different password rules](authentication.md#different-password-rules-for-different-applications-or-groups).

## Development and product mode

| | Development | Product |
|---|---|---|
| A client's redirect URIs | matched exactly in RFC 9700 mode; otherwise an address is observed and recorded | matched exactly (product implies RFC 9700 mode) |
| SAML ACS and WS-Federation reply addresses | recorded, and an observed address is marked | an address nobody registered is refused until confirmed |
| The client secret and declared authentication method | checked in RFC 9700, OAuth 2.1 and FAPI mode | checked |
| An unknown `client_id` | accepted, and an entry is recorded | refused |
| Software statements from an undeclared issuer | refused (both modes) while `oauth2.softwareStatementRequireTrustedIssuer` is on | the same; a trusted statement also opens a closed registration endpoint |
| RFC 9728 import from a URL | a private address and a literal public IP are dialled; a mismatched `resource` is reported, then imported | a private address is dialled and pinned when `security.outboundAllowedHosts` admits it; a literal public IP, cloud metadata and a mismatched `resource` are refused |
| Credential attributes over LDAP | readable by a search | never returned by a search, filter or compare |
| SAML 2.0 per-SP paths for an unregistered SP | answered | refused |
| A WS-Trust `AppliesTo` or a WS-Federation `wtrealm` nobody registered, or no `AppliesTo` | a token is issued, and an entry is recorded | refused before anything is issued or recorded (#496); an entry a development sighting recorded is not a registration |
| CORS | the allowlist | the allowlist |

See [What is not checked](what-is-not-checked.md) for the full picture.

## Configuration

The live source for every setting is its console page and
`GET /admin-api/config`; this table is a copy of rows in `common/config.js`.

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `applications.max` | `STS_APPLICATIONS_MAX` | `500` | yes | How many entries may live under `ou=applications`. Past it a new application is refused and warned about rather than an old one evicted; separate from `ldap.maxEntries`. |
| `applications.tokenEndsMax` | `STS_APPLICATIONS_TOKEN_ENDS_MAX` | `100000` | yes | How many records of ended tokens a realm may hold. A record is written when an application's registration is withdrawn, its entry deleted or one of its names given up by an edit, and kept until nothing issued before can still be good. A client name's record holds for every case of it, so two clients whose names differ only in case share one. While this many are held, a registration a client makes for itself (RFC 7591, or through an OpenID Federation) is refused with `temporarily_unavailable` (`STS-REG-0386`), and a write a client or a partner drives (an RFC 7592 update, an OpenID Federation refresh) that would write a new record is refused and changes nothing (`STS-REG-0392`); an administrator's edit is taken over the bound and audited (`STS-REG-0393`). A withdrawal or a deletion is never refused, and no record is dropped to make room. With open RFC 7591 registration, a client that registers and deletes itself over and over can fill it, and then every registration a client makes for itself, an OpenID Federation's included, is refused until records expire; the remedy is to raise this setting. |
| `applications.seedInternal` | `STS_APPLICATIONS_SEED_INTERNAL` | `true` | no | Seed this service's own surfaces (console, portal, reports, its APIs as resources, and the debugger's client) as applications at startup. Deleting one is refused. |
| `portal.applicationScanLimit` | `STS_PORTAL_APPLICATION_SCAN_LIMIT` | `1000` | yes | How many registry entries `/portal/applications` asks the issuance policy about for one person before it stops. |
| `global.corsOrigins` | `STS_CORS_ORIGINS` | empty | yes | Origins CORS treats as this deployment's own, beside its listen addresses, `global.publicBaseUrl` and the embedded debugger. A value that is not an origin is ignored and logged. |
| `oauth2.softwareStatementRequireTrustedIssuer` | `STS_OAUTH2_SOFTWARE_STATEMENT_REQUIRE_TRUSTED_ISSUER` | `true` | yes | Refuse a software statement whose issuer nothing in the realm trusts (`unapproved_software_statement`). Off, it is accepted unverified and its claims lose to the JSON. |
| `oauth2.softwareStatementOpensRegistration` | `STS_OAUTH2_SOFTWARE_STATEMENT_OPENS_REGISTRATION` | `true` | yes | A trusted statement is accepted where registration is otherwise closed (product mode with `oauth2.openRegistration` off). |
| `oauth2.softwareStatementRequired` | `STS_OAUTH2_SOFTWARE_STATEMENT_REQUIRED` | `false` | yes | Refuse a registration or update that carries no statement. |

`adminApi.clientSecret` pins the secret of `sts-api-client`, the seeded
client that calls the management API; it is on
[Management API](management-api.md#configuration).

## Design decisions

* **The entries are the registry.** A cache in front of the directory would be
  a second store, and an operator's `ldapmodify` would be ignored by the one
  check that matters.
* **The key is the identifier, not the protocol.** An application is one entry
  that accumulates kinds rather than being filed twice, which is what a
  federation relationship over several protocols needs.
* **There is no *Kind* select on the create page.** A family is *declared*
  and a kind is *derived*, written when a protocol recognises the identifier,
  so a select would let a form assert a sighting that had not happened. The
  kinds fill themselves in as the application is used.
  `POST /admin-api/applications/create` still accepts `kind`, because the
  SAML **Register** buttons pass one, and that is a protocol module's statement
  rather than a person's guess.
* **Development refuses no protocol because a family was not declared.**
  Refusing a protocol there would remove a test case rather than add one.
  Product mode refuses an issuance through an undeclared family, and an
  application declared for nothing is refused nothing in either mode
  ([Declared families and recorded ones](#declared-families-and-recorded-ones)).
* **One value per line, not per comma**, because a redirect URI may contain a
  comma and may not contain a newline.
* **`entryDN` is computed, not stored**, so it cannot go stale when an entry
  is renamed.
* **Seeded entries are left alone once they exist**, and a deleted one stays
  deleted for as long as the directory remembers it.

## In the running service

| Where | What |
|---|---|
| `/admin/applications` | The registry: list, filter, drill-down, and the edit actions. `GET /admin-api/applications`, `POST /admin-api/applications/{action}` |
| `/admin/applications/new` | Create an application, with its families, identifiers, redirect URIs and an RFC 9728 import. `GET /admin-api/applications/new` |
| `/admin/ldap/applications` | The entries as the directory holds them, and the published schema |
| `/admin/delegation-settings` | Delegated permissions defined and granted on application entries, and on each application's Permissions tab ([Admin console](admin-console.md#delegated-permissions)) |
| `/admin/consent` | Global consent on application entries, and per-person consent |
| `POST /oauth2/register` | RFC 7591 registration, which writes an entry |
| A `client_id` that is a URL | [The client describes itself](oauth-oidc.md#clients-that-describe-themselves-client-id-metadata-documents) in the document there, which writes an entry. Off by default |
| `/portal/applications` | The applications a signed-in person may use |

## Related

* [Admin console](admin-console.md)
* [Management API](management-api.md)
* [OAuth 2.0 and OpenID Connect](oauth-oidc.md): registration, scopes, consent
* [Security profiles](oauth-security.md): RFC 9700 mode
* [LDAP](ldap.md) and [LDAP schema](ldap-schema.md)
* [Federation](federation.md)
* [Trust realms](trust-realms.md)
* [What is not checked](what-is-not-checked.md)
