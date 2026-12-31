# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in
this repository.

**It is the thin one, and on 2026-09-13 it was made thin a second time.** Almost
every fact about a module lives in the `CLAUDE.md` of the directory that module
is in, and this file keeps only what is genuinely cross-cutting: where things
are, the require order and the rules about libraries and hooks, the two CSP
rules, the endpoint-drift rule, the error-code rule, the code style, the
submodule warnings, the state of the tests, and an INDEX of what this service
deliberately does not do. **There is one copy of each fact.** If something here
looks like a summary of a directory file, it is a bug — say so rather than
reconciling the two.

**It had grown back to 1957 lines in eight days**, the same way it grew the
first time: a date-stamped paragraph added here beside the directory file that
already said it, until a table cell ran to a page. The rule that stops it is the
one above, and the test for a new paragraph is short — *would a reader of the
directory's own file miss this?* If yes it goes there, and this file gets at
most a row in a table. **On 2026-12-14 it was broken up a third time**, from
1377 lines to under a thousand, by moving its largest blocks into the
files that own them (the table below).

**Two different things happen to the text that leaves, and they are worth
telling apart.** Prose that had no home elsewhere is MOVED — verbatim, into the
directory that owns it. Prose that was a summary of a directory file is DELETED,
because the destination already says it, usually better and always in more
detail.

| What left this file | Where it is now |
|---|---|
| **2026-09-05** — the worker pool's five things to know, the realm's eleven keys, the per-realm store rule | `common/CLAUDE.md` |
| **2026-09-05** — why the main port is HTTPS, the appconfig files | `env/CLAUDE.md` |
| **2026-09-05** — `persistence.js` binding nothing and still going first | `persistence/CLAUDE.md` |
| **2026-09-05** — the job table, the TLS anchor every job gets, the launchers, the coverage run | `tests/CLAUDE.md` |
| **2026-09-05** — what a SCIM, SPIFFE, UserInfo, SPNEGO test would cover | each family's file |
| **2026-09-05** — the two shell scripts the database container runs | `postgres/CLAUDE.md` |
| **2026-09-13** — the hosted surfaces as OIDC relying parties, the realm split, the `Location` header | `common/CLAUDE.md` (`oidc_rp.js`) |
| **2026-09-13** — one listener process and N workers, `protocol_stack.ts`, BOTH worker pools, the barrier, the tickets, `readYourWrite`, the measurements | `common/CLAUDE.md` |
| **2026-09-13** — LDAP as a dispatched operation, the connection mirror | `ldap/CLAUDE.md` |
| **2026-09-13** — SPIFFE's dispatched gRPC methods, per-realm trust domains | `spiffe/CLAUDE.md` |
| **2026-09-13** — the listener certificate after `build-root`, the truststore pin | `tls/CLAUDE.md` |
| **2026-09-13** — the signing key in development mode, `mode.js`, versioning, the error-code design | `common/CLAUDE.md` |
| **2026-09-13** — the remote PEP's version reporting | `xacml-pep/CLAUDE.md` |
| **2026-09-13** — the XACML gates and `POST /xacml/pip` | `xacml/CLAUDE.md` |
| **2026-09-13** — `/admin-api`'s access token | `mgmt-api/CLAUDE.md` |
| **2026-09-13** — the per-slot arguments of rule 3e, the second metadata page, the account menu and certificate dialog refusals | `admin-ui/CLAUDE.md` |
| **2026-09-13** — `portal.setDirectory()`, `/portal/keys`' script | `portal/CLAUDE.md` |
| **2026-09-13** — the parent project's Kerberos COPY closure, and what it is owed (owed nothing since #1280) | `kerberos/CLAUDE.md` |
| **2026-09-13** — where a new test goes, the negatives note | `tests/CLAUDE.md` |
| **2026-09-13** — the prose of every row of *Things this service deliberately does not do* | the file each row names |
| **2026-10-13** — the eighteen URLs this service dials that a caller's kind of URL could name | `federation/CLAUDE.md` |
| **2026-10-13** — node-ldapjs as a nested submodule changed only in the fork | `ldap/CLAUDE.md` |
| **2026-10-13** — `./run-tests.sh` as the one launcher, and what it replaced | `tests/CLAUDE.md` |
| **2026-10-13** — the console's and `/oauth2/check_session`'s no-submit-button reasoning | `admin-ui/CLAUDE.md`, `oauth-oidc/CLAUDE.md` |
| **2026-10-13** — every other paragraph-sized table cell (the directory table, the turnstiles, the require order, the rule index, the scripted pages): DELETED as summaries of the file each names | — |
| **2026-12-14** — the require-order table, the index of the numbered rules, rule 3e's slot inventory | `common/CLAUDE.md` (`protocol_stack.ts`) |
| **2026-12-14** — the static surfaces' rules, the scripted-page tables and the refusals | `common/CLAUDE.md` (3cl) |
| **2026-12-14** — the rules `docker-compose.yml` cannot carry as comments | `tests/CLAUDE.md` |
| **2026-12-14** — the rest of *Versioning* (the build number, the release flag, the patch per build of `main`) | `common/CLAUDE.md` (`version.js`) |

## Where things are

The 2026-08-23 reorganisation moved every module out of the package root. Each
directory's `CLAUDE.md` is the documentation of what is in it.

| Directory | What is in it |
|---|---|
| `common/` | Everything more than one family reads: settings, the express app, `crypto.js` (the one place this service signs, verifies, encrypts and decrypts), realms, the registers, `pki.js`, `mode.js`, the error codes, mail, cells, the hosted applications, the static surfaces' `web_*.ts`. `common/CLAUDE.md`. |
| `common/crypto_impl/` | The crypto engines `common/crypto.js` rests on: X.509, keys, JWE, post-quantum, XML Signature, bbs-2023. Copies of the parent project's files until #1280, this service's own since. `common/crypto_impl/CLAUDE.md`. |
| `home/` | The front door, `GET /`, and `/home-api`. `home/CLAUDE.md`. |
| `logout/` | The protocol-independent sign-out at `/logout`, and the one model of a live session. `logout/CLAUDE.md`. |
| `launch/` | `/launch/{app}`, the one identity-provider-initiated sign-in link per application (#426). `launch/CLAUDE.md`. |
| `portal/` | The user portal, a static application over `/account-api`. `portal/CLAUDE.md`. |
| `account-api/` | `/account-api`, the portal's only door. `account-api/CLAUDE.md`. |
| `report/` | The reports application at `/report` and its API at `/report-api` (#956). `report/CLAUDE.md`. |
| `oauth-oidc/` | The authorization server and OpenID provider. `oauth-oidc/CLAUDE.md`. |
| `authn/` | The sign-in service, which **owns the SESSION**, and its static screens over `/authn-api`. `authn/CLAUDE.md`. |
| `saml/` | SAML 2.0 and SAML 1.1, each a separate identity provider. `saml/CLAUDE.md`. |
| `ws-trust/` | WS-Trust 1.0–1.4. `ws-trust/CLAUDE.md`. |
| `ws-federation/` | WS-Federation 1.2's passive requestor profile. `ws-federation/CLAUDE.md`. |
| `pki/` | The certificate authority's PUBLIC surface (CRL, OCSP, chains) and `/crypto/metadata`; no gate. No `CLAUDE.md`: each file's header is its documentation. |
| `federation/` | Bilateral federation relationships, in either direction. `federation/CLAUDE.md`. |
| `oidfed/` | OpenID Federation 1.1. `oidfed/CLAUDE.md`. |
| `kerberos/` | The KDC, the acceptor, SPNEGO, and the eight codec modules (copies of the parent's until #1280). `kerberos/CLAUDE.md`. |
| `ldap/` | The embedded directory, the store for people, groups and applications. `ldap/CLAUDE.md`. |
| `models/` | **The abstract model (#1390), in TypeSpec**, with its decorators and the RFC definitions it records. Compiled by `tests/model_typespec.js`. **The whole directory namespace has switched**, a policy's `FIELDS` and the directory's name lists with it: their `models/directory/*.tsp` is the source and the module reads what the image build generates, so a new attribute goes there. `models/CLAUDE.md`. |
| `cluster/` | Several containers against one postgres store, and the scheduler every periodic job runs on. `cluster/CLAUDE.md`. |
| `persistence/` | The one place this service writes anything down. `persistence/CLAUDE.md`. |
| `scim/` | `/scim/v2`, and the outbound SCIM client. `scim/CLAUDE.md`. |
| `ssf/` | The Shared Signals Framework, CAEP and RISC. `ssf/CLAUDE.md`. |
| `spiffe/` | SPIFFE, a trust domain per realm. `spiffe/CLAUDE.md`. |
| `tls/` | The shared certificate, the client truststore, `GET /tls/sign-in`, and the custom listeners. `tls/CLAUDE.md`. |
| `oid4vc/` | OpenID4VCI, OpenID4VP, DID Core and the wallet sign-in. `oid4vc/CLAUDE.md`. |
| `admin-core/` | What both admin surfaces DO. `admin-core/CLAUDE.md`. |
| `admin-ui/` | The console at `/admin`, a static application over `/admin-api`. `admin-ui/CLAUDE.md`. |
| `mgmt-api/` | `/admin-api`, every console control reachable by a machine. `mgmt-api/CLAUDE.md`. |
| `tests/` | **The only test directory.** `tests/CLAUDE.md`. |
| `xacml/` | XACML 3.0 and ALFA, the embedded PEPs, the PDP. `xacml/CLAUDE.md`. |
| `conditional-access/` | Realm-scoped conditional access over the XACML PDP (#1396). `conditional-access/CLAUDE.md`. |
| `authzen/` | AuthZEN Authorization API 1.0, an adapter over the XACML engine (#563). `authzen/CLAUDE.md`. |
| `gnap/` | GNAP (RFC 9635, RFC 9767). `gnap/CLAUDE.md`. |
| `a2a/` | The A2A Agent Cards of a realm's agents, signed, and their registry (#3721). `a2a/CLAUDE.md`. |
| `attribute-sources/` | Operators' SQL databases a realm reads attributes from. `attribute-sources/CLAUDE.md`. |
| `risk/` | Risk scoring and its datasets; it decides nothing. `risk/CLAUDE.md`. |
| `acme/`, `est/`, `scep/` | Certificate enrollment in three protocols over one core, `common/cert_enrollment.ts` (rule 3ag). Each directory's `CLAUDE.md`. |
| `xacml-pep/` | **Not part of the mock**: the remote XACML PEP container (a Rust binary). `xacml-pep/CLAUDE.md`. |
| `companion/` | **Not part of the service**: a development-only container for the click-through demonstrations. `companion/CLAUDE.md`. |
| `openbao/` | **Not part of the mock**: the secret-store container's files. `openbao/CLAUDE.md`. |
| `icap-clamav/` | **Not part of the service**: a c-icap adapter in front of ClamAV for `common/malware_scan.ts`, off by default. `icap-clamav/CLAUDE.md`. |
| `deploy/aws/`, `deploy/gcp/`, `deploy/azure/`, `deploy/multicloud/` | **Not part of the mock**: Terraform for the cluster on each cloud (only AWS has been applied). Each directory's `CLAUDE.md`. |
| `debugger/` | The embedded identity protocol debugger, on a listener of its own. `debugger/embedded/` is build output, never source. `debugger/CLAUDE.md`. |
| `rust/` | The Rust conversion (#444); `rust/DESIGN.md` is the design. Only the remote PEP runs on it; the Node service runs none of it. |
| `sdk/` | **Not part of the service's tree**: the optional SDKs the image installs into `/opt/sts-sdk` (node-vault, and what `STS_CLOUD_SDKS` names), one pinned npm workspace each and one lockfile (#2141). The `Dockerfile` comment above the install is its documentation. |
| `postgres/` | The database container's files, never this service's. `postgres/CLAUDE.md`. |
| `docs/` | The GitHub Pages site: how to USE this service, one folder per release line (`v1.3.x/` the latest, `v1.2.x/` the 1.2.x LTS line, `v1.1.x/` the 1.1.x line, `v1.0.0/` frozen; the old `v1.2.0/` and `v1.1.0/` addresses redirect). `docs/CLAUDE.md`. |
| `env/` | The appconfig files, each a layer over `defaults.js`. `env/CLAUDE.md`. |
| `types/`, `tsconfig*.json`, `build-typescript.sh` | **The TypeScript conversion (#50)**: `types/` is declarations only. `tsc` checks every `// @ts-check` file and every `.ts` (`tests/typecheck.js`). `build-typescript.sh` runs inside an image build only: it compiles each `x.ts` to `x.js` beside it, bundles each static surface for a browser with esbuild, and with `--strip` removes the sources and every comment from the shipped `.js` (`tests/tools/strip-comments.js`). The decisions are on issue #50. |

At the package root there are exactly two modules: **`server.js`**, the shell
that requires the others and listens, and **`sts_metadata.ts`**, which reads
the router and is therefore required last.

**Read the directory's own `CLAUDE.md` before changing anything in it.** The
reasoning is there, and most of it is the record of something having gone
wrong once. `README.md` is a short landing page and `docs/` the user-facing
documentation; this file and the directory files are the maintainer-facing
half.

## Overview

A mock identity service — and, in `product` mode, a deployable one — that speaks
these protocol families:

- **Kerberos v5**: a KDC on TCP/UDP 88, MS-KKDCP and SPNEGO.
- **WS-Trust** 1.0–1.4.
- **SAML 2.0**: assertions and Web Browser SSO with Single Logout.
- **SAML 1.1**: assertions and the browser profiles.
- **WS-Federation 1.2**: the passive requestor profile.
- **Federation**: either end of a relationship, in five protocols, and its Shared Signals.
- **OpenID Federation 1.1**.
- **OAuth 2.0 / OpenID Connect**: a full authorization server.
- **Device registration**: a register of devices per realm (`docs/v1.2.x/devices.md`).
- **RFC 7521/7523 and RFC 7521/7522**: assertions as client credentials and grants.
- **WebAuthn Level 3, TOTP, recovery codes**, and (off by default) emailed codes and links.
- **OpenID4VCI 1.0, OpenID4VP 1.0**, W3C DID Core, and a wallet sign-in.
- **LDAP v3**: an embedded directory on 389 and LDAPS 636.
- **SCIM 2.0**: provisioning into that directory.
- **TLS / mutual TLS**, and certificate sign-in.
- **Shared Signals** (SSF 1.0, CAEP, RISC): a transmitter and a receiver.
- **A certificate authority**: one Root, an Intermediate per realm, CRLs and OCSP.
- **SPIFFE**: the bundle endpoint, the Workload API and the SPIRE Server API.
- **XACML 3.0** and **GNAP** (RFC 9635).
- **Mail, sending only**.

It exists to exercise *clients*: in development mode it checks no password,
validates no access token and attests no Workload API caller over TCP. The
surfaces below are the exceptions, each argued where it lives.

| Surface | What it requires | Argued in |
|---|---|---|
| `/scim/v2` | a credential in one of RFC 7644's six schemes | `scim/CLAUDE.md` |
| the SPIRE Server API | an X509-SVID over mutual TLS | `spiffe/CLAUDE.md` |
| `/admin` | the console's DPoP-bound `/admin-api` token and a console role | `admin-ui/CLAUDE.md`, `mgmt-api/CLAUDE.md` |
| `/federation/acs/{id}` | a signature from the relationship's certificate; cannot be made permissive | `federation/CLAUDE.md` |
| `/authn/spnego` | a Kerberos ticket verified against a real key | `kerberos/CLAUDE.md` |
| the SPIFFE Broker API | an X509-SVID naming a configured broker | `spiffe/CLAUDE.md` |
| `/xacml/pep/*`, `POST /xacml/pip` | a client certificate holding `REMOTE_PEPS` | `xacml/CLAUDE.md` |
| `GET /xacml`, `POST /xacml/pdp`, `GET /xacml/policies` | a client certificate holding `XACML_USER` | `xacml/CLAUDE.md` |
| `/access/v1/*` | by `authzen.callerAuthentication`, mutual TLS by default: a caller holding `AUTHZEN_PEPS`, scoped to the application it asks about | `authzen/CLAUDE.md` |
| gRPC `envoy.service.auth.v3.Authorization/Check` (off by default) | the same caller as `/access/v1/*`, in the realm its certificate is from | `authzen/CLAUDE.md`, *EXTERNAL AUTHORIZATION* |
| `/account-api` | this realm's DPoP-bound `account:manage` token; the person is always its subject | `account-api/CLAUDE.md` |
| `/report-api` | this realm's `report:use` or `report:admin` token (DPoP-bound from `sts-report`), its subject holding REPORT_USE or REPORT_ADMIN now, and the access-control policy per definition and job (#1030) | `report/CLAUDE.md` |
| `/admin-api` | an access token audienced to it, with the scope the operation needs | `mgmt-api/CLAUDE.md` |
| `/oauth2/introspect` | client authentication | `oauth-oidc/CLAUDE.md` (3ai) |
| `/wsapi/2.0/verify` | when `yubiotp.ykval` is on, a YK-VAL client id and HMAC-SHA1, checked in every mode including development; while it is off the route answers `OPERATION_NOT_ALLOWED` | `common/CLAUDE.md` (`yubiotp.ts`) |
| the debugger listener | a token only console administrators are issued; cannot be turned off | `debugger/CLAUDE.md` |

**The first three are turnstiles, and none of them can be turned off**; what
`global.mode` changes is whether what they ask for is CHECKED (`common/CLAUDE.md`,
`mode.js`). **The Workload API is the opposite case**: its specification says
it MUST NOT authenticate, and what it lacks is attestation (`spiffe/CLAUDE.md`).

Extracted from the [OAuth2/OIDC Debugger](https://idptools.com). **The protocol
suite began as a copy of that project's and is maintained HERE since
2026-10-23 (#430)** — see *Tests* below.

## Running it

```bash
docker build -t iya-sts .
docker run --rm -p 8081:8081 iya-sts           # 8081; STS_PORT overrides
```

**THE SERVICE RUNS FROM AN IMAGE, NOT FROM A CHECKOUT, SINCE 2026-09-16 (#50).**
Part of it is TypeScript, compiled only inside an image build
(`build-typescript.sh`, the `typescript` stage of `Dockerfile`), and rcbj's
rules are that nothing compiled is written to the host and no `.ts` is in the
final image. `node server.js` on a checkout refuses and says why
(`common/compiled_tree.js`, `STS-CORE-0093`). On the host,
`tests/node_modules/.bin/tsc -p tsconfig.json` checks the types and writes
nothing.

**That port is HTTPS** — every appconfig file in `env/` sets `global.https`, and
`STS_HTTPS=false` is the supported way back (`env/CLAUDE.md`). **The selected
file is a layer, not the whole configuration**, over `env/defaults.js` and,
beneath that, each setting's own default in the image — so an older `env/`
mounted over the image's costs a warning, not the start: `common/CLAUDE.md`
argues the six levels, `env/CLAUDE.md` lists the files, and `docs/v1.2.x/configuration.md`'s *Every
setting* lists every setting.

## `docker-compose.yml` carries no comments (2026-10-07)

**rcbj removed all of them: 994 of the file's 1234 lines were comments, and the
file was unreadable.** Keep it that way; only the two SPDX lines stay. A change
that needs explaining goes into the owning directory's file, not a comment.
The rules the file itself cannot carry (`version: '2.4'`, bare versus
`${VAR:-default}` values, a launcher's `COMPOSE_ENV`, the machine-wide names,
the `sts` healthcheck, the build context and the published `image:` default)
are in `tests/CLAUDE.md`, *`docker-compose.yml`: the rules the file cannot
carry* (moved there 2026-12-14).

## Architecture, and the rules that hold it together

`server.js` is a shell: it requires the modules and listens. What each directory
holds is the table above; what each module is for is that directory's
`CLAUDE.md`.

1. **A composition root registers every endpoint, in one order.** Since #50's
   R1 (2026-09-16, the owner's decision on #50) a module converted to
   TypeScript registers NOTHING when it is required: it exports
   `registerRoutes(app)`, and `common/protocol_stack.ts` (class
   `ProtocolStack`) calls each one against the shared app from `app.js`, at
   the point where requiring that module used to register the routes. **The
   modules still written in JavaScript still register when they are
   required** — `krb5_kdc`, `krb5_service` and `spnego` (no longer held
   back for the parent's test image since #1280; `kerberos/CLAUDE.md`),
   `tls/tls_server.js` and `ldap/ldap_server.js` — and
   `protocol_stack.ts` requires them at their old places, so the two kinds
   interleave exactly as they did (`common/CLAUDE.md`, `protocol_stack.ts`).
   `debugger/debugger_server.ts` registers on an express app of its OWN and is
   outside this. So **the route order is the order of the `register()` calls
   and of the JavaScript requires in `protocol_stack.ts`**, and the middleware
   still has to live in `app.js`, because express applies middleware only to
   routes added after it.

   **The consequence for anything that loads a module by itself** — a test, a
   script, another module: requiring a converted route module gets you its
   exports and none of its routes. Call its `registerRoutes(app)`, or require
   `common/protocol_stack` for the whole stack. And "a require from here would
   drag X's routes to the front of the router" is now true only where X is one
   of the JavaScript modules above; for a converted X a require moves no
   route, though it can still close a cycle or run X's load-time effects (slot
   fills, stores) early — see *The require order and the route order*, below.

2. **`vc_configs.ts` and `vc_offers.ts` exist to break require cycles, not to
   group code** (`oid4vc/CLAUDE.md`). A cycle in node does not fail loudly — it
   hands back a half-initialised module whose exports are `undefined`, and the
   symptom arrives later as something that is not a function.

3. **`dpop.js` is a library, not a protocol module.** It registers nothing, so
   its position in the require order does not matter, and it requires only
   `helpers.js` (plus npm leaves) so it cannot join a cycle. Keep it that way.
   Why `presentedAccessToken()` lives there is in `oauth-oidc/CLAUDE.md`.

3e. **The inverted hooks ("slots"), and the test for adding one.** A slot is
   what you reach for when a require would close a cycle or move a route, and
   it costs a reader an indirection every time; each one is justified by a
   specific thing that would otherwise break, and **none is added by
   analogy**. `admin_stats.js`'s and `helpers.js`'s first four
   (`setJwtRecorder`, `setUserObserver`, `setAttributeResolver`,
   `setGroupResolver`, beside `audit.js`'s plain require) are four different
   problems rather than a pattern, argued in `common/CLAUDE.md` 3b–3d-ii. The
   group resolver is the one to check a new proposal against: it was added
   only after showing it failed that test BOTH ways round.

   **THE TEST IS THE RULE; the slots that have passed it are an inventory, and
   each one's argument lives beside the module that offers it.** A new slot is
   validated WHOLE when installed (a filler that installs half of it leaves a
   page able to list and unable to act), and is argued both ways round — the
   require one way closes a cycle, the require the other way moves routes.
   **Since #50's R1 "moves routes" is true only of a require that reaches a
   JavaScript route module** (rule 1); for a converted module the case for a
   slot is a cycle or a load-time effect that would run in the wrong place,
   and it has to be made on those terms.

   **The inventory — which module offers which slot, who fills it, and where
   each is argued — is `common/CLAUDE.md`, *The slots that have passed rule
   3e's test*** (moved there 2026-12-14).

## Trust realms: several logical copies of this service in one process

A **trust realm** has its own configuration, signing key, sessions, tokens,
statistics and audit log, answers on the SAME sockets, and is told apart by a
segment at the front of the path (`/realm/acme/oauth2/token`). **The default
realm has an empty prefix, and a service with no realms defined behaves exactly
as it did.** The design is argued in `common/CLAUDE.md`; six things reach
outside it:

1. **The realm is AMBIENT**, entered by `app.js`'s first middleware, which also
   strips the prefix. **Nothing may be registered above it.** — `common/CLAUDE.md`
2. **A store becomes per realm at its DECLARATION and nowhere else**;
   `tests/realm_isolation.js` is the guard. — `common/CLAUDE.md`
3. **The embedded directory is per realm too**, a tree of its own rooted at the realm's DNS domain (fixed at creation; the default realm's is `global.domain`). — `ldap/CLAUDE.md`, `common/CLAUDE.md`
4. **A realm has administrators of its own, CONFINED to it** (2026-09-14, #32; it
   read *deliberately NOT separated* until then). The console asks the roster of
   the realm a person signed in through; the default realm's is the service
   roster over every realm, and `admin-ui/admin_scope.ts` refuses a realm's own
   everything about the process. — `admin-ui/CLAUDE.md` 8d, `mgmt-api/CLAUDE.md`
5. **A client certificate at the handshake is still shared**, having no path
   and no name inside the protocol to put a realm in — the two TLS listeners
   left this list on 2026-09-16 by being DELETED, and what replaced them is a
   route, so the SESSION goes in the realm of the authority that signed the
   leaf. SPIFFE left it on 2026-09-12 — a realm gets a trust domain and sockets
   of its own, told apart by ADDRESS — and **Kerberos left it on 2026-09-15
   (#33)**: a KDC per realm on the shared port 88, told apart by the Kerberos
   realm NAME in the request, with the two sockets and the development-mode
   trust still the process's. — `tls/CLAUDE.md`, `spiffe/CLAUDE.md`,
   `kerberos/CLAUDE.md`
6. **A realm may be in RFC 9700 mode — or OAuth 2.1 mode, which implies it —
   while the process is not** — the `realmRuntime` marker, which must not grow
   rows by analogy. — `common/CLAUDE.md`, `oauth-oidc/CLAUDE.md`

## This service's own two surfaces are clients of its own authorization server

**Both were OpenID Connect relying parties run by this process** (the portal
since 2026-09-06): seeded confidential clients, a back-channel request to
`/oauth2/token`, a relying-party session dying with the sign-on session it
came from. `common/CLAUDE.md` (`oidc_rp.ts`) still carries that design, the
realm split and the `Location`-header bug, for the embedded debugger, which
is one still.

**`/portal` has been a STATIC application since #568 (2026-10-12)**, on the
console's pattern below: every `/portal/*` path answers one document and
`/portal/portal.js`, which signs in in the browser as the PUBLIC client
`sts-user-portal` (PKCE S256, `resource` the realm's `/account-api`,
`account:manage`), holds a DPoP-bound token in memory, and draws every page
from `/account-api` and sends every form there. rcbj's decisions on #568 —
the console's pattern, reversing #444's D9 for the portal too; `/account-api`;
the pages for nobody drawn the same way; the console-session adoption
dropped. `account-api/CLAUDE.md` and `portal/CLAUDE.md` argue it.

**`/admin` was one too until the cutover of #446 (2026-10-05), and is now a
STATIC application**: every `/admin/*` path answers one document and
`/admin/console.js`, which signs in IN THE BROWSER as the public client
`sts-admin-console` (the code flow with PKCE S256, `resource` the realm's
`/admin-api`), holds a DPoP-bound token in memory only, renews it with the
refresh grant, and draws every page from its `/admin-api` operation and sends
every form there. The console holds no session of its own; its Sign out is
`/logout`. `admin-ui/CLAUDE.md` (`web_runtime.ts`) argues it.

## What an authenticated identity is

**It is `authn/`'s session: an internal, protocol-independent record, and no
protocol's token** (2026-09-14). A subject (`urn:uuid:<entryUUID>`), a list of
authentication events, and a session with a stable `sid` and a rotating cookie
handle. Every artifact this service issues is a PROJECTION of it; every
credential it accepts is EVIDENCE on an event. A protocol module that issues or
accepts anything is bound by it. `authn/CLAUDE.md` argues it; a session needs
a directory entry to be the subject of, so federation's provisioning switches
(`federation/CLAUDE.md`) and SCIM's ids (`scim/CLAUDE.md`) follow from it.

## One front process, and what a socket cannot share

**This service is one node process that owns every listener**, and node runs
all of them on one thread. **`common/request_pool.js` takes work off it**:
`worker_threads` Workers that run the whole protocol stack, started before
the listener binds (`workers.requestCount`, and `workers.surfaceCount` for a
pool that runs only `/admin` and `/portal`), each sharing nothing with the
front but the store; **post-quantum signing and scrypt run natively on libuv's
thread pool** (`common/pq_native.js`). `common/CLAUDE.md` argues both.

**The cross-cutting rule is one sentence: a store is shared by coordination, and
anything that is NOT a row in a store — a socket, a timer, a listener, a
certificate a socket presents — is held by one process and reachable from no
other.** Each such thing needs the argument made again rather than an earlier
mechanism copied: the LDAP connection took a mirror and an instruction on the
response (`ldap/CLAUDE.md`), the TLS listener certificate took a reconcile in
the front process (`tls/CLAUDE.md`), and the client-certificate truststore took
a pin (`tls/CLAUDE.md`). **Dispatch without coordination is refused and the
service does not start**, because it answers WRONGLY rather than slowly.

**No STARTED process exits over an unexpected error (#355)**: a new kind of
process installs `common/fault_boundary.ts`'s handlers once it has started,
and a new express app is covered by the guard already —
`common/CLAUDE.md` (`fault_boundary.ts`).

## Anything periodic is a scheduler job

**rcbj's architectural directive, 2026-09-21: anything that has to be done
periodically in the background is a job on the central scheduler** (#49,
`cluster/scheduler.ts`), which runs each job on exactly one node and hands
it to another node when that one goes. The serving front process leads and
keeps the lease, the claims, the fences and the run rows; since #408 a
cluster job's BODY runs on the node's least-loaded ready request worker,
unless the job names an `onFront` reason (`cluster/CLAUDE.md`, *Where a
cluster run's body runs*). **No new module may start a timer of its own** — no
`setInterval`, no `setTimeout` chain, no sweep armed at require or wire time —
for work that repeats.

**Cache and store clean-up is included**: ejecting expired entries is periodic
work, so it is a job. **Two checks stay where they are, because they are
correctness rather than housekeeping**: the expiry check at the read (an
expired entry is never answered, whenever the sweep last ran) and the size cap
at the insert (a bound cannot wait for a timer).

**A job is one of two kinds, and the owner says which.** A *cluster* job (the
default) runs once, on the leader: a rotation, a CRL, a delivery. A
*per-process* job runs in every process that holds the state it cleans,
because that state is reachable from no other process (*One front process*,
above): an in-memory cache's ejection, a process's own change-log pull. It
takes no claim, and is still registered with, reported by and switched
through the scheduler.

What does NOT count: a per-request timeout, a debounce, a retry delay inside
one operation, and the cluster heartbeat with its lease and origin-claim
renewals, which are what the scheduler's own leadership stands on.

`cluster/CLAUDE.md` (*The scheduler*) has the table of jobs;
`tests/no_periodic_timers.js` holds that nothing else repeats, with the
permanent exceptions and why.

## The require order and the route order

**There are two orders, and until 2026-09-16 they were one.** Rule 1 made the
require order the route order; since #50's R1 they are kept apart, in ONE file,
side by side:

* **The require order** decides the LOAD-TIME effects: which slot is filled
  before whom (rule 3e), which store exists when a seed is written, which
  `require` would close a cycle, and — for the JavaScript modules rule 1 names —
  where their routes land.
* **The route order** is the order of `ProtocolStack.register()` calls (and of
  those JavaScript requires) and decides which handler wins and which
  middleware a route sits behind.

**Both live in `common/protocol_stack.ts`**, which `server.js` loads before
binding sockets and `common/request_worker.ts` loads without binding any — one
copy, so the two processes cannot disagree about which handler wins. Each
converted module is required and then registered on the next line, at the
place its routes always had, so every row of the table holds for both orders; where a
row's argument is "requiring X would drag X's routes", it now applies to the
`register()` call for a converted X and to the require only for a JavaScript
one. A composite registration is still one row (`common/CLAUDE.md`,
`protocol_stack.ts`, lists them).

The table of every row — what is required where, the constraint, and the
file that argues it — is `common/CLAUDE.md`, *The require order, row by row*
(moved there 2026-12-14). The prose here and in every other file cites rules
by number, and the numbering is never renumbered; the index of where each
numbered rule lives is `common/CLAUDE.md`, *Where the numbered rules live*.

---

## Socket owners start their listeners from `listen()`, not at require time

The two Kerberos modules, `ldap/ldap_server.js`, `spiffe/spiffe_server.ts`,
`pki/pki_service.ts` (the plain-HTTP revocation listener) and
`debugger/debugger_server.ts` are the exception to rule 1 in one direction
only: their HTTP views are registered like everything else — at the require
for the three JavaScript modules, by `common/protocol_stack.ts`'s `register()`
for `spiffe_server` and `pki_service` since #50's R1, and on an express app of
its own for the debugger — but **their own listeners are started from
`listen()` in `server.js`**, never from a require or a `registerRoutes()`:
binding a port can fail, and a `require` that throws takes the whole service
down where a route cannot. A failure to bind is RECORDED rather than thrown
and published on the family's own view (`GET /admin/ldap/service`, SPIFFE per
socket) or logged under its error code, because the HTTP view answers 200
either way. **`tls/tls_server.js` was on that list until
2026-09-16**, when its two listeners were deleted; it keeps `listen()` as a
no-op so the call site did not change on the same day (`tls/CLAUDE.md`).

**`persistence/persistence.js` binds nothing and still goes first**: the store
is opened by `persistence.start()` before any listener binds, and **a failure
there is FATAL where the others are recorded** — the only place in this
repository where failing to open something stops the process.
`persistence/CLAUDE.md` argues both halves.

## `frame-ancestors` is the one CSP clause a page may not drop

RFC 9700 section 4.14. `app.js` sets the policy on every response, and a
growing number of routes relax it — the scripted pages below, and others
that widen `img-src`, `style-src`, `frame-src` or `connect-src` — by SETTING
THE WHOLE HEADER, so each of them could lose the framing clause with nothing
failing: the page works, the script runs, and the protection is gone.
**`frame-ancestors` has no fallback from `default-src`**, which is why
`default-src 'none'` alone is not enough and why this needs saying.

Two rules come out of it:

* **A relaxation goes through `app.contentSecurityPolicy(overrides)`**, which re-adds
  `frame-ancestors` and `base-uri` whatever the caller asked for. A caller cannot turn
  them off — that is deliberate, not an oversight in the API.
* **The policy is re-checked when the response is flushed.** Express's own 404 handler
  REPLACES the header with `default-src 'none'`, so every unrouted path was framable
  as far as CSP was concerned; nothing here could have shown it, because the header
  this service set was correct and something else overwrote it. The check is "does it
  still carry the clause", not "is it the value I set", so the relaxations are
  untouched.
* **The same flush makes every page report a violation** (#2164): a policy
  with no `report-uri` on a response that is a page gains `report-uri` and
  `report-to` naming `/web/csp-report` in the request's realm, with
  `Reporting-Endpoints`. A door adds nothing; `common/CLAUDE.md`, *CSP
  violation reports*.
* **The same flush narrows a response that is not a page** (2026-11-10, Qualys
  QID 150207): JSON, XML other than SVG, and plain text still holding the base
  policy get it without `style-src` and `img-src`. A route's own policy is
  left alone. The other headers the scan asked for are in
  `docs/v1.2.x/oauth-security.md`, *The other response headers*.

**THE ONE PAGE THAT MAY BE FRAMED IS THE OP IFRAME (#121, 2026-09-23)**, and
it narrows the clause rather than dropping it: `app.framedContentSecurityPolicy()`
— a second, named door, so `contentSecurityPolicy()` keeps its rule — sets
`frame-ancestors` to the origins of the realm's registered redirect URIs, and
to `'none'` when there are none or when anything given is not an http(s)
origin. `*` is unreachable through it. OpenID Connect Session Management
cannot work otherwise, since the iframe exists to be framed by a relying
party; it is off by default (`oauth2.sessionManagement`). `oauth-oidc/CLAUDE.md`
argues it.

**Do not replace Express's 404 body.** `Cannot GET /path` is how
`tests/protocol/sts_metadata.js` tells an unrouted path from an endpoint legitimately answering
404. Fixing the header was the whole fix; a prettier 404 would break that test
silently.


## Pages with a script: the static surfaces, and one named script each

`app.js` sets `script-src 'none'` for the whole service, and the reason is in its
own comment: it is what makes the family of reflected-content problems moot rather
than merely unlikely. Two kinds of page carry a script, and each takes the SAME
shape of exception — never `'unsafe-inline'`, the policy set ONLY through
`app.contentSecurityPolicy()`.

**EACH SCRIPT IS NAMED BY ITS HASH AND THE RESPONSE'S NONCE, NEVER BY `'self'`
(ASVS 5.0.0 3.4.3, #2402, 2026-12-01).** Every `<script>` tag carries
`integrity="sha384-…"` of the exact bytes its route serves and a nonce fresh
per response, and the policy's `script-src` is that nonce and those hashes
(`common/script_integrity.ts`, whose header argues why the nonce and not
`'self'` is the fallback, and why no `'strict-dynamic'`). **The policy is built
from what the code DREW, never read off the page**: a tag is drawn through a
`ScriptSet` (`ScriptIntegrity.scripts()`), whose `sources()` is the
directive, and a shell is matched to its set by the exact document it drew.
These pages carry a caller's values (a RelayState, a `state`, a `wctx`), and
a policy parsed from the output would let one escaping slip authorise
injected markup that carries a nonce or a hash of its own.
**A new script owes its registration**: the route that serves it calls
`ScriptIntegrity.register(path, loader)` with the bytes it sends, or its tag
carries a nonce only and `STS-CORE-0185` is logged. A script a runtime inserts
itself takes the shell's nonce (`web_runtime.ts`, `web_authn.ts`).

**THE ONE NAMED EXCEPTION IS THE OP IFRAME (#1297, rcbj's decision,
2026-11-04)**: its script is INLINE, admitted by `script-src 'sha256-…'` of
its exact text instead of `'self'`, through `app.framedContentSecurityPolicy()`
(which passes only `'self'` and hash sources in `script-src`, never
`'unsafe-inline'`). The OpenID conformance suite posts its single
`postMessage` 500 ms after its own iframe loads, and a page plus a second
request for the script lost that race; a hash admits only that one text,
narrower than `'self'`. No other page may carry an inline script, and "the same
as the OP iframe" is not an argument — `oauth-oidc/CLAUDE.md` 3ax.

**The static surfaces' own rules** — script required, one static runtime per
surface, one shell writer, the browser translates, a specification's endpoint
never converted — **the table of every scripted page, the server-drawn pages
with one named script, and the refusals are in `common/CLAUDE.md` 3cl**,
*The scripted pages, page by page*. A new scripted server-drawn page needs
its argument made from scratch there; a new static surface follows 3cl's
recipe and needs none.

---

## Adding an endpoint costs one entry in `sts_metadata.ts`

`GET /admin/sts-metadata` reads the endpoint list **from the running Express router**, so
it cannot go stale — but it reports two kinds of drift and this repository's own
`tests/protocol/sts_metadata.js` fails on both: a route registered and undescribed, and a
description whose path is not registered (what a rename produces). See
`docs/v1.2.x/endpoints.md`.

It is a **console page** since 2026-08-24 (it was `/sts-metadata`), so it is
behind the console gate and is drawn by `admin.js`'s `page()`: this module
builds the body and `admin.respond()` supplies the shell. Adding a PROTOCOL
family costs a card in that file's `PROTOCOLS` as well as the entry above —
the page reports an endpoint group no card claims, so leaving it out fails the
same test rather than going quietly.

**A new route module written in TypeScript also owes a `register()` line in
`common/protocol_stack.ts`**, after its require, at the place its routes
belong (rule 1): requiring it registers nothing, so without that line its
routes do not exist, and the drift check below reports every description of
them as a path that is not registered.

**A new operation on `/admin-api`, `/account-api`, `/authn-api` or `/report-api`
also owes its entry in `models/api/*.tsp`, and a new member of an answer owes a
line there in the same commit** (#1353, #1390): every answer is validated against
that model, always, and one that does not match is a 500 (`common/CLAUDE.md` 3dc;
`tests/openapi_response_models.js`). **Either one also owes
`tests/tools/regenerate-openapi-pages.sh`** (`docs/v1.2.x/openapi/`, the public
reference); `tests/openapi_pages.js` fails otherwise.

**So adding a protocol family costs four things**: an entry in `ENDPOINTS`, a
card in `sts_metadata.ts`'s `PROTOCOLS`, a row in
`admin-ui/crypto_metadata.ts`'s `FAMILIES` — the second metadata page,
`/admin/crypto-metadata`, checks its family list against `PROTOCOLS` in both
directions — and the card's name in the `cards` of a row of
`common/realms.js`'s `realmSupport()`, which is what `/admin/realms` draws as
*What is separated, and what is shared*. `tests/protocol/sts_metadata.js`
fails on the first two, `tests/protocol/admin_api.js` on the third and
`tests/realm_support.js` on the fourth. What nothing checks, and what a
settings group also owes, is a row in `admin-ui/admin.ts`'s `SETTING_HOMES`;
`admin-ui/CLAUDE.md` carries that and the second page's argument. **A new
page under Protocols also owes a row in `admin-core/protocol_endpoints.ts`**
(the endpoints of its realm, drawn on the page) or an exemption with its
reason; `tests/protocol_endpoints.js` fails otherwise.

**AND A CARD IS NOT ALWAYS A PROTOCOL, WHICH IS WHY THE COUNT IN THE OVERVIEW
AND THE COUNT ON THAT PAGE ARE DIFFERENT NUMBERS.** Three cards carry
`notAProtocol` — the User portal and Reporting (#956), which are
applications, and **Email codes and
links (#64), a credential mechanism that a guideline says is not an
authenticator at all** (it names NIST SP 800-63B-4 and RFC 8176 anyway).
**Recovery codes carried it until #283 (2026-10-07)** on the claim that nobody
wrote a specification for a recovery code; NIST SP 800-63B-4 section 3.1.2's
*look-up secrets* are one, and the card now names it.
`tests/protocol/sts_metadata.js` asserts that every card without the marker
names a specification — so the marker is what keeps that rule strict for
everything it was written for. A card still costs all three things above whether or not it is
a protocol, because the rule the page enforces is *no endpoint group without a
card*, and paying it here is cheaper than making the rule conditional.

**Those drift checks are enforcement rather than documentation**: `sts_metadata.ts`
is this repository's own job and a route registered and undescribed fails the
suite here.

Reading the router has one blind spot: **a protocol that registers no route is
invisible to it**, which is exactly what the KDC's raw TCP/UDP 88 listeners are — and
the directory's two, plain 389 and LDAPS 636. Those
have to be described by hand or they go unlisted with nothing failing.

Coverage notes in that file **must start `full`, `partial` or `minimal`** and say what is
missing. A list of fifty specifications that did not mention that in
development mode this service checks no passwords and validates no access
tokens would be the most misleading thing in the repository.

## Every failure has an error code, and no client ever sees one

Every way this service can fail or refuse has a code `STS-<SUBSYSTEM>-<NNNN>` in
the ONE table in `common/error_codes.js`; `docs/v1.2.x/error-codes.md` is generated from
it. **The code is an operator's name and is RECORDED, NEVER SENT** — it goes on
the audit row and at the front of a log line, never in a response, and it
changes no specification's error.

**The one exception is rcbj's decision of 2026-11-06 (#1355): a code may be shown
on an administrator's console page that draws it for someone diagnosing a recorded
failure — the audit log, and the rows `tests/openapi_response_models.js`'s
`DRAWN_CODE_OPERATIONS` and `DRAWN_PLAIN_CODES` name, each with its page — and
nowhere else**: not `/account-api`, `/authn-api` or `/report-api`, not an act's
answer, and not an `/admin-api` member no page draws.

**The second is rcbj's decision of 2026-11-06 (#1357): fixed help text in a
successful `/admin-api` answer may name a code**, because a sentence telling an
administrator which code to look for ("refused under hard-fail (STS-PKI-0188)")
carries no failure and is the same whatever was asked. A setting's description
and a mode requirement are the usual cases. `tests/schemathesis/code_members.py`
lists the members by route, and a code in any other member of an answer is a
fuzz finding.

**A new failure is not finished until it has a code**, and that is enforced:
a row in the table, a `mark()` / `errorCode:` / `tag()` where the failure is
detected, and `node common/error_codes.js --docs`. `tests/error_codes.js` fails
otherwise. A code is never renumbered or reused. `common/CLAUDE.md` argues the
design.

## Code style

**THESE ARE THE PARENT PROJECT'S RULES SINCE 2026-09-12** — its root
`CLAUDE.md`'s *Style Notes* — adopted here and swept across the tree that day.
They bind every `.js` file except the `node-ldapjs` submodule, which may not
be edited here, and the non-`local` jobs in `tests/protocol/`, which began as
the parent's copies and keep the parent's style (they are edited here since
2026-10-23; see *Tests*).
`common/crypto_impl/` and the eight Kerberos codec modules were on that list
as the parent's copies until #1280, and are bound like the rest since.

* **Every named function is entered and left out loud.** Its first statement
  is `log.debug("Entering NAME().")` and every exit goes through
  `log.debug("Leaving NAME().")`, where `NAME` is its own name — declarations,
  `const f = function () {…}`, object and class methods. Several `Leaving`
  lines in one body is correct: one before each `return`, and one before a
  trailing `throw`. Anonymous inline callbacks are left alone. **The standing
  exception is a hot path, and it must say so** in a comment above the function
  naming it — a comment such as "no Entering/Leaving pair … would drown the
  log" is what the sweep honoured, and an exception without one is
  indistinguishable from an oversight. Code that runs in a browser or in a
  `node -e` child is exempt, and `common/config_file.js` (no logger exists yet)
  says why in its header; `mgmt-api/admin_api_explorer.js` carries a
  console-backed `log` of bunyan's shape instead, the parent's arrangement for
  files that cannot reach bunyan. A line below the level costs one comparison
  (#627), but its argument is still built, so on a hot path a debug line whose
  message is computed is guarded with `if (log.debug())` — `common/CLAUDE.md`,
  *Disabled debug lines*.
* **oxlint finds nothing** (#2744, 2026-12-14): `tests/lint.js` fails `npm test`
  on any diagnostic under `.oxlintrc.json`. Fix a finding by hand, never with
  `--fix`. An unused parameter is renamed `_name`, never removed, because arity
  can matter. A require of this service's own module that a `.js` file no longer
  uses stays as a bare `require()`, for its load-time effect. A deliberate
  finding takes one `oxlint-disable-next-line` with its reason. `tests/CLAUDE.md`
  (`lint.js`) argues the rest.
* **No swallowed exception.** Every `catch` does something with what it caught:
  `log.debug("Caught in NAME(): " + ((e && e.message) || e))` at the least, and
  a promise `.catch()` or `.then(ok, fail)` handler the same. A catch that runs
  before the module's logger exists records the error in a variable
  (`logLevelProblem`, `appconfigProblem`) and the line after the logger is made
  reports it; code in a `node -e` child carries it on the result it returns.
  The comment saying WHY it is handled that way is still required as well.
* **No single-line `try`/`catch`**, and no one-line block a log line has to go
  into — `if (x) { return y; }`, `case X: return y;` and a callback's
  `{ return x; }` open out. JavaScript inside a string (a script served to a
  browser, a child process's program) is data and stays as written.
* **80 columns.** Break at a comma, after a binary operator (it stays on the
  first line), after `?` and `:`, before each `.method()` of a long chain, and
  after `=` as a last resort; a long string becomes a concatenation. A
  continuation keeps the column the construct already uses. What stays long:
  a `require()` string, a regex literal, a URL, a template literal, a test
  vector that cannot be cut into fitting pieces, a comment holding a table or an
  aligned layout, and an `error-code: none —` exemption (it must stay within two
  lines of the line it exempts). About 560 lines are over for those reasons.
  **A source-inspection test must read a statement rather than a line** —
  `tests/error_codes.js` and `tests/return_address_provenance.js` both broke on
  this sweep and were fixed that way.
* **One blank line between one function and the next.**
* **Every source file this repository owns starts with its two SPDX lines**
  (2026-09-27) — the copyright text naming Iya CyberSecurity Solutions, LLC
  and the licence identifier BUSL-1.1 (the Business Source License 1.1 since
  2026-09-30; MIT until then), in the form `LICENSE.md` shows, after a `#!`
  line or `// @ts-check`, in the file's own comment syntax. A file that cannot carry a
  comment, a job that began as a copy of the parent's (the non-`local` jobs
  in `tests/protocol/`) and third-party material are declared in
  `REUSE.toml` instead, and never given a header — the parent's copies stay
  MIT there, edited here or not. `tests/copyright_notices.js` fails on a missing
  one; `LICENSE.md` says what is not under the BSL, and `reuse lint` is the
  whole-repository check.
* **The log level is `info` in every appconfig file in `env/`** (2026-09-12),
  because every function now logs its entry and exit at `debug`.
  `STS_LOG_LEVEL=debug` is the run that asks for the whole record.
* **Never read a setting as `Number(config.value(key) || n)` where `0` is a legal
  value.** `0 || n` is `n`, so the setting silently cannot be set to the one
  value its own description often calls out — `totp.window`'s "a perfectly
  synchronised clock" and `backupCodes.groupSize`'s "unbroken" were both
  unreachable until 2026-09-12, and two readers of `pki.crlLifetimeMinutes`
  floored a `min: 1` row at sixty. Let the row's `min`/`max` bound it and read the
  value directly.
* **A fixed source constant lives on its subsystem's properties class.**
  Each directory that has one owns a leaf `properties.ts` or `properties.js`
  of static fields, requiring nothing. It is not a setting
  (`common/config.js`) and not an error code (`common/error_codes.js`).
  `0`, `1`, `-1`, a numeric radix, and a literal a source scan requires in
  a particular file stay at the use. `admin-core/CLAUDE.md` argues that
  directory's class.
* **A behaviour that differs between development and product is a `common/mode.js`
  predicate at the call site, never a literal and never `mode.isProduct()`.** An
  audit on 2026-09-12 found roughly thirty development behaviours written as
  literals with no mode check at all — fixture passwords, a persona surname in
  every ID Token, an ungated trust-anchor endpoint, a return address taken from
  the request — so product mode had shipped every one. The predicates are named
  for the QUESTION (`seedsDemoData()`, `inventsClaimValues()`,
  `acceptsUnregisteredAddresses()`, `opensTestControls()`,
  `sendsWeakerThanAsked()` beside the older four), and `mode.js`'s
  `REQUIREMENTS` is where each is described to `/admin/mode` and the API. A new
  tunable is a `config.js` row whose default is the old literal, read where it
  is used.
* **A file in a type-checked directory starts with `// @ts-check`** (after a
  `#!` line, if it has one), and `npm test` fails on a type error in it
  (`tests/typecheck.js`). Every service directory is one (#50). A type
  the JavaScript cannot state goes in `types/` as a declaration, or in JSDoc
  beside the code; a cast (`/** @type {any} */ (x)`) is for a library whose
  declared types are wrong, and says so in a comment. **Checking may not
  change behaviour** — an edit made for the checker is the same program.
* **A module converted to TypeScript (#50) is a CLASS whose dependencies arrive
  through its constructor**, requires with `import x = require('...')` (the
  same `require` once compiled, so the require order is untouched) and exports
  with `export =`. **A converted route module registers nothing at load**: it
  exports `registerRoutes(app)` and `common/protocol_stack.ts` calls it (rule
  1, #50's R1). A small helper is a STATIC method of a utility class
  (`common/html.ts`'s `Html.esc()`), never a free function. Until the
  composition root also CONSTRUCTS the modules (#50's R2), a converted module
  also exports the names its unconverted callers require, and its
  `registerRoutes`, from an instance it builds — marked TRANSITIONAL. `common/realm_chooser.ts` is the pattern.
* **A refusal or a failure carries an error code** — see *Every failure has an
  error code* above. `errorCodes.mark(res, 'STS-…')` on the line before the
  call that sends an HTTP refusal, `errorCode: 'STS-…'` on an audit row, and
  `errorCodes.tag('STS-…')` at the front of a `log.error` that has neither.
* Comments carry the *reasoning*, especially where something went wrong once. The
  density in this codebase is deliberate; match it rather than trimming it.


## node-ldapjs is a SUBMODULE, it is nested, and it is changed only in the fork

**A change to ldapjs goes in the fork, `rcbj/node-ldapjs`**, never as a patch
from this repository, with the pin bumped here in the change that uses it. **The
submodule is NESTED** (this repository is the parent's submodule), so the
parent needs `git submodule update --init --recursive`; without it the failure
is `Cannot find module 'ldapjs'` at runtime. `ldap/CLAUDE.md` has the rest.

## Signing keys, and any document that publishes one

**In development mode — the default — the signing keys are regenerated on every
start; in product mode they are generated once and kept in the persistence store,
sealed under a key-encryption key this service never generates.** A service that
cannot read its own signing key does not start. `common/CLAUDE.md` argues both
(`keystore.js`, `secrets.js`).

**The cross-cutting rule: every document that carries or describes a key is
served `Cache-Control: no-store`.** If you add one, it needs that header too —
`tests/protocol/sts_metadata_anonymous.js` asks it of every metadata document
and fails until the row is there.

## Versioning: M.N.O.<build>, fixed when an artifact is BUILT

**`VERSION` holds the release `M.N.O`, `package.json` the same string, and
every surface reports `M.N.O.<build>` from one source, `common/version.js`.**
A release that needs an upgrade script is never a patch release; a version may
never be the thing that stops this service starting. The build number, the
release flag, the patch-per-build of `main` and how to bump a release are in
`common/CLAUDE.md`, *`version.js`* (the rest of this section moved there 2026-12-14).

## A release note is a file of its own (#2218, 2026-11-25)

**A change's release note is one new file,
`docs/_release_notes/v1.3.0/<issue>-<slug>.md` (front matter `title`,
`kind`, `issue`), and nobody edits `docs/release-notes/v1.3.0.md` for
1.3.0**: the page gathers the files when the site is built. (It was
`v1.2.0/` and `v1.2.0.md` until 1.2.0 shipped and develop moved on to
1.3.0; a fix also owed to 1.2.x is ported as `docs/v1.2.x/branching.md`
says.) **Every
release has a page of its own there**, `docs/release-notes/vM.N.O.md`,
for every line (rcbj, 2026-12-18). `docs/CLAUDE.md`, *Release notes*,
has the format and the fold at release.

## Maintenance branches: `M.N.x` (rcbj, 2026-12-16)

**A released line that still gets patches has a branch, `1.1.x`, cut from its
tag**, tested by its own copy of `tests.yml`. A security fix is decided for
every such branch when it is written: its release note's `backport` names the
branches, and each one gets its own pull request, one commit, with its entry
in that branch's release notes. `docs/v1.2.x/branching.md` is the process.

## A security finding is handled in private (rcbj, 2026-12-28)

**Every security finding goes first into a DRAFT GitHub security advisory on
this repository**, before any ticket, branch or commit. A draft is seen only by
the owner and the collaborators it names, and it is the one place the detail
lives: the fault, how it was shown, the lines and versions it affects, its
severity, the plan, every review and every decision, added as dated
paragraphs. **This repository is public, and GitHub keeps every edit of an
issue, a pull request body and a commit**, so text written once in public
cannot be taken back.

* **Nothing public describes it.** A commit message, a pull request, a ticket
  and a release note say what the service now does, never what it used to
  allow, and never name the advisory. A public ticket, where one is needed for
  a branch or a release note, is opened only when the pull requests go up.
* **It is fixed locally, on every line it affects**, in a worktree per line,
  and nothing is pushed until an independent review has passed on every one.
  Then every line is pushed together, one commit each, and merged as close
  together as the queue allows.
* **The advisory is published after the releases that carry the fix**, by
  the owner. Anything that leaked before then is recorded on the advisory, so
  the owner can ask GitHub to purge it.
* **An outside reporter** follows `SECURITY.md`.

## Who merges, and how agents share this repository (2026-11-23)

**One session is THE MERGER, and only it merges into `develop`** (rcbj,
2026-11-23; the role used to be called the integrator). Every other agent —
Claude, Grok, Copilot — works on its own branch in its own worktree, pushes,
opens a pull request into `develop`, and stops; it never runs `gh pr merge`
and never pushes `develop`. On 2026-11-23 two agents merged at once: two pull
requests landed before their reviews were acted on, and every develop push
run was cancelled by the next merge.

* **`develop` has a merge queue** (the `develop: merge queue` ruleset). A
  merge goes through it, one at a time, and waits for `mirror`,
  `dependency-windows` and `rust`; `.github/workflows/tests.yml` runs those
  on `merge_group` and skips `build` there. Nothing pushes to `develop`
  directly. **So the queue gates nothing else**: `build`, `unit` (which
  needs `build`) and `openapi-breaking` run only on the pull request, and a
  pull request is enqueued, or given auto-merge, only once they have
  passed on its head. #2426 reached `develop` on 2026-12-01 eighteen
  minutes before its own `build` finished, and its `unit` job failed after
  it had landed.
* **Claim a ticket before starting on it**: a `claimed:claude`,
  `claimed:grok` or `claimed:copilot` label, and a comment naming the branch.
  A ticket claimed by another agent is not yours; ask rcbj.
* **A worktree carries an `.owner` file** at its top (agent, branch, date),
  excluded through `.git/info/exclude`. A worktree whose `.owner` names
  another agent is not touched, and nor is one a process is working in.

## Tests

**The protocol suite is maintained HERE.** Some of its jobs began as copies of
the parent project's and keep that project's MIT licence; since 2026-10-23
(#430) nothing syncs them, and every job is edited here.

```bash
./docker-npm-test.sh                    # the in-process half, in the tests image (#50)
./run-tests.sh                          # EVERY job, every mode, in containers; what CI runs
./run-tests.sh --target=aws:testidp     # the protocol half against an AWS environment
./run-tests.sh --target=aws-ephemeral   # apply `ci`, run the suite against it from here, destroy it
./run-coverage.sh                       # coverage, collected by a run of its own
./run-jsdoc.sh                          # the API reference (TypeDoc) into ./apidocs
```

**`./run-tests.sh` is the one launcher, wherever the service is**; a bare
local run is six modes — `memory`, `single-node`, `mariadb`, `cluster`,
`cells`, `fuzz` (2026-11-14) — and an AWS target runs the protocol half only.
**`npm test` refuses on a checkout since #50**, which is why
`./docker-npm-test.sh` exists. `tests/CLAUDE.md` argues all of it.

Where a new test goes, asked in this order:

1. **Is it about this service's own `/admin` or `/admin-api`?** Then `tests/protocol/`, `local: true` — an ownership argument, not a capability one.
2. **Can it be asserted over HTTP against a running service?** Then **`tests/protocol/`, `local: true` — written HERE since 2026-09-21** (rcbj's decision; it was `../id-proto-debugger/tests/`). A protocol job is the only kind an AWS target and the `product` mode can run, so a feature covered only in process is uncovered there.
3. **Otherwise here**: it chooses how the process starts, needs a second container on the service's network, or needs a socket no stack publishes.

**The protocol jobs are maintained HERE, every one of them, since 2026-10-23
(#430).** The non-`local` jobs began as MIT copies of the parent project's
and keep that licence and the parent's style, but there is no longer a sync:
`tests/tools/vendor-check.js` is gone, nothing overwrites them, and a fix to
one is made here like any other change. Port a change back to the parent only
when a parent test or wire compatibility calls for it.
`tests/protocol/MANIFEST.js`'s header is the authority, and its `local: true`
marks the jobs written here from the start.

`tests/CLAUDE.md` carries the job table, the launchers, the modes, the image
mirror, the coverage run and the rules that are not optional there. **What
each surface still has NO test for is recorded in that surface's own file.**

## Things this service deliberately does not do

Worth knowing before "fixing" one of them. **This is an INDEX** — each row names
the thing in one line and points at the file that argues it. A row that grows a
paragraph here is the drift this file exists to prevent; the paragraph goes in
the file the row names.

| It does not | Where the argument is |
|---|---|
| Enforce anything by default, **in development mode** — product mode implies RFC 9700 mode | `oauth-oidc/CLAUDE.md`, `common/mode.js` |
| Federate with anybody it was not CONFIGURED to federate with — the one refusal by default | `federation/CLAUDE.md` |
| Poll a partner about a person while the session lasts; ~~consume a federated sign-out~~ reversed 2026-09-23 (#167); ~~decrypt a partner's encrypted assertion~~ reversed 2026-09-23 (#168) | `federation/CLAUDE.md` |
| ~~Keep a partner's refresh token, register itself at a partner, find one by WebFinger or send it request objects~~ — reversed 2026-11-03 (#930) behind `fedRefreshTokens`, `fedRegister`, `fedWebFinger` and `fedRequestObject`, each off by default | `federation/CLAUDE.md`, *THE OPENID CONNECT RELYING PARTY PLANS* |
| Act as a CIBA client (#931); ~~authenticate to a partner with a client certificate~~ — reversed 2026-11-13 (#931, rcbj's decision) for FAPI 1.0 Advanced (`fedFapi` 1-advanced) only: mutual TLS, `tls_client_auth` and certificate-bound tokens | `federation/CLAUDE.md`, *THIS SERVICE AS A FAPI CLIENT* |
| Dial a URL a CALLER supplied to fetch something FROM (`wreqptr`) — thirty-five argued exceptions | `federation/CLAUDE.md`, *The URLs this service dials that a caller's kind of URL could name* |
| ~~Ask anybody's permission before it issues something~~ — reversed 2026-09-01 (`/oauth2/consent`) | `common/CLAUDE.md`, `oauth-oidc/CLAUDE.md` |
| Let a page on another origin read an answer, unless it is this service's own or listed in `appCorsOrigin` | `common/CLAUDE.md` (`cors.js`) |
| Check an end user's password, **in development mode** | `authn/CLAUDE.md`, `kerberos/CLAUDE.md`, `common/CLAUDE.md` |
| Verify a client's credential, **in development mode outside RFC 9700, OAuth 2.1 and FAPI mode** | `oauth-oidc/CLAUDE.md` |
| Refuse an LDAP bind, **in development mode**, except the password `invalid` and a disabled account | `ldap/CLAUDE.md` |
| Authorize an LDAP write or read, **in development mode** — except a change to a protected field of an existing entry (a membership, a name), which needs Admin Write in every mode (#2971) | `ldap/CLAUDE.md`, `common/protected_fields.ts` |
| Check a Kerberos password, **in development mode** — though it cannot not check the KEY | `kerberos/CLAUDE.md` |
| Verify an access token at the OpenID4VCI endpoints or in RFC 8693 token exchange, **in development mode** | `oauth-oidc/CLAUDE.md`, `oid4vc/CLAUDE.md` |
| Refuse a credential configuration the access token does not authorize, **in development mode** (#2583) | `oid4vc/CLAUDE.md` |
| Accept an RFC 7523 assertion from an issuer nobody DECLARED | `oauth-oidc/CLAUDE.md`, `common/CLAUDE.md` |
| Accept an RFC 7522 assertion from an `<Issuer>` nobody DECLARED, or on a certificate that merely chains to the realm's CA | `oauth-oidc/CLAUDE.md`, `common/CLAUDE.md` |
| ~~Revoke a certificate it issued~~ — reversed 2026-09-11 | `common/CLAUDE.md`, `admin-ui/CLAUDE.md`, `docs/v1.2.x/pki.md` |
| Keep a certificate authority across a restart, **in development mode** | `common/CLAUDE.md` |
| Enforce `value`/`values` in an OIDC Core 5.5 claims request, or treat `essential` as an instruction | `oauth-oidc/CLAUDE.md` |
| ~~Require DPoP~~ — reversed 2026-09-15 (#34), five settings off by default (rule 3ao) | `oauth-oidc/CLAUDE.md` |
| ~~Turn a verified client certificate into a login~~ — reversed 2026-09-05 | `tls/CLAUDE.md` |
| Verify anything in an issued credential's values, which are invented | `oid4vc/CLAUDE.md` |
| ~~Turn a verified presentation into a sign-on~~ — reversed 2026-09-17 (#38) | `oid4vc/CLAUDE.md`, `authn/CLAUDE.md` |
| ~~Publish a status for a credential it issued~~ — reversed 2026-09-17 | `oid4vc/CLAUDE.md` |
| ~~Deactivate anybody on SCIM `active: false`~~ — reversed 2026-09-17 | `scim/CLAUDE.md`, `common/CLAUDE.md` (3at), `authn/CLAUDE.md` |
| ~~Attest a workload or a node~~ — reversed 2026-09-21 (#40); a TCP caller still is not (#166) | `spiffe/CLAUDE.md` |
| Revoke a SPIFFE credential — the directory records who may still be ISSUED one | `spiffe/CLAUDE.md`, `ldap/CLAUDE.md` |
| Match a client certificate from an outside CA by its common name or subject, or create an entry for one — it is the one entry storing it in `userCertificate` (#1061), or, for an outside PIV or CAC card from a configured `piv.externalIssuers` CA, the one person whose `stsPivCardUuid` holds its FIPS 201 card UUID (#1955 D8, rcbj 2026-11-20; off by default), or the one account a realm's certificate sign-in profile binds it to (#2012) — by a NAME (UPN, address, subject) only under a profile an administrator opted in to with `lowAffinity` (rcbj, 2026-11-23) | `common/CLAUDE.md` (3ag, 3dh), `tls/CLAUDE.md`, `ldap/CLAUDE.md` |
| Read a client certificate out of a header — except RFC 9440's, from a TLS-terminating proxy named by both its certificate and its address (#2012, rcbj 2026-11-23; off by default) | `common/CLAUDE.md` (3dh), `oauth-oidc/oauth2_bcp.js` (`no-certificate-header`) |
| Issue a PIV slot certificate as hardware-bound without a verified YubiKey PIV attestation, or let a `piv-card-auth` (9e) certificate sign in by default (#1955 P2) | `common/CLAUDE.md` (`piv_attestation.ts`) |
| Let a group grant anything BY BEING A GROUP | `admin-ui/CLAUDE.md`, `common/CLAUDE.md` |
| Let an authenticator app be a FIRST factor | `common/CLAUDE.md` |
| ~~Issue a set of recovery codes on request~~ — reversed 2026-09-11 | `common/CLAUDE.md`, `portal/CLAUDE.md` |
| Offer a self-service reset of a second factor | `admin-ui/CLAUDE.md` |
| Run paranoid PKI mode in development, by default: `pki.paranoid=auto` is on in product and off there (#1360) | `common/CLAUDE.md` (3dd) |
| Require a compliant registered device, **by default in either mode** (#164) | `xacml/CLAUDE.md`, `common/CLAUDE.md` |
| ~~Decide who may delegate to whom IN THE ACT~~ — reversed 2026-09-23 (#108), in policy since #186 | `common/CLAUDE.md` (3az), `kerberos/CLAUDE.md`, `oauth-oidc/CLAUDE.md`, `ws-trust/CLAUDE.md` |
| ~~Give every trust realm a certificate authority of its own~~ — reversed 2026-09-11 | `common/CLAUDE.md`, `docs/v1.2.x/pki.md` |
| ~~Give a trust realm its own Kerberos KDC~~ — reversed 2026-09-15 (#33) | `kerberos/CLAUDE.md`, `common/CLAUDE.md` |
| ~~Give a trust realm its own administrator~~ — reversed 2026-09-14 (#32) | `admin-ui/CLAUDE.md`, `mgmt-api/CLAUDE.md`, `ldap/CLAUDE.md` |
| ~~Persist anything it MINTS~~ — reversed 2026-09-06, in product mode on postgres only | `persistence/CLAUDE.md`, `admin-ui/CLAUDE.md` |
| Deliver a response to an address nobody registered, **in product mode** | `common/applications.js`, `saml/CLAUDE.md`, `common/oidc_rp.ts` |
| Start with demonstration data, invent a claim value, or open a test control to anybody, **in product mode** | `common/mode.js`, `common/CLAUDE.md` |
| Ship a demonstration endpoint at all, **in any mode** (#591) | `companion/CLAUDE.md`, `tests/peer/`, `tests/demo_endpoints.js` (the guard) |
| Dial its database in the clear (#273); ~~or authenticate that server by default~~ — reversed 2026-10-12 | `persistence/CLAUDE.md` |
| Send mail to an address a request supplies, through a relay a caller names, or in the clear (#63) | `common/CLAUDE.md` (`mail.ts`) |
| ~~Coordinate several processes through that store~~ — reversed 2026-09-06 | `persistence/CLAUDE.md`, `common/CLAUDE.md` |
| Recall anything it has already ISSUED — it DISOWNS them, except that in product a sign-out revokes the session's access tokens (#1449) | `logout/CLAUDE.md`, `common/CLAUDE.md` |
| ~~Perform back-channel logout~~ — reversed 2026-09-17 (#36) | `oauth-oidc/CLAUDE.md` (3aq), `logout/CLAUDE.md`, `authn/CLAUDE.md`, `federation/CLAUDE.md` |
| ~~Fake WS-Federation's `wauth`~~ — reversed 2026-09-17 (#36), as a step-up | `ws-federation/CLAUDE.md`, `authn/CLAUDE.md` |
| Dereference WS-Federation's `wreqptr` | `ws-federation/CLAUDE.md` |
| Post an unsolicited ID Token to an OpenID Connect client's `redirect_uri` — its identity-provider-initiated sign-in is Core section 4 (#426) | `launch/CLAUDE.md`, `oauth-oidc/CLAUDE.md` |
| Start a sign-in at this identity provider for an application that did not opt in — off by default in every protocol (#426) | `launch/CLAUDE.md` |
| ~~Verify a SAML AuthnRequest's signature, or consume SP metadata~~ — reversed 2026-09-17 (#37) | `saml/CLAUDE.md`, `saml/request_signature.ts`, `saml/sp_metadata.ts` |
| Encrypt an assertion it holds no certificate for — **product refuses**, development sends it in CLEAR | `saml/CLAUDE.md` |
| Dial a service provider's metadata URL WHILE ISSUING | `saml/CLAUDE.md` |
| Release a person's DID unless they proved it (or had this realm publish it, #1291), preferred it and consented to it themselves — to a pairwise or ephemeral client only by its opt-in, and never in a SAML assertion (#693) | `oauth-oidc/CLAUDE.md` (*The `did` claim*) |
| Record an OpenPGP key as hardware-bound without a device's verified attestation of it (#3148), offer a sign-in with OpenPGP, or send `Access-Control-Allow-Origin: *` from the Web Key Directory (#1955 P6) | `common/CLAUDE.md` (`openpgp_keys.ts`, `openpgp_attestation.ts`) |
| Let an administrator create or change a did:web it publishes for a person, or bind a credential to a did:web it does not host (#1291) | `oid4vc/CLAUDE.md` (*A PERSON'S PUBLISHED did:web*) |

## The parent project's paths into this repository

**Nothing in this repository is vendored to or from the parent project since
#1280 (2026-11-02)**, the Kerberos test-image COPY closure included. The
parent's `tests/Dockerfile` may still copy `krb5_kdc.js`, `krb5_service.js`,
`spnego.js` and what they require, but what it copies is the parent's
business: a require added here owes it no COPY line, and those three may be
converted to TypeScript like any other module. `kerberos/CLAUDE.md` says what
that ended; `docs/v1.2.x/parent-project-migration.md` is the history.
