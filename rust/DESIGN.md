# The Rust runtime — design (#444)

**Status: re-planned 2026-12-22 (section 11), against `develop` after 1.2.0.
On `develop`, only the remote PEP runs on Rust. `feature/444` holds phases 1 to
6 in part and phase 7's SAML libraries, and nothing it serves is in production.**
This is the design [#444](https://github.com/rcbj/iya-sts/issues/444) is held
to. Every later phase updates this file in the same commit that changes the
decision it records.

## 1. What is being converted, and what is not

| Part | Today | After |
|---|---|---|
| Protocol handlers — every family in the root `CLAUDE.md` table, every raw socket (KDC 88, LDAP 389/636, SPIFFE gRPC, the cell channel, the revocation listener) | Node, one process plus `worker_threads` | **Rust**, `sts-runtime` |
| `/admin-api` and its OpenAPI document | Node (`mgmt-api/`) | **Rust**, same contract |
| The scheduler, every scheduled job, every cache, the store, the cluster | Node | **Rust**, in the runtime process |
| Remote XACML PEP (`xacml-pep/`) | Node container | **Rust**, `xacml-pep` binary, same container contract |
| The APIs behind the static surfaces: `/admin-api`, `/account-api`, `/report-api`, `/authn-api`, `/home-api`, `/gnap-api` | Node | **Rust**, same contract (section 5). This includes the server code that still sits in `admin-ui/` and `portal/`, because it is API logic and not UI |
| Static surfaces: the console, portal and reports applications, the sign-in screens, the front door, sign-out, consent, the GNAP, federation and description pages | **Already static** (#446, #568, #569, #956): `web_*.ts`, built by `build-typescript.sh`, 67,753 code lines | **Stay TypeScript, not converted.** The build stays Node and only its output is in the runtime's image. The runtime serves the shells, bundles and `/web` files |
| Embedded debugger (`debugger/`) | Node | **Out of scope of #444 (owner, 2026-11-05).** This plan neither converts it nor sizes it |
| Every test suite (`tests/`, `tests/protocol/`) | JavaScript | **Stays JavaScript; none is converted to Rust (owner, 2026-11-05, D6).** The protocol suite is the oracle for equivalent behaviour |

### The requirements this design must meet (from #444)

1. **Every cryptographic option available today is available after the conversion** (section 6).
2. **The same security model and the same authentication on every protocol surface**, in both `development` and `product` mode. That includes the turnstiles table in the root `CLAUDE.md` and every predicate in `common/mode.js`.
3. **The scheduler and every cache live in the runtime process.**
4. **Well-organized, object-oriented code that people can read and change later**, in the spirit of #50: a family is a type, its dependencies arrive through its constructor, and one composition root builds everything.
5. **Well-known libraries wherever one exists** (section 7). Where none does, the reason is written down next to the code.

### Size

Measured 2026-12-22 by three read-only surveys of `develop` (8728ffb82) against
the commit the port last followed (b16ab1b65, 2026-11-15), in code lines: no
comments, no blanks, Entering/Leaving lines INCLUDED, so these are not
comparable with the 2026-11-05 figures, which left those out.

| Area | Now | Ported and current | Ported, Node changed since | Left |
|---|---|---|---|---|
| Foundations (phases 2, 3) | 161,000 | 11,800 | 98,900 | 50,000 |
| Directory, sign-in, OAuth, PKI (4 to 6) | 254,200 | 3,300 | 54,500 | about 143,000 |
| Protocol families and APIs (7 to 9) | 335,900 | about 6,100 | about 5,900 | about 324,000 |

* **The whole server went from 642,600 to 813,700 code lines in 37 days**, about
  32,000 net a week. The freeze D13 assumed did not hold.
* **Operations are the honest measure of the APIs**: 1,037 now (849 then), and
  Rust routes about 160, some in part. Of the 826 in the management and Console
  documents it routes 109; `not_yet_ported.rs` names the other 717.
* "Left" for 4 to 6 is 85,000 lines nobody has started or that are new, and a
  judgement of 58,000 inside files ported in part. All API lines are counted as
  left in the last row, which overstates it by what the routed operations do.
* `feature/444` is about 320,000 raw lines of hand-written Rust, tests and
  comments included.

The conversion is a sequence of phases, each of which leaves a tree that passes
its tests (section 10).

## 2. The end state

```
              :8081 HTTPS (and realm listeners, 88, 389/636, gRPC, 8082, 8446)
                                        │
         ┌──────────────────────────────▼──────────────────────────────┐
         │                     sts-runtime (Rust)                       │
         │  listeners · TLS · realm layer · CSP · every protocol family │
         │  /admin-api /account-api /report-api /authn-api · scheduler  │
         │  caches · store · the static surfaces' files (/admin/*,      │
         │  /portal/*, /report/*, /authn/*, /, /web/*, …)               │
         └──────────────────────────────▲──────────────────────────────┘
                                        │ same origin; both SPAs hold a
                                        │ DPoP-bound token (#446, #568)
                     ┌──────────────────┴──────────────────┐
                     │  browser: console SPA · portal SPA   │
                     │  (TypeScript, built at image build)  │
                     └──────────────────────────────────────┘
```

* **One process.** The console and portal are TypeScript single-page
  applications, compiled when the image is built into static files the
  runtime serves at `/admin/` and `/portal/` (owner, 2026-10-05). There is no
  Node process at runtime. The paths, the origin and the cookies stay as they
  are today, so the OIDC redirect URIs and the suite's URLs do not move.
  **The console is converted on the Node service first (#446)**, which
  serves the same static files on the same paths — **done on
  `feature/446` (2026-10-05)**: `/admin` and `/admin/*` answer one document
  and `/admin/console.js`, and every page and form goes through
  `/admin-api`. Its source and its build
  stay Node.js / TypeScript for good; only its output is in the runtime's
  image. The build tool is esbuild, as a bundler, with no front-end
  framework (owner, 2026-10-05): the console's existing renderers are kept.
* **The SPAs talk to the runtime only through the management API**
  (`/admin-api`, `/account-api`, section 5). Everything they show comes from
  an API response, and everything they change goes through an API call.
* **The console is a public client, and its tokens are bound to a key the
  browser cannot export (decision D9, REVERSED for the console by the owner
  the day it was made, #446).** The console runs the authorization code
  flow with PKCE and no client credential, holds its access and refresh
  tokens in memory only, and proves possession of a DPoP key (RFC 9449) on
  every call. The key is a WebCrypto key generated as non-extractable, so a
  script injected into the page can use a token while the page is open and
  cannot take one away. Refresh tokens rotate and are bound to the same
  key. `/admin-api`'s gate is unchanged — it already verifies `cnf.jkt` —
  and the roles it enforces are the person's. No cookie carries authority
  on `/admin-api`, so the console has no CSRF token. Three things follow,
  each the owner's decision:
  * In a realm with a FAPI profile on, the seeded console client is the one
    public client `fapi.js` allows, and the console is documented as not
    conforming there.
  * `adminApi.authRequired=false` is honoured in development mode only,
    because the API's gate is now the console's only gate.
  * The console's static files are public, so nothing secret is built into
    them.
* **The portal's tokens are in the browser too (decision D9, REVERSED FOR
  THE PORTAL on #568, 2026-10-12).** As first made, D9 kept the portal a
  backend-for-frontend: a confidential client whose tokens the runtime held
  behind a session cookie. rcbj's decision on #568 is the console's pattern
  instead: `sts-user-portal` is a public client, the authorization code flow
  with PKCE, every token DPoP-bound to a key the browser cannot export, held
  in memory and dying with the sign-on session it was issued on, and exempt
  from FAPI's confidential-client rule as the console is. The portal and the
  console share that client half (`common/web_spa_client.ts`).
* **The SPAs run script, and nothing else here does (decision D10).** Every
  page of this service works without JavaScript today (`script-src 'none'`,
  thirteen argued exceptions). [Since this was written the console (#446),
  the portal (#568) and the public pages (#570–#584) have become static
  surfaces under `script-src 'self'` in the Node service; `script-src 'none'`
  remains the default and the protocol documents' policy.] A single-page
  application cannot, so `/admin/`
  and `/portal/` get `script-src 'self'` — the SPA's own bundled files, never
  `'unsafe-inline'` and never another origin — and `frame-ancestors` and
  `base-uri` stay as everywhere. This is a deliberate REVERSAL of the
  works-without-script rule for those two surfaces, written down in the root
  `CLAUDE.md` when the SPAs land. **#569 extends it to every human-facing
  page** (rcbj, 2026-10-12): each public surface becomes a static
  application with a bundle of its own over `common/web_*.ts` (#570), script
  required, the browser translating from catalogs served as static JSON
  under `/web`, while a specification's endpoint — the auto-POST documents,
  the OP iframe — keeps its server-drawn answer. So the runtime serves a
  family of static surfaces, not two SPAs: each one's shell, bundle and
  `/web` files, the policy through the one CSP builder.
* **The runtime re-checks `frame-ancestors` on every response**, as `app.js`
  does today when a response is flushed.
* **The server-drawn pictures** (delegation map, federation diagram,
  geography map) are drawn by the SPA from API data AND served by the API
  as SVG (#1768: every `svg` member stays). The runtime carries a server
  copy of the drawing code. That copy runs after the answer is translated,
  so the document is the console's picture in the caller's language; with
  no `Accept-Language` it is the English the model laid out. The keys
  (`mapKey`) stay server-drawn. The PEP picture has no server copy.

## 3. Getting there: a replacement that upgrades a running install

**The owner's decision, 2026-11-14 (D11, reversed): the Rust runtime is an
UPGRADE of a running 1.x installation, not a fresh start.** Until then this
section read "no installation survives" (2026-10-05, reconfirmed 2026-11-05).
On 2026-11-11, after 1.0.0 was published and certified, the owner made
backwards compatibility a requirement from 1.0.0 on, and on 2026-11-14 applied
it to the cutover. That puts back the constraint the earlier plan was shaped
by the absence of:

* **Still no coexistence.** The Rust runtime does not join a Node cluster, and
  Node does not dispatch to it. The two are separate images. The Node service
  stays on `develop`, working, until the cutover, and is then deleted. An
  operator upgrades by stopping the Node containers and starting the Rust
  image on the same store, exactly as for any other release.
* **Data compatibility (D2, live again).** Everything a 1.x installation has
  written must be read by Rust as it stands: the PostgreSQL and MariaDB
  schema at the version the last Node release left it (32 today, with
  `postgres/upgrade-*.sql` and `mariadb/upgrade-*.sql` for each step), the
  minted-state and change rows, the LDAP entry encoding, the sealed-value
  envelopes (#391), the key sets, the settings overrides. Rust may move a
  store forward with an upgrade step of the same kind Node uses, never by
  asking the operator to start again. **The schema is the abstract model's**
  (`models/persistence/*.tsp`, #1390), so both implementations read one
  source rather than two copies.
* **One copy of the tables (D4, live again, and largely solved by #1390).**
  The settings and error-code tables are exported for Rust from the Node
  tables until the cutover (`tests/tools/export-rust-tables.js`), and
  everything the abstract model now holds is read from `models/generated/`
  by both (D15).
* **What was always a contract still is**: everything a client, an operator
  or the console sees — every URL, port, protocol message, setting key and
  alias, environment variable, error code, compose variable, image name and
  API operation and member. That is what the protocol suite tests, and it is
  why the suite stays the oracle.
* **The cutover is a major release** (`common/version.js`'s rules: a release
  that needs an upgrade step is never a patch), and phase 10 proves it with an
  upgrade test: a store written by the last Node release, with every family's
  state in it, is opened by the Rust image and the suite passes against it.

### 3.1 How progress is measured

The protocol suite (`tests/protocol/`) drives a service over HTTP, raw TCP and
gRPC at a URL. **Each phase runs the suite against the Rust image**, and a
phase is done when the jobs for the families it moved pass there. The jobs not
yet ported fail against the Rust image, and the number passing is the progress
report. The Node image keeps passing every job on `develop` until the cutover.

About 175 of the suite's files set up their realms, users and settings through
`/admin-api` before they test anything. So the management API's realm, user,
application and settings operations come early (phase 4), with the directory and
the registers they write to, before the families whose jobs depend on them can
pass.

**What can run against Rust as it stands** (a heuristic scan of each file's
requires, 2026-11-05):

| Suite | Files | Shape | Against Rust |
|---|---|---|---|
| `tests/protocol/` | 334 (2026-11-14) | 304 only talk to the service; 30 spawn a tool, read a file or require a module of this repository | All but five as written (triage below) |
| `tests/*.js` (in-process) | 813 (393k lines) | 520 require service modules; 191 fork or spawn; 13 read source; 89 other | Almost none. They guard the Node service until the cutover (D12) |

**The triage of `tests/protocol/` (phase 2b, 2026-11-14).** A scan for
requires of this repository's modules, child processes and source reads finds 30
files. **25 run against Rust as written**: 22 drive a real external client or
tool against the service over the wire (Heimdal, Samba, MIT Kerberos, certmonger,
OpenSSL, tlsfuzzer, schemathesis, the DID and VC suites, the SCIM and UMA
drivers, the remote PEP), and `sts_cells_console.js` and `sts_pki_workbench.js`
read `admin-ui/console.bundle.js`, which stays TypeScript. **Five read Node itself
and change before phase 10**, each where its family's phase starts:

| Job | What it takes from Node | What it does instead |
|---|---|---|
| `sts_metadata_anonymous.js` | `sts_metadata.ts`'s `PROTOCOLS` table and the pool cookie's name from `common/request_pool.js` | Read both from the running service (`/admin-api`'s metadata operation) or from the model |
| `sts_attribute_sources.js`, `sts_persistence_postgres.js` | `persistence/knex_store.js` as the door to the database | A test-side Knex client. Their store assertions are D2's check that Rust writes what Node did, so they are worth more after D11, not less |
| `sts_wstrust_signed_requests.js` | `common/crypto_impl/xmldsig.js`, to sign the requests it sends | A test-side signer: the library copied under `tests/`, or a Rust-signed request checked against Node's vectors |
| `sts_webauthn_attestation.js` | `common/crypto_impl/key_material`, to make authenticator keys | Node's own `crypto` in the job |
| `sts_spiffe_grpc.js` | `spiffe/workload_agent`, as a gRPC client | A test-side client over the vendored protos |

### 3.2 The cutover

Phase 10 switches `Dockerfile`, the compose files and CI to the Rust runtime with
the static surfaces built into it and deletes the Node runtime. From then on the
protocol suite, still JavaScript, runs against Rust in every mode. Before that
switch, the upgrade test of section 3 runs: a store the last Node release wrote,
opened by Rust. What happens to the in-process tests is D12.

## 4. The organisation of the code

### 4.1 One Cargo workspace, a crate per responsibility

```
rust/
  Cargo.toml                     workspace; versions pinned once in [workspace.dependencies]
  crates/
    sts-core/                    settings table and its five layers, Mode predicates,
                                 error codes, the realm context, version, logging
    sts-crypto/                  every algorithm (section 6) behind traits; no I/O
    sts-pki/                     CA hierarchy, X.509, CRL, OCSP, CMS, PKCS#10/#12
    sts-store/                   Store trait: memory, ldif, postgres, mariadb behind
                                 one Dialect; tables and columns from the model;
                                 RealmMap<T>; the change log and origin claim;
                                 minted state and its side tables; sealing with DEKs
    sts-cluster/                 membership, leases, fencing, claims, barrier, Scheduler
    sts-cache/                   CacheRegistry and the bounded caches it describes
    sts-http/                    the HTTP application: realm layer, CSP, CORS, bodies,
                                 call log, validation guard, error-code marking;
                                 the static surfaces' host (shells, the bundles
                                 read from the TypeScript build's tree at
                                 STS_WEB_ROOT, /web), held to Node by
                                 tests/tools/http-differential.js
    sts-directory/               the embedded directory's model and operations
                                 (phase 4): per-realm trees, the generated
                                 schema and name lists, add/modify/delete/
                                 modify DN/compare/search with Node's
                                 refusals, entryUUID and the subject, an entry
                                 as its domain concept; the wire is sts-ldap,
                                 the store sts-store's StoredEntry and driver.
                                 Held to Node by tests/tools/directory-vectors.js
    sts-policy/                  the named policies (rule 3cx) and the seven kinds on
                                 Directory > Policies, over ports to the directory and
                                 the registers (phase 4, held to 321 Node cases)
    sts-pdp/                     the service's own policy decisions (phase 4): the
                                 built-in policies, the policy store and its revision,
                                 the enforcement points for issuance, delegation, access,
                                 reactions and dynamic roles, and conditional access,
                                 over sts-xacml and ports. Its README.md is the survey.
                                 Held to Node by tests/tools/pdp-vectors.js
    sts-registers/               the registers over the directory: roles, the console
                                 roster, role and application permissions, ownership,
                                 the groups claim, account state, the user and group acts,
                                 and the application register (applications.js, 3g) over
                                 sts-directory, held to Node by applications-vectors.js
    sts-authn/                   the session, sign-in, second factors, WebAuthn;
                                 phase 5's session core first: the record,
                                 the cookie, the clocks, the merge and the
                                 doors, held to Node by
                                 tests/tools/session-vectors.js and over a
                                 real store by tests/tools/session-interop.js;
                                 then browsers' account sets (#561): the
                                 sts_accounts cookie, the tickets, the
                                 picker's data, by account-set-vectors.js
    sts-credentials/             the credentials a sign-in step checks (phase 5):
                                 passwords, app passwords, TOTP, recovery codes,
                                 emailed codes, WebAuthn ceremonies, the eight
                                 attestation formats and their trust (FIDO MDS3,
                                 the path, revocation, Google's Android list),
                                 passkey enrolment and the signature counter,
                                 the rate limit, and what each earns;
                                 sts-authn's CredentialChecks. Held to Node by
                                 tests/tools/credentials-vectors.js, both ways
    sts-authn-api/               /authn-api (phase 5): the 46 operations held to
                                 the model, the binding of an act, the pending
                                 sign-ins and steps, the screen, the password,
                                 the second-factor steps, the forced password
                                 change, the shells; wired into the runtime.
                                 Held to Node by authn-api-vectors.js, and over
                                 the wire by rust-signin-e2e.sh (the unchanged
                                 bundle in Chrome on a store Node wrote)
    sts-logout/                  the protocol-independent sign-out (phase 5,
                                 logout/logout.ts): the one model of what is
                                 live per identity, read from every family's
                                 owner through a port each, ended in ending
                                 order; /logout, /logout/signed-out and the
                                 page's operations behind /authn-api/logout.
                                 Held to Node by tests/tools/logout-vectors.js
    sts-oauth/                   authorization server and OpenID provider
                                 (phase 5): the resource-server checks, DPoP,
                                 client authentication, /oauth2/authorize with
                                 the hand-off to sign-in, the code, refresh and
                                 client credentials grants, refresh families,
                                 RFC 8414 discovery, the JWKS, the core ID Token;
                                 OpenID discovery, named authorization servers
                                 and the issuer-with-path forms, the shared
                                 error page and RFC 9700's interstitial, JARM;
                                 RP-Initiated Logout (/oauth2/logout), the
                                 password grant, the failed-client-secret limit
                                 in the shared rate windows, the shared
                                 used-assertion history, RFC 9470 step-up at the
                                 authorization endpoint; OIDC Core 5.5's claims
                                 request with Identity Assurance's
                                 verified_claims at the ID Token and UserInfo,
                                 RFC 7662 introspection with RFC 9701's JWT
                                 answer, RFC 7009 revocation; the password
                                 grant recording through the identity funnel
                                 (sts-directory's funnel, the runtime's
                                 identity_funnel: autoCreateUser()).
                                 Held to Node by tests/tools/oauth-vectors.js,
                                 used-assertions-vectors.js and
                                 oauth7-vectors.js
                                 both ways (the code flow: 78 requests alike)
                                 and over the wire by rust-console-e2e.sh (the
                                 unchanged console and portal bundles)
    sts-saml/                    SAML 2.0 as an identity provider (phase 7,
                                 saml/saml2_sso.ts and its libraries): the
                                 model (saml.json), the assertion, Response,
                                 ArtifactResponse, LogoutRequest/Response,
                                 the bindings and the POST page, the
                                 AuthnRequest, a service provider's signature
                                 (request_signature.ts), the artifact and its
                                 row, the IdP metadata, SAML 1.1's assertion.
                                 Held to Node by tests/tools/saml-vectors.js
                                 both ways. In the runtime: the stores under
                                 Node's handles, /saml2/autopost.js and the
                                 unscoped /saml2/metadata; SSO, SLO, the ARS
                                 and the rest are not routes yet
    sts-wstrust/  sts-wsfed/  sts-federation/  sts-oidfed/
    sts-kerberos/  sts-scim/  sts-ssf/  sts-spiffe/  sts-oid4vc/  sts-gnap/
    sts-xacml/                   the engine: no I/O; shared by the runtime and the PEP
    sts-enroll/                  ACME, EST, SCEP over one CertEnrollment core
                                 (phase 6, common/cert_enrollment.ts, acme/,
                                 est/, scep/): issued through sts-pki's
                                 issue_enrolled, wired into the runtime; no
                                 challenge dials out (Node has none). Held to
                                 Node by tests/tools/enroll-vectors.js, and
                                 over the wire by rust-enroll-e2e.sh (certbot,
                                 sscep, curl on a directory Node wrote)
    sts-audit/                   the audit log, GET /admin-api/audit, the audit export (#641)
    sts-risk/  sts-attribute-sources/  sts-mail/  sts-cells/
    sts-authzen/  sts-uma/
    sts-report/                  /report-api: its sources, query, jobs and formats
    sts-mgmt-api/                /admin-api and /account-api, and their OpenAPI document
  bins/
    sts-runtime/                 main(): the composition root, listen(), shutdown
    xacml-pep/                   the remote PEP container
```

**The crates follow the dependency direction, and Cargo enforces it.** A
cycle between crates does not compile. The require-order cycles node
tolerated (rules 2, 3 and 3e of the root `CLAUDE.md`), which handed back a
half-initialised module with `undefined` exports, become compile errors here.

### 4.2 Object-oriented design, as Rust does it

The #50 conversion's rules carry over in their Rust form:

| #50 (TypeScript) | Rust |
|---|---|
| A module is a CLASS whose dependencies arrive through its constructor | A family is a `struct` built by `new(deps: FamilyDeps) -> Self`; its dependencies are `Arc<dyn Trait>` fields, never globals |
| `registerRoutes(app)`, called by `ProtocolStack` | The `ProtocolFamily` trait, implemented by every family and called by the composition root (below) |
| A small helper is a static method of a utility class | An associated function on a type, or a free function in a private module of the crate that owns it. Never a crate called `utils` |
| An inverted hook slot (`setDirectoryReader()`, …) filled by another module | **A trait object passed to the constructor.** The cycles that made a slot necessary do not exist when the composition root builds in dependency order. The few genuine late bindings that remain are a `OnceLock<Arc<dyn Trait>>`, each with a comment saying why |
| `export =` of an instance | No module-level instances. `static` holds only constants and the registries in section 4.4 |

```rust
/// What every protocol family is to the composition root.
pub trait ProtocolFamily: Send + Sync {
    /// The card name in sts_metadata's PROTOCOLS.
    fn name(&self) -> &'static str;
    /// Its HTTP routes. Merged by the root, which fails startup on a conflict.
    fn routes(&self) -> Router<AppState> { Router::new() }
    /// Its scheduled jobs: registered with the one Scheduler, never a timer of its own.
    fn jobs(&self) -> Vec<JobSpec> { Vec::new() }
    /// Its caches: each one described to the one CacheRegistry.
    fn caches(&self) -> Vec<CacheDescriptor> { Vec::new() }
    /// Its raw sockets: bound from listen(), and a failure is recorded, not fatal.
    fn listeners(&self) -> Vec<Box<dyn Listener>> { Vec::new() }
    /// Its /admin-api operations, declared beside the family (rule 7).
    fn operations(&self) -> Vec<Operation> { Vec::new() }
}
```

**The composition root is `bins/sts-runtime/src/stack.rs`**, the Rust
`ProtocolStack`. It builds the shared services (settings, store, crypto, PKI,
cluster, scheduler, cache registry, directory, sessions) in dependency order,
then the families in the order of the root `CLAUDE.md` table. It merges routes,
jobs, caches, listeners and operations, and refuses to start on a route
conflict, a duplicate job id, an unbounded cache or an operation without an
operation id.

**Route order.** Express runs handlers in registration order and a handler may
call `next()`. Axum matches by path specificity and panics on a conflict. So
**overlapping registrations become explicit**: where Express relied on order
(for example `krb5_home`'s `POST /KdcProxy` relaying and otherwise calling
`next()` to the KDC), the Rust route is ONE handler that asks the relay first
and then the KDC, in code a reader can see. The root `CLAUDE.md` order table
remains the order the composition root builds and wires families in, for its
load-time effects.

### 4.3 The ambient realm

Today the realm is ambient through `AsyncLocalStorage`, entered by the first
middleware. In Rust it is **a `tokio::task_local!` entered by the first layer
in `sts-http`**, with the same rule: nothing is routed above it. Code that
needs the realm takes it from `Realm::current()`.

Because the type system can be asked to check what a reader otherwise has to
remember, a per-realm store is **`RealmMap<K, V>`**: it is declared once,
partitioned by the ambient realm, and its `persist`, `retain` and `expiresAt`
options keep the meanings `common/realms.js` gives them. The guard
`tests/realm_isolation.js` becomes a Rust test that every `RealmMap` was
declared through the one constructor.

### 4.4 The three registries, and what is not a registry

* **Settings** (`sts-core::Settings`). The ~1,100 rows of `common/config.js`
  are the ONE table, and it moves into the runtime (`sts-core/settings/`, a
  data file per settings group, compiled in). The console reads each row's
  description, type and bounds through `/admin-api`, so there is still one
  copy. The five-level resolution is unchanged: realm override, runtime
  override, environment, appconfig file, defaults.
* **Error codes** (`sts-core::ErrorCode`). The same move for the 4,101 rows of
  `common/error_codes.js`, into a data file in `sts-core` from which `build.rs`
  generates a Rust `const` per code (so a code that is not in the table does
  not compile) and `docs/v1.2.x/error-codes.md` is generated.
  The rule is unchanged: a code is recorded, never sent.
* **Mode** (`sts-core::Mode`). The ~80 predicates of `common/mode.js`, each a
  method named for its QUESTION, and the `REQUIREMENTS` table that describes
  them to `/admin/mode`. A behaviour that differs between modes is a predicate
  at the call site, never `mode.is_product()`. That is the existing style rule,
  and a Clippy lint (`disallowed_methods`) enforces it here.

The scheduler (`sts-cluster::Scheduler`) and the cache registry
(`sts-cache::CacheRegistry`) are services built by the root and passed to the
families. They are not global. `tests/no_periodic_timers.js`'s rule becomes a
Clippy `disallowed_methods` entry on `tokio::time::interval` and on spawning a
sleep loop outside `sts-cluster`.

### 4.4a A protocol family in the runtime is one file (2026-12-22)

`bins/sts-runtime/src/family_<name>.rs` implements its crate's ports and the
trait `Family`. **Adding one is that file, a line in `family::declare()`, a
`mod` in `main.rs` and its crate in `Cargo.toml`.** A handler does its work in
`Shared::waiting()`, which carries the request's unit, realm and audit row. A
write to the directory is ONE `Door::act()`: the closure looks (a name, a
federated subject, what a caller compared), refuses, and only then writes; it
runs again where another door wrote. Writes that stand or fall together are
one `unit::savepoint_blocking()`. A delete or a rename (`Directory::perform()`)
is made in `Registers::act()`, inside the `Door::act()`. A port nothing
implements refuses. Its console operations move to `Handler::Family`, and its
sentences are exported from Node (`tests/tools/export-scim-surface.js`).

### 4.4b Certificate trust, and the one way out

Certificate trust is a service of the same kind, not a family. `sts-trust` is
the library (truststores, purposes, revocation of foreign certificates, the
door every certificate is judged at), and `sts-runtime/src/trust.rs` fills its
ports with the runtime's directory, stores, audit log and authority.

**There is ONE outbound door**, `sts-runtime/src/outbound/`, and a protocol
family opens no socket of its own to a server somebody configured. Node's rules
were hooks on a process-wide TLS module; here they are what a connection cannot
be made without. Two dialers are older: `sts-core::secrets`, which reads the
secret store before anything is built and stays, and
`sts-audit::export::transport`, which no part of the runtime uses yet and which
is to take this door when the export is wired. The rules are `sts-trust::outbound` and dial nothing:

| Module | What it decides |
|---|---|
| `metadata`, `hosts` | whether a host may be dialled, and at which address. The address judged is the address dialled |
| `policy` | a family's settings: whether it sends, over `http`, unverified, and against which anchors |
| `profiles` | the TLS profile of the target |
| `identity` | whether a certificate names the host asked for |

The dialler does the rest: a place among the sockets, the deadline, the
handshake, the server's certificate path at the trust door, one HTTP/1.1
exchange with a bounded answer. **It follows no redirect.** A family takes it at
one of three heights: `send()` for a request, `connect()` for a protocol of its
own over a socket (LDAP, SMTP, syslog), and `secure()` for STARTTLS on one it
has.
`send_trusting_only()` is `send()` where Node's `ca` option takes the place of
every other anchor: a Kubernetes API server is verified by its cluster's CA and
by no other.

**A port nothing fills yet refuses.** Trust in a SPIFFE domain with no bundle,
an exception for this service's own key where no key is known, and a chain to
an authority that is not made yet all answer no.

**Who a TLS client certificate is** is answered once, in
`sts-runtime/src/trust/clients.rs` (`Trust::client_of()`), from what the
listener read off the connection, and OAuth's endpoints are handed the answer.
Presented, verified and an identity are three questions. A certificate this
service issued is an identity only where a realm's own TLS client or enrollment
authority signed it, for clientAuth, naming one person or application of the
realm asked in, and it authenticates that holder alone. What a client
REGISTERED (a subject, a self-signed certificate) is put to the trust door
through `CertificateDoor`, once the registration is known.

**Two of its stores are outside every unit of work**: the count of refusals,
since the request a refusal is counted in is the one undone, and
`tls.presentedChains`, since what a handshake presented is a fact. A row of the
second completes the chain of a resumed session or lowers it to unverified; it
never verifies one.

**What a listener verifies a client with** is what the `tls-client` use case was
assigned, or else the client truststore, this service's Root and every realm's
Intermediate and client Issuing CAs, so that a client holding only its leaf
verifies. The certificate authority says when one of its rows is written
(`Trust::authorities_changed()`), and the listeners are given a new context when
what they would name has changed.

### 4.5 Code style in Rust

* **The parent project's logging rule.** Every named function is entered and
  left out loud. In Rust this is `#[tracing::instrument(level = "debug")]` on
  the function, which logs entry and exit, rather than hand-written lines.
  Hot paths say so in a comment and leave the attribute off, as today. Logs
  are written by `tracing-bunyan-formatter`, so they keep the bunyan shape the
  operators and the suite read.
* **No swallowed error.** No `let _ =` on a `Result`, no `.ok()` that discards
  an error without a log line, no `unwrap()` outside tests (Clippy:
  `unwrap_used`, `let_underscore_must_use`).
* **A refusal carries an error code.** `Refusal::new(ErrorCode::STS_OAUTH_0123,
  spec_error)` is the only way a handler refuses, and the code goes to the
  audit row and the log, never into the response.
* **80 columns, `rustfmt` with `max_width = 80`.** SPDX headers on every file,
  as `tests/copyright_notices.js` requires.
* Comments carry the reasoning, at this repository's density.

### 4.6 The concurrency model: what replaces the worker pool (phase 3, the cluster slice)

**Node** runs one front process that owns every listener and two pools of
`worker_threads` Workers (`common/request_pool.js`), each Worker holding its
OWN COPY of the store's state, kept current from the change log. Everything
the pool has besides dispatch exists because of those copies: the tickets (a
write answered by a worker), a generation per worker, the read barrier that
holds a reader until its worker has applied every write answered before it,
`readYourWrite` narrowing that to the reader's session, and
`NEVER_DISPATCHED`, the pages that must be answered where the sockets are.

**Rust runs one process on one multi-threaded tokio runtime, with one copy
of the state shared by every task.** That replaces the pool:

| Node | Rust |
|---|---|
| N Workers, each a copy of the state | tokio's worker threads over one shared copy; CPU-heavy work on `spawn_blocking` |
| Tickets, generations, the per-worker read barrier, `readYourWrite` | **Nothing**: a handler's write is in the one copy before its response is sent, so the next request of the same session reads it on any task. Read-your-write inside a process holds by construction (`sts-cluster/tests/coordination.rs`) |
| `NEVER_DISPATCHED` | Nothing to except: every request runs where the sockets are |
| A cluster run's body on the least-loaded Worker (#408) | A task on the runtime, which work-steals onto a free thread. `scheduler::Loads` says how busy the runtime is (`RuntimeLoad`: requests in flight, and the scheduler loop's lateness waking as the event-loop delay), and Node's hold-for-load rule reads it unchanged |
| `scheduler.maxConcurrentRuns`' default, one fewer than the protocol Workers | One fewer than the runtime's worker threads (`Schedules::with_request_workers`) |

**Between processes nothing holds by construction**, so the two rules of
`cluster/cluster_barrier.js` are kept as they are, in
`sts-cluster::coordination`:

1. **`ReadBarrier`**: a request is served only after this process has applied
   everything other processes committed before it arrived, proved by a
   change-log pull that STARTED after the request did and finished CAUGHT
   UP. One pull serves every reader that arrived before it started.
2. **`CommitGate`**: a request that wrote is answered only once its writes
   committed; a commit that fails is a 503 (`STS-STORE-0066`), never the
   handler's success; a request that wrote nothing is not held.

Together they are read-your-write across nodes. **A barrier that runs out is
a refusal, never a stale answer** (develop's 057998e08): a pull that did not
catch up never counts, a reader waits for `workers.readBarrierTimeoutMs` in
all, and is then refused `STS-WORKER-0053`. Rust
cannot have Node's two stale paths, because there is no "serve from what we
have" branch and the only thing that satisfies a reader is a caught-up pull
numbered after it.

**A slow pull costs a reader time, and not its answer**
(`sts-store/src/reader_pull.rs`, `sts-store/tests/slow_pulls.rs`). The barrier
asks for one pull for as long as a request may wait, and is told every 4.6
seconds how far it is. Asking anew every 4.6 seconds would ask each time for a
pull later still, and while a pull takes longer than that none would ever do.
**And a pull takes minted rows, and directory entries, in a run at a time**, at
most 25: one turn against this process's own flushes and one question of the
store for the run. A row by itself waits for a flush and a question each,
which on a node that writes all the while came to 12 seconds for 347 rows.
A run whose question has no answer changes nothing, and its rows are then
applied one by one, each in a time of its own; a row that cannot be opened is
said (`STS-STORE-0042`) and passed over by itself, as ever. What this node
wrote after a run was read is not undone by it: an entry is merged with the
live one, and a minted row that is still to be stored here stays.

**For the time after the cutover: a flush holds its turn for as long as its
transaction takes**, and a run of the pull waits for that turn. Where the
database is slow, a transaction that waits for a row of `sts_keys` another
node has locked therefore holds up this node's reading as well, and a request
can wait out its time (`STS-WORKER-0053`). To let go of the turn meanwhile,
what a flush took and has not stored yet would have to be known to the pull.

**"A store is shared by coordination; a socket, a timer or a listener belongs
to one process"** becomes `coordination::Topology` (several processes on one
store without a change log refused before anything binds, `STS-WORKER-0024`),
the per-process versus cluster job split of the scheduler, and the two-node
test (`sts-cluster/tests/two_nodes.rs`): two processes on one PostgreSQL store,
a cluster job run on exactly one of them and moving when that one dies.
Beside it `sts-cluster/tests/node_interop.rs` runs the Node service's own
postgres driver (`tests/tools/cluster-interop-node.js`) next to a Rust node
on the same store: the two never run together in production (D11), but they
must read and write the cluster tables' rows alike, and they agree on who
leads at every token.

### 4.6.1 Threads an operator can set, and what the console shows (D22)

Node's process model is visible to an operator: 19 `workers.*` settings, a
Worker pools page, per-process rows and a garbage-collection button on Node
Health, and scheduler settings written in terms of the event loop. None of it
describes a Rust process. **The owner's instruction, 2026-12-22: the console
gets thread-pool settings, and the monitoring pages change.**

**The pools.** A Rust process has four, each bounded, and nothing CPU-heavy
runs on the first:

| Pool | Runs | Proposed setting | Default |
|---|---|---|---|
| Request threads | every request, timer and socket | `threads.request` | the container's CPUs |
| Crypto threads | signing, key generation, password hashing | `threads.crypto` | the container's CPUs |
| Blocking threads | files, and libraries that block | `threads.blocking` | 64 |
| Database connections | the store | `persistence.poolSize`, as today | as today |

Each of the first three needs a restart. `threads.cryptoQueueLimit` bounds what
waits for a crypto thread, and past it the answer is a 503 with `Retry-After`:
one scrypt at the default cost holds 32 MiB, so an unbounded queue of sign-ins
is a way to run the process out of memory. tokio's own blocking pool allows 512
threads and is not used for hashing for that reason. "The container's CPUs"
reads the cgroup limit, not the machine.

**Batch traffic keeps its settings** (`workers.batch*`): they become limits on
how much of the request threads SCIM and signal deliveries may use, which is
what they mean today.

**The rest of `workers.*` is retired, not refused.** An installation's file or
environment that sets one must still start (D11). Each is accepted, ignored and
said once in the log, and the console lists it as retired with what replaced it.
`workers.requestCount` is NOT read as a thread count: its meaning differs enough
that a carried-over 1 would leave a service with one thread.
`scheduler.niceLagMs` and `persistence.blockReportMs` keep their names and
measure the request threads' lateness.

**The pages.** Both runtimes serve the same console bundle until the cutover, so
a page draws by what the answer says it is, never by guessing:

* `GET /admin-api/worker-pools` and `GET /admin-api/node-health` gain a
  `runtime` member, `node` or `rust`. Every member published in 1.x stays in the
  model (it is optional there already or becomes so in the major release).
* **Worker pools becomes Thread pools** on Rust: per pool, threads, busy, waiting,
  the longest wait, refusals, and the time requests spent waiting. The request
  threads show their lateness, which is what the event-loop delay was for.
* **Node Health** on Rust: one process row with memory in use and from the
  allocator, threads by pool, and the container's figures unchanged. No V8 heap
  and no per-worker rows.
* **Collect garbage goes away** on Rust: there is nothing to collect. The
  operation stays routed and refuses with a sentence and a code.
* The cluster page and the metrics that name workers or the event loop follow
  the same rule. Metric names that stay keep their meaning; a new measure gets
  a new name.

**Where the work lands.** Phase 3: the pools, their settings and limits, and the
measurements. The `/admin-api` answers with it. The two pages, their texts in
every language and the docs before phase 5's browser jobs run against Rust. The
settings are rows only Rust reads, so they are kept in a Rust-side table until
the cutover rather than shown by a Node service that would ignore them.

**What was built** (crate `sts-threads`, and `sts-runtime`'s `threads.rs` and
`admin_node.rs`):

* **A crypto job is a closure over owned values**, awaited by its request. The
  queue is first in, first out; a request that goes away takes its waiting job
  with it; a panic fails that job alone. Work is moved whole (`verify`, an
  issuance), so what it writes is written from the crypto thread. The ambient
  realm goes with it, and so does whatever a CARRIER is registered for
  (`CryptoPool::carry`): the request's call log and the audit address today.
  A new task-local that such work reads needs a carrier.
* **A refusal is answered in one place** (`answer_the_refused`): a handler that
  fails because the pool refused its work answers 503 with `Retry-After`,
  whatever its protocol would have called the failure. A refused sign-in is
  not a wrong password and is not counted as one.
* **The batch lane is a cap on requests in flight**, `workers.batchWorkerShare`
  of the request threads times `workers.batchConcurrency`, taken before a
  request counts as in flight.
* **`workers.readBarrierTimeoutMs` is not retired**: the barrier exists here.
* **A stop** ends the scheduler, waits up to 5 s for requests in flight, lets
  the crypto threads finish what they took, and only then closes the store.
* **Not yet:** the store makes key sets on tokio's blocking threads
  (`key_sets.rs`), it does not count its busy connections, and another node's
  figures are not kept (`cluster/node_snapshots.ts`), so both answers are this
  node's alone.

### 4.6.2 The order of the locks

Three standstills came from two locks taken in both orders: a directory copy's
tree and what it was made of (`LiveCopy`), one request of the scheduler and its
look at finished runs (`recall_finished_slots`), and two rows of `sts_keys` in
the database. None was seen by a test that ran once. So the order is one list,
and **a debug build holds every thread to it**: `sts_core::order::holding(rank)`
is called before a lock is waited for, and panics where the thread holds one
that comes after, whether or not another thread is there to wait for. A test
that takes the two locks once finds it.

The list, the outermost first. A lock may be taken under any that stands above
it and under none below; two of one place are never held together, but for
`WriteSet`.

| Place (`Rank`) | The lock | Why it stands there |
|---|---|---|
| `Publication` | what holds commits off while a view is made | A commit is seen whole: a view is made under it, and a commit puts every one of its rows under it |
| `Tree` | `SharedDirectory` | A copy's tree: whoever takes the tree has it changed over to them there, which reads what the copy is made of |
| `CopyMadeAt`, `CopyPassedOver`, `CopyLayers` | `LiveCopy`, `OwnRows` | What the copy is made of: asked only by who holds the tree or is about to give it back |
| `LiveIndex` | `sts-directory`'s index of the live entries | The live index: it reads the change list and the rows to catch up |
| `RunAsked` | `Scheduler::request_run` | Whether a run is asked for: one asker at a time looks at the queue and adds to it |
| `Audit` | its rings | The audit log: a row is put into its store under it, so nothing is audited under a store's own locks |
| `WriteSet` | `Staged` | A unit's own rows: a look at a row goes through the unit's to the committed one. A part of a unit holds its set and the unit's: the one place that may be held twice |
| `Rows` | `Cells`, one lock for each store and realm | The committed rows: a write tells the store's journal under it, so that no flush reads the row before the note |
| `ChangeList` | `MemoryDirectory`'s log | The directory's newest writes: noted under the row it is about |
| `Scheduler` | its state | The scheduler: a row's expiry is asked under its store's lock, and the answer may be in the state. Its list of jobs is no place: a reader takes the list as it is and holds nothing, since a job's own `off` reads stores |
| `Replication` | what was read and what is next | The change log's reader: it is let go of before a row is applied; it stands here for what it asks |
| `Persistence`, then `Minted`, then `Shadow` | the flush's state, the minted rows not stored yet, what the store holds | What is to be flushed: a journal's note asks for a flush |
| `Settings` | the process-wide overrides | The settings: anybody asks a setting, whatever they hold |

**Around these, and not checked**, because each is a tokio lock or is held by
one caller only:

* **The turn** (`AdminStack`'s `serial` and every `SerialTurn`) comes before
  all of them, and is given up for as long as somebody outside is waited for
  (`unit::waiting()`). `Door`'s own lock comes after the turn and before the
  tree. The names a create holds are waited for with the turn taken, never the
  other way round.
* **The keystore's `writing`** comes before the store, and a signing key's own
  turn (`KeyQueue`) before a connection of the pool. `KeySets::making` comes
  before the keys it fills.
* **Who carries another caller's row waits for no turn.** A batch takes the key
  rows that wait in this process along, and each one's caller waits for its
  answer with the keystore's turn, the queue's or a flush's in hand. So between
  taking rows and answering for them nothing asks for one of the three
  (`sts-store`, `carried.rs`): a batch with entries, whose data keys the driver
  stores first, takes nobody's row. These locks are held over a wait, by tasks
  that change their thread, so they have no place in the list; a debug build
  asks the task whether it carries rows, and panics where it would wait.
* **A flush or a commit that has not ended after a minute** is said in the log
  with what it waits for (`STS-STORE-0222`); after five, `/healthcheck` answers
  503 until it ends (`flush_turn.rs`).
* **A register's own lock** (the applications' cache, the sections a view is
  made of) is let go of before a store is asked, or stands before every place
  of the list.

**In the database** the rule is the same with other names:

* The rows of one statement or one transaction are locked in the order of their
  key. `sts_keys` is the case that stood still: two processes wrapped the same
  data keys in different orders.
* **A transaction waits for no second connection.** With every connection of
  the pool in a transaction that asks for one more, all of them wait for ever.
  What a transaction reads, it reads on its own connection; what must be
  written whatever becomes of it goes over the two connections set aside.
* The claim of a one-time value comes first in a commit, then the entries, then
  the rest, as `committer.rs` writes them.

**A new lock** that is held while another is taken gets a place, with a row
here, in the same change. One nothing is taken under needs neither. No lock of
the list is held over an `.await`: the guard does not leave its thread, so the
compiler refuses that in a task that moves.

### 4.6.3 What a data key seals: counted, and sealed anew

`sts-store/src/sealed_rows.rs` is the store's part of data-key rotation
(`Persistence::sealed_rows()`), on both databases. The keystore's part, with
the jobs and the operations, calls it and never a driver.

* **A key is destroyed on a count of zero, so a count is never a guess.** A
  table that cannot be read is an error, and so is a directory in which an
  entry does not say yet what it is sealed under (STS-STORE-0080). The entries
  are counted by the index kept beside them, everything else by one pass over
  each table, whatever the number of keys.
* **`COLUMNS` is the list of what holds sealed values.** A new column that does
  gets its row there in the same change; a test compares the list with Node's.
* **A page is a transaction of its own**, not a part of a request's unit. Every
  value is compared with what was read as it is replaced: a write that came in
  between stands, and is counted as lost to this run. No place is stored: what
  is done names the old key no more. Rows that open for nobody are passed over
  by the key of the last row read, where Node reads the same ones again.
* **The process that seals anew reads its own copy again** before a count is
  given, since the change log tells the others only. An entry left as it was in
  memory would be written back under the old key.
* The audit log is counted and never sealed anew. The realms' key sets are
  counted here and sealed anew by the keystore.

### 4.6.4 A start that waits

Node gives the read of the change log before its bootstrap 4.6 seconds, once,
and goes on with what it restored. Rust does not go on, because a second node
would build the realm again: it waits for the read it began, however long a
slow database takes, and says at every 4.6 seconds how far it is. Three reads
in a row that fail and bring nothing end the start (`STS-AUTHN-0064`).

While it waits (`starting.rs`):

* a stop is answered. SIGTERM is listened for from the first moment, because
  process 1 of a container does not get a signal that it does not listen for;
* the main port is not bound, so that a balancer takes the node for not ready;
* the plain-HTTP port (`pki.httpPort`), which Node binds last, is bound first
  and answers 503, `{"message":"Starting"}` and `Retry-After` to every path,
  `/healthcheck` among them. A check that asks there can tell a start from a
  process that is gone.

### 4.6.5 Development and product nodes never share one store

Every node against one store runs in the same mode (`global.mode`). In
development the krbtgt key is made from `krb5.krbtgtPassword`; a product node
makes a random one and stores it on the directory, for every realm the store
has. A stored key goes before the password's at every node, so from that
moment the tickets the development node has given out open nowhere, its own
included. Two node tests on one database showed it, as an intermittent
KRB_AP_ERR_BAD_INTEGRITY (31).

Node refuses it at the start of a cluster's node: `global.mode` is one of the
settings whose digest is compared with every live node's (`agree()` in
`cluster/cluster.js`, `STS-CLUSTER-0002`). **Rust does not do so yet**: it
compares the cluster mode at the join and leaves the digest's column empty;
the comparison is owed before the cutover. In neither is a node compared whose
`cluster.mode` is off, and `auto` is off in development. Going from development to product with one node after the
other is the ordinary upgrade, and ends the tickets given out before it.
Tests that run a pair of nodes in product mode take turns with those that run
one in development, or have a database of their own.

### 4.7 Phase 3 end-to-end: Rust opens a store Node wrote (2026-11-14)

`tests/tools/rust-store-e2e.sh <postgres|mariadb> <node image> <rust image>
<tests image>` is phase 3's closing check, run on both engines. A Node 1.x
probe in product mode, on a PostgreSQL 18 (or MariaDB 11.8) store over TLS
with a key-encryption key in a file, writes a real store through
`/admin-api` — the realms `acme` and `diff`, a process-wide and a realm
setting, a person and an application — and is stopped. The Rust image
(`rust/Dockerfile`) is started on the same store, KEK, appconfig and host
name. On both engines 35 checks passed and none failed:

* **It opens the store, adopts the origin and reads the KEK**: schema 32
  present, origin `n:sts:front` (the one Node wrote under), 3 realm key sets
  read and checked, coordinating from the change log's head, 18 run rows
  restored with `scheduler.runs`' expiring rows left in the table (#883).
* **It restores the realms and their settings**: 2 realms and the override
  with the directory (195 entries on postgres, 197 on MariaDB), so `acme`'s
  accent colour is in its `/web/theme.css`, byte for byte Node's.
* **The same keys**: the current RSA key of both realms is Node's, and every
  key both publish has Node's id and public members. The DOCUMENT differs
  and is phase 5's: Rust also publishes ES256K, EdDSA and Ed448, which
  Node's signing policy leaves out in product, the RS256 key's `x5c` is one
  certificate shorter, and in one MariaDB run of four Node published a
  second whole generation of keys beside the current set (#42's key
  generations), which Rust's JWKS does not.
* **Shells, `/web` and `/healthcheck` over HTTPS**; an undefined realm is the
  ordinary 404.
* **`http-differential.js` against Node rerun on a copy of the store**: 326
  cases, 326 the same, 91 with differences later phases own. Rust is given
  the Node image's `version.json`, since no two image builds share a build
  instant.
* **`tls-handshake-compare.sh`**: the two listeners answered alike.
* **Not yet, listed rather than failed**: discovery, `/oauth2/token`,
  `/authn/login`, `/admin-api`, SCIM and `/home-api` answer 404.

What closing the first pass found and fixed: the postgres driver refused
`sslmode=verify-full`, the compose file's own default (`dialOptions()` is
ported now), and the runtime read `persistence.databaseTlsRejectUnauthorized`
without the mode, so a product process told `false` dialled its database
unverified where Node reads `true` (`STS-CORE-0106`). The postgres driver
adds `persistence.databaseTlsCaFile`'s anchors to the platform's store,
where Node puts them in its place (only the crypto module may build a
store). The origin claim is renewed beside a clustered node's heartbeat;
without a heartbeat (development, `cluster.mode=off`) it is renewed by the
per-process job `persistence.origin-renew`, the one job Node's scheduler page
does not list. It stays (phase 3's cleanup): Node renews from a `setInterval`
of its own whether or not it is clustered, one of `no_periodic_timers.js`'
permanent exceptions, and the Rust guard admits one repeating timer, the
heartbeat. It has no `common/prose_locales/scheduler` entry, because those
catalogs are harvested from Node's registry and a key Node does not register
is an orphan that `server_prose_catalogs` fails; its title and description
are English until the catalogs move to Rust. The node now joins, and a
standby waits for the service lease, before the restore (`cluster.gate()`),
a write the origin fence refuses is reported and stops the process
(`setOriginLost()`), and the scheduler page's newest window reads the run
store's sort index (`minted.newest`).

## 5. The management API is the console's and the portal's only door

### 5.1 What exists, and the gap

**The browser half of the separation is finished.** No `web_*.ts` module requires
a server module, because `bundle_surface` would fail the image build, and a scan
finds no server module requiring a `web_*.ts`. Every static application is a client of its API
alone, so **no UI work is needed to move these surfaces to Rust, provided the
APIs keep their contracts.**

Counted from the running service's OpenAPI documents (2026-11-05):

| API | Operations | Server code behind it | Operations with a structured success schema |
|---|---|---|---|
| `/admin-api` | 664 (this file said ~460) | 80,594 (`mgmt-api/`, `admin-core/`, `admin-ui/` server files, `sts_metadata.ts`) | about 570, depth unchecked |
| `/account-api` | 80 | 9,560 (`account-api/`, `portal/` server files) | 4 |
| `/report-api` | 23 | 9,666 (`report/`) | 1 |
| `/authn-api` | 46 | counted with `authn/` | 31 |

**These API layers are about 19% of the server logic, and each is a thin layer
over the families.** They call the engine in process, so none can move ahead of
what it calls. The separation makes the UIs free to carry over and gives a
contract to hold the Rust to. It does not shorten the engine's port.

**What is still not clean on the server side:**

1. **Some API logic lives in the UI directories.** `admin-ui/` still holds 19,366
   server code lines (`admin.ts`, `crypto_metadata.ts`, `pki_admin.ts`,
   `delegation_map.ts`, …), and most of the service's other directories require them. `portal/` holds
   8,645, the providers `/account-api` gathers. All of it is ported as API logic.
2. ~~**The contract is weak where the static surfaces most need it.**~~ **Closed
   on Node by #1353 and #1390 (2026-11-05 to 11-11).** Every operation of the five
   documents — the Management API (680), the Admin Console API (20, new), the
   Account API (80), the Authentication API (46) and the Reports API (23), 849 in
   all — has a success schema, every answer is validated against a CLOSED model on
   every response, and the documents are generated from `models/api/*.tsp`
   (decision 8 below, and D15).
3. **Pictures are laid out on the server.** `delegation_map.ts`,
   `federation_diagram.ts`, `geo_map.ts` and `federation/federation_graph.ts` lay
   out server-side, some with `@dagrejs/dagre`. Moving each layout into the browser
   on Node, before the port, avoids porting it (phase 2b).
4. **The hook slots** (`setDirectoryReader`, `setScimReader`, the SSF reporters,
   `setTruststore`, …) are in-process callbacks. They become constructor
   arguments (section 4.2).

### 5.1a `sts-mgmt-api`: the framework, ported (phase 4)

**The model routes, not a table in code.** `models/lib/rust_lib.mjs` writes
the two documents' 700 operations as an `Operation` enum, and `routing.rs`
is an exhaustive `match` over it whose last arm names the operations not yet
ported (`not_yet_ported.rs`), so an operation the model adds does not compile
until it is routed or listed. What `admin_api.ts` keeps beside the model — a
row's `mirrors`, tag, console twin, the `:action` routes and the document's
frame — is exported by `tests/tools/export-admin-api-tables.js`, and
`build.rs` refuses a row the model does not have, or the reverse. The gate,
the request checks (ajv's words, with the `jsonschema` crate's verdict), the
closed-model answer check (#1353) and the setup operations are ported; the
registers outside `sts-core` are ports (`GatePorts`, `AccessPolicy`,
`SetupPorts`, `KeySource`). `mgmt-api-node.json` is the proof: 60 requests
answered byte for byte as Node answers them, both ways.

**Mounted in the runtime (phase 5, the `apis` slice).** `sts-runtime`'s
`admin_api.rs` answers the ports over what the runtime holds — the store's
key sets, the authorization server's DPoP stores and token register, the
session core, `sts-credentials`, the application register, and
`sts-registers`' `RolePermissions` over `Roles` and the roster's ported
read (`Rbac::roles_of`) — on a directory refilled from the live one before
each request, whose touched entries are written back after it. The
console's first screen (`me`, the frame, the dashboard, the announcements),
`users/create` and the families' acts (`families.rs`, answered by `sts-pki`
and `sts-enroll`) are ported, and `/account-api` (`account.rs`) with its
gate and `me`, `overview` and `announcements`. **The `apis2` slice** adds
the families' views — `GET /admin-api/acme`, `/est`, `/scep` and their
monitors over `sts-enroll`'s core and its persisted enrollment monitor, and
`GET /admin-api/pki` without `issued`, `persons`, `tree`, `workbench` and
`pinnedSigners` — ACME's `deactivate-account`, EST's `issue-server-key` and
SCEP's `reissue-ra`, `users/disable` and `users/enable` over the account
lock, the dashboard's token and session totals, the realm-confinement
classifier (`admin_scope.rs`, `refusalFor()`), the security classifier's
holder rule, and a realm's override writes checked as one write in that
realm. Not yet: the server prose translation of an answer (#543, an answer
is English whatever `Accept-Language` says), the owner roles, the security
classifier's policy-reference rules, `users/create`'s development persona
and its typed-attribute check, and a new realm's bootstrap administrator.

### 5.2 The decisions

1. **The console calls `/admin-api` with the signed-in operator's access
   token.** The console is already an OIDC relying party of this service
   (`common/oidc_rp.ts`). Its authorization request adds the `admin:read` /
   `admin:write` scopes and the API's audience. **The console holds that
   token itself, as a public client, bound to its DPoP key (section 2, D9
   as reversed, #446)**; the token names the sign-on session it came from
   and stops working when that session ends.
   **The API's gate is unchanged**: held roles ∩ carried scopes, checked at
   every call, so a role revoked after minting stops working at once. The
   audit `actor` becomes the token's subject. **This is the same security
   model with one improvement**: the API now sees the person, not the console.
2. **A second API, `/account-api`, for a person acting on their own entry**
   — BUILT on the Node service by #568 (2026-10-12), `account-api/`.
   The subject is the token's, never a parameter. The scope is
   `account:manage`, held by every person and declared only by
   `sts-user-portal`. It covers every portal-only function: password change
   with the current password, WebAuthn and TOTP enrolment ceremonies, backup
   codes, app passwords, the signing key and TLS client certificate, ACME EAB
   and SCEP challenges, the Kerberos keytab, CIBA and device-code approval,
   consents, GNAP grants, claims-provider links, `may_act`, SIOP enrolment,
   device registration by proof, risk feedback, email change, the RISC
   opt-out and the wider sign-out. **The token-spending pages (activation
   link, reset link, forgot-password, verify-email) stay unauthenticated
   operations that spend a single-use secret**, exactly as the pages do today.
3. **Every view moves to Rust as JSON; every page is drawn by the SPA.** The
   test for a view is that its JSON carries everything the page shows.
4. **The console's gate is an API operation**: `GET /admin-api/me` answers
   which roles the person holds, which realm they are confined to
   (`admin_scope`) and which pages they may reach.
5. **The SSF push receiver `/portal/signals/receive` moves into the runtime.**
   It is a protocol endpoint, not a page.
6. **The console's self-description is the SPA's** (`SETTING_HOMES`, the page
   list), and the settings schema it draws from is served by `/admin-api`
   (section 4.4).
7. **Rule 7 is unchanged and gains a twin**: a portal control has an
   `/account-api` operation in the same commit.
8. **The OpenAPI documents are the contract, and since #1390 they are generated
   from the model** (`models/api/*.tsp` → `models/generated/openapi.*.json`). Rust
   does not rebuild them with `utoipa`: it SERVES the generated documents and
   validates its requests and answers against the same generated models, as Node
   does (#1353; D15). The snapshot this decision used to call for is the model
   itself, and a phase's new operations are already in it. A JavaScript job checks
   each answer the suite receives against the schema, on Node first and then on
   Rust.

**The console is converted first, on the Node service (#446, owner,
2026-10-05)**: every page becomes a pure client of Node's `/admin-api`,
which is expanded until no page needs anything else. The Rust runtime then
inherits a finished console and an OpenAPI document that is complete. The
portal was converted on the Node service too (#568, owner, 2026-10-12),
withdrawing the plan that it be written against the Rust runtime: it is a
static application over Node's `/account-api`, so the Rust runtime inherits
a finished portal as it inherits the console, and the account API's OpenAPI
document (`GET /account-api/openapi.json`) is the contract its Rust
operations must equal. The suite's Selenium jobs (`sts_admin_console.js`,
`sts_xacml_editor.js`) are adapted to pages drawn in the browser, and the
rule-7 parity jobs keep walking the console's page list.

## 6. Cryptography: every option, mapped

**The backend decision: OpenSSL 3.5, through the `openssl` crate, is the
primary provider.** It is the same library node 24 uses today. Matching the
library is the cheapest way to match behaviour, including the cases
(implicit rejection in PKCS#1 v1.5 decryption, hedged-only ML-DSA, TLS 1.0
when an operator asks for it, ML-DSA TLS certificates, the CCM suites) that
other libraries do not offer. RustCrypto crates fill the gaps OpenSSL
leaves, and each such use names the gap. **Where the `openssl` crate has no
safe binding** (ML-DSA, SLH-DSA, ML-KEM and HPKE, at the time of writing),
`sts-crypto` holds a small wrapper over `openssl-sys`. That wrapper is the
only `unsafe` code in the workspace, and the workspace denies `unsafe`
everywhere else (`#![forbid(unsafe_code)]`).

All of it sits behind the traits of `sts-crypto`:

```rust
pub trait Signer   { fn alg(&self) -> SigAlg; fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError>; }
pub trait Verifier { fn alg(&self) -> SigAlg; fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), CryptoError>; }
pub trait Kem      { fn encapsulate(&self) -> Result<(Vec<u8>, Secret), CryptoError>; fn decapsulate(&self, ct: &[u8]) -> Result<Secret, CryptoError>; }
pub trait KeyWrap  { fn wrap(&self, cek: &Secret) -> Result<Vec<u8>, CryptoError>; fn unwrap(&self, w: &[u8]) -> Result<Secret, CryptoError>; }
pub trait ContentCipher { fn seal(&self, ..) -> ..; fn open(&self, ..) -> ..; }
```

**Algorithm tables are data plus one implementation per family of algorithms.**
A JOSE `alg`, an XML-DSig URI, a COSE integer and an X.509 OID all resolve to
the same `SigAlg`, so ML-DSA-65 is implemented once and named four ways, as it
is in `common/crypto.js` today. **Since #1368 that is one registry**:
`common/crypto_impl/algorithm_registry.js`'s rows, each with its spelling on
nine surfaces, exported to `sts-crypto/tables/algorithm_registry.json` and read
by `sts_crypto::algorithms`; the crate's engine tables are views of it and its
tests hold them so. The realm's ordered sign and accept lists
(`signature_policy.ts`) reach the chokepoints as a `SignaturePolicy` the
caller hands in. **What is refused stays refused, and in the same
modes**: `none`, `RSA1_5`, MD5/MD2, HMAC on the XML verify path, DES and 3DES
in CMS, RS1 unless `webauthn.insecureAlgorithms`, SHA-1 in XML unless
`saml.allowSha1Signatures`.

| Area | Every option today | Rust |
|---|---|---|
| **JWS** | HS256/384/512; RS256/384/512; PS256/384/512; ES256/384/512, ES256K; EdDSA (Ed25519, Ed448); ML-DSA-44/65/87; SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s; 6 composites (ML-DSA-44/65-ES256, ML-DSA-87-ES384, ML-DSA-44/65-Ed25519, ML-DSA-87-Ed448) | `openssl` (`PKey`, `Signer`, ML-DSA and SLH-DSA through `EVP_PKEY` by name); composites built from both halves in `sts-crypto`; JOSE framing written here, as it is today, over `serde_json` and `base64ct` |
| **JWE key management** | RSA-OAEP, RSA-OAEP-256; ECDH-ES(+A128/192/256KW) on P-256/384/521; A128/192/256KW; A128/192/256GCMKW; PBES2-HS256/384/512; `dir`; ML-KEM-512/768/1024(+KW); HPKE-0..16 and the `-KE` forms | `openssl` for RSA, ECDH, AES-KW, PBKDF2; `openssl` HPKE (`OSSL_HPKE_*`, 3.2+) for the DHKEM suites; ML-KEM through `openssl`; X-Wing and the ML-KEM hybrids composed in `sts-crypto` |
| **JWE content** | A128/192/256GCM, A128CBC-HS256, A192CBC-HS384, A256CBC-HS512; `zip` | `openssl` ciphers; `flate2` for `zip` |
| **HPKE internals** | DHKEM P-256/384/521, X25519, X448; ML-KEM-512/768/1024, MLKEM768-P256, MLKEM1024-P384, MLKEM768-X25519; HKDF-SHA256/384/512, SHAKE128/256, TurboSHAKE128/256; AES-128/256-GCM, ChaCha20Poly1305, export-only; base and psk | `openssl` where it has the suite; the `sha3` crate for SHAKE and TurboSHAKE (OpenSSL has no TurboSHAKE); the KEM combiners composed in `sts-crypto` |
| **XML-DSig** | RSA PKCS#1 v1.5 (SHA-1/224/256/384/512, RIPEMD-160); RSASSA-PSS (MGF1 over SHA-1/2/3, RIPEMD-160); ECDSA (SHA-1/2/3, RIPEMD-160) with the product curve list including brainpool; EdDSA Ed25519/Ed448; DSA-SHA1/256; ML-DSA-44/65/87 and all 12 SLH-DSA sets (draft-eastlake-rfc9231bis); digests SHA-1/2/3, RIPEMD-160; exclusive and inclusive C14N 1.0 with and without comments; enveloped, base64, XPath, XPath Filter 2 | **A port of this repository's own `common/crypto_impl/xmldsig.js`** (it is ours since #363; `common/vendored/` until #1280) onto **`sts-xml`** (decided 2026-10-05, replacing the libxml2 plan): a DOM of its own on `quick-xml` and a line-for-line port of `xmldsig.js`'s two canonicalizers, quirks included, because a signature made in one runtime is checked in the other and the bytes must be the same — 95,968 canonical forms and 1,470 serializations over the repository's 1,461 XML documents and 13 hand-written edge cases are identical to Node's, and the 4 documents Node refuses are refused (`sts-xml/tests/node_c14n.rs`, re-run 2026-11-14). **A document whose text holds `<!DOCTYPE` or `<!ENTITY` anywhere is refused in `common/xml_parser.js`'s words** (`dom::declaration_in()`, by the same textual test: in a comment or CDATA too), which ended the one difference the parity test used to excuse. No XPath engine: the Node service refuses XPath transforms already (xmldom has no `evaluate`). Signature methods come from the `sts-crypto` registry. `libxmlsec1` is not used: it knows none of the post-quantum URIs. **Ported (2026-10-05): `sts_crypto::xmldsig`** — `crypto.signXml()` for the ten methods `saml.signatureAlgorithm` offers (RSA byte-identical to Node), `verifyXmlSignature()` for every method `crypto.js` verifies with the same verdicts and codes, and the Redirect binding pair. **Brought back to Node on 2026-11-14 (phase 2b):** the signature policy of #1368 as settings in `XmlPolicy` (`signCause()`, `acceptCause()`, `acceptXmlDigestCause()` at both signers and before any key operation), the HMAC rows of #658 answered as a method a certificate cannot check, secp256k1 only where JOSE accepts ES256K (ASVS 11.6.1), `XML_ACCEPTED_TRANSFORMS`, `keyInfoXml`'s chain (#1064), and each method's registry row id. Held to 275 Node signatures, 314 verdicts, 7 policy scenarios (12 verdicts, 6 documents and 6 query strings signed or refused, 3 Redirect verdicts) and the registry's 51 methods, 10 digests and 17 refusals in order; Node verifies 277 Rust documents and 10 Rust query signatures. **Ported 2026-11-15 (phase 7, `saml`): the WS-Security message signature of #521 and #658** (`readWsSecuritySignature()`, `verifyWsSecuritySignature()`, `verifyWsSecurityHmac()` and the test side's `signWsSecurity()`) as `sts_crypto::xmldsig::wssec`. Unlike `verify_xml_signature` it verifies as Node does, on a SERIALIZED copy of the signature (xmldom's serializer, `serialize_detached()`, with `withoutCertificateText()`) with the References resolved in the whole envelope, so its verdicts are Node's, refusals included. Held to 85 Node answers (every refusal of the reading, the engine's verdicts, the Kerberos HMAC) and 12 envelopes signed byte for byte; Node gives Rust's 85 answers again and verifies or refuses its 12 envelopes as expected. It keeps one Node defect for byte parity: `signEnveloped()` digests without comments under a `#WithComments` method, so such a signature over a document with a comment verifies in neither |
| **XML-Enc** | AES-128/192/256-GCM and -CBC (3DES read by the engine); RSA-OAEP-MGF1P, RSA-OAEP (xenc11, SHA-1/256/384/512), RSA-1_5 by mode; ECDH-ES with ConcatKDF on P-256/384/521 with AES-KW; the engine's ML-KEM and FrodoKEM methods | The same port; ciphers from `openssl`. **Ported (2026-10-05): `sts_crypto::xmlenc`**, which is `crypto.js` section 2 (`encryptElement()`, `decryptElement()`) — what every service path calls — with its 14 refusal codes and the one CBC refusal of #202. **Brought back to Node on 2026-11-14 (phase 2b):** product reads no AES-CBC (STS-KEYS-0195, #1455) and unwraps no OAEP over SHA-1 (STS-KEYS-0196, #1469), and writes `rsa-oaep` where `rsa-oaep-mgf1p` was named or defaulted unless `mode.allowsLegacyHashes()`. Held to 74 Node verdicts (22 of them under product settings) and 41 encryptions shaped as Node's; Node reads all 41 of Rust's, each under the settings it was made under. The vendored engine's own `encryptXml()`/`decryptXml()` — where 3DES, ML-KEM and FrodoKEM live, and whose RSA key transport moved from forge to node in #65 — is called by no service path (only by the parent project's browser pages), so there is nothing of it to port and **FrodoKEM needs no library** |
| **Post-quantum primitives** | ML-DSA-44/65/87; all 12 SLH-DSA sets; ML-KEM-512/768/1024; hedged and pure only | `openssl` (3.5), as today. RustCrypto `ml-dsa`, `slh-dsa` and `ml-kem` run as the second implementation in the cross-check tests, never in the service |
| **Composite and hybrid** | 18 X.509 composites (draft-ietf-lamps-pq-composite-sigs-19, OIDs 1.3.6.1.5.5.7.6.37–54); X-Wing; QSF hybrids ML-KEM-768 + P-256/P-384/X25519, ML-KEM-1024 + P-384/P-521/X448; ITU-T X.509 9.8 alternative keys across a chain | Composed in `sts-crypto` and `sts-pki` from `openssl` halves; X-Wing from `openssl` ML-KEM-768 and X25519 with the `sha3` combiner |
| **X.509 / PKI** | rsa-2048/3072/4096, ec-p256/384/521, ed25519, every ML-DSA and SLH-DSA set, composites, ML-KEM subject keys; sha1/256/384/512-rsa, -rsapss, -ecdsa; CRL and OCSP (RSA, RSA-PSS, ECDSA, Ed25519; CertID SHA-1/2); CMS for SCEP (RSA/ECDSA SHA-256/384/512, AES-CBC, RSAES-PKCS1-v1_5, RSAES-OAEP); PKCS#10 classical and PQ; PKCS#12 and encrypted PKCS#8 (PBES2, AES-256-CBC, PBKDF2-SHA256, 600,000 iterations since #1512); PKCS#7 for AWS IID | **Authoring and reading certificates and PKCS#10 is a port of `x509.js` on a DER writer of our own** (`sts-pki::x509`), for XML's reason: a certificate issued by a deterministic signer must be Node's byte for byte (`tests/x509_vectors.rs`: 456 answers, every profile, extension, algorithm, hybrid and refusal). **The CRL and the OCSP response are written on that DER writer too** (`sts-pki::authority`, phase 6), as pkijs writes them, so an RSA-signed list or answer is Node's byte for byte (`tests/pki_authority_vectors.rs`); the OCSP request is read by hand. For CMS: RustCrypto `cms`, `pkcs8`, `pkcs5`; `pkcs12` from `openssl` |
| **Kerberos** | enctypes 17, 18, 19, 20, 23; decode-only DES 1/2/3/5/7/16, 24, Camellia 25/26; checksums 15, 16, 19, 20, -138; RFC 4121 MIC and Wrap; PRF and KRB-FX-CF2 | `openssl` AES, HMAC and PBKDF2; RFC 3962 CTS mode written over AES-CBC (no crate is trustworthy enough); `md4`, `md-5` and `rc4` from RustCrypto for type 23 — all of it in `sts-crypto`'s `krb5` module since 2026-11-14 (the crypto-in-one-place rule), `sts-kerberos` holding the enctype table and depending on no crypto crate; ASN.1 with `rasn-kerberos`. **See decision D1** |
| **Data Integrity and VCs** | ecdsa-jcs-2019, ecdsa-rdfc-2019, eddsa-jcs-2022, eddsa-rdfc-2022, mldsa44-jcs-2024, slhdsa128-jcs-2024, ecdsa-sd-2023; bbs-2023 (BLS12-381-SHA-256); SD-JWT (`_sd_alg` sha-256 to issue, sha-256/384/512 to verify); VC-JOSE-COSE; status-list CWT COSE algorithms | `serde_json_canonicalizer` for JCS (RFC 8785); JSON-LD and RDFC-1.0 ported (`sts_crypto::jsonld`, `sts_crypto::rdf`) rather than `json-ld` and `rdf-canon` (2026-12-22): what is signed has to be byte for byte what Node signs, safe mode refuses what it refuses there, the work one document may cost is counted, and every hash is `sts-crypto`'s. The repo's pinned contexts are compiled in, and **the closed loader fetches nothing**, as today; `zkryptium` for BBS (the IETF BBS ciphersuite), its RSA and blind-signature features off; `coset` for COSE |
| **WebAuthn** | COSE ES256/384/512, ESP256/384/512, EdDSA, Ed25519 (-19), Ed448 (-53), ES256K (-47), RS256/384/512, PS256/384/512, ML-DSA-44/65/87; RS1 only when allowed; formats packed, tpm, android-key, android-safetynet, fido-u2f, apple, compound, none; FIDO MDS3 | A port of this repository's own verifier (there is no library covering every format and the PQ algorithms), over `coset` and `ciborium` and the `sts-crypto` registry |
| **GNAP tokens and HTTP signatures** | rsa-pss-sha512, rsa-v1_5-sha256, hmac-sha256, ecdsa-p256-sha256, ecdsa-p384-sha384, ed25519, and the JWS algs; Content-Digest sha-256/512; Biscuit (Ed25519); macaroons (HMAC-SHA256); ZCAP (Ed25519Signature2020) | HTTP Message Signatures written in `sts-gnap` over `sfv` (RFC 8941 structured fields); `biscuit-auth` (the native crate the wasm build is made from); `macaroon`; ZCAP ported |
| **Passwords and KDFs** | scrypt `$scrypt$N$r$p$salt$hash` (logN 14–20, r 8, p 1, 32-byte output) for every secret; a PERSON'S password under the policy's spec (#847, #872): argon2id `$argon2id$v=19$m=…,t=…,p=…$salt$hash` or scrypt at OWASP's pairs, 2^15 r=8 p=3 by default; PBES2 at 600,000 iterations, derived off the event loop; TOTP/HOTP HMAC-SHA1/256/512; HKDF-SHA256 keyed digests; CSRF HMAC-SHA256 | `openssl` scrypt (the same output) and argon2id (OpenSSL 3.2's KDF, ported in `sts_crypto::secrets` with the policy spec's clamps and the upgrade-on-sign-in questions); `totp-rs`'s algorithm set, or the 30-line RFC 4226 over `openssl` HMAC if its parameter checks disagree with today's |
| **Envelope encryption** | `$aesgcm$2$` (AES-256-GCM, 96-bit IV, AAD = version + DEK id); `$aessiv$` (AES-256-SIV, RFC 5297); `$dekwrap$1$` (AES-256-GCM under HKDF-SHA256(KEK)); KMS wrapping in Vault transit, AWS KMS, GCP KMS, Azure Key Vault | `openssl` AES-GCM; `aes-siv` (RustCrypto) where OpenSSL's SIV is not exposed; `aws-sdk-kms` and `aws-sdk-secretsmanager` over `aws-config`'s chain, Google's `google-cloud-kms-v1` and `google-cloud-secretmanager-v1` over Application Default Credentials, `azure_security_keyvault_keys` and `_secrets` over `azure_identity` walked as JavaScript's `DefaultAzureCredential` (sts-core's `aws`, `gcp`, `azure` features, on by default; phase 3); Vault and OpenBao over `reqwest` |
| **DKIM** | rsa-sha256 (≥ 2048 bits), ed25519-sha256, relaxed/relaxed | Ported (`sts-crypto::dkim`) rather than `mail-auth`: the signature is Node's byte for byte |
| **SSH and Sigstore** | ssh-rsa, ecdsa-sha2-nistp256/384/521, ssh-ed25519; Sigstore/TUF ECDSA-SHA256, RSA PKCS#1-SHA256, Ed25519; canonical JSON; DSSE PAE | `ssh-key`; `sigstore` for the TUF client; canonical JSON, thresholds, Rekor SETs and DSSE ported (`sts-crypto::sigstore`, Node's answers both ways) |
| **TLS** | TLS 1.0–1.3 (`tls.minVersion`; 1.3-only by default); TLS 1.2 ECDHE-ECDSA/RSA-AES-GCM; TLS 1.3 AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305, AES-128-CCM, CCM-8; groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, X448, P-384, P-521, pure MLKEM512/768/1024 (`tls.pqcOnly`); signature schemes including mldsa44/65/87 and ed448; RSA and ML-DSA certificates together, chosen per client; optional client certificates; session tickets with rotation; JA4 | `openssl` with `tokio-openssl`. **`rustls` was considered and rejected for the listeners**: it has no TLS 1.0/1.1, no CCM suites, no Ed448 and no ML-DSA certificates, and any of those is an option an operator can select today. `rustls` with `aws-lc-rs` remains the outbound client where only verified TLS 1.2+ is ever offered |

**The rule for every row: a phase that ports an area ports EVERY option in its
row, or the row stays in Node.** There is no "most of the algorithms" step.

**How parity is proved (section 10.2):** a vector generator in Node writes,
for every algorithm in every row, signatures, ciphertexts, sealed values and
certificates. Rust must verify or decrypt every Node output, and Node must
verify or decrypt every Rust output. Deterministic schemes must match byte
for byte. Where a scheme is randomised, the test is cross-verification.
**The vectors are generated, never committed**: they carry private keys, and
this repository commits no key material (`tests/tools/crypto-vectors.js`
writes them into a gitignored directory or `STS_CRYPTO_VECTORS`).

**A test without its vectors or its database passes and checks nothing**, so
that a crate can be tested on any machine. A run that is to prove something
sets `STS_TEST_REQUIRE_VECTORS=1` (every file of Node's answers any test names
is there: `sts-guards`, `test_inputs.rs`, so that crate is in the run) and
`STS_TEST_REQUIRE_DATABASES=1` (a database test with no address fails:
`sts_guards::databases`, the only reader of the addresses
`STS_TEST_DATABASE_URL`, `STS_TEST_MARIADB_URL` and
`STS_TEST_SSF_DATABASE_URL`).

## 7. Libraries

| Need | Crate | Why this one |
|---|---|---|
| Async runtime, HTTP | `tokio`, `hyper`, `axum`, `tower`, `tower-http` | The standard stack; `tower` layers map one-to-one onto the Express middleware chain in `common/app.js` |
| TLS (listeners) / TLS (outbound) | `openssl` + `tokio-openssl` / `rustls` | Section 6 |
| Postgres | `sqlx` (with `PgListener` for `LISTEN`/`NOTIFY`) | Compile-time checked queries against `postgres/schema.sql` |
| The operators' SQL databases (attribute sources) | `sqlx` (Postgres, MySQL), `tiberius` (SQL Server), `oracle` (Oracle, through ODPI-C) | Today's `knex` drivers, one for one |
| LDAP server | `sts-ldap` (its own codec; `ldap3_proto` a dev-dependency only) | **Ported from node-ldapjs, not taken from `ldap3_proto`** (2026-11-14): the D11 compatible upgrade needs node-ldapjs's bytes and verdicts, and measured on `ldap-wire-node.json` the two differ in 397 cases (`sts-ldap/tests/ldap3_compare.rs`). The fork's options (`routeAnonymousBinds`, `encodeErrorMessage`, `saslMechanisms`) are `sts-ldap::front`'s behaviour. Where node-ldapjs looped for ever on a client's bytes, the fork now throws and destroys the connection (#1784), and `sts-ldap` does the same (`fault::advanced`) |
| gRPC (SPIFFE) | `tonic`, `prost`, built from the vendored `spiffe/protos/` | The standard; serves Unix sockets and TCP |
| XML | `quick-xml`, under `sts-xml` | The tokenizer only; the DOM and C14N are ours (`sts-xml`), because C14N has to match `xmldsig.js` byte for byte and libxml2's `xmlC14NExecute` does not reproduce its departures. No C library, no `unsafe`. **Every DOCTYPE is refused** — stricter than xmldom, which accepts one and resolves none of its entities; `common/validation.js` names that refusal as the one a parser that could resolve them must make |
| ASN.1, X.509, CMS | RustCrypto `der`, `x509-cert`, `cms`, `x509-ocsp`; `rasn` for Kerberos | |
| JSON Schema / OpenAPI | `jsonschema` / `utoipa` | Replaces `ajv` and the hand-built document |
| Caches | `moka` | Bounded, with TTL; the registry wraps it so every cache is still described to `/admin/caches` |
| Cron | `croner` (Rust) | The same expression grammar as the `croner` npm package used today |
| Mail | `lettre` (SMTP, STARTTLS-required or implicit TLS), `aws-sdk-sesv2`, the Azure and Gmail REST APIs over `reqwest` | |
| Logging | `tracing`, `tracing-bunyan-formatter` | Section 4.5 |
| SCIM filters | `scim_v2` or a `nom` parser | Decided in the SCIM phase against the suite |
| QR codes | `qrcode` | Server-drawn SVG, as today |
| Zip (risk datasets) | `zip` | |
| User-agent, bot detection | `woothee`; the bot list decided in the risk phase | Today's `bowser` and `isbot` |
| OpenID Connect relying party, CAEP/RISC receiver | `oidc-caep-risc` 0.3.0 (MIT, rcbj's; crates.io) | The remote PEP's reverse proxy (#1760): below |

**`oidc-caep-risc` IS THE ONE CRATE ADDED FOR A PROTOCOL RATHER THAN A
PRIMITIVE, AND IT WAS rcbj'S DECISION (#1760, D5 revised).** The reverse
proxy's `session` mechanism is the OpenID Connect relying party of the
application behind it, a confidential client, and a sign-out at the service
has to end access through CAEP/RISC on a Shared Signals poll stream. The
crate is rcbj's own confidential relying party and receiver
(github.com/rcbj/oidc-caep-risc-rust), held to iya-sts by a nightly live
run, and it does all of that: discovery, PKCE S256, `client_secret_basic`,
`client_secret_post` or `private_key_jwt`, the ID Token's signature, `iss`,
`aud`, nonce, `iat`, `typ` and `at_hash`, DPoP when the provider offers it,
a session cache, RP-initiated logout, and a `SignalsReceiver` that removes
the session a `session-revoked` names. Writing the same here would be a
second relying party for one service to keep in step with the first.
**Its costs, accepted:** it is BLOCKING (ureq), so `xacml-pep` calls it from
`spawn_blocking` and its receiver polls on a thread it spawns; it brings
RustCrypto's `rsa`, `p256`/`p384`/`p521`, `ed25519-dalek`, `ureq` and
`tiny_http` (which only its demo binary uses, and which Cargo compiles
all the same, being an ordinary dependency) into
`Cargo.lock`; its TLS is `native-tls`, which Cargo unifies with the
workspace's vendored OpenSSL (`openssl-sys` built from `openssl-src`), so
the image still needs no system library; and it writes a failed poll to
stderr, not through `sts-core::log`. It is not edited, forked or patched
here; what the proxy needs from it and it lacks is in `xacml-pep/CLAUDE.md`.

## 8. What does not change

* **Every URL, every port, every setting key and every environment variable.**
  `env/` keeps working unchanged against the Rust runtime.
* **The appconfig layers' content, and their form.** Under D11 an
  operator's `CONFIG_FILE` is the JavaScript module a 1.x install already
  has, so the Rust runtime EVALUATES it (`sts_core::appconfig`, phase 3:
  QuickJS with no I/O but the appconfig files it requires, the exports read
  back as data); a `.json` file is read as node's `require()` reads one. 29
  files — the shipped `env/*.js` and `env/*.json` and written ones in every
  form — load to Node's exports, values, refusals and warnings.
* **The error-code table and every code in it.** The 57 suite files that
  assert codes keep asserting them.
* **The protocol suite, and its language.** It stays JavaScript. A phase makes a
  `local: true` job pass and never changes its assertion to suit Rust. A crate
  may have unit tests of its own for new Rust code, but no existing test is
  converted to Rust (D6).
* **The containers seen from outside**: `iya-sts` and `xacml-pep` keep their
  names, ports, health checks and environment.

## 9. Decisions needed from the owner

| # | Decision | Recommendation |
|---|---|---|
| **D1** | **Kerberos.** Eight codec files are locked copies of the parent project's `common/krb5/`, and the parent's tests COPY `krb5_kdc`, `krb5_service`, `spnego` and their closure from this repository. | **DECIDED by the owner, 2026-10-05: the files may be modified and DECOUPLED from the parent project.** The Kerberos phase ports them to `sts-kerberos`. The parent's COPY closure was retired as an obligation on 2026-11-02 (#1280): nothing here is owed to the parent, and `krb5_kdc`, `krb5_service` and `spnego` may be converted like any other module. Interoperability is proved against a real Windows domain controller by the owner's existing compatibility tests, as well as by the protocol suite |
| **D2** | **The store across the transition.** | **Live again (owner, 2026-11-14, with D11)**: no coexistence, but the Rust runtime opens the store a 1.x Node installation left, as it is, and moves it forward only with an upgrade step (section 3) |
| **D3** | **The logging rule.** `#[tracing::instrument]` instead of hand-written Entering/Leaving lines. | **DECIDED by the owner, 2026-10-05, on one condition: the END RESULT of logging and tracing stays intact** — the same bunyan JSON lines, levels and fields, an entry and an exit line per named function at `debug`, error codes at the front of a line. `sts-core`'s logging layer formats `instrument`'s span events as `Entering NAME().` / `Leaving NAME().`, and a test holds it |
| **D4** | **One copy of the tables shared by both implementations.** | **Live again (owner, 2026-11-14, with D11)**, and mostly answered by the abstract model: the error-code and settings tables are exported from Node until the cutover, and what `models/` holds is read from `models/generated/` by both (D15) |
| **D5** | **OpenSSL as the primary crypto provider.** | Accept it (section 6) |
| **D6** | **Converting the test suites.** | **DECIDED by the owner, 2026-11-05: no test suite is converted to Rust.** This reverses the earlier recommendation to rewrite the in-process half as Rust tests. What becomes of those tests at the cutover is D12 |
| **D7** | **`/account-api`** as a second API rather than more `/admin-api` operations. | Accept it. A person acting on their own entry is a different authority from an operator acting on anyone's, and one API holding both would put that difference in a parameter |
| **D8** | **The embedded debugger.** | **DECIDED by the owner, 2026-11-05: out of scope of #444** |
| **D9** | **Where the SPAs' tokens live.** | **DECIDED by the owner, 2026-10-05, and REVERSED FOR THE CONSOLE the same day (#446)**: the console is a public client whose tokens are in the browser, in memory, bound to a non-extractable DPoP key; it is exempt from FAPI's confidential-client rule; and `adminApi.authRequired=false` is development-only. **REVERSED FOR THE PORTAL on #568 (2026-10-12)**: the same pattern, the public client `sts-user-portal`, its tokens audienced to `/account-api` (section 2) |
| **D10** | **Script on the console and portal.** | **DECIDED by the owner, 2026-10-05: `script-src 'self'` on `/admin/` and `/portal/` only**, reversing the works-without-script rule for those two surfaces (section 2) |
| **D11** | **Does "no installation survives" (section 3) still hold?** The repository is public, the version is 1.0.0, and the image is published. | ~~DECIDED by the owner, 2026-11-05: it still holds.~~ **REVERSED by the owner, 2026-11-14**: the cutover is a compatible upgrade of a running 1.x installation — its store, sealed values, settings and their aliases, APIs, error codes and configuration (section 3). It follows the 2026-11-11 rule that backwards compatibility is required from 1.0.0 on |
| **D12** | **The in-process tests at the cutover.** Nearly all of the 813 files require or start the Node service, so they cannot test Rust, and D6 rules out porting them to Rust. | **DECIDED by the owner, 2026-11-05:** they keep guarding Node until the cutover and are then removed with the modules they test. Before that, the behaviours only they cover are listed, and each that can be asserted over the wire gets a JavaScript `local: true` protocol job. The list is made in phase 2b; the jobs are not yet sized |
| **D13** | **New features during the conversion.** The server code grew by about 115,000 lines last month. Porting cannot catch up while that continues (section 11). | **DECIDED by the owner, 2026-11-05, as the planning assumption:** features freeze from the start of phase 3, except security fixes and what a release needs, and each fix lands in Node and in any Rust already ported. **OpenID certification fixes and post-quantum fixes across the subsystems continue through the freeze** (section 11) |
| **D14** | **`feature/444`: keep or restart.** | **DECIDED by the owner, 2026-11-05: keep it**, and merge `develop` into it in phase 2b (5 files conflict). All 212 of its tests pass, run without the vector and database gates, and those gates run during the merge |
| **D15** | **The abstract model as a source for Rust.** Since #1390 and #1579 (closed 2026-11-11), `models/` (about 94,000 lines of TypeSpec) is the source of the five OpenAPI documents, the directory schema and its name lists, both SQL schemas, and every protocol family's request shapes, answers, registers and error codes; the build writes `models/generated/*.json`, which the Node modules read. | **Proposed, 2026-11-14:** Rust reads the same generated files, through a crate (`sts-model`) that `build.rs` turns into types, validators and registers, as `sts-core` already does with the exported tables. The model is the contract both implementations are held to, so what Node reads from it is generated, never ported. The `tests/*_model_wire.js` jobs and the closed response models (#1353) are the oracle for it |
| **D16** | **What the port follows: a fixed release or moving `develop`.** | **Decided, 2026-12-22 (the owner): 1.2.0**, as `develop` stood at `8728ffb82`, the merge of that day, with ONE catch-up of `develop`'s later changes before the cutover (phase 10). Security fixes are the exception and are carried as they land. `develop` is not merged into `feature/444` before that catch-up. Following it at 32,000 lines a week means never arriving |
| **D17** | **Units of work (#1590) in a multi-threaded runtime.** Node's record, savepoints and wound-wait rest on one thread per worker; Rust shares one copy of the state between threads. | **Decided, 2026-12-22 (the owner): a private write set** (design B of `rust/UNITS_OF_WORK.md`). An operation's writes stay its own, are checked when it ends, stored in one database transaction and only then published. A write based on a value that has since moved is REFUSED by default; a store that settles it another way declares how. Three deliberate differences from Node, for D21's list: a commit the store could not take undoes the operation, the first operation to END wins, and an uncommitted value is never visible. A bulk operation commits in steps it declares |
| **D18** | **Which stores the cutover opens.** 1.1.x is at schema 32 and 1.2.x at 35; 1.2.0's first start also migrates data. | **Follows from D21, 2026-12-22: the store of the Node release immediately before the cutover.** An older installation goes through that release first. Rust refuses a store newer than it knows |
| **D19** | **1.2.x is supported until 2028-12-21. Does it stay Node?** | **Follows from D21, 2026-12-22: yes.** The cutover is a release of its own, so no Node line changes runtime inside its support. A security fix is written for both while both are supported |
| **D20** | **What a compiled binary does about the optional SDKs (`sdk/`, `STS_CLOUD_SDKS`), PKCS#11, OpenPGP and the native Biscuit engine.** | **Proposed:** cloud SDKs compiled in (they already are for the key providers); PKCS#11 loaded at run time inside `sts-crypto`; Biscuit's C engine linked; OpenPGP a phase 6 choice of crate |
| **D21** | **What release the cutover is.** | **Decided, 2026-12-22 (the owner, as the planning assumption): a future LTS release that IS the Rust cutover**, functionally equivalent, mostly, to whatever release came immediately before it. It adds no features of its own. "Mostly" is a list: every deliberate difference is written down and goes in its release notes, and anything not on the list is a defect. The catch-up of D16 ends at that preceding release |
| **D22** | **Threads instead of an event loop, as an operator sees it.** | **Decided, 2026-12-22 (the owner): the console gets thread-pool settings, and the monitoring pages change.** Section 4.6.1 is the proposed shape: `threads.*` settings, retired `workers.*` settings accepted and ignored, Worker pools becoming Thread pools, and no garbage collection. All of it is on D21's list of deliberate differences |
| **D23** | **The language a new test is written in.** | **Decided, 2026-12-23 (the owner). The first rule that matches decides:** (1) the test exists in JavaScript already: it stays JavaScript, never converted and never replaced by a copy in Rust (D6). (2) It can be checked from outside a running service (HTTP, LDAP, Kerberos, TLS, a browser): JavaScript, a job in `tests/protocol/`, and the same job runs against the Node and the Rust service (D6). (3) It needs Node service code loaded in the test: JavaScript, in `tests/`, removed at the cutover with the module it tests (D12). (4) It compares Node's output with Rust's: both; the vectors are shared files, and each language checks the other's output with its own code. (5) It needs Rust code that cannot be seen from outside (a function, a parser, an error path, concurrency, memory): Rust, in that crate. (6) Anything else: JavaScript. **Limits on Rust tests:** one never stands in for a protocol job: behaviour visible from outside needs the job, whatever Rust tests exist. One may check the same rule as a JavaScript test only where it tests Rust code directly, and is never the reason a JavaScript test is removed. An in-process JavaScript test goes only at the cutover, and only once what can be checked from outside has a protocol job (D12). In short: a test that does not call Rust code directly is JavaScript |

## 10. How each phase is proved

### 10.1 The suite, in every mode it runs today

A phase is finished when the suite jobs for the families it moved pass
against the Rust image (section 3.1). After the cutover, `./run-tests.sh`'s
protocol half passes in every mode (six today: memory, single-node, mariadb, cluster, cells,
fuzz) with the same job count as the Node
service had. The static surfaces are proved the same way: the suite's Selenium
jobs drive the unchanged bundles against the Rust APIs.

### 10.2 Differential tests, new

* **Crypto vectors**: every row of section 6, both directions (section 6).
* **The OpenAPI contract**: each of the four documents matches its snapshot, and
  every answer the suite receives matches its schema (section 5.2).
* **Shadow traffic, optional**: for a family whose behaviour is hard to
  enumerate (SAML, WS-*), the suite's recorded requests are replayed against
  both implementations and the responses compared after removing what is
  random (ids, timestamps, signatures, which are verified instead).

### 10.3 The security surfaces

For every row of the root `CLAUDE.md` turnstiles table, and every `mode.js`
predicate a phase moves, a test shows that the refusal happens, in the mode it
happens in today. That test is a JavaScript protocol job wherever the refusal can
be seen over the wire. Because a code is recorded and never sent, a job reads the
code from the audit row. A crate's unit test covers only what the wire cannot
show.

## 11. The phases

Re-planned 2026-12-22, replacing the plan of 2026-11-05. The work goes through
the phases in order FROM THE FIRST, because the port stood still for five weeks
while Node did not: a phase is brought back to parity before the next one is
extended. The Rust already written is kept (D14).

**What changed in the order, and why:**

* **Security drift comes before anything new.** No security fix `develop` took
  after 2026-11-15 had reached Rust.
* **Units of work, the transaction registry and the sealed audit table move into
  phase 3.** Every act in Node now runs inside a unit, so a writer ported before
  them is ported twice.
* **The policy decision moves from phase 8 to phase 4.** Sign-in and issuance ask
  it (conditional access, dynamic roles, the administrators' device rule), and
  until it is there Rust allows everything. The remote PEP's control plane,
  AuthZEN, UMA and GNAP stay in phase 8.
* **Truststores, certificate trust and foreign revocation move before sign-in**:
  certificate sign-in, `tls_client_auth` and attestation read them.
* **Phase 6b is new**: what 1.1 and 1.2 added that no phase owned.

| Phase | What it does | Done when |
|---|---|---|
| **0, 1** | Done. The remote PEP is maintained on `develop` | |
| **2a** | **Re-baseline.** Merge `develop`, regenerate every table and model crate, make the vector builders run on today's Node | The workspace compiles; every test failure is a listed drift |
| **2b** | **Security drift in ported code**: the list below | Each has a test that failed before it |
| **2c** | **The rest of the drift in `sts-core`, `sts-crypto`, `sts-pki`**: 21 predicates and waivers, RSA floors, composite signatures, ML-KEM XML encryption, hybrid passkeys, envelope v3, the signer interface an HSM needs | Vectors identical both ways |
| **3** | **Spine**: units of work (D17), the thread pools with their settings and measurements (D22), schema 35 on both databases, the transaction registry, the sealed audit table, cluster and scheduler drift, the one outbound door, script integrity, TLS | Rust and Node read each other's 1.2.x store |
| **4** | **Directory, LDAP on the wire, registers, policies in force**, truststores and certificate trust, the PDP gate, conditional access, mail | The suite sets itself up against Rust |
| **5** | **Sessions, sign-in, credentials, OAuth/OIDC, logout, `launch/`** | The unchanged console, portal and reports sign in against Rust |
| **6** | **PKI and enrollment** | Its protocol jobs pass |
| **6b** | **The additions with no phase**: self-registration, devices, OATH and Yubico tokens, PIV, OpenPGP, SSH certificates, HSM keys, account review | Their protocol jobs pass |
| **7** | **SAML, WS-Trust, WS-Federation, federation, OpenID Federation** | 61 jobs |
| **8** | **The remote PEP control plane, AuthZEN, UMA, GNAP** | 50 jobs |
| **9** | **OID4VC, SPIFFE, Kerberos, SSF, SCIM, risk, cells** | 89 jobs |
| **APIs** | Operations land with the family they call; `not_yet_ported.rs` and `sts-authn-api`'s `NOT_YET_PORTED` count what is left | Both lists are empty |
| **10** | **Catch-up (D16) and cutover** (section 3.2) | 520 jobs in six modes, and the upgrade test from 1.2.x on both databases |

Job counts are by file name in `MANIFEST.js` and approximate.

### 11.1 Phase 2b's list

Read in the Rust source on 2026-12-22 unless marked. None of it runs in
production. In this order:

1. **A replicated realm change can erase a stored setting for every process**
   (Node's STS-STORE-0174, #1824): `realm_lifecycle.rs` applies the write rules
   to a replicated value, and `persistence.rs` then shadows the stored row.
2. **A failed directory read lets a disabled account in** (#2865).
3. **A person's own `memberOf` value grants groups and roles** (#1622).
4. **SAML documents go out unsigned when signing fails** (#1865).
5. **XML signature verification trusts the document's own certificate** when the
   caller gives no key, and accepts a signature that is not on the element read.
6. **A realm's accepted-algorithm lists are not enforced for JOSE and COSE**
   (#1368).
7. JOSE `crit` ignored; the PBES2 ceiling; COSE curves not pinned; a short GCM
   tag accepted on a stored value; TUF thresholds count key ids, not keys; DKIM
   not oversigned; a duplicate certificate extension; malformed name constraints.
8. The passkey step says who holds a passkey, an unknown name answers faster
   (#2136), and the failure delay is counted per process (#1590).
9. An LDAP message has no size bound before a bind (#2220).
10. PKCE compared with `!=`; UserInfo answers for a deleted person (#2247, #2402).
11. The `/admin-api` gate's newer rules: recent sign-in, scope step-up, write
    budgets, protected fields, two-person approval (found by search, not line by
    line). The transaction half waits for phase 3.

### 11.2 The estimate

**About 540,000 Node code lines are left, near 700,000 of Rust** at the 1.3 lines
per line measured so far. The one measured rate is 2026-11-14 and 15: about
250,000 raw lines in some 25 hours, with between three and twelve agents. That
rate had vectors to work against and mostly not the suite, and at the end of it
much of what was "ported" was in a crate and not in force. So lines per day is
not progress. **Progress is counted by operations answered and by protocol jobs
passing against Rust**, and the estimate is made again from those at the end of
phase 4.

**The largest risks:** D17; a library for each less common option (OpenPGP,
Biscuit, BBS, FrodoKEM); behaviour only the in-process tests pin down (1,327 of
them now, D12); and `develop` moving faster than the port.

**Each phase is estimated again before it starts, against the credit available
then, and is not started if it cannot be finished.** A half-ported family is
worse than an unported one, and "ported" means a request to the running binary
gets the answer, not that a crate can compute it.

### 11.3 Deliberate differences in how XML and dates are read

Accepted 2026-12-22; they go on the cutover release's list (D21). A test that
meets one asserts Rust's answer and names this section.

* **Elements nest at most 512 deep** (`sts_xml::dom::MAX_DEPTH`); a deeper
  document is refused as not well-formed. Node has no bound: a walk that calls
  itself once per level throws there and is caught, and in Rust a stack that
  runs out ends the process.
* **Nothing but comments, processing instructions and white space follows the
  root element**, for every reader. In Node only `validation.js`'s `parseXml()`
  refuses it.
* **U+0085 and U+2028 stay as they are.** XML 1.0 does not make them line ends.
* **A date is read by the formats its specification names**, not by whatever
  V8's `Date.parse()` accepts.
* **The wording of a parser's own error** differs. The refusal, its status and
  its code do not.

### 11.4 A deliberate difference in a pre-authorized code

On the cutover release's list (D21) as well.

* **A pre-authorized code whose redemption could not be claimed is kept.** In
  product mode a code is redeemed by winning its claim in the shared store.
  Where the store cannot be asked, both runtimes refuse with `STS-VC-0051`.
  Node has removed the code by then, so the holder's next attempt is refused
  with `STS-OAUTH-0207` although nobody was given anything. Rust removes it
  only for whoever won it, so the holder may try again once the store answers.
  It is still redeemed once: the claim decides that, not the removal.

### 11.5 Deliberate differences in what a register takes

* **An application's certificate that is no certificate is refused**, 400 in
  both modes, wherever one is given: at its creation, and at an add, a set or
  an upload. In Node a creation keeps the text as it is.

* **An entry deleted here while the flush that wrote it was out stays
  deleted**, whatever the store merged that write with: the deletion is the
  later act, and the next flush stores it.

### 11.6 Deliberate differences in WS-Federation and SCIM Bulk

On the cutover release's list (D21) as well.

* **A WS-Federation sign-in request with a parameter given twice is refused**,
  400. In Node the values are joined into one string, which then names no
  relying party and no context anybody sent.
* **A SCIM Bulk operation that keeps losing to other writers is answered 409 by
  itself**, and the operations beside it stand. Each operation is a step of its
  own in Rust and is tried again on a conflict; RFC 7644 section 3.12 gives an
  operation no status for "try later".

### 11.7 Deliberate differences on the wire of a listener

On the cutover release's list (D21) as well.

* **A TLS 1.3 handshake without the certificate a listener requires ends with
  the `certificate_required` alert** (RFC 8446 section 6.2), so a client learns
  why. Node closes the connection without one. The connection is refused by
  both; `tests/tools/service_trust.js` takes either for the refusal.
* **An HTTP/1.0 request is answered with an HTTP/1.0 status line**, as hyper
  does it. Node writes HTTP/1.1, which RFC 9110 section 2.5 prefers; both are
  complete answers to such a client, and `sts_listener_tls_policy.js` takes
  either.
* **A ticket offered under another server name gets a full handshake.** The
  session id context names the server name, so OpenSSL does not resume it.
  For TLS 1.2 that is what RFC 6066 section 3 asks of a server: Node hears of
  the name only after OpenSSL has resumed, and closes the connection
  (STS-TLS-0052, #507), so neither answers on the resumed session. For TLS
  1.3, where RFC 8446 section 4.2.11 leaves the choice to the client, Node
  resumes. The same job takes either.

### 11.8 A deliberate difference in a listener's certificate

On the cutover release's list (D21) as well.

* **A listener cannot have an Ed448 certificate.** The setting is refused, and
  the refusal names the algorithms there are (`STS-TLS-0103`); a service set to
  one does not start. Node issues it. TLS clients that take one are few, and
  Ed25519 and the post-quantum algorithms stay.

### 11.9 A deliberate difference in what a rising risk sets off

On the cutover release's list (D21) as well.

* **A reaction to a person's risk that could not be decided is owed, not
  dropped.** The change is written with the level, in one transaction, under
  `owed` in the row's `actions` (no change of schema). It is decided
  again at the person's next standing and by the job `risk.owed-reactions`, by
  whichever node gets there, each reaction once.
* What counts as not decided: a store or policy that does not answer, a policy
  that does not load, and one that is Indeterminate where it could have been
  Permit. **A policy an administrator disabled is an answer**, as in Node:
  nothing is owed to it.
* A change is left to whoever made it for its first ten seconds: the job and
  a standing at another node pass over it, so one response is one row of the
  audit log. The job looks again within a minute.
* Of what is ended late, a session that began after the change is spared, as
  the sign-in that made the change always was.
* `reevaluate()` of conditional access gives an error where the risk could not
  be read or the sessions not ended.

### 11.10 A deliberate difference in the numbers of the audit log

On the cutover release's list (D21) as well.

* **A shared store that does not answer at the start stops the start.** Each
  node leases the numbers of its audit rows and delegations from the store, in
  blocks. Where the first block cannot be leased, Node logs it and numbers in a
  range of its own until the store answers; Rust does that only for a store
  that is lost after the start.

### 11.11 Deliberate differences in a person's own account

* **A way of signing in that a person removes on the self-service page is
  told and ends its sessions**, as on the page of each credential: the person
  gets the notice, the receivers get the credential's event, and the sessions
  the credential opened end. Node's self-service door does neither.
* **A person who ends one of their sessions there is the one who ended it.**
  The session's end names the user as its initiator; Node names the system.
* **A certificate on an attested card is given out with the card's token or
  not at all.** Where the register of hardware tokens cannot take the token,
  the request is refused with 503 and the certificate is taken back; Node
  gives the certificate out and logs that it earns no hardware claim.
* **A requested deletion removes nothing yet.** The page and the answer say
  that the account is removed after the retention period, in words both
  servers share. The Rust server disables the account and keeps the request,
  as Node does, and runs no job that removes it: that waits for the inactive
  state of an account (#3183).

### 11.12 A difference while image signatures are not verified

For as long as the Sigstore verifier is not ported (the eight
`spiffe.dockerSigstore…` settings nothing reads):

* **With `spiffe.dockerSigstoreEnabled` on, the `docker` workload attestor
  refuses a process in any container**, and with it the connection. It has no
  verifier, and an image nobody verified must not have selectors.
