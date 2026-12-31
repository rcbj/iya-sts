# CLAUDE.md — `gnap/`

**The Grant Negotiation and Authorization Protocol** (RFC 9635) and its
**resource server connections** (RFC 9767), added 2026-09-12. `docs/v1.3.x/gnap.md` is
the user-facing half; this is why it is built the way it is.

## What was asked for, and the four decisions that shaped it

rcbj asked for GNAP as a protocol subsystem with an isolated instance per trust
realm; all five RFC 9767 token formats (JWT formats through the existing JOSE
code, the others through libraries where a flexible one exists); every required
and optional feature; browser authentication through the one authn service with
an LDAP entry per person; an application object per GNAP client with GNAP as a
protocol option; positive and negative tests; a new error code subsystem;
`sts_metadata.js` registration; the Authorization Server profiles; sealed
credential attributes; Protocols → GNAP and Monitoring → GNAP console pages; and
CAEP/RISC for GNAP web applications. Asked, rcbj decided:

| Question | Decision |
|---|---|
| What seals `gnapSymmetricKey` / `gnapMacaroonKey` | the **process key-encryption key** (`keystore.seal()`), under the existing rule — sealed only when `keystore.persists()` |
| An unknown client key | **mode-gated**: development creates an application entry on first sight (`mode.autoCreates()`), product refuses `invalid_client` — **except (#1216, rcbj 2026-10-30, the default) a key whose `class_id` names a registered GNAP client listing a registered `gnapFinishUri`: an instance of that client in both modes, never skipping the page, its key never written to the entry (`classInstanceOf()`; `gnap.unregisteredInstances`)** |
| Dynamic `instance_id` records | **reused and expiring (#1221, rcbj 2026-10-30)**: `GnapStore.instanceIdFor()` DERIVES the identifier (HMAC under the `oidc-pairwise` cluster secret, label `gnap-instance-id`, over realm, application and key identity, cut to 24 and cell-stamped), so the same key at the same application rewrites one record; a record unused for `gnap.grantLifetimeS` is unknown to `instanceById()` and purged by `gnap.grant-expiry`. Until then the store only grew, one record per sign-in |
| CAEP / RISC | **GNAP sessions emit CAEP**, **GNAP web apps are scoped receivers**, **grant revocation emits CAEP** — and explicitly NOT "signals revoke grants" (**REVERSED 2026-10-03, #432** — see *Shared Signals*) |
| Where the tests live | **owned here**: `tests/*.js` in process, plus `tests/protocol/` `local: true` jobs with an independent client |

Later in the same session: remembered approvals are stored in `common/consent.ts`
as **digest tokens** (`gnap:<22 chars of base64url SHA-256 over the canonical
JSON of one access right>`) — rcbj approved that shape — and **every GNAP
endpoint validates its body against a JSON Schema and sanitises it**.

## No cryptography in this directory (#178, 2026-10-05)

**rcbj, 2026-10-05: "All crypto operations across all protocols and use
cases are to be centralized in a common module."** Nothing in `gnap/` calls
node's `crypto`. HTTP message signatures, the detached-JWS check
(`crypto.jwsSignatureValid()`), digests (`crypto.digest()`), the realm HKDF
(`crypto.hkdf()`), key import and export (`crypto.publicKeyFromJwk()`,
`publicKeyOf()`, `spkiDerOf()`) and certificate parsing
(`pki.certificateFromDer()`) are all in `common/`. A new GNAP feature that
needs a cryptographic operation adds it to `common/crypto.js` (or `pki.js`)
and calls it from here.

**The token formats' cryptography is `common/crypto.js`'s too (#453,
rcbj's decision of 2026-10-05)**: `jsonld-signatures` with the Digital
Bazaar ZCAP and Ed25519 packages, and the Biscuit engine (since #2413 this
service's own, `common/crypto_impl/biscuit/`, in C; `@biscuit-auth/
biscuit-wasm` until then), are loaded by `crypto.js` and by nothing in
`gnap/`. `crypto.js` loads each
lazily, turns the realm's keys into the library's key objects, decides the
algorithms and key sizes (`MACAROON_MIN_ROOT_KEY_BYTES`, Ed25519 for a
biscuit), and runs it: `macaroonMint()` / `macaroonImport()` /
`macaroonVerify()` / `macaroonAttenuate()`, `zcapDelegate()` /
`zcapVerifyDelegation()` / `zcapVerificationMethod()`, and `biscuitMint()` /
`biscuitAuthorize()` / `biscuitAttenuate()`. The token modules keep the
formats' grammar — the caveat grammar and access model, the capability
document and its controller documents, the Datalog and the model queries —
and hand it over as data or a callback. **What wrapping does not change**:
**the biscuit block signatures are OpenSSL's since #2413** (ASVS 5.0.0
11.2.1, rcbj 2026-12-01: "implement a custom biscuit algorithm in C code
that javascript calls"): the engine is ours and signs with EVP Ed25519 and
P-256 on node's own libcrypto. `token_biscuit.ts`'s Datalog did not change
with it, and a token either engine minted is read by the other
(`tests/biscuit_native_datalog.js`). The zcap stack has no hook for an
external signer either, except that `Ed25519Signature2020` does have one,
so that suite is handed a signer and a verifier backed by
`signRawSignature()` / `verifyRawSignature()` and the library only
canonicalises; the three JCS zcap suites stay on
`oid4vc/vc_data_integrity.ts`, which already signs through `crypto.js`.
`crypto.js`'s group A header argues the split.

**THE MACAROON CHAIN IS NODE'S OPENSSL SINCE 2026-12-01 (ASVS 5.0.0 11.2.1,
#2414, rcbj's decision).** The npm `macaroon` package computed it in sjcl's
JavaScript (and would have sealed third-party caveats with tweetnacl).
`crypto.js`'s MACAROONS section is libmacaroons' algorithm through its
`hmac()` — the key `HMAC("macaroons-key-generator", rootKey)`, then the
identifier, then each first-party caveat, each keyed by the signature
before it — and its own reader of the V2 binary layout, because it takes
the serialised bytes; `token_macaroon.ts` keeps the writer. Verification
compares through `bytesEqualConstantTime()`. No discharge binding: a
third-party caveat is refused here (STS-GNAP-0313) and by
`macaroonVerify()`. **The package is a test-only oracle in
`tests/package.json`, pinned at 3.0.4**, and `tests/macaroon_openssl.js`
holds the two to each other in both directions (minting, verifying,
attenuating, reading, every refusal), so a macaroon a resource server
already holds verifies unchanged. Its reader is stricter in one place: a
length varint above 2^32 - 1, which the package wrapped, is refused.

## The modules

Route-free libraries, each require-able from an in-process test:

| Module | What it is |
|---|---|
| ~~`gnap_sf.ts`~~, ~~`gnap_httpsig.ts`~~ | **Moved out of `gnap/` by #178 (2026-10-05)**. RFC 8941 is `common/structured_fields.ts`; RFC 9421 and RFC 9530 are `common/crypto.js` section 14, shared with the FAPI 2.0 HTTP Signatures profile at the OAuth resource servers. `tests/http_signatures.js` holds them to the RFC's vectors. The codes they raised, STS-GNAP-0200 to 0246, are retired as STS-KEYS-0107 to 0153 |
| `gnap_keys.ts` | key formats, proof method normalisation, thumbprints, the key descriptor every other module takes |
| `gnap_proof.ts` | verifies a request's proof — httpsig, mtls, jwsd, jws, and the nested proofs of a key rotation |
| `gnap_model.ts` | **the model, as the endpoints read it (#1579)**: the request schemas with `common/validation.js`'s caps put in, the zod validators of the paths, the approval page's query and `/gnap-api`'s acts, the registries, and the holding of every answer and error code — see *The documents, answers and codes are the model's* below |
| `gnap_schemas.ts` | compiles the six JSON Schemas the model renders (ajv 2020-12) and names the most useful error. Types, bounds, URI formats, and **no control character in any string**. No `required` or `enum`: those are the walker's, so a refusal names the RFC section |
| `gnap_request.ts` | `checkEnvelope()` (depth/key bounds, then the schema, then the walker) and one parser per document; its registries are the model's |
| `gnap_access.ts` | access rights: covers, intersect, the RFC 9767 token model and its presentation checks |
| `token_macaroon.ts`, `token_biscuit.ts`, `token_zcap.ts` | the three library formats |
| `gnap_tokens.ts` | the format dispatcher; the two JWT formats go through `helpers.signJwt` and `common/crypto.js` |
| `gnap_store.ts` | twelve `realms.map({ persist })` stores — grants, continuations, interactions, user codes, tokens and their value index, management handles, instances, user references, resource sets, replay. **Interaction handles and user codes are keyed by digest since #614** (`mode:<digest>`, and the code's digest), hashed inside the store's own methods so every caller passes what it minted or was shown; `handleKey()` is exported for `gnap_cells.ts`'s moved-grant record. The grant record still carries each handle and code (`interaction.modes`), because a continuation response repeats them |
| `gnap_subject.ts` | sub_ids and the `id_token` / `saml2` assertions |
| `gnap_http.ts` | the push finish, the only outbound request here, modelled on `ssf/ssf_http.ts` |
| `gnap_monitor.ts` | per-application counters (`merge: 'own'`), the `xacml_monitor.js` model |
| `gnap_signals.ts` | CAEP emission and the SSF subject scope — a web application's and, since #432, a resource server's. Since #2234 a GNAP CLIENT's stream is also held to `ssf/application_sessions.ts`'s active-session scope: a person counts while they hold a LIVE grant they approved to it (`gnap_store.ts`'s `grantsApprovedTo()`, an index on the grants), and a resource server's stream is left to `rsCovers()` |
| `gnap_revocation.ts` | what ends a grant from OUTSIDE the protocol (#432) — a sign-out, a disable, a deleted client or its key removed, a compromised device, a partner's signal — and the check at use; see *What ends a grant from outside the protocol* |
| `gnap_delegation.ts` | who may act for whom (#432 phase 1): impersonation by assertion and RFC 9767 derivation asked of #186's delegation policy, recorded in the delegation register; the subset rule and its one extension point; the actor chain and its cap — see *Delegation* below |
| `gnap_rights.ts` | each access right against the access-type catalogue and the issuance policy (#432 phases 3 and 4): well-formedness, the `issue-gnap-right` facts and verdicts, narrowing, "derivable from", the introspection view — see *Each right a policy question* below |
| `gnap_ownership.ts` | who owns the resource a right's `identifier` names (#432 phase 5): a registered resource set's `resource_owners`, or the resource server's `gnapOwnerLookupUri`, fetched under the outbound policy and cached briefly; the `issue-gnap-right` owner facts — see *Ownership and limits* below |
| `gnap_spend.ts` | a resource server's running totals of a right's limits (#432 phase 5): checked, spent atomically across the cluster, reset per interval, refunded; the `gnap.spend-purge` job. **No route calls it since #593** deleted the demonstration resource server, its one caller; it stays as the reference a resource server author is pointed at, held by `tests/gnap_limits_ownership.js` |
| `gnap_approval.ts` | who approves and how strongly signed in (#432 phase 6): the acr an approval needs and what the sign-in screen must demand, and approval by an absent resource owner on `/portal/ciba` — see *Phase 6* below |
| `gnap_grants.ts` | the engine: identifying a caller, creating, continuing, modifying and revoking grants, issuing, rotating and deriving tokens |
| `gnap_rs.ts` | introspection, registration, and judging a presented token |
| `gnap_console.ts` | the view and action layer both admin doors render (no route, no `res`, no markup) |
| `gnap_cells.ts` | which CELL serves each GNAP request (#98), and the three inter-cell operations — see *Cells* below |

Route modules: `gnap.ts` (required from `common/protocol_stack.ts`, **23d**,
after XACML and before logout), which requires `gnap_interact.ts` (the
resource-owner pages) and `gnap_admin.ts` (the two console pages), then installs
the SSF scope.

**After `admin-ui/admin`** and after `ssf/ssf` — it requires `gnap_admin.ts`,
which draws two console pages in the shell, and installs its subject scope on
`ssf/ssf_streams.ts` at require time. `mgmt-api/admin_api.ts` reaches its view
layer (`gnap_console.ts`) lazily, inside the three operations, so the management
API does not move `/gnap` ahead of itself (before #50's R1 a require moved
routes; now only `common/protocol_stack.ts`'s `register()` calls place them,
and the lazy require still keeps the view layer's load-time code where it
belongs). Requires `gnap_interact.ts` and `gnap_admin.ts` itself, so the family
is ONE require in the require order — and three `register()` calls, `gnap`,
`gnap_interact`, `gnap_admin`, in the order their routes always landed.

## Things that cost real time, and would again

* **`macaroon@3`'s `exportBinary()` is broken for V2.** `token_macaroon.ts`
  writes the V2 binary encoding itself (`encodeBinaryV2()`), and
  `tests/protocol/sts_gnap_rs.js` decodes it with a decoder of its own. The
  package is a test oracle only since #2414, and `crypto.js` reads V2
  itself (`macaroonDecodeV2()`).
* **The biscuit engine is a native addon, built only in an image**
  (`build-native.sh`, beside `peercred.c`), so a process without
  `common/crypto_impl/biscuit/biscuit.node` refuses every biscuit
  (`STS-GNAP-0321`) and mints none, and nothing else fails. Every
  authorization still runs under `LIMITS` — Datalog carried in a token is
  code a holder wrote — and the engine's time budget is checked inside rule
  matching. **The two quirks of the wasm build this file used to warn
  about are gone with it (#2413)**: its default limits answering `Timeout`
  because its clock could not be read, and its first rule-applying
  evaluation after a load coming back as a run-limit refusal whatever the
  budget (#432, which `biscuitPrime()` worked round). Neither has an
  equivalent in the native engine, and `biscuitPrime()` is gone.
  `common/crypto_impl/CLAUDE.md` has the engine's own notes.
* **`@digitalbazaar/zcap` and the jsonld-signatures stack are ESM**, loaded by
  dynamic import (in `common/crypto.js` since #453), with an **offline
  document loader**: the contexts are
  vendored and nothing is fetched. Under a JCS suite the loader serves only
  the root capability.
* **A ZCAP `invocationTarget` must be an absolute URI and an RS identifier
  usually is not.** Minting refused every zcap token for a resource server
  registered under a plain name; a non-URI audience is carried as
  `urn:gnap:rs:<id>` now. Found by `sts_gnap_rs.js`, not by the in-process
  format tests, whose audiences were all URLs.
* **The three library formats REFUSE by returning `{ ok: false }`; the JWT
  formats throw.** Both mint callers only caught a throw, so a refused mint put
  a token with no value into the store and the response. `gnap_tokens.ts`'s
  `mintedOrThrow()` turns a returned refusal into a throw.
* **The JWT formats did not validate the model and could mint nothing.** The
  library formats validate in their own `mint()`; the JWT branch signed whatever
  it was handed, and a model with `nbf: null` (a minimal bearer token) put a
  `null` claim in front of jsonwebtoken and came back as an empty value with no
  error. Validation happens in the JWT branch now, a null time is omitted, and a
  signer that produced no JWS throws. Found when the JWT formats were put through
  `tests/gnap_token_formats.js`'s matrix — issuance always sets `nbf`, so no
  over-HTTP job could have reached it.
* **`applications.updateApplication()` refuses a derived attribute.**
  `gnapMacaroonKey` is written by this service, so it goes through
  `applications.seen()` — the door the service writes what it did through —
  and never reached an entry until the RS job asked for it.
* **ajv reports every branch of an `anyOf`.** A control character inside an
  object member came back as "must be string" from the string branch of the
  same union. `validate()` names a control character whenever one was found and
  otherwise reports the deepest path.
* **SSF's gate is synchronous across twelve endpoints; GNAP's resource server
  check is async** (a zcap signature). `gnap_rs.ts` is split: `presentation()`
  is everything decidable from this service's own record of the token plus the
  key proof, and is what `ssf/ssf_auth.ts` calls; `authenticate()` adds the
  format's own verification.
* **Which refusal is 403.** Only a rights shortfall (`STS-GNAP-0308`) is
  `insufficient_scope`; deciding on the sentence made nearly every format
  refusal a 403, because they begin "the access token …".
* **`req.rawBody`.** A proof covers the exact bytes, so `common/app.js`'s text
  parser keeps them (`verify`), and `common/cors.js` lets `OPTIONS /gnap`
  continue to the discovery handler whatever it decides about the origin.
* **`/:as/gnap` matches `/admin/gnap`.** Reserved first segments fall through
  (`RESERVED_AS_NAMES`); the console route is registered later and still wins.
* **A JWT's type is its HEADER `typ`, `gnap-at+jwt` (#157, 2026-10-05).** Until
  then the header said `JWT`, `docs/v1.3.x/gnap.md` said it said `GNAP`, and
  `GnapTokens.verify()` read the PAYLOAD's `typ: GNAP` — the token register's
  private marker, the same kind as OAuth's `Bearer`. Every JWT a realm signs
  uses one key, so explicit typing (RFC 8725 section 3.11) is what tells a
  GNAP token from an ID Token or an `at+jwt`; the name is PRIVATE (RFC 9767
  registers none) and the docs say so. `verify()` holds both: the header is
  the type, and the payload marker keeps a GNAP-typed header over somebody
  else's claims out (`STS-GNAP-0343` for either).

## Delegation: who may act for whom, through #186's policy (#432 phase 1, 2026-10-03)

GNAP has two ways for a party to obtain a token about somebody else, and until
#432 neither asked anybody: a `gnapSkipInteraction` client presenting a
verified user assertion was issued tokens for that person on the flag alone,
and a resource server deriving a token (RFC 9767 section 4) needed only to be
in the original token's audience — and could then ADD any right registered for
a downstream resource server. They are Kerberos's S4U2Self and S4U2Proxy in
another protocol, so `gnap_delegation.ts` puts **#186's two questions** to the
issuance policy through `common/delegation_policy.ts`, exactly as the token
exchange, WS-Trust and the KDC do (`common/CLAUDE.md` rule 3az, `docs/v1.3.x/delegation.md`).

* **No GNAP setting decides who may act.** rcbj's #186 rule is one set of
  controls on the entries for every protocol, and GNAP is a fourth protocol
  asking the same question: `appDelegationSemantics` (impersonation must be in
  the CLIENT's set — empty is delegation only), `appAllowedToDelegateTo`,
  `appAllowedToActOnBehalfOf`, `appDelegationSubjectGroup`, `stsNotDelegated` /
  `appNotDelegated`, `delegation.protectedGroups`, a console role.
  `gnapSkipInteraction` now means what its name says — the client may skip the
  PAGE — and no longer means it may act for anybody.
* **The parties.** Impersonation: actor the client, subject the person the
  assertion names, no S (S4U2Self passes none), R each resource server the
  rights resolve to (`resourceServersFor()`) — or the client itself where they
  resolve to none, which still needs impersonation in its semantics because
  the token is presentable. Derivation: actor and S the deriving resource
  server, subject the original token's person (its client where it is about
  nobody), R each downstream resource server — or the deriving one itself, a
  narrowing the policy calls self. **One question per R**, because the policy
  issues for exactly one; the first enforced refusal is the one the client
  hears (request_denied, 0770–0781 by refusal kind).
* **THE ASSERTION MUST BE THE PRESENTING CLIENT'S (#497, every mode).** An
  ID Token's `aud`, or a SAML assertion's `Audience`, must name the client
  presenting it — its identifier or an `oauthClientId` (`gnap_subject.ts`'s
  `presenterIsAudience()`, the names passed by `createGrant()`); otherwise
  `unknown_user`, STS-GNAP-0073, before the policy is asked. RFC 9635
  section 11.13: a captured assertion presented by a client that is not its
  audience is exactly how an end user is impersonated, and section 2.4's
  case is an assertion the AS issued to the presenting client. Until #497
  only the signature, issuer and expiry were checked, so any registered
  client holding a person's ID Token could present it as its own. An ID Token
  bound to a key (`cnf.jwk`) is taken only where that key signed the grant
  request (`unprovedKey()`, 0074).
* **Enforced in product, recorded in development** — the policy's own
  `enforced`, read nowhere else; a may_act mismatch in every mode. A `may_act`
  in the presented ID Token is read only after its signature verified
  (`gnap_subject.ts`), as #186 reads one off a verified subject_token; a SAML
  assertion has none.
* **`appAllowedProtocol` is honoured as #186 honours it**: the acting
  application asks the issuance gate with GNAP's family in `issueTokens()`,
  whose `protocol-not-declared` rule refuses in product. The target's
  declaration is not read, as it is not for an RFC 8693 R.
* **The client acting as ITSELF** (no person) is not delegation: it asks
  nothing, and since #432 it explicitly releases no subject.
* **Every act is a row** on `common/delegation.js`'s register (rule 3l), types
  `gnap-impersonation` and `gnap-derivation`, protocol `GNAP` — one row per R,
  refused rows only for the R that refused — so Monitoring → Delegation, its
  filters and its map show GNAP beside the other three. Nothing on the page
  needed changing: it draws whatever protocol a row names.

**A DERIVED TOKEN IS A SUBSET OF THE ORIGINAL** (rcbj's decision 3), in every
mode (0513): the downstream-registered exception is gone, because it let any
resource server a token reached mint access nobody approved.
**`derivableBeyond()` is the ONE extension point**, FILLED BY PHASE 4: a right
of a type the access-type catalogue declares `derivableFrom` a type the
original carries (`gnap_rights.ts`'s `derivable()`), and nothing else; such a
right still goes to the issuance policy (approval `derived`) and to the
delegation question for its resource server.

**THE ACTOR CHAIN** is RFC 8693 section 4.1's `act` on the token MODEL
(`gnap_access.ts`: `{ sub, iss?, act? }`, nothing else, at most 16 deep as
input), the deriving resource server outermost over the original's chain.
**Since #526 it follows the OAuth2 token exchange's rules** (#443, #471;
`../oauth-oidc/CLAUDE.md`), rcbj's four decisions on that issue:

* **The chain begins with the original client.** The first derivation of a
  token with no `act` nests that token's client instance under the deriving
  resource server, except when they are the same party. That holds after a
  user-assertion impersonation too, because every derivation is a delegation.
  `grant_id` still names the original grant as well.
* **Every entry carries `iss`: THE GNAP AUTHORIZATION SERVER'S issuer**, the
  grant endpoint, which is the token's own `iss`. It is not the realm's OAuth
  issuer (#523). GNAP keeps its own issuer, so a GNAP JWT and an OAuth JWT
  under the realm's one JOSE key differ in `iss` as well as `typ`, and a
  resource server that checks `iss` and skips `typ` cannot take one for the
  other.
* **An actor is `urn:sts:client:<instance identifier>` in every mode**: the
  token exchange's form, which the delegation register's map already resolves
  to the application, so a GNAP chain joins an OAuth one on the map. The
  register's rows still name the application.
* **`gnap.maxDerivationDepth` counts DERIVATIONS.** The chain's foot is always
  the original client: its own entry, or the client itself where it derived
  from its own token first and no entry was added. The foot is never counted.

Every
derivation adds a link, a self one included — the deriving resource server
still holds a token about the person that is not the person's client's.
Each format carries it in its own vocabulary, and always where only the
authorization server writes, because a chain a holder could append would name
whoever it liked:

| Format | Carried as |
|---|---|
| `jwt-signed`, `jwt-encrypted` | the `act` claim, as it is |
| `macaroon` | `gnap:act=<b64url JSON>` in the AUTHORITY section, before the `gnap:access=` boundary; appended after it, refused (0316) |
| `biscuit` | `actor(i, sub)` facts in the authority block, 0 the most recent, and `actor_iss(i, iss)` beside them (#526; a fact of its own, so a check written against `actor(i, sub)` keeps working); a resource server's own attenuation block can test them |
| `zcap` | a `gnapActor` member (`@json` in the pinned GNAP context) of the capability the authorization server signs — not a second ZCAP delegation, which would need the deriving resource server's key |

Rotation and modification keep the chain (`grant.actorChain`, and the rotated
model copies `act`), introspection returns it, and `gnap.maxDerivationDepth`
(default 2: a three-tier call path) caps it in every mode (0782).

## 3bz. Each right a policy question, read against one catalogue (#432 phases 3 and 4, 2026-10-03)

Until #432 the engine decided who may be granted what in code
(`protectedAccessProblem()`, `accessProblem()` and an inline bearer check in
`createGrant()` and `modifyGrant()`), and the issuance gate was asked "an
access token for X" without ever seeing a right. Both halves are replaced;
`gnap_rights.ts`'s header argues them, what a reader needs here:

* **THE CATALOGUE IS RFC 9396'S, EXTENDED, NOT TWINNED.** An access right and
  an authorization detail share their five common fields, and resource
  applications already declared detail types (`oauthAuthorizationDetailsType`,
  `oauth-oidc/CLAUDE.md` 3am). The grammar grew in `common/applications.js`
  (`authorizationDetailsTypeOf()`'s block lists every member) and the family
  scope gained `gnap`; `authorization_details.ts`'s `conformance()` is the ONE
  reading both protocols ask. The declaring application OWNS the type: no
  separate owner member, because a second name for the resource server would
  be a second thing to get wrong. A right of a catalogued type that names no
  location is audienced to its owner (`resourceServersFor()`); one that names
  locations keeps the location reading, which the catalogue already holds to
  the owner's addresses (its `gnapResourceServerUri` counts).
* **WELL-FORMEDNESS IS NOT POLICY.** A right that does not meet its type
  (`STS-GNAP-0812`, limits `0813`/`0814`) is `invalid_request` before any
  question is asked — the 3bt line: RFC 9396's schema check stays in
  `parse()` too.
* **ONE QUESTION PER RIGHT, `issue-gnap-right`**, built by
  `xacml_request.js`'s `gnapRight()` and asked through
  `issuance_gate.checkGnapRights()` → `xacml_role_pep.ts`'s
  `decideGnapRights()` → `xacml_gnap_right_verdicts.ts` — #304's scope
  arrangement: the realm's policy first, the built-in one where it says
  nothing, refuse where neither can answer (`STS-GNAP-0816`). The built-in
  rules ARE the deleted code, in its order: bearer (`0111`, the realm's and
  the client's), protected scopes (`0719`), gnapAllowedAccess and an unknown
  reference (`0112`), then the catalogue's — an uncatalogued type in product
  (`0810`; `mode.grantsUncataloguedAccess()` is the same question for the
  pages that say which applies), `bearer: false` (`0811`), `maxLifetimeS` as
  a lifetime obligation. **No copy stays in code**: a second authority would
  be one a realm's policy could not override.
* **TWO STAGES.** `request` (creation, modification, derivation): a refusal
  answers the client, a narrowing changes what the approval page shows —
  and the page lists it (`grant.narrowed`). `issue` (`release()`): the
  approval facts exist now (`grant.approval`: `interaction`, `remembered`,
  `skipped`, `derived`), so the right is asked again; a refusal DROPS it from
  its token (audited) rather than answering a client that is not waiting,
  and the lifetime caps the token in `issueTokens()`.
* **RISK, DEVICE AND SESSION FACTS UNDER NAMES OF THEIR OWN**
  (`urn:sts:xacml:gnap:risk-*`, `device-*`, `session-*`): the issuance
  document's risk and device rules are UNTARGETED, so sending their
  attributes would make every per-right question trip them and come back
  with an obligation no right reader knows. They still decide the token as a
  whole through `gate.check()`, which is unchanged.
* **NARROWING NEVER WIDENS.** An absent dimension is unrestricted
  (`gnap_access.ts`), so taking a value off one subtracts it from what the
  catalogue lists; nothing listed, nothing left, a reference string, or a
  narrowed right failing the catalogue again is `0817`.
* **INTROSPECTION IS FILTERED PER RESOURCE SERVER** (RFC 9767 section 3.3):
  a right of a type ANOTHER resource server owns is withheld, and the
  person's claims this one's types declare (`introspectionClaims`, read
  through `claim_attributes.requestedClaimsFor()`) are added as top-level
  members. A name the response already carries — `status` among them — is
  refused when the type is declared and never overwritten.
* **`interaction`, `consentActions` AND `acr` ARE RULES TOO (phase 6)**, whose
  verdicts say who must be asked and what the approving session must meet;
  *Phase 6* below. Everything the catalogue declares is now enforced for
  GNAP.

## Ownership and limits (#432 phase 5, 2026-10-03)

**AN IDENTIFIER HAS AN OWNER, AND ONLY THE OWNER APPROVES ACCESS TO IT.**
RFC 9635 section 1.4 makes the resource owner the one who authorizes access
to a resource; until phase 5 any person signed in on the approval page could
approve a right naming somebody else's account. `gnap_ownership.ts`'s header
argues the mechanism; what a reader needs here:

* **THE RESOURCE SERVER SAYS WHO OWNS WHAT**, two ways. A registration (RFC
  9767 section 3.4) may carry `resource_owners`, this service's extension: an
  identifier the set's `access` carries, to the DN of a person or a group in
  the realm (`register()` refuses a stray identifier, STS-GNAP-0864, and a DN
  that is neither, 0865 — a typo would otherwise refuse every right naming
  the identifier for good). Or the resource server's entry declares
  `gnapOwnerLookupUri`, an https template with `{identifier}` as one whole
  path segment, answered `{"owner": "<DN>"}` or 404. The newest registration
  naming an owner wins over the lookup.
* **THE LOOKUP IS A DIALLED URL A CLIENT CAN INFLUENCE — ONLY BY THE
  IDENTIFIER.** Everything else is the administrator's, checked when written
  (`applications.ownerLookupUriProblem()`, STS-REG-0334: https, a host, no
  user, query or fragment); the identifier is percent-encoded into its
  segment with `.` encoded too, so neither `/` nor `..` leaves it; the
  request is `federation_http.fetchPublished()` — certificate verified,
  private addresses dialled and pinned in product when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address refused, no redirect, a timeout, 16 KiB — at
  most sixteen per request, and nothing in the answer is dialled. It is the
  root CLAUDE.md's sixteenth exception to "does not dial a URL a caller
  supplied".
* **A LOOKUP THAT CANNOT BE ANSWERED IS NOT "NOBODY"** (STS-GNAP-0863 from
  the policy, 0869 on the log): a resource server that declared one said
  its identifiers have owners. A 404 IS an answer: nobody owns it, and the
  right is the page's ordinary business. An identifier no resource server
  declares an owner for is not checked — most identifiers are not personal,
  and refusing them all would make `identifier` unusable; a realm wanting
  that writes a rule on `owner-known`.
* **THE DECISION IS POLICY.** `gnap_rights.ts` sends `owner-known`, `owner`,
  `owner-source`, `owner-unresolved` and — once a person is known —
  `owner-matches` with every `issue-gnap-right` question; the built-in
  rules `gnap-owner-unresolved` and `gnap-owner-mismatch` refuse, and a
  realm's own policy can allow a delegate or ask more. Matching is the
  person's own DN or DIRECT membership of the owner group (what the console
  rosters read).
* **WHERE IT IS ASKED.** The approval page, AFTER phase 6's step-up and
  before anything else — a remembered approval included — and again before
  it records an allow: `grants.approverRefusal()` puts only the disputed
  rights to the policy as this person's interaction, and a refusal is the
  page's (STS-GNAP-0862) — the grant stays pending for its owner. An
  absent owner answering on `/portal/ciba` (phase 6, `gnap_approval.ts`'s
  `answer()`) is asked the same question, after the step-up and before the
  answer is claimed, and lowers limits there with the same controls
  (`common/limits_form.ts`).
  A client that skips interaction with a verified assertion, a derivation
  and every release meet the same rule at the issue stage, where the right
  is DROPPED (audited). At creation, before anybody is known, nothing is
  refused for ownership. The lookups are made first, asynchronously
  (`rights.owners()`), because the policy question is synchronous.

**LIMITS: THE AUTHORIZATION SERVER STATES THEM, THE RESOURCE SERVER COUNTS
THEM** (rcbj's decision 2). A catalogue type's `limits` schema says a
limit's SHAPE; `common/access_limits.ts` says what its six meaningful
members mean — `amount` with its `currency`, `count`, `receiver`, an ISO
8601 repeating `interval`, a `window` — for both protocols
(`authorization_details.conformance()`'s `limits-value`: STS-GNAP-0860,
STS-OAUTH-0916). Then:

* **THE PERSON MAY LOWER, NEVER RAISE** (`AccessLimits.raised()`): a
  smaller amount or count, fewer receivers, a window no wider, an interval
  with the same start, a period no shorter and no more repetitions — a
  shorter period with the same budget is MORE spend, which is why it runs
  that way. A member removed is raised (no limit is the most of all); an
  interval cannot be added; a member this service gives no meaning cannot be
  changed. The page draws each as a control under its right, an unchanged
  value comes back byte for byte, and a raise (0866) or a lowered limit its
  schema refuses (0867) is refused.
* **NOTHING LATER RAISES ONE.** The matcher (`gnap_access.ts`) reads
  `limits` as an API member a requirement that does not name it is not asked
  about — right at a resource server, wrong for "is this within what was
  approved": a modification within an approval and a derivation each ask
  `rights.limitsRaised()`, so a right asked for without its limits goes back
  to the person (modification) or is refused (derivation, STS-GNAP-0868).
* **THE TOKEN CARRIES THEM WHERE ONLY THE AUTHORIZATION SERVER WRITES**, in
  each right of `access` — the JWT formats' claim, the macaroon's authority
  `gnap:access=`, the biscuit's `access(i, json)` plus decomposed
  `access_limit_*` authority facts a resource server's own block can test,
  the zcap's `gnapAccess` under the AS proof — and beside them the model's
  `grant`: the grant the totals are counted against (`grant_id` in a JWT,
  `gnap:grant=` in the macaroon's authority section, `grant(id)` in the
  biscuit's, `gnapGrant` in the zcap). Rotation keeps it; a DERIVED token
  carries the ORIGINAL's, so a derivation spends the same budget from
  somewhere else and is never a second one. Introspection returns the
  limits in `access` and `grant_id` (reserved from `introspectionClaims`).
* **`gnap_spend.ts` IS THE REFERENCE** for a resource server keeping the
  totals (its one caller, the demonstration resource server's `POST
  /gnap/rs/spend`, went with #593; the test peer keeps its own): per grant, type and identifier, the window, the
  interval's period, the receiver and the currency, then the totals —
  ATOMICALLY ACROSS THE CLUSTER through `cluster_counters.spendBudget()`
  (one conditional upsert in `sts_cluster_budgets`, schema version 15, no
  memory fallback, capability `gnap.limits`), or a persisted ledger on one
  process; reset at each boundary; refunded when the operation fails; 403
  `insufficient_scope` past a limit (0870). A shared store that cannot be
  asked refuses (0875). Rows outlive no grant: `gnap.spend-purge`.


`gnap_signals.ts` does three things and its header argues each: grant and
token revocation send CAEP `session-revoked` (session `gnap-grant:<id>` /
`gnap-token:<jti>`), modification sends `token-claims-change`, and the scope
installed with `ssf_streams.setSubjectScope('gnap', …)` refuses a stream owned by
a GNAP web application (a `gnap-client` with a finish URI) any subject who never
approved a grant to it. **A subject naming the stream's own application and no person is
covered (#2028)** (`namesOnlyItself()`, through `ssf_subjects.applicationIdOf()`):
`pep-policies-changed` is about the application its embedded PEP is bound to,
is sent only to that application's streams, and both rules are about people,
so it was refused on every GNAP-owned stream and a local PEP embedded in a
GNAP client never heard of a change. `tests/pep_policies_changed.js` G. `ssf/ssf.ts`'s `emitProtocolEvent()` is the delivery,
and `ssf/ssf_auth.ts`'s `gnap` scheme is how an application owns a stream as
itself.

**SIGNALS REVOKE GRANTS — REVERSED 2026-10-03 (#432, rcbj's decision 1).**
This said "Nothing listens to CAEP or RISC to revoke a grant, by decision".
The decision was made when the only signals this service received were its
OWN, played back to its own console and portal — acting on those would have
been this service obeying itself, and on a `session-revoked` about a grant it
had just revoked, a loop. Since #153 and #373 a FEDERATION PARTNER's signals
arrive, verified, about people who signed in through it; a partner saying an
account is compromised or purged, while every client that person delegated to
keeps its grant here, is the gap #432 names (gap 5). What changed, and what
did not:

* **The reaction is a rule of the `signal-response` policy**,
  `signal-revoke-grants` (`xacml/xacml_templates.ts`), because ending access
  is an authorization decision (rcbj's directive). By default a SIGN-IN
  partner's `session-revoked`, `account-disabled`, `account-purged` and
  `credential-compromise` permit it; a signals-only partner's permit nothing
  (#374's rule that its word is recorded), and this service's own receivers
  never get it.
* **It reaches GNAP AND OAuth** (decision 1): `logout.revokeGrantsOf()` ends
  the person's GNAP grants, their Grant Management grants, their OAuth tokens
  and their unredeemed codes — a selective sign-out of exactly those families,
  so it is the act `/admin/logout` performs with them ticked. A
  `session-revoked` narrows it to what was issued on the sessions that partner
  started. Sessions are not its business: ending them is the other reactions'.
* **`ssf.signalsRevokeGrants`** (on by default) turns it off — rcbj's "provide
  a flag to disable this behavior". Off, the inbox row says the reaction was
  skipped.
* **#117's rules are unchanged**: nothing acts on a SET that did not verify,
  the realm is the one the SET arrived in, development observes unless
  `ssf.actOnSignalsInDevelopment`, and the inbox row records what was done
  (`ssf/ssf_transmitters.ts`, `revokeGrants()`).
* **This file still listens to nothing.** The receiver is
  `ssf/ssf_transmitters.ts` and the end is `gnap_revocation.ts`;
  `gnap_signals.ts` only TELLS, and an end it reports carries the initiating
  entity its caller states (`grantRevoked(…, entity)`), so a partner's
  revocation says `policy` and an administrator's `admin` where both said
  `system`.
  A grant revoked by its resource owner on `/portal/gnap` or per person on
  the console sends the same `session-revoked`, through `revokeGrantBy()`.

**A RESOURCE SERVER'S STREAM (#432, lane p2b).** An entry of kind
`gnap-resource-server` that owns a stream through the same scheme hears
`session-revoked` only for `gnap-token:<jti>` and `gnap-grant:<id>` sessions
AUDIENCED TO IT (`rsCovers()`): the token's `rsIdentifiers` hold its
identifier, or its `aud` holds the identifier or one of its
`gnapResourceServerUri`s; a grant counts when any of its tokens does. Every
other event — a person's sign-on sessions, RISC, another server's tokens — is
refused, because the server is an authorized party for the tokens it may be
shown and nothing else (SSF 1.0 section 10.1). Three decisions:

* **An entry that is both a web application and a resource server takes the
  UNION** of the two rules. Each only ever narrows an unscoped stream, so the
  union is still narrower than no scope; the alternative — the intersection —
  would have a resource server that also signs people in hear nothing about
  its own tokens.
* **A revocation with no resource owner is now EMITTED**, its complex subject
  the session alone. A client acting for itself holds tokens a resource
  server is shown, and `emit()` dropped every event without a username.
  `token-claims-change` still needs a person: it is about what they granted.
  A person's stream (#336) and a web application's name a user, so neither
  takes the user-less event; an unscoped stream does, and the console's and
  portal's receivers match a GNAP session id against nothing they hold.
* **An address names a person only as a whole (2026-12-22).** `usernameOf()`
  took the part before the `@` for a username, so an event about
  bob@elsewhere.example went to the streams of applications this realm's `bob`
  had approved. `holderOf()` asks the directory whose address it is, then
  development's invented one, then the RISC register for an address that was
  theirs. `tests/gnap_signal_person.js`.
* **The scope reads the token store LAZILY** (`loadStore`), for the reason
  every other SSF require here is lazy.

## Seeing a revocation without introspection (#432, lane p2b)

RFC 9767 section 6.3's resource server that checks a token on its own had only
introspection. Each format now gets the mechanism it HAS, and none is invented:

| Format | Mechanism | Where it is |
|---|---|---|
| `jwt-signed`, `jwt-encrypted` | a Token Status List `status.status_list` claim, in the realm's ONE access-token list it shares with OAuth's RFC 9068 tokens (rcbj's decision 4) | `oauth-oidc/access_token_status.ts`, which argues the list; `gnap_tokens.ts` allocates in `mint()` |
| `biscuit` | the revoked tokens' revocation identifiers at `GET /gnap/biscuit/revocations` — **this service's own**, since no document says where a biscuit revocation list is published | `token_biscuit.ts` (read at mint), `gnap_store.ts` (`saveToken()`), `gnap.ts` |
| `macaroon`, `zcap` | **none** — introspection, or a short `gnap.accessTokenLifetimeS` and rotation; documented in `docs/v1.3.x/gnap.md`, no format invented | — |

Why each piece is where it is:

* **The index is allocated INSIDE `GnapTokens.mint()`**, after the model is
  validated and before the JWS is signed, so issuance, rotation and
  derivation — every caller of `mint()` — get one without a line of their
  own, and a token that cannot get one is not minted (the allocator's
  STS-OAUTH-0816 / 0817, logged by the caller under its own code). The module
  is loaded lazily (`loadStatusList`), because a process that only verifies
  GNAP tokens never needs the cluster claims or the codec. `status` is NOT
  part of the section 2.1 model: `modelOfClaims()` ignores it and introspection
  answers from the record.
* **The bit is computed** from the revocation register AND, for a GNAP row,
  the token record's `revoked` (reached lazily from `oauth-oidc/`): every GNAP
  JWT revocation calls `stats.revoke()`, but the register can forget a jti at
  `oauth2.maxRevokedJtis`, and GNAP's introspection reads both.
* **A biscuit's identifiers are read at MINT**, the only moment the value
  exists here (the store keeps its digest), and kept on the record as
  `revocationIds` (rotation overwrites them with the new value's, never copies
  the old). They are PUBLISHED from `saveToken()`, the one door every
  revocation of a record goes through — a client's DELETE, rotation,
  `revokeTokens()` for the client, an administrator or a sign-out (#432 p2a) —
  so a revocation added later is published without a line of its own. The
  published rows are `gnap.biscuitRevocations`, GLOBAL across cells
  (`persistence/tiers.js`) though the records are cell-tier, so a resource
  server reads one answer from any cell, and kept until the token's own `exp`.
  A biscuit whose identifiers cannot be read is not minted (`STS-GNAP-0750`):
  one this server could never publish as revoked would be accepted offline
  until it expired.
* **Discovery.** The RS-facing document gains `status_list_aggregation_endpoint`
  (draft-ietf-oauth-status-list section 9.1's name for the OAuth metadata
  member) and `biscuit_revocation_endpoint`; `/gnap/keys` gains the same two
  under `jwt` and `biscuit`. Neither is in RFC 9767 section 10's registry; a
  resource server that does not know them ignores them.

**THE `ssf` ACCESS RIGHTS ARE THIS SERVICE'S OWN PROTECTED SCOPES (#110,
2026-09-22; the profile names, #334).** `ssf.read` and `ssf.manage` (and a
name `ssf.authScopeRead` or `ssf.authScopeWrite` adds) as reference strings,
or an object of type `ssf` with those actions (no actions means both), are
granted only to a client whose APPLICATION ENTRY declares, in
`oauthAllowedScope`, scopes granting every permission the right asks for —
write includes read, so a client declaring only the write scope is granted
an unrestricted `ssf` right (`ssf/CLAUDE.md`) — the attribute the
OAuth token endpoint reads, reused rather than twinned (`gnapAllowedAccess`
already exists and is a narrowing an operator may add; this is not optional),
so there is one declared vocabulary per application whatever protocol it asks
in. `protectedAccessProblem()` refuses at grant creation and modification with
`request_denied` (`STS-GNAP-0719`), in both modes, before `accessProblem()`; the
transmitter asks again on every call (`ssf/CLAUDE.md`). The policy is
`common/scope_policy.ts`'s. Nothing else in a GNAP access right is held to it.

## What ends a grant from outside the protocol (#432 phase 2, 2026-10-03)

RFC 9635 ends a grant two ways, the client's revocation (section 5.4) and
token management (section 6.2). `logout/` never named GNAP, so a global
sign-out, an account disable and an administrator's sign-out left every grant
and token live, and nothing about an application entry or a device reached
one. `gnap_revocation.ts` is now the ONE place that decides WHICH grants an act
from outside ends, and its `endGrant()` ends each through `gnap_grants.ts`'s
`revokeGrantBy()` — the ONE function every end of a grant goes through,
whoever asks (the client's section 5.4 DELETE, the console and `/admin-api`,
the person's `/portal/gnap`, and every act below): tokens revoked
(`revokeTokens()`, here and forwarded from `gnap_grants.ts`), the grant
finalized as `revoked` (phase 7's reason), the monitor counted, an audit row,
CAEP `session-revoked` about the grant with the caller's initiating entity.
**A grant finalized as `issued` (its tokens still live, phase 7) is still
LIVE here** — `isLive()` is `revocable()` — so a sign-out or a signal ends
its tokens rather than skipping it as finished. What reaches it:

| Act | How | Notes |
|---|---|---|
| A sign-out of everything | the `gnap` family of `logout/logout.ts` | so an account disable, an administrator's sign-out, `/admin-api/logout`, risk's lockout (#226) and the cells' `revoke-subject` (#98) inherit it; `logout/CLAUDE.md` |
| A sign-out of one session | `endsWithSession` on that family | a grant approved on a session a `terminate()` ends ends with it, ticked or not; an ordinary per-session sign-out (`authn.dropSession()`) and an expiry do not — the grant was given to outlive the browser |
| `/admin/sessions` | a fourth kind of live row, `GNAP grant` | Revoke is `terminate()` of that row |
| A person disabled, on a node it has not reached | the check at use | `grantProblem()` / `tokenProblem()`: continuation (not a DELETE), rotation, derivation, presentation and introspection refuse (`0730`–`0735`); writes nothing |
| Every session of the realm ended (`POST /admin-api/sessions/end-all`) | the check at use, on `signOn`: the session the grant was approved on, and when | `sessionProblem()` refuses (`0915`) where that is before the act; a JWT token also goes on the status list. An ordinary sign-out still ends no grant |
| An application entry deleted | `applications.deleteApplication()` → `endForClient()` | found in `require.cache`, never required |
| Its `gnapKey`, `gnapKeyIdentity` or `gnapKeyReference` removed or replaced | `updateApplication()` → `endForClientKeyChange()` | only grants whose key the entry no longer names; a REFERENCE the entry still names keeps its grants (every proof is checked against what it resolves to now) |
| A key ROTATED | nothing | section 6.1.1 moves the token and the GRANT to the new key and never writes the entry, so the grant keeps the identities it was rotated from (`client.keyLineage`) and the checks accept any of them — `sts_gnap_core.js` section 9 was refused at use until it did; a mutual-TLS rotation at the authority writes `gnapKeyIdentity` through `seen()`, not the operator's door |
| A device marked compromised (#164) | `devices.ts` → `endForDeviceKeys()` | a grant whose client key's JWK, certificate (x5t#S256, for mutual TLS) or SPKI thumbprint is one of the device's keys — or, for a mutual-TLS client, whose `client.certSpki` (the key under the certificate it proved with, recorded at grant creation and at a key rotation) is; and the OAuth tokens bound to them by DPoP (`jkt`) or mutual TLS (`x5t#S256`, or the bound certificate's key, `x5tSpki`) |
| A partner's verified signal | `signal-revoke-grants` | *Shared Signals*, above |

Three things a reader would otherwise rediscover:

* **NO APPLICATION IS "DISABLED".** The registry has no such state; the
  issuance policy refusing an application stops NEW tokens and ends no grant.
  A delete or a key removed is what ends a client's grants, and an
  `ldapmodify` or an LDAP delete — doors the registry does not observe — is
  caught at the grant's next use (`0731`), not ended then and there.
* **THE CHECK AT USE WRITES NOTHING.** Two nodes finalizing one grant at use
  would send CAEP twice for one end; the act that changed the account or the
  entry is what ends the grant, once, and the check only refuses meanwhile.
  `presentation()` stays synchronous for `ssf/ssf_auth.ts`:
  `account_state.isDisabled()` and `applications.get()` are both synchronous
  reads.
* **WHERE A GRANT IS HELD IN ANOTHER CELL** (#98), a global sign-out reaches
  it through `cell_sessions.subjectTerminated()`: home tells every cell that
  holds an export of the person, and each runs the same `terminate()` — so its
  own `gnap` family ends what it holds. A grant is approved where the person's
  browser is pinned, which is a cell holding their export. An application
  entry deleted or a device compromised acts in the cell where it happened;
  another cell's grants are refused at their next use there once the entry or
  the device change reaches it.

## A person's opaque identifier is over their subject (2026-09-14), per client (2026-10-03)

`gnap_subject.ts`'s `opaqueIdFor()` HMACs the person's `urn:uuid:` subject where the
directory holds one, and the name only where it does not, and the user reference it
records keeps that subject. So a rename leaves the identifier and the reference naming
the renamed person, and a name deleted and re-created gets a different identifier while
the old reference names nobody — RFC 9635 section 3.4's "SHOULD NOT reuse" held across a
directory edit. `account` (an `acct:` URI, RFC 7565) is a name by definition and still
changes with one. `tests/stable_subject.js` D9–D10.

**So are a waiting approval and an inbound assertion** (2026-12-29).
`ownerApproval.sub` is who a request was queued for, and `isFor()` matches it
before the name. An ID Token names its `sub` (a client's own subject through
the register, `oauth2.ts`'s `personOfIdToken()`), and a SAML assertion the
person of the session in its `SessionIndex`, or of its ID where it was issued
on none (`saml/assertion_subject.ts`); where neither says, and once the
session is over, the NameID is a hint and `verified` is false. A token whose owner cannot be read is a 503
(`STS-GNAP-0914`), never `active: false`. `tests/renamed_person_sessions.js`.

**PER CLIENT OR SECTOR SINCE #432 PHASE 7.** It was one HMAC per realm, so every client
was handed the same value and any two could correlate a person by it. It is now
`oauth-oidc/pairwise_subjects.ts`'s `gnapOpaqueFor()` — OIDC Core section 8's model, in
the file that already holds it, with a label of its own (`gnap-opaque-sub`) so it can
never equal the client's OIDC pairwise `sub`:

* **always pairwise**, whatever `subject_type` the entry registers — GNAP has no member
  asking for a public opaque identifier, and `iss_sub` is the public form;
* **the sector** is the host of the entry's registered `oauthSectorIdentifierUri`, else
  the client itself. Section 8.1's other rule (the one host every redirect URI shares)
  is about redirect URIs, which a GNAP client has none of; a sector inferred from finish
  URIs would move the day one was added;
* **the user reference keeps `client` and `sector`**, and `resolveUser()` /
  `usernameFromSubId()` resolve it only for that client or a client of the same
  registered sector (the one that derives the same value). Any other client is told
  `unknown_user`, `STS-GNAP-0070`, exactly as for a value never issued — a reference that
  resolved anywhere would be the correlation handle the derivation removes. No
  migration: a reference without `client` resolves for nobody (installs are rebuilt).
  `gnap_cells.ts` still routes a reference by its digest, unchanged.
* **`iss_sub` is the `sub` the client's ID Token carries** (`pairwise_subjects.ts`'s
  `subjectFor()`, the `id_token` assertion's own mapping), and `uri` — the public
  subject — is given only to a client told the public `sub`. A pairwise client with no
  sector gets neither, rather than the public value it registered not to be given.
## Spent once across the cluster (2026-09-14, #46) — capability `gnap.once`

Every one-time value here was spent in `gnap_store.ts`'s persisted maps — once
per NODE against one store, because the maps replicate rather than share. Each
caller keeps its in-memory check first and then asks `store.spend(kind, value,
lifetimeS, usedCode)`, one `cluster/cluster_claims.js` claim in scope
`gnap.<kind>`; `gnap_store.ts` provides the capability.

| Value | Where it is spent | Refused |
|---|---|---|
| continuation access token | `continueGrant()`, after the caller's proof | `invalid_continuation` 401, `STS-GNAP-0710` |
| interaction reference | `continueAccepted()` | `invalid_interaction`, `0711` |
| redirect / app start link | `startMode()` in `gnap_interact.ts` | page 400, `0712` |
| user code (both modes of a grant, one claim) | `POST /gnap/code` | page 400, `0713` |
| token management access token | `manageVerified()`, after the proof | `invalid_rotation` / `invalid_request` 401, `0714` |
| key proof (httpsig nonce, JWS) | `proof.verifyRequestOnce()` / `spendProof()` | the caller's proof refusal, `0715` |
| the resource owner's DECISION on one interaction (2026-09-14) | `claimDecision()` in `gnap_interact.ts`, before `grants.decide()` on `POST /gnap/approve/:id` and the remembered approval, and before the cancelled sign-in's finish | page 400, `0717` |

A store that cannot be asked refuses with `STS-GNAP-0716`. What is decided:

* **A DECISION IS CLAIMED PER INTERACTION** (grant id and approval id, for the
  interaction's lifetime): `activeForInteraction()` reads `interaction.decided`
  off a REPLICATED grant, so two answers to one approval page — a double
  submit, or the form posted to two nodes — each recorded a decision and
  enacted the finish method, and the grant kept whichever write landed last. A
  decision that then throws gives its claim back; one that completes keeps it.

* **A CONTINUATION OR MANAGEMENT TOKEN'S CLAIM IS GIVEN BACK WHEN THE TOKEN IS
  STILL LIVE AFTERWARDS** (`store.grantByContinuation()` /
  `tokenByManagement()` still answer). Every accepted continuation rotates or
  drops its token, so a refusal that did neither — a malformed body, a wrong
  state — left it usable here and must leave it usable on every node. The test
  is the store's own answer, so it cannot drift from what rotation does.
* **AND GIVEN BACK WHEN THE OPERATION IS ROLLED BACK** (#1590):
  `store.unspendOnRollback(handle)`, after every claim that guards a change
  to the grant (a start link, a user code, a decision on the page or the
  portal, the questions a modification ends, a continuation, an interaction reference). The grant is undone, so
  it waits again, and the claim must not stop the next answer
  (`cluster/CLAUDE.md`, the claims).
* **The replay cache's cluster half is at the ASYNC BOUNDARY.**
  `store.remember()` stays synchronous and first, deep inside a synchronous
  verification; the keys it remembered are collected on the context
  (`noteReplayKey()`), returned as `replayKeys`, and spent by
  `verifyRequestOnce()`, which every acting caller awaits — so `identifyCaller()`,
  `continuationCaller()`, `introspect()` and `register()` became asynchronous.
  `presentation()` stays synchronous because `ssf/ssf_auth.ts` calls it that
  way; `authenticate()` spends its keys. **The SSF gate's GNAP scheme spends
  them ahead of the handler**: `ssf/ssf_cluster.ts`'s `spendGnapProof` route
  middleware runs `presentation()` and the spend, and `ssf_auth.js` reads the
  result (`STS-SSF-0099` where a shared store has no spend) — `ssf/CLAUDE.md`
  carries it.
* Lifetimes: a key proof `2 × gnap.signatureMaxAgeS`, an interaction value its
  `expiresAt`, a token with no expiry of its own a day — past every replication
  delay, including the ten minutes the change log waits for a late commit — each
  plus 60 s of clock disagreement.

`tests/cluster_single_use_protocols.js` section 3 drives a real grant over HTTP
in process: a continuation refused without rotating gives its claim back, a
node still holding a rotated token or a followed start link refuses it, the
empty-store control accepts, and a proof another node accepted is refused.

## The monitor reads the store once (#352, 2026-09-29)

`/admin/gnap/monitor` asked `store.listGrants()` — which copies and sorts every
grant — and filtered `listTokens()` once PER APPLICATION, so the page cost
applications × (grants + tokens). It groups both once per request, grants by
`client.identifier` and live tokens (not revoked, not past `exp`) by
`instanceId`, into two Maps, and each row reads its own bucket: the same
filters over the same records, so the same rows. The totals still sum every
row's counters, which are the monitor's own and cost nothing to read.
`tests/certificate_listing_bounds.js` counts the store calls against two
hundred applications and compares every row with the per-application filters.

## Phase 7 of #432: what a person sees, subject release, and how a grant ends (2026-10-03)

**One person's grants are one view with three doors.** `gnap_console.ts`'s
`personGrantsView()` — every grant whose `ro` is the person, with its rights (a
`limits` member included), its tokens (label, format, expiry, state — never a value),
its lifetime and why it ended — is drawn by the GNAP grants tab of `/admin/users`
(`admin-ui/admin.ts`, `userGnapGrantsSection()`), carried as `gnapGrants` by
`GET /admin-api/users?user=` (`admin-core/admin_views.ts`, lazily, GNAP being 23d), and
drawn by the person's own `/portal/gnap` (`portal/portal_gnap.ts`, whose header argues a
page of its own over a section of `/portal/consents`). **Revoking is one function**,
`gnap_grants.ts`'s `revokeGrantBy(grant, { by, actor, via, req })` — the client's DELETE,
`revoke-grant` from the console and the API, and the portal's `revokeOwnGrant()` — so
tokens, finalization, monitor, audit and CAEP cannot differ by door. The console's
per-person form and the API name the person too (`user`), and a grant whose resource
owner is somebody else is refused, `STS-GNAP-0792`; the portal's form names only a
grant, checked against the session's person (`STS-PORTAL-0163`). **Cells (#98)**: a
grant moves to its resource owner's home before approval and the person's browser is
pinned there, so the list is normally complete; exception (3) of *Cells* below (an
instance and a person homed apart) leaves a grant in the instance's cell, and it is not
listed — the view returns `cells: { multiCell, complete: false, note }` and every door
says so rather than presenting a partial list as the whole. Asking every cell was
weighed and not built: it is one more inter-cell operation for a case the move already
makes rare, and the grant is listed and revoked in the cell that holds it.

**Every finalized grant records why** — `grant.finalization = { reason, at, note }`
through `finalize()` only, with a `gnap.grant.finalize` audit row. `issued` (released,
nothing more can be asked — section 1.5's Approved -> Finalized, reached when
`gnap.continueAfterApproval` is off), `revoked`, `rejected` (refused at creation, too
many polls, an interaction reference out of turn, or a grant left to expire after a
no — `lastDenial`), `expired`. **`issued` is the one reason whose tokens stay live**:
`gnap_rs.ts`'s `liveProblem()` and a rotation (`STS-GNAP-0154`) refuse a finalized
grant's tokens for every other reason, as they did for every finalized grant before,
and the store keeps an `issued` grant a day past its lifetime so its tokens never name
a grant that is gone.

**The grant has a lifetime of its own**, `gnap.grantLifetimeS` (a day, the refresh
token's figure), fixed on the grant when it is made. Past it a continuation or
modification is `STS-GNAP-0790`, a rotation `STS-GNAP-0791` (read off the token record
too, so a pruned grant cannot be outlived), and no token is minted with an `exp` past
it. **`gnap.grant-expiry`** (cluster, realm, five minutes) finalizes a grant nobody
touches, so the console and the portal never show an expired grant as approved; the
opportunistic prune still deletes rows later.

**Subject information is released once, on an authorization.** `grant.subjectAuthorizedBy`
is `'interaction'` (set by `decide()` when the person left "Who you are" ticked) or
`'delegation'` (set in `createGrant()`'s trusted path, where a client presents a verified
assertion about a person — **the branch #432 phase 1 puts behind
`delegation_policy.ts`'s decide(); this flag names that decision and phase 1 must keep
setting it only when the decision allowed the act**). `release()` releases nothing
without one (`STS-GNAP-0793`), and the flag is SPENT by the release — cleared, with
`subjectReleasedAt` / `subjectReleasedBy` recorded — so a continuation after approval,
a modification within it, a rotation or a derivation never sends it again; a
modification that asks for the subject is not within the approval and goes back to the
person.

**`class_id` and `display` never raise trust** (section 2.3: self-declared; "the
pre-registered values MUST take precedence"). Audited 2026-10-03: no reader decides on
either — `gnapSkipInteraction`, `gnapAllowedAccess`, the issuance gate and the format
choice all read the ENTRY. Two things were wrong and are fixed: the development
auto-create COPIED them into `gnapClassId`, `gnapDisplayUri`, `gnapLogoUri` and the
entry's name, so from the client's second request its own claims were the "registered"
values; it now writes the key only. And the approval page drew a declared name as this
service's word: `displayOf()` marks every member taken from the request (`declared`),
the page says "as it describes itself" beside it and draws no self-declared logo, and
`classIdDeclared` marks a declared class. **Instance attestation (#229's
`client_attestation.ts`) is out of scope** — the plan calls it optional — so a class is
never more than a hint.

**`too_fast` was already enforced** (`continueAccepted()`, `STS-GNAP-0133`, with a
continuation to use later) on every continuation, a poll, an interaction reference and a
modification alike, separately from `gnap.maxPolls` (`too_many_attempts`,
`STS-GNAP-0136`). Phase 7 added only its in-process test.

## Phase 6 of #432: who must be asked, how strongly, and approval by an absent owner (2026-10-03)

`gnapSkipInteraction` was all or nothing, the catalogue's `interaction`,
`consentActions` and `acr` were facts nothing read, and a request naming
somebody other than the person at the page was refused unless
`gnap.allowCrossUser` let WHOEVER signed in approve it. `gnap_approval.ts`'s
header argues the design; what a reader needs here:

* **THE CATALOGUE'S DECLARATIONS ARE POLICY, AND THE ENGINE HONOURS THE
  VERDICT.** Four built-in Permits of the `issue-gnap-right` question
  (`xacml_templates.ts`: `gnap-type-interaction-never`, `-always`,
  `gnap-type-consent-action`, `gnap-type-acr`) carry two new members of the
  gnap-right obligation, `INTERACTION` (none, skippable, always) and
  `REQUIRED_ACR`. The reader keeps the most demanding interaction and every
  acr, so a realm's own rule TIGHTENS — `always` for a client class, an acr
  for an action — by adding an obligation, never by editing a built-in one;
  an interaction word nobody knows reads as `always`. `gnap_rights.ts`'s
  `judge()` aggregates the kept rights into the grant's `requirement`
  (`interaction`, `acr`, `always`, and `byRight` keyed as the page numbers
  its checkboxes). No verdict stating an interaction is `skippable`: the
  rule before #432, so a realm whose policy says nothing about it behaves as
  it did.
* **THE CLIENT FLAG MEANS "MAY SKIP WHERE EVERY RIGHT ALLOWS IT"**
  (`gnap_grants.ts`'s `skipVerdict()`): `always` — by the type or a consent
  action, and a right naming NO actions names every action, consent ones
  included — needs the page whoever asks (`STS-GNAP-0892` when a trusted
  client then offers no interaction); `skippable` is skipped by a trusted
  client; `none` (every right of a `never` type) is issued to ANY client,
  but only as itself — a request naming a person or asking who they are is
  about that person, which only the person or a trusted client's delegation
  decision (phase 1) authorizes.
* **A REMEMBERED APPROVAL IS NOT INTERACTION FOR `always`**, and neither is
  `gnap.consentRequired` off: `rememberedFor()` answers no and the person
  sees the page again. The choice was weighed: a remembered approval is a
  person's earlier yes to the same rights, which is exactly what "always"
  declares insufficient — a type that could be remembered past would be
  `default` with a different name. The type's declaration is the more
  specific decision, so it wins over the realm setting too.
* **THE ISSUE STAGE HOLDS THE ENGINE TO IT** as defence in depth: an `always`
  right approved by skipping or remembering is dropped from its token
  (`STS-GNAP-0890`), and one whose acr the approving session does not meet
  (`STS-GNAP-0891`). Neither should be reachable through the engine's own
  paths; a new path that reaches one is caught and audited rather than
  issued.
* **STEP-UP BEFORE THE PAGE (rule 3an).** `gnap_interact.ts`'s
  `beforeApproval()` holds the sign-on session to EVERY acr the requested
  rights need — not RFC 9470's preference list, because a page approving
  two rights approves both — sends a short session to the sign-in screen
  once with `step_up.ts`'s demand (the sign-in service then offers what the
  realm's authentication policy, rule 3bd, allows), and refuses
  `request_denied` (`STS-GNAP-0899`, recorded as the decision, the finish
  enacted) when it comes back short. The return marker
  (`step_up_honoured=1`) is forgeable for `jar_prompt_honoured`'s reason and
  with its bound: forging it only gets the refusal sooner. The form's POST
  is held to the TICKED rights' acr and sent back to the page if short.
  `grant.ro.acr` records the session's acr; the issue stage asks again.
* **NO SESSION, NO ACR.** A skip with an acr required is impossible
  (`STS-GNAP-0893` without interaction; with it, the page steps up). An
  assertion's own `acr` is not taken as the session: it is a statement
  about a sign-in elsewhere, presented by the client that wants the token.
  A DERIVATION is held to the session the ORIGINAL grant was approved on
  (`STS-GNAP-0896`; `grant.ro.acr` is carried over), and a right beyond the
  original — the catalogue's `derivableFrom` — of a type needing its owner
  is refused (`STS-GNAP-0895`): nobody ever saw it.
* **APPROVAL BY AN ABSENT OWNER (RFC 9635 sections 1.4, 2.4), behind
  `gnap.ownerApproval`, OFF by default** (CIBA's rule: a new way in is
  something a realm turns on). A request offering no interaction whose
  `user` names a person, or one whose page is reached by somebody else
  (`forwardToOwner()`, before the page is drawn), WAITS for that person
  (`grant.ownerApproval`) on `/portal/ciba`, with a mail notice
  (`mail_uses.ts`'s `accessRequested()`, a declinable notification); the
  client polls, the wait stretched so `gnap.maxPolls` covers
  `gnap.ownerApprovalLifetimeS`, `too_fast` as everywhere. The owner
  approves with the page's checkboxes and the page's step-up (through the
  portal's own sign-in with the acr values), once across the cluster
  (`owner-decision` claim, `0717`); the grant records `approval: 'owner'`, a
  new value of the policy's approval fact. Unanswered in time it is
  finalized `rejected` (`STS-GNAP-0894` at the next poll; the expiry job
  likewise). Bounded per person (`gnap.ownerApprovalMaxPending`,
  `STS-GNAP-0897`); a name the directory does not hold is `unknown_user`
  (`STS-GNAP-0901`), because a `sub_ids` email or account names a login
  without asking whether anybody has it. No remembered approval answers a
  waiting grant: nobody is present, and answering from the register would
  be issuing about a person with nobody asked.
* **`gnap.allowCrossUser` IS GONE**, with no shim. With owner approval off a
  different person's approval is `unknown_user` (section 2.4's SHOULD).
* **CELLS (#98).** `gnap_cells.ts` already relays a request naming a person
  to their home cell, so a waiting grant is made where their portal is. The
  one exception — an instance identifier held elsewhere (*Cells*, exception
  3) — is REFUSED (`STS-GNAP-0898`) rather than queued where the owner's
  portal could never list it. A grant forwarded from the page was made in
  the cell the person at the page is pinned to; if the named owner is homed
  elsewhere, the same check refuses it, recorded as the decision.
* **AND RFC 9396 HOLDS THE SAME acr**, because the catalogue is one: the
  OAuth authorization endpoint requires every detail type's acr beside
  `acr_values`, steps up once and refuses `unmet_authentication_requirements`
  (`STS-OAUTH-0936`), and the token funnel refuses a detail whose acr the
  grant's authentication does not meet (`STS-OAUTH-0937`) —
  `oauth-oidc/CLAUDE.md` 3am. `interaction` and `consentActions` need
  nothing there: the consent screen asks for every detail every time.

## `interact.acr`: `phr` and `phrh` on one interaction (#738)

RFC 9635 has no field for the two OpenID Connect EAP classes. A grant
request names them on **`interact.acr`**, the short names **`phr`** and
**`phrh`** (not the EAP URIs `signInFor()` compares). A string or an
array; empties dropped. `gnap_request.ts`'s `interactAcrDemand()` is the
one classification, the same three lines as `StepUp.phishingClassFor()`
for a list of only those names. `gnap_approval.ts`'s header argues it.

* **ABSENT, OR ANY OTHER TOKEN, AND THE GRANT IS UNCHANGED.** A mixed
  list is kept on the request so it is visible, and it is not a demand:
  something else in the list can answer, the way a SAML class list that
  names another class forces nothing here. No new flag, and a trusted
  client's skip stands.
* **ONLY `phrh`** forces a key and `phishingClass` `phrh` (the passkey
  step offers keys that can earn it). **`phr`, or `phr` with `phrh`**,
  forces a key and `phishingClass` `''`: either class answers, and a
  synced key still earns `phr`. The floor only is required — `phrh`, or
  else `phr`, which a hardware key also meets — because a catalogue acr
  is each mandatory and listing both would make both mandatory.
* **ONE TRIP, THEN REFUSE.** The approval page's existing step-up
  (`step_up_honoured=1`) carries the class. No second loop. Still unmet
  when the person comes back, `request_denied` and **`STS-GNAP-0905`**
  (recorded, never sent). A catalogue acr unmet on that same return is
  0905 when the class is still unmet; a catalogue-only shortfall stays
  `STS-GNAP-0899`. The first sign-in, when there is no session yet, does
  not set the return marker: that marker covers every shortfall.
* **A SKIP CANNOT EARN IT.** No session exists to meet the class, so a
  trusted client is not issued the grant (`STS-GNAP-0893` when it offers
  no interaction; with interaction, the page). 0905 is only the refusal
  after the trip.
* **THE XACML FACT** is the existing
  `urn:sts:xacml:phishing-resistance`. The issuance gate computes it
  from the session, and only for a browser kind. GNAP access-token
  issuance passes that session and does not pass a `phishingResistance`
  argument: the gate does not read one. OAuth's token issuance passes
  the same. A SAML subject assertion is a browser kind, so that check
  already gets the fact from the session it is given.

## The interaction pages are a static surface (#578, 2026-10-12)

#569 converts every page a person reads into a static application on
#570's foundation (`common/CLAUDE.md` 3cl), and GNAP's interaction is one
ticket of it. `gnap_interact.ts`'s header argues the design; what a reader
needs here:

* **WHAT A PERSON READS IS DRAWN IN THE BROWSER**: the user code page, the
  approval page, and what is said after (`done`, `sent`, a refusal), by
  `/gnap/interaction.js` (`web_gnap_interact.ts` over
  `web_gnap_interact_pages.ts` and `web_gnap_interact_views.ts`, the
  `bundle_surface` "GNAP's interaction pages") from `/gnap-api`, in the
  browser's language from the `gnap` catalogs #539 wrote. **A refusal too
  since #2006**: `/gnap-api` answers `errors` in English with `messages`
  beside them (`refusals.gnap.*`, declared in `models/gnap/gnap.tsp`), and a
  `problem` view carries `headingMessage` and `detailMessage`; a library's
  plain text (a validation detail, the rate limiter's, `LimitsForm`'s why)
  is drawn as sent.
  **Script is required**: the shell's `<noscript>` says so.
* **A RIGHT'S DESCRIPTION RIDES ON THE APPROVAL VIEW (#1329).**
  `rightFacts()` attaches `description` and `descriptions`, and the browser
  picks with `WebLocalized`. GNAP does not load the consent catalogs. An
  access type's translation is the type-kind rows of the application that
  declares it.
* **WHAT A CLIENT INSTANCE SEES DID NOT CHANGE** (#569's rule): the start
  modes' 303 and their 400 refusals (the shell now, with the code and the
  status it always had), and every finish through
  `grants.finishInteraction()`. The approval page's GET still answers each
  redirect it answered — the sign-in screen, a step-up, the finish after a
  cancelled sign-in or a remembered approval, a grant forwarded to its owner
  — and answers the shell only where it drew the page. **An answer on
  `/gnap-api` sends the browser to the finish URI by `location`**, the same
  address with the same `hash` and `interact_ref` the 303 named.
* **A PAGE THAT ONLY SAYS SOMETHING** is the shell with its view in
  `data-sts-state` (`kerberos/spnego_authn.ts`'s arrangement, #575): the
  state exists only on that response.
* **ITS OWN SURFACE AND API, NOT THE SIGN-IN SURFACE'S.** The paths are the
  `gnap` hosted application's (#472), possibly on a listener of its own,
  where a shell could neither load `/authn/signin.js` nor call `/authn-api`
  under `script-src 'self'` / `connect-src 'self'`; and an approval is
  placed by its interaction handle (`/gnap-api/approve` an `artifact` row
  like `/gnap/approve`, `/gnap-api/code` the handler's, as `/gnap/code`),
  where `/authn-api` is placed by a login name. `/gnap-api` is in the `gnap`
  application's prefixes.
* **THE SESSION IS THE `sts_session` COOKIE** (#569's decision 3), no token.
  An act is bound as `/authn-api`'s are (#571): JSON (0410), an `Origin`
  this service answers on (0411), `X-CSRF-Token` = `websecurity.tokenFor()`
  of the cookie's session (0412) — `/gnap/code` and `/gnap/approve` are on
  `authn.ts`'s `ARRIVAL_PATHS`, so the shell mints the cookie. A request a
  peer cell relayed (`req.stsCellRelay`) was bound where it arrived.
* **THE OPERATIONS**: `GET /gnap-api` (the index, each operation with the
  control it `mirrors`), `GET|POST /gnap-api/code`, `GET|POST
  /gnap-api/approve/{id}`. The view is facts (`approvalView()`): the client
  as registered and as declared, each right as the request's own with its
  limits and the rows (`AccessLimits.rows()`) the browser draws their
  controls from (`common/web_limits_form.ts`, the consent screen's drawing
  since #576), what was narrowed, the subject asked for, the finish. Where
  the page's GET has a redirect to answer first, a view or an act answers
  `next: page` and the page's own address. A refusal that leaves the page
  standing (a stale token, a raised limit) is `{ ok: false, errors }` and
  the page is drawn again; one that ends it carries a `problem` view. `POST
  /gnap/code` and `POST /gnap/approve/{id}` are gone; STS-GNAP-0407 (the
  form's CSRF check) is retired.
* **TRANSACTION REPLAY PROTECTION (#2447).** Five doors:
  `POST /gnap-api/transactions`, `/transactions/status`,
  `/transactions/revoke`, `/transactions/probe` and
  `/transactions/probe-navigation`. `models/generated/openapi.gnap.json`
  is generated and is not served. `GET /gnap-api` stays the hand-built
  index and carries `transaction`, set on the probes and, since #2491,
  on `enterUserCode` and `answerApproval` (`gnap.tsp` models both). The
  caller is the resource owner's sign-on session from the cookie
  (`AuthnTransactions.cookieCaller()`), read after the CSRF binding.
  `redeemAct()` redeems after the body is accepted and, for an approval,
  after the ownership check and before `claimDecision`, so a double
  submit of one answer is a replay. The page asks for an identifier for
  every call the index marks. A transaction
  answer is held as `gnap-api-transaction`.
* **THE PORTAL'S GNAP PAGES ARE NOT THESE**: `/portal/gnap` and the absent
  owner's `/portal/ciba` are the portal's (#568), over `/account-api`.

## Custom claims on the access-token JWT (#1250)

The two JWT formats carry an application's `gnap_access_token` rows
(`gnapClaimsAccessToken`, the GNAP configuration tab's Custom claims
section). `claimsOf()` asks `admin_stats.configuredJwtClaims()`, which reads
those rows and not the groups claim, the roles claim or the ticked
catalogue, then assigns the protocol claims over them. A name the payload
sets itself wins, including when that member is absent. Macaroon, biscuit
and zcap do not call it. A read that throws is logged as `STS-GNAP-0908`
and the token is still minted. `modelOfClaims()` does not read the extras
back. Reserved names are the JWT list plus `access`, `flags`, `label` and
`grant_id`. `username` is reserved; `uid` is not.

## Error codes

`STS-GNAP-NNNN`, registered in `common/error_codes.js`:

| Range | Where |
|---|---|
| 0001–0199 | keys, request walkers, subjects (0073: a user assertion issued to another client, #497), the grant engine, the routes |
| 0200–0299 | HTTP message signatures, Content-Digest, proofs |
| 0300–0399 | access rights and the token formats |
| 0400–0499 | the resource-owner pages; 0410–0412 an act on `/gnap-api` refused at its binding (#578) |
| 0500–0599 | the RS-facing endpoints (0547: introspection answered inactive, recorded on the audit and not sent; a more specific code is kept when the token's owner, client or agent delegation already named one), and the demonstration resource server (0550–0553, retired by #593) |
| 0600–0649 | the push finish |
| 0650–0699 | the console, the monitor, application entries |
| 0700–0709 | signals |
| 0710–0719 | single-use values spent across the cluster (#46) |
| 0720 | the push finish's transport: `gnap.pushSkipTlsVerification` ignored in product (#171) |
| 0730–0749 | what ends a grant from outside the protocol, and the check at use (#432) |
| 0750–0769 | revocation a resource server sees without introspection (#432 p2b): 0750 a biscuit minted with no readable revocation identifiers, 0751 the revoked-biscuit list could not be built, 0752 that list forgot live revocations at `oauth2.maxRevokedJtis`. The access-token list's own codes are `STS-OAUTH-0816`–`0820` |
| 0770–0789 | delegation (#432 phase 1): 0770–0775 impersonation by assertion, 0776–0781 derivation, one per refusal kind of the policy (relationship, protected subject, semantics, authority, may_act, a realm's policy); 0782 the depth cap |
| 0790–0809 | #432 phase 7: the grant lifetime (0790, 0791), the per-person revoke (0792), subject information with no authorization (0793) |
| 0810–0817 | #432 phases 3 and 4: an uncatalogued type in product (0810), a type refusing bearer (0811), a right not meeting its catalogue entry (0812) or its limits (0813, 0814), a verdict nobody knows (0815), no verdict at all (0816), narrowed to nothing (0817) |
| 0860–0877 | #432 phase 5: unreadable limits (0860); the owner policy (0861 a non-owner, 0863 an unanswered lookup); the approval page refusing a non-owner (0862), a raised limit (0866) or a lowered one its schema refuses (0867); a registration's owners (0864, 0865); a derivation raising a limit (0868); a lookup failing (0869); `gnap_spend.ts`'s spend (0870 over a limit, 0871 outside the window or interval, 0872 the receiver, 0873 the currency, 0874 an unreadable body, 0875 the store, 0876 a failed operation refunded — retired with the demonstration resource server by #593 — 0877 a refund that could not be made) |
| 0890–0901 | #432 phase 6: a right dropped at issue for an approval without the page (0890) or short of its acr (0891); a trusted client that must interact (0892) or has no session for an acr (0893); an absent owner's time run out (0894); a derivation beyond the original needing its owner (0895) or short of the original's acr (0896); the owner's queue full (0897), the owner homed in another cell (0898), an unmet step-up (0899), the notice not queued (0900), an unknown owner (0901) |
| 0902–0904 | #496, #505 and #593: an unregistered application in product (0902), a location naming no registered resource server in product (0903), an access token request naming no resource server at all, in every mode (0904) — see *A token for nobody in particular* below |
| 0905 | #738: `interact.acr` of only `phr` and/or `phrh` was unmet after the one interaction (`request_denied`). A skip that never starts that interaction stays 0893 |
| 0908 | #1250: the custom claims configured for an access-token JWT could not be read. The token is still minted, without them |
| 0910–0911 | #1579: an answer that is not its model's (0910), an error code the model does not declare (0911). Recorded only; the answer is sent unchanged |

`tests/error_codes.js` carries `gnapError(res`, `interactionError(res` and
`apiRefusal(res` as failure patterns.

## Tests

| File | What it holds |
|---|---|
| `tests/http_signatures.js` | RFC 9421 / 9530 / 8941, including the Appendix B and section 2.4 vectors (it was `tests/gnap_httpsig.js` until #178) |
| `tests/gnap_token_formats.js` | one matrix over all five formats (the JWT two through an adapter), and attenuation for the three that attenuate; since #432 the full model carries a two-link `act` chain every format round-trips, an `act` appended to a macaroon by a holder is refused (0316), and the chain's grammar; since phase 5 a right with every kind of limit and the model's `grant` round-trip too |
| `tests/gnap_model_wire.js` | #1579: what every GNAP endpoint answers — discovery, the grant endpoint's answers and refusals, continuation, token management, introspection, registration, the start modes and `/gnap-api` — in development and product mode, byte for byte against `gnap_model_wire.snapshot.json`, recorded from the hand-written schemas before the switch; and no answer of that conversation recorded a model gap |
| `tests/model_gnap.js` | #1579: the build's refusals (a TypeSpec copy broken one way at a time, and the generated table), no JSON Schema, zod object or registry left written in `gnap/`, the recorded answers and error codes held to the model, and the holding itself |
| `tests/gnap_request.js` | which layer refuses what — the schemas, control characters, the walkers — RFC 7638's thumbprint and RFC 9635's two interaction hash vectors; `interact.acr` (#738) as a string or an array, a mixed list kept and not a demand |
| `tests/realm_isolation.js` | the GNAP stores are per realm and purged with it, and no module-scope Map |
| `tests/protocol/sts_gnap_core.js` | the client instance's whole protocol over HTTP, every refusal by its error code — and since #432 phase 7 a reference refused from another client, the subject released once (section 7), and `/portal/gnap` and the per-person `/admin-api` operations (section 15). Its section 6 push listener presents a certificate from a CA the job makes at run time and sets `gnap.pushCaFile` to it (#171; skipped with no directory shared with the service), so the push is VERIFIED in both modes |
| `tests/outbound_tls.js`, `tests/protocol/sts_outbound_tls.js` | the push finish's transport policy beside SSF's, federation's and XACML's (#171) |
| `tests/gnap_push_address.js` | the push finish under the outbound address rules (#1614, #2587): loopback dialled under the product default, and refused with nothing dialled when `security.outboundAllowedHosts` is `private`; `security.outboundAllowedHosts` and `federation.outbound` honoured; a public-standing host dialled and PINNED |
| `tests/protocol/sts_gnap_rs.js` | RFC 9767: each token format verified by the job's OWN code, then each accepted, narrowed, rotated, revoked and expired at the test peer's resource server (the demonstration RS until #586/#593); introspection, registration, derivation and (section 4b, #432) the actor chain on a derived token in each format, read by the job's own decoders under the signature or MAC it verifies, mutual TLS (in a realm set to `gnap.mtlsTrust=pinned`, since its certificate is self-signed) |
| `tests/protocol/sts_gnap_signals.js` | a GNAP-owned stream, CAEP on revoke/modify, and the scope, against an unscoped control stream; section 7 a resource server's stream (#432) |
| `tests/gnap_catalogue.js` | #432 phases 3 and 4 in process: the catalogue's grammar, the console's `set-access-type` / `remove-access-type`, RFC 9396 reading it (values, required, limits, lifetime, bearer, the introspection view), GNAP's conformance, each built-in rule through the policy in both modes, an issue-stage refusal dropping a right, narrowing through a realm's own policy, `derivableBeyond()`, GNAP introspection per resource server |
| `tests/protocol/sts_gnap_catalogue.js` | the same over HTTP: a declared type accepted and its bearer, lifetime and limits rules, an undeclared one refused in product, a narrowed right, derivation into a `derivableFrom` type, introspection claims per resource server, and RAR at `/oauth2/token` and `/oauth2/introspect` |
| `tests/gnap_limits_ownership.js` | #432 phase 5 in process: the limits vocabulary and "lower", ownership from a resource set and by a stubbed lookup, the owner rules at both stages, `limitsRaised()`, `gnap_spend.ts`'s totals and the shared store's statement |
| `tests/protocol/sts_gnap_limits.js` | the same over HTTP: a group owner registered on a resource set, a stranger refused on the approval page, a member approving, limits and `grant_id` at introspection, a limit lowered on the page and read off the token by the job, the test peer's resource server (#586; `tests/CLAUDE.md`, *THE TEST PEER*) spending to the limit from what introspection hands it, refunding and refusing |
| `tests/gnap_grant_ends.js` | #1590: a grant ended at one node or while a request about it waits stays ended, its tokens with it |
| `tests/gnap_person_grants.js` | #432 phase 7 in process: per-client opaque identifiers and references, subject released once on an authorization, the grant lifetime and the expiry job, finalization reasons, `too_fast`, self-declared display, one person's grants and who may revoke them |
| `tests/gnap_interaction.js` | #432 phase 6 in process: the interaction and acr verdicts, who may skip through `createGrant()`, a remembered approval and `gnap.consentRequired` off not standing in for `always`, the issue stage's two drops, the step-up and its refusal, the absent owner's queue, answer, cap, timeout, forward and unknown name, `gnap.allowCrossUser` gone; `interact.acr` (#738) on that step-up, the one-trip refusal `STS-GNAP-0905`, and a skip that the class blocks |
| `tests/protocol/sts_gnap_modified_while_asked.js` | a grant modified while its approval page, or its owner's portal, is open: refused, it changes nothing; accepted, it ends the old question; an approval that does not say what was shown is refused |
| `tests/protocol/sts_gnap_interaction.js` | the same over HTTP: `never` without interaction, the trusted client against `always` and a consent action, a remembered `always` drawing the page again, an `mfa` type's step-up and refusal, and an absent owner approving and denying on `/portal/ciba` while the client polls |
| `tests/gnap_interact_api.js` | #578 in a child serving the whole stack: the shells and their policy, the bundle, the index, the start mode's 303 and its 400 refusals, the approval page's redirect to the sign-in screen, a cancelled sign-in's finish with a verified hash, the view (facts, `csrf`, `next: page` with no session), the binding (415, 403 three ways, an unknown field, a bad limit control), Allow answering the finish URI with the section 4.2.3 hash and only the ticked right approved, a second answer refused, Deny's done view, the user code case-folded and spent once, the old form POSTs gone, and the compiled renderer drawing the API's view. The pages' renderers are held by `tests/web_surfaces.js`'s round trip |
| `tests/access_token_status.js` | #432 p2b in process: the access-token list, both JWT formats' claim, the bit after `revokeTokens()` and after the register forgets, the biscuit list, discovery, and `rsCovers()` |
| `tests/gnap_cells.js` | #98 in process, the cell map, channel and routing index stubbed: stamped handles, each door's placement, an assertion routing only once it verifies (unsigned, wrapped, a comment in the NameID), a grant moved and forwarded, a pinned browser pulling a grant, single-cell mode unchanged |
| `tests/gnap_revocation.js` | #432 in process with the whole stack: the sign-out families, a grant ending with its session, `/admin/sessions`, `revokeGrantsOf()` narrowed and whole (and never a global sign-out for a person holding nothing), a global sign-out, the check at use and the disable, the entry's key replaced and deleted, a compromised device. The partner's signal is `tests/ssf_transmitters.js` K |
| `tests/gnap_key_rotation.js` | #2212 in a child serving the whole stack: macaroons (for a resource server and for none) and a `dir` jwt-encrypted token through the `signing.rotate` job's own `rotateDue()`, still verifying after one rotation and after two; new tokens under the new secret and the resource server's entry rewritten; the grace counting `gnap.accessTokenLifetimeS`; the oldest secret's tokens refused once `signing.retire` drops it |
| `tests/gnap_mtls_trust.js` | #107 in process over real handshakes: both trust models, revocation in both, 0277/0278, every binding refusal (0287–0292), rotation, the override and the product default |
| `tests/gnap_delegation.js` | #432 phase 1 in process, in a child serving the whole stack, both modes: an ID Token issued to another client refused (0073, #497), impersonation refused (0772), recorded "would have been refused", allowed; 0770 with no reach, R the client itself for unregistered rights; `stsNotDelegated` and `appDelegationSubjectGroup` (0771) with may_act standing in; may_act naming somebody else in every mode (0774); the client as itself releasing no subject; `appAllowedProtocol` at the gate; derivation refused (0776) and allowed, `act` on the token, the subset rule in both modes (0513), the depth cap (0782), the chain nesting and at introspection; `act` verified back from each of the five formats; the register, its summary and map |
| `tests/protocol/sts_gnap_delegation.js` | the same over HTTP in whichever mode the service is in: product's refusals by their audited codes, development's rows, `act` on a derived token and at introspection, the cap, and `GET /admin-api/delegation` |
| `tests/protocol/sts_gnap_chain_impersonation.js`, `sts_gnap_chain_delegation.js` | #497: the four-tier chain (webapp1, apigw1, esb1, sp1) in the default realm, both modes — impersonation by webapp1's own ID Token then two derivations, and apigw1 refused presenting it (0073); delegation by bob's approval then the same derivations, the original client traced through `grant_id` to its grant. Every token's JWS verified by the job and introspected by its tier; the register and the picture. `gnap_chain_kit.js` is the shared half |
| `tests/protocol/sts_gnap_mtls.js` | #107 against a running service: the same, with the realm's own certificates from the Credentials door and a foreign authority whose leaf names a CRL the job serves |

The three jobs share `tests/protocol/gnap_client.js` (an independent client
written from the RFCs) and `gnap_flow.js` (the resource owner and harness),
which since #578 reads the approval page's view and answers it over
`/gnap-api` as the page does (`reachApproval()`, `answer()`, `enterCode()`).

**Every format is independently verified since 2026-09-22 (#43).** A zcap
token's Ed25519Signature2020 proof needed RDF dataset canonicalization, which
the RS job does not write out, so it only resolved the verification method to
the published key. The default suite is now `eddsa-jcs-2022` and the job checks
the proof itself: RFC 8785, two SHA-256 hashes, node's Ed25519. Since #3753
the default suite is `mldsa44-jcs-2024`. `eddsa-jcs-2022` stays selectable.
The compatibility suite is still checked only by the service, which is one of
the reasons it is not the default.

## The documents, answers and codes are the model's (#1579, 2026-11-10)

rcbj's decision on #1579: every protocol family comes into the model, and a
specification's endpoint does not change — the model DESCRIBES and
VALIDATES it. `models/gnap/gnap.tsp` (decorators `models/lib/gnap_lib.*`) is
the source of:

* **The six request documents** (`@document`) and the types they share
  (`@definitions`, every document's `$defs` in that order). The build renders
  each as JSON Schema 2020-12 into `models/generated/gnap.json`; a string's
  cap is written `"$cap:NAME"` and `gnap_model.ts` puts `CAP[NAME]` in at
  load, because `common/validation.js` is the one table of the caps and the
  build cannot load it. The rendered schemas were compared with the
  hand-written ones before those were deleted: byte-identical, all six.
  **Note:** this file's old header said the continuation and rotation bodies
  were CLOSED; the code had them open, and the model keeps the code's
  behaviour (only `finish` is closed). Whether they should close is a wire
  change, rcbj's to decide.
* **The parameters `common/validation.js`'s shared types check** (`@params`):
  the paths' (`as`, `continue`, `manage`, an interaction handle), the
  approval page's query from the sign-in screen, and the bodies of
  `/gnap-api`'s two acts, closed — `gnap.ts` and `gnap_interact.ts` hold no
  zod object of their own.
* **The registries the walk reads** (`@registry`): the request and
  response-only flags, start modes, finish methods, assertion formats, proof
  methods, key formats, and RFC 9493's subject identifier formats with the
  members each carries. `gnap_request.ts` and `gnap_keys.ts` read them.
* **Every answer's members** (`@members`, `closed` or `open`, nested sets
  followed): the grant response and what it nests, the error response, both
  discovery documents, introspection (open: a type's `introspectionClaims`
  are added), registration, `/gnap/keys`, the revoked biscuits, the ZCAP
  controller document and `/gnap-api`'s two shapes. `gnap.ts`'s
  `sendResult()`, `gnapError()`, the discovery and material senders and
  `gnap_interact.ts`'s `answer()` hold each answer and record a gap under
  STS-GNAP-0910 (an error code the model does not declare, 0911) — **the
  answer is sent unchanged**, as OAuth's are. `GnapModel.gaps()` keeps the
  last hundred for a test. **`/gnap-api`'s `preferredLanguage` is the set
  `gnap-api-language`, `{ value, populated }`** — what
  `authn.preferredLanguageOf()` answers, the page's runtime reads and
  `/authn-api` models. It was declared a string until 2026-11-12, so every
  view answered to a signed-in person with a language of their own recorded
  a gap (seen in `sts_gnap_core`'s service log); the wire never changed.
* **The error codes**: RFC 9635 section 3.6's thirteen, and
  `invalid_resource_server` and `invalid_access`, this service's own.
* **The access-type catalogue's definition** (rule 3bz):
  `AccessTypeDefinition`'s members are `common/applications.js`'s
  `AUTHORIZATION_DETAILS_DEFINITION_MEMBERS` and the `interaction` values its
  `ACCESS_TYPE_INTERACTIONS`.

**What stays in code, and why.** Everything that needs state or more than
one member: the walk's semantics (a flag twice, a label missing from a
multi-token request, a key in two formats, the interaction hash), each
refused with the GNAP code the RFC names — which is also why `required` and
enumerations are not in the schemas; the catalogue's meaning checks (a
list's grammar, `consentActions` within `actions`, a reserved introspection
claim, each with the sentence the console shows); `HASH_METHODS` (each name
is node's digest and its bit count, an algorithm mapping, not a shape);
`gnap_subject.ts`'s supported formats (what this implementation does, a
subset of the registry); `gnap_interact.ts`'s `OPERATIONS` (routing rows of
`/gnap-api`); and everything the engine decides from registrations, keys,
policy and mode. The interaction pages' browser bundle is not a protocol
endpoint and is unchanged.

## Mutual TLS: pinned or a PKI, and revocation in both (#107, 2026-09-23)

`verifyMtls()` compared the certificate on the connection with the key and did
nothing else: no chain, and not even this service's own revocation register,
which RFC 8705's `self_signed_tls_client_auth` already consulted. In product the
key was a pin on the entry (`gnapKey`), which RFC 9635 section 7.3.2 allows, and
which can be neither revoked nor rotated at an authority. `gnap_proof.ts`'s
header (*MUTUAL TLS, TWO TRUST MODELS*) argues the design; what a reader needs
here:

* **Revocation is consulted in both models**, from `req.certificateRevocation`,
  with the verdict's own code (STS-PKI-0118 revoked, 0119 unknown under
  hard-fail, #174's three). An unverified certificate is looked up in the
  register too, so a pinned certificate this realm issued and revoked is
  refused, and a self-signed one nobody issued is unaffected.
* **`gnap.mtlsTrust`** — `pki`, `pinned`, or `auto`, which is
  `mode.requiresPkiForGnapMtls()`: pki in product, pinned in development. An
  entry's `gnapMtlsTrust` may make it STRICTER and never weaker
  (`applications.gnapMtlsTrustFor()` combines them; a weaker write is
  STS-REG-0196, a stored one is ignored). Continuation, management and
  rotation ask the model of the grant's client.
* **Under pki** `mtls.peerVerified()` must say verified (STS-GNAP-0287), and
  after the proof `proof.certificateBinding()` ties the certificate to the
  entry: issued TO it by this realm (`mtls.issuedIdentityOf()`, moved out of
  `client_auth.js` so both callers share it; another holder's is 0291, one no
  longer on the record 0292), or carrying the ONE RFC 8705 subject parameter
  the entry registers — the `oauthTlsClientAuth*` attributes, reused rather
  than twinned (none 0288, two 0289, a mismatch 0290).
* **Rotation at the authority.** Under pki a key by value whose thumbprint no
  entry holds is placed by what the authority says — the application a
  realm-issued certificate names, or the ONE GNAP entry whose subject it
  carries — never by the thumbprint; an instance identifier or key reference
  proves the certificate on the connection rather than the one pinned. The new
  thumbprint is then written to `gnapKeyIdentity` (`gnap_grants.ts`,
  `placeMtlsCaller()` / `bindMtlsCaller()`). A key presented BY VALUE is never
  swapped: section 11.3 makes the TLS key the request's key (0278).
* **No auto-creation under pki**: an unknown key with no entry to bind to is
  0288, in development too.
* **Not done**: RFC 9440's `Client-Cert` header from a TLS-terminating proxy —
  this service reads only its own socket. Nothing is added to discovery,
  because section 9 has no member for a trust model.

## The push finish verifies the client's certificate (#171, 2026-09-23)

`gnap.pushAllowInsecure` allowed a plain-http finish URI AND turned
certificate verification off for every https one, and product mode honoured
it: a push to a registered `https://` URI went to whoever answered the
handshake, carrying the `interact_ref` and `hash` of an approved grant. RFC
9635 section 11.1 gives an unverified session none of its protection.

Three settings now, asked through `common/outbound_tls.ts` (shared with SSF,
federation and XACML — its header argues the placement):

* `gnap.pushAllowHttp` — plain http: any host in development; in product a
  loopback address only, because RFC 9635 section 2.5.2.1 names it. That is
  `STS-GNAP-0103`'s rule, and a refusal of it at PUSH time carries the same
  code as at grant time (one code per condition); `gnap_http.ts`'s
  `urlVerdict()` answers the code and `gnap_grants.ts` uses it.
* `gnap.pushSkipTlsVerification` — development only. Ignored in product
  (`STS-GNAP-0720`, logged once per process) and refused on write
  (`STS-CORE-0103`).
* `gnap.pushCaFile` — the client's private CA, beside node's store; a file
  that cannot be read refuses the push (`STS-CORE-0104`) and is recorded on the
  grant's history like any failed push.

## The push finish is sent once the decision has committed (#1590, 2026-12-16)

`gnap_grants.ts`'s `sendFinish()` is an `afterCommit()` effect, and
`pushFinish()` refuses to send with a unit open. Before, the push left while
the approval's unit was open, and a client could be told of an approval that
was then rolled back, or ask for its tokens before the approval existed in
the store. RFC 9635 section 4.2.2 asks for the push once interaction is
complete, and nothing in it wants the push before the page, so the wire is
unchanged.

**The person's page no longer says whether the client was told**: it is
drawn before the push is sent. It says the decision was recorded and to
return to the client, and `done.told` and `done.notTold` left the catalogs.
The result is on the monitor, and a failure in the audit log, as before. **A
process that stops between the commit and the push sends none**, and the
client polls, which is what section 4.2.2 leaves it when a push never
arrives. `tests/unit_remote_acts.js` section C holds it.

## The push finish is dialled under the outbound address rules (#1614, 2026-11-24)

**The finish URI arrives on the grant request, so it is the caller's kind of
URL**, and the bounds above — registration in product, the transport policy,
`gnap.pushAllowedHosts` — said nothing about WHERE it points. ASVS 5.0.0
1.3.6 (the ninth Level 2 re-score) found it dialled with no address check at
all, as an RFC 9101 `request_uri` was until #1609. It now takes
`federation/federation_http.ts`'s rules, through `gnap_http.ts`'s
`addressVerdict()`: nothing with `federation.outbound` off, a host
`security.outboundAllowedHosts` leaves a public IP or a domain name out
refused in either mode (an empty list still dials a private address in
development, and GNAP's push is never one of the three risk downloads whose
URL setting admits its own host, #2619; `*` names any host name and does not name a
public IP; product defaults the list to `private,loopback` and development
to `*`), and in product a cloud metadata address refused, a listed public IP
dialled and pinned, and a private, loopback, link-local or reserved address
refused when the list does not admit it (#2587) — one code,
`STS-GNAP-0606`.

* **Asked twice.** At the grant request (and a modification's), BEFORE
  `startInteraction()`, which stays synchronous — `invalid_interaction`, so a
  client learns at once that its URI will never be dialled. And at the push,
  where the connection is PINNED (`pinnedLookup()`) to the address the check
  answered: a name may resolve elsewhere between the two, and resolving twice
  is how a name answers a public address to the check and a private one to
  the connection. A push refused then is a failed push like any other —
  recorded on the grant, the audit log and the monitor — and the grant
  finishes as section 4.2.2 says it does when no push arrives.
* **Registration does not replace it.** In development nothing need be
  registered, and in product a client may register itself.
* **`gnap.pushAllowHttp` delivers plain http to a loopback address in
  product** when `security.outboundAllowedHosts` admits it. An empty list
  still delivers that loopback push. Development dials a private address
  with the list empty, and dials a host name the list allows.
* `federation_http` is required LAZILY (`oauth-oidc/request_object.ts`'s
  arrangement), or injected as `federationHttp` in the constructor's deps.
  `tests/outbound_tls.js` stands in for `vetHost()` on the module, so its
  loopback listeners still answer; `tests/gnap_push_address.js` holds the
  rules; `tests/protocol/sts_gnap_core.js` section 6, with a private
  `GNAP_PUSH_HOST` (every compose stack), sets a list naming that host and
  admitting no internal address and asserts `STS-GNAP-0606` and that
  nothing was pushed. In development an empty allowlist still delivers a
  private push, and in product the default `private,loopback` does; a
  domain the list leaves out is refused. The push runs on a job host with a
  public address.

## ZCAP PROOF SUITES (2026-09-22, #43)

`gnap.zcapCryptosuite`, per realm: **`mldsa44-jcs-2024` by default** since
#3753, `slhdsa128-jcs-2024` (post-quantum, W3C FPWD), `eddsa-jcs-2022`
(selectable; it was the default from #43), and
`Ed25519Signature2020` **for compatibility only, with a warning in
`docs/v1.3.x/gnap.md`**. `token_zcap.ts`'s header argues the choice from the texts:
RFC 9767 names ZCAP-LD v0.3, which requires a Data Integrity proof and pins no
suite, and ZCAP-LD v0.4.0-rc.6 uses `eddsa-jcs-2022` in every example. Four
things a reader will otherwise rediscover:

* **The JCS proof is `oid4vc/vc_data_integrity.ts`'s**, the one implementation
  of the JCS suites here (it gained `signDocument()`, a caller-supplied
  verification-method resolver, `multikeyOf()` and `slhdsa128-jcs-2024` for
  this). `token_zcap.ts` wraps it in a jsonld-signatures suite object, so
  `@digitalbazaar/zcap`'s CapabilityDelegation still does the ZCAP half —
  chain, root, controller, attenuation. No new signer.
* **The proof carries the capability's `@context`** (create step 2 of every
  JCS suite). That is not optional here: the zcap library refuses a proof whose
  own `@context` does not include `zcap/v1` (`checkProofContext()`), and
  jsonld-signatures hands a `-jcs-` proof over unmodified.
* **The controller document is handed to the purpose, not loaded.**
  `CapabilityDelegation({ controller })` makes jsonld-signatures' controller
  check read `capabilityDelegation` straight off the document this module
  built, instead of framing a Controlled Identifiers document whose context
  nothing here vendors. The JCS loader serves the root capability and nothing
  else.
* **A realm verifies only its own suite (STS-GNAP-0336)**, before any
  signature, so the default realm never falls back to the RDF suite. Changing
  the setting strands the tokens already issued. The post-quantum keys are the
  realm's `jose:ML-DSA-44` / `jose:SLH-DSA-SHA2-128s` units, which is why
  `gnap_tokens.zcapKeys()` is asynchronous (`allSigningKeysAsync()`), and an
  SLH-DSA-SHA2-128s signature costs about two seconds in the worker pool.

## THE ED25519 KEY ROTATES WITH THE REALM'S SIGNING KEYS (2026-09-22, #49 P5, D6)

Biscuits and ZCAPs are signed with the realm's `jose:EdDSA:Ed25519` unit, so
`signing.rotate` rotates that key like any other (#42). What changed here is
verification: `verify()` tries every live generation of the unit — current
first, then the next key and the retired ones within their grace — and
answers the current key's refusal when none verifies. `/gnap/keys` adds
`biscuit.root_public_keys` (non-standard; `root_public_key` is still the
current one) and the ZCAP controller document lists every generation as a
verification method.

## THE MACAROON ROOT KEYS AND THE `dir` JWE KEY SURVIVE A ROTATION (#2212, 2026-11-25)

Both are HKDF'd from the realm's refresh-token secret, which `signing.rotate`
replaces. Until #2212 `gnap_tokens.ts` read only the current secret, so every
macaroon (STS-GNAP-0314) and every `dir` jwt-encrypted token (STS-GNAP-0341)
issued before a rotation was refused at it, and `gnap_rs.ts` wrote a resource
server's `gnapMacaroonKey` once and never again. Found by reading the code for
#2205, reproduced by `tests/gnap_key_rotation.js` before the fix.

**The choice: the retired secrets the rotation already keeps, not a GNAP
secret of its own.** `realmDerivedAll()` derives from the current secret and
then each set in `generations.retiredRefresh` within its grace
(`helpers.retiredRefreshTokenKeysFor()`); a macaroon moves to the next key only
on a broken HMAC chain, a `dir` token only on a failed tag. Minting uses the
current secret alone, and the derivation is unchanged, so tokens issued before
the upgrade keep verifying. What GNAP owed the retention is its length:
`SigningRotation.refreshGraceMs()` counts `gnap.accessTokenLifetimeS` (and a
client's own `gnapAccessTokenLifetimeS`) beside `oauth2.refreshTokenTtlS`. A
dedicated secret would have been a new keystore secret, cell tier and job doing
what the retired list does, and would still have to read the refresh-token
secret for the tokens already out. No new store, setting, error code or upgrade
script. An emergency rotation keeps no retired set, so it strands every
macaroon and `dir` token, as it should.

**The resource server's entry is rewritten at the first macaroon minted for it
after a rotation** (`mint()` calls `gnap_rs.ts`'s `ensureMacaroonKeyOf()`,
lazily; it compares and writes only on a difference). RFC 9767 defines no
distribution for a macaroon root key, so the entry stays the out-of-band
channel; it is current before any macaroon under the new key exists, and an RS
keeps the key it held for the macaroons issued before. A write that fails is
STS-GNAP-0655 and never refuses the token.

## Cells: which cell serves a GNAP request (#98, 2026-09-28)

Every GNAP store is CELL-tier (`persistence/tiers.js`) except two: the
signature replay history (global, because a client chooses its nonces) and
**`gnap.resources`, moved to the global tier on 2026-09-28** — a resource
server's registered set is configuration with nothing of anybody's in it, and
its reference is written into grant requests that may reach any cell.
`gnap_cells.ts`'s header argues each door; the decisions, in short:

* **Stamped** (`GnapStore.handle()`, `common/cell_locator.ts`): the grant id,
  the `redirect`/`app` and approval handles, the management handle, every
  access token's `jti`, instance identifiers. **Not stamped**: a user code
  (typed by a person), the opaque user reference (deterministic per person),
  the continuation token, the finish nonces and `interact_ref` (each travels
  with a stamped URI), a resource set reference (global).
* **`POST /gnap`**: an instance held elsewhere, then a token to derive from,
  then a user reference held elsewhere, then the PERSON the `user` member
  names, relayed to their home. Nothing named: served where it arrives (the
  person is found at the interaction and the grant moves, below). The first
  rule that names a cell wins.
* **Routing is not an authorization, and an assertion routes only once it
  VERIFIES (2026-12-01).** A sub_id is read as written: section 2.4 makes it
  a hint, so a client can still steer its request to any person's home cell
  by naming them there, BY DESIGN — that cell authenticates and decides as
  any cell would, and compares the hint with whoever signs in. What changed
  is the assertion: `hintOfAssertion()` reads it through `gnap_subject.ts`'s
  `verifiedAssertion()`, the one verify-then-read that
  `usernameFromAssertion()` uses too, factored out of it rather than copied
  (the JWS; the SAML signature with the signed `<Assertion>` as the ROOT and
  the NameID read through the DOM from that root's `<Subject>`, #2329's
  reasons). It had read an ID Token's payload and a NameID by regular
  expression without verifying either, so an unsigned assertion could pick
  the cell; it no longer can. **Every cell of a realm can verify**: the
  realm's signing keys are `sts_keys`, the GLOBAL tier
  (`persistence/tiers.js`). An assertion that does not verify gives no hint,
  and the request is served where it arrives and refused there by the
  grant's own resolution. The hint does not ask whether the presenter is the
  audience; `resolveUser()` asks it in `createGrant()` wherever the grant is
  served (`STS-GNAP-0073`).
* **What the hint costs before authentication.** A SAML verification tries
  every XML signing certificate the realm holds, on the event loop. So only
  the FIRST assertion is tried for a hint, and its signature read
  (`signedReadOf()`) is kept in a Map on the REQUEST
  (`req.stsGnapAssertionReads`), which `createGrant()` passes to
  `resolveUser()` as `ctx.memo`: N assertions cost N verifications in a
  request, as before cells, never N + 1. The memo is never shared between
  requests (a request is one realm and one moment); a relayed request is a
  new request at the cell it reaches. The checks other than the signature —
  `typ`, issuer, expiry, the audience — run on every call.
  `gnap_cells.ts` requires `gnap_subject.ts` at load: it reaches nothing
  that requires `gnap_cells.ts` and registers no route, and `gnap.ts` has
  loaded it (through `gnap_grants.ts`) first. `tests/gnap_cells.js` 3b.
* **Tokens hidden by their format.** A `jwt-signed` token's `jti` is read at
  the edge or in the handler; `jwt-encrypted`, macaroon, biscuit and ZCAP
  hide theirs, so a token this cell does not hold is ASKED of the other cells
  by the SHA-256 of its value (`gnap-locate`). Appending a tag to the token
  value itself was rejected: RFC 9767's formats are verified by resource
  servers with their own code, and a suffix would break every one of them.
  A cell that gives no answer is logged (`STS-CELL-0163`) and counted as not
  holding it, because refusing would let one cell that is down fail every
  request that names something unknown (#3312).
* **User codes are asked, after the attempt is counted here** — the count is
  what keeps a guesser from making every cell answer every guess. A traveller
  typing the right code spends one attempt of two budgets.
* **A waiting grant MOVES to its resource owner's cell, once.** The grant is
  made where the client arrived; the approval page's sign-in pins the browser
  to the person's home (D9), and the pinned cell PULLS the grant
  (`gnap-surrender-grant`) with its continuation, interaction and user-code
  rows. The minting cell forgets it, keeps a forwarding row
  (`gnap.movedGrants`, cell-tier, bounded at insert) and tells every other
  cell (`gnap-grant-moved`), so the client's next continuation — still naming
  the old id — is relayed to the new cell in one hop from wherever it lands.
  `/gnap/continue` is a `handler` row for this reason: the tag alone would
  send it to the cell it moved from.
* **A pull that is not recorded here is HANDED BACK** (#1590; rcbj's Q5,
  2026-12-17: "Undo the write in another cell"). The minting cell forgets the
  grant when it answers, so a rollback here used to leave it in no cell. The
  pull is a remote act now (`persistence/remote_intents.js`, kind
  `cells.gnap-pull`): the request's unit is committed before the call, the
  grant is adopted in a unit of its own, and an adoption that does not
  commit — or a process that stops first — sends the bundle back
  (`gnap-return-grant`, STS-CELL-0216). The minting cell takes it only from
  the cell its forwarding rows say it went to (STS-CELL-0217 otherwise),
  drops those rows and tells the other cells it is back. The bundle waits in
  the intent row sealed under the durable key-encryption key
  (`gnap-grant-handover`), and the row is keyed by the handle's digest, never
  the handle. **The limit**: a pull whose answer never came cannot tell
  whether the minting cell let go, and is given up with an audit row
  (STS-STORE-0213); the client starts a new grant.
* **Documented exceptions.** (1) A grant that has ISSUED a token does not
  move — its tokens, handles and the consent they rest on stay where minted —
  so a browser pinned elsewhere (a `PATCH` continuation asking for a second
  interaction, by a person homed in another cell) is told the request is not
  waiting (STS-CELL-0161). (2) A continuation that reaches the old cell BY
  RELAY from a third cell that has not yet heard of the move cannot be
  relayed again (one hop): it is answered 503 `too_fast` with `Retry-After`
  (STS-CELL-0160), and the retry finds the forwarding row. (3) An instance
  identifier and a person homed in different cells: the instance wins, since
  its key exists in one cell only; the grant is then held away from the
  person's home.
* **A relayed signed request still verifies** because the relay now sends
  the Host the client addressed (as the sending cell understood it) rather
  than the peer's private name, and the body's exact bytes
  (`cell_placement.ts` `serialisedBody()` prefers `req.rawBody`). See
  `common/cell_channel.ts`'s `relay()`.

## A CLIENT NOBODY REGISTERED GETS NOTHING, IN PRODUCT (#496, 2026-10-06)

rcbj, widening #496: in product an unregistered application gets nothing but
its protocol's own "unknown application" error. The unknown-key refusal
(`STS-GNAP-0082`) asked only whether ANY entry held the key, and an entry
development created on first sight of a proved key holds it
(`gnapKeyIdentity`) with no `appRegisteredBy` — so a realm switched to
product went on accepting that key, and its instance identifier, as though
an administrator had provisioned them. `unregisteredCaller()` asks #494's
question of the application a key or an instance resolves to, behind
`mode.issuesToUnregisteredApplications()` (the `unregistered-gnap-clients`
row on `/admin/mode`): 401 `invalid_client` / `invalid_resource_server`,
`STS-GNAP-0902`, before the entry is sighted again or anything is issued.
For an instance identifier it is asked before the key is even described; for
a key, once the proof has said whose key it is.

**An access right whose `locations` name no registered resource server** was
left open here and is #505's, below.

`tests/unregistered_applications.js` (G1) holds it, the proof stubbed: what
is held is whose key it is, which is decided after the proof verifies.

## A RIGHT'S LOCATIONS NAME A REGISTERED RESOURCE SERVER, IN PRODUCT (#505, 2026-10-06)

A location that resolved to no resource server was LEFT OUT: the right was
granted and the token issued with no audience for it (`resourceServersFor()`
matches a location only to a `gnapResourceServerUri`). rcbj's follow-up to
#496: in product every location of every access right must name a registered
target, and a right that names one that does not is REFUSED rather than
dropped — the request is answered `invalid_request` (400, RFC 9635 section
3.6), `STS-GNAP-0903`, the code family a location the catalogue's owner does
not answer to already gets (`STS-GNAP-0812`).

A location is registered when `common/registered_targets.ts` says so — the
one definition shared with RFC 8707's `resource` (`oauth-oidc/CLAUDE.md`):
one of this service's own resource servers (the default resource indicator,
`/admin-api`, `/account-api`, `/report-api`) or a registered application by
audience, permission base URI, client_id or identifier — or when it is AT
or UNDER the
`gnapResourceServerUri` of a REGISTERED GNAP resource server, GNAP's own
addressing and the match `resourceServersFor()` makes. "Registered" is
`appRegisteredBy`; an RS a development sighting filed is not one.

`unregisteredLocationRefusal()` is asked in `judgeRequested()`, right after
the catalogue's well-formedness and before the issuance policy's questions,
so at creation, modification and derivation alike and before anybody is
asked to approve. A reference string names no location and is not asked.
What a location that IS registered contributes to a token's audience is
unchanged: `resourceServersFor()` still adds only a matched GNAP resource
server (so a location naming a registered application by its audience passes
the check and adds nothing, as before). **In every mode since #1140**
(rcbj: no access token for an audience no application object holds); until
then it was behind `mode.issuesToUnregisteredApplications()` and the
`unregistered-resource-targets` row on `/admin/mode`, which is gone.
`tests/registered_targets.js` (T5) holds it in both modes,
through `judgeRequested()` on a `GnapGrants` built in the test.

## SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561, 2026-10-19)

`authn/CLAUDE.md`, *Several signed-in accounts in one browser*, is the
design; off, nothing here changes. **The grant request's `user`
(`grant.userHint`, RFC 9635 section 2.4) is the subject hint** — the `subject`
member asks what to RETURN, and names nobody. It is handed to
`authn.hintAccount()` **SOFT** (`hintAccountFor()`): it chooses its account
where the browser holds it live, and otherwise is no hint at all, because a
person at the browser who is not that user has a meaning of its own here
(#432's approval by an absent owner) and is not a reason to send them to sign
in. With no hint that chooses and several accounts, `GET /gnap/approve`
reaches the picker through `beginAuthentication()`.

**THE PAGE'S OWN CALLS CARRY NO TICKET**, so the session the approval page
was drawn for is recorded on the interaction (`grant.interaction.accountSid`,
`noteAccountFor()`, written only with the setting on) and every
`/gnap-api/approve` call hints it, as a sid that names a session only in THIS
browser's set. Without it, a browser whose account was chosen at the picker
would draw the page and then find its view and its answer ambiguous.
`tests/multi_account_protocols.js` 8.

## A token for nobody in particular is refused (#593, 2026-10-12)

**rcbj's decision 4 on #591.** The demonstration resource server
(`/gnap/rs/resource`, `/gnap/rs/spend`, `gnap.demoResourceServer`) was
development only since #585, and #593 deleted it: the test peer
(`tests/peer/peer_gnap.js`) plays a GNAP resource server, over introspection,
with every key proof and the limits. Three things leaned on it, and each went
with it:

* **THE DEFAULT AUDIENCE.** A token whose rights resolved to no resource
  server (`resourceServersFor()`: a registered reference, a location at or
  under a resource server's `gnapResourceServerUri`, or the owner of a
  catalogued type) was audienced to the demonstration resource server, so a
  client could present it somewhere at all. There is no default now, and
  such a request is REFUSED — `noResourceServerRefusal()`, asked in
  `judgeRequested()` after the issuance policy's questions and of the rights
  it left (so a right the policy refuses, an uncatalogued type in product
  among them, keeps its own refusal), at creation, modification and
  derivation alike, before anybody is asked to approve, **in every mode**
  (the decision named none). A token for nobody is a token for
  whoever holds it, which is the confused deputy RFC 9767's audience exists
  to prevent, and in development it had been a token the one resource
  server here accepted.
* **THE ERROR IS `invalid_request`, HTTP 400, `STS-GNAP-0904`.** RFC 9635
  section 3.6 defines no error for an access request no resource server
  answers to; its `invalid_request` is "missing a required parameter,
  includes an invalid parameter value or is otherwise malformed", which is
  what a request is when nothing in it says where the token is to be used,
  and it is the code a location naming no registered resource server
  already gets (`STS-GNAP-0903`) for the same reason. `request_denied` is a
  refusal by policy or by the resource owner, and neither was asked.
* **THE ONE RESOURCE SERVER THAT NEEDS NO ENTRY IS THIS SERVICE'S SHARED
  SIGNALS TRANSMITTER.** Its access is a reference string naming any
  published Shared Signals scope (`ssf.read`, `ssf.manage`, or a
  name a setting adds) or an object of type `ssf`, and
  it refuses a token issued for a named resource server (`STS-SSF-0079`) —
  so a right of that shape names a resource server, this service's own, and
  is not refused; its token keeps an empty audience, as it always had in
  product.
* **THE DEMONSTRATION TYPE AND THE REGISTERED TARGET.** `urn:iya-sts:gnap:demo`
  is no longer catalogued, `/gnap/rs/resource` is no longer one of this
  service's registered targets (`common/registered_targets.ts`), and the
  console's endpoint list and the `/gnap/rs` cell placement row are gone.

`STS-GNAP-0550`–`0553` and `0876` are retired. What is left without a route
caller, and stays as a library: `gnap_spend.ts` (the reference for a
resource server's totals, `gnap.spend-purge`, capability `gnap.limits`) and
`gnap_rs.ts`'s `authenticate()` (the whole judgement of a presented token —
record and format). `tests/registered_targets.js` (T6) holds the refusal in both modes.

**The grace on an expired user assertion is 0 in product unless an operator set one (#1474, ASVS 5.0.0 9.2.1)**: `mode.expiredAssertionGraceS()` reads the setting's source. RFC 9635 permits a grace and does not ask for one.

## A grant that has ended stays ended, on every node (#1590, 2026-12-16)

A grant is one row, written whole by the client at every continuation, by the
resource owner who decides and by whoever revokes it, and the store declared
no merge. So a client continuing its grant at one node was saved over an
administrator's revocation at another: on two nodes over PostgreSQL the grant
went on in 19 rounds of 20, and where the client was modifying it, its new
access token stayed active. With this, none of 40.

* **`grant_merge.ts` is the grants' `mergeRow`**, also on arrival
  (`mergeOnApply`). An ended grant stays ended, a revocation over any other
  end; of two live copies the one changed more often (`rev`) is kept. A
  poll changes nothing but its continuation token, and a rotation under the
  same key nothing but the tokens, so both save through `saveContinued()`,
  which does not raise `rev`; the continuation token has a count of its own
  (`continuationSeq`). **A new save of a grant is `saveGrant()`** unless it
  changed nothing else.
* **The owner's decision has a count too** (`decisionSeq`), and what was
  decided goes with it. The answer is given once, so a decision lost to any
  number of changes at another node would leave the grant waiting until it
  expired. **A decision is set or cleared by `GnapStore.decide()` and nowhere
  else**; a client's modification clears it, which counts, so a later one
  does ask again.
* **A handler holds the grant across awaits.** `saveGrant()` merges what it is
  given with what the store holds, so an older object cannot reopen it, and
  `endedMeanwhile()` is asked after each await that matters: past the
  signature and the token's claim, before a release and in a modification. It
  revokes what was issued meanwhile and answers as any finalized grant is
  answered. One process needed that too: `release()` set the state back.
* **How a token issued in that instant at another node ends.** At once for
  every use asked of this service, since a token's grant is asked at each
  (`GnapRs.liveProblem()`), and it is not rotated. For a resource server that
  reads a JWT's status list by itself, `gnap.grant-expiry` revokes the live
  tokens of every ended grant: up to five minutes, and the minute such a list
  may be cached by default.
* **A request that is rolled back undoes its change of the grant, and not a
  revocation.** The store is `editedInPlace`, so an approval or a poll
  answered 500 is as if it had not been made and the client's retry with the
  same continuation token works. A revocation is saved outside the operation
  (`saveContinued()`): whoever asked is told it failed, and may ask again,
  while the grant has ended. Ending one too early is the safe side of the
  two, and its tokens are revoked whatever becomes of the request
  (`admin_stats.revokedJtis`).
* **A release counts as part of the decision it was made under**
  (`release()` calls `decide()` with the same decision), because it spends
  `subjectAuthorizedBy`: a copy changed more often elsewhere must not bring
  the spent authorization back.
* **What the client sees.** The continuation that raced the revocation may be
  answered 200; its next is `invalid_continuation` (`STS-GNAP-0131`).

* **It holds once every node runs it.** A node of an older build saves whole
  grants as before.

`tests/gnap_grant_ends.js`.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`GnapProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## An approval is of what was shown

A page posts the rights left ticked as POSITIONS (`t0r0`), and a client may
modify a grant (RFC 9635 section 5.3) while the page is open. Three rules keep
the answer to the question the person read:

* **A modification is applied whole or not at all** (`modifyGrant()`): what it
  asks for is kept beside the grant until nothing is left that can refuse it.
  Do not write to `grant` above `apply()`.
* **Accepted, it spends the open page's claim and the portal's**
  (`endOpenQuestion()`), the ones an answer takes, so an answer to the old
  question is refused at every node. Where the owner holds the claim, they are
  answering and the modification is refused instead.
* **An approval carries `shown`**, `GnapApproval.shownDigest()` of the view it
  was drawn from, and is refused without it or where it differs
  (STS-GNAP-0912): on `/gnap-api/approve`, on the portal's `/account-api/ciba`,
  and for a remembered approval. It is asked AGAIN after the claim, because
  everything between was awaited. A denial needs none. **A new fact on the
  page goes into the digest.**

The rights' sign-in levels (`grant.requirement.byRight`) are positions too, so
they are replaced with the rights.

**A bearer token is more than a key-bound one.** A modification asking for an
approved right on a bearer token is within the approval only where that right
was approved on one (`grant.approvedBearerAccess`), what is remembered of a
right says which it was (`digestTokenOf()`), and both pages name it. An
approval remembered for a key-bound token stands; one a bearer token was
approved under does not, and is asked for once more.

**A screen that asks for an approval keeps the request as it was shown, or is
answered by a digest of it.** A new one picks one of the two.

## A post-quantum client key is its AKP JWK (#2709, 2026-12-19)

**`describeJwk()` keeps an `AKP` key (RFC 9964) as the JWK itself, never a
KeyObject.** Node makes no KeyObject for a composite, and the HTTP message
signature check does not take one for ML-DSA. So each of the twelve
post-quantum JOSE algorithms was refused by every proofing method, although
`gnap.md` documented them. `crypto.js`'s `akpPublicKeyProblem()` checks the
`pub` length for its `alg` first (STS-GNAP-0014). The descriptor's
`publicKey` is then `{ kty, alg, pub }`, keeping `use` and `key_ops`.
`jwsSignatureValid()` and `verifyHttpMessage()` take that JWK directly.

* **`mtls`**: the key's SubjectPublicKeyInfo is built from the registry's
  X.509 spelling around the same `pub` (`GnapProof.akpSpki()`, as
  `acme_jws.ts`'s `spkiOfJwk()`). It is compared with the certificate's
  SPKI as the issuer signed it (`certificateSpkiDer()`), because node
  cannot load most of these keys.
* **`keys.postQuantumSigning` off**: refused at the proof, not at
  `describe()`. A stored descriptor is described again on every read, and
  turning the setting off must not make an existing grant unreadable.
  `checkJwsLayer()` asks the JOSE accept policy before verifying. This gives
  STS-KEYS-0157, not the STS-GNAP-0270 that `verifyJwsBytes()` returns for
  anything that throws. `httpsig` already returned STS-KEYS-0176.
* **A `cert` key with a post-quantum certificate is the same AKP JWK**
  (rcbj, 2026-12-19). `akpOfCertificate()` reads the SubjectPublicKeyInfo as
  the issuer signed it (`certificateSpkiDer()`, `pqcX509DecodeSpki()`). It
  names the key with the JOSE algorithm whose registry X.509 spelling is the
  key's algorithm, the reverse of `akpSpki()`. It holds the `pub` to that
  algorithm with `akpPublicKeyProblem()`. This runs before node's
  `certificate.publicKey`, which throws for a composite. A post-quantum key
  that no JOSE algorithm names (an ML-KEM key, an RSA composite), or whose
  bytes are not a key of it, is STS-GNAP-0015. The descriptor keeps
  `format: 'cert'` and its `x5t:` identity. `gnap_revocation.ts` matches its
  key to a device's `jwk` by the JWK thumbprint, since it is no KeyObject.

`tests/gnap_pq_key_proofs.js` holds all three signature methods for every
algorithm, both as a `jwk` and as a `cert`, ML-DSA-65 over `mtls`, and the
refusals.

## An agent's client and a person's approval (#3028)

**The person is stopped before the page is drawn** (rcbj, 2026-12-23), as at
the authorization endpoint: `approverRefusal()` asks
`AgentRenewal.personRefusal()` first, so the page, its view, the answer, a
remembered approval and an absent owner's answer on the portal all ask it
(`STS-AGENT-0398`). The grant goes on waiting, as it does for a person who is
not the owner. `release()` still asks, because a delegation can end in
between.

**What a resource owner approves on the page is not a delegation.** Where the
client is an agent's own credential, `release()` asks `projectPerson()`: the
grant is projected on the owner's stored delegation as a derivation from
their token would be, at every release, and is refused without one. A grant
approved by a standing approval goes through it too. Subject information is
not released to an agent, because its assertions name no agent. A user
assertion with no interaction is refused outright (`STS-AGENT-0355`).

**`act` names an agent's client as the agent**, `urn:uuid:`, where any other
client is `urn:sts:client:` (#526): `actorChainFor()` is told which clients
are agents' and still counts and compares by client. RFC 9635 defines no
`act`, and RFC 9767 leaves an introspection answer's other members to the
server. 
**A right is asked for by its parts (2026-12-23)**, because a delegation has
no word for a whole RFC 9635 access right: each `action`, and a right written
as a string, is a scope; each `location` is an address the delegation lists as
an audience or a resource. A right is kept only when all of them are. `type`,
`identifier`, `datatypes` and `privileges` are not limited by a delegation.
A register that cannot be read refuses, and never makes an agent a person.

**Introspection returns the rights the delegation still passes on**,
and `active: false` when there are none; the stored token is unchanged.

## A client whose stored subject type is not known

It is issued nothing about a person until an administrator corrects it
(`pairwise_subjects.issuanceRefusal()`, STS-OAUTH-1133; `oauth-oidc/CLAUDE.md`),
and what it holds is kept for that day. `untypedRefusal()` is the question.

* **A grant about the client itself goes on** (`aboutItself()`): approved with
  nobody asked (`skipVerdict()`), no resource owner, no subject information,
  and not an agent's client. It is made, continued, narrowed and rotated. A
  request with a `user`, a `subject`, an `existing_access_token` or a
  `transaction` is not one, nor is a modification that would ask a person.
* **`continueAccepted()` asks it before anything else about the grant**, after
  the DELETE, which is never refused. `untypedHold()` answers `request_denied`
  with a new continuation and changes nothing else: not the state, the
  decision, the tokens, the polls or the interaction reference. An approval
  waiting to be collected is collected after the correction.
* **`modifyGrant()` asks it for the last time immediately before it revokes the
  tokens held**, with nothing awaited between: it asks the home cells itself,
  before that, and `release(…, true)` neither asks them nor the type again. A
  value that changes later is the next request's. A new `await` between the
  question and `revokeTokens()` breaks this.
* **`refuseAgent()` keeps the grant** where the value changed after
  `continueAccepted()` asked: a grant being collected keeps its decision and
  stays pending, so the next continuation releases it.
* A create and a rotation ask it through `agentRefusal()`, before the management
  token is spent. Revoking a token or a grant does not ask it.
* `tests/application_subject_type_doors.js`.

## What a proof, a location and a token are matched by

* **A JWS key proof is remembered by its signature, not by its text**
  (`common/crypto.js`'s `jwsSignatureName()`). The base64url can be respelled
  and an ECDSA `s` replaced by `n - s` by anybody who saw the request, and
  each was a new proof to a memory keyed by `parts[2]`. An ECDSA signature is
  named by its `r`, and a composite one by the octets its ML-DSA half opens
  with.
* **A location is under a resource server's URI at a path segment, a query or
  a fragment** (`GnapGrants.locationUnder()`), as text and as a URL parser
  reads it. A bare prefix put `https://rs.example.evil.test/` under
  `https://rs.example`.
* **`gnap_rs.ts`'s `presentation()` passes the client's own mutual TLS model**
  (#107), as the grant endpoint and token management do. Without it a client
  held to `pki` in a pinning realm was held to it everywhere but where its
  token is used. Token management falls back to the token record's
  `instanceId` where the grant has gone.
* **A biscuit whose `not_before` is no date is refused** (STS-GNAP-0323) and
  never read as one with no start. Only this service writes the authority
  block, so this is the reader failing closed.

`tests/gnap_proof_matching.js` holds them.
