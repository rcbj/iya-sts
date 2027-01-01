# oauth-oidc/

A full OAuth 2.0 authorization server and OpenID Connect provider, plus the four
libraries that decide things on its behalf.

| File | What it is |
|---|---|
| `oauth2.ts` | Every endpoint. The only module here that touches `res`. |
| `oauth2_bcp.js` | RFC 9700, the Security BCP, as a table of requirements with a check citing each. A MODE. |
| `client_auth.js` | All six token-endpoint authentication methods. The mechanics half of section 2.5. |
| `dpop.ts` | RFC 9449, and `presentedAccessToken()` — the Bearer-or-DPoP check four protected endpoints share. |
| `mtls.js` | RFC 8705 certificate-bound tokens — the other half of RFC 9700 section 2.2 — and, since 2026-09-13, the POLICY RFC 8705's two sections share: a declared certificate method or `tls_client_certificate_bound_access_tokens` held to in every mode, and section 7.1's refresh rule. See 3an. |
| `assertion_grant.js` | **RFC 7521 and RFC 7523, both halves.** The JWT bearer AUTHORIZATION grant (§2.1), and the assertion FORMAT `client_auth.js` takes its JWKS reading and its JWE unwrap from. |
| `saml_assertion_grant.js` | **RFC 7521 and RFC 7522, both halves.** The SAML 2.0 bearer AUTHORIZATION grant (§2.1) and CLIENT AUTHENTICATION by the same document (§2.2), in ONE `verify()`. A SEPARATE implementation from `assertion_grant.js` and not that one with a format flag — see 3z. |
| `authorization_servers.ts` | Makes one process BE several authorization servers, selected by a path component. |
| `oauth21.js` | **OAuth 2.1 (draft-ietf-oauth-v2-1-16), as a MODE that turns RFC 9700 mode on** — the difference between the two, as a table of requirements with a decision citing each. See 3ah. |
| `introspection_jwt.ts` | **RFC 9701 (2026-09-13).** Whether an introspection request asked for a JWT, what the resource server registered (section 6's defaults applied), and the signed — optionally encrypted — `token-introspection+jwt` response. See 3ai. |
| `software_statement.ts` | **RFC 7591 section 2.3 (2026-09-13).** Whether a software statement is trusted, what it fixes in a registration, the RFC 7592 update binding, and issuing one as this realm. See 3aj. |
| `request_object.ts` | **RFC 9101, JAR (2026-09-13).** Resolves an authorization request's `request` or `request_uri` — fetched only from a registered address — decrypts, verifies and checks the object, and hands the endpoint the parameters that replace the query's. See 3ak. |
| `authorization_details.ts` | **RFC 9396, RAR (2026-09-13).** Parses and checks `authorization_details` against the types resource applications DECLARE, the section 6 subset rule, the resource a set of details addresses, and the one-time consent. See 3am. |
| `par.ts` | **RFC 9126, PAR (2026-09-13).** The store of pushed authorization requests: the `request_uri`, bound to its client and authorization server, read without spending, spent when a response is issued, expired, listed and deleted. `oauth2.ts` answers `POST /oauth2/par`. See 3al. |
| `oauth2_monitor.ts` | **The counters behind `/admin/oauth2/monitor` (2026-09-13)**, in sections; pushed authorization requests are the first. |
| `oauth2_monitor_console.ts` | **The view and action model of that page (2026-09-13)** — `monitorView()` and `monitorAction()` (`delete-pushed-request`), no route, no `res`, no markup; both doors render the same call (rule 7). `gnap/gnap_console.ts`'s arrangement, and one of the files `tests/admin_actions_layer.js` allows to require `admin-core/admin_views.ts`. |
| `oauth2_monitor_admin.ts` | **THE ONE FILE HERE BESIDE `oauth2.ts` THAT REGISTERS ROUTES**: `GET` and `POST /admin/oauth2/monitor`, in the console's shell. Required at 18f in `common/protocol_stack.ts`, never from `oauth2.ts`, which would drag the console in front of the authorization server. |
| `web_oauth2_monitor.ts`, `web_grants.ts` | **The renderers of `/admin/oauth2/monitor` and `/admin/grants` since #446**: `web_` modules a browser can load, each drawing its page from the management API's answer alone (`admin-ui/CLAUDE.md`, *The static console's renderers*). `web_oauth2_monitor.ts` owns the page's path, the filter's `STATES` and the `BACK_PARAMS` a Withdraw carries back, which `oauth2_monitor_console.ts` and `oauth2_monitor_admin.ts` read from it — a `web_` module may require no server module, so the table a page is drawn from lives with the renderer. |
| `oauth2_monitor_api.ts` | `GET /admin-api/oauth2/monitor` and `POST /admin-api/oauth2/monitor/{action}`, `ROUTES` spread into `mgmt-api/admin_api.ts` beside ACME's; requires its model lazily. Codes `STS-ADMIN-0700..0705` and `STS-API-0100..0102`; `tests/protocol/sts_oauth2_monitor.js` drives both doors. |
| `protected_resource_metadata.ts` | **RFC 9728, CONSUMED (2026-09-13).** Reads a protected resource's metadata document — pasted, uploaded or fetched from an administrator's URL — checks every section 2 member and section 3.3, compares `authorization_servers` with the realm's issuers, and proposes the application `/admin/applications/new` creates. The fetch takes `federation_http.ts`'s policy and, in product mode, resolves once, dials a private address and pins the connection when `security.outboundAllowedHosts` admits it, and refuses a literal public IP and a cloud metadata address (`mode.dialsInternalAddresses()`, `mode.blocksPublicIpEndpoints()`) — the check and the resolution moved INTO `federation_http.ts` on 2026-09-17, when the back-channel delivery needed them too, and this module keeps its own refusal codes; section 3.3 and a non-https `resource` are refused in product and warned in development (`mode.acceptsNonconformingResourceMetadata()`); malformed is refused in both. `signed_metadata` is decoded, never verified or applied. Its file header argues each decision. Publishing lives in `authorization_servers.ts` and `oauth2.ts`, and only for a resource a Resource Authorization Server was configured with. |
| `jwt_access_token.ts` | **RFC 9068, both halves (2026-09-13).** The `at+jwt` header, the issuer and default audience the minter uses and every resource server here checks, and the audience-and-scope plan behind section 3's refusals. In every mode — see 3ah. |
| `backchannel_logout.ts` | **OpenID Connect Back-Channel Logout 1.0 (#36, 2026-09-17).** Plans, signs, encrypts and delivers a Logout Token to every relying party on an ending (or EXPIRING) session that registered a `backchannel_logout_uri`. Each delivery is a row of a persisted, replicated store: retried with backoff by any node across restarts, sent once through a claimed lease, dead-lettered on a final failure. See 3aq. **The RELYING PARTY's half — receiving a federation partner's Logout Token, and Front-Channel and RP-Initiated Logout towards a partner — is `../federation/federation_slo.ts` (#167)**, because there this service is a client of somebody else's OpenID Provider. |
| `id_token_encryption.ts` | **The encrypted ID Token (OIDC Core 10.2, 2026-09-17)** — signed then encrypted to the key in the client's inline `jwks`, and the same protection on a back-channel Logout Token. See 3as. |
| `sender_constraints.js` | **The five settings that ask for MORE than either specification requires (#34, 2026-09-15)** — refresh token rotation on a switch of its own, and DPoP or RFC 8705 REQUIRED of a refresh token at the token endpoint and of a presented access token at every resource. All off by default, because neither OAuth 2.1 section 4.3.1 nor RFC 9700 section 2.2.1 asks for any of them. A leaf that `oauth2.ts`, `oauth2_bcp.js`, `dpop.ts`, `mgmt-api/admin_api.ts` and `debugger/debugger_server.ts` require and that may require none of them back. See 3ao. |
| `fapi.js` | **The FAPI profiles over RFC 9700 mode: FAPI 1.0 Part 1 Baseline (#138) and Part 2 Advanced (#139), 2026-09-22.** `oauth2.fapi` per realm, or a named authorization server's own `fapi` member, made AMBIENT per request; the checks each profile asks beyond RFC 9700 mode, as tables of requirements with a check citing each. A leaf. See 3av. |
| `client_jwks.js` | **A client's registered `jwks_uri`, fetched and cached (#120, 2026-09-22).** Under `federation_http.ts`'s outbound policy; per realm; refetched for an unknown `kid`. A leaf. See *OpenID Connect Registration*. |
| `session_management.js` | **OpenID Connect Session Management 1.0 (#121, 2026-09-23), off by default.** The OP browser state, `session_state`, the OP iframe's page, script and framing origins. A leaf. See 3ax. |
| `jarm.ts` | **JARM, the JWT-secured authorization response (#143, built in #139).** The four response modes, the signed (and optionally encrypted) response JWT, the section 2.3.1 refusal, and the registration key check. `redirectBack()` in `oauth2.ts` is the one place that sends one. See 3aw. |
| `access_token_status.ts` | **The access-token Token Status List (#432 phase 2, rcbj's decision 4, 2026-10-03)** — one list per realm for every RFC 9068 access token AND GNAP's two JWT formats, at `/status-lists/access-tokens` with its aggregation at `/status-lists`; indexes handed out from blocks each process leases across the cluster (#820); the bit computed from the revocation register. A ROUTE MODULE AND A LIBRARY (`oid4vc/vc_status.ts`'s shape), built and registered just after `oauth2` and `grant_management`. See *The access-token status list*, below. |
| `oauth_grant_signals.ts` | **An OAuth grant revoked is CAEP's `session-revoked` about the grant (#239, 2026-09-26).** Fills `common/admin_stats.js`'s `setRevocationObserver()` slot: one event per grant, subject `oauth-grant:<id>` beside the person, the door's own `initiating_entity`, and a replay also a `risk-level-change`. Built at 23b-vi; registers nothing. See *OAuth grants on CAEP*, below. |
| `authorization_revocation.ts` | **An authorization taken away revokes the tokens that carry it (ASVS 5.0.0 8.3.2, 2026-11-30).** `ldap/ldap_server.js`'s `noteRoleChange()` / `noteMembershipChange()` (every role write and every group membership write, whatever the door) and `common/applications.js`'s `announceScopeRemoval()` (a delegated permission, a permission or an allowed scope removed) hand it who LOST what (`carried`: role names, group names, scope values); it revokes ONLY the outstanding access, refresh and GNAP JWT tokens that carry it and whose claims were read (`claimsAt`, the token's `iat`) before the change plus `CHANGE_MARGIN_MS` (60 s, twice the read barrier's 30 s, for a node whose directory copy lagged) (rcbj on #2372: a role or group in the claims `recordJwt()` keeps on the register's row, a permission in the scope; a rename takes the old name away; a refresh token records no roles or groups, so it is kept for those and its next access token carries what is held now) through `admin_stats.revokeHeldBy()` (the person's `u:`/`s:` index rows, with a predicate) and `revokeFiledUnder()` (a client's `cr:<client> <role>` and `cs:<client> <scope>` rows, spelt once by `admin_stats.carriedKey()` — a role lower-cased, a scope as written — and also asked under a role's own spelling for rows filed before; never its `c:` row), never a walk, so `stats.revoke()`'s one set makes introspection, the refresh grant, UserInfo and the `/admin-api`, `/account-api` and `/report-api` gates refuse them. A narrowing only; a seed narrows nobody. Both choke points ask `enabledIn()` first. The first 100 subjects of a change inside the write; the rest a header row of `oauth2.authorizationRevocations` and a chunk per 100 subjects in `oauth2.authorizationRevocationChunks` (cell tier; a slice writes only the cursor; a header that cannot be written is audited `STS-OAUTH-1025` and its chunks taken back; the job removes a headerless chunk older than two minutes, and a missing chunk is `STS-OAUTH-1026` on the change's audit row) drained by the cluster job `oauth2.authorization-revocation` (realm scope, every 5 s, off with nothing pending; rcbj on #2372): each slice claimed (`cluster_claims`, `<row>|<cursor>`, two minutes, so a dead node's slice is redone once it lapses) and the cursor moved by compare and set, revoking twice harmless, `STS-OAUTH-1023` when the claim store cannot be asked; one `oauth2.authorization-change-revoked` audit row per change with its count; a failure `STS-OAUTH-1022`, the write standing. `oauth2.revokeOnAuthorizationChange`, `auto` = `mode.revokesTokensOnAuthorizationChange()` (product on). A JWT a third party validates by signature alone is not reached; nor are GNAP's macaroon, biscuit and zcap tokens (not on the register) or a token minted in another cell; the CAEP signal stays. `oauth2.maxRevokedJtis` never forgets an unexpired revocation since this change (`STS-OAUTH-1024`). And `tokenSet()` narrows a REFRESH by the delegated permissions the client no longer holds (`refusedPermissions()`, the decision `permissionRefusal()` words), off the access token, the rotated refresh token's grant and the response's `scope` — RFC 6749 section 6 — so a refresh token the revocation did not reach cannot carry a withdrawn permission forward; narrowed to nothing it is `invalid_scope` (`STS-OAUTH-1027`, #88 decision 2's rule). Built at 23b-vi-b; registers nothing. `tests/authorization_change_revocation.js`. |
| `token_redecision.ts` | **A policy or an attribute that narrows what is granted re-decides the live tokens it governs (ASVS 5.0.0 8.3.2, #2321's policy half).** `refusal(record, memo)` decides a token register row again — the issuance policy as a PREVIEW with the refresh grant's claims, the device deferred, `risk: null` (never the person's live standing, which differs between nodes) and the session without its `dbsc` binding (pending to timed out is the clock) (`issue-access-token`, a refresh token `issue-refresh-token` too), the FGA policy of each detail's application as a DRY RUN at `refresh`, each dynamic role's eligibility at `issue` with the record's own `acr`/`amr` — revoking only on a DECISION (never an Indeterminate, a hold, a realm being removed, an FGA `failure`); for a role ONLY an affirmative Deny (`STS-XACML-0319` with `Deny`; 0313–0318, a NotApplicable, revoke nothing, so a policy deleted and re-added or a lagging directory copy cannot revoke every token carrying the role), memoised by question. Details over 2 KiB keep their types (`detailTypes`), their digest (`detailsDigest`, part of the memo's question) and `detailsUnknown`, and are NOT decided by a walk or an FGA write (#2393: revoked blind they killed a large grant on every policy edit, unrecoverable through refresh); the next refresh decides them whole, the refresh token carrying the details and `tokenSet()` asking the current FGA policy at `refresh` (the token endpoint's `refresh_token` is capped at TEXT, as introspection's `token` is, since #2393: at 4096 no grant with more than about 1.3 KiB of details could be refreshed). Triggers: `ldap_server.js`'s `notePolicyWrite()` (every write under `ou=policies` that moves the document, the enabled or root flag, `xacmlApplication` or `xacmlRole`, from `putEntry()`, the LDAP modify and delete and `deletePolicy()`; a revision stamp moves none) → `policyChanged()`: a role's policy the tokens under `r:<role>`, an application's FGA policy those under `ad:<type>` for each type it declares (`admin_stats.governedKey()`, new index keys on the register), anything else a realm-wide SCAN row (a row per change; the job folds every scan row waiting into ONE walk before its first page — only the drainer holding the first page's `cluster_claims` claim folds, so two drainers never write `covers` over each other (#2393) — and walks at most 20 pages of 500 a run, continuing next run) — all handed to `authorization_revocation.ts`'s job whole; `noteAccountChange()` → `personAttributesChanged()`, which re-decides that person's tokens in the write only when an attribute changed that a policy in the realm reads (`attributesRead()`: the access-subject designators of every policy document, `urn:sts:xacml:attribute:<name>` or bare, kept per realm on `policyGeneration()`). **No door re-decides a presented token** (rcbj's decision on #2387): a narrowed token stops working when the job reaches it or at its next refresh, whichever comes first. The register now keeps `authorizationDetails` (≤ 2 KiB, else `detailsUnknown`), `detailTypes`, `detailsDigest`, `acr` and `amr`, none of which reaches a view (`admin_stats.viewOfTokenRecord()`'s allow-list from the model). Not reached: a device rule, risk, the device-bound binding, the token exchange's act, an FGA or eligibility write for a record from before this, GNAP. `STS-OAUTH-1028` (a re-decision threw), `1029` (a page unread). Built at 23b-vi-c; no route, no job of its own. `tests/policy_narrowing_redecision.js`. |
| `opaque_access_token.ts` | **Opaque OAuth access tokens (#501), off by default.** A 256-bit handle in place of the RFC 9068 JWT when `oauth2.accessTokenFormat` is `opaque`; the claims stay in the realm. A library: no route. See 3cw. |
| `oauth_model.ts` | **The OAuth 2.0 and OpenID Connect model, as the endpoints read it (#1579).** Builds every endpoint's request validator from `models/generated/oauth.json` and holds the discovery documents, the token response and every error code to it. A leaf. See *THE REQUEST SHAPES ARE THE MODEL'S*, below. |

**Everything but `oauth2.ts` — and, since 2026-09-13, the console page
`oauth2_monitor_admin.ts`, required at 18f rather than from here, and since
#432 `access_token_status.ts`'s two status-list routes — registers
nothing.** They are libraries in the sense
rule 3 of the root `CLAUDE.md` means: they require only `../common` and each
other, so they cannot join a cycle and their position in the require order is not
a position at all. The split throughout is the same one: **a library decides and
`oauth2.ts` answers.** What a refusal LOOKS like is protocol knowledge and stays
in the one module that has a response object.

`dpop.ts` is where `presentedAccessToken()` lives rather than
`../oid4vc/vc_issuer.ts`, where it was written, because the fourth caller is in
`oauth2.ts` — which `vc_issuer.ts` cannot be required from without building a
cycle or (before #50's R1, when a require registered routes) moving OID4VCI
ahead of OAuth2 in the route order.

Two ordering facts about this directory are in the root `CLAUDE.md` because they
are facts about `common/protocol_stack.ts` (the sequence `server.js` loads):
`ws-federation/wsfed.ts` must be required and registered AFTER `oauth2.ts`, and
so must `admin-ui/admin.ts`.

3cw. **`opaque_access_token.ts` (#501) mints an opaque access token only when
   the realm asks, and the default stays the RFC 9068 JWT.** A JWT is what
   every existing caller verifies. `oauth2.accessTokenFormat=opaque` changes
   the access token alone: `accessToken()` / `accessTokenAsync()` call
   `mint()` instead of `signJwt`. Refresh tokens stay nested JWTs. ID tokens
   stay JWTs. GNAP's `gnap.accessTokenFormat` is not this switch.
   **An application decides before the realm does (#3236)**:
   `oauthAccessTokenFormat` on the resource server the token's `aud` names,
   then on the client (`applications.accessTokenFormatFor()`), GNAP's order.
   Resource servers that disagree get an opaque token. So there are two
   questions: `issuesOpaqueTo()` is the mint's, and `issuesOpaque()` is what a
   door offered an unknown handle asks, true when the realm or ANY application
   issues them (`applications.anyOpaqueFormat()`, a flag on the kept listing,
   so it costs no walk).

   **The handle is 32 bytes from `crypto.randomBytes`, base64url, with no
   `.`.** The store key is `crypto.credentialDigest` (SHA-256). The handle
   is not stored and not logged. `signJwt` is not called, because it logs
   the compact JWS. `mint()` still calls `admin_stats.recordJwt` with an
   empty signed string, so `/admin/tokens` and `isRevoked(jti)` see the
   token; if that record throws, the row is deleted and the error is
   rethrown. `admin_stats` is required inside `mint` and inside the
   revocation check, not at the top of this file: it requires federation,
   and a top-level require from a library `dpop` and `oauth2` require would
   close that cycle.

   **The store is `oauth2.opaqueAccessTokens`, per realm, on the cell tier,
   not global and not on demand.** The jti is already stamped to the minting
   cell, and that cell's database is what its nodes share, the way an
   authorization code is. It is not on demand because `keysForJti` must find
   the row from the index, and the cap walks the ambient partition.
   `mergeRow` keeps this node's claims and only raises `revokedAt`: a
   replica that has not heard of a revocation cannot clear one, and merging
   the answer with either side again is the answer. Tombstones are safe
   because a key is a random digest and is never written again after it is
   deleted. An outstanding JWT keeps verifying if the setting flips to
   opaque, and an outstanding handle keeps resolving after a flip back to
   `jwt`, because `lookup()` does not read the setting.

   **The miss limit is counted where every node counts it at the doors that
   can wait (#2903)**: introspection, revocation and the `/admin-api` gate
   call `noteMissShared()`, which is `websecurity.attemptShared()`, so a
   guesser spreading misses over N nodes no longer has N budgets there.
   **The resource doors count there too since #2935** (rcbj, 2026-12-18):
   `presentedAccessToken()` (`dpop.ts`) is synchronous and has some eighty
   callers, so `noteMiss()` still ANSWERS from this process's bucket, and
   `websecurity.attemptAndShare()` counts the same miss in the shared window
   beside it, raising the local bucket to the cluster's count once that is
   past the limit. The bound is per PROCESS (each request worker has its own
   gap until the replicated bucket reaches it), K of them: about the limit N
   plus K against a guesser one attempt at a time, and N plus K times min(N,
   the attempts each process answers before its first count past the limit
   comes back) against a burst, which sent to every process at once can
   still get K times N. What it asks of the store is bounded
   (`common/CLAUDE.md`, *The limiter counts in the store every node
   shares*). Exactness is not bought with an await at eighty call sites
   because a miss is answered 401 either way and the handle is 256 bits: the
   limit is defence in depth.

   **There is no new scheduler job.** Expiry is `expiresAt` on the row (so
   `persistence.minted-expiry-purge` takes it), a delete when the row is
   read past `exp`, the cap at insert, and
   `cacheRegistry.realmMapEjector` under the name
   `oauth2.opaque-access-tokens` (so `caches.eject-expired` takes it). The
   read-time check is the correctness one.

   **A full store refuses.** `oauth2.maxOpaqueAccessTokens` drops expired
   rows and then throws STS-OAUTH-0979. A live token is not evicted to make
   room. Three draws that collide throw STS-OAUTH-0984.

   **A miss and a hit are different doors.** `lookup()` does not rate-limit.
   An empty string or anything containing `.` is `not-opaque`. A hash miss
   is `unknown`. Expired is deleted and answered `inactive`/`expired`.
   `revokedAt`, or `admin_stats.isRevoked(jti)`, is `inactive`/`revoked`.
   `resolve()` adds one miss to the shared bucket
   `oauth2.opaque-access-token` only when the ambient realm currently issues
   opaque tokens and the answer is `unknown`. A success, a JWT, and a known
   expired or revoked token are not counted. `noteMiss()` returns null when
   the realm does not issue opaque tokens, and it counts in whatever realm
   is ambient when it is called. The guess limit is
   `security.rateLimitPerAddress`. A miss past it is HTTP 429,
   STS-OAUTH-0983, `Retry-After`, and the body does not say whether the
   string was close.

   **Who calls it.** `dpop.presentedAccessToken()` uses `resolve()` in the
   ambient realm, which is how UserInfo, SCIM, Shared Signals, OpenID4VCI
   and the other doors on that function accept a handle. Introspection and
   revocation look the handle up and count a miss in the request, before
   the answer; a miss introspects as `active: false` and revokes as RFC
   7009's HTTP 200 until the limit. Token exchange treats a handle as the
   subject or the actor, and an expired or revoked one is refused even when
   the exchange is not strict. `jtiOf` and `lifetimeOf` ask the store before
   they decide the string is not a JWT. `/admin-api` looks up the default
   realm first and the ambient realm only when that was `unknown` and the
   ambient realm is not the default, and counts the miss once. `/account-api`
   looks up the ambient realm only, and reaches this module lazily because
   it is built before `oauth2`. The debugger looks up the default realm
   only. Those three skip the JWT `typ` check for a handle; issuer and
   audience still run. A revoked handle is refused at the door, because a
   later check that also treats a disabled account as revoked would accept
   a row that only has `revokedAt`.

   `tests/opaque_access_token.js` holds the library and, in a child, the
   mint through `accessToken()`.

---

3f. **`oauth2_bcp.js` is a library like `dpop.ts`, and it is a MODE rather than a
   change of behaviour.** It holds this service's model of RFC 9700 (the OAuth 2.0
   Security Best Current Practice) — the whole of that BCP's section 2, as a table
   of requirements with a check citing each by id. It registers nothing and
   requires `crypto`, `helpers.js`, `config.js`, `realms.js`, `applications.js`,
   `client_auth.js`, `validation.js`, `oauth21.js`, `sender_constraints.js`
   (#34), `error_codes.js` and `cluster/`'s claims and capability table (#46)
   — this sentence named only the first three until 2026-09-13, when a
   reviewer found it had been out of date for weeks — none of which requires
   it back (`dpop.ts` requires this file, not the reverse), so it cannot join
   a cycle and its position in the require order does not matter.
   **`common/cors.js`
   requires it too** (it was `app.js` until 2026-09-13, when CORS became an
   allowlist), for one decision (section 2.6's "no CORS at the authorization
   endpoint"), which is safe for exactly that reason and is the only middleware
   this mode touches. Six things in it are load-bearing:

   **The flag is the whole contract, and it is RESTART-ONLY.** `oauth2.rfc9700`
   is OFF by default and every entry point in the module returns "no opinion"
   while it is, so the service behaves EXACTLY as it did before the file
   existed. That is not timidity: every existing caller of this mock uses an
   unregistered `redirect_uri`, no PKCE or the implicit grant, and a client is
   exercised by both answers — one that has only met a permissive server has
   never run its own refusal paths, and one that has only met a strict server
   cannot reproduce the behaviour it is trying to detect. It stopped being a
   runtime setting the moment it grew a consequence that happens before the
   service is listening: `global.https` derives its default from it, so it binds
   the main port as HTTPS. A flag that was runtime for its checks and
   restart-only for its socket is the silent disagreement the config.js header
   warns about — /admin/oauth2 would report the mode as on while every
   authorization response still went out over plain HTTP.

   **RESTART-ONLY FOR THE PROCESS; A TRUST REALM MAY CARRY IT.** That is the
   whole of the `realmRuntime` marker, and `oauth2.rfc9700` is the only row in
   `config.js` that has it. The paragraph above is an argument about a BOUND
   SOCKET, and a realm has none — it answers on the port this process already
   opened, in the scheme that port was opened in — so the reason does not reach
   it, and `enabled()` here reads the setting per request through the realm
   layer exactly as every runtime row is read. One process therefore serves both
   passes: permissive at `/oauth2/authorize`, compliant at
   `/realm/<id>/oauth2/authorize`, with their own issuers, keys, codes and
   tokens. NOTHING IN THIS MODULE WAS EDITED FOR THAT — it is `config.value()`
   consulting the ambient realm, which is the property `common/CLAUDE.md` argues
   the whole realm design rests on.

   What a realm does not bring is a SCHEME, and `mainPortIsTls()` is where that
   shows: it reads `global.https`, which is a property of the process. A
   compliant realm on a plain-HTTP service enforces every check in
   `REQUIREMENTS` and still publishes `http://` endpoints — the combination
   `global.https` exists to make settable both ways — and it is PUBLISHED rather
   than hidden, because those four deployment rows come back `no` instead of
   `deployment` and `GET /oauth2/rfc9700` names the scheme. A stack that wants
   the compliant pass over HTTPS turns `global.https` on for the whole process
   and leaves the mode to the realm.

   **It decides; `oauth2.ts` answers.** This module never touches `res`. What a
   refusal LOOKS like is protocol knowledge and stays there — the same split
   `authn.js` has — and the order is load-bearing rather than stylistic: the
   `redirect_uri` is matched FIRST and a failure is answered as a 400 on this
   service, because reporting `error=invalid_request` by redirecting to an
   unvalidated URI is still the browser being forwarded to an arbitrary URI, and
   an attacker does not mind which parameters ride along. Everything after that
   check may be reported to the client.

   **THREE THINGS OUTSIDE THE AUTHORIZATION ENDPOINT, and each is at a funnel
   rather than a call site.** Refresh token lineage is recorded inside
   `refreshToken()` in `oauth2.ts` — the one function that mints one, so no
   grant can issue a refresh token outside its family; the sender-constraining
   note is inside `tokenSet()`, the one place a grant mints a token set; and the
   client-authentication and grant-type checks are ABOVE the grant switch at the
   token endpoint, because a client that cannot authenticate has not
   authenticated whichever grant it was about to ask for. Do not move any of
   them into a branch — five branches means a sixth added later with none, which
   is the same reasoning that keeps `signJwt()` the single counter.

   **A REFRESH TOKEN CARRIES ITS RESOURCES, and forgetting that was a hole.**
   RFC 8707 narrows an access token's audience; the refresh token has to carry
   the same list or the grant WIDENS ITSELF BY BEING RENEWED — the refreshed
   access token would get this service's default audience, which is broader than
   what was authorized. `refreshToken()` records `resources`, the refresh grant
   reads them back for the new audience, and a refresh naming one the grant does
   not carry is `invalid_target`. The same shape as the scope check one field
   over.

   **AND IT CARRIES ALL OF THEM, WHICHEVER ONE A TOKEN REQUEST NAMED (#607,
   2026-10-13).** A Token Request naming one of the grant's resources picks
   the AUDIENCE of the access token it mints (RFC 8707 section 2.2); the
   refresh token keeps every resource the authorization request named — the
   refresh grant's `grantResources` always did, and the code exchange now
   passes the code's too. Until then a code redeemed for one resource left a
   refresh token for that one alone, so a client that asked for two could
   never be issued a token for the second: the user portal, which holds one
   for `/account-api` and one for `/admin-api` off one sign-in. Nothing
   widens — a resource the grant does not carry is still `invalid_target`
   (STS-OAUTH-0206, 0217) — and a grant whose audience a scope derived keeps
   `tokenSet()`'s own reading.

   **THE IDLE TIMEOUT IS ON THE FAMILY AND REFUSES RATHER THAN REVOKING.**
   `lastUsedAt` lives on the family and is touched at `noteRefreshRotated()` —
   at the SUCCESSFUL redemption, so a run of refused attempts cannot keep a
   chain alive. It refuses without revoking the family because an idle chain is
   a client that went away and a replayed one is a chain that was copied;
   collapsing the two would make the replay refusal, which says something
   serious, indistinguishable from an afternoon off.

   **REVOCATION IS STILL `stats.revoke()` AND THIS MODULE NEVER CALLS IT.**
   `checkRefreshRequest()` returns the jtis a replay should kill and `oauth2.ts`
   revokes them, which keeps both rules intact at once: the one-store rule (the
   revocation set `/oauth2/revoke` and the console write to is the only one), and
   this module's own — it decides, the protocol acts. A rotated token is revoked
   through the same call, which is why a retired refresh token also reports
   inactive at `/oauth2/introspect` rather than merely failing to refresh.

   **The transaction check runs where the values are SPENT.** An authorization
   request runs through `/oauth2/authorize` twice — once before the sign-in
   screen and once on the way back with a session — so a reuse check at the top
   of that endpoint refuses every request in the service for reusing its own
   values between its own two passes. It is called from
   `issueAuthorizationResponse()` immediately before a code is minted, and the
   token endpoint marks the transaction finished when the code is redeemed. A
   value presented again BEFORE that is a reloaded tab, not a second
   transaction, and refusing it is how a check like this gets turned off.

   **What the mode refuses, the metadata stops advertising**, and it happens in
   `asMetadata()` for the reason the two discovery documents are built from one
   object at all: narrowing one of them would produce exactly the drift that
   arrangement exists to prevent.

   **A REFUSAL AT AN ENDPOINT NEEDS THE MATCHING REFUSAL AT REGISTRATION.**
   `checkClientRegistration()` refuses metadata the other endpoints would refuse
   in use — the password grant, the implicit grant, a response type naming
   `token`, an `http` redirect URI off the loopback — because a registration is
   a document the client KEEPS and acts on, and recording a permission this
   server will always refuse is the discovery document's promise broken in the
   other direction. It refuses rather than silently returning different
   metadata, which RFC 7591 also permits: a client that registered for
   `password` and got a registration quietly without it would have to diff two
   documents to notice. **When a new refusal is added to an endpoint, look for
   the registration member that would have recorded it.**

   **THE IMPLICIT GRANT IS REFUSED ONLY WHERE NOTHING TOKEN-FREE NEEDS IT
   (#1295, 2026-11-03).** `STS-OAUTH-0133` used to refuse ANY `grant_types`
   naming `implicit`, while the authorization endpoint allowed `id_token` and
   `code id_token` — the response types RFC 7591 section 2.1 and OpenID
   Connect Registration pair with that grant. The mirror rule above, applied
   carelessly, had made the registration those response types call for
   impossible in every mode the BCP governs. It is refused now when no
   registered response type is `id_token`-without-`token`, or when a
   token-bearing one is registered beside it (`0134`'s refusal on its own);
   and `applyToMetadata()` keeps `implicit` in `grant_types_supported` while
   a response type that uses it is advertised (`impliesImplicitGrant()`), with
   `fapi.js` dropping it again when a profile narrows the list to `code`.

   **ONE ROW AN ADMINISTRATOR MAY WAIVE: `no-implicit` (#1295, rcbj's decision,
   2026-11-03: "ease off the strictness of our product mode so that we get
   certified … It should require an admin to turn on these restricted flow /
   grant types").** Product mode implies this mode in every realm and no realm
   can turn it off, so a product deployment could not pass the OpenID
   Connect Implicit, Hybrid or Dynamic OP plans, which need `id_token token`,
   `code token` and `code id_token token`. `oauth2.allowImplicitTokenResponses`
   (runtime, per realm, off) waives section 2.1.2 ALONE: the mode stays on —
   `enabled()` is untouched, so PKCE, exact redirect matching, the nonce, the
   password grant and rotation all still hold — and `implicitWaived()` is the
   one answer the four doors ask (the authorization endpoint's `0126`,
   registration's `0133`/`0134`, the metadata, and the report, where the row's
   `enforced` reads `waived` and `state().waived` / `mode.report()`'s BCP row
   carry it as data). It is a waiver and not a second mode because section
   2.1.2 is a SHOULD NOT — a requirement of the BCP a deployment may
   knowingly decline, with the reason recorded where a reader of the report
   meets it — and a certification profile names it. **OAuth 2.1 mode
   and the FAPI profiles ignore it**: OAuth 2.1 removes the implicit grant from
   the framework (a MUST), and a FAPI profile is a stricter profile layered on
   this mode that a setting about the mode has no business loosening. Do NOT
   grow a second waiver by analogy: the argument is section 2.1.2's level, and
   the next row has its own.

   **THE REALM MAKES THEM POSSIBLE; EACH APPLICATION ENABLES THEM (#1296,
   rcbj's decision, 2026-11-03: "a realm allowing the token response types
   must not turn them on for every client").** A waived realm honours a token
   response type only for an application whose
   `oauthAllowedTokenResponseTypes` lists it — a permission, empty by default
   and empty meaning NONE, unlike `oauthResponseType`, whose empty list
   restricts nothing (#289) and which is therefore not reused. Three answers,
   one function each, and every door asks the same three:
   `checkAuthorizationRequest()` refuses `0126` (`unsupported_response_type`)
   where the realm does not allow the type, and `0998` (`unauthorized_client`,
   RFC 6749 4.1.2.1 / 4.2.2.1) where it does and the application does not
   list it — so the authorization endpoint, PAR and a request object, all of
   which go through `vetAuthorizationRequest()`, agree;
   `checkClientRegistration()` refuses `0999` (`invalid_client_metadata`) for
   a token type outside `oauth2.dynamicRegistrationTokenResponseTypes` (admin
   only, runtime, EMPTY by default — a production realm waiving the section
   for one administered application does not open it to every self-registered
   client), for RFC 7592's update too, and `applyRegistrationFields()` records
   what it let through on the attribute, REPLACED like the declared lists; and
   `tokenResponsesAllowed()` (mode off, or waived) is what `applications.js`
   asks before an administrator's or an owner's ADD — refused `STS-REG-0364`
   rather than recorded, the mirror rule above applied to the console. A
   remove is never refused. **Outside RFC 9700 mode nothing reads the
   attribute**: section 2.1.2 is not enforced there, and holding a
   development-mode client to a list it never needed would break every
   implicit-flow job for no rule. Discovery still advertises what the REALM
   allows (#1295, unchanged): the metadata describes the server, not one
   client. The waiver's report data (`waivers()`, drawn on `/admin/mode`) says
   it is per application and carries the dynamic-registration setting with its
   value. The OWNER may write the attribute (rcbj's decision): it is on the
   access-control template's default `ownerApplicationAttributes`, the
   management API's `OWNER_APPLICATION_FIELDS` and the portal's owned-object
   form (`xacml/CLAUDE.md`).

   **ONE DECISION ABOUT FORWARDED HEADERS, SHARED.** `helpers.forwardedFrom()`
   decides whether `X-Forwarded-Proto`/`X-Forwarded-Host` are believed, and both
   `baseUrlOf()` and `dpop.ts`'s `htuOf()` go through it. They used to disagree
   — dpop believed them unconditionally and baseUrlOf ignored them — and each
   answer was wrong for the deployment the other was written for: behind a proxy
   the metadata published the last hop's URLs, and without one a client could
   choose the `htu` its own proof was checked against, which unbinds the proof.
   `global.trustProxy` is OFF by default and the htu refusal NAMES it. Do not
   let a third function make this decision a third way.

   **NO CLIENT CERTIFICATE IS EVER READ FROM A HEADER.** `X-Client-Cert` and its
   dozen vendor spellings are listed on Monitoring → TLS connection and read by nothing:
   a certificate in a header is one anybody can forge, so RFC 8705 binding and
   mTLS client authentication both take it off the TLS handshake. The cost —
   a proxy terminating mTLS cannot pass the certificate through — is stated
   rather than hidden, and the headers a request carried are SHOWN so that
   ignoring them is visible rather than silent.

   **RESOURCE INDICATORS AND THE AUDIENCE CHECK ARE FEATURES, NOT MODE
   BEHAVIOUR.** RFC 8707 `resource` is honoured in both modes and the protected
   endpoints refuse a token issued for another audience in both, because a
   request that sends no `resource` is unaffected either way — the flag contract
   ("mode off changes nothing") is about existing callers and no existing caller
   sends it. Two details in the check are easy to get wrong: it applies only to
   a token this service VERIFIED (a foreign token's `aud` is a string nobody can
   check), and ~~it matches on the PATH rather than the whole URL, because every
   token carries `<base>/resource` where the base is whatever URL minted it — a
   whole-URL comparison refuses a token minted at localhost and presented at
   127.0.0.1, while a token narrowed to somebody else always has a different
   path~~ — **REVERSED 2026-09-13 (3ah): it compares the WHOLE URL.** The path
   test was an `endsWith('/resource')`, which accepted
   `https://api.partner.example/resource` — somebody else's server, narrowed
   to on purpose — and RFC 9068 section 4 does not permit the localhost/127.0.0.1
   reading it was written for: an identifier the resource server does not
   expect is not one it expects. `global.publicBaseUrl` is the answer for a
   service reached under several names.

   **`resource` IS READ FOR EVERY GRANT, and it was read for two until
   2026-08-26.** Section 2 puts the parameter on *a token request* — the grant
   types RFC 6749 defines and the extensions built on them, not a chosen pair.
   Only `authorization_code` and `refresh_token` parsed it, because only they
   have something to NARROW, and the other four IGNORED IT SILENTLY: a
   `client_credentials` request asking for `https://apigw1.example.com` got
   `<base>/resource` and no error, so the restriction the client believed it had
   was never there. It is parsed ONCE now, above every grant in
   `tokenEndpoint()`, for the reason the DPoP check above it is where it is — a
   malformed `resource` is malformed whatever is being asked for. The two
   narrowing RULES stay per grant, because they are the half that depends on
   what came before; the four direct grants have no earlier decision for a rule
   to be about, and inventing one would refuse the only request they can make.

   **THE REPETITION WAS A SECOND HOLE UNDER THE FIRST.** `helpers.parseBody()`
   builds a plain object, so `resource=a&resource=b` arrived as `b` and
   `parseResourceIndicators()` — written to accept an array since the day it was
   added — could never be handed one. `bodyValues()` in `helpers.js` reads the
   repetition from the raw body, and `parseBody()` is deliberately NOT changed:
   sixty-odd call sites across fourteen modules read that object with
   `String(body.x)`. `admin-ui/admin.ts`'s `listField()` is the same function
   written first, for the console's checkbox columns; the two are deliberately
   identical in shape so that folding them is a one-line delegation, which has
   to happen in THAT file because it requires this one (rule 5).

   **AND THE TOKEN EXCHANGE HAD BOTH BUGS AT ONCE.** `body.audience ||
   body.resource` discarded the resource whenever both were sent — RFC 8693
   section 2.1 says outright that they MAY be used together — and never
   validated it, so a fragment or an array went straight into `aud`. They are
   unioned now, with the resources read through the shared parse. `audience` is
   NOT put through it: section 2.1 calls it a *logical name*, which is not
   required to be a URI. Audiences come FIRST in the union, and that ordering is
   the one compatibility decision here rather than a reading of the RFC — order
   means nothing in an `aud` array, but the delegation act files an exchange
   against ONE target and `audience` winning is what it did before.

   **AND A SCOPE THAT NAMES ANOTHER APPLICATION IS AN AUDIENCE TOO — added
   2026-08-26, and it is the mechanism clients ACTUALLY use.** RFC 8707 above is
   how a client SHOULD say which resource server a token is for; a scope list
   carrying the API's name (`scope=openid email profile apigw1`, no `resource`
   parameter anywhere) is how every real deployment of the pattern does it. So
   `audienceScopes()` in `oauth2.ts` reads one: a scope value that is the
   `oauthClientId` of ANOTHER application in the registry becomes the `aud` and
   comes off the scope claim, and everything else is untouched. Four rules and
   each has a reason written above the function — the match is against
   `oauthClientId` and not the audience or the entry's `cn`; the audience is the
   scope value VERBATIM rather than that application's `oauthAudience`; a
   spec-defined scope is never an audience whatever the registry says (nothing
   stops somebody registering a client called `profile`); and the client's own
   client_id is skipped.

   **TWO CONSEQUENCES ARE THE INTERESTING PART, AND BOTH WERE FOUND BY RUNNING
   IT.** The refresh token keeps the WHOLE scope while the access token loses
   the value that became its audience — the one place the two halves of a grant
   deliberately disagree, because section 2.2.2 binds a refresh token to what
   was AUTHORIZED and `oauth2_bcp.js`'s `scope-not-widened` compares a refresh
   request against it, so stripping it there refuses a client that refreshes
   with the scope list it originally sent. **Since 2026-09-13 a refresh also
   HANDS ON the grant it was given rather than the one it asked for** — the
   refresh branch passes `grantScope`/`grantResources` so the ROTATED refresh
   token carries what the presented one carried (RFC 6749 section 6, OAuth 2.1
   section 4.3.3), in both modes; before that, one narrowing refresh shrank the
   grant for good. ~~And an `openid` token gets
   the default audience APPENDED beside the derived one
   (`withOwnResource()`), because `audienceRefusal()` in `dpop.ts` refuses a
   token addressed elsewhere and `/oauth2/userinfo` is one of the endpoints it
   guards: without it, the exact request this feature was written for produced a
   token that could not call UserInfo.~~ **REVERSED 2026-09-13 AT RCBJ'S CHOICE
   (3ah): a token for an API is for the API ALONE**, and `openid`, `profile`,
   `email`, `address`, `phone` and `offline_access` are left off its scope claim
   and off the response's `scope` member. RFC 9068 section 2.2.3 says every scope
   on the token MUST have meaning for the resources in its `aud`, and `apigw1`
   handed `openid profile` cannot tell which are its own. The OIDC scopes stay
   GRANTED — the ID Token is minted and the refresh token keeps the whole scope
   — and a client that wants UserInfo asks for a token without the API in it.
   That is Microsoft Entra ID's arrangement, which this feature already copies,
   and the same now holds for RFC 8707's `resource`, which never had the append.

   **THE REPLAY RELAXATION IS AN OPT-IN SINCE #187 (2026-09-24), AND THE
   MODE IGNORES IT.** `redeemedCodes` in `oauth2.ts` answered an IDENTICAL
   repeat with the tokens it already bought outside the mode, for the reason
   written where it is declared; the OpenID conformance suite's
   oidcc-codereuse called that what it is — RFC 6749 section 4.1.2's MUST
   broken — so `checkCodeReplay()` now refuses in every mode unless
   `oauth2.codeReplayIdempotent` is on (off by default, a documented weaker
   option), and RFC 9700 mode refuses whatever it says. The test stacks
   leave the option off, and `tests/protocol/oauth2_sts_endpoints.js`
   asserts the refusal. **Since #614 the record keeps the issued `jti`s
   and NOT the token response, except under that setting**: a refusal
   revokes by `jti`, and only an identical repeat answered with the same
   bytes needs the bytes. A row written with the setting off has nothing
   to replay, so a repeat of it after the setting is turned on is refused
   (`STS-OAUTH-0958`)
   and what it bought revoked.
   It revokes the access, refresh and ID Tokens that
   code bought (RFC 6749 section 10.5), through `stats.revoke()` called by
   `oauth2.ts`, never by this module. It sits BELOW the two refusals that are
   more specific — a repeat that differs, and a code whose lifetime ran out —
   because those are already refusals in both modes and each deserves its own
   sentence.

   **TWO REQUIREMENTS ARE IN THE TABLE AS `enforced: 'no'` BECAUSE THEY ARE THE
   CLIENT'S**, not because they were skipped: the client must validate the ID
   Token's nonce and must not use a token before that succeeds. Nothing this
   server observes separates a client that checks from one that does not. What
   it can do instead is `oauth2.breakIdTokenNonce` — a deliberately wrong nonce,
   off by default, NOT part of this mode (it is useful in either), reported on
   `GET /oauth2/rfc9700` and logged on every token it spoils. That is the same
   device as the reserved password `invalid` (and `/spnego`'s three knobs,
   until #595 moved the page to the companion): a
   reachable negative. Do not fold it into the mode — a compliance flag that
   also breaks tokens is a flag nobody will turn on.

   **IT IS DEVELOPMENT MODE'S, NOT RFC 9700 MODE'S (#104, 2026-09-23).** Product
   mode honoured it until then. The row carries `onlyWhile: 'spoilsOnPurpose'`,
   so a product realm refuses turning it on (`STS-CORE-0103`, `config.js`'s
   `modeWriteProblem()`), and `idToken()` reads it through
   `mode.valueInForce()`, which answers the default in a product realm whatever
   is stored and says so once (`STS-CORE-0106`). The READ is the guard, because
   `global.mode` is itself a runtime setting and a realm can be switched with
   the value still stored; `GET /oauth2/rfc9700` reports it the same way, as it
   is in force.

   **THE TLS REQUIREMENT IS NOT A CHECK AND MUST NOT BE MADE ONE.** "An
   authorization response MUST NOT be sent over an unencrypted connection"
   cannot be refused per request — by the time anything here runs the request
   has already arrived, and refusing it would report the problem down the same
   channel. It is a property of the SOCKET, so `global.https` settles it at
   `listen()` in `server.js`, using `tls_server.js`'s ONE per-start certificate
   rather than a second pair (see rule 6: that is the same reasoning that put
   LDAPS 636 on it). The row in `REQUIREMENTS` therefore has FUNCTIONS for
   `enforced` and `note` — the only row that does — and `state()` calls them, so
   the table stays the single source rather than half of that row's meaning
   moving into the view. It reports `deployment` when the port is TLS and `no`
   with the reason when somebody has set `global.https` false to run the checks
   over plain http, which is a case that must stay reachable: a client that
   cannot trust a certificate regenerated every start should still be able to
   exercise the rest. `GET /oauth2/rfc9700` publishes every row with `enforced`
   as yes / detected / always / deployment / no, and a compliance mode that
   quietly skipped a requirement it advertises would be the most misleading
   thing in this repository. New requirements are rows in `REQUIREMENTS` and the
   checks cite them by id; do not add a check with no row.

   **The SCHEME is derived and nothing pins it.** `baseUrlOf()` builds every URL
   from `req.protocol` and the Host header, so an https.Server moves the RFC
   8414 document, the OpenID Provider Configuration, the OID4VCI and OID4VP
   metadata, the federation metadata, the DID document and the `iss` of every
   token together, with no module told about any of it. Do not "fix" that by
   hardcoding a scheme anywhere — it would be wrong on the default plain
   listener. The ONE exception is a PINNED `oauth2.issuer`: `issuerOf()` in
   `oauth2.ts` upgrades an `http://` pin to `https://` when the port is TLS and
   logs it, because a client MUST reject a document whose issuer is not the
   identifier it fetched from, and that failure names the issuer rather than the
   scheme. Pinning a different HOST still produces the mismatch it exists for.


3ah. **`oauth21.js` is OAuth 2.1 as a MODE, and it is a mode OF ITS OWN rather
   than RFC 9700 mode renamed (2026-09-13).** It follows
   draft-ietf-oauth-v2-1-16 — an Internet-Draft, which every row and
   `GET /oauth2/oauth21` say by revision — and it is a LEAF: `helpers.js` and
   `config.js`, nothing else, with every record it decides about PASSED IN.
   `oauth2_bcp.js`, `sender_constraints.js` (#34) and `oauth2.ts` require it.
   It decides; `oauth2.ts` answers,
   which is 3f's split.

   **`oauth2.oauth21` IMPLIES `oauth2.rfc9700`.** `oauth2_bcp.js`'s `enabled()`
   answers true for either, because OAuth 2.1 is OAuth 2.0 with the best current
   practices applied and every row in that file's table is one of them — so a
   2.1 realm gets every RFC 9700 check once, and this file holds only the
   difference. `state()` over there carries `enabled_by`, or a realm carrying
   only this flag would read on `/oauth2/rfc9700` as enforcing with
   `oauth2.rfc9700: false` beside it. **`global.https` derives from both**
   (through `processValue()`, so a realm moves no socket), and so do both
   compose healthchecks.

   **THE DIFFERENCE HAS TWO HALVES AND THE LOOSER ONE IS WHY IT EXISTS.** RFC
   9700 mode requires `redirect_uri` at the token endpoint (RFC 6749 section
   4.1.3, `STS-OAUTH-0147`) and at the authorization endpoint; OAuth 2.1 section
   10.2 removed the first and section 4.1.1 makes the second optional when one
   URI is registered. So `checkTokenRequest()` asks
   `oauth21.tokenRedirectUriRequired()` and the authorization endpoint defaults
   a missing `redirect_uri` to the one registered — **checked against the
   redirect allowlist first**, because it comes off an entry `ldapmodify`
   reaches. A sent `redirect_uri` is still compared in every mode. **The one
   code that still needs it is a code issued under the nonce exemption**, which
   has no PKCE, and the record carries `pkce_exempt` for exactly that.

   **THE STRICTER HALF**, each a row with a code in the reserved
   `STS-OAUTH-0270..0299` block:

   * **PKCE for every client** bar a confidential one WITH A CREDENTIAL ON FILE
     asking for `openid` with a `nonce` (section 7.5.1.1) — `bcp.credentialOnFile()`
     is that test, and it replaced two inline copies of one expression in
     `oauth2_bcp.js`. `code_challenge_method` is read RAW, because the code
     record stores `|| 'plain'`.
   * **A client that registered its own redirect URI** (section 2.3.1).
     `registeredUrisFor()` reads no fallback to `oauth2.redirectUris` in this
     mode, and `checkClientIdPresent()` runs FIRST so a missing `client_id` is
     not reported as an unregistered client.
   * **A token request naming a client that declares nothing** — refused BEFORE
     `applications.seen()`, so the refusal does not create the entry.
     `clientConfigOf().declared` is the predicate, and it is *anything a
     sighting never writes*, because every client_id that ever reached an
     endpoint has an entry. Exempt, and published as exempt: the pre-authorized
     code grant and the assertion grants with no client.
   * **A presented credential must verify; one method per request; client
     credentials only for an authenticated client.** RFC 9700 mode lets a secret
     from a public, unknown or empty confidential client through; section 3.2.2
     does not. `tokenClientDeclarationRefusal()` and
     `tokenClientAuthenticationRefusal()` are TWO functions because the endpoint
     asks them either side of the credential being observed.
   * **A JWT client assertion's `aud` is the issuer as its SOLE value**
     (draft-ietf-oauth-rfc7523bis-11). The signature is verified against the
     lenient list and `client_auth.js` then refuses by name, so the refusal is
     about the audience. **`verifiedOnce()`'s key carries the policy**, so the
     token endpoint's two questions about one document cannot have the first
     answer decide the second — they share one audience list and one flag, and a
     mismatch would re-verify and meet its own replay rather than be silently
     cached. The grant (6923) keeps the lenient list; rfc7523bis allows the
     token endpoint there.
   * **No SAML client authentication**, dropped from the metadata and refused at
     registration too (3f's mirror rule). The RFC 7522 GRANT is untouched.
   * **No repeated parameters, a ten-minute code, `error_description`'s
     grammar.** The last is applied in one wrapper — `oauth2.ts`'s local
     `oauthError()` over the helper — and in `redirectBack()`/`redirectTarget()`.

   **THREE CHANGES CAME WITH IT AND ARE IN EVERY MODE**, because they are fixes:
   private-use redirect URIs accepted and a scheme with no period refused
   (`common/validation.js`'s `redirectUriProblem()`, an ALLOWLIST where `uri` is
   a blocklist — see `common/CLAUDE.md`); a refresh token rotated from a narrowed
   refresh keeping the presented grant (the paragraph at 3f above); and a client
   secret that FAILS being rate limited, per realm and per client AND address,
   wherever a secret is checked. `/oauth2/logout` considers a private-use
   `post_logout_redirect_uri` only in RFC 9700 or 2.1 mode, and believes one only
   off the client's own list (`STS-OAUTH-0290`).

   **NOT DONE, AND WRITTEN DOWN**: the debugger's client side; and product mode
   still checks an OAuth `redirect_uri` only when one of the two modes is on.
   `tests/oauth21_mode.js` and `tests/redirect_uri_schemes.js` are the
   in-process half, mutation-tested against twenty mutants.

3av. **`fapi.js` IS FAPI 1.0 PART 1 BASELINE, AS A PROFILE OVER RFC 9700 MODE
   (#138, 2026-09-22).** One switch, `oauth2.fapi` — `off` or `1-baseline`;
   #139–#141 add FAPI 1.0 Advanced and the two FAPI 2.0 profiles as further
   values. A LEAF (rule 3): `helpers.js`, `config.js` and `async_hooks`;
   `oauth2_bcp.js`, `common/consent.ts`, `authorization_servers.ts` and
   `oauth2.ts` require it. It decides; `oauth2.ts` answers. rcbj's answers on
   #138:

   | Asked | Chosen |
   |---|---|
   | Where the switch lives | A realm-runtime setting AND a named authorization server's `fapi` member |
   | RFC 9700 mode | Implied by every profile, as OAuth 2.1 mode implies it |
   | The OpenID conformance suite | A separate ticket |
   | Item 12's consent | The person's own; an administrator's global consent does not count, the hosted surfaces included |
   | The hosted surfaces, which used `client_secret_basic` | `private_key_jwt`, with no credential in any browser |

   **THE PROFILE IS AMBIENT, BECAUSE A NAMED SERVER IS NOT A REALM.**
   `oauth2_bcp.js`'s `enabled()` is asked from a dozen places that have no
   request, and a realm's setting reaches them because the realm is ambient.
   A named authorization server is chosen by a path segment, so `forProfile()`
   in `oauth2.ts` runs each `/{id}/oauth2/…` handler inside
   `fapi.withProfile()` with that server's value (`fapiOf()`, read off
   `capabilitiesOf(id, {}, 'server')`), and `asMetadata()` enters it too for a
   named server's document. `profile()` reads the ambient value first and the
   setting second; `off` there opts the server out of its realm's profile. The
   `fapi` catalogue row is `document: 'server'`: it is published in no
   discovery document, and `setMember()` refuses a value that is not a profile
   or `off` (`STS-ADMIN-0795`).

   **WHAT IT ADDS TO RFC 9700 MODE**, each with its code: PKCE with S256 for
   every client (`STS-OAUTH-0573`), `redirect_uri` sent and https (`0574`, a
   400 on this server), `nonce` with `openid` (`0575`) and `state` without it
   (`0576`) — all in `vetAuthorizationRequest()`, so a pushed request is
   vetted too; the confidential client methods at the token and PAR endpoints
   (`0580`) and at registration (`STS-REG-0174`, with key sizes `0175` and
   https redirect URIs `0176`); one client identifier per request (`0581` —
   `presentedClientIds()` reads the Basic user, the body's `client_id` and an
   assertion's `sub`); an unbound access token capped at 600 s in
   `accessToken()` and in `expires_in`; the metadata narrowed after
   `bcp.applyToMetadata()`; and consent — `consent.required()` is true under a
   profile and `outstanding()` stops reading global consents.
   `global.https` derives from the setting as from the other two modes.

   **THE REFUSAL AT THE TOKEN ENDPOINT IS OFTEN NOT FAPI'S.** With the
   metadata narrowed, a `client_secret_basic` client meets the advertised-methods
   check first (400 `invalid_client`); `0580` catches a client whose server
   profile re-advertises a secret method.

   **THE HOSTED SURFACES AUTHENTICATE BY `private_key_jwt`, IN EVERY MODE**
   (`common/oidc_rp.ts`, "HOW A SURFACE AUTHENTICATES"). Under FAPI their
   seeded `client_secret_basic` would have locked the console out of a FAPI
   realm. The key is issued by the realm's CA through `pki.issueSigningKeyPair()`
   and stored with `applications.storeIssuedJwtKeyPair()` — the same seven
   attributes `/admin/pki` writes — under a cluster claim so two nodes do not
   issue two keys; codes `STS-AUTHN-0207..0209`. A persisted entry seeded
   before this keeps the method it declares: nothing migrates it.

   **NOT DONE**: the OpenID conformance suite (a ticket of its own); items the
   profile puts on the CLIENT; a `request_uri` or JAR requirement, which is
   FAPI 1.0 Advanced (#139). `tests/fapi_baseline_units.js` holds the library
   and the surfaces' key in a child process; `tests/protocol/sts_fapi_baseline.js`
   drives a FAPI realm over HTTP, the portal's sign-in included.

   **FAPI 1.0 ADVANCED (#139, 2026-09-22) IS THE SECOND VALUE OF THE SAME
   SWITCH**, `oauth2.fapi=1-advanced`, and it is Baseline and more: Part 2
   section 5.2.2 opens by requiring Baseline's section 5.2.2, "except that
   Section 5.2.2-7 (enforcement of RFC7636) is not required" — so
   `authorizationRefusal()` asks PKCE only of a PUSHED request under Advanced
   (item 18), and a challenge that is sent is still held to S256. rcbj's
   answers:

   | Asked | Chosen |
   |---|---|
   | JARM (#143) | Built here, so both response types Advanced allows work |
   | Sender constraint | mTLS OR DPoP by default; `oauth2.fapiRequireMtls` (runtime, per realm) makes it mTLS only, which is what FAPI 1.0 names |
   | Algorithms | PS256 by default for what this server signs; a setting chooses the access-token algorithm (`oauth2.accessTokenSigningAlg`, and a named server's `access_token_signing_alg`); section 8.6's PS256/ES256 held under Advanced; the setting built for the whole classical table because rcbj wants every algorithm, post-quantum ones included, eventually |
   | The hosted surfaces | CONFORM, not exempted |

   **WHAT ADVANCED ADDS**, each with its code:
   * a signed request object (`requiresSignedRequestObject()` feeds
     `request_object.ts`'s `signedRequired()` and the authorization
     endpoint's gate), with exp and nbf within 60 minutes (`STS-OAUTH-0584`)
     and aud the issuer (`0585`);
   * `code id_token`, or `code` with a JARM mode (`0582`);
   * the ID Token's `s_hash` — added in EVERY mode, because an unknown claim
     is ignored and the detached signature is only whole with it;
   * a sender-constrained token or no token at all (`0583`), asked above the
     grant switch, with `mtls_endpoint_aliases` published wherever the main
     port asks for a certificate (every endpoint is its own alias), or on
     `global.mtlsBaseUrl` when that is set, and omitted behind an edge that
     has neither (3an, #1342);
   * `tls_client_auth`, `self_signed_tls_client_auth` or `private_key_jwt`,
     no `client_secret_jwt` and no public client (`0580`, `STS-REG-0174`);
   * registration's response types (`STS-REG-0178`) and algorithms
     (`STS-REG-0177`);
   * PS256 or ES256 for a client assertion or a request object (`0586`).
   `applyToMetadata()` narrows every signing list to the two and drops
   RSA1_5, and runs a SECOND time in `oidcMetadata()`, inside a named server's
   own profile, because that function's merge puts the OIDC lists back.

   **THIS SERVER'S OWN SIGNATURES FOLLOW ONE DEFAULT**: `fapi.defaultSigningAlg()`
   is PS256 under Advanced and '' otherwise, and the ID Token, the access
   and refresh tokens (`accessTokenAlg()`), UserInfo's refusal, the RFC 9701
   introspection response and JARM all read it. `helpers.signJwt()` takes an
   `algorithm` now and signs any classical one with this realm's own key
   (`ownSignerFor()`), so every token is still COUNTED through it — the ID
   Token routes its RSA and curve algorithms there too. **`verifyOwnJws()`
   and `verifyOwnCompactJws()` verify by the token's own algorithm** against
   the realm's key of that family (`ownCandidatesFor()`, standbys included),
   which is safe only because every candidate is of the algorithm's family —
   an HMAC token keyed by the public certificate verifies against nothing.
   The published RSA JWK names no `alg`, so PS256 needs nothing new there.
   `id_token_hint` verifies RS* and PS* alike. GNAP's own tokens and its ID
   Token subject assertion still pin RS256: NOT DONE.

   **THE HOSTED SURFACES UNDER ADVANCED** (`common/oidc_rp.ts`,
   `advancedRedirect()` and `openJarmResponse()`): the request becomes an
   ES256 request object signed with the surface's issued key, asking
   `response_mode=jwt`, PUSHED with `private_key_jwt` (by value where PAR is
   off); the callback verifies the JARM response against the realm's JWKS
   before reading `code` or `state` (`STS-AUTHN-0210`, `0211` for a refused
   push); and with `oauth2.fapiRequireMtls` on, the loopback presents the
   CA-issued certificate that came with the surface's key
   (`surfaceCertificate()`), so the tokens are bound to it. `beginSignIn()`
   answers a PROMISE under Advanced, and its three callers settle it; a value
   otherwise, in the same tick as before.

   **NOT DONE**: the conformance suite (#176); a post-quantum access token
   (`accessToken()` is synchronous); GNAP's RS256 pins.
   `tests/fapi_advanced_units.js` and `tests/protocol/sts_fapi_advanced.js`
   hold it.

   **THE FAPI 2.0 SECURITY PROFILE (#140, 2026-09-22) IS THE THIRD VALUE,
   `2-security`, AND IT IS NOT BUILT ON 1.0.** Its own requirement table
   (`FAPI2_REQUIREMENTS`), and the rows split: `v1()` for FAPI 1.0's (the
   nonce and state rules, the 600-second cap on unbound tokens — 2.0 binds
   every token — and item 12's consent), `fapi2()` for 2.0's, `enabled()` for
   the few both ask. rcbj's answers:

   | Asked | Chosen |
   |---|---|
   | Refresh rotation (5.3.2.1 item 9) | Off; `oauth2.refreshTokenRotation` forces it, as the "extraordinary circumstance" |
   | TLS (5.2.2) | BCP 195 for EVERY listener by default, TLS 1.3 strongly preferred — `tls/CLAUDE.md` |
   | DPoP nonces (item 10, a MAY) | Left to `oauth2.dpopNonceRequired` |
   | Consent | The ordinary rules; the own-consent rule is FAPI 1.0's |

   **WHERE EACH RULE IS ASKED**: confidential clients by mTLS or
   `private_key_jwt` (`clientAuthenticationRefusal()`, registration);
   sender-constrained tokens by mTLS or DPoP, never the mTLS-only flag
   (`senderConstraintRefusal()`); the assertion's `aud` as a STRING —
   `strictAssertionAudience()` turns on OAuth 2.1's sole-issuer rule at the
   three sites that compute `strictAudience`, and `client_auth.js` refuses a
   one-element array under the profile; PAR required (`requiresPar()`, one
   more source in `pushedRequestPolicyRefusal()`, `STS-OAUTH-0419`) and
   client-authenticated (`parAuthenticationRefusal()`, `0589` — a backstop:
   RFC 9700 mode's own check refuses first for a declared confidential
   client); `redirect_uri` sent, which stops OAuth 2.1 mode's default to the
   registered one under ANY FAPI profile; code only (`0582`) and PKCE always;
   http only to a loopback redirect (`redirectUriAllowed()`, section 5.3.2.2
   item 8); codes of 60 seconds (`codeLifetimeMs()` in `authCodeTtlMs()`) and
   request_uris under 600 (`requestUriLifetimeS()` in `par.ts`); an `iat` or
   `nbf` more than 60 seconds ahead (`futureTimestampRefusal()`, `0590`) on a
   client assertion — read UNVERIFIED, only to refuse — a request object and a
   DPoP proof, because `jsonwebtoken` does not look at a future `iat` at all;
   PS256, ES256 or EdDSA (`profileSigningAlgs()`), EC keys of 224 bits, DPoP's
   own algorithm list narrowed too; RSA1_5 refused under both 1.0 Advanced
   and 2.0 (RFC 8725 section 3.2, which 5.4.1 item 1 adopts).

   **ROTATION HAD A GAP UNDER FAPI 1.0 TOO, CLOSED HERE.**
   `sender_constraints.js`'s `rotationRequired()` reads its sources directly
   and did not list `fapi.enabled()`, so a FAPI 1.0 realm implied RFC 9700
   mode everywhere but rotation. It lists it now, and asks
   `forbidsRotation()` before any mode for 2.0.

   **THE SURFACES under 2.0 take `advancedRedirect()` without JARM** — the
   push, `code`, `private_key_jwt`, DPoP — and, with the ordinary consent
   rules, their seeded global consent counts again.
   `tests/fapi2_units.js` and `tests/protocol/sts_fapi2.js` hold it; the
   Attacker Model's mapping is in `docs/v1.3.x/oauth-security.md`.

   **FAPI 2.0 MESSAGE SIGNING (#141, 2026-09-22) IS THE FOURTH VALUE,
   `2-message-signing`: the Security Profile PLUS ALL THREE COMPONENTS** —
   rcbj's choice over a switch per component, though the specification lets
   an ecosystem adopt one, two or three. `fapi2()` is true for it, so every
   2.0 rule holds, and `messageSigning()` adds: a signed request object
   required (`requiresSignedRequestObject()`, so a push of plain parameters is
   `STS-OAUTH-0415`) held to Advanced's exp/nbf/aud rule
   (`requestObjectRefusal()` — section 5.3.2 asks the same three things);
   JARM required (`STS-OAUTH-0591`, and discovery lists JARM's modes alone);
   and RFC 9701's signed introspection, which every JWT introspection response
   here already was. Section 5.2's non-repudiation is guidance, answered in
   `docs/v1.3.x/oauth-security.md` (keep the retired keys and the audit log). **THE
   FINAL SPECIFICATION HAS NO RFC 9421 SECTIONS**, though the #45 review was
   written against a draft that did; rcbj split HTTP signatures on the resource
   servers out to #178. The surfaces ask for JARM under this profile as under
   Advanced. `tests/fapi2_message_signing_units.js` and
   `tests/protocol/sts_fapi2_message_signing.js` hold it.

3aw. **`jarm.ts` IS JARM, THE JWT-SECURED AUTHORIZATION RESPONSE (#143, BUILT
   IN #139, 2026-09-22), IN EVERY MODE.** FAPI 1.0 Advanced needs it, and it
   is a final specification of its own that any client may ask for, so it is
   not a FAPI-only feature. A library (rule 3): `common/` modules,
   `introspection_jwt.ts` for the key selection and `fapi.js`; `oauth2.ts`
   requires it.

   **ONE PLACE SENDS IT: `redirectBack()`.** Every authorization response —
   success, `fail()`'s errors, a consent refusal — goes through that function
   with the request's `response_mode`, so a JARM branch there covers them all
   (`jarmRedirect()`); the interstitial link RFC 9700 mode shows instead of a
   redirect carries the JARM response too (`jarmUrl()`). The client and the
   response type are put on `res.locals.stsJarm` at the top of
   `authorizeRequest()`, from the request as resolved (a request object's
   own). A response that cannot be made — a registration this service can no
   longer honour — is a 400 on this server (`STS-OAUTH-0588`), never sent
   unsecured.

   **THE MODES** (section 2.3): `query.jwt`, `fragment.jwt`, `form_post.jwt`,
   and `jwt` — a query for `code` (and `none`), a fragment otherwise.
   `query.jwt` with `token` or `id_token` is refused unless the client
   registered encryption (section 2.3.1, `STS-OAUTH-0587`).

   **THE JWT** (section 2.1): the fields as they would have been in the URL,
   `expires_in` a number, plus `iss` (the RFC 9207 value), `aud` (the client)
   and `exp` (`oauth2.jarmResponseLifetimeS`, at most 600). Signed with
   `authorization_signed_response_alg` — RS256 by default, PS256 under
   Advanced, an HMAC keyed by the client secret — and encrypted where the
   client registered `authorization_encrypted_response_alg` / `_enc`, to its
   inline `jwks`, exactly as an ID Token is. The three members are
   attributes since #290 (`oauthAuthorization*`, read through
   `clientConfigOf()` — common/CLAUDE.md);
   `applications.jarmMetadataProblem()` owns the grammar (`STS-REG-0179`)
   and `jarm.registrationKeyProblem()` the key (`STS-REG-0180`). Discovery lists the four modes and the three
   `authorization_*_values_supported` members.

   **NOT DONE**: JARM for the device and CIBA flows (not built here). The
   encryption key may come from a fetched `jwks_uri` since #120.

3i. **`client_auth.js` verifies all six token-endpoint methods, and it is the
   PROTOCOL half of section 2.5.** `oauth2_bcp.js` decides whether a client has
   to authenticate at all (the policy); this decides whether what arrived proves
   it (the mechanics). It registers nothing and requires `common/` libraries,
   `mtls.js`, `assertion_grant.js`, `saml_assertion_grant.js` and — since #229
   — `client_attestation.ts` (the two attestation methods, 3bm), none of which
   requires it back, so it cannot join a cycle. Four things:

   **NOTHING FALLS THROUGH UNCHECKED ANY MORE.** `private_key_jwt` and
   `client_secret_jwt` used to be advertised and ACCEPTED without an assertion
   being looked at — worse than not offering them, because a client author came
   away believing a check had happened. A method this file cannot verify is now
   REFUSED, and `token_endpoint_auth_methods_supported` is built from
   `METHODS` so the metadata cannot advertise one that would not be.

   **THE METHOD DECIDES THE ALGORITHM FAMILY, NOT THE HEADER.** An assertion
   nominating `HS256` for `private_key_jwt` is refused rather than verified —
   verifying it would use the client's PUBLIC key as an HMAC secret, which is
   the classic JWT forgery and one anybody can perform.

   **AN ENTRY MAY DECLARE SEVERAL METHODS (2026-10-01, rcbj)** —
   `oauthTokenEndpointAuthMethod` is a list, a checkbox per method on the
   application's page, and `none` is refused beside any other
   (`applications.authMethodsProblem()`, `STS-REG-0207`) because it is what
   makes a client public. `clientConfigOf()` carries them as
   `token_endpoint_auth_methods`, its single `token_endpoint_auth_method`
   being the first (all a "public or confidential" reader needs, and what RFC
   7591's single-valued member reports). **`methodFor()` picks the one this
   request PRESENTED** — the assertion type, a Basic header or a body secret,
   the attestation headers, a client certificate — and `verify()` is still
   told exactly one method; nothing tries methods in turn, which would spend a
   single-use assertion on a method the client did not use. Where a client
   declares both JWT methods the assertion's `alg` chooses between them, and
   that does not reopen the forgery above: an HMAC `alg` selects
   `client_secret_jwt`, verified with the client's SECRET, never with its
   public key. `oauth2_bcp.js`'s two verification sites, the advertised-method
   checks in `oauth2.ts`, `mtls.declaredRefusal()` and the attestation's
   `requestRefusal()` all ask about the presented method.

   **THE UNVERIFIED `sub` SELECTS, IT DOES NOT ESTABLISH.** OIDC Core section 9
   lets a `private_key_jwt` request omit `client_id`, so `clientFrom()` reads
   the assertion's `sub` unverified — safe for exactly one purpose, choosing
   which registered client to check AGAINST, because the assertion is then
   verified against that client's keys with `iss` and `sub` required to match.
   Do not read anything else out of an unverified assertion.

   ~~**`jwks_uri` IS RECORDED AND NEVER FOLLOWED**, which is the same refusal
   `wsfed.ts` gives `wreqptr`.~~ **REVERSED BY #120 (2026-09-22)**: a
   registered `jwks_uri` is fetched — see *OpenID Connect Registration*
   below. `wreqptr` keeps its refusal, because it arrives on the request.

   **THREE SOURCES OF KEY SINCE 2026-09-10, AND THEY ARE ORed.** What the client
   REGISTERED (`oauthJwks`), what this service ISSUED it from its own
   certificate authority (`oauthAssertionJwks`), and an `x5c` the assertion
   carries — the last used only after `common/pki.js` has shown it chains to
   this realm's Root. **Two attributes and not one**: the issue path must not
   overwrite keys a client registered, and a client holding both was given both
   deliberately.

   **A CLIENT ASSERTION IS VERIFIED ONCE PER REQUEST (2026-09-13)**, and that
   was a live bug rather than a tidiness. The token endpoint asks this file
   twice about one request — `oauth2_bcp.js`'s `checkClientAuthentication()` in
   RFC 9700 mode, then `observeClientAuthentication()` in every mode — and each
   used to spend the `jti`, so the second met a replay of the request's own
   document: the client was OBSERVED as unauthenticated, a role requiring
   `ALL_AUTHENTICATED_APPLICATIONS` refused it, and product mode's
   `requiresClientSecret()` (renamed `requiresConfidentialClientAuthentication()`
   on 2026-09-17) would have refused it `invalid_client`.
   `verifiedOnce()` keeps the promise for a document on the request object under
   a Symbol, keyed by method, client, type and the document itself.
   `tests/protocol/sts_jwt_bearer_grant.js` section 14 is the over-HTTP proof and
   was mutation-tested by removing it.

   **AND AN ASSERTION MAY ARRIVE ENCRYPTED**, which is RFC 7523 section 3 claim
   10 and reaches BOTH parameters. It is unwrapped by
   `assertion_grant.unwrapAssertion()` — one function for both halves of the
   profile — with the client secret passed for the symmetric algorithms, because
   a `client_secret_jwt` client's only shared key IS its secret. A plain
   three-part JWS comes back untouched, so every client that authenticated with
   one before this existed is on exactly the path it was. **A PBES2 one is
   opened only for a client that registered that exact alg as its
   `request_object_encryption_alg`** (`STS-KEYS-0273`), checked before any
   key is derived: its `p2c` is the sender's choice and the caller is not yet
   authenticated, and RFC 7523 defines no client member of its own for an
   assertion's encryption, so the request-object registration (3ak) is the
   one that says which alg a client encrypts to this server with.


3h. **`mtls.js` is a library like `dpop.ts`, and it is the OTHER half of RFC
   9700 section 2.2.** `dpop.ts` binds a token to a KEY proved per request;
   this binds it to the CLIENT CERTIFICATE the TLS connection was made with (RFC
   8705 section 3). It registers nothing and requires only `helpers.js`,
   `config.js` and `common/crypto.js` (and `common/tls_client_certificates.js`
   lazily), so it cannot join a cycle. Five things are load-bearing:

   **`dpop.ts` REQUIRES IT, and that is where the resource-server check goes.**
   `presentedAccessToken()` there is the single check `/oauth2/userinfo` and the
   three credential endpoints share — the same reasoning that put that function
   in `dpop.ts` rather than in `vc_issuer.js`. A second check beside it would be
   a fourth caller nobody updated.

   **The thumbprint is of the DER**, base64url, unpadded — not the PEM, not the
   public key, not hex. Every other spelling looks right in a log and matches
   nothing, so `thumbprintOf()` is the only place it is computed and both ends
   of the comparison go through it.

   **An UNVERIFIED certificate still binds.** `server.js` sets
   `rejectUnauthorized: false` on the main listener, and that is not a hole: RFC
   8705 section 3 binds to the CERTIFICATE and permits a self-signed one
   explicitly — the proof is that the same key completed this handshake, not
   that a CA vouched for it. Requiring verification would make the feature
   unreachable, since the client truststore starts empty by design.

   **A REVOKED certificate is NOT verified, since 2026-09-12**, and it still
   binds. `peerVerified()` reads `req.certificateRevocation` — which
   `common/app.js` computes before any route through
   `common/revocation_status.js` — and answers `verified: false` with
   `CERT_REVOKED` (or `REVOCATION_STATUS_UNKNOWN` under hard-fail) for a chain
   the policy refused, so every caller resolving a certificate to an identity
   refuses it. `client_auth.js`'s `verifyCertificate()` refuses the same
   verdict for both RFC 8705 section 2 methods, BEFORE the subject or thumbprint
   match — a revoked certificate is a client secret its issuer withdrew. RFC
   8705 section 3 BINDING is deliberately untouched: it authenticates nobody.

   **The confirmation is MERGED with the DPoP one, never replaces it.** A client
   that presented a certificate AND sent a proof demonstrated both, and a token
   recording one would discard a check somebody performed. The REFRESH token is
   bound too — otherwise the long-lived half of the grant stays a bearer
   credential that mints bound tokens for whoever holds it, which is worse than
   not binding at all because the `cnf` on what it mints implies a guarantee
   nobody checked.

   **RFC 8705 SECTION 2 AND THE REST OF SECTION 3 ARE 3an.** This paragraph
   and the ones above it are the binding as it stood before 2026-09-13, and they
   still hold; 3an is what was added to them.

   **The request reaches `accessToken()` through ONE funnel.** The token
   endpoint's `issue()` adds `request: req` to every grant's options, so six
   call sites did not have to remember it — five that would and a sixth added
   later that would not, the reasoning that keeps `signJwt()` the single counter.
   Only available where the main port is TLS, and
   `tls_client_certificate_bound_access_tokens` is advertised only there: a
   client reads a metadata member as a promise.


3an. **RFC 8705, BOTH HALVES, AND THE CLIENT CERTIFICATE MAPPED TO AN
   APPLICATION (2026-09-13).** 3h and 3i are what existed: a binding that bound
   whatever certificate arrived, and a `tls_client_auth` that compared a
   registered DN to the subject by exact string and logged that no chain was
   checked. rcbj asked for both use cases, reusing the certificate-to-identity
   mapping a person's TLS client certificate signs them in by, and chose
   **implicit AND explicit matching**, a **door on the application's Credentials
   section**, **declared refusals in every mode** and **in-process tests**.

   **`tls_client_auth` HAS TWO MAPPINGS AND BOTH NEED A VERIFIED CHAIN.**
   `client_auth.js`'s `verifyCertificate()` asks `mtls.peerVerified()` first —
   the listener's chain, revocation and `tls_client_certificates.js`'s identity
   gate in one answer — and refuses anything unverified (`STS-OAUTH-0480`) or
   issued here and not an identity (`0481`). Then: a certificate the gate names
   as issued to an APPLICATION must be THIS client's (`0484` otherwise, whatever
   subject it registered — section 7.4) and still on its record
   (`tls_client_certificates.stillHeld()`, `0483`); anything else is matched
   against the ONE registered subject parameter by
   `common/certificate_subject.js` (`0485`, `0486` with none, `0482` for two an
   `ldapmodify` left). The five parameters live in five attributes, at most one
   set (`applications.mtlsAttributeProblem()` / `mtlsMetadataProblem()`,
   `STS-REG-0130..0136`), and RFC 7591 registration writes and clears them.
   **At most one, not exactly one**, because none is the implicit mapping.
   `credentialOnFile()` answers true for both certificate methods, so a declared
   certificate client is never waved through as half-configured.

   **`self_signed_tls_client_auth` READS THE RFC's `jwks` NOW** — a key's
   `x5c[0]` — beside the thumbprint attribute this service invented first.

   **THE DECLARATION IS HELD TO IN EVERY MODE** — `mtls.declaredRefusal()`, asked
   at the token endpoint after the observation and at `/oauth2/par`: a declared
   certificate method that did not authenticate is 401 `invalid_client` with the
   verifier's own code (`0488` when there is none), and
   `tls_client_certificate_bound_access_tokens` with no certificate is 400
   `invalid_request` (`0487`). The standing rule mode-gates refusals; these two
   are refusals the CLIENT asked for. Registration refuses the flag where the
   main port is not TLS (`STS-REG-0133`, 3f's mirror). Introspection and
   revocation do not ask it.

   **SECTION 7.1 AT THE REFRESH GRANT.** `mtls.refreshBindingApplies()` skips the
   refresh token's `x5t#S256` comparison only for a client that authenticated BY
   CERTIFICATE on this request AND is the token's own `client_id` — the check
   RFC 6749 puts on a refresh is RFC 9700 mode's here, so without the second half
   a certificate client could redeem another client's bound refresh token. The
   new tokens bind to the new certificate. A public client's refresh token keeps
   the check (section 4).

   **`/admin-api` AND THE EMBEDDED DEBUGGER CHECK THE BINDING** (`STS-API-0110`,
   `STS-DBG-0030`), where they verified signature, type, issuer and audience and
   never `cnf`. UserInfo, the credential endpoints, SCIM and SSF already did,
   through `dpop.presentedAccessToken()`.

   **AN `/admin-api` TOKEN FOR A CLIENT THAT DECLARED A CERTIFICATE IS BOUND
   OR NOT ISSUED (#1050, 2026-10-27).** rcbj's decision on #520: "bound
   tokens only, no bare certificate as a credential" — a certificate is
   never a credential AT the management API, but a client that declares one
   (`mtls.certificateDeclaration()`: a certificate method AMONG its methods,
   or the section 3.4 flag) gets tokens for it only bound. What was already
   closed: a client whose only method is a certificate one cannot
   authenticate without one, at every grant, since `declaredRefusal()`; the
   section 3.4 client is refused without a certificate (`0487`); a bound
   refresh token keeps its binding (7.1 above); and a bound token is held to
   its certificate at the gate (`STS-API-0110`). What was OPEN, and is closed
   by `oauth2.adminApiBindingRefusal()` in `tokenSet()` (every grant at the
   token endpoint, token exchange and refresh included, and the CIBA push):
   **a client declaring a certificate method BESIDE a secret** (2026-10-01),
   which `declaredRefusal()` rightly holds to the secret it sent, so it was
   minted an unbound administrative token (`STS-OAUTH-0489`); **the CIBA
   push**, minted on no connection; and **the implicit and hybrid
   responses**, minted at the authorization endpoint on the browser's
   connection, refused there before the code (`STS-OAUTH-0490`). "For the
   management API" is `RegisteredTargets.namesManagementApi()` — the API's
   own `namesThisApi()` where there is a request, and `<base>/admin-api` or
   the configured `adminApi.audience` where there is none. A token for any
   other resource is untouched: binding stays the client's choice there, and
   the rule is the one resource server where a stolen token administers the
   service. **ONE CLIENT'S DPoP KEY STOOD FOR ITS CERTIFICATE THROUGH
   PHASE 3 OF THE PEP TOKEN PLAN (#1827's follow-up), AND NO LONGER DOES:**
   `sts-remote-pep` declared the section 3.4 flag from #1827, and while it
   did, `sender_constraints.js`'s `dpopStandsForCertificate()` let a
   verified DPoP proof satisfy `declaredRefusal()`, a `jkt` satisfy
   `adminApiBindingRefusal()` and a `cnf.jkt` token pass `0137`. **Phase 4
   (rcbj, 2026-11-16) retired the PEP's client certificate**: the seed no
   longer declares the flag, an entry an earlier build seeded has it
   CLEARED at every start (`applications.js`'s `fillRetiredClientFlags()`,
   audited as `application.update`), and the exception is gone — so
   `sts-remote-pep` meets these rules as any client does, and declares
   nothing they ask about. A token request from it with no DPoP proof is
   `STS-OAUTH-1012` (`sender_constraints.js`'s `REMOTE_PEP_CLIENT`),
   reachable now that `0487` no longer answers first.
   **The gate holds the other end** (`STS-API-0137`,
   `mgmt-api/CLAUDE.md`), reading the declaration NOW, so a token issued
   before the rule or before the declaration is refused too. In every mode,
   for `declaredRefusal()`'s reason. `tests/rfc8705_mtls.js` section m.

   **NOT DONE**: the debugger listener does not ask for a client certificate,
   so a bound token is refused there rather than usable. A certificate from
   a proxy header is 3f, and an edge peer is never that proxy (`tls/CLAUDE.md`).
   `tests/rfc8705_mtls.js` holds the bindings.

   **THE DIRECT NAME (#1342).** `global.mtlsBaseUrl` (`STS_MTLS_BASE_URL`,
   empty, runtime, group Global) is the https origin a client presents a
   certificate on. The write rule is `STS-TLS-0091` and stores nothing on a
   refusal: an https origin, no path, query or userinfo, the default port
   443 omitted, a host other than the pinned public issuer
   (`global.publicBaseUrl`, else `oauth2.issuer`), a host listed in
   `tls.hostnames`, and the main port asks for a certificate or a custom
   `oauth-oidc` listener does. It joins the cluster agreement settings
   beside `global.publicBaseUrl`.

   **IT IS THE SERVICE'S, NEVER ONE REALM'S (#2478).** The row is
   `perProcess`, so a realm override is refused at write (`STS-CORE-0015`)
   and `admin-ui/admin_scope.ts` names it beside `global.publicBaseUrl`.
   Two realms with two direct names would need two certificates on one
   socket and two edge routes; one base, and the realm prefix, is the
   design. **Back-compatibility**: 1.1.0 had no such setting, so only a
   1.2.0 development build can hold a realm override; one is LEFT in the
   store, logged at the restore (`STS-CORE-0008`) and never read — the same
   path every per-process row takes, rather than a migration that deletes
   an operator's row. The companion rule `publicPinWriteRule` refuses,
   while the base is set, a `global.publicBaseUrl` or `oauth2.issuer` write
   that leaves nothing pinning the issuer or pins either on the direct
   host (`STS-TLS-0100`) — process or realm: the realm form of that write
   is the one that would put a realm's issuer on the direct name.

   Empty keeps today's self-alias — `mtls_endpoint_aliases` equal the
   canonical endpoints — unless `global.edgeProxies` is non-empty and the
   base is empty and no custom listener asks for a certificate. Then
   `tls_client_auth` and `self_signed_tls_client_auth` leave the three
   `*_auth_methods_supported` lists and
   `tls_client_certificate_bound_access_tokens` is omitted, before
   `fapi.applyToMetadata`. Logged once as `STS-TLS-0092`.
   `global.trustedProxies` alone does not omit. A custom listener that asks
   still wins over the base for the alias host.

   The issuer stays the public origin. The aliases are the direct base plus
   the realm prefix plus the endpoint's OWN PATH, parsed from the endpoint
   (`mtlsAliasOf()`), never a string replacement of a prefix — which
   silently did nothing for a realm pinned only by `oauth2.issuer` until
   #2478. An endpoint that is not a URL under the realm prefix is left
   where it is and logged once (`STS-TLS-0099`). Token, revocation,
   introspection, PAR and userinfo; and since #2478
   `device_authorization_endpoint`, `backchannel_authentication_endpoint`
   (OIDC document) and `grant_management_endpoint` where each is on. They
   are added only when the base or a listener moves them; with every
   endpoint its own alias the document keeps the members it had. Discovery fetched on the direct host (`Host` equals that host;
   `X-Forwarded-Host` is not read) answers 303 through
   `helpers.pinnedPublicUrl` of the same path, `Cache-Control: no-store`.
   `Location` is never built from `Host`. A bound token presented at the
   public name is still `STS-OAUTH-0091`. The cross-host handoff and the
   empty edge certificate view are `tls/CLAUDE.md`. AuthZEN's five
   decision endpoints use the direct base when caller authentication asks
   for a certificate (empty, `mtls` or `mtls+bearer`) and the base is set;
   bearer stays public, and `policy_decision_point` stays public
   (`authzen/CLAUDE.md`). `helpers.pinnedPublicUrl()` reads the advertised
   base of the listener the path's application is mapped to before the
   main pin (#2478), so a sign-in screen on a custom listener is where the
   direct name sends a browser back to. A client assertion should carry the
   issuer as `aud` (`docs/v1.3.x/cdn.md`).

3j. **`authorization_servers.ts` makes one process BE several authorization
   servers, and the document is the server rather than a description of one.**
   The path component both discovery shapes carry selects one; its endpoints
   live under that name (`/{id}/oauth2/…`, registered in one block in
   `oauth2.ts` so the prefixed set cannot drift from the unprefixed one); and
   the capabilities in its document DRIVE those endpoints. A library requiring
   only `common/` libraries, the claims and the unit of work. Twelve things:

   **EVERY AUTHORIZATION SERVER STARTS EQUAL, and every name is one.** An
   unconfigured profile has the defaults `asMetadata()` builds, and a name
   nobody has configured is CREATED on first sight — by an endpoint or by a
   metadata fetch, since reading the document is accessing the server. It is
   marked `autoCreated` so the console can tell the two apart. Bounded at
   `oauth2.maxAuthorizationServerProfiles` (200, `MAX_PROFILES` until
   2026-09-12), past which a name is still SERVED with the defaults and
   simply not recorded: the id comes off a URL path, so any caller can invent
   one, and a load generator must not take the feature away from the names that
   matter. **Nor from an administrator (2026-12-22):** `create()` on a full
   registry drops the `autoCreated` profile nobody configured that was asked
   for longest ago (`makeRoom()`), and refuses only when every one held is
   somebody's. A request never drops one.
   `tests/authorization_server_room.js`.

   **`capabilitiesOf()` IS READ BY BOTH THE DOCUMENT AND THE ENDPOINTS.** That
   is the whole of how they are kept in step — there is no second table of what
   `tenant1` does that could disagree with what `tenant1` advertises. An
   enforceable member is marked `enforces` on its catalogue row; anything else
   is published and not read.

   **A REMOVED MEMBER MEANS THE CHECK DOES NOT RUN**, and that is the honest
   reading rather than a gap: a client cannot learn from an absent
   `code_challenge_methods_supported` that PKCE is unavailable, so a server that
   refused every method on the strength of having removed the member would be
   enforcing something it never said. `capabilityList()` returns null for it and
   every caller distinguishes null from an empty list.

   **A CREDENTIAL DOES NOT CROSS BETWEEN THEM.** The authorization code carries
   `authorization_server` and the token endpoint refuses one issued by another.
   They publish different capabilities and are presented to a client as separate
   servers; one process serving several must not let a credential leak between
   them.

   **`asBaseOf(req)` IS WHAT EVERY ISSUER AND AUDIENCE IS BUILT FROM.** A named
   authorization server is its own issuer, so its tokens' `iss`, their `aud`,
   and the RFC 9207 `iss` on its authorization responses all carry its path —
   and its document says the same, which is what a conforming client checks.
   **The sign-in return URL has to carry it too**: `returnTo` was hard-coded to
   `/oauth2/authorize`, which sent every named server's SECOND pass — the one
   that issues the code — to the default server, and the code came out belonging
   to somebody else with nothing on the way through looking wrong.

   And five things from before:

   **A CATALOGUE, NOT A SCHEMA.** Any member is settable, including one this
   service has never heard of, because publishing something a client did not
   expect is half the point of a mock. That is the deliberate OPPOSITE of
   `applications.js`, which refuses an attribute outside its table — that table
   is a published contract about what an entry carries, and this is a way to lie
   on purpose. Do not add validation here.

   **THE PROFILE IS APPLIED TWICE, and it has to be.** `asMetadata()` applies it,
   and then `oidcMetadata()`'s `Object.assign` overwrites every member OpenID
   Connect Discovery adds — so it is applied again at the end of that function.
   A profile that set `userinfo_endpoint` would otherwise work in the RFC 8414
   document and do nothing in the OIDC one.

   **IT IS APPLIED LAST, AFTER `bcp.applyToMetadata()`.** A profile is somebody
   saying "publish this", and a mode quietly winning would make the control
   appear not to work. A profile re-advertising the implicit grant the mode
   refuses is a document that lies about this server, which is the case the
   drift report exists for.

   **DRIFT MEANS SOMETHING NARROWER NOW.** It used to be "this document lies
   about this service", which cannot happen for an enforced member any more —
   the document IS the behaviour. `driftOf()` therefore SKIPS a member with an
   `enforces` row and reports the rest: what this service cannot honour however
   it is set. Those stay publishable, because a misconfigured document is a
   client error path worth running, and they stay reported.

   **AN UNCONFIGURED PATH IS NOT AN ERROR.** It publishes the ordinary document
   with the issuer taken from the path, which is what this service has always
   done — so adding this feature changed nothing for any existing caller, and a
   deleted profile leaves its URLs answering.

   **SEVERAL NODES CHANGE ONE PROFILE (#1590).** A profile is one row and each
   change writes all of it, so of two made at once at two nodes the second
   dropped the first, though both were answered 200 — a lost `fapi` among them
   — and a change made behind a deletion brought the profile back with its
   other members gone. An administrator's change goes through `change()`: it
   claims the step from this count of changes (`rev`) to the next, for every
   cell. Who comes second waits for the first change and makes its own on top,
   up to two seconds, then 409 `STS-ADMIN-0989`; no claim store is 503
   `STS-ADMIN-0990`. `create()` and the rest stay synchronous and hold no
   claim: a new door wraps them in `change()`. The stored row is merged by
   `rev`, so a row `ensure()` makes from a caller's URL never replaces a
   configured one.
   **A change's claim is held for five minutes once it is made**
   (`PROFILE_CHANGE_CLAIM_MS`, longer than another node can take to read
   it). A node that stops after its change and before the row reaches the
   store leaves the next change of that profile answering 409 for up to
   those five minutes; the claim is given back at once only when the change
   is refused, or rolled back with its unit.

   **A DELETION LEAVES A MARKER**, which no reader shows or counts. Until
   somebody creates the name again, `ensure()` records nothing for it: a
   client still calling a deleted server does not put it back on the page.
   **The marker lasts while clients ask for the name**: each asking refreshes
   it (`askedAt`, at most once an hour), and it is dropped only once it is a
   day old and nobody has asked for the name for a day, on the next deletion
   of any profile. **After that the name can come back**: a client's next
   request creates it again, with the defaults and no `fapi`, as any name a
   caller invents. A marker dropped sooner would let that happen while a
   client still used the name. A
   node on an older build lists the marker as a profile with no members, and
   writes its own copy whole: none of this is settled until every node is
   upgraded.

   **`create` ANSWERS 400 FOR A NAME A CLIENT ASKED FOR FIRST**, with the
   sentence that says to change it instead: `ensure()` has made the profile.


---

3x. **`assertion_grant.js` holds RFC 7521 and RFC 7523 in one file, and the
   dependency runs ONE WAY.** It is a library like `dpop.ts`: it registers no
   route, so its position in the require order is not a position, and it
   requires only `common/` libraries — `helpers.js`, `config.js`,
   `applications.js`, `crypto.js`, `pki.js`, `revocation_status.js`,
   `person_assertions.js`, `used_assertions.js` and `error_codes.js` — none of
   which requires it back.

   **ONE FILE BECAUSE RFC 7521 HAS NO WIRE FORMAT.** It is a framework: two
   request parameters, an error vocabulary and a list of checks. RFC 7523 is the
   only profile of it anybody uses, so everything 7521 asks for is implemented
   THROUGH 7523 and neither is testable without the other. A reader looking for
   "the RFC 7521 code" finds nothing else, and `tests/CLAUDE.md` says the same
   thing where it would otherwise look like a coverage gap.

   **TWO USES OF ONE FORMAT, AND THEY ARE NOT THE SAME FEATURE.** Section 2.2 is
   CLIENT AUTHENTICATION — `client_assertion`, the assertion says who is
   CALLING, `client_auth.js` has done it since 2026-08-26. Section 2.1 is an
   AUTHORIZATION GRANT — `assertion`, the assertion says who the token is FOR.
   They share a format, a claim set and — since 2026-09-13 — one
   used-assertion history, and nothing else: in the
   first the `sub` MUST be the client, and in the second the `sub` is a PERSON
   and being the client is the degenerate case. **Reading one file and
   concluding the other is covered is exactly the mistake this service had
   made**: the metadata named RFC 7523, section 2.2 was complete, and section
   2.1 did not exist.

   **`client_auth.js` REQUIRES THIS AND NEVER THE REVERSE.** Section 2.2 needs
   the assertion FORMAT and this file owns it — `keysFrom()`, `unwrapAssertion()`
   and `keyFromChain()` are all reached from there — and section 2.1 needs
   nothing at all from client authentication, because an assertion grant may
   arrive from a public client with no credential. A second copy of the JWKS
   reader would have been a second answer to *which of this party's keys may
   sign*, which is the shape of duplication `crypto.js` was written to end one
   layer down.

   ~~**A SECOND REPLAY CACHE BESIDE `client_auth.js`'s, DELIBERATELY.**~~ —
   **REVERSED 2026-09-13, AT THE OWNER'S ASK: ONE HISTORY, AND AN ASSERTION IS
   ACCEPTED ONCE EVER.** It read: *a document used to authenticate a client and
   a document used to authorize an issuance are two different credentials, they
   are keyed differently (by client, and by issuer), and sharing one cache would
   mean an assertion presented as a client credential silently spending the jti
   of an authorization grant from the same party.* The argument did not survive
   the rule it was for. A `jti` is the ISSUER's name for ONE document (RFC 7519
   section 4.1.7), and a client assertion's issuer IS the client — so keying
   both uses by issuer and `jti` spends exactly one document, and the case the
   old paragraph feared is one issuer reusing a `jti` across two documents,
   which is already a broken issuer. The case it PERMITTED was one JWT spent as
   a client credential and then again as a grant, which is a JWT used twice.

   `common/used_assertions.js` is the history, and three things came with it
   that each of the old caches lacked: it **persists in every store with one, in
   both modes** (the key that verifies an assertion is the client's and survives
   a restart, so forgetting at a restart was a replay), it is **claimed
   atomically on postgres** (a journalled cache converged, so a second worker
   accepted a replay for up to `persistence.pollInterval`), and an assertion is
   **spent only when tokens are issued** — reserved while its token request is
   answered, confirmed on a 2xx and released otherwise, through the response's
   own `finish`, which is why both grant branches in `oauth2.ts` and
   `client_auth.verify()` pass the request down. The claim is the LAST check of
   the document in every verifier, so a refusal for any other reason is not
   also a use.

   **`jti` IS REQUIRED WHERE THE RFC SAYS OPTIONAL**, and that is §3's own last
   paragraph read literally: it says an authorization server MAY reject a reused
   JWT, and an assertion with no `jti` cannot be REMEMBERED — so accepting one
   means accepting a bearer credential this service has no way to spend. It is
   the same decision section 2.2 already made, stated at the refusal rather than
   left to be discovered.

   **THE ISSUER MUST BE DECLARED, AND THAT IS FEDERATION'S ARGUMENT WORD FOR
   WORD.** An assertion grant has no browser, no password and no consent step
   anywhere in it, so the signature is the entire security of the grant and
   there is **no permissive answer available**: "accept any signed assertion"
   means anybody who can reach this port getting an access token as anybody.
   `oauth2.jwtBearerRequireRegisteredIssuer` is therefore ON by default, and
   federation's refusal and this one are the only two here that are. **What is
   still permissive is everything around it** — the `sub` need not be anybody
   this service has heard of, and the scope is checked against nothing — which
   is the distinction `kerberos/CLAUDE.md` draws about SPNEGO.

   **THERE ARE TWO KINDS OF ISSUER SINCE 2026-09-11, AND THE SECOND HAS A RULE
   THE FIRST DOES NOT.** An APPLICATION that declares `oauthAssertionIssuer` is
   an operator saying *this party may speak about people*, so its assertion may
   name any `sub` and always could. A PERSON may hold a signing key pair now —
   `common/person_assertions.js` (rule 3ab) is the register, `stsAssertion*` on
   their own entry — and **a person may only assert about themselves**: `iss`
   and `sub` must name the same person, and one naming anybody else is refused
   by name. Without the rule, everybody ever issued a key on `/admin/pki` can
   obtain a token as anybody in the realm, with the signature verifying and the
   claims well formed while they do it. **The check is made TWICE**, for the key
   on the entry and for a certificate presented in an `x5c` that this service
   can see it issued to a person — that second path does not consult the
   registry at all, which is the point of it, so `common/pki.js` puts the answer
   in the certificate as a `urn:sts:person:<name>` subjectAltName — a service
   account's `urn:sts:sa:<name>` since #1827, read as the person whichever
   spelling names them (rcbj: the grant follows WS-Trust; `common/CLAUDE.md`
   3df). That
   file argues the whole thing; what belongs here is that `keysForParty()` is
   told which KIND of party it is reading rather than trying every attribute
   name it knows, because the store is schemaless and a function that read both
   lists off whatever it was handed would accept an `oauthAssertionJwks`
   somebody had put on a person. **For an application it also asks the
   `client-jws` use case which sources count (#2149)**: the registration
   (`registered-keys`, the default) and any key set bound to that client;
   `common/CLAUDE.md`, *Named truststores*, argues the binding.

   **THE SIGNATURE IS VERIFIED BEFORE ANY CLAIM IS BELIEVED**, which is not the
   order RFC 7521 section 5.2 lists its checks in and is the order they have to
   run in. The unverified `iss` is used ONLY to find candidate keys and decides
   nothing; every check below it runs on claims a signature has already vouched
   for. Do not read anything else out of an unverified assertion — the same rule
   `client_auth.js` states about the unverified `sub`.

   **A REGISTERED KEY'S CERTIFICATE IS CHECKED FOR REVOCATION ONCE IT HAS
   VERIFIED THE ASSERTION (2026-09-12)** — here, in `client_auth.js` and in 3z's
   file alike: the `x5c` of the JWK that verified (or the RFC 7522 certificate) goes
   to `common/revocation_status.js`'s `registeredVerdictFor()` before any claim is
   believed and before the jti is spent, and a revoked one is `STS-PKI-0129` with
   the protocol's own error. A JWK with no `x5c` is a bare key: nothing is looked
   up and `keyRevocation.bare` says so rather than calling it good.

   **AN `x5c` IS CHECKED RATHER THAN READ.** Taking a public key out of one and
   verifying with it would be verifying a signature against a key the signature
   came with, which proves nothing at all — so it is used only after
   `common/pki.js` has shown the chain reaches this realm's own Root. That is
   what makes the certificate authority worth having: a party issued a key pair
   can present its certificate instead of registering a JWKS.

   **AND EVERY SIGNER CERTIFICATE'S WHOLE CHAIN IS VALIDATED WHERE THE SIGNATURE
   IS (2026-09-13)**, in this file, in `client_auth.js` and in 3z's file, in
   both modes. Two holes closed together. The `x5c` header's path check
   (`pki.verifyLeaf()`) walked signatures and never asked who was ENTITLED to
   sign each link, so any issued leaf — a person's from `/portal/signing-key`
   included — could sign a certificate of its own, present it under itself, and
   assert about anybody; it now refuses a non-CA issuer (`STS-PKI-0158`) and a
   CA as the signer (`0159`), and `keyFromChain()` keeps those two codes rather
   than calling the path one that "does not chain here". And a REGISTERED key's
   certificate had its chain checked when it was registered and never again; now
   `pki.verifySignerChain()` runs after the signature verifies and BEFORE the
   revocation check, on the key that verified: the certificate must hold that
   key (RFC 7517 section 4.7, `0160`), and the path must be valid at that moment
   and end in this realm or at a self-signed root registered with it (`0156`,
   `0157`). `common/CLAUDE.md` 3w argues the three anchors. **A bare key is not
   asked** — there is no certificate — and the verdict's `keyChain` is null for
   it. The chain check passes `revocation: false` to `verifyLeaf()` so that a
   revoked registered certificate is still reported by the registered door as
   `STS-PKI-0129`.

   **THE SCOPE IS NARROWED AND NEVER WIDENED** (RFC 7521 section 4.1). An
   assertion naming a `scope` is the issuer saying what this grant is for; where
   it names none, the request decides. A `cnf` is CARRIED AND REPORTED and never
   enforced, which is the position this service already takes on OIDC Core
   5.5's `essential`: enforcing it means demanding a proof this grant has no
   parameter to carry.

   **`PROTOCOL_CLAIMS` IS TWELVE NAMES, WITH THE SEVEN THAT STATE AN AGENT'S
   DELEGATION (#3028), AND IT IS A LIST RATHER THAN A
   BEHAVIOUR.** What an assertion carries beyond the profile's own claims is
   copied onto the issued token (§3 claim 8) and those are stripped first —
   an `exp` copied off an assertion would be a token lifetime chosen by whoever
   signed it. `accessToken()` puts them UNDER the protocol's own claims and OVER
   the console's configured ones: the protocol always wins, and an assertion is
   a statement about THIS issuance where the console's is a service-wide
   default.

3z. **`saml_assertion_grant.js` IS RFC 7522, AND IT IS A SECOND IMPLEMENTATION
   RATHER THAN A FORMAT FLAG ON 3x.** A library like that one: it registers no
   route, requires the same `common/` libraries 3x lists, and none of them
   requires it back.
   **It does NOT require `assertion_grant.js` and must not** — a require between
   the two would be the first step towards the flag this rule refuses, and
   `tests/saml_assertion_grant.js` asserts its absence out of the source.

   **THE ARGUMENT IS `saml/CLAUDE.md`'s ABOUT SAML 2.0 AND SAML 1.1, MADE AGAIN
   FOR A DIFFERENT PAIR.** RFC 7521 is a framework and RFC 7522 and RFC 7523 are
   two profiles of it: the framework is shared and nothing else is. RFC 7523's
   assertion is three base64url parts and a claim set; RFC 7522's is an XML
   document with an enveloped XML Signature, a `<Conditions>` element, a
   `<SubjectConfirmation>` and a `Recipient` attribute that has **no JWT
   equivalent at all** — and there is no element in RFC 7522 corresponding to
   `jti`. A shared implementation would be a `switch` in every check.

   **WHAT IS CITED RATHER THAN REPEATED.** The replay rule, the scope
   narrowing, the signature-before-any-element ordering and the claim-8
   treatment of extra statements are 3x's arguments and that file cites them.
   **One thing is repeated in full and deliberately**: the registered-issuer
   refusal, because it is the one thing there that refuses by default and a
   reader arriving at that file first must not have to go and find it.

   **ACCEPTING AN RFC 7522 ASSERTION FROM AN `<Issuer>` NOBODY DECLARED IS
   REFUSED — the THIRD refusal that defaults to ON, and it is a SEPARATE
   declaration from 3x's**: `oauthSamlAssertionIssuer` rather than
   `oauthAssertionIssuer`, because being trusted to assert in one document
   format is not being trusted to assert in the other, and an operator who
   wrote one attribute must not accidentally have written two.

   **ITS TWO SECTIONS ARE ONE `verify()` WHERE 3x's ARE TWO FILES**, which is
   the opposite arrangement and is not an inconsistency. In RFC 7523 the halves
   diverge at the KEY — a client secret may verify a client assertion and
   nothing may verify a grant that way — and in RFC 7522 there is no symmetric
   option at all, because XML Signature over a shared secret is not something
   any SAML implementation emits. So the only difference between the two
   sections here is what the `<Subject>` has to be (item 3B), and that is one
   `if`.

   **THE KEY PAIRS ARE SEPARATE FROM RFC 7523's, PER APPLICATION, AND THAT IS
   THE DESIGN THIS FILE EXISTS TO ENFORCE.** `common/applications.js` declares
   two attribute sets that SHARE NO NAME — `oauthAssertion*` and
   `oauthSamlAssertion*` — and no code path crosses them. `common/pki.js`
   issues into one or the other by `purpose`, and `/admin/pki` writes seven
   attributes for the JWT profile and six for the SAML one (no JWKS: SAML has
   none, and what a party registers for that profile IS a certificate).

   **SO A BARE CERTIFICATE PATH IS NOT ENOUGH HERE, AND THIS IS THE ONE PLACE
   THIS SERVICE IS STRICTER FOR RFC 7522 THAN FOR RFC 7523.** 3x accepts a key
   out of an `x5c` once the chain reaches this realm's Root, and that is sound
   for a JWT: the chain is evidence this service issued the key. It would not be
   sound here, because it is evidence about the REALM and not about the
   APPLICATION — an application's RFC 7523 leaf, pasted into a SAML assertion's
   `<ds:KeyInfo>`, would chain perfectly and sign. That is exactly the crossing
   the two attribute sets exist to prevent. So **a SAML assertion is verified
   ONLY against a certificate registered against the asserting party under the
   RFC 7522 attributes**; a `<ds:KeyInfo>` certificate narrows that set and is
   never a key in its own right, and one matching none of it is refused by name.
   Nothing is lost: 3x's chain path exists because a JWKS is the thing a client
   registers and a certificate is the awkward case, and here the thing
   registered IS a certificate.

   **THE REGISTERED CERTIFICATE'S OWN CHAIN IS VALIDATED AT EVERY USE
   (2026-09-13)** — `pki.verifySignerChain()`, after the XML Signature verifies
   and before revocation, which is 3x's paragraph for this profile. Being
   registered is what makes a certificate a CANDIDATE; its chain holding is what
   makes the signature count. An issued or uploaded certificate brings its
   stored chain; one registered BY VALUE on
   `oauthSamlAssertionSigningCertificate` offers the other PEM blocks in the
   same value as candidate issuers (`siblings` on the candidate), because that
   one attribute is the only place its issuers can be registered — a
   CA-issued certificate there with nothing beside it is refused as incomplete,
   and a self-signed one is pinned. The verdict carries `certificateChain`.

   **THE THREE ITEMS OF SECTION 3 WHOSE LENIENT READING IS THE USUAL BUG**, all
   three asserted in `tests/saml_assertion_grant.js` because each of them looks
   like a refusal that is simply missing:

   * **item 4** — the expiry may be on the `<Conditions>` OR on a
     `<SubjectConfirmationData>`, and EITHER satisfies it. Half the
     implementations in the world require the first.
   * **item 6** — an expired `<SubjectConfirmation>` is DISCARDED and the others
     still considered ("MUST reject the `<SubjectConfirmation>` (but MAY still
     use the rest of the Assertion)"), where an expired `<Conditions>` makes the
     whole assertion invalid. Nearly every implementation collapses the two.
   * **item 11** — an unrecognised `<Condition>` makes the assertion **Invalid**
     per SAML core section 2.5.1 rather than being ignored, which is the
     opposite of what every other XML reader does with an element it does not
     know.

   **`saml2_bearer` IS THIS SERVICE'S OWN NAME AND NOT A REGISTERED ONE.** The
   IANA "OAuth Token Endpoint Authentication Methods" registry holds seven
   values and RFC 7522 registers none: it defines a `client_assertion_type` and
   stops. So a deployment offering the feature has no registered word for it.
   The invention is PUBLISHED rather than documented — it is in
   `token_endpoint_auth_methods_supported` like every other method — and
   nothing on the wire is invented: the `client_assertion_type` is RFC 7522's
   URN exactly.

   **`PROTOCOL_ATTRIBUTES` IS ONE NAME WHERE 3x's LIST IS TWELVE**, and the
   difference is a fact about the two formats rather than an omission: a SAML
   assertion keeps its protocol furniture in ELEMENTS, so there is nothing in
   the `<AttributeStatement>` to strip but the `scope` this service reads as a
   constraint. A single-valued SAML attribute becomes a string on the token and
   a multi-valued one stays a list — `"department": ["engineering"]` in a token
   reads as a bug to every relying party that meets it.

3ah. **`jwt_access_token.ts` IS RFC 9068, AND EVERY ACCESS TOKEN HERE IS A JWT
   ACCESS TOKEN BY THAT PROFILE (2026-09-13).** Every access token was a JWT
   from the first day, and none was one RFC 9068 recognised: its header said
   `typ: "JWT"` exactly as the ID Token's did, so a resource server following
   section 4 refused every one at step one, and one that did not could be handed
   an ID Token signed by the same key and take it for an access token. A library
   (rule 3): it registers nothing and requires `common/` modules and
   `authorization_servers.ts` (for `ID_SHAPE`), none of which requires it back.

   **IN EVERY MODE, AND THAT WAS ASKED.** rcbj chose *"RFC 9068 checks in every
   mode"* over gating the refusals on `oauth2.rfc9700`, which is the opposite of
   this repository's standing rule for refusals and is a decision rather than an
   oversight: the profile is what the token IS, and a token some resource
   servers could validate depending on a restart-only flag would be two formats
   under one name.

   **ONE LIBRARY FOR BOTH HALVES, BECAUSE EACH FACT HAS TWO READERS.** The
   minter (`oauth2.ts`) and the resource servers (`dpop.ts`'s
   `presentedAccessToken()` — UserInfo, the three credential endpoints, SCIM
   and SSF through it — `mgmt-api/admin_api.ts`'s gate, and the embedded
   debugger's) must agree on the header, the issuer and the default audience.
   **`issuerOf()` MOVED HERE as `issuerFor()`** for that reason: `dpop.ts`
   cannot require `oauth2.ts`, and a second copy of "what is this service's
   issuer" is the fact a check like this must not have two of. `oauth2.ts`'s
   `issuerOf()` is kept, by name, as a one-line call.

   **WHAT IS ISSUED.** `accessToken()` signs with `header()` — `signJwt()`
   forwards `opts.header` since this change, and still signs the refresh token
   with `typ: "JWT"`. The seven REQUIRED claims were always present; `scope` is
   OMITTED when nothing was granted rather than `""`; `preferred_username`
   carries the person's name beside `username` (section 2.2.2's registered
   name; `username` stays because the token registry, SCIM and the audit log
   read it), and not on a client_credentials token; `auth_time`, `amr` and `acr`
   ride where an authentication event is behind the grant (section 2.2.1). The
   `typ: 'Bearer'` CLAIM is kept: it is this service's own, older than the
   header, and four readers still use it.

   **WHAT A RESOURCE SERVER CHECKS** — `resourceServerRefusal()`, in section
   4's order, for a token this service VERIFIED:

   | Step | Refusal |
   |---|---|
   | 1, the header `typ` is `at+jwt` (RFC 7515's case and `application/` rules) | `STS-OAUTH-0247` |
   | 3, `iss` is an issuer this service publishes AT THE REQUEST'S ADDRESS — the default authorization server or a named one under it | `STS-OAUTH-0248` |
   | 4, `aud` contains `<base>/resource` or `<base>/<id>/resource`, compared WHOLE | `STS-OAUTH-0114` |

   `/admin-api` asks the first two itself (`STS-API-0082`, `STS-API-0083`)
   against the addresses its audiences name, because its audience is its own.
   **THE RESOURCE SERVERS HERE TRUST SEVERAL ISSUERS** — every authorization
   server this process publishes at that address — which RFC 9068 permits and
   which the named authorization servers need. **AND AN ADDRESS IS PART OF AN
   ISSUER**: a token minted at `localhost` is refused at `127.0.0.1`. That
   reversed the path-only audience match (see 3f), and `global.publicBaseUrl`
   is the answer for a service reached under several names. A token minted
   before `at+jwt` is refused once presented; access tokens live an hour.

   **WHICH IDENTITY CLAIMS A TOKEN CARRIES (#395, `common/CLAUDE.md` 3cj).**
   Section 2.2.2 leaves them to the authorization server; here they are
   what the RESOURCE SERVER declares (`oauthAccessTokenClaim`,
   `resourceServerClaims()`), combined with the client's set as it chose,
   and only what the GRANT covered (`scopeClaims.gate()` over
   `opts.granted_scope`). `preferred_username` is no longer added to every
   person's token; `username` is.

   **WHAT A TOKEN MAY BE ADDRESSED TO — `audiencePlan()`, one decision behind
   `accessTokenPlan()` in `oauth2.ts`**, which classifies each scope value
   (an application's client_id, a delegated permission, an OIDC scope, or
   anything else) because only that module knows the registry:

   * **scopes naming two APIs** — section 3's "SHOULD reject with
     invalid_scope": `STS-OAUTH-0244`;
   * **a scope naming an API the request did not address** (`resource=A` and a
     scope naming B) — section 2.2.3's MUST, as a refusal: `invalid_scope`,
     `STS-OAUTH-0245`;
   * **several resources and a scope tied to none of them** — section 3's
     "MUST NOT issue ... ambiguous": `invalid_target`, `STS-OAUTH-0246`. A
     delegated permission is tied to its API (and keeps its WHOLE identifier on
     a multi-audience token, the one spelling that names its API), an OIDC
     scope to this service's own resource server, and an ordinary scope to
     nothing in particular;
   * **and the rewrite, rcbj's choice over refusing**: a token for an API is for
     the API alone and carries no OIDC scope — see 3f's reversed paragraph.

   **FOUR PLACES ASK THE PLAN, and two are where a client can still be told**:
   the authorization endpoint before a code is minted (a redirected error) and
   the token endpoint above the grant switch, before a code is redeemed or a
   refresh token rotated. `tokenSet()` asks again as the BACKSTOP — a refresh
   token minted before the rule, which would otherwise issue an ambiguous token
   because its grant is old — and throws `AccessTokenRefused`, answered by
   `tokenEndpoint()` beside `IssuanceRefused`. The implicit and hybrid token is
   minted from the authorization endpoint's plan. The token exchange is left
   to the backstop: its audience is assembled inside its branch and nothing it
   does before issuing can be spent.

   **WHAT IS NOT DONE, SAID RATHER THAN LEFT:** access tokens are not
   ENCRYPTED (section 6 names it as one privacy measure; optional); `roles` and
   `entitlements` (section 2.2.3.1) are not emitted, and the groups claim takes
   its name from `groups.claimName`, `groups` by default; a foreign token at the
   OID4VCI credential endpoints is still accepted unverified in development
   mode (product refuses it since 2026-09-18); and the
   introspection and token-exchange readers of a token this service issued do
   not ask section 4, which is a resource server's list.
   `tests/rfc9068_access_tokens.js` holds the library, the plan and the
   endpoints in a child process.

3ai. **`introspection_jwt.ts` IS RFC 9701, AND IT CHANGED WHO MAY CALL
   `/oauth2/introspect` (2026-09-13).** A library (rule 3): it registers
   nothing and requires `helpers.js`, `common/crypto.js`,
   `common/applications.js`, `error_codes.js` and `jwt_access_token.ts`, none
   of which requires it back. `introspectEndpoint()` in `oauth2.ts` answers; this decides. Three
   decisions were asked of rcbj before it was built and each took the
   recommended answer, and they are the design:

   | Asked | Chosen |
   |---|---|
   | Who must authenticate | A JWT request in EVERY mode; a JSON request in PRODUCT mode only (`mode.opensIntrospection()`) |
   | Where the three client metadata members live | Application attributes (`oauthIntrospection*`), written by RFC 7591 registration and editable on the console and `/admin-api` |
   | Tests | In process, `tests/rfc9701_introspection.js` |

   **THE JWT REQUEST AUTHENTICATES IN EVERY MODE, AGAINST THIS REPOSITORY'S
   STANDING RULE, AND THE REASON IS THE `aud`.** Section 5 says the response's
   `aud` identifies the resource server receiving it, and an unauthenticated
   caller has no identity to put there — so a JWT to an anonymous caller would
   be a signed statement addressed to nobody, which is not a permissive version
   of the feature but the absence of it. It is refused **400 `invalid_client`**,
   section 5's own status, not RFC 6749's 401. The JSON path is the mode-gated
   one and answers RFC 7662 section 2.3's 401 in product, with the Basic
   challenge. `respond()` takes the `aud` from the authenticated client and has
   nowhere else to get one, so the ordering is structural.

   **ONE AUTHENTICATION, THE TOKEN ENDPOINT'S.** `bcp.observeClientAuthentication()`
   — all six methods, the used-assertion history, certificate revocation — with
   assertion audiences of this endpoint, the token endpoint, the issuer and the
   base, and the same secret rate-limit bucket (`STS-OAUTH-0284`), so a secret
   throttled at one endpoint cannot be guessed at the other. A credential sent
   where none is required is NOT checked, which is what development did before.
   `introspection_endpoint_auth_methods_supported` is `clientAuth.METHODS` now,
   filtered as the token endpoint's is; it named three while nothing
   authenticated a caller there at all.

   **REVOCATION AUTHENTICATES THROUGH THE SAME FUNCTION SINCE #102
   (2026-09-22).** `authenticateEndpointCaller()` in `oauth2.ts` is the rate
   limit, the advertised-method check, `observeClientAuthentication()` and the
   failure settlement, once, for both endpoints; each passes its own codes and
   sentences. Two options tell them apart: `allowPublic` (RFC 7009 section 2.1
   validates credentials "in case of a confidential client", so a public entry
   is IDENTIFIED by its client_id; introspection needs a resource server it can
   address and keeps refusing one) and `lenient` (development's revocation with
   a credential: a credential that fails is refused as in product, one with
   nothing on file to check is not a failure). `mode.opensRevocation()` is the
   gate; `revocation_endpoint_auth_methods_supported` is introspection's list.
   **In product every caller but revocation's is also asked whether the client
   is REGISTERED (#3426)**, the token endpoint's question and its code
   (STS-OAUTH-0949), before its credential is read.
   The rest of RFC 7009 — ownership as `invalid_grant`, `unsupported_token_type`
   for an ID Token, the required `token`, the ignored hint, and a refresh token
   revoking its GRANT (`bcp.grantMembersOf()`, recorded at issue in every mode)
   — is argued above `revokeEndpoint()`. **The grant revocation is not 3f's
   replay rule**, which leaves access tokens alive as evidence: a replay is the
   server detecting a copied chain, a revocation is the client ending the grant.
   `tests/rfc7009_revocation.js` and `tests/protocol/sts_token_revocation.js`.

   **WHAT MAKES IT NOT A TOKEN** (section 8.1): `typ: token-introspection+jwt`,
   which no resource server here accepts; no top-level `sub` or `exp`; the
   RFC 7662 members nested under `token_introspection`; and it is signed
   through `helpers.signJwtAsAsync()` rather than `signJwt()`, so it never
   enters the token registry — `/admin/tokens` lists credentials. An inactive
   token's claim is `{ "active": false }` REBUILT by `claimsFor()`, so a member
   that leaked into the caller's object cannot become a signed statement.

   **`act` AND `may_act` ARE MEMBERS OF BOTH ANSWERS (#469, 2026-10-06)** —
   RFC 8693 section 7.2 registers them for introspection. `introspectionOf()`
   copies them as the token carries them, `act` nested exactly as signed (the
   current actor outermost, the chain beneath it back to the original client,
   #443), so a resource server that introspects rather than reading the JWT
   sees who acted. They are in the one object both shapes are built from, so
   section 5's `intendedFor()` hides them with everything else from a caller
   the token is not for. `tests/rfc9701_introspection.js` 4m–4p.

   **IT ANSWERS ABOUT ACCESS TOKENS AND REFRESH TOKENS (2026-12-28)**, RFC
   7662 section 2: `introspectionOf()` asks `ownTokenKind()` of every JWT it
   verified, so an ID Token and anything else signed here is inactive, at the
   endpoint, at the remote PEP's introspection and identity doors and in the
   UMA answer, which all read through it. A GNAP access token is inactive too:
   `/gnap/introspect` knows its grant and this does not. **That
   function reads the protected HEADER, and no claim makes a token an access
   token**: a software statement carries members its requester wrote
   (`software_statement.ts` refuses a token's own claims in one). A new kind
   of access token has to be one it calls that.
   `tests/introspection_token_kinds.js`.

   **A JWT ONLY WHERE THE MEDIA TYPE IS NAMED.** `wantsJwt()` parses the Accept
   header with q-values rather than using `req.accepts()`, which answers "which
   would you send" — the wrong question once a wildcard is involved. No
   header, `*/*`, `application/*` and `application/json` all get the JSON every
   pre-RFC 9701 client got; a tie between the named JWT and JSON goes to the
   JWT. `Vary: Accept` is set on every answer.

   **REFUSED, NEVER DOWNGRADED.** `applications.introspectionResponseProblem()`
   is the one check — at registration and RFC 7592 update (`STS-REG-0072`,
   `invalid_client_metadata`), on the console and `/admin-api`
   (`STS-REG-0073`), and again by `protectionFor()` when answering, for a value
   an `ldapmodify` wrote (`STS-OAUTH-0293`, 500 with the reason). The lists are
   `common/crypto.js`'s: every JWS algorithm, HMAC keyed by the client secret,
   never `none` (section 5's "MUST be cryptographically secured"); the
   ASYMMETRIC JWE list only, to the client's `jwks` (or, since #120, its fetched `jwks_uri`).
   An `enc` with no `alg` is refused at every write and, left behind by a clear,
   fails the response rather than sending it unencrypted. **An RFC 7592 update
   that omits a member CLEARS it** — unlike the older members — because the
   update replaces the registration and a stale encryption key is a response
   the client can no longer read.

   **`recipientEncryptionKey()` MOVED HERE** as `recipientKey(registered, alg,
   member)`: the UserInfo response calls it with its own member name, so its
   refusal sentences are unchanged, and the one reading of "which of this
   client's keys may be encrypted to" now reads a JWKS held as text (the
   attribute) as well as an object (a registration document).

   **THREE MORE THINGS LANDED THE SAME DAY, EACH A GAP THE FIRST PASS HAD
   STATED.** Two decisions were asked of rcbj for the first and both took the
   recommended answer:

   * **SECTION 5's "NOT INTENDED FOR THE RESOURCE SERVER" IS ENFORCED** —
     `intendedFor()` — for EVERY caller that authenticated: a JWT request in
     every mode and a JSON request in product mode, because one caller getting
     two different answers about one token by changing its Accept header would
     be two endpoints under one path. A token is intended for the caller when
     it is the caller's OWN (its `client_id` claim), when an `aud` value is this
     service's default resource indicator (any caller may ask about a token
     that named no resource server — which keeps every existing deployment
     working), or when an `aud` value names the caller's entry by
     `oauthClientId`, `oauthAudience` or `oauthPermissionBaseUri` (normalised
     both sides; a resource written without its trailing slash is the same
     base). **A refresh token is its client's alone**, whatever its `aud`.
     Anything else is answered `{active:false}` — the invalid token's answer,
     so "not yours" and "not a token" cannot be told apart. An anonymous
     development JSON caller is not restricted: there is nobody to compare the
     token with.
   * **A NAMED AUTHORIZATION SERVER'S PROFILE NARROWS INTROSPECTION** — four
     catalogue rows in `authorization_servers.ts` marked `enforces`:
     `introspection_endpoint_auth_methods_supported` refuses a client whose
     declared method is not listed before its credential is read
     (`STS-OAUTH-0295`, 400 for a JWT request and 401 for JSON), and the three
     RFC 9701 lists refuse a registration — or section 6's RS256 default,
     named as the default — that the server does not publish
     (`protectionFor(client, advertised)`, `notAdvertised`, `STS-OAUTH-0296`,
     400 `invalid_client`). That is the client's refusal and not the 500 an
     unhonourable registration gets: the registration is fine and this server
     does not offer it. A removed member means the check does not run.
   * **OAUTH 2.1 SECTION 2.4 IS ASKED AT INTROSPECTION** —
     `oauth21.multipleMethodsRefusal()` before anything is verified, for JSON
     and JWT requests alike, because two credentials on one request is
     malformed whichever would have been read (`STS-OAUTH-0281`).

   `/admin/crypto-metadata` lists the JWT introspection response's signing and
   encryption algorithms, read off this library, and
   `tests/protocol/admin_api.js` holds both against the RFC 8414 document.

   **WHAT IS STILL NOT DONE:** section 9's legal basis for releasing token data
   is the deployment's to establish and nothing here can decide it.
   `oauth2.introspectionCertificateHeader` is the twelfth `x5c`/`x5u` use case.

3aj. **`software_statement.ts` IS RFC 7591 SECTION 2.3, AND A TRUSTED STATEMENT
   IS THE SECOND DOOR THROUGH A CLOSED REGISTRATION ENDPOINT (2026-09-13).** A
   library (rule 3): it requires `assertion_grant.js` (for `keysForParty()` and
   `keyFromChain()`, exported for it), `jwt_access_token.ts` (the issuer) and
   `common/` modules, none of which requires it back; `oauth2.ts`,
   `admin-core/admin_actions.ts` and `admin-core/admin_views.ts` require it. Four
   decisions were asked of rcbj and each took the recommended answer:

   | Asked | Chosen |
   |---|---|
   | Who may sign a statement | An application declaring the `iss` in `oauthSoftwareStatementIssuer` (a SEPARATE declaration from `oauthAssertionIssuer`, for 3z's reason), with its keys — plus this realm itself |
   | An untrusted or invalid statement | Refused in EVERY mode; `oauth2.softwareStatementRequireTrustedIssuer` turns off the issuer refusal only |
   | Product mode, registration closed | A trusted statement opens it, behind `oauth2.softwareStatementOpensRegistration` (on) |
   | Issuing | From the application's page and `POST /admin-api/applications/issue-software-statement`, signed by the realm |

   **THE STATEMENT IS RESOLVED BEFORE ANY OTHER CHECK OF THE METADATA**, in the
   POST and in RFC 7592's PUT, because a trusted one decides what the metadata IS
   (section 3.1.1's precedence) — so the address check, RFC 9701's algorithm
   check and 3f's registration mirror all run on the MERGED document, and a
   statement cannot fix what the JSON could not. An untrusted statement accepted
   with the refusal off merges the other way round and never opens a closed
   endpoint. The statement string is kept in the registration verbatim, which is
   what section 3.2.1's echo and RFC 7592's read hand back.

   **THIS REALM'S OWN STATEMENTS ARE RECOGNISED BY THREE THINGS TOGETHER**: an
   `iss` this process publishes at the request's address
   (`isHostedIssuer()`), `typ: software-statement+jwt`, and this realm's key.
   **The type is the one that matters**: every other JWT this realm signs —
   an ID Token, an access token — verifies under the same key and names the same
   issuer, and without it its `sub`, `aud` and `name` would register as client
   metadata. A hosted `iss` without the type is refused `STS-OAUTH-0305` and is
   never looked up as a declared issuer. **An address is part of that issuer**
   (3ah): a statement issued at one host name is refused at another, and
   `global.publicBaseUrl` is the answer.

   **A DECLARED PUBLISHER'S `x5c` MUST HAVE BEEN ISSUED TO THAT PUBLISHER.**
   `keyFromChain()` reads `urn:sts:application:` off the leaf; a chain to this
   realm issued to anybody else is `STS-OAUTH-0306`, because a realm certificate
   proves who it was issued to and a person's leaf is not a publisher. The
   registered key's chain and revocation are checked after it verifies, 3x's
   order.

   **THE UPDATE BINDING (`updateProblem()`) IS THE ONE RULE THE POST DOES NOT
   HAVE.** A client admitted ONLY because a trusted statement fixed its
   metadata — `registrationOpen()` false — must present a trusted statement from
   the SAME issuer with every PUT, or it could replace the `redirect_uris` the
   publisher fixed with whatever a registration access token holder likes. The
   facts it reads are three `appSoftwareStatement*` attributes
   `applications.applyRegistrationFields()` writes from what `resolve()` VERIFIED —
   never from the document — and clears on an update without a statement and on
   delete.

   **WHAT IS NOT CHECKED, AND SAYS SO** in the module header: `jti` is not spent
   (section 2.3 expects every copy of the software to present one statement),
   `exp` is not required (only `iss` is), HMAC is refused rather than supported
   (no key is shared with a publisher, and the registering client has no secret
   yet), a JWE is refused, and a publisher's `jwks_uri` is not fetched. **An
   initial access token (section 3) is still not issued** — a trusted statement
   is this service's answer to a closed endpoint instead.

   **`issue()` WRITES `oauthIssuedSoftwareStatement`** — not sensitive, because a
   statement ships with the software — and takes the base URL from the ACTION's
   context, never the body, since the `iss` it signs is the one a registration
   must match. With no base and no `oauth2.issuer` pin it refuses
   (`STS-ADMIN-0650`) rather than signing an empty `iss`. It is signed through
   `signJwtAs()` rather than `signJwt()`, so it never enters the token registry,
   and names no certificate header (a statement is verified only here).

   `tests/software_statement.js` holds it end to end in a child process, and was
   mutation-tested against the precedence, the type check and the update binding
   — the type mutant SURVIVED the first version, because the token-shaped
   fixture carried an `aud` and the audience check refused it first.
   **Not driven by any over-HTTP job yet**: the console section and the API
   operation are reached by the owned jobs' generic walks, not by a job about
   statements.

3ak. **`request_object.ts` IS RFC 9101, AND A JWT-SECURED REQUEST IS RESOLVED
   BEFORE THE AUTHORIZATION ENDPOINT READS ANYTHING (2026-09-13).** A library
   (rule 3): it requires `common/` modules and `assertion_grant.js` (for
   `keysForParty()`), none of which requires it back; `par.ts` is required
   LAZILY, because it requires this file for `verifyObject()`. Four decisions
   were asked of rcbj, each taking the recommended answer, and then *"all
   optional spec features should be implemented"*:

   | Asked | Chosen |
   |---|---|
   | Which `request_uri` may be fetched | Only one the client registered in `request_uris` (`require_request_uri_registration: true`); https only in product; no redirects, a timeout, a size cap, the media type checked in product |
   | `alg: none` | Accepted in development unless a signed object is required; refused in product (`mode.acceptsUnsignedRequestObjects()`) |
   | `typ` | Only a JWT typed as something ELSE is refused (section 10.8); `oauth2.requireRequestObjectType` requires `oauth-authz-req+jwt` |
   | Encryption | A per-realm RSA and EC key published with `use: "enc"` (`common/CLAUDE.md`), plus the symmetric algorithms keyed by the client secret |

   **THE OBJECT REPLACES `req.query`, SO EVERY CHECK RUNS ON WHAT WAS SIGNED.**
   `oauth2.ts`'s `authorizeEndpoint()` is now the route handler: a request with
   no `request`/`request_uri` and no signing requirement takes the synchronous
   path to `authorizeRequest()` unchanged; anything else is resolved first, a
   refusal answered 400 on this server (never redirected — the redirect URI is
   inside the object not yet believed), and on success `req.query` is REDEFINED
   as the object's parameters and `req.stsJar` records `{outer, source, alg,
   encrypted, pushed}`. Section 6.3's assembly is `parametersFrom()`: the
   object's members only, JWT claims and nested `request`/`request_uri`
   dropped, the query's `client_id` required and identical to any in the object.

   **THE ROUND TRIP CARRIES THE OBJECT, NOT ITS PARAMETERS.** The sign-in and
   consent hops return through `authorizationReturnQuery()`: for a JAR request
   that is `client_id` plus `request` or `request_uri` as they arrived, so the
   second pass verifies the object again rather than trusting resolved
   parameters put back in a URL. `prompt` cannot be dropped from a signed
   object, so `jar_prompt_honoured=1` tells the second pass the first honoured
   it — without it `prompt=login` asks for ever. The consequence is that a
   `request_uri` is fetched twice per flow unless `oauth2.requestUriCacheS` is
   set, and a PAR URN resolves twice (`par.ts` spends it at issuance).

   **THE ORDER OF REFUSALS, EACH WITH ITS CODE (`STS-OAUTH-0340..0373`)**: the
   shape (none required 0340, both or repeated 0341, a profile's
   `request_parameter_supported`/`request_uri_parameter_supported` false 0342 /
   0343 — a PAR URN is exempt from 0343, RFC 9126 section 5 — no `client_id`
   0344); for a reference, registered 0345, still a usable address 0346, the
   fetch 0347 and media type 0348, the fragment digest 0349 (while
   `oauth2.requestUriFragmentCheck` is on, #187); decryption (plain
   where encryption is registered and the registered pair 0350, the profile's
   lists 0351, the key or secret 0352, the unwrap 0353, not a nested JWS 0354);
   the JWS (header 0355, `typ` 0356/0368, unsigned refused 0357 — BEFORE the
   algorithm lists, so a required signature is named as the reason — the
   registered algorithm 0358, the profile's list 0359, an unknown algorithm
   0360, no key 0361, a `kid` naming no key 0370, the signature 0362, the
   certificate chain 0363 and revocation `STS-PKI-0129`, unsigned claims 0364);
   then the claims (`iss`/`aud` required 0369, `iss` 0365, `aud` 0366,
   `client_id` 0367, a duplicated `response_type` 0371). A PAR URN with no
   `par.ts` is 0372; a throw is 0373.

   **THE SYMMETRIC KEY IS OPENID CONNECT CORE 10.2's**: the leftmost octets of
   SHA-256/384/512 of the client secret, as many as the algorithm (or, for
   `dir`, the content encryption) needs; PBES2 is handed the secret itself,
   and a PBES2 object is opened only for a client that registered that alg
   as its `request_object_encryption_alg` (`STS-KEYS-0269`): its `p2c` is
   the sender's choice, and the stretch would be spent before anything
   about the request is authenticated. Discovery still lists PBES2,
   because that list is what a client may register.
   `common/crypto.js` takes a key of exactly the right size and derives
   nothing, so `symmetricKeyFor()` is where it happens.

   **WHAT A PROFILE NARROWS**: the six catalogue rows in
   `authorization_servers.ts` marked `enforces` — the two booleans, the
   requirement, and the three algorithm lists — through
   `authorizationProfileOf(req)`. **THE REGISTRY**: five attributes
   (`oauthRequestUri`, `oauthRequestObjectSigningAlg`,
   `oauthRequestObjectEncryptionAlg`, `oauthRequestObjectEncryptionEnc`,
   `oauthRequireSignedRequestObject`) written by RFC 7591 and editable on the
   console and `/admin-api`, all checked by `applications.requestObjectMetadataProblem()`
   (`STS-REG-0100`) and `requestObjectAttributeProblem()` (`STS-REG-0101`).

   **A REQUEST OBJECT'S `jti` IS ACCEPTED ONCE (#35, 2026-09-17)** — this
   paragraph said "NOT DONE" until then, on two grounds: RFC 9101 does not
   ask, and the endpoint's two passes would meet their own replay. The second
   is answered the way 3al answers it for a pushed `request_uri`: the `jti`
   is LOOKED AT on every pass (`lookUp()`, `STS-OAUTH-0374`) and SPENT only
   where something is issued on the object — `issueAuthorizationResponse()`,
   below every refusal, kept by any status under 400 — or where the PAR
   endpoint keeps a pushed object, kept by the 201; the URN spends nothing
   again. It goes in `common/used_assertions.js` as a third use of a `jwt`
   (`request-object`), keyed by the client and the `jti`, so a request
   object and a client assertion with one `jti` are one document (RFC 7519
   4.1.7), it persists wherever 3ae's history does, and the claim is atomic
   on postgres. Kept until `exp` plus the skew, or for
   `oauth2.requestObjectJtiRetentionS` when there is no `exp`, after which a
   replay is accepted. `oauth2.requestObjectJtiOnce` (on, both modes) turns
   it off. A full history refuses (`STS-OAUTH-0375`, 503) and a store that
   cannot record refuses (`STS-OAUTH-0376`, 500); an object with no `jti` is
   accepted — **there is no setting that requires one**, because no
   specification asks and a client without one has chosen `exp` alone.
   `used_assertions.peek()` answers a look and never refuses on a store
   that cannot answer, because the spend fails closed on the same store.

   **NOT DONE**: the product media-type refusal (0348) is not reached by any
   test, because product also refuses the plain-http `request_uri` a loopback
   test server can offer. `tests/rfc9101_request_objects.js` holds the rest,
   and `tests/rfc9101_request_object_jti.js` the `jti`.

3al. **`par.ts` IS RFC 9126, AND A PUSHED REQUEST IS VALIDATED BY THE
   AUTHORIZATION ENDPOINT'S OWN CHECKS (2026-09-13).** Two libraries (rule 3):
   `par.ts` holds a pushed request behind its `request_uri` and
   `oauth2_monitor.ts` counts what happens to it; both require only `common/`
   modules and each other, and nothing requires them back. The endpoint,
   `parEndpoint()`, is `oauth2.ts`'s, for 3f's split. Four decisions were asked
   of rcbj and each took the recommended answer (the third with a change of
   shape):

   | Asked | Chosen |
   |---|---|
   | When a client must authenticate at `/oauth2/par` | Exactly as at the token endpoint — enforced in RFC 9700, OAuth 2.1 and product mode, observed in development. Section 2.4's relaxation counts only a VERIFIED credential, in every mode |
   | When a `request_uri` is spent | When an authorization response is issued on it — it is read before the sign-in screen and again after, which section 4's "MAY allow for duplicate requests" covers |
   | A console page and an API | An OAuth monitoring page, `/admin/oauth2/monitor`, with PAR as its first SECTION, and `/admin-api/oauth2/monitor` |
   | Tests | In process (`tests/par.js`) plus an owned over-HTTP job for the page and the API |

   **THE VALIDATION IS NOT WRITTEN TWICE.** Section 2.1 says a push is validated
   "as it would an authorization request sent to the authorization endpoint", so
   the request-level half of `authorizeRequest()` — the shape, OAuth 2.1's client
   and default `redirect_uri`, the redirect URI, the response type, mode and PKCE
   method this authorization server advertises, and RFC 9700 mode's list — moved,
   unchanged and in its order, into `vetAuthorizationRequest(req, options)`. It
   DECIDES and answers whether a refusal may be redirected; `authorizeRequest()`
   answers as it did (a 400 or `fail()`), and `parRequest()` answers every refusal
   as section 2.3's JSON. The five parsers `issueAuthorizationResponse()` asks
   before minting (`authorization_details`, `resource`, the delegated permission,
   RFC 9068's audience plan, `claims`) are asked at the push too, so a request
   that could never be answered is refused while the client can still be told.
   **The authorization endpoint validates the pushed parameters AGAIN** when the
   `request_uri` is used — section 4 permits omitting that and section 7.4 argues
   against it, and here it is free, because the resolved parameters replace the
   query and run through the same function.

   **JAR RESOLVES THE URN; PAR NEVER SEES THE AUTHORIZATION ENDPOINT'S QUERY.**
   `request_object.ts`'s `resolve()` hands a `request_uri` in the
   `urn:ietf:params:oauth:request_uri:` namespace to `par.resolve()` (lazily
   required, so there is no cycle) and never fetches one; the parameters it
   answers REPLACE the query, and `req.stsJar` carries `source: 'par'` and
   `pushed` — the facts of the back-channel request the authorization endpoint
   cannot recompute. The round trip through sign-in and consent carries the
   `request_uri`, never the pushed parameters, so they do not cross the browser
   on the second pass either. **A pushed `request` object is verified at push time
   by `request_object.verifyObject()`** and kept as the parameters it verified to;
   `par.resolve()` never hands back a JWT. Section 5's "usable ... regardless of
   other authorization server metadata" is why a URN skips a profile's
   `request_uri_parameter_supported: false`.

   **CLIENT AUTHENTICATION IS THE TOKEN ENDPOINT'S SEQUENCE, CALLED IN THE SAME
   ORDER** — the advertised methods, `bcp.checkClientAuthentication()`, OAuth 2.1's
   declaration refusal (as for `authorization_code`), the observation, OAuth 2.1's
   presented-credential refusal, product mode's public client, and the secret
   rate-limit bucket — with section 2's audiences: the issuer, the token endpoint
   and the PAR endpoint. The decisions are the libraries'; what `parRequest()`
   repeats is the call order, which is stated rather than hidden.

   **WHAT A PUSHED REQUEST CARRIES**: the validated parameters with the client's
   credential and this service's own round-trip markers (`authn_error`,
   `consent_error`, `jar_prompt_honoured`) STRIPPED — a push must not be able to
   pre-load an answer only the sign-in or consent screen may give — plus
   `clientAuthenticated`, `method`, `source`, the object's `alg`, the DPoP key a
   proof at the push bound the code to (RFC 9449 section 10.1, written into the
   parameters as `dpop_jkt` so the code record needs nothing new), and whether
   section 2.4 let its redirect URI through.

   **THE REQUEST_URI**: 256 bits of CSPRNG output (section 7.1), bound to the
   client (`STS-OAUTH-0413`) and to the authorization server it was pushed at
   (`0414`, 3j's "a credential does not cross between them"), per realm and
   persisted like `authzCodes` so a push answered by one process and a browser
   arriving at another is the ordinary case in dispatch mode. **Held under the
   digest of the whole `request_uri` (#614)**, and the record does not repeat
   it: the monitoring page and `/admin-api` name a pushed request by that
   digest (`request_uri_digest`, shown `sha256:` + twelve hex characters, as
   `cache_registry.digestKey()` shows a key), `delete-pushed-request` takes
   it, and the cell hand-over (#98 D9) sends it in place of the reference —
   between two units since #1590 (rcbj's Q5), a remote act of kind
   `cells.par-handover`: a hand-over not finished has the copy deleted at the
   receiving cell (`drop-pushed-request`, STS-CELL-0218, safe to ask twice).
   **Spent** in
   `issueAuthorizationResponse()` below every refusal and above the minting, so a
   request refused for its audience or role has not thrown its `request_uri` away,
   and kept marked until it would have expired so a replay is told "already used"
   (`0412`) rather than "unknown" (`0410`). **A full store refuses (503) rather
   than forgetting a live one**, the used-assertion history's rule.

   **TWO POLICIES ARE ASKED BEFORE A REQUEST IS VETTED** —
   `pushedRequestPolicyRefusal()`: PAR required by the setting, the client's
   `require_pushed_authorization_requests` or the selected authorization server's
   profile (`0419`, a 400 on this server — the redirect URI of a request that
   should never have been sent this way is not trusted with an error), and a
   `request_uri` pushed as plain parameters while a signed request object is now
   required (`0426`, section 7.4). **Section 2.4's relaxation is asked again**
   (`pushedRedirectRelaxed()`): it holds only if the push used it on a verified
   credential AND the setting still says so.

   **WHAT IS NOT DONE, SAID**: the debugger's client side, and the section
   2.4 relaxation has no prefix or query-only restriction beyond the URI's
   shape. The aliases are published (3an, #1342). `tests/par.js` holds
   the library, the registry check and the endpoints in a child process;
   its mutation record is in its header.

3am. **`authorization_details.ts` IS RFC 9396, AND A TYPE BELONGS TO THE
   RESOURCE THAT DECLARES IT (2026-09-13).** A library (rule 3): it requires
   `common/` modules only; `oauth2.ts` and `consent_screen.ts` require it.
   OpenID4VCI's `openid_credential` was the only type before, hard-coded in
   `parseAuthorizationDetails()`; it is now the BUILT-IN type, its checks
   handed to `parse()` as `builtIn` (`vciAuthorizationDetail()`). Four
   decisions were asked of rcbj, each taking the recommended answer:

   | Asked | Chosen |
   |---|---|
   | Where a type is defined | On the resource application: `oauthAuthorizationDetailsType`, a name or a JSON definition with `description`, `locations` and a JSON `schema`; the realm's list is the union plus `openid_credential` |
   | An unknown or non-conforming detail | Refused `invalid_authorization_details` in every mode (section 5) |
   | The audience | The type's resource — the detail's `locations` (which that resource must declare), else its primary identifier; one resource per token |
   | Consent | Every detail drawn, asked EVERY time, Allow spent once |

   **THE DEFINITION'S GRAMMAR IS `common/applications.js`'s**
   (`authorizationDetailsTypeOf()`), for the introspection check's reason: the
   module that owns an attribute owns what a value may be, and every write door
   (`STS-REG-0112`) and this library read the same parse. Schemas compile with
   Ajv 2020, not strict — a schema is somebody else's document — and a
   definition is cached by its value, so an edit is a new entry. An unusable
   value an `ldapmodify` left is skipped with `STS-OAUTH-0461`; one type
   declared twice belongs to the first application in identifier order
   (`STS-OAUTH-0462`).

   **THE REFUSAL ORDER, `STS-OAUTH-0450..0460`**: the array (not JSON, not an
   array, over `oauth2.authorizationDetailsMaxEntries` — 0450), an entry (not
   an object, no string `type` — 0451), a common data field's shape (0452),
   whether anything understands the type (0453 — before the lists, so an
   unknown type is called unknown), the client's `authorization_details_types`
   (0454), the named authorization server's
   `authorization_details_types_supported` (0455, a catalogue row with
   `enforces`), the built-in checks (0153), the schema (0456), and a location
   the resource does not answer to (0457). A token request's details not
   covered by the grant are 0458. `parseAuthorizationDetails(raw, {clientId,
   req})` marks each with its code, and the PAR endpoint reads it too.

   **THE AUDIENCE IS ONE MORE INPUT TO RFC 9068's PLAN.** `audienceFor()`
   answers `{resources, audiences, identifiers}` and
   `jwt_access_token.audiencePlan()` takes it as `details`: two resources
   refused (0459), a scope or `resource` naming an identifier the details'
   resource does not answer to refused (0460, `invalid_scope` /
   `invalid_target`), and several audiences of ONE resource are not "several
   resources", so an ordinary scope is not ambiguous. `accessTokenPlan()` has a
   fifth argument and every caller passes the details it has — the
   authorization endpoint, the token endpoint's early plan, `tokenSet()`'s
   backstop and the PAR endpoint.

   **SECTION 6 IS A SUBSET RULE, AND THE REFRESH TOKEN KEEPS THE WHOLE GRANT.**
   `covers()`: the same type, every common array of the request a subset of the
   grant's (absent means "as granted"), every other member identical, members
   only the grant has ignored — which is what lets an ENRICHED
   `openid_credential` cover the plain request, and `narrow()` hands back the
   enriched one. The code and refresh grants narrow the ACCESS token and pass
   `grantAuthorizationDetails`, which `tokenSet()` puts on the rotated refresh
   token beside `grantScope`/`grantResources`. The direct grants and the token
   exchange are granted what they ask for. `grantIdentifiers()` enriches
   `openid_credential` only.

   **CONSENT ASKS EVERY TIME, AND THE ANSWER CANNOT BE FORGED.** The
   authorization endpoint's consent block parses the details; where one is of a
   declared type and the audience plan would not refuse it, it is outstanding
   unless `consumeConsented(username, client_id, digest)` finds an Allow — a
   persisted `realms.map` entry the consent POST writes
   (`noteConsented()`) and this pass SPENDS, once across the cluster
   (`cluster_claims`, scope `oauth.consent-answer`; an answer the store cannot
   say is unspent is none, and the person is asked again). The digest is a
   SHA-256 of the canonical array, so an Allow for 12.50 is not one for 13.00, and a query
   marker a client could add itself was refused as the mechanism. Scopes are
   recorded as before; details never are. `openid_credential` keeps the scope
   rules, which is what every OpenID4VCI wallet already meets. `prompt=none`
   answers `consent_required`.

   **THE REST**: the claim in the access token and the token response (as
   before), `authorization_details` in introspection (section 9.2), both
   discovery documents' list per realm, a client's registered
   `authorization_details_types` at RFC 7591/7592 (`STS-REG-0110`, cleared by
   an update that omits it) and on the console (`STS-REG-0111`), and the RFC
   9728 import proposing a resource's `authorization_details_types_supported`
   as its declared types.

   **NOT DONE**: section 7's enrichment for declared types — nothing here knows
   what a resource server would add — and no resource server HERE reads a
   declared type's details. `tests/rfc9396_authorization_details.js` holds the
   rest.

   #### The access-type catalogue (#432 phases 3 and 4) — rule 3bz

   **THE DECLARATION IS THE ACCESS-TYPE CATALOGUE SINCE #432 (phase 4,
   2026-10-03)**, shared with GNAP, which reads it for access rights
   (`gnap/CLAUDE.md`, *Each right a policy question*). A definition may now
   carry `actions`, `datatypes`, `privileges`, `required`, `limits` (a JSON
   Schema subset), `bearer`, `maxLifetimeS`, `derivableFrom`,
   `introspectionClaims`, `interaction`, `consentActions` and `acr`;
   `applications.js` owns the grammar. What RAR does with each:

   * the values, `required` and the schema: `conformance()`, the one reading
     both protocols ask, refusing 0456 (0457 for a location, unchanged);
     `limits` refused on a type that declares no limits schema
     (`STS-OAUTH-0876`) or failing it (`0877`);
   * `bearer: false`: `tokenSet()` refuses an access token carrying the type
     that is bound neither by DPoP nor a client certificate
     (`invalid_authorization_details`, `STS-OAUTH-0878`) — there, because the
     funnel is the first place the binding is known;
   * `maxLifetimeS`: `accessToken()` caps `exp` beside FAPI's cap, so
     `expires_in` reports it;
   * `introspectionClaims`: `/oauth2/introspect` asks `introspectionView()`
     for an AUTHENTICATED caller — one owning a type among the token's
     details sees only its own types' details and the person's claims they
     declare, added as top-level members never over one already there; a
     caller owning none sees the token as before;
   * `derivableFrom` is GNAP's (RFC 9767); `interaction`, `consentActions`
     and `acr` are ENFORCED BY PHASE 6 of #432 (the next lane).
   * `limits` MEAN THE SAME TO BOTH PROTOCOLS, AND ARE ENFORCEABLE IN BOTH
     (#432 phase 5). Beyond the type's schema, `conformance()` asks
     `common/access_limits.ts` whether the amount with its currency, the
     count, the receivers, the repeating interval and the window are ones
     it can read (`STS-OAUTH-0916`). Then the two halves GNAP has:
     - **A STABLE GRANT IDENTIFIER.** The resource server keeps the running
       totals (rcbj's decision 2), and a key that changed on every refresh
       would make each renewed token a renewed budget — limits stated and
       unenforceable. So `tokenSet()` names one whenever the details the
       GRANT authorized carry limits: Grant Management's `grant_id` (3bf)
       where the grant is recorded, otherwise an identifier minted for the
       authorization's first token set and carried forward inside the
       refresh token's JWE (`limits_grant`), so every refresh hands on the
       same one. The RFC 9068 token carries it as `grant_id` (beside the
       details that carry limits; a token without such details carries
       none) and `/oauth2/introspect` returns it — the name GNAP's tokens
       and introspection use. The token response's `grant_id` member stays
       Grant Management's alone: a client that did not ask for a managed
       grant is not handed a handle to manage.
     - **LOWERING ON THE CONSENT SCREEN.** `consent_screen.ts` draws each
       detail's limits with GNAP's controls (`common/limits_form.ts`) inside
       its form, and Allow accepts only a lower value (`STS-OAUTH-0918`) that
       still meets the type (`0919`). The screen cannot change the request —
       the authorization endpoint's second pass re-reads it from the query —
       so the lowered details are RECORDED WITH THE ALLOW
       (`noteConsented(…, lowered)`) and the second pass, spending it
       (`consumeConsent()`), replaces the request's details with them after
       holding them to "the same details, limits no higher" once more
       (`limitsRaisedBy()`, `STS-OAUTH-0917`): the Allow and the pass are two
       requests. The code, its tokens and every refresh carry the lowered
       values.
     GNAP's reference for a resource server's totals (`gnap/gnap_spend.ts`,
     whose route went with the demonstration resource server in #593) takes
     GNAP tokens only, so an RS counting RAR limits keys its totals on the
     token's `grant_id` the same way.

   **AND SINCE #564 A DEFINITION SAYS HOW ITS DETAILS REACH A POLICY**:
   `xacml` (rows of member path -> attribute, AuthZEN's catalogue grammar)
   and `notForPolicy` (members deliberately not mapped), read by
   `xacml/fga_map.ts`'s `mappingOf()` at every write door (`STS-REG-0112`)
   and carried on `declaredTypes()`'s entry with the definition object
   (`source`) the policy's digest is taken of. The five common fields need
   neither — built-in rows map them. Nothing in RAR's own processing reads
   the two members: they matter only to fine-grained authorization, which
   asks the OWNING application's policy about each detail
   (`xacml/CLAUDE.md` rule 3cy; enforcement at issuance is #564's P3).
   GNAP reads the same catalogue and ignores them.

   **AND SINCE #564's P3 THE OWNING APPLICATION'S POLICY IS AN EXTRA
   CONJUNCT AT ISSUANCE — rule 3cz.** For a detail whose type's application
   has `appFgaEnforced` TRUE, `fineGrainedRefusal()` asks
   `common/fga_gate.ts` (filled by `xacml/fga_pep.ts`) after `parse()` — the
   two type questions (3bt) and well-formedness have already passed — and
   only a Permit grants it. Every other detail asks nothing, so an
   application without FGA enforced is unchanged. Where it is asked, and
   why there:

   * **The authorization endpoint, inside the session branch and ABOVE the
     consent block**: the subject is the person, who exists only once there
     is a session, and a refused detail must never be drawn on the screen.
     A denial is `access_denied` through `fail()` — redirected, `prompt=none`
     included (the answer needs no interaction, so `consent_required` would
     be wrong); a fault is `server_error`.
   * **Again after consent, for LOWERED limits, where this pass mints an
     access token** (#564's P4, a P3 leftover): the check above decided the
     details the client SENT, and the Allow replaces them with the ones the
     person lowered, which no policy has seen — and a policy may refuse a
     lower value. With `token` in the response type (implicit, hybrid) the
     token is minted in `issueAuthorizationResponse()` and never reaches
     `tokenSet()`, so the lowered set is asked there, stage `authorize`,
     with the same two refusals. A bare `code` is not asked twice: the
     token endpoint asks about the code's lowered details at redemption.
   * **The PAR endpoint**, after the audience plan, in the token endpoint's
     style as every refusal there is: `invalid_authorization_details` (400)
     or `server_error` (500, the endpoint's own fault answer). Nobody has
     signed in, so the subject is left out — since P4 ENTIRELY, no
     `subject-id` and no subject kind, never `''`, which a policy would read
     as somebody (`xacml_request.js`'s `fga()`); the authorization endpoint
     asks again with the person.
   * **`tokenSet()`, THE FUNNEL, not each grant**: every grant that yields
     details mints through it — code, refresh, client credentials, password,
     both assertion grants, exchange, device, CIBA poll and push — so one
     check there cannot be forgotten by a grant added later, which is the
     argument `bearerRefusedBy()` beside it already makes. The stage is
     `refresh` for the refresh grant (decided against the CURRENT policy
     and the current `declaredTypes()` definition), `exchange` for an
     exchange, `token` otherwise. It decides what the ACCESS token carries.
     A denial is `invalid_authorization_details` (400); a fault
     `server_error`, carried on `AccessTokenRefused` with `status: 500`,
     which the token endpoint's wrapper now honours. **The cost, stated:**
     like the issuance gate's refusal in `issue()`, it comes after the code
     or the refresh token was spent, so a refused refresh ends the grant.
   * **The exchange's BOUND (rcbj's decision 6), in the exchange branch
     before `issue()`**: a requested detail of an enforcing application's
     type must be covered (`covers()`) by the subject_token's own
     `authorization_details`, and only a token this server issued and
     verified (not an assertion, not development's unverified read) counts
     (`exchangeBoundProblem()`, `STS-FGA-0017`). Other types are granted as
     asked, as before.

   `tests/fga_issuance.js` holds it.

   **AN UNKNOWN TYPE STAYS REFUSED IN EVERY MODE HERE**, unlike GNAP's
   development mode (`mode.grantsUncataloguedAccess()`): RFC 9396 section 5
   says MUST, and spec compliance is above development's convenience. The
   console's Access types tab and `set-access-type` / `remove-access-type`
   (`admin-core/admin_actions.ts`) write the attribute through
   `updateApplication()`, the one door.

   **`declaredTypes()` IS KEPT BY THE REGISTRY'S CLOCK (#758,
   2026-10-20).** It built a view of every application per call, and a
   sign-in asked it several times (`asMetadata()` on every authorization,
   `audienceFor()`, `bearerRefusedBy()`, `requiredAcrsOf()` at issuance) —
   6% of a request worker under a sign-in load. What it builds reads the
   registry and nothing else, so it is kept per realm until
   `applications.listingVersion()` moves; with no clock nothing is kept. The
   kept answer is FROZEN, because every caller now shares it; none changed
   it, and one that tries throws. Its two warnings (STS-OAUTH-0461, 0462)
   are said once per registry version, not per request.
   `tests/sign_in_registry_reads.js` section B.

3an. **`step_up.ts` IS RFC 9470, AND A SESSION IS NO LONGER AN ANSWER TO A
   REQUEST IT DOES NOT MEET (2026-09-13).** Asked for as *a couple of new query
   parameters on the authorization endpoint*; `acr_values` and `max_age` were
   already accepted and access tokens already carried `acr` and `auth_time`
   (3ah). What was missing was everything the RFC says about them: the
   authorization endpoint answered from ANY session, so a step-up request on a
   password session got the password session's token back; nothing refused
   `unmet_authentication_requirements`; introspection carried neither claim; and
   no resource server here sent the challenge. A library (rule 3): it requires
   `common/` modules and `oauth2_monitor.ts`; `oauth2.ts`, `dpop.ts` and the
   monitor's view require it. Four decisions were asked of rcbj:

   | Asked | Chosen |
   |---|---|
   | Who sends section 3's challenge | Both: a resource APPLICATION's `oauthStepUpAcrValues` / `oauthStepUpMaxAge`, enforced by the stand-in resource `/oauth2/step-up/resource/{application}` (**deleted by #593, 2026-10-12** — the API itself enforces it, and the test peer plays one), and this service's own resource server through `dpop.presentedAccessToken()` |
   | An `acr_values` nothing can meet | Refused `unmet_authentication_requirements` in EVERY mode |
   | Ordering, and the token's `acr` | `0` < `1` < `mfa`; the most preferred REQUESTED value met |
   | Monitoring and tests | A second section on `/admin/oauth2/monitor`, in-process tests |

   **THE FIRST ANSWER WAS REFINED WHILE BUILDING, AND SAYS SO.** The question
   described the application requirement as enforced in `presentedAccessToken()`.
   It cannot be reached there: those endpoints are this service's resource server
   and RFC 9068 section 4 refuses a token addressed to an API before any step-up
   question. So an application's requirement was enforced by the stand-in
   resource (which passes `presentedAccessToken()` an `audience` predicate —
   `jwt_access_token.resourceServerRefusal()`'s new fourth argument replaces step
   4 and nothing else — `requireVerified`, and the requirement), and the own
   resource server's requirement is two settings, `oauth2.stepUpAcrValues` and
   `oauth2.stepUpMaxAgeS` (`-1` is off, because `0` is a real requirement).

   **THE STAND-IN WAS DELETED BY #593 (2026-10-12)**, the last step of #585's
   making it development only: an application's requirement is the
   application's to enforce, as RFC 9470 section 3 has a resource server send
   the challenge, and the test peer (`tests/peer/peer_stepup.js`) plays one
   for `tests/protocol/sts_step_up.js`. The entry's two attributes stay —
   written by an operator, read by the console — and so do `dpop.ts`'s three
   options, the library half of such a resource server:
   `tests/rfc9470_step_up.js` serves a stub on them. `STS-OAUTH-0505` (an
   unknown application at the stand-in) is retired.

   **THE AUTHORIZATION ENDPOINT, IN ORDER** (`authorizeRequest()`, above the
   session branch): with a session and a requirement, `assessSession()`; met →
   issue with `issuedAcr` (a new last argument to `issueAuthorizationResponse()`,
   which the code, the ID Token and the access token carry); not met under
   `prompt=none` → `login_required` (`STS-OAUTH-0502`); not met on the RETURN
   from a sign-in → `unmet_authentication_requirements` (0500 for acr, 0501 for
   an age still unmet); not met otherwise → the sign-in screen, as if there were
   no session. `forceMfa` is `demandsSecondFactor()` now — every value the screen
   can PRODUCE needs two — where a regex found `mfa` inside any word, so `mfa 1`
   no longer forces a second factor (it accepts one). **`authn.js` reads
   `record.forceMfa` as a demand for the second factor**, `forcePasswordless`'s
   reason: the hidden `use_webauthn` was a suggestion a hand-made POST could drop.
   An unusable acr value (a quote, a backslash — it is repeated in a
   quoted-string) is `invalid_request` in `vetAuthorizationRequest()`, 0509, so
   a push is refused for it too.

   **ONE ATTEMPT, BY A MARKER A CLIENT CAN FORGE — AND WHY THAT IS BOUNDED.**
   `authorizationReturnQuery()` puts `step_up_honoured=1` on the return address of
   any request carrying a requirement (beside the object for JAR, as
   `jar_prompt_honoured` rides); `PAR_PRIVATE_FIELDS` strips it from a push. With
   it, an unmet requirement is refused instead of looping (anonymous sign-in
   against `acr_values=1`, `max_age=0`, a URN nobody produces). A client adding it
   to its first request gains nothing: an unmet acr is still refused, and max_age
   is held to `authn.pendingTtlS` rather than waived — and the token's `auth_time`
   is true either way, which is what the resource server checks.

   **WHAT MEETS WHAT.** Ordered levels; `hwk` (an RFC 8176 METHOD name,
   accepted in `acr_values` before this and not published) met by two
   factors whose `amr` names `hwk` — not by a one-time code; `phr` and `phrh`,
   which were read the same way until #723, by 3cp; anything else only by
   that exact `acr`, which is why an unknown value still gets one sign-in (a
   federation partner may report it). A token with no `auth_time` does not meet a
   `max_age`, and no clock skew is allowed on the age.

   **THE REST**: `acr_values_supported` (0, 1, mfa, and since #723 phr and
   phrh) in `asMetadata()` and so both
   discovery documents; `acr` and `auth_time` in `introspectionOf()`; the
   challenge (`challengeHeader()`) under the scheme the token was presented with,
   carrying both auth-params when both are required; codes 0500..0509 and
   `STS-REG-0140`/`0141` for the attributes' grammar (owned by `applications.js`,
   `stepUpAttributeProblem()` / `stepUpRequirementOf()`, the acr pattern repeated
   and held equal by the test); `applications.audienceNamesEntry()` shared with
   RFC 9701's `intendedFor()`; eight events counted per client.

   **NOT DONE**: the device and token-exchange grants take no `acr_values`;
   GNAP's interaction does not read a requirement; a JAR round trip was not
   driven by a test with a requirement inside the object.
   `tests/rfc9470_step_up.js` holds the library, the registry and the endpoints
   in a child process; `tests/protocol/sts_step_up.js` the page, the API and the
   flow over HTTP.

3ao. **`sender_constraints.js` IS FIVE SETTINGS THAT ASK FOR MORE THAN EITHER
   SPECIFICATION REQUIRES (#34, 2026-09-15).** Issue #34 asked a plain question
   — does OAuth 2.1 or RFC 9700 require DPoP? — and the answer is no, twice.
   **OAuth 2.1 (draft-ietf-oauth-v2-1-16) section 4.3.1 gives a PUBLIC client's
   refresh token a CHOICE of two treatments**, sender-constrained or rotated
   with replay detection, and this service already takes the second; **RFC 9700
   section 2.2.1 makes a sender-constrained ACCESS token a SHOULD**, and nothing
   anywhere makes it a MUST. So none of the five is implied by a compliance mode
   and every one defaults to off. They exist because a client under test should
   be able to meet a strict authorization server here before it meets one in
   production. All five are `runtime: true` and therefore per trust realm, which
   is why every predicate is read PER REQUEST rather than cached.

   **WHOSE REALM ASKS `oauth2.accessTokenRequireDpop` AT `/admin-api` (#28,
   rcbj, 2026-11-15): the realm that ISSUED the token.** Every other resource
   reads it in the request's realm, which is the issuing one there; the
   management API also accepts the default realm's service-wide API client at
   every realm's door, and a realm's switch refused that client's bearer.
   So the gate passes `accessTokenRefusal({ dpopRequired })`, read in the
   token's realm — a realm's own clients meet its rule, the service-wide
   client the default realm's (`mgmt-api/CLAUDE.md`).

   | Setting | What it does |
   |---|---|
   | `oauth2.refreshTokenRotation` | Rotation with replay detection, with both modes off. The only one of the five that changes what is ISSUED rather than what is accepted |
   | `oauth2.refreshTokenRequireDpop` | Refuse to mint a refresh token without a DPoP proof; refuse an unbound one at the refresh grant |
   | `oauth2.refreshTokenRequireMtls` | The same for RFC 8705, section 7.1 excepted |
   | `oauth2.accessTokenRequireDpop` | Refuse an unconstrained access token at every resource |
   | `oauth2.accessTokenRequireMtls` | The same for RFC 8705 |

   **IT IS A LEAF (rule 3), AND THAT IS WHY IT IS A FILE RATHER THAN FIVE
   PREDICATES IN `oauth2_bcp.js`.** It registers no route and requires
   `helpers.js`, `config.js` and `oauth21.js`, all three of them leaves
   themselves. **It may never require `dpop.ts`, `mtls.js`, `oauth2_bcp.js`,
   `applications.js` or `oauth2.ts`, because all five require IT** — and the
   binding one is `dpop.ts`, which sits BELOW `oauth2_bcp.js` and so could not
   have reached the predicates there. `mgmt-api/admin_api.ts` and
   `debugger/debugger_server.ts` require it too, as cache hits: each verifies
   its own access token instead of going through `presentedAccessToken()`, so
   each has to ask for itself. The split is `oauth21.js`'s: every fact is PASSED
   IN — what the request proved, what the token carries, what the connection
   presented — and every answer is a refusal record or null. It never touches
   `res`, so the caller chooses what a refusal looks like on the wire.

   **ROTATION MOVED OFF `bcp.enabled()` ONTO `rotationRequired()`, AND THE MOVE
   IS THE WHOLE OF WHAT `oauth2.refreshTokenRotation` COST.** Four sites in
   `oauth2_bcp.js` (`noteRefreshIssued()`, `spendRefreshToken()`,
   `noteRefreshRotated()`, `checkRefreshRequest()`) and the `FAMILY_CLAIM` in
   `oauth2.ts`'s `refreshToken()` asked "is RFC 9700 mode on"; they ask "is
   rotation required" now, which is either compliance mode OR the setting.
   `oauth2_bcp.js` re-exports `rotationRequired` so `oauth2.ts` asks ONE name.
   **`checkRefreshRequest()` answers two questions since that change and they
   are switched by different things**: the replay of a rotated token belongs to
   rotation and runs whenever rotation is required — rotation without replay
   detection is bookkeeping nobody reads — while the idle timeout, the client
   binding and the scope subset check below it are RFC 9700 section 2.2.2 and
   2.3 rules and stay on `enabled()`. An operator who asked for rotation did not
   ask to acquire three refusals a grant never had.

   **AN ISSUANCE NO LONGER SWEEPS THE BOOKKEEPING (#761, 2026-10-20).**
   `noteRefreshIssued()` and `noteGrantTokens()` walked every record and
   every family of the realm on every issuance to drop the expired ones —
   1.2% of a request worker at 20,000 families on 8081, with a cap of a
   million. The expiry is the per-process `caches.eject-expired` job's now,
   through `oauth2.refresh-token-bookkeeping` on `/admin/caches` (rule 3ap):
   the same test (`forget` has passed), so a reader can find what it could
   before, for less time — the sweep ran at the realm's next issuance only,
   and on an idle realm never. **The cap is still kept at the insert**: past
   `oauth2.maxRefreshTokenFamilies` (twice it for the grant records) the
   old sweep runs there, expired first, then retired, then the oldest,
   loudly. `tests/refresh_bookkeeping_ejection.js`.

   **A REFRESH WRITES FEWER ROWS (#820, 2026-10-22).** It made 13.6 store
   writes on 8081, and postgres's WAL flush was what the refresh rate ran
   into. Three of them carried nothing another write did not:
   - **What a grant issued** (#102's access token beside the refresh token)
     is kept on the refresh token's own `refreshTokens` row when rotation
     is on (`noteRefreshIssued()`'s `grant`). `noteGrantTokens()` then
     writes nothing; with rotation off it writes `grantTokens` as before.
     `grantMembersOf()` reads both, so older `grantTokens` rows still count.
   - **The rotated token is not rewritten in the register.**
     `admin_stats.revoke()` marks the token in `revokedJtis`, which is what
     enforces it, and no longer rewrites its `admin_stats.tokens` record when
     the revocation is `superseded`. The console reads `revokedJtis` too
     (`tokenStateOf()`, and `tokenList()`'s `revoked`).
   - **No delete of a rate-limit bucket that doesn't exist.** A successful
     client authentication deletes one only when it exists
     (`websecurity.succeeded()`).
   Beside those, `admin_stats.tokenHolders` rows are written a day past their
   token, so they are rewritten about once a day, not on every refresh.
   `tests/refresh_writes.js`.

   **A REFRESH WAITS FOR ONE SYNCHRONOUS COMMIT (#886).** The rows above
   are how many a refresh writes. What held the rate was how many of those
   commits waited for the log flush. A successful rotating refresh waited
   twice: the spend of the presented token, then the minted flush of the
   new one. The spend now commits without waiting (`noFlushWait`,
   `persistence/CLAUDE.md`). The minted flush stays synchronous and flushes
   the spend before the response is sent. The refresh token's own row is
   not written that way. The family-revocation claim stays synchronous: it
   is the durable record of a replay, and it is rare.

   **THE FOUR REFUSALS REFUSE, AND REFUSING IS THE DESIGN.** Everywhere else
   this service prefers to answer with something weaker rather than not answer
   at all (`mode.sendsWeakerThanAsked()` is a predicate about exactly that).
   These do the opposite, and **a token request that would hand back an access
   token AND a refresh token the client could never redeem is refused WHOLE**:
   half a token set is worse than an error, because the client discovers it an
   hour later at a refresh it cannot make. The issuance refusal is therefore
   thrown from inside `issue()` as `SenderConstraintRefused` and caught by the
   token endpoint's refusal wrapper, rather than checked once at the top — the
   question is "is a refresh token about to be minted", and the only honest
   answer to that is `withRefresh`, which the grant decides; a list of grants
   kept beside it is the second list that eventually disagrees.
   **An UNBOUND refresh token is refused at redemption rather than bound on
   first use**, which is the friendlier answer and the wrong one: the token was
   handed out with no constraint, anybody holding it could bind it to a key of
   their own, and the operator would have been told the tokens were constrained
   at the moment a stolen one constrained itself. **RFC 8705 section 7.1 still
   passes** a client that authenticated by `tls_client_auth` or
   `self_signed_tls_client_auth` on the same request and owns the token, read
   off the same decision the ordinary binding check made (`section71` is
   `!refreshBound`) — its refresh token is bound to the CLIENT, so it may rotate
   its certificate.

   **ONE EXEMPTION, FROM ONE SETTING, AND IT IS A LIST OF TWO.**
   `MTLS_EXEMPT_CLIENTS` is `sts-admin-console` and `sts-user-portal` —
   `common/oidc_rp.ts`'s `SURFACES` — under `oauth2.refreshTokenRequireMtls`
   alone. They redeem over a loopback call from this process to itself, where
   there is no client certificate to present and nobody on the other end who is
   not already this process, so that setting would lock an operator out of
   `/admin` and `/portal` in exchange for nothing. **They are NOT exempt from
   the DPoP setting**, and the reason is the shape of the whole rule: rather
   than exempt them, `common/oidc_rp.ts` was given a key and now proves
   possession on every back-channel token call, so the honest answer there was
   to build the half that meets the requirement. **`sts-debugger-ui` IS NOT ON
   THE LIST, on purpose (#34 decision 6)**: the embedded debugger is an ordinary
   client of this authorization server and is configured to meet whatever the
   realm it points at requires, which is the same answer `debugger/CLAUDE.md`
   gives about everything else it does.

   **THE RESOURCE SIDE IS AN INVENTORY, AND SO IS WHAT IT LEAVES OUT.**
   `accessTokenRefusal()` is asked at `presentedAccessToken()` in `dpop.ts` —
   which is UserInfo, the RFC 9470 step-up resource, the three OpenID4VCI
   endpoints, `/scim/v2` and the Shared Signals endpoints in one place — and
   again in `mgmt-api/admin_api.ts`'s gate and `debugger/debugger_server.ts`'s,
   each of which verifies its own token. **Deliberately out of scope**: GNAP's
   own tokens, which are not OAuth access tokens; the RFC 7592 registration
   access token; and the endpoints that take a token as a PARAMETER rather than
   as a credential — introspection, revocation and token exchange. **A FOREIGN
   TOKEN IS HELD TO IT TOO**, unlike the two binding checks above it: the
   confirmation a token carries can be READ without trusting the signature, and
   a token carrying none cannot satisfy a requirement that it be constrained.
   **It is a refusal at the RESOURCE and nowhere else** — the token endpoint
   goes on minting Bearer tokens, which these surfaces then refuse, and that is
   what lets a client be driven against the refusal rather than merely told
   about it. `/admin/api-explorer` stops working while
   `oauth2.accessTokenRequireDpop` is on, because its script sends a plain
   Bearer header.

   **TWO PRE-EXISTING HOLES WERE CLOSED IN THE SAME CHANGE, AND NEITHER IS ONE
   OF THE SETTINGS.** `/admin-api` and the debugger's listener had each been
   given RFC 8705's `cnf["x5t#S256"]` check and never RFC 9449's, so a token
   carrying `cnf.jkt` — a token whose whole point is that holding it is not
   enough — was accepted at both as a bearer token. Both refuse it now in every
   mode (`STS-API-0120`, `STS-DBG-0031`; a proof that fails with no code of its
   own is `STS-API-0121` / `STS-DBG-0032`), and both learned to READ
   `Authorization: DPoP`, which they had not: a client doing the stricter thing
   was told it had presented no token at all.

   **AND OAUTH 2.1 MODE STOPPED TREATING AN UNKNOWN CLIENT AS A PUBLIC ONE**,
   because 4.3.1's rotation is bookkeeping about a chain belonging to a client
   and a chain belonging to nobody cannot be checked against whoever presents
   it. `tokenClientDeclarationRefusal()` opened with `clientId &&`, so a request
   naming NO client skipped it entirely — the refresh grant reached it with no
   `client_id` and was rotated as if it belonged to somebody. Three decisions,
   all inside `oauth21.js`: a request naming no client at all on
   `authorization_code`, `refresh_token`, `client_credentials` or token exchange
   is refused (`STS-OAUTH-0297`); an RFC 7523 or RFC 7522 assertion grant NAMING
   an undeclared client is refused (`STS-OAUTH-0299`, a separate function
   because `ASSERTION_GRANTS` are deliberately outside
   `REGISTERED_CLIENT_GRANTS` — they authenticate the SUBJECT and may arrive
   with no client); and an assertion grant with no client at all gets its access
   token and **no refresh token** (`STS-OAUTH-0298`, RECORDED and not refused,
   because the grant itself is legitimate and RFC 6749 section 5.1 makes
   `refresh_token` optional in the response).

   The eleven refusals are `STS-OAUTH-0521..0531`, each naming the setting that
   caused it in `setting` so that an operator reading an audit row does not have
   to guess which of the four they turned on. `STS-OAUTH-0527` is the shared
   one: a setting requires mutual TLS and the port cannot ask for a certificate
   (`global.https` off), which is refused rather than waved through. `state()`
   is what `GET /oauth2/rfc9700`, `GET /oauth2/oauth21` and `/admin/oauth2`
   publish, so the console and the two compliance reports cannot disagree about
   what is on.

## EVERY REFRESH TOKEN IS ENCRYPTED TO ITS OWN REALM (2026-09-12)

**AND ANY ML-KEM OR HPKE ALG MAY SEAL IT (#82, 2026-09-27)**: `kindOf()`
answers `kem`, and `kemKeyFor()` DERIVES that alg's key pair from the realm's
refresh-token secret, so nothing new is stored, published or rotated
separately. The kid is the secret's kid with the alg appended. The argument
is `common/CLAUDE.md`'s *crypto.js section 4a*, which is also where the
outward encryptions' post-quantum algs are argued: `recipientKey()` here asks
`crypto.jweRecipientKeyFits()`.

`refresh_token_crypto.ts` is a library (rule 3) and `refreshToken()` is the one
place it seals. A refresh token is a **nested JWT**: the JWS this file always
minted, encrypted as a compact JWE with `cty: "JWT"` to the realm's own keys.
Three decisions, each asked of the user before it was built:

* **SIGNED, THEN ENCRYPTED.** `open()` hands back the same JWS the refresh grant
  always verified, so the signature, `exp`, revocation, RFC 9700 rotation, the
  DPoP and certificate bindings and the client check are untouched, and
  `signJwt()` still records the jti before anything is sealed.
* **AN UNENCRYPTED REFRESH TOKEN IS REFUSED** — `invalid_grant` at the grant
  (`STS-OAUTH-0237`), `active: false` at introspection. A client holding one
  from before the change signs in again.
* **EVERY JWE ALGORITHM `common/crypto.js` IMPLEMENTS**, chosen by
  `oauth2.refreshTokenEncryptionAlg` / `…Enc`. Each realm holds an RSA pair, an
  EC pair and a 64-byte secret (`helpers.js`'s makeRefreshTokenEncryptionKeys())
  and `open()` picks the key off the token's own header, so changing the setting
  strands nothing. The symmetric algorithms get an HKDF-derived key per
  (alg, enc) — `info` names the pair, because HKDF at 16 bytes is the prefix of
  HKDF at 32 under the same info.

**THE DEFAULTS ARE CNSA 1.0, AND A NAMED SERVER MAY CHOOSE ITS OWN (#2712,
rcbj 2026-12-12).** A256KW / A256GCM (unchanged), and the realm's RSA and EC
keys at 3072 bits and P-384 in every mode (they were 2048 in development and
P-256). No post-quantum or hybrid default until rcbj moves it. Changing the
size or curve remakes no key: a realm keeps its set until a rotation, which
retires the old set to open what it sealed (`tests/refresh_token_encryption.js`
section 7 drives a 2048 / P-256 realm across both). A named authorization
server's `refresh_token_encryption_alg` and `…_enc` (beside #2694's
`refresh_token_signing_alg`, published in no document) are held at the write
to the realm settings' own enum lists (STS-ADMIN-1130, -1131), and
`oauth2.ts`'s `refreshTokenEncryption()` puts each over its half of
`configured()` and hands the pair to `seal()` through the refresh-token plan;
a stored value the engine no longer performs (a CBC enc with
`crypto.allowCbcJwe` off) falls back to the realm's half under
STS-OAUTH-0241 rather than failing the grant. **The inner JWS is not
observable over the wire** — the JWE is sealed to keys never published — so
the named server's inner alg and signature are asserted in process
(`tests/pq_signing_choices.js` D6b) and the wire half in
`tests/protocol/sts_named_server_refresh_tokens.js`.

**A REFRESHED ID TOKEN KEEPS THE ORIGINAL `auth_time`, `amr` AND `acr`
(2026-09-12).** OpenID Connect Core section 12.2 says an ID Token from a refresh
response describes the original authentication. The refresh grant minted it with
`auth_time` = now and no `amr` or `acr`, because nothing carried them — so a
relying party renewing a session was told somebody had just authenticated, by no
method. `refreshToken()` now puts the three inside the (encrypted) refresh token
and the grant hands them back to `issue()`. It was found by this service's own
console, which checks exactly that when it renews (`common/oidc_rp.ts`'s
`checkRenewedClaims()`), and `tests/protocol/sts_hosted_surface_renewal.js`
goes red without it.

**EVERY READER OPENS FIRST, AND THERE ARE SIX**: the refresh grant,
introspection, revocation, token exchange's `subject_token`, `jtiOf()` and the
code-replay jti reader — plus `admin-core/admin_actions.ts`'s `jtiFrom()`, so a
pasted refresh token can still be revoked on the console (and one that will
not open is refused, never kept: `admin-core/CLAUDE.md`, *A pasted token
is read, never kept*). **A new reader of a
refresh token must go through `refresh_token_crypto.open()`**; a `split('.')[1]`
on one reads the JWE's encrypted key and throws somewhere unhelpful.

**THE KEYS ARE NEVER PUBLISHED AND ARE NOT PKI LEAVES**: nobody but this service
encrypts to or decrypts with them. They travel with the key set exactly as the
OpenID4VCI request-encryption key does — sealed in `sts_keys` in product mode,
shared over the request pool's key channel, counted by `keystore.enriches()`,
backfilled into a set written before them, private halves and the secret behind
getters — and they rotate with the set. A token minted in one realm does not open
in another. `tests/refresh_token_encryption.js` pins it; the parent project's
`oauth2_sts_endpoints.js` and `sts_dpop.js` stopped decoding the refresh token
the same day and read it at introspection instead.

3ax. **`session_management.js` IS OPENID CONNECT SESSION MANAGEMENT 1.0
   (#121, 2026-09-23), AND IT IS OFF UNLESS A REALM TURNS IT ON.** A leaf
   (rule 3): `helpers`, `config`, `common/crypto.js` (`sessionStateHash()`),
   and `applications` lazily. rcbj's answers:

   | Asked | Chosen |
   |---|---|
   | Who may frame the OP iframe | The origins of the realm's registered redirect URIs — `frame-ancestors` narrowed, never dropped |
   | On by default | No: `oauth2.sessionManagement`, per realm |
   | The script | INLINE in the page under `script-src 'sha256-…'` of its exact text (#1297, option A; it was the ninth `script-src 'self'` page until then), with no button |
   | Tests | The page's inline script in a node vm with a fake window |

   **THE OP BROWSER STATE** is `session.browserState`, a random value
   `authn.ts`'s `mintSessionHandle()` sets beside the handle, so it changes at
   every sign-in and re-authentication and travels with the row through the
   merge. A browser with no authenticated session has the EMPTY state.
   It reaches the browser as `sts_op_browser_state`: not HttpOnly (the
   iframe's script reads it), `SameSite=None; Secure` on an HTTPS port and
   `Lax` otherwise. It is written in ONE place — `sessionStateOf()`, beside
   the `session_state` it was hashed into, so the two cannot drift — and
   cleared in one: `authn.clearSessionCookie()` for the sign-on cookie,
   which every sign-out door calls.

   **`session_state` IS ON EVERY OPENID CONNECT AUTHENTICATION RESPONSE**
   while the setting is on — `redirectBack()` for successes and errors, the
   RFC 9700 interstitial's link, and inside a JARM JWT — for a client whose
   redirect URI has a web origin (a private-use scheme has none, so a native
   client gets none). Section 3's formula, in `common/crypto.js`, with a fresh
   salt each time.

   **THE OP IFRAME** (`/oauth2/check_session`, and `check_session_iframe` at
   the REALM's base under a named server too, since the session is the
   realm's) is the one framable page: `app.framedContentSecurityPolicy()`
   and X-Frame-Options removed. Its script hashes the MESSAGE's origin, so
   a page that is not the relying party computes a different value.
   The script answers a relying party's `postMessage`, which no markup can;
   so it is the one scripted page with **NO submit button**, and with script
   off a relying party's question simply goes unanswered (moved from the
   root `CLAUDE.md`'s scripted-pages table, 2026-10-13). Off, the path
   answers a 404 naming the setting (`STS-OAUTH-0601`), never Express's
   `Cannot GET`, which `tests/protocol/sts_metadata.js` reads as unrouted.

   **THE SCRIPT IS INLINE, UNDER THE SHA-256 OF ITS EXACT TEXT (#1297,
   rcbj's option A, 2026-11-04)** — the root `CLAUDE.md`'s ONE named
   exception to "`script-src 'self'`, never inline". Until then the page
   was `<script src="check_session.js">` and the script a sibling served
   `no-store`: two requests (two round trips, more on a new TLS connection)
   before the `message` listener existed. The OpenID Foundation's hosted
   suite loads its own RP iframe beside ours, posts `client_id
   session_state` ONCE, `setTimeout(checkSession, 500)` after that iframe
   loads, and never retries; from a test browser 0.22 s a round trip away
   (0.45–1.5 s on a new connection) our listener was not there yet, and
   `oidcc-session-management-rp-initiated-logout` timed out on every
   response type — its console said `checkSession started` and never
   `receiveMessage`, with no CSP or framing error. A real relying party's
   first poll had the same race. Now:

   * **One document, one request.** `iframePage(accounts)` is a constant
     built at load around `scriptFor(accounts)`, byte for byte — nothing
     templates it afterwards, because a byte changed after hashing is a
     script the browser silently refuses. The script's text depends only on
     `COOKIE`, which no realm changes, so there are exactly two pages and two
     hashes (#561's list script is the second).
   * **`script-src 'sha256-<base64>'` INSTEAD of `'self'`** (CSP Level 3
     section 8.4), from `scriptHashFor(accounts)`, computed once through
     `common/crypto.js`'s `digest()` — the one place this service hashes.
     A hash source admits that one text and nothing else, which is narrower
     than `'self'` (any script this origin serves); the script holds no
     `</script`, which would end the element early. Everything else in the
     policy is as it was: `default-src 'none'`, `img-src 'self' data:`,
     `base-uri 'none'`, `frame-ancestors` the registered redirect origins
     (`'none'` with none), X-Frame-Options removed, `no-store`.
   * **`app.framedContentSecurityPolicy()` narrows `script-src` to exact
     sources**: only `'none'`, `'self'` and `'sha256/384/512-…'` pass;
     `'unsafe-inline'`, `'unsafe-eval'`, `*`, a host, a scheme or a nonce is
     dropped, and nothing left is `'none'`. The framed door is where an
     inline allowance would hurt most, so it is refused there by
     construction rather than by convention.
   * **`/oauth2/check_session.js` is GONE**, with its `sts_metadata.ts`
     entry and its prose-catalog keys: nothing referenced it but the page
     and the tests of it. No back-compatibility path: a relying party never
     named it (only `check_session_iframe` is published).

   Option B (the script at a versioned, immutable URL) was rejected because
   a browser's first visit still makes two requests, and the first Session
   Management module of a plan is exactly the one that timed out; option C
   (a test browser near the OP) changes the tester, not the OP, and leaves
   real relying parties' first poll racing.

   **NOT DONE, AND ON THE CARD**: a session that EXPIRES or that an
   administrator ends keeps its cookie, so the iframe says `unchanged` until
   the relying party next asks (Back-Channel Logout is the answer to that);
   a browser blocking third-party cookies never sends the cookie; a
   development client with no registered redirect URI cannot frame the
   iframe. `tests/session_management.js` and
   `tests/protocol/sts_session_management.js` hold it.

   **SEVERAL ACCOUNTS IN ONE BROWSER (#561, the plan's section 7).** With
   `authn.multipleAccounts` on, the cookie carries the browser state of EVERY
   live session of the browser's account set (`authn.accountSessionsOf()`),
   the answering session's first, joined by `.` (base64url has none;
   `browserStatesValue()`), and the script served is
   `IFRAME_SCRIPT_ACCOUNTS` (`scriptFor()`), which hashes each in turn and
   answers `unchanged` when any matches. So making another account the
   default tells no relying party `changed` — `authn.ts` KEEPS the browser
   state when it mints a default a new handle — and a sign-out changes only
   the relying parties of the account that left, because
   `authn.afterAccountSignOut()` writes the list again without it. **Off, the
   script is byte for byte the one before #561**: the two scripts share a
   head (`SCRIPT_HEAD`) and differ in their tails, and
   `tests/multi_account_protocols.js` 3 holds the old one's SHA-256.

## RP-INITIATED LOGOUT 1.0, WHOLE (#124, WHICH FOLDED #115 IN, 2026-09-23)

**SEVERAL ACCOUNTS IN ONE BROWSER (#561, the plan's section 5)**, only with
`authn.multipleAccounts` on: the verified hint's `sid` is handed to
`authn.hintAccount()` as a SOFT hint, so it chooses that session where it is
live in THIS browser's account set — the set's cookie proves the browser
holds it; presented by another browser it names nothing, so a bare sid stays
as untrusted as below — and `endSession(req, res, sid)` ends that one, the
cookie cleared only where it was the browser's default. With no hint that
chooses and more than one account, the confirmation page ASKS WHICH: a form
per account, each with that account's own `confirm_for` and its key as
`sts_signout_account` (a key names only this browser's accounts), and a
Stay signed in form; the words are `oauthPages.logout.askWhich*`,
`signOutAccount` and `whyWhich`. `tests/multi_account_logout.js` 6.

`end_session_endpoint` was graded `mock`: GET only, the session ended BEFORE
the request was read, `id_token_hint` accepted and never read, `state` never
returned, and — outside RFC 9700 mode — `post_logout_redirect_uri` followed
wherever it pointed. rcbj's answers:

| Asked | Chosen |
|---|---|
| #115 (the hint, the confirmation) | Folded in; it closes with #124 |
| When the return is followed | #118's rule, in every mode: the client's registered list, exactly; development still follows one for a client that registered none |
| When the person is asked | In every mode, unless a verified hint names THIS session (its `sid`) and any `logout_hint` names them |

**`logoutEndpoint()` READS, `logoutRequest()` DECIDES, `logoutFinish()`
ENDS**, in that order, so nothing is ended by a request that is then refused:
a malformed request, a POST that is not a form (`STS-OAUTH-0604`) and a hint
that does not verify (`0602`) are 400 PAGES with the session untouched.

**THE HINT** is #118's `verifyIdTokenHint()`: this issuer, a signature this
realm made (an expired one is still a hint), and `aud` naming the client —
`client_id` where the request gives one (so a hint issued to another client is
refused, section 2's MUST), otherwise the hint's own `azp` or single audience,
read unverified only to choose what it is verified against.

**A REFUSED HINT DOES NOT NAME THE APPLICATION (#1330).** That unverified
read may select a key. It may not be the **Application (client_id)** row.
The row is the request's own `client_id`. When the request named none and
the signature did not verify, the value is a separate diagnostics row,
`errorPages.unverifiedHintClient`, and `hint.noSecret` does not call it an
application (`hint.noSecretUnverified`). A signature that did verify has
established the claims, so the refusal sentence may quote them and they
are not labelled unverified; the hint was still refused, so they are not
that row either. The page's language follows the request's `client_id`,
not a client named only by the refused hint. `alg` and `kid` stay in the
refusal sentence: they are why the hint was refused, and the alg-none plan
reads them there. `tests/rp_initiated_logout.js` c2d, c2e.

**THE RETURN** is `bcp.checkPostLogoutRedirectUri()`, rewritten and now in
every mode: the client's `post_logout_redirect_uris` exactly (`0123`); with
nothing registered, a private-use address never (`0290`), OAuth 2.1 mode never
(`0286`), product never (`0603`), development yes. `oauth2.redirectUris` — the
AUTHORIZATION list — is no longer read. A refused return is NOT a refusal of
the sign-out: the person is signed out and the page says where they were not
sent. **An address the client did not register (`0123`) is a WARNING BOX as
prominent as the green "signed out" one since #1302**, ABOVE it, in the
page's language (`oauthPages.signedOut.notRegistered`): that the request's
`post_logout_redirect_uri` is not one this client registered and so was not
followed, then the address asked for and section 3. ~~and the registered
ones (`checkPostLogoutRedirectUri()`'s `registered`)~~ — **never the
registered ones since #1331 (rcbj, 2026-11-05)**: naming them handed the
caller the exact value to aim at. `checkPostLogoutRedirectUri()` answers
`notRegistered: true` instead, and its description names only the address
sent; the registered set is logged at debug for the operator.

**ONE RULE FOR EVERY RETURN THAT IS NOT FOLLOWED (rcbj, 2026-11-05: "be
consistent in how we handle this").** Whatever the reason — no
`id_token_hint` and no `client_id` (`STS-OAUTH-0785`), not registered
(`0123`), a private-use address nobody vouches for (`0290`), a client that
registered nothing (`0286`, `0603`) — the request named a
`post_logout_redirect_uri` that will not be followed, and EVERY page this
sign-out draws leads with the same amber box (`id="logout-return-refused"`),
its reason's sentence `oauthPages.signedOut.{noClient, notRegistered,
privateUse, clientRegisteredNone, notFollowed}`: "This sign-out request is not
valid as sent: …", the address asked for, the section — in the present tense,
because the same words stand on the question (section 2's MUST ask, which
stays), on the page after it is declined, and on the signed-out page, which
is then "Sign-out request partly refused" with the shared footer. Where the
box is drawn the question's grey reason line is left out rather than repeat
it. Until then only the unregistered address had the box; the others were a
grey English sentence, and the question showed none of it — which is what
the OpenID Foundation's `oidcc-rp-initiated-logout-no-id-token-hint`
reviewer reads (*an error page saying the request is invalid as the
id_token_hint is missing*). `tests/rp_initiated_logout.js` b1c–b1d, d1b–d1d. The OpenID
Foundation's `oidcc-rp-initiated-logout-bad-post-logout-redirect-uri` and
`-query-added-to-post-logout-redirect-uri` ask their reviewer for a page
saying the request is invalid for exactly that, and a grey sentence under the
banner did not. **Since 2026-11-04 that page's heading and title are
`oauthPages.signedOut.partlyRefused`** ("Sign-out request partly refused")
rather than "Signed out": the reviewer reads the heading first, and a success
heading over the box still read as a success page. Every other refused return
keeps its grey English sentence and the "Signed out" heading.
`state` rides on every return (`withLogoutState()`), including the
front-channel page's refresh and link. When the registered return URI already
has a `state`, the request's value replaces it; duplicate query values can
make an RP read stale state.

**THE CONFIRMATION** is a form POSTing the request's own parameters back with
`confirm_for`, a digest of the session's CURRENT handle hash
(`logoutConfirmFor()`): only a page drawn for this session carries it, and a
re-authentication in between voids it. `SameSite=Lax` keeps the sign-on cookie
off a cross-site POST, so such a POST is ASKED rather than answered — answering
it would clear a cookie it never saw. No script: a button needs none.

**`ui_locales` is honoured on the sign-out pages since #539**: the
confirmation and signed-out pages are drawn in it (namespace `oauthPages`),
~~and a refusal stays English~~ — **and since #1326 a refusal too**:
`logoutRefusal()` draws `common/error_page.ts`'s page, its sentence chosen
by the id_token_hint verdict's `reason` (`oauthPages.logoutRefused.hint.*`),
the English `why` among the diagnostics. The sign-out whose return was
refused ends with the same page's footer.

**THE AUTHORIZATION ENDPOINT'S TWO PAGES ARE THE SAME PAGE (#1326)**: the
refusal page (a refusal that is never redirected — since #1326 every one, for
a browser, not only those about the redirect_uri) and RFC 9700 section
4.11.2's interstitial. `refusalMessage()` picks the sentence: a key the
refusal names (`pageText.key`, where one code covers two cases), else
`oauthPages.refusal.<the code marked on the response>`, else
`oauthPages.oauthError.<error>`, else a general one. The values a sentence
names are the request's own plus `pageText.params`. **No refusal names a
REGISTERED address, or how many there are (#1331)** — not the redirect URIs
(`0569`, `0122`), not the post-logout ones, not OAuth 2.1's unconfirmed ones
(`0272`), in the `error_description` or on the page: only the address the
request sent. `saml/return_address.ts` holds SAML and WS-Federation to the
same rule. The English `error_description` is in
the diagnostics, as the value an application receives. `tests/rp_initiated_logout.js` holds
it in a child process; `tests/protocol/sts_rp_initiated_logout.js` over HTTP.

## OPENID CONNECT REGISTRATION, AND THE `jwks_uri` (#120, 2026-09-22)

The review on #45 found registration accepted most OpenID Connect client
metadata and honoured little of it. rcbj's answers:

| Asked | Chosen |
|---|---|
| A `jwks_uri` | FETCHED, under the outbound policy — the eighth outbound fetch in the root index |
| `grant_types` / `response_types` | Enforced in every mode, for a registered client — and since #289 for every client that declares them |
| `initiate_login_uri` | Validated, written to `oauthInitiateLoginUri`, and launched through `/launch/{app}` (#426) |
| `logo_uri`, `policy_uri`, `tos_uri` | Validated (https), written to `oauthLogoUri`, `oauthPolicyUri`, `oauthTosUri`, and SHOWN on the sign-in and consent screens (#1300) |

**`applications.oidcRegistrationProblem()` is the grammar**, asked at RFC
7591 registration and RFC 7592 update beside the other metadata checks, in
every mode: `application_type` (`STS-REG-0181`) and its redirect-URI rules
(`0182`), `grant_types` against `response_types` (`0183` — a response
type carrying `token` needs the implicit grant; `code id_token` does not,
because RFC 9700 mode refuses that grant and FAPI 1.0 Advanced needs the
hybrid; `code` is the default response type only beside a redirecting
grant), redirect URIs
required for the redirect grants (`0184`), the two signing algorithms
(`0185`), `jwks` with `jwks_uri` or a non-https `jwks_uri` (`0186`),
`default_max_age` / `require_auth_time` / `default_acr_values` (`0187`) and
an https `initiate_login_uri` (`0188`). `withRegistrationDefaults()` applies
section 2's defaults, which are stored and returned (RFC 7591 section 3.2.1).

**WHAT THE SCREENS SHOW ABOUT A CLIENT (#1300, 2026-11-04).** Section 2's
`logo_uri` ("the server SHOULD display this image to the End-User during
approval"), `policy_uri` and `tos_uri` were stored only inside
`appRegistrationJson` and drawn nowhere, so the OpenID Foundation's
`oidcc-registration-logo-uri`, `-policy-uri` and `-tos-uri` photographed a
sign-in page with none of them. They are attributes now, written by
registration and REPLACED by an RFC 7592 update (`initiate_login_uri`'s
arrangement), editable in the console and `/admin-api`, and held at every
door to an absolute https URL with a host and no credentials (`0365` —
http would be mixed content on an https page, and a policy a network can
rewrite). `applications.clientDisplayOf()` reads them back for a client_id
and checks again; `Authn.clientDisplay()` puts the answer in the sign-in
screen's, the steps', the emailed factor's and the consent screen's views as
`clientDisplay`, and `authn/web_client_display.ts` draws it in the sign-in
surface's frame. A language-tagged member (`client_name#fr`,
`logo_uri#fr`, `policy_uri#fr`, `tos_uri#fr`, Registration section 2.1) is
stored as `oauthLocalizedClientMetadata` and drawn by the browser from the
view's `names`, `logos`, `policies` and `terms` lists (#1329). An RFC 7592
update replaces that set the way it replaces the three untagged URIs.
`client_uri` was already kept, as
`appHomePageUrl`, and is not drawn on these screens.

**THE BROWSER LOADS THE LOGO; THIS SERVICE NEVER DIALS IT**, so it is not a
row in the root's index of dialled URLs. What it costs is one CSP source:
each shell (`Authn.signInShell()`, `ConsentScreen.shell()`) is drawn per
request for one pending sign-in or consent, and so for one client, which is
what lets `ShellDocument`'s `images` name every https origin of the
untagged logo and of every language-tagged one in that page's `img-src`
beside `'self' data:` — the document is not reloaded when the language
changes, so every origin is named when the shell is drawn — through
`app.contentSecurityPolicy()`, so `frame-ancestors` and `base-uri` stay —
rather than `img-src https:` on every sign-in page. `images` drops anything
that is not an https origin, so the door cannot widen past what it is
given. The `<img>` carries `referrerpolicy="no-referrer"`, so the client's
image server is not told the pending sign-in's address. Tests:
`tests/oidc_registration.js` (1a, 1b-iii, 2f) and
`tests/authn_consent_api.js` (8).

**ENFORCEMENT READS THE DECLARED LISTS, `oauthGrantType` AND
`oauthResponseType`** (`declaredFlowsOf()`), for every client however they
were written — a registration, the console, `/admin-api` (#289, rcbj
2026-10-07). Until #289 it read `appRegistrationJson` only, because those two
attributes also recorded what a client was OBSERVED doing, so a client created
by hand was restricted by nothing it declared. The sightings moved to
`oauthGrantTypeObserved` and `oauthResponseTypeObserved`, as
`appRedirectUriObserved` sits beside `oauthRedirectUri`, and a registration or
RFC 7592 update REPLACES the two declared lists (a `multi` field otherwise
only adds), so an update that narrows `grant_types` narrows the client. **An
empty list restricts nothing** (rcbj's answer). A response type not declared
is a redirected `unauthorized_client` (`STS-OAUTH-0597`, in
`vetAuthorizationRequest()`, so PAR asks it too); a grant is 400
`unauthorized_client` (`0598`) above the grant switch, and the device
authorization endpoint asks the same of `device_code` (`0692`) — and a client
that declares grants without `refresh_token` is issued no refresh token
(`0600`, recorded in `issue()`, for #34's half-a-token-set reason).

**`default_acr_values` and `default_max_age`** are `step_up.ts`'s
`requirementOf(query, clientConfigOf(...))` — attributes since #290
(`oauthDefaultAcrValues`, `oauthDefaultMaxAge`) — each overridden by the
request's own — `acr_values` or an essential `acr` for the first, `max_age`
for the second
(OpenID Connect Registration section 2). `require_auth_time` needs
nothing new — `auth_time` is carried whenever a sign-in is behind the token.

**RFC 7592**: an update must name its own `client_id` and any
`client_secret` it was issued (`0595`); a registration access token for a
client that no longer exists is revoked and answered 401 `invalid_token`
(`0596` logs it, `0235` marks it); and the three operations exist under every
named authorization server (`/:as/oauth2/register/:client_id`).

**THE `jwks_uri` IS FETCHED WHERE A KEY IS NEEDED.** `client_jwks.js` holds
it: `federation_http.fetchPublished()` (https, no redirect, the cap, the kill
switch, a private address dialled and pinned in product when
`security.outboundAllowedHosts` admits it, a literal public IP or cloud
metadata address refused), a per-realm cache of 256 sets for
`oauth2.clientJwksCacheS`, and a
fetch again for a `kid` the set lacks at most every
`oauth2.clientJwksRefetchS`. **Both are each PROCESS's own**: the map is in
memory and in no store, so N workers may fetch one set N times, and a worker
with no copy sees a rotated key before one that has one (#3435). A failed fetch logs `STS-OAUTH-0599` and the
verification that needed it refuses with its own code. Two kinds of reader:

* **the verifiers are asynchronous and fetch for themselves** —
  `client_auth.js`'s client assertion, the RFC 7523 grant, a request object,
  a software statement's publisher — through
  `assertion_grant.ensurePartyKeys()`, then `keysForParty()` reads the cache;
* **`introspection_jwt.recipientKey()` is synchronous**, and every encrypted
  response (ID Token, UserInfo, RFC 9701, JARM, Logout Token) goes through
  it. So a middleware above the authorize, token, PAR, UserInfo and
  introspection routes calls `ensureFor()` for each client the request names
  (`presentedClientIdsOf()`, read unverified), which dials only for a client
  that registered an encrypted response and a `jwks_uri`; registration
  prefetches for its own key checks (`prefetchRegisteredKeys()`), and the
  back-channel delivery before it encrypts.

**THE SIGN-IN LINK** is OpenID Connect Core section 4, OpenID Connect's
identity-provider-initiated sign-in (#426): `/launch/{app}?protocol=oidc`
signs the person in here, records the launch on the session, and sends them
to the client's `initiate_login_uri` with `iss`, `login_hint`,
`target_link_uri` and #148's `tenant` and `domain_hint`
(`common/launch_links.ts`, `thirdPartyLoginUrl()`). The portal and the
console both draw that one link. **Since #426 the URI is the attribute
`oauthInitiateLoginUri`**, which registration writes and the console and the
management API edit; `applications.initiateLoginUriOf()` reads it and
re-checks https, because `ldapmodify` reaches it. **It is off by default**
(`oauthThirdPartyInitiatedLogin`, `oauth2.thirdPartyInitiatedLogin`), and a
client whose own start is off (`oauthSpInitiatedSso`) is answered at the
authorization endpoint only within `oauth2.launchWindowS` of a launch, and
refused `unauthorized_client` otherwise (STS-OAUTH-0959); the launch is
spent when the response goes out. `launch/CLAUDE.md` argues it. The
unsolicited ID Token some providers post straight to a `redirect_uri` is
not offered: no `state`, no `nonce`.

**DONE SINCE #1300**: `logo_uri`, `policy_uri` and `tos_uri` are drawn on
the sign-in and consent screens (*What the screens show about a client*,
above); a language-tagged one is drawn the same way, from those lists
(#1329). `tests/oidc_registration.js` holds the rest, and
`tests/localized_descriptions.js` with
`tests/protocol/sts_localized_metadata.js` the tagged members.

## DISCOVERY ON THE REALM MODEL, AND WEBFINGER (#119, 2026-09-22)

**An issuer here is `https://host[/realm/<id>][/<server>]`, and every
discovery path is read with that one grammar** (rcbj's decision: discovery
follows the realm model on the common listener). OIDC Discovery's APPENDED
form reaches the realm through `app.js`'s prefix and leaves only the server
segment; RFC 8414's INSERTED form arrives at the host root with the whole
issuer path after `.well-known/<document>`, so `issuerPathTarget()` parses
`[realm/<id>][/<server>]` and `discoveryForPath()` answers inside that realm
(`realms.run()`), where `baseUrlOf()` and `issuerOf()` give the realm's
issuer. **Until #119 the inserted form was answered from the DEFAULT realm**,
with an authorization server called `realm` created on the spot, so a realm's
RFC 8414 document named the wrong issuer and keys. Anything that does not
parse — an unknown realm, a second server segment, a `realm/` inside a realm —
goes to Express's 404 (`STS-OAUTH-0594`) and creates no server, which also
closed the multi-segment mismatch the review found (`/t1/x/...` advertised an
issuer tokens never carried).

**WEBFINGER** (`webfingerEndpoint()`) is at the host root, as RFC 7033 section
4 requires. An `acct:`, a bare e-mail address or a host resolves by the realm
whose DNS domain it is (`realms.domainOf()`; the default realm's is
`global.domain`) and **never looks the person up**, so it cannot enumerate
accounts (rcbj's decision); an `https` URL on this service resolves by its
`/realm/<id>` path. 400 without exactly one readable resource (`0592`), 404 for
a domain or path no realm has (`0593`), `rel` filtering, a JRD. **It sends
`Access-Control-Allow-Origin: *` itself**: RFC 7033 section 5 makes CORS a
MUST, the answer is a public URL, and so this is the one response
`common/cors.js`'s allowlist does not decide. `tests/protocol/sts_discovery_realms.js`
holds all of it.

## `signed_metadata` is signed once a minute, not once a request

`signedMetadata()` in `oauth2.ts` caches, and both discovery documents go
through it — the RFC 8414 one and the OpenID Provider Configuration. Discovery
is the most-fetched endpoint here (every client reads it first) and signing it
per request made it the slowest read-only endpoint in the service by a factor
of five; caching took it from 762 to 8,006 requests a second.

**It is the one artifact here where re-signing per request buys nothing.** RFC
8414 section 2.1 describes `signed_metadata` as something the issuer PUBLISHES:
no nonce, no `jti`, nothing bound to the caller, so two clients a second apart
are entitled to byte-identical documents. Everything that can vary — the base
URL the request arrived on, the authorization-server profile it selected, any
setting changed at runtime through `/admin/oauth2` — varies the METADATA, and
**the metadata is the cache key**, so runtime settability is untouched: a
document differing by one member is a different key and is signed afresh.

The entry is held for a minute against a token that lives an hour, and that gap
is the point — a caller must never be handed a signature about to expire. The
map is capped because the key includes a base URL that comes off the Host
header. **Both are settings since 2026-09-12** — `oauth2.signedMetadataCacheS`
(ceiling 1800, half the signature's hour, which is that rule written into the
row) and `oauth2.maxSignedMetadataEntries` — and so is the ALGORITHM,
`oauth2.signedMetadataAlgorithm`, which is part of the cache key: the same
claims signed RS256 and then ES256 are two artefacts. `signPublishedDocument()`
is the signer, and the OID4VCI issuer metadata's `signed_metadata` calls it
rather than keeping a copy.

## The three lifetimes and the skew are SETTINGS now, and one default changed

`ACCESS_TOKEN_TTL` (an hour), `REFRESH_TOKEN_TTL` (thirty days) and the ID
Token's reuse of the first were module-level `const`s in `oauth2.ts` until
2026-08-24. They are four `config.js` rows read through four one-line functions
— `accessTokenTtl()`, `idTokenTtl()`, `refreshTokenTtl()`, `tokenClockSkew()` —
and `/admin/token-lifetimes` is the console page over them. Five things about
that, and the first is the one to read before upgrading anything that points at
this service.

* **THE REFRESH DEFAULT IS TWENTY-FOUR HOURS AND WAS THIRTY DAYS.** A client
  holding a refresh token across a long test run now meets an ordinary
  `invalid_grant` where it did not, and `oauth2.refreshTokenTtlS: 2592000` is
  exactly the old behaviour. Every sentence in this repository that asserted
  "thirty days" about a refresh token was CHANGED rather than left to be
  discovered — `oauth2_bcp.js`'s requirement table and its section 2.2.2 header,
  `oauth2.ts`'s rotation comment, `config.js`'s `refreshIdleSeconds` row and
  README.md. A default that moves while five documents still name the old number
  is worse than either number.
* **THE ACCESS TOKEN AND THE ID TOKEN NO LONGER SHARE A NUMBER.** They shared a
  constant because an hour suited both, which is not the same as their being one
  setting: an ID Token is consumed once at sign-in by the client and an access
  token is presented to a resource server, and a client that treats the ID Token
  as a session is a defect this mock should be able to produce on demand. Give
  the two different lifetimes and watch which one the client notices.
* **A `const` WOULD HAVE BEEN THE BUG.** This is `common/CLAUDE.md`'s rule read
  literally — a runtime setting must be READ WHERE IT IS USED — and these are
  the settings where it bites hardest, because "make it a minute so I can watch
  my client refresh" is why somebody points a client at a mock at all. A value
  captured at require time is the one thing a runtime override cannot change, and
  it fails in the direction that looks like the console is broken.
* **THE GRANULARITY IS THIRTY SECONDS AND THE FLOOR IS ONE STEP**, declared as
  `min`/`max`/`step` on the row rather than checked at a call site — see
  `common/CLAUDE.md`, since the `int` type grew those for these four. It is a
  decision about what the settings are FOR: below half a minute a token expires
  between the response being written and the client reading it, and the client
  author debugs their own code for an hour. `max` is thirty days on all three
  because a ceiling that made the OLD default unreachable would be a setting
  that cannot be put back the way it was.
* **`oauth2_bcp.js`'s FAMILY WINDOW FOLLOWS THE SETTING.** `REFRESH_TTL_MS` was
  a fixed thirty days with a comment saying it matched `REFRESH_TOKEN_TTL`; it
  is `refreshFamilyWindowMs()` now, because a fixed number would have been a
  comment claiming a match nothing kept. It has a FLOOR OF ONE HOUR: the window
  is granted when a token is minted, so raising the lifetime afterwards could
  otherwise leave a family forgotten while its tokens are still presentable —
  a check silently not made rather than a false refusal, which is the safe
  direction and still not one to arrive at by accident.

## `oauth2.clockSkewS` is applied at EVERY read-back, and that is the whole point

The allowance passed to `jwt.verify()` as `clockTolerance` wherever this service
reads back a token it signed. **Six places take it and a seventh is not in this
directory**: `tokenFailure()`, the refresh grant, token exchange,
`/oauth2/introspect`, `/oauth2/revoke`, `dpop.ts`'s `presentedAccessToken()` —
the check the four protected endpoints share — and `common/admin_stats.js`'s
`tokenStateOf()`, which is what every console screen reports state from.

**A verify that did not take it would be a second, stricter opinion about what
"expired" means, reachable only through whichever endpoint forgot.** The symptom
is a token that introspects active and is refused at the refresh grant thirty
seconds before it should be, which reads as a client bug from every side. That
is also why the console reads the same setting: a page saying "valid" about a
token `/oauth2/introspect` calls inactive is worse than a page with no state
column, because it is believed.

**It is NOT `oauth2.clientAssertionSkewS` and must not be merged with it.** That
one is how far out a CLIENT'S assertion may be under RFC 7523 — somebody else's
clock, on a credential this service did not mint. This one is how far out THIS
service's clock may be when reading its own. They move for different reasons,
and a deployment wanting a strict assertion check and a forgiving expiry reading
has to be able to say so. Capped at 300, which is what `krb5.clockSkew` allows,
because a window wider than that has stopped being a tolerance.

**`dpop.ts` requires `config.js` for it and joins no cycle** — that module
requires only `config_file.js` and `error_codes.js`, so the no-cycle property
rule 3 asserts about `dpop.ts` is unchanged.

## THE USERINFO ENDPOINT HAS FOUR LAYERS AND A CLIENT CONTROLS ONE OF THEM

Since 2026-08-26. It was `sub` plus whatever section 5.4's scope asked for, and a
reader who still has that picture has the one this endpoint had before either of
the two things below existed.

**A CUSTOM CLAIM SET OF ITS OWN — `/admin/userinfo-claims`.** The fifth set in
`admin_stats.js`, configured exactly like the four beside it: typed claims,
ticked LDAP attribute types read off `ou=users`, and the groups claim. What
makes it worth having SEPARATELY from the ID Token's set rather than being one
list under two names is the one property no issued artefact has — **this
response is built on every call**, so a claim added there reaches a client that
signed in an hour ago and has done nothing since, where a claim added to the ID
Token set is invisible until the next sign-in. That is the difference the
console page is built around and the reason it is the one claims page with no
"nothing already issued changes" warning on it.

It carries `kind: 'userinfo'` rather than `kind: 'jwt'`, and `kind` answers
exactly one question — which page and which `/admin-api` resource carries the
set. `'jwt'` would have put it on `/admin/claims` automatically, which is the
accident `JWT_CLAIM_SET_IDS` being derived exists to prevent in the other
direction. **`SAML_CLAIM_SET_IDS` had to stop being `kind !== 'jwt'` in the same
change**: a list derived by exclusion is derived from what existed when it was
written, and that spelling would have swept the new set onto
`/admin/saml-attributes` with nothing failing anywhere.

**THE `claims` REQUEST PARAMETER — OpenID Connect Core section 5.5**, and
`claims_parameter_supported` says `true` where it said `false`. A client names
individual claims in the `userinfo` (or `id_token`) member; this server parses
it, **refuses a malformed one at the AUTHORIZATION endpoint** with
`invalid_request` — the last point at which the client is still being talked to,
the same reasoning that puts RFC 8707's `resource` refusal there — carries it on
the authorization code and **inside the access token** as the `claims` claim, and
answers it by resolving each name against the LDAP attribute catalogue.

Riding in the token is the same decision `authorization_details` records and for
the same reason: the UserInfo endpoint sees the token and nothing else — no
code, no session, no request record — so a side table keyed by `jti` would have
to be swept and would not survive a refresh. `claims` is on
`RESERVED_JWT_CLAIMS` so that no web form can decide what a request asked for,
and the refresh grant carries it forward so that a renewal cannot narrow the
grant any more than it can widen it.

**THE FOUR LAYERS, LATER WINNING**, written out at the merge in `oauth2.ts`
because that is where somebody debugging an unexpected member is looking:

1. the configured `userinfo` set — what everybody gets;
2. section 5.4's scope-driven claims (`profile`, `email`);
3. section 5.5's individually requested claims, read off `ou=users`;
4. `sub`, assigned last and unconditionally (5.3.2 — a client MUST check it
   against the ID Token's).

**Layer 3 beating layer 2 is the one choice here that is not obvious.** A scope
asks for a CATEGORY and a claims request names a CLAIM, so answering
`{"email":null}` with the invented persona value while the entry holds a real
`mail` would defeat the only reason the feature is worth having. Nothing in
layer 3 can reach a structural claim, and that is by construction rather than by
a guard: every name it resolves comes from the attribute catalogue or from
`PERSONA_CLAIMS`, and no member of either is `iss`, `sub`, `aud`, `exp` or
`nonce`.

**`essential`, `value` and `values` are CARRIED AND NOT ENFORCED**, which is the
honest reading of section 5.5.1 rather than a shortfall. That section says a
server MUST NOT return an error because a requested claim is unavailable, so an
essential claim this service cannot produce is absent and logged at warn level.
`value` and `values` could be satisfied by echoing the asked-for value back and
deliberately are not: everything this service says about a person comes from the
directory or from the invented persona, and a UserInfo response that agreed with
whatever a client asked it to assert would be the one surface here that cannot
be used to test anything. The mismatch is reported instead.

**`verified_claims` (#127) is not a claim name** and is not answered from the
catalogue: `parseClaimsRequest()` hands it to `common/identity_assurance.ts`
(section 6's refusals), and `requestedClaimsOf()` asks that library for the
answer beside the ordinary claims. Unlike them, its `value`/`values` on the
VERIFICATION are enforced — they choose the record, and an element nothing
satisfies is omitted. `common/CLAUDE.md` 3ay argues it.

**NON-SPEC: the endpoint also takes a claims request on the request itself.**
Section 5.3.1 defines no request parameters at all. `?claims={json}` and a
repeated `?claim=name` are accepted anyway, on GET and on a form-encoded POST,
because exercising section 5.5 through the specified route means running a whole
authorization flow per variation and a mock nobody can poke is a mock nobody
uses. It is a **union** with what the access token carries and can never take a
claim away from it — what the client was authorized for is what the token says —
and a malformed one is refused `invalid_request` rather than ignored, because
ignoring a debugging parameter that was typed wrong produces exactly the
response a parameter that was never sent produces.

**`claims_supported` was NOT extended to cover any of it, and the absence is the
answer.** That member lists what the protocol itself puts in an ID Token. It
cannot honestly list what `/admin/userinfo-claims` has been configured to add
nor the whole attribute catalogue section 5.5 can reach, because this document
is fetched and cached by clients and both of those change at runtime from a
console page — a list that tracked them would be stale in every cache the moment
somebody ticked a box. `GET /admin-api/userinfo-claims` is the live answer and
names every claim a request may ask for.

---

## `/oauth2/groups`, A CLIENT'S RESPONSE MODES, AND THE PKCE COMPARISON (#2247)

Three ASVS 5.0.0 Level 3 items, each small, each argued where it sits.

* **`/oauth2/groups` is the distributed source of a groups claim past
  `groups.claimMaxBytes` (4.2.5).** `common/CLAUDE.md` 3d-ii argues the cap
  and why the claim is referenced rather than cut. The endpoint
  (`groupsResponse()`) checks the access token through
  `dpop.presentedAccessToken()` as UserInfo does — signature, issuer, sender
  constraint, then `typ` and revocation (STS-OAUTH-1017, -1018) — with ONE
  difference: its `audience` option names every audience. The token whose
  claim pointed here is as often a resource server's as this service's.
  **That is safe only because the presented token must ITSELF carry the
  reference** — `_claim_names` mapping a claim to `sts-groups` whose
  `_claim_sources` endpoint is this realm's `/oauth2/groups` — or it is
  refused (STS-OAUTH-1021): a token for a client never given the claim (off
  for it, or released away) has no reference and learns nothing. **The
  answer is recomputed, not read off the directory**: `stats.jwtClaims(
  'access_token', …)` over the token's own client, audience and subject,
  with `groups_uncapped` (which only `overage()` reads) and the token's
  scope gate, so it is exactly what the token would have carried below the
  cap, now — a client filtered or turned off since gets what the filter
  gives. **No `groups_ref` or jti is bound into the reference**: it lives in
  the signed token presented, and another token for the same person redeems
  only with a reference of its own and only for what IT would have
  carried; an RP holding an over-cap ID Token presents its access token,
  whose view is never wider than its own. No `openid` scope is asked for the same
  reason. A token with no `username` (client_credentials) has no person and
  is refused (STS-OAUTH-1019). The answer is `application/jwt`, because
  Core section 5.6.2 says a distributed source MUST return a JWT: `iss`,
  `sub` (the client's, `subjectFor()`, as UserInfo's), `aud` (the token's
  client), `iat`, `exp` five minutes on, and the claim under the client's
  name and value form, signed with the client's ID Token algorithm or the
  realm's default (STS-OAUTH-1020 if that fails). The ID Token's Claims
  Provider references are MERGED with this one (`mergeClaimSources()`), not
  assigned over it. `customClaimContext()` carries `base_url`, which is where
  `group_claims.ts` points; a context without one is never capped.
* **`oauthResponseMode` holds a client to the response modes it needs
  (10.4.12).** RFC 7591 has no such member and the IANA client-metadata
  registry holds none (`response_modes_supported` is the server's), so it is
  this service's attribute — never read off a registration document — a
  closed set of every mode `response_modes_supported`
  advertises with JARM on (`applications.js`'s `FLOW_RESPONSE_MODES`, held to
  `jarm.MODES` by `tests/oauth2_response_modes.js`). Checked in
  `vetAuthorizationRequest()` LAST, below every other refusal there (it
  was just after the server-wide mode check until the 10.4.12 review moved
  it, so that a request an older check refuses — `0607`'s query for a
  token, `0597`'s undeclared response type, the FAPI and RFC 9700 checks —
  keeps exactly its old answer), in every mode: the mode judged is the one asked for or, with none, the response
  type's default (`query` for `code` and `none`, `fragment` otherwise), so a
  client listed for `form_post` cannot be answered in a query string by
  leaving the parameter out. Refused `unauthorized_client` at the redirect
  (STS-OAUTH-1016), the word the per-client `response_type` check uses.
  **An empty list is DERIVED AT REQUEST TIME IN PRODUCT (rcbj's decision on
  10.4.12, 2026-11-30, "Derive at request time")**: where
  `mode.derivesEmptyResponseModes()` says so — product, unless the realm's
  `oauth2.emptyResponseModesMeanAny` is on — the check reads
  `applications.derivedResponseModesOf()`, what `responseModesFor()` would
  have written from the declared response types. Nothing stored changes, so
  there is no migration. A client declaring NO response type is derived
  from RFC 7591's `code` ONLY (as registration defaults it), **even where
  #1479's 0597 check lets it ask for the implicit types** (the `implicit`
  grant declared, or `oauth2.allowUndeclaredGrants` on): rcbj on #2374,
  "properly restricted" — the restriction wins, so such a client asking for
  `id_token` is refused 1016 here, and `tests/asvs_product_limits.js` says
  so. Its operator declares the response types or a list, or turns on
  `oauth2.emptyResponseModesMeanAny`. **No client is an exception in the check (rcbj on #2374)**: the three
  static surfaces ask `fragment` with `code` (#1454), and an entry of theirs
  seeded before its list existed is given `STATIC_SURFACE_RESPONSE_MODES`
  at start by `applications.js`'s `fillStaticSurfaceResponseModes()` — only
  where the list is EMPTY, never over a list an administrator wrote. It runs
  in `seedInternalApplications()`, which `service_state.ts`'s
  `reseedAfterRestore()` calls in every realm once the store has restored
  the directory: a step of the start chain before any listener binds, in
  the front process and in each request worker, so no sign-in reaches this
  check before it. Conditional and the same value everywhere, so several
  nodes starting at once write the same list or nothing. Development and the
  setting keep "empty means any". Same place, same code; only the
  description says "derived from its response types". The REQUIREMENTS row
  is `derived-response-modes`.
* **And a new client's list is DERIVED from its response types (rcbj's
  decision on 10.4.12, 2026-11-30)** by `applications.js`'s
  `responseModesFor()`, the one function every door uses: the default mode
  of each declared type (`query` for `code`/`none`, `fragment` otherwise),
  plus `form_post` and the JARM twin of each with `jwt`, ALWAYS — no RFC
  7591 member could ask for them, the OpenID Foundation's form post plans
  register only response types and then ask for `form_post`, and FAPI 2.0
  Message Signing and FAPI 1.0 Advanced clients ask for `jwt` without
  registering `authorization_signed_response_alg` (JARM 2.2 defaults it to
  RS256), as `tests/protocol/sts_form_post.js`,
  `sts_fapi2_message_signing.js` and `sts_fapi_advanced.js` do. What a
  derived list refuses is the OTHER family. Written by
  `applyRegistrationFields()` when a registration or a seed CREATES the
  entry (or turns one only `seen()` made into a registered client — an
  OpenID Federation client's first request files it before its automatic
  registration), and by `createApplication()` when the create declares response
  types and names no list. **A derived list follows its response types**
  (`followDerivedResponseModes()`: an RFC 7592 update, an administrator's
  `oauthResponseType` edit) only where it still equals the old types'
  derivation; an edited list and an empty one are left alone, so no entry
  stored before is restricted and there is no migration. The seeded static
  surfaces are seeded with exactly what `web_spa_client.ts` asks for
  (`STATIC_SURFACE_RESPONSE_MODES`: `query`, `fragment`, `jwt`,
  `query.jwt` — `fragment` with `code`, #1454) and the debugger with
  `query` and `jwt`; an entry seeded before keeps its empty list. The
  console's OAuth block says what an empty list stands for
  (`unrestrictedResponseModesLine()`): "derived from the response types" with
  the modes, or "any" in development and under the setting — read off the
  application view's `observed.emptyResponseModes` (`{ derived, modes }`,
  null for a client with a list), which `/admin-api` answers too.
  `tests/derived_response_modes.js` (section F is the request-time rule).
* **The PKCE verifier is compared with `stsCrypto.constantTimeEquals()`
  (11.2.4).** The challenge is no secret once it has crossed the front
  channel, but the comparison is the one place a verifier is judged, and
  `crypto.js` is where every such comparison lives. `plain` is still refused
  wherever RFC 9700 mode is in force.

## `/oauth2/autopost.js` IS ONE OF THE SCRIPTED PAGES

`response_mode=form_post` is answered with a self-submitting form whose script
is `/oauth2/autopost.js` — one entry in the root `CLAUDE.md`'s inventory of
pages that relax `script-src`. The argument for it is made in `oauth2.ts`, above
`AUTOPOST_SCRIPT`, and is not repeated here.

---

## What this half deliberately does not do

* **It is permissive on purpose, and it can be told not to be.** Everything in this
  list is the default; `oauth2.rfc9700` turns the OAuth 2.0 / OIDC authorization
  flow into an RFC 9700-conforming one (see rule 3f and `oauth2_bcp.js`) and, with
  it, **turns the main port into an HTTPS listener** on the certificate LDAPS 636
  and the debugger's listener already share — so there is then no plain listener
  in this process and the truststore's first add has to be made with
  verification off. The flag is OFF by
  default, changes nothing until it is set, and is RESTART-ONLY because of that
  socket. What it does and does not enforce is published at `GET /oauth2/rfc9700`
  rather than left to be read out of the code. Nothing else here has such a mode.
* **It checks ONE credential, and only in RFC 9700 mode: a registered client's
  secret** — at the token endpoint. `/oauth2/introspect` is the other place a
  client authenticates, and it is not this mode's: an RFC 9701 JWT request
  authenticates in every mode and a JSON one in product mode (3ai). Section 2.5 conditions its requirement on a process for issuing
  credentials existing, and `POST /oauth2/register` is one — so a client that
  registered HERE as confidential must present the `client_secret` this service
  minted for it at the token endpoint. Nothing else changes: a `client_id` this
  service never registered has no credential on file and is untouched, a
  registered public client has nothing to authenticate with, and a client
  declaring a method with nothing on file to check it against is let through
  and logged (`credentialOnFile()`). Every one of the six methods is VERIFIED
  when there is something to verify against — `private_key_jwt` used to be
  accepted unverified (3i). **No end user's password is checked in that mode
  or any other IN DEVELOPMENT**, which is the next bullet and is not affected
  by this one. Product mode (`global.mode`) is a different axis from RFC 9700
  mode and does check it — at the sign-in screen and, since 2026-09-12, at the
  password grant; see the sweep section at the end of this file.
* **It verifies every token presented to it but one: a foreign access token
  at the three OpenID4VCI endpoints, in DEVELOPMENT mode** (this bullet read
  *except at UserInfo* until 2026-09-18, which undersold it — UserInfo,
  `/admin-api`, SCIM, Shared Signals, the step-up resource, introspection, token
  exchange and the RFC 7523 / 7522 doors all verify). OID4VCI lets the
  authorization server be somebody else, so in development a foreign token at
  those endpoints is accepted as-is; **product mode refuses it, and a revoked
  one** (`mode.acceptsUnverifiedIssuerTokens()`, `vc_issuer.ts`'s
  `presentedIssuerToken()`). The consequence for DPoP
  is stated in `presentedAccessToken()` (in `dpop.ts`, shared by all four
  protected endpoints): for such a token, `cnf.jkt` is a claim anyone could have
  written, and the binding is real only for tokens this service issued.
  `/oauth2/userinfo` is the exception and is meant to be — it answers "who did YOU
  authenticate", so it checks the signature, the `typ`, revocation and the
  `openid` scope, and refuses anything else rather than inventing a profile.
  **Every token it DID issue meets RFC 9068 section 4 at every one of the
  protected endpoints since 2026-09-13** — header `at+jwt`, an issuer this
  service publishes at the request's address, and this resource server in `aud`
  (3ah). A foreign token at the credential endpoints still does not, and cannot:
  its header, issuer and audience are strings this service has no configuration
  to judge.
* **Nonce mode is not a "DPoP required" mode, and since 2026-09-15 there are
  settings that are one.** This bullet read *there is no "DPoP required" mode*
  until #34. The first half stands: nonce mode makes proofs fresher, not
  mandatory; a request with no `DPoP` header is a Bearer request and is answered
  as one, so turning nonce mode on cannot break the Bearer clients this service
  also exists to exercise. **What is new is four settings that DO require a
  sender constraint** — `oauth2.accessTokenRequireDpop`,
  `oauth2.accessTokenRequireMtls`, `oauth2.refreshTokenRequireDpop` and
  `oauth2.refreshTokenRequireMtls` — and the reason the old sentence gave is the
  reason they are settings and not a mode: every one of them is OFF unless an
  operator sets it, no compliance mode implies one, and **neither OAuth 2.1
  section 4.3.1 nor RFC 9700 section 2.2.1 asks for any of them**. Rule 3ao and
  `sender_constraints.js` argue the five.

---

## A token of this realm is about its SUBJECT, not the name beside it

`username` in a token is what the person was called when it was issued. They
may have been renamed since, and somebody else created under that name, so
nothing is decided or issued on it: `calledNow()` reads the name off a
`urn:uuid:` subject for an exchange's subject_token and actor_token and for
introspection, as `refreshedPerson()` always did for a refresh. Nobody there
now is `invalid_grant` (`STS-OAUTH-1131`), and a directory that cannot be read
is a 503 (`STS-OAUTH-1130`), never the old name. A client's, an agent's or a
pairwise subject says nothing of a name, and the token's stands. GNAP keeps
the owner's subject on the grant for the same reason (`ownerStands()`, and
`ownerProblem()` in `gnap/gnap_revocation.ts`). `tests/renamed_person_tokens.js`.

**A grant made now and redeemed later is one too**: an authorization code, a
device code, a CIBA request (its push included) and a credential offer hold
their person's subject, and `grantedPerson()` is the one place each is redeemed
through. It confirms them at their home cell and reads what they are called
now. A new grant that waits for anything stores the `sub` and goes through it.
A CIBA request is answered by the person whose subject it holds, not by its
name. Consent is asked for by the name now, too. Introspection answers 503
where it cannot read whom a token is about. `tests/stored_grant_person.js`.
With no subject at all, an offer's name goes through `assertedHomeRefusal()`,
so somebody homed elsewhere is made no second entry.

**UserInfo and `/oauth2/groups` read the name through `namedForClaims()`**:
503 where it cannot be read, and in development, where a deleted person's
token is still answered, never with whoever has their name since. A token
about a deleted person introspects `active: false`.

## THE ERROR A REFUSED EXCHANGE ANSWERS (#3682, 2026-12-30)

**A refused `subject_token` or `actor_token` is `invalid_request`**, whatever
the reason (RFC 8693 section 2.2.2's MUST): not a token at all, about nobody,
from a home cell that refused it, a session that has ended, a refresh token
this server did not issue, an SVID that does not verify. The STS code says
which; the OAuth error is the same for all of them, and
`temporarily_unavailable` stays for a check that could not be READ, because
that is no refusal of the token. This covers the token-exchange branch of
`oauth2.ts`, `identity_assertion_issue.ts` (the refresh checks are the refresh
grant's, so their codes are shared and their spec strings say both) and
`identity_continuation.ts`. **Kept as they were, deliberately**: an ID Token
bound to another key (`invalid_dpop_proof`, RFC 9449), an approval that does
not match (it refuses the approval, not the token), and the workload grant's
other-client refusal (it is not an exchange).

The ID-JAG grant (`agent_platform_grant.ts`) follows draft -06: one audience,
no list, else `invalid_request` (4.3.3; the same value twice is two values);
a `resource` the assertion names that no application here maps, or that maps
to another, `invalid_grant` (4.4.1; `STS-AGENT-1053`, `-0905`); and a client
that did not authenticate `invalid_client` 401 (4.4; `STS-AGENT-0621`).

**Every token-endpoint answer carries `Pragma: no-cache`** (RFC 6749 5.1),
added in ONE place: `common/app.js`'s `writeHead` wrapper adds it to any
answer of a path ending `/oauth2/token` that set none, so a new grant or error
helper cannot forget it. It is not added to every `no-store` response: the
other families' wire snapshots (`tests/*_model_wire.js`) hold their headers,
and the MUST is the token response's. **A client's own `client_credentials` token is addressed to
`urn:sts:client:<client_id>`** where it asked for nothing and declares no
`oauthAudience` (RFC 9068 section 3: `aud` is a resource indicator, an
absolute URI; `OAuth2Server.clientUrn()`), a client id that is already a URI
kept as it is. Its readers all take both forms: `clientAudienceNames()` (an
actor_token addressed to its client) and `applications.audienceNamesEntry()`.

## RFC 8693 IS TWO MECHANISMS, AND THE TOKEN ENDPOINT RECORDS THEM AS TWO

Section 1.1 is explicit that impersonation and delegation are different things,
and `/admin/delegation` is where the difference is visible:

* **no `actor_token` — IMPERSONATION.** What comes back is a token for the
  subject with nothing on it about who exchanged it. The resource server cannot
  tell, and neither can anybody reading the token later, which makes that page
  the only place the fact will ever exist.
* **an `actor_token` — DELEGATION (§4.1).** What comes back carries `act` naming
  the actor, and `act` NESTS: a second hop appears underneath the first rather
  than replacing it.

The act is recorded through `../common/delegation.js` (rule 3l) AFTER `issue()`,
so the row can name the token that came out. Two details are worth keeping if it
is reworked. The `jti` is read back off the signed access token with
`jsonFromB64u()` — the same reader the `actor_token` is decoded with twelve lines
above — rather than by changing the return type of the one helper every grant
here mints through. And the INTERMEDIARY of the chain is deliberately both an
identity and an application: the client performing the exchange is the
application, always, and the actor named in the `actor_token` is the identity,
which only a delegation has. An impersonation therefore draws a chain whose
middle is an application and nobody, which is exactly what happened.

When `authzen.externalPdp` is on, the non-Kerberos branch asks the external
AuthZEN PDP after that local decision and the local scope narrowing, and
before `issue()` (`authzen/authzen_external_pdp.ts`, #1200). The PDP may
only narrow the scope and the access-token lifetime. A Kerberos
`requested_token_type` is outside the binding and is not sent.
`authzen/CLAUDE.md` argues it.

**THE TARGET IS RESOLVED THROUGH THE APPLICATIONS REGISTRY, and it is the one
place in this service that reads `oauthAudience`.** An `audience` names a
RESOURCE — `https://esb1.example.com` — and that registry is keyed by the
identifier an application PRESENTS, which for an OAuth client is its client_id.
Filing the act under the raw audience therefore draws a box on
`/admin/delegation/map` that nothing else in the picture mentions, and a
two-hop chain through a middle tier comes out as two unconnected halves: the URL
the first hop reached and the client_id the second hop exchanged AS are one
application under two names. So `applications.forAudience()` is asked first and
the application's own identifier is what the row carries, with the audience that
was actually requested kept in the sentence beside it — the raw string is a fact
about the request and must not be lost to a resolution. **Nothing is refused:**
an audience nobody has registered resolves to null and is recorded verbatim,
exactly as it was before this existed.

**WHO MAY ACT FOR WHOM, AND AS WHAT, IS THE ISSUANCE POLICY'S (#108; #186,
2026-10-03).** `../common/delegation_policy.ts` (rule 3az, `../common/CLAUDE.md`)
is asked after the actor is verified and the audiences are known, and before
`issue()`. The ACTOR is the `actor_token`'s subject, else the client; S is the
subject_token's `aud`, else its `client_id` / `azp`; R the one `audience` or
`resource`. The policy chooses the semantics — this service's extension
parameter **`exchange_semantics`** (`delegation` or `impersonation`, sent at
most once, else `invalid_request`, `STS-OAUTH-0795`, in every mode), else the
actor's default, the subject's, `delegation.defaultSemantics` — and the issued
token follows it: DELEGATION puts `act` naming the actor on it, IMPERSONATION
does not, a SELF exchange (the client is the subject, or is S keeping the
token for S) acts for nobody and, with no audience asked, is for the
subject_token's own audience. **Product refuses**, in RFC 8693 section
2.2.2's words — `invalid_target` for `target` (`STS-OAUTH-0619`), `targets`
(`0792`), `unregistered-target` (`0793`), `no-target` (`0794`);
`invalid_request` for `semantics` (`0790`), `authority` (`0791`), a realm
policy's `policy` (`0622`) and the rest (`0618`) — and the refusal is a
refused act; **development issues** and the act's `authorizedBy` says what
would have refused it. Two audiences are refused in development too, by RFC
9068 section 3's ambiguity rule rather than the policy.

**`may_act` IS READ IN EVERY MODE** (section 4.4), off a VERIFIED subject_token
only: when it names a party other than the actor — the `actor_token`'s `sub`
(and `iss` if the claim has one), or the client when there is no actor — the
policy's first rule refuses it, ENFORCED in every mode (`invalid_request`,
`STS-OAUTH-0620`), because the token itself says no. A match stands in for the
actor's subject groups, never for the relationship. **It is ISSUED by
`accessToken()`**, the one place an access token's claims are assembled, from
the person's own `stsMayAct` (`delegationPolicy.mayActClaimFor()`).

**`act` NESTS** (section 4.1): the subject_token's own `act` goes beneath the new
actor, and an impersonation of a token that already carried `act` keeps it —
dropping it would launder a delegated token into an ordinary one.

**AND THE CHAIN BEGINS WITH THE ORIGINAL CLIENT (#443, 2026-10-06).** The first
exchange of a token had no prior `act` to keep, so the client the person signed
in to was in no token of the chain: two hops read `{sub: esb1, act: {sub:
apigw1}}`, with webapp1 nowhere. The token-chaining profile #443 cites (MITRE PR
21-1421, *Token and Identity Chaining Between Protected Resources in a Single
ICAM Ecosystem Using OAuth Token Exchange*, the "ENA" profile) says what to put
there: where the subject_token carries no `act`, "add a nested act claim
containing a sub claim with the identity of the client that presented the access
token ... (found in the access token's client_id claim)". So a DELEGATION whose
subject_token has no `act` nests `{sub: <its client_id>}` (else `azp`) beneath
the new actor — `OAuth2Server.originalClientAct()` — and every later hop carries
it down by the rule above: `{sub: esb1, act: {sub: apigw1, act: {sub:
webapp1}}}`. Four limits, each argued there: only off a subject_token this realm
signed and verified (a foreign `client_id` names another server's client, an
assertion's is the exchanging client's); in the form a client's own subject
takes in the mode (`urn:sts:client:<id>` in RFC 9700 mode, so product — the
form the actors above it have when they act by client_credentials tokens);
nothing when the original client IS the actor; and **delegation only** — the
profile has no impersonation (its exchanging party is always named), and RFC
8693 section 1.1's impersonation names nobody, so it starts no chain. The
profile's `iss` in each entry came with #471, below. The entry is
informational, as every nested `act` is: `may_act`, the delegation policy and
the register read the current actor, which stays outermost.

**EVERY `act` ENTRY CARRIES `iss`, AND A CLIENT HAS ONE FORM AS AN ACTOR (#471,
2026-10-06).** The same profile has the AS put "a sub claim identifying PR1 and
an iss claim identifying the AS" in `act`, and the same pair in the nested
original client (PR 21-1421 section 2.4.1; PR 21-1422 section 3.1.1.1 says it
verbatim for the token exchange, and its section 3.3 examples carry `iss` at
every level). So every entry a delegated exchange WRITES — the current actor
and the original client — is `OAuth2Server.actChainEntry()`'s `{sub, iss}`,
`iss` this authorization server's issuer, the token's own. Entries COPIED from
the subject_token's `act` keep the `iss` they carry; one with none is given
this issuer only when this realm signed and verified the subject_token, the
one case in which this service vouches for it (`priorActChain()`); a chain off
an assertion or development's unverified token is copied as it came. An
impersonation's kept chain is filled by the same rule. An actor named by a
foreign assertion still gets this issuer, the profile having no other case:
the entry records who wrote it into this token. And **one subject form for a
client named as an actor** (`clientActorSubject()`): `urn:sts:client:<id>` in
RFC 9700 mode (product implies it), the bare client_id otherwise — the form a
client_credentials actor_token and the original client already had, and now
also the actor of a delegation the issuance policy chose WITHOUT an
actor_token, which had been the bare client_id in every mode, so a product
token could carry both spellings. The register's intermediary names that actor
the same way (`delegation.js` draws it as its application's box, #468); the
policy's actor FACT is the application's identifier in either mode
(`partyFacts()`, and `applicationFor()` now also resolves `urn:sts:client:<id>`);
and the `may_act` comparison accepts a client in both spellings, because the
claim this service writes names an application by its bare client_id (from a
DN). Introspection returns the chain as carried (#469). WS-Trust's own JWT
`act` (`wstrust.ts`) is not a token exchange and is unchanged.
`tests/token_exchange_product.js` 7a, 7b, 7n, 7n2 and 9.

**AND IT HOLDS WHEN AGENTS TAKE PART (rcbj, 2026-12-30): "a critical audit,
troubleshooting, and application runtime decision making concept that MUST be
preserved (applications, agents, a mix of the two)."** An agent's token is not
this exchange's chain carried down: `agent_act_chain.ts`'s `onRelationship()`
writes the chain of the delegation it was issued on, which has no place for a
client, so where Alice signed in to web application W and delegated to agent
A with a client of its own, W was in `client_id` and `sts_origin_clients` and
in no `act` of A's token or any token after it. The rule is now ONE function
pair in that module, asked by every agent path: `priorParties()` reads what the
subject token says came before its first agent — the client it was issued to
when it has no `act` (`signInClient()`, which `originalClientAct()` also asks
for its entry), what lies beneath its innermost agent when it has one, the
whole chain when it names no agent — off a token this realm signed and
verified only; `withPriorParties()` nests that beneath the agent chain, leaving
out its first party where that is the innermost actor or a client the agent
holds (one client), and keeping the chain as it was where it would pass
`DEPTH_MAX`. Asked in `tokenGrant()`'s agent branch on a delegation's chain
(the stand-in included) for a person's token (`forPerson()`), by WS-Trust's
JWT and SAML delegates off the verified token presented (`priorFrom`), and by
`identity_assertion_issue.ts` for an access token another client was issued,
with the actor profile on. GNAP's derivation already began its chain with the
original client (#526). The refresh grant carries the chain on
`agentBinding.act`. Not asked: an agent's own token (its `sub` is the agent),
an outside platform's assertion (another server's word, #443's first limit),
an ID-JAG redeemed elsewhere without the actor profile. It is informational
as every nested entry is: the projection is asked before it and reads the
exchange's own `act`, and `may_act`, the policy and the register read the
outermost actor. `tests/act_chain_mixed.js`.

**AND THE
SCOPE MAY NOT WIDEN**: `body.scope || subject.scope` was never compared with
what the subject granted, and #110's `scopeRefusal()` and `tokenSet()`'s
narrowing hold a scope to the CLIENT's declaration, not to the subject's grant.
In product a requested scope outside a verified subject_token's `scope` claim is
`invalid_scope` (`STS-OAUTH-0621`); a subject_token with no `scope` claim (an ID
Token, a WS-Trust JWT) has no grant to compare against.

**AN EXCHANGE THAT NAMES NO `scope` CARRIES THE SUBJECT'S FORWARD, AND THE
RESPONSE ACCOUNTS FOR WHAT SURVIVED (#156, 2026-10-05).** RFC 8693 section 2.1
leaves the new token's scope to policy, and this one is stated once, at the
`issue()` call: the `scope` asked for, else the subject_token's `scope` claim,
else none — then `tokenSet()`'s narrowing as for every grant (#110, #302, and
RFC 9068's plan, which takes `openid` and the other OpenID Connect scopes off a
token for another resource server). Until then an exchange of an `openid
profile` access token for `audience=https://api.example.org` answered
`"scope": ""` — not a value under RFC 6749 section 3.3 — and an `id_token`
beside an access token whose scope named no `openid`. **`tokenSet()` now
leaves `scope` out when the token carries none, for every grant** (and the
implicit and hybrid response does the same), and **an exchange gets an ID
Token only when the token it issued carries `openid`**
(`idTokenFollowsIssuedScope`). The other grants keep their ID Token when the
plan strips `openid` from the access token: they are OpenID Connect requests,
and the client asked who signed in. Native SSO is not affected — its ID Token
is the point of it. `tests/protocol/sts_token_exchange_response.js` holds it.

**IN PRODUCT MODE BOTH TOKENS MUST VERIFY (2026-09-21), AND UNTIL THEN NEITHER
HAD TO.** The branch tried `verifyJws()` on the `subject_token` and, on failure,
read its payload unverified and exchanged it — the development behaviour, with
no mode check on the path, so product did it too. The subject_token is the
whole of this grant: no browser, no password, no consent. So any client that
could authenticate could write `{"sub": <anybody>}` into a JWT signed with
nothing and get a token this realm signed for that person. The `actor_token`
was never verified in any mode, so `act` named whoever the caller wrote.
`mode.exchangesUnverifiedTokens()` is the switch: in product a subject_token or
actor_token that does not verify against this realm's key (which also holds
`exp` and `nbf`) is `invalid_request` — RFC 8693 section 2.2.2's code for an
invalid token — with `STS-OAUTH-0555` or `0556`; one this realm revoked is
`0557` in both modes. Development still exchanges a foreign token and says on
`/admin/users` that the subject was told about rather than authenticated.
**A foreign issuer is not supported in product at all** — accepting one would
need a declared-issuer register like RFC 7523's, and that is not built.
`tests/token_exchange_product.js` holds both modes.

**AN EXCHANGE MAY ASK FOR A REFRESH TOKEN SINCE 2026-09-01, AND THAT REVERSED A
SENTENCE THIS FILE AND README.md BOTH USED TO STATE FLATLY.** The old one was
that an exchanged token carries no refresh token because there is no end-user
session behind it to refresh against — which is true and is not the argument.
RFC 8693 section 2.2.1 makes `refresh_token` an OPTIONAL member and says when it
is worth issuing: "in cases where the client of the token exchange needs the
ability to access a resource even when the original credential is no longer
valid", the user-not-present case where there is no session BY DESIGN. So the
absence of a session was the reason to have one, read backwards.

Three things about how it is done are the parts worth keeping:

* **It is asked for, not assumed — and what the ask BUYS is configured.**
  `requested_token_type` is section 2.1's parameter for exactly this, and the
  branch reads it and nothing else about the request: the URN
  `urn:ietf:params:oauth:token-type:refresh_token` is the ask and every other
  value, including none, is not. What that ask then produces is
  `oauth2.tokenExchangeRefreshToken`, which is THREE WORDS AND NOT A FLAG:
  `never` refuses the ask (silently — an exchange that asked and did not get one
  is still well-formed, and the refusal is a log line naming the setting rather
  than an error), `when-requested` honours it and is the default, `always` hands
  one to an exchange that never mentioned the parameter. A bool could not have
  said this: `false` would have had to mean `never`, leaving `true` meaning
  either of the other two with no way to reach the third — and `always` is the
  side the interesting client bug is on, because a credential arrives that the
  client did not ask for and must not leak. The default keeps the change
  invisible to every existing caller, `tests/protocol/oauth2_sts_endpoints.js`
  among them.
* **It is read on the CLIENT PERFORMING THE EXCHANGE**, through
  `applications.settingFor()` — the same call every other per-client OAuth
  override goes through, so `oauthTokenExchangeRefreshToken` on that entry wins
  over the service-wide value. The client and not the audience, for two reasons
  that point the same way: the refresh token is HANDED to the client, so it is
  that party's credential to hold, revoke and redeem; and in the interesting
  case the subject the exchange is *about* has no entry in the registry at all,
  the whole point of an exchange being a subject_token from somewhere else.
  **That attribute is the first in this service's application schema that is
  scoped to a protocol family** — it applies to OAuth 2.0 and OpenID Connect and
  both write doors refuse it elsewhere; `common/CLAUDE.md`'s rule 3g argues the
  mechanism, and the reason it is worth refusing rather than leaving inert is
  that a value here is a policy about the TOKEN ENDPOINT, and an entry no token
  request can ever name would carry it looking as though it were in force.
* **An unrecognised value falls to `when-requested` and not to `always`.**
  `settingFor()` warns naming the entry and hands back the service-wide value,
  and the branch then compares that against the three words — so a fourth word
  behaves as the middle one. That is the safe end of the range to fall off: the
  client gets what it asked for and nothing it did not.
* **`withRefresh` and `resources` are the WHOLE of it.** The token is minted by
  `refreshToken()` through `tokenSet()`, the same path every other grant takes,
  so "an ordinary refresh token of this service" is true by construction rather
  than by six properties having been remembered separately — the `typ`, the jti
  in the one revocation set, `oauth2.refreshTokenTtlS`, the RFC 9700 family
  bookkeeping and rotation, and the DPoP and certificate confirmations. An
  exchange made with a proof by a client that did not authenticate mints a
  BOUND refresh token, and one by a client that did mints an unbound one,
  which is the whole of RFC 9449 section 5 on the long-lived half of a grant
  (3bg). `resources` is passed
  because it is what the refresh grant compares a renewal against: an exchange
  addressed to one audience must not be renewable into a token carrying this
  service's default, since a grant cannot widen itself by being renewed and an
  exchange is a grant like the rest.
* **`issued_token_type` still says `access_token`, and that is a decision.**
  Section 2.2.1 defines that member as describing the token in `access_token`,
  and an access token is what this response's `access_token` holds however the
  request was written. The other available reading — hand the client a refresh
  token IN `access_token` and name it there, which the section's "historical
  reasons" note permits — was refused: a client would then hold a `typ:
  'Refresh'` JWT under the name every other grant here uses for the credential
  a resource server is presented with, and this service's own protected
  endpoints would refuse it. Both halves of the grant come back where a client
  already knows to look for them.

The delegation act names the refresh token in `produced` beside the access token
and the ID token, for the id_token's reason and a stronger one: it is the half
that OUTLIVES the exchange, and an act that did not mention it would describe a
delegation as having produced a credential good for an hour when what it
produced is one good for a day and renewable.

---

3n. **`frontchannel_logout.ts` is a library (rule 3) and it exists because THREE
   sign-outs have to fan out identically.** It registers no route, so its place
   in the require order does not matter, and it requires `helpers.js`,
   `config.js`, `app.js`, `applications.js`, `validation.js` and
   `error_codes.js` (and `authn/authn.ts` lazily) — none of which requires it
   back.

   It holds four things: which clients a session signed into
   (`noteClient()`, written on the session at `issueAuthorizationResponse()`, the
   one point where both the client and the session are in scope), the
   notification URLs (`notificationsFor()`), the CSP the iframes need
   (`contentSecurityPolicyFor()`), and the block of HTML (`render()`).

   **It is a file of its own rather than code in `oauth2.ts` for one reason:**
   `/oauth2/logout`, the protocol-independent `/logout` and the console all have
   to render the SAME fan-out, and `logout/logout.ts` reaching into `oauth2.ts`
   for it would be a require this file makes unnecessary — `oauth2.ts` requires
   THIS, so the other direction would be a cycle.

   **`sid` REVERSED A DOCUMENTED DECISION AND THE REVERSAL IS THE INTERESTING
   PART.** `admin_stats.js` used to say, in as many words, that no token this
   service issues carries a session identifier and that inventing one to make a
   console page easier would change what every client receives. That was right,
   and the reasoning is kept: **a claim is added because a SPECIFICATION needs
   it, not because something here would find it convenient.** Front-Channel
   Logout section 3 is that specification — an RP holding two sessions in one
   browser cannot tell which ended without `sid`. So the ID Token carries it when
   it was issued ON a session, and `oauth2.frontchannelLogout` turns the claim,
   the two metadata members and the fan-out off together, in one place. Three
   switches would let somebody advertise a capability whose claim is off, which
   is a discovery document that lies. **Since 2026-09-17 Back-Channel Logout
   needs the same claim (3aq)**, so it is on while EITHER setting is, and only
   both off restore the tokens issued before either existed.

   **`noteClient()` records the issuer and the subject too (2026-09-17)**, as a
   third argument — `issueAuthorizationResponse()` is the only place that knows
   which named authorization server the client's ID Token is issued under, and
   a Logout Token must name that `iss`. **Since #122 (2026-09-22) the
   front-channel `iss` is that recorded one too.** It had been the issuer of
   the SIGN-OUT request, so a client of `/{id}/oauth2/…` or of another realm
   was sent an issuer it does not know when the person signed out anywhere
   else. The caller's issuer is now only the fallback for a row recorded
   before 2026-09-17.

   **Section 2's origin rule (#122):** a `frontchannel_logout_uri` must share
   its scheme, host and port with one of the client's redirect URIs.
   `applications.frontchannelOriginProblem()` is the one statement of it, and
   it is asked at three places, in every mode:
   * at RFC 7591 registration and update, through `registrationUriProblem()`
     (STS-REG-0170);
   * on a console or `/admin-api` write of `oauthFrontchannelLogoutUri`, against
     the entry's `oauthRedirectUri` (STS-REG-0171);
   * in `notificationsFor()` when a sign-out reads the stored value
     (STS-OAUTH-0572). A value that fails is skipped and its row says why,
     exactly as a stored `javascript:` is. This catches `ldapmodify`, and a
     redirect URI removed after the front-channel URI was written.

   Without the rule, a client could have a sign-out frame a page on a host
   that is not its own, in the person's browser, with the session's `sid` on
   it.

   **Discovery publishes `frontchannel_logout_session_supported`** (section
   3's provider member). Until #122 it published
   `frontchannel_logout_session_required`, the per-client REGISTRATION
   member. A conforming relying party does not look for that one here, so it
   concluded sessions were unsupported.

   **Section 4's return is a `<meta>` refresh** to the checked
   `post_logout_redirect_uri` after `oauth2.frontchannelLogoutWaitS` seconds
   (default 3; 0 keeps the link alone). A 302 would abandon the iframes, and
   the page runs no script, so nothing can observe them loading. The wait is
   the stand-in for that, and the link stays beside it.

   **THE IFRAMES ARE A CSP RELAXATION (THE SIXTH WHEN WRITTEN) AND THE
   NARROWEST.** `frame-src`
   falls back from `default-src 'none'`, so an iframe to another origin is
   blocked — correct everywhere else here. The sign-out page relaxes it to THE
   ORIGINS IT IS ACTUALLY LOADING, enumerated from the URIs, rather than to `*`.
   It goes through `app.contentSecurityPolicy()` like every other relaxation, so
   `frame-ancestors` and `base-uri` cannot be dropped by it. A URI this runtime
   cannot parse is left OUT of the policy rather than widening it: the iframe
   then does not load, which is the safe direction, and the row beside it still
   shows the URL.

   **EVERY URL IS PRINTED AS A LINK BESIDE ITS IFRAME**, because section 5 says
   the provider cannot know whether a notification succeeded. A dead relying
   party, a certificate the browser will not accept and a mistyped URI all look
   exactly like success; the link is the only thing that turns "nothing
   happened" into something a person can click. Same decision `wsfed.ts` made
   about its cleanup pings.

   **`/oauth2/logout` CAN NOW ANSWER WITH A PAGE INSTEAD OF A REDIRECT**, and
   only when there is a fan-out to perform: a 302 to `post_logout_redirect_uri`
   abandons the document before any iframe loads. **Where no client on the
   session registered a logout URI — every deployment that has not asked for
   this — the redirect happens exactly as it always did.** The behaviour of an
   existing caller must not turn on a feature it never opted into.

   **BACK-CHANNEL LOGOUT IS A DIFFERENT SPECIFICATION AND IS IMPLEMENTED BESIDE
   THIS ONE (2026-09-17, #36)** — it read "not implemented" here until then,
   with `backchannel_logout_supported: false`. See 3aq for why it is a second
   library and is triggered somewhere else entirely.

   `outstandingCodesFor()` / `dropCode()` are exported from `oauth2.ts` for the
   same feature and are FUNCTIONS rather than the `authzCodes` Map, for the
   reason `registeredClients` is no longer exported: a caller holding the Map
   would be a second place that decides what a code is, and would miss
   `redeemedCodes` beside it — so a signed-out code would still answer a REPEAT
   of the token request with the tokens it already got, and a sign-out that hands
   back a token set is not a sign-out.


---

3aq. **`backchannel_logout.ts` — OPENID CONNECT BACK-CHANNEL LOGOUT 1.0 (#36,
   2026-09-17; DURABLE AND COORDINATED the same day).** A library (rule 3): it
   registers no route and requires `common/` libraries,
   `federation/federation_http.ts`, `cluster/cluster_claims.js` and
   `id_token_encryption.ts`, none of which requires it back. `authn/authn.ts`
   requires it LAZILY, `oauth2.ts`, `logout/logout.ts` and
   `admin-core/admin_views.ts` plainly. It REVERSED a non-goal — the root index
   said "Perform back-channel logout" was not done. The file header argues
   seven things; the ones a maintainer changing anything must know:

   **IT IS TRIGGERED WHERE A SESSION ENDS, NOT AT THE SIGN-OUT DOORS.**
   Front-channel logout is triggered at the three doors that draw a page,
   because an iframe needs one. A Logout Token needs none, so it goes where the
   RFC 9700 refresh revocation and CAEP's `session-revoked` already go:
   `authn.dropSession()`, which every door reaches — `/oauth2/logout`,
   `wsignout1.0`, SAML Single Logout, `/logout`, `/admin/logout`,
   `/admin/sessions`, `/admin-api`, an account DISABLED
   (`common/account_state.ts`) — and `authn.expireSession()`, which every
   expiry reaches. The rows are PLANNED before the `authn.session-end` claim
   and SENT inside the report the claim lets out. **A GLOBAL LOGOUT NO LONGER
   SENDS FOR ITSELF**: `logout/logout.ts`'s `oidc-rp` row leaves a relying
   party on a session that is ending in the same act, so the session's end
   sends it under the claim — that row used to send from the request's
   process, outside it. A relying party FORGOTTEN on a session that STAYS is
   still sent for by the request, and the derived row id below makes that once
   as well.

   **AN EXPIRED SESSION SENDS TOO, AND IT IS A SETTING
   (`oauth2.backchannelLogoutOnExpiry`, ON).** It read "an expired session
   sends nothing — a decision, not an omission" until the follow-up, and the
   decision was reversed: section 2.1 lets the provider notify whenever ITS
   session ends, and a relying party never told of an expiry keeps a session
   this service no longer vouches for. Off for a deployment whose relying
   parties deliberately outlive the provider's idle timeout, or a test that
   wants an expiry silent. **Front-channel logout cannot follow an expiry** —
   it is an iframe and there is no browser on the sign-out page — and that
   asymmetry is the reason the two are triggered differently in the first
   place.

   **A DELIVERY IS A ROW OF A PERSISTED, REPLICATED STORE**
   (`oauth2.backchannelDeliveries`, per realm, `tombstone: true` and a
   `mergeRow`) — persisted and shared where this service persists what it
   mints, which is product mode on postgres, and this process's own map in
   development or on memory, where there is one process to be in. A stored row
   is sealed under the key-encryption key like every minted row, which is what
   lets it carry the signed token. The row IS the retry. Its state, attempts, next due time
   and the signed token are on it, so a process that dies loses nothing and a
   restart resumes. Every process sweeps (`oauth2.backchannelLogoutSweepS`,
   `oauth2.backchannelLogoutConcurrency` at once); the process that planned a
   delivery attempts it at once and schedules its own retries, so the sweep is
   the safety net rather than the delay. Retention
   (`oauth2.backchannelLogoutRetentionS`, `oauth2.backchannelLogoutMaxRows`)
   removes finished rows and DEAD-LETTERS a row still pending past the window
   (`STS-OAUTH-0548`), so nothing is pending for ever.

   **EXACTLY ONE PROCESS SENDS EACH ATTEMPT, AND THE CLAIM TIME IS THE FENCING
   TOKEN.** `cluster_claims.claim()` on (realm, delivery, generation, attempt)
   for `oauth2.backchannelLogoutLeaseMs` — never less than a request timeout
   and a second. The winner writes the row in flight (not due again until the
   lease lapses), sends, and writes the outcome; a process that dies leaves the
   claim to lapse and the next sweep ANYWHERE re-claims the SAME attempt
   number, because an expired claim is re-claimable. The claim's database time
   is the row's fence and `mergeRow` keeps the higher (generation, attempt,
   fence), so a process that stalled past its lease and wakes to record its
   outcome loses to the one that took over. What is NOT excluded is two POSTs —
   HTTP is at-least-once when a sender can die between the request and the
   record — and both carry the SAME token and `jti`, which section 2.6 tells
   the relying party to deduplicate on. **`cluster.withLease()` was not used**:
   it names a NODE-wide role with one row per name, and a lease per delivery
   would be a `sts_cluster_leases` row per delivery, never expired and never
   reused, where a claim row lapses and is swept.

   **THE ROW'S ID IS DERIVED** — a digest of the session, the client and when
   that client was first noted on the session — so two processes planning the
   same delivery write ONE row (the store is registered on `/admin/caches` as a
   REPLAY store for exactly that reason, rule 3ap) and the attempt claim does
   the rest. A client that signs in again after being forgotten is a new
   noting and a new row.

   **A FINAL FAILURE IS A DEAD LETTER.** 200 and 204 are success (section 2.8
   warns about the 204); 400 is final; a timeout, a connection failure, 5xx,
   408 and 429 are retried up to `oauth2.backchannelLogoutAttempts` with
   `oauth2.backchannelLogoutBackoffMs` doubling; a redirect and every
   outbound-policy refusal are final. A dead letter carries its code
   (`STS-OAUTH-0532..0548`), is listed on `/admin/logout` and `GET
   /admin-api/logout?deliveryState=dead` — filtered, searched and paged, from
   every node, because the store is shared — and is sent again only by
   `retry-backchannel` (the console button and `POST
   /admin-api/logout/retry-backchannel`), which is a NEW GENERATION: a new
   `jti`, a fresh attempt budget and the client's CURRENT address, because the
   commonest reason to retry is having corrected it.

   **LOGGING IS A SUMMARY.** One `logout.backchannel` audit row per delivery
   when it reaches `sent` or `dead`, carrying its code and marked `summarised`
   so `audit.js` writes no log line for it. A dead letter or a deferred
   delivery is one warning per realm per `oauth2.backchannelLogoutSummaryS`
   (`STS-OAUTH-0545`). A count with neither is debug while the sweep is a
   scheduler job. The `summarised` member on an audit row is new with it.

   **THE OUTBOUND POLICY IS `federation_http.ts`'s, THROUGH A FUNCTION OF ITS
   OWN.** `deliverForm()` reads the address off a record by an attribute name
   from its own `SENDABLE` list, keeps the kill switch, the https rule, no
   redirect and the cap, discards the body, and in product mode resolves once,
   dials a private address and pins the connection when
   `security.outboundAllowedHosts` admits it, and refuses a literal public IP
   and a cloud metadata address.

   **THE TOKEN.** `iss` is the issuer the client's ID Token was issued under,
   recorded per client on the session by `frontchannel.noteClient()` (a session
   older than that records none, and its deliveries are dead-lettered
   `STS-OAUTH-0542` rather than naming a guessed issuer); `aud`, `iat`, `exp`,
   `jti`, the one `events` member, `sub` AND `sid` always, and no `nonce`.
   `typ: logout+jwt`. Signed like the client's ID Token — its registered
   `id_token_signed_response_alg`, the whole table including the post-quantum
   and composite algorithms, never `none` — through `signJwtAsAsync()`, which
   records nothing in the token registry: a Logout Token is not a credential
   anybody holds. **AND ENCRYPTED LIKE IT** where the client registered
   `id_token_encrypted_response_alg` (3as) — signed then encrypted, `cty:
   "JWT"`, `typ: logout+jwt` on the outer header. Signed once per generation
   and resent unchanged; a token that would expire before a retry is signed
   again with the SAME `jti`, so the relying party's deduplication still holds.

   **#123 (2026-09-23) CLOSED THE REVIEW'S TWO GAPS.** Section 2.7: a refresh
   token issued on the ending session WITHOUT `offline_access` is revoked in
   EVERY mode — `bcp.revokeRefreshOnLogout()` answered false for everything
   while RFC 9700 mode was off, so a development install signed a person out
   and left their refresh token introspecting active. The `offline_access`
   distinction was #118's; `oauthRevokeRefreshOnLogout: FALSE` on an entry
   still reproduces the client that refreshes its way back. Section 2.2: an
   http `backchannel_logout_uri` is refused for a PUBLIC client
   (`STS-REG-0189`) and for anybody whose address the outbound policy would
   not dial (`STS-REG-0190` — `federation.outboundAllowHttp` off, or product
   mode), at registration, a create and an attribute write:
   `applications.backchannelSchemeProblem()`, which asks
   `federation_http.urlProblem()` so the refusal and the delivery are one
   decision. `backchannel_logout_session_required` is stored and always met,
   since every Logout Token carries `sid`. The sweep was already a scheduler
   job (#49 P5). `tests/backchannel_logout_gaps.js` holds both.

   **`oauth2.backchannelLogout`** (ON) turns the two discovery members, the
   fan-out and this feature's half of the `sid` claim off together — the same
   one-switch argument as `oauth2.frontchannelLogout`.

   **Tested by `tests/backchannel_logout.js`** (the protocol: the registration
   members, `plan()`, the claims, the product-mode refusal, and in a child
   process the discovery members, `sid`, a token verified against the JWKS,
   retry to success, 400 final, 5xx to exhaustion, one audit row each, the
   console's result, `wsignout1.0`, the selective row and the setting off) and
   **`tests/backchannel_durable.js`** (the follow-up: a timeout retried, a
   process that dies mid-delivery taken over once its lease lapses and fenced
   out when it wakes, the merge rule, two processes sending once, a global
   logout through the session-end claim — held by another node, and free —
   dead letters and the retry, a retry across a restart, retention, the
   summary, ES256 and ML-DSA-44 Logout Tokens verified, two encrypted ones
   decrypted, encrypted ID Tokens end to end, expiry, and the shared paged
   list). **Not tested:** two REAL nodes against one postgres (the claim store
   is faked to the shape postgres gives), and a delivery whose realm was
   removed under it.

---

3as. **`id_token_encryption.ts` — THE ENCRYPTED ID TOKEN, AND THE ENCRYPTED
   LOGOUT TOKEN (OIDC Core section 10.2, 2026-09-17).** A library (rule 3):
   `oauth2.ts`'s `idToken()` hands it the signed token, the registration
   endpoint asks it whether a client that registered
   `id_token_encrypted_response_alg` gave a key to encrypt to, and
   `backchannel_logout.ts` asks for the same protection on a Logout Token —
   section 2.4 of Back-Channel Logout says it is encrypted "the same way as ID
   Tokens", which is the whole reason this exists now.

   **NO ID TOKEN HERE WAS ENCRYPTED UNTIL THIS FILE**, and the discovery
   document said so by leaving the two members out — while a UserInfo response
   and an RFC 9701 introspection response had been encrypted to a client's own
   key for weeks. Four decisions, each the one those two already made:
   the ASYMMETRIC families only (`common/crypto.js`'s `JWE_ASYMMETRIC_ALGS`),
   the client's `jwks`, or since #120 its fetched `jwks_uri`, REFUSED rather than downgraded (at registration with
   `invalid_client_metadata`, `STS-REG-0164` for the grammar and `-0165` for a
   missing key; at issuance with `STS-OAUTH-0546`), and NO post-quantum key
   encapsulation — the signature inside may be ML-DSA or SLH-DSA, the JWE
   around it is what this service can encrypt with, and adding an ML-KEM family
   would be a change to every encrypted surface at once rather than to this
   one. `applications.js` owns the grammar (`idTokenEncryptionMetadataProblem()`;
   the members, and `id_token_signed_response_alg`, are attributes since
   #290 — common/CLAUDE.md); this file
   owns the key and the envelope, taking `recipientKey()` from
   `introspection_jwt.ts` so all three encrypted responses pick a key the same
   way.

## A scope may name a PERMISSION, not just an application, and the token says both halves

Added 2026-09-01. `audienceScopes()` already turned a scope value that is
another application's `client_id` into the access token's `aud` — the rule
`scope-named-audience` describes, one section up. This is that rule one step
more precise, and it is the OAuth half of the delegated-permission register in
`common/app_permissions.ts`.

A **resource** application exposes an API: a base URI
(`oauthPermissionBaseUri`) and a list of permission names (`oauthPermission`),
joined into an identifier — `https://example.com/` and `write` make
`https://example.com/write`. A client sends that whole string as an ordinary
scope, and:

```
scope=openid https://example.com/write https://example.com/read
   ->   "aud":   "https://example.com/"
        "scope": "openid read write"
```

**THE BASE URI IS THE AUDIENCE AND THE NAME IS THE SCOPE**, which is Microsoft
Entra ID's behaviour exactly and is what a resource server wants: check `aud`
once, then read bare permission names.

**IT IS THE ONE EXCEPTION TO "THE AUDIENCE IS THE SCOPE VALUE VERBATIM"**, and
that rule's own header is where the difference is argued. A permission is a
COMPOSITE identifier this service composed out of two facts on an entry, so
taking the whole string as the audience would address the token to a PERMISSION
rather than to the API — and nothing would ever be able to check that `aud`
against anything, because no application answers to `https://example.com/write`.

**THE PERMISSION LOOKUP IS TRIED BEFORE THE CLIENT_ID ONE**, because it is the
more specific of the two: a permission identifier is a whole URI with a name on
the end and a `client_id` is a bare word, so they cannot collide in practice —
and where a registration ever managed to make them collide, the permission is
what a client that wrote a URI meant.

**THE MATCH IS EXACT AGAINST THE COMPOSED IDENTIFIER, NEVER A PREFIX TEST ON
THE BASE.** A prefix test would match `https://example.com/anything` against a
registered base whether or not that permission was ever defined — which is
precisely the case this feature exists to distinguish, and it would let any
client address a token to anybody's API by inventing a word after their base
URI. A scope naming no defined permission is an ordinary scope and is granted as
everything else here is.

### `permissionRefusal()` — the one refusal, and where it is made

**IT IS NOT PART OF RFC 9700 MODE AND MUST NEVER BE FOLDED INTO IT.** Every
check in `oauth2_bcp.js` cites a section of a published Best Current Practice; a
delegated permission cites nothing, because no RFC says an authorization server
must have one. It is a product's design rather than a standard, and putting it
behind `oauth2.rfc9700` would make `GET /oauth2/rfc9700` advertise a requirement
no document contains. **Product mode always enforces it (#110, 2026-09-22,
`mode.honoursUngrantedPermissions()`)**; in development it has a setting of its
own — `oauth2.delegatedPermissionsEnforced`, off by default, runtime, and
settable on a realm — which now only turns enforcement ON there.

**IT IS SEPARATE FROM `audienceScopes()` FOR THE REASON THAT KEEPS `bcp.js` OUT
OF THE MINTING PATH.** That function TRANSLATES and is called from six grants; a
translation that also decided policy would make the decision six times, and one
of them would eventually get it wrong.

**IT IS CALLED IN THE TWO PLACES A CLIENT ASKS.** The AUTHORIZATION endpoint,
beside the `resource` and `claims` refusals and for their stated reason — it is
the last point at which the client is still being talked to — answering
`invalid_scope`, which is RFC 6749 section 4.1.2.1's own code for a scope that
exceeds what this client may have, so no code had to be invented. And the TOKEN
endpoint, once above the grant switch beside `parseResourceIndicators()`, for
the grants that never pass through the authorization endpoint: client
credentials, the password grant, the token exchange, and a refresh naming a
scope explicitly.

**A GRANT ALREADY ISSUED IS NEVER RE-JUDGED**, which is why the token endpoint
reads `body.scope` and nothing else. An authorization code carries what was
authorized and was judged at the authorization endpoint; a refresh with no
`scope` carries its grant's. That is the same rule federation follows about not
re-checking a person after the session exists, and it is what makes the setting
safe to turn on while something is running. **3au below does the opposite, on
purpose**: a permission is a relationship the client was granted, a protected
scope is a key to this service's own API.

### 3au. `scopeRefusal()` — the scopes a client may be issued (#110, 2026-09-22) — and rule 3bt

**Since #305 the decisions below are rules of the issuance policy**, and the
functions here gather facts: `scopeRefusal()` through `scope_policy.judge()`,
`permissionRefusal()` (a delegated permission not granted —
`permission-not-granted`, product always, development with
`oauth2.delegatedPermissionsEnforced`, both as request attributes; NOT for an
RFC 8693 exchange since #549, whose delegated permissions the exchange stage
keeps when the caller holds them and drops when it does not, in every mode —
`xacml/CLAUDE.md`), and the two
RFC 9396 type questions in `authorization_details.ts` (`STS-OAUTH-0454` the
client's registered types, `0455` the server's published ones). RFC 9396
well-formedness stays in `parse()`. `xacml/CLAUDE.md` has the per-scope
question.

The policy is `common/scope_policy.ts`'s and `common/CLAUDE.md` argues it (three
kinds of scope; `oauthAllowedScope` as the declared twin of the sighted
`oauthScope`). What belongs here is where this server asks it.

**REFUSED WHERE `permissionRefusal()` REFUSES, AND IN THE SAME SHAPE.** The
authorization endpoint (redirected `invalid_scope`), the pushed authorization
request endpoint and the token endpoint (reading `body.scope`), each straight
after the permission check: `STS-OAUTH-0577` for one of this service's protected
scopes, in every mode, and `STS-OAUTH-0578` for any other undeclared scope, in
product. Refusing rather than silently dropping is the decision: RFC 6749
section 3.3 allows either, and a misconfigured client fails loudly at the
request that was wrong rather than at a resource server three calls later.
`scopeRefusal()` is a function of its own beside `permissionRefusal()` for that
one's reason — a translation (`audienceScopes()`) must not also be a policy — and
it adds only this server's DEFAULT SET to the library's: `credentialScopes()`,
this realm's OpenID4VCI configuration scopes, which the library counts only
while `oauth2.undeclaredClientScopes` is `legacy` (#1589; `openid` alone is
the default since 1.2.0 — `common/CLAUDE.md`, 3au).

**`tokenSet()` NARROWS, AS THE BACKSTOP, AND THAT IS WHERE THE TWO POLICIES
PART.** A grant carrying its scope from earlier — a refresh, an exchange's `body.scope ||
subject.scope`, an assertion grant — is re-judged here, and a value the client
may no longer have is taken off with an audit row (`STS-OAUTH-0579`), the
`scope` member reporting what was issued (section 5.1). Unlike a delegated
permission, removing a protected scope from a client must stop the next refresh
minting it again; the resource servers' own `declares()` check stops the tokens
already out. It runs before the debugger narrowing, which keeps its role rule.
**Its one allowance (#2169, rcbj: "Obey the spec. Allowances must be made to
achieve that."):** a pre-authorized code redeemed by a wallet that names NO
client (OpenID4VCI 1.0 section 6.1) keeps `offer_scopes`, the scopes of the
offer's configurations read off the code's record (`offerScopesOf()`), which
is also the scope the grant mints. There is no client to have declared
anything, the offer is the authorization, and without a credential scope
`vc_issued.ts` files the credential under nobody. Anything else on that
token is narrowed as before; a wallet that names a client is that client.

**RFC 7591'S `scope` IS THE DECLARATION** (`applyRegistrationFields()` writes it
to `oauthAllowedScope`; `registrationOf()` returns it), so a registration naming
a protected scope would be a client granting itself Admin Write:
`registeredScopeProblem()` refuses it `invalid_client_metadata`
(`STS-REG-0173`), in both modes and whatever the software statement says. An
RFC 7592 update may KEEP one an administrator already declared on the entry and
may not add one. The seeded rows are this service's own and declare theirs
through the same registration document: `sts-api-client` and
`sts-admin-console` `admin:read admin:write` (the explorer mints its token as
the console; `sts-api-client` declares `report:use` too), `sts-debugger-ui`
the debugger permission. The four API resource objects (#1139) declare
nothing, and `oauth2.ts` refuses their client_id wherever a client presents
itself (`STS-OAUTH-0985`) — `common/CLAUDE.md`, the internal applications.

### The token endpoint now records `oauthScope`, and that is not cosmetic

`seen()` at the token endpoint writes the scope the request carried, where it
carries one. Until 2026-09-01 only the authorization endpoint did — so for the
three grants that never go near it (client credentials, the password grant, the
pre-authorized code grant) `oauthScope` on the client's entry stayed empty
however often it asked. The visible symptom was on `/admin/delegation`, whose
`asked for` column reads that attribute: a client spending a permission every
minute was reported as never having asked for it. It is CONDITIONAL on the body
carrying a scope, because an `authorization_code` redemption does not (the grant
does) and writing an empty value would record that the client asked for nothing.

## `consent_screen.ts`: the screen, and why it is not in `oauth2.ts`

Rule 4c. `/oauth2/consent` is the one thing between a signed-in person and an
issued credential since 2026-09-01, and it is a module of its own for the reason
`authn/authn.ts` is: **the authorization endpoint hands a browser to a screen
somebody else owns and takes it back afterwards**, and the thing that owns the
screen must not have to know what OAuth is.

**IT IS REQUIRED AFTER `authn.js` AND BEFORE `oauth2.ts`, and both halves are
dependencies.** AFTER, because it reads that module's session — to check that
the person answering is the person the question was asked of — and draws with
its stylesheet, so that two screens a person meets seconds apart in one flow
look like one service. BEFORE, because the authorization endpoint calls
`beginConsent()`. The dependency is one-way in exactly the way
`beginAuthentication()`'s is: this module knows nothing about OAuth beyond a
`returnTo` it is handed and a `consent_error` it hands back.

**THE SCREEN HOLDS THE PENDING RECORDS AND THE REGISTER HOLDS NONE.**
`common/consent.ts` is the model — the value's grammar, what "outstanding"
means, the global override, the register both console halves are read from — and
it holds no store at all, because both halves of what it knows are attributes in
the directory. This file holds the one thing that IS state: a `realms.map()` of
consents in flight. That split is `app_permissions.js` / `admin-ui/admin.ts`'s
and `delegation.js` / `delegation_map.js`'s, made a third time.

### Where the check sits in `authorizeEndpoint()`, and why

**Inside the branch that has a session, above `issueAuthorizationResponse()`.**
Everything above that line is about the REQUEST; this is the only check in that
endpoint that is about who is answering it, and there is no person until there
is a session.

**`consent_error` is read beside `authn_error`, one line below it, and the
reason it must be THERE rather than lower is the opposite of the sign-in
screen's.** A refused sign-in leaves no session, so the session branch would
draw the login screen again — a loop with a form in it. A refused CONSENT leaves
the session STANDING, so the session branch would find it, ask
`consent.outstanding()` again and send the person straight back to the screen
they just said no on. Same loop, one door along, and the only way out would be
closing the tab.

**The `returnTo` is built exactly as the sign-in hop's is, with `prompt`
dropped** — it has been honoured by the time they come back, and leaving
`prompt=consent` on would ask again for ever. Everything else goes back
untouched, because the second pass has to be the request the client actually
made: PKCE, the nonce, `claims` and `authorization_details` are all read on it.

**THE APPLICATION IS RECORDED ON THIS PATH TOO, with `counts: false`.**
`issueAuthorizationResponse()` is where a client_id is normally written into
`ou=applications` and it is not reached here, so without it an application whose
very first request meets the screen has no entry — the screen shows a bare
client_id where a name belongs, and `/admin/consent` cannot offer it in the list
of applications a scope can be consented for. An operator wanting to pre-consent
a new client would have had to sign in to it first and agree to everything by
hand. `counts: false` is what keeps it honest: being ASKED is not an
authentication, and the call in `issueAuthorizationResponse()` still counts
once.

### What the screen refuses, and the one that matters

Three checks, and only one of them is obvious. The record must EXIST and not
have expired (ten minutes, `authn.js`'s window, because they are two halves of
one interrupted request). The answer must be a POST — a GET that recorded
consent would be consent that anything prefetching a link could give. And **the
session presenting the answer must belong to the person the question was asked
of**: that is the one failure at this door that would write something UNTRUE
into the directory rather than merely letting something through, because the
answer would be filed against whoever happened to be signed in.

Every one of those refusals leaves the pending record ALONE. A screen that spent
itself on a refusal would turn each of them into a denial of service against the
person it was asked of. The three are `askedOf()`, asked by the shell, the view
and the answer alike, with the codes the form's refusals were recorded under
(`STS-OAUTH-0149`, `0150`, `0151`; a malformed id or body `0148`). **Each
sentence is a `refusals.consent.*` catalog message since #2006**: the view's
and the act's answers carry `messages` beside `errors` and the page draws them
in its language; the shell's `invalid_request` and the act's
`error_description` stay the English.

### A page of the sign-in surface since #576 (2026-10-12)

**What changed is the page and the door; nothing the screen decides.** #569
converts every human-facing page to a static application, and the consent
screen is a page of the SIGN-IN SURFACE (`authn/CLAUDE.md`, *The consent
screen*), on #571's pattern:

* **`GET /oauth2/consent?consent=<id>` answers the SHELL** (`shell()`,
  `ShellDocument`) once the three checks pass, and refuses as it always did
  (400, `invalid_request`) when they do not — so a stale or borrowed link
  says why without a script. **Script is required** (rcbj on #569): the
  `<noscript>` says so and no form is drawn.
* **The page is drawn in the browser** by the sign-in surface's bundle,
  served here as `/oauth2/consent.js` (the same file as `/authn/signin.js`),
  from `GET /authn-api/consent/{id}` — `consentView()`, everything
  `consentPage()` drew as facts and no words, the limits with
  `AccessLimits.rows()` of them — by `web_consent_screen.ts`, in the
  `consent` catalogs' words, with the ids the page always had
  (`consent-allow`, `consent-deny`, which the conformance suite's person and
  `tests/protocol/consent_screen.js`'s browser surface press).
* **`POST /oauth2/consent` IS DELETED.** Its body is `consentAct()`, moved
  whole: the limits read back (`loweredDetails()`), the record spent either
  way, the audit rows, `consent.record()` and the RFC 9396 Allow. It is
  `POST /authn-api/consent/{id}` (rcbj's decision on #576: under
  `/authn-api`, which owns the session), bound by `authn/authn_api.ts` as
  every act there — JSON, an `Origin` of this service, and the
  `X-CSRF-Token` of the browser's `sts_session` cookie — with `action` and
  the limit controls by the names the page draws (`lim_t0r<n>_<member>`).
* **THE ANSWER NAMES THE ADDRESS** the 303 sent a browser to
  (`next: redirect`, `location`, made by `authn.locationOf()` so the realm's
  prefix and the listener are a redirect's), with `consent_error` on it for
  a Deny. The authorization endpoint's second pass is exactly what it was:
  its redirects, `form_post`, JARM, PAR and the code issued are untouched.
* **WHERE IT IS ANSWERED (#472)**: `/authn-api/consent` belongs to the OAuth
  2.0 / OpenID Connect application in `common/hosted_applications.js`, not
  to the sign-in service's, and the script is served at this page's own
  address: the page, its script and its API are answered on one listener
  whichever listener `/authn` is mapped to — no answer here is credentialed
  to another origin (`common/cors.js`). In a service deployed as cells
  `/authn-api/consent` is placed by affinity, as `/oauth2` is.

**Tests**: `tests/authn_consent_api.js` (the shell and its three checks, the
script, the index and the OpenAPI document, the view, every binding refusal,
a raised and a lowered limit, Allow, a replay, Deny, the id never in an audit
row, the form POST gone); `tests/web_surfaces.js`'s round trip over four
consent cases; in process `tests/tools/authn_screen.js`'s `openConsent()` and
`answerConsent()`, over HTTP `tests/protocol/authn_signin.js`'s
`consentPage()`, `answerConsent()`, `consentFor()` and `consentWithJar()`,
and `tests/protocol/consent_screen.js` (localised by #576).

### What it deliberately is not

**IT IS NOT A REFUSAL, WHICH IS WHY THE SETTING IS ON BY DEFAULT.** Every other
policy here is off because a refusal that cannot be turned off removes a test
case; consent adds one. `oauth2.consentRequired` off means exactly what this
service did before the screen existed — nothing asked and nothing recorded — and
it is NOT "everybody consented", because no agreement is written down and
turning it back on asks again.

It is not a refusal and that is why: it is the screen every real authorization
server draws on a first sign-in, and a client that has never met one has never
run the code that survives it. It still checks nothing — the person has already
been let in under any name they typed.

**It was not a scripted page until #576**, and argued so here: two buttons
in a form, no `contentSecurityPolicy()` override. #569's decision made every
human-facing page a static surface, and the argument a static surface needs
is the root `CLAUDE.md`'s rule rather than one of its own.

**THE REFRESH GRANT RE-CHECKS CONSENT SINCE #172 (2026-09-23)**, and it said
the opposite until then: *the token endpoint asks nobody anything, a grant
already issued is never re-judged.* That left a withdrawn `offline_access`
refreshing for the token's whole life. Now `consent.refreshRefusal()` is asked
right after the revocation check, in every mode, from the refresh token's own
`grant_at` and `grant_type` (inside the JWE, carried unchanged through every
refresh, the code's minting instant for an authorization code): a consent
withdrawn at or after the grant refuses it (`STS-OAUTH-0615`), and a grant from
the authorization endpoint that no recorded consent covered refuses it while
consent is required and `oauth2.refreshRequiresConsent` is on
(`STS-OAUTH-0616`). A refusal takes the grant with it — `grantMembersOf()` and
`revokeFamily()`, #102's way. Withdrawing also REVOKES what was issued under the
consent at once; `common/CLAUDE.md` (3t, *Withdrawn means withdrawn*) argues
the three parts. Delegated permissions and federation still do not re-judge an
issued grant.

## The UserInfo endpoint's two halves have no test in either repository

**By the root `CLAUDE.md`'s rule they belong in the PARENT suite** — every one of the
assertions below can be made by driving the running service over HTTP, so
nothing about them justifies a directory here. What a test would have to cover
is almost entirely the CLAIMS REQUEST, because the configured `userinfo` set is
the four claim sets' behaviour on a fifth set and the one thing about it that is
its own is worth one assertion: a claim added to it reaches a client that
already holds its token, with no new sign-in. The rest is OIDC Core section 5.5,
and it is mostly negatives: a `claims` parameter that is not JSON, is not an
object, whose `userinfo` member is a string or a number, whose individual claim
request is a number, whose `essential` is not a boolean, whose `values` is not a
non-empty array, or that names more claims than the cap — each refused at the
AUTHORIZATION endpoint with `invalid_request` and the reason, which is where the
client can still be told; an unknown TOP-LEVEL member ignored rather than
refused, and named in the reply; a name nothing can resolve simply absent and
never an error; an `essential` one absent too; a `value` that does not match
answered with the value HELD. Beside those, the properties that only a test can
pin down: that the parsed request rides in the access token and survives a
REFRESH, that the ID Token honours the `id_token` member and the UserInfo
response the `userinfo` one, that `address` returns the whole Address Claim
where `address.locality` returns one member, that `family_name#ja-Kana-JP`
comes back under exactly that name when a value is stored for that tag, and
is omitted when none is (#1328), that a requested claim beats the
scope-driven one
and `sub` beats everything, that the federation release policy filters a
requested claim exactly as it filters a configured one, and that the non-spec
request-level parameter is a UNION with the token's own request and can never
take a claim away from it.


## `observeClientAuthentication()` — A FACT, WHERE `checkClientAuthentication()` IS A POLICY (2026-09-05)

`oauth2_bcp.js` has two functions about client authentication now and they
answer different questions:

| | Question | Refuses? | Mode-gated? |
|---|---|---|---|
| `checkClientAuthentication()` | was this client REQUIRED to authenticate, and did it | yes, `invalid_client` | yes — a no-op while `oauth2.rfc9700` is off |
| `observeClientAuthentication()` | did this client, on this request, present a credential that VERIFIED | **never** | **no** |

**The second exists because the role gate asks a question RFC 9700 mode does
not.** `ALL_AUTHENTICATED_APPLICATIONS` and
`ALL_UNAUTHENTICATED_APPLICATIONS` are about what the client IS, and that is
true whether or not this service has been asked to enforce the BCP. A mock with
`oauth2.rfc9700` off still knows perfectly well that a client sent a matching
secret; refusing to notice would make both roles unusable in the default
configuration — which is the configuration almost everything here runs in.
`tests/protocol/sts_roles_builtin.js` asserts the mode is OFF before it asserts
anything else in that section, so the claim is about observation and not about
enforcement.

**It keeps four "no" answers apart** — no entry here, a PUBLIC client, a
confidential client with nothing on file to check against, and a credential
that did not verify. Only the last is a failure; the second is what
`ALL_UNAUTHENTICATED_APPLICATIONS` is actually about. That is why the function
has no `ok` field at all: an `ok` would invite a caller to treat a public client
as a problem.

**It is not free.** For a confidential client it performs the same verification
the policy function performs, so a token request from one now does that work
whether or not the mode is on. That is affordable — one signature check on a
request about to mint several — and the alternative was a third state, "we did
not look", that every caller would have had to decide what to do about.

## PUBLIC CLIENTS IN PRODUCT MODE, AND WHAT THEY ARE HELD TO INSTEAD OF A SECRET (2026-09-17)

**Product mode refused every client that did not authenticate until
2026-09-17**, at the token endpoint and at PAR, including one registered
`token_endpoint_auth_method=none`. So it could not exercise the commonest kind
of OAuth client there is — a browser or native application that cannot keep a
secret. It allows one now, and **what makes that compliant rather than merely
permissive is the other half, decided with it: PRODUCT MODE IMPLIES RFC 9700
MODE.** rcbj's three answers:

1. **Product mode implies the whole BCP, for every client** — not a
   public-client subset. `common/mode.js`'s `enforcesOauthSecurityBcp()` is
   read by `oauth2_bcp.js`'s `enabled()` and by `sender_constraints.js`'s
   `rotationRequired()` (which reads the sources directly because it is
   required BY `oauth2_bcp.js`; `tests/refresh_rotation_policy.js` holds the
   two together). **A realm cannot turn it off**: `oauth2.rfc9700` is
   `realmRuntime`, and product mode is the process's floor under every realm.
2. **A public client may use the authorization code and refresh grants only.**
   The client credentials grant is refused to it at the token endpoint
   (`STS-OAUTH-0552`, `unauthorized_client`) and at registration
   (`checkClientRegistration()`), because RFC 6749 section 4.4 defines it for
   a client that HAS credentials. The password grant is NOT refused by a
   public-client rule — RFC 9700 section 2.4 refuses it to EVERY client, and
   that rule is now always on in product mode.
3. **A public client's refresh tokens rotate**, with reuse revoking the family
   — the limb of RFC 9700 section 4.14.2 / OAuth 2.1 section 4.3.1 that asks
   nothing of a client that cannot keep a secret. It follows from (1).

So in product mode a public client is held to: PKCE with S256, an exactly
matched registered redirect URI, a challenge and nonce that cannot be replayed,
a nonce with any ID Token, no response type issuing a token from the
authorization endpoint, rotating refresh tokens, and code + refresh only.

### `declaredPublic()` IS NOT `!isConfidential()`, and the first version got that wrong

The gate asks `bcp.declaredPublic()` — an EXPLICIT `none` on a REGISTERED
client — and the first draft asked `!bcp.isConfidential()`. They differ on one
case and it is a hole: a client whose registration declares **no method at
all**. `isConfidential()` answers *can this server SEE the client to be
confidential*, which is no for it, and that is right for PKCE (RFC 9700 section
2.1.1 requires PKCE of every client not seen to be confidential). But RFC 7591
section 2 says an omitted method means `client_secret_basic`, so for "must it
authenticate" that client is CONFIDENTIAL. Reading `!isConfidential()` would
have let a client that never declared itself public through with no credential
— far more than "public clients are allowed". `tests/public_clients_product.js`
section 0b is the assertion that caught it; section 0c holds the other half
(PKCE is still required of that client).

### What changed for things that were not about public clients

**The password grant is gone in product mode, for confidential clients too.**
That is RFC 9700 section 2.4 and it is the largest consequence of (1): the
hard-coded-value sweep (`tests/oauth_oid4vc_hardcoded.js`) used ROPC to prove
product mode verifies passwords and invents no claims, and now asserts the
refusal instead; the claim assertions moved to `tests/public_clients_product.js`,
which gets its token through the code flow product mode does support. A
password is still verified in product mode at every door that takes one — the
sign-in screen, an LDAP bind, SCIM Basic.

**An unregistered client's redirect URI matches nothing in product mode**
(section 2.1, exact match against what is registered). Development mode
creates a client because it was named, product mode never did, and product
mode now also requires the URI to be registered — `oauth2.redirectUris` or
the client's own `redirect_uris`. `tests/admin_bootstrap.js` section 7 was the
test that relied on the old looseness and registers the URI now.

`STS-OAUTH-0194` — a public client presenting no credential — is an
OBSERVATION and never a refusal since this change; it was product mode's 401.

**A request that names NO client is not a client to refuse, for two grants**
(`tokenGrant()`, beside the gate): the RFC 7523 and RFC 7522 assertion grants
(2026-09-18, the assertion is the credential) and, since 2026-10-05, the
OpenID4VCI pre-authorized code — section 6.1's anonymous access, where the
code and its Transaction Code are the credential. The gate read a missing
`client_id` as an unknown client and refused every anonymous wallet in
product; `tests/protocol/sts_oid4vci_preauth_subject.js` (#158) found it in
single-node, and `tests/oauth_oid4vc_hardcoded.js` 6j-ii holds it in process.
A wallet that NAMES a client is still judged.

### An application created by hand declares its method (2026-09-18)

**The undeclared case above was not hypothetical: it was every application
created on `/admin/applications/new`.** A create that ticked OAuth 2.0 or OIDC
and supplied no secret wrote no `oauthTokenEndpointAuthMethod` at all, so the
first public client on test-idp.iyasec.io was refused `invalid_client` at its
first code exchange — by a log line that called it a PUBLIC client, because
`observeClientAuthentication()` put "declares none (or none at all)" in one
sentence. Two changes:

* `common/applications.js`'s `createApplication()` — the console's and
  `/admin-api`'s one door — writes the method the create's credential
  implies when none was named: a secret is `client_secret_basic`, a JWK Set
  or its URI `private_key_jwt`, nothing is `none`. An explicit method wins,
  as an explicit `samlEntityId` does. An entry made before this, or by a door
  that sets fields one at a time, can still be undeclared.
* An entry with NO method is observed as `STS-OAUTH-0553`, with a reason
  that says product mode read it as `client_secret_basic` and names the
  attribute to set; `STS-OAUTH-0194` is an explicit `none` only.

`tests/public_clients_product.js` section 8 holds both.

## `issuanceSubjectOf()` HELD TWO CONSTANTS DRESSED AS FACTS

Until 2026-09-05 it returned `authenticated: true` for both kinds of party.
Three of the six built-in roles are about that difference, so while it said
`true` twice, a policy could name them and nothing arriving at the token
endpoint could hold or fail to hold them.

The two kinds take their answer from different places and that is the shape of
the fix:

* **A user's** belongs to the session the authorization happened on, and the
  session is not here — so the authorization code carries
  `session_authenticated`, and a refresh reads it back off the token registry
  by jti. A grant with no session behind it (the password grant, a token
  exchange) HAS authenticated somebody by presenting a credential at this
  endpoint, so `true` is honest there and stays.
* **An application's** belongs to this request, and is the observation above.
  **A missing observation is `false`**, which is the one place in that function
  that fails closed: the permissive reading would hand
  `ALL_AUTHENTICATED_APPLICATIONS` to every public client in the service.
  Nothing is refused by that alone — an application requiring `EVERYBODY` is
  unaffected, which is every application that has not been told otherwise.

The observation is injected by the `issue()` closure at the token endpoint
rather than passed by each grant, for the reason that closure already gives
about the client certificate: every grant mints through it, so a seventh added
later inherits the decision without its author having to know it exists.

## A TOKEN ABOUT A CLIENT COMES WITH NO ID TOKEN (#3705, 2026-12-30)

**rcbj: "We must NOT issue an ID Token for client_credentials grant."** No
setting, neither mode, whatever scope was asked for. `idToken()` asks
`aboutPerson()` and answers `''` for a subject that is a client, an agent or a
workload, and `tokenSet()` and GNAP's assertions leave the member out, so an
exchange or a refresh of a client's own token has none either. `openid` stays
on the access token and in the answer's `scope`, which RFC 6749 section 5.1
has say what was granted. The issuance policy is still asked about the ID
Token for that scope (`issuanceKindsOf()`), so who is refused an access token
did not change. `tests/client_no_id_token.js`.

**Nor has an exchange about nobody this service knows (#3711), or of a subject
token it did not verify, whoever that names.** An ID Token says that somebody
signed in, and only a verified token shows it. Development exchanges a token it
cannot verify: the access token is issued with the subject the token gave, and
says `sts_unverified_subject`, as the refresh token does inside its JWE. That
claim is what carries it on: `aboutPerson()` is told by whatever is refreshed
or exchanged from either. A claim rather than the token register, which may no
longer hold the row; a claim set and an assertion cannot state it
(`withoutAgentClaims()`, `PROTOCOL_CLAIMS`). **It is read off whatever is
presented here**: a JWT or an assertion of this service's own `/sts` says it
too, and so may a declared issuer's, which the RFC 7523 and RFC 7522 grants
and an exchange (`exchange_assertions.ts`, `unverified`) carry on. **A
Kerberos ticket cannot say it, so `kerberosExchangeToken()` issues none**
(`STS-OAUTH-1139`). `ws-trust/CLAUDE.md` argues the other doors, and
`common/CLAUDE.md` (`token_standing.ts`, `approving_acts.ts`) what such a
token opens. **A new door that acts for the person a token names passes
`actsForSubject` to `dpop.presentedAccessToken()`**, which refuses one in
product (`STS-OAUTH-1140`); whatever is signed about its subject carries the
claim on. Of a verified token
`exchangeAboutNobody()` asks whether anybody is known: a person with an entry
in the realm, a client's own subject resolved to one (`personBehind()`), or
whoever a declared issuer's assertion or a Kerberos ticket names. **A refresh
keeps the subject of the first answer** (`refreshedPerson()`): the name beside
a subject that is no entry's may be a person's, with a subject of their own.
`tests/verified_subject_id_token.js`, `tests/unknown_subject_no_id_token.js`.

## THERE ARE EXACTLY TWO PLACES THIS MODULE HANDS BACK SEVERAL CREDENTIALS AT ONCE, AND BOTH NOW SAY SO (2026-09-05)

`/admin/tokens` lists one row per REPLY rather than one per credential, and what
makes that possible is a `set_id` minted here and carried into the token registry
through `issuanceContext()`. **`common/CLAUDE.md` argues why it is stated rather
than derived**; this is about the two call sites, because getting the list of
them wrong is the way this feature breaks quietly.

| Where | What it hands back | Why it is not the other one |
|---|---|---|
| `tokenSet()` | access token, refresh token, ID Token | every grant that issues a token set goes through it — the same property that already makes it the one place the RFC 9700 binding note is written |
| `issueAuthorizationResponse()` | access token and ID Token, in one fragment | **implicit and hybrid never go through `tokenSet()` at all.** They mint on the spot |

That second row is the same trap the audience derivation fell into and is fixed
beside it: `audienceScopes()` is read in both places for exactly this reason, and
a set id in only one of them would have drawn the identical pair as one row from
the token endpoint and two from the authorization endpoint.

**`tokenSet()` REPLACES its parameter object rather than mutating it.** `issue()`
hands the same object to `checkIssuance()` and to the audit, and a set id
appearing in a record nobody minted is worse than none at all. A copy, so the
twenty-odd reads of `opts` below it are untouched.

**A REFRESH GETS A NEW SET.** This function is entered once per response, so the
second generation of a grant is a set of its own with its own issued instant and
its own expiries. What joins the generations is `parent_refresh_jti`, which is a
different relation and is already drawn as one at `/admin/tokens/credential`.

**The id is minted even when the response carries one credential or none.** A
`response_type=code` response records nothing, so the id costs a random string; a
conditional would be a second rule about when a set exists, and the one rule — a
set is a response — is what makes "a set of one" mean the same thing on every row
of that table.

## THE 2026-09-12 HARD-CODED-VALUE SWEEP, AND WHAT IN IT IS MORE THAN A NUMBER

An audit for literals product mode shipped unchanged. Most of what it found
became a `config.js` row whose `dflt` is the literal, read per use — the
authorization code's life (`oauth2.authorizationCodeTtlS`, which
`oauth2_bcp.js`'s transaction window now READS rather than a comment claiming
twice it), the DPoP windows, the caps, the Basic realm, the registration shapes.
Those need no argument beyond `common/CLAUDE.md`'s. Six things do, and
`tests/oauth_oid4vc_hardcoded.js` pins every one.

**THE PASSWORD GRANT VERIFIES THE PASSWORD.** It refused the literal `invalid`
and accepted everything else in BOTH modes, so a product deployment that checked
a password at every other door issued tokens to anybody naming a person at the
token endpoint. It goes through `credentials.verifyAsync()` now — which refuses
`invalid` in both modes and says yes to everything else in development, so
development is unchanged by construction rather than by a branch. In product it
is also rate-limited in the sign-in screen's bucket, and **a person holding a
second factor is refused**, because RFC 6749 section 4.3 has nowhere to carry
one and issuing would make `mfaRequired` mean nothing at the one endpoint nobody
looks at. Every refusal is the one protocol answer; the reason goes to the log.

**THE ID TOKEN AND USERINFO FILL PROFILE CLAIMS FROM THE DIRECTORY WHERE NOTHING
IS INVENTED.** `helpers.userFor()` stopped inventing `name`, `given_name`,
`family_name`, `email` and `email_verified` in product mode.
`personFromDirectory()` fills the first four from `cn`, `givenName`, `sn` and
`mail` through `claimAttributes.requestedClaimsFor()` — the catalogue every claim
set already uses, so there is one answer to which attribute is a family name —
and **never sets `email_verified`**, because no directory attribute says a
mailbox was verified. `definedOnly()` keeps an absent claim ABSENT: an
`undefined` member in a payload is dropped by JSON, but `Object.assign` copies it
first and would erase a configured claim of the same name. `sub` is NOT touched
and is worth knowing about: it is derived from the username, so an account
deleted and re-created under the same name is the same subject everywhere.

**THE THREE ASSERTION REPLAY CACHES REFUSE WHEN FULL; THEY NO LONGER FORGET.**
(They are ONE history since 2026-09-13 — `common/used_assertions.js` — and the
rule below moved into it unchanged, as one count per realm rather than three.)
`client_auth.js`, `assertion_grant.js` and `saml_assertion_grant.js` each
dropped their oldest entry at a thousand whether or not it had expired — "a
forgotten jti is a check not made", which is the right trade for a cache that
guards against a client bug and the wrong one for a cache that guards against a
CAPTURED CREDENTIAL. The cap is `oauth2.assertionReplayCacheSize`, expired
entries are swept first, and a cache full of live ones refuses the next
assertion. `oauth2_bcp.js`'s refresh bookkeeping could not take that rule word
for word — it runs after a token is signed, and refusing to issue would turn a
busy service into one that signs nobody in — so it forgets expired, then ROTATED
(already revoked), then only as a last resort a live record, with a warning. Its
header states the trade.

**CLIENT ASSERTIONS, AND THE GRANT'S `iat` HOLE.** RFC 7523 section 3 claim 4
makes `exp` REQUIRED, and a client assertion without one was accepted with its
jti remembered for sixty seconds while the assertion itself never expired. In
product it is refused and `oauth2.jwtBearerMaxLifetimeS` caps a client
assertion's lifetime too; development keeps both permissive (the parent suite
signs post-quantum client assertions for an hour) and now remembers a no-`exp`
jti for the ceiling rather than a minute. The GRANT had the ceiling in both
modes and skipped it for an assertion with no `iat` — so leaving out an optional
claim was the way round it. It measures from now in that case, in every mode,
and so does the SAML profile for an assertion with no `IssueInstant`.

**`POST /dpop/nonce-mode` IS PER REALM AND A TEST CONTROL.** It flipped one
`realms.sharedMap` row for the process, so a realm turning nonces on turned them
on everywhere, and it answered anybody. The state is `oauth2.dpopNonceRequired`
now — per realm by construction, replicated like any setting, and changeable
through `/admin/oauth2` and `/admin-api/config/set` behind a credential — the
endpoint writes it in development and `mode.opensTestControls()` refuses it in
product. Writing the value the setting would have anyway CLEARS the override,
so a test that turns nonces on and off leaves no `source: override` row behind.
**AND SINCE #597 (2026-10-12) THE ENDPOINT IS GONE**, both methods, with
`dpop.setNonceMode()` and `dpop.forgetProofs()` that only it called
(`STS-OAUTH-0179` and `0180` retired). The setting is the one door in both
modes — its home is `/admin/oauth2` (the `OAuth 2.0 / OIDC` group in
`SETTING_HOMES`) and `POST /admin-api/config/set`; a test restores it with
`clearOverride()`. The replay-cache flush the POST did is not replaced: a
change of nonce policy leaves remembered proofs alone, which is what every
other setting change does. `tests/oauth_oid4vc_hardcoded.js` section 3 writes
it through the management API in a realm and reads it back per realm.

**RFC 7591 REGISTRATION IS CLOSED IN PRODUCT** unless `oauth2.openRegistration`
is on, and `registrationOpen()` is read by the endpoint AND the metadata so that
`registration_endpoint` is not advertised where it refuses. The RFC 7592
management calls compare the registration access token in constant time and
never match an empty one — in every mode, because a read hands back the client
secret.

**WHAT DID NOT CHANGE, AND SAYS SO.** `urn:sts:client:` (the RFC 9700
client subject) and the `urn:sts:application:` / `urn:sts:person:`
certificate SANs are identifiers already inside issued tokens and certificates;
renaming them is a migration, not a setting. **#1827 is the one such
migration, and it is additive**: a service account's NEW leaves say
`urn:sts:sa:`, and `urn:sts:person:` stays read for it for ever
(`common/CLAUDE.md` 3df).


## 3x / 3z, CONTINUED: SEVERAL KEY PAIRS PER PERSON (#1290, 2026-11-03)

A person may hold several key pairs per profile. `assertion_grant.js`'s
`keysForParty()` reads a person's `jwks` — the record's VALID key pairs only,
each found by `kid`, `keySource` `stsAssertionKeyPair` — and
`saml_assertion_grant.js`'s `issuerEntry()` hands `certificatesForParty()` the
valid certificates as `personSamlCertificates`, each with its own chain, matched
by thumbprint. A revoked or expired key pair is in neither, so an assertion
signed with it finds no registered key; its certificate in an `x5c` is refused
by the CRL. `common/CLAUDE.md` 3ab, continued, has the register.

## 3z, CONTINUED: A PERSON AS AN RFC 7522 ISSUER (2026-09-13)

`saml_assertion_grant.js` answered only for applications: `issuerEntry()` read
`oauthSamlAssertionIssuer` and an application's own identifier. It asks
`person_assertions.issuerFor(iss, 'saml')` now, **after every application
declaration and before an application's own identifier** — `assertion_grant.js`'s
order, for its reason. A person is an issuer here only while they hold an RFC 7522
key pair (`stsSamlAssertion*`); what comes back carries `kind: 'person'` and the
person's certificate **mapped into the section 2.2 shape** `certificatesForParty()`
already reads (`oauthSamlAssertionCertificate` + chain), so the reader that refuses
to cross into the RFC 7523 set is the one reading it and a person's JWT key cannot
sign a SAML assertion. A person has no registered-by-value certificate.

**Below the signature, a `<Subject>` that is not that person is refused
`STS-OAUTH-0242`** — `subjectIsSelf(record, subject, 'saml')`, the username or the
SAML declaration. The verdict carries `issuerKind` and `person` like the JWT
grant's, and `oauth2.ts` writes the authentication note and the delegation row as
*a person presenting themselves* rather than as a third party vouching.
`tests/person_credentials.js` holds it in process and
`tests/protocol/sts_user_credentials.js` at `/oauth2/token`.

## A PERSON'S `sub` IS THEIR ENTRY'S, AND A GRANT WITH NO BROWSER STILL NEEDS ONE (2026-09-14)

Every token issued to a person carries `sub = urn:uuid:<entryUUID>` now (it was
`urn:sts:user:<username>`); `authn/CLAUDE.md`, *What an authenticated identity is here*,
carries the design and `ldap/CLAUDE.md` the directory half. Three things in this directory
changed with it:

* **The password grant and both assertion grants record the authentication FIRST** — which
  is what makes the directory create the entry — and then ask for the person through
  `provisionedPerson()`. Where the directory still holds nobody (`ldap.autocreateUsers`
  off, the person never provisioned) they refuse `invalid_grant` (`STS-OAUTH-0510`) rather
  than minting an empty `sub`. A process with no directory refuses nothing.
* **A refresh follows the token's SUBJECT, not the username beside it**
  (`refreshedPerson()`): a person renamed since the grant is found under the new name and
  keeps their `sub`; one deleted since — or deleted and re-created under the same name,
  which is a different subject — is refused `invalid_grant` (`STS-OAUTH-0511`). A refresh
  token whose subject is not a person's is minted as it always was.
* **UserInfo reads the person under the name their subject names now**, so a renamed
  person is answered with their own entry. A person's RFC 7523 self-assertion may carry
  their own `urn:uuid:` as `sub` (`person_assertions.subjectIsSelf()`), and GNAP reads
  either subject form through `helpers.nameForSubject()`.

`tests/stable_subject.js` section D drives all three over HTTP.

## SEVERAL NODES: EVERY OAUTH SINGLE-USE VALUE IS SPENT THROUGH A CLAIM (2026-09-14, #46)

Issue #46 section 2's OAuth items. Each was a read, then a write, on a store that reaches
the other nodes a moment later — and in every case but DPoP, an `await` sat between the
read and the write inside ONE process as well, so two concurrent requests to one node
could already both win. Each is now spent through `cluster/cluster_claims.js`
(`cluster/CLAUDE.md`): one `INSERT … ON CONFLICT` on postgres, this process's memory
otherwise. The capability rows `oauth.codes-once`, `oauth.refresh-rotation` and
`oauth.dpop-jti` are provided by `oauth2.ts`, `oauth2_bcp.js` and `dpop.ts`.

| Value | Scope | Where it is spent | The loser |
|---|---|---|---|
| authorization code | `oauth.code` | `tokenGrant()`, below every check and above the mint; bound to the response | waits (≤5s, catching up through `cluster_barrier.syncShared()`) for the winner's `redeemedCodes` record, then goes down `replayOrRefuseRedemption()` — refusal and revocation (the same token set only with `oauth2.codeReplayIdempotent` on outside RFC 9700 mode, #187); no record in time is `STS-OAUTH-0512` |
| PAR `request_uri` | `oauth.par` | `issueAuthorizationResponse()`, where `par.spend()` was; bound to the response | `invalid_request_uri` 400, `STS-OAUTH-0514` |
| rotated refresh token (RFC 9700 / 2.1 mode) | `oauth.refresh` | `bcp.spendRefreshToken()`, just before the mint, without waiting for the log flush (#886); bound to the response | a replay: family revoked by id and by the members known, `STS-OAUTH-0516` |
| a revoked family | `oauth.refresh-family-revoked` | `bcp.revokeFamily()`, on every replay (local or claimed) | any member presented later, including one no node listed, `STS-OAUTH-0517` |
| DPoP proof `jti` | `oauth.dpop-jti` | reserved on arrival by `dpop.proofClaims()`; kept by `verifyProof()` on acceptance, released otherwise | `invalid_dpop_proof`, `STS-OAUTH-0519` |
| hosted-surface renewal | `oidc_rp.renewal` | `common/oidc_rp.ts` `renewOnce()` | does not redeem; waits for the winner's tokens on the session |

**AND TWO STORES LEAVE A TOMBSTONE (#46 section 3).** `oauth2.authzCodes` and
`oauth2_bcp.refreshTokens` are declared `tombstone: true`, so a code or a refresh
token record another node deleted is not written back by a node holding an
older copy; `refreshTokens` also declares a `mergeRow` that keeps `rotated`
moving forward only, because a record written back unrotated makes the replay it
marks undetectable. `persistence/CLAUDE.md`, *Several nodes writing one row*.

A store that cannot be asked refuses in every row (`STS-OAUTH-0513`, `-0515`, `-0518`,
`-0520`; the renewal logs `STS-AUTHN-0190` and does not renew). A single-use value this
service cannot prove unspent is not one it may accept.

**The refresh family changed shape, for three reasons that are each a lost update.**
(1) A child whose parent this node had not heard of started a family of its own and split
the chain — so the family id now travels IN the refresh token (`refresh_family`, RFC 9700
mode only, inside the JWE) and `familyForIssuance()` prefers it. (2) `members.push()` on a
row written whole lost a child when two nodes added one each — so no `members` array is
written; `membersOf()` derives the list from each token's own `refreshTokens` record (one
key per jti, which two nodes cannot overwrite), and still reads an array on a restored row.
(3) A replay revoked the members one node knew, and a child minted elsewhere in the same
instant was in nobody's list — so the family is also revoked BY ID, and the claim is asked
before a refresh is spent. That member is refused at its first use rather than at the
replay; it still introspects as active until then, which is the one thing the by-id mark
does not reach.

**Why DPoP is claimed on ARRIVAL and not in `verifyProof()`.** The verifier is synchronous
and `presentedAccessToken()` has synchronous callers in three other families (the
credential endpoints, SCIM, Shared Signals) besides UserInfo; an async verifier would be a
change to every one, and a caller that forgot the `await` would be a resource server that
checks nothing. So `oauth2.ts` registers `dpop.proofClaims()` with `app.use()` above its
first route — above every route that reads a proof, since nothing required before it
does — and that middleware reserves the proof's unverified `jti`. `verifyProof()` refuses a
refused reservation at the place the local replay check already sits (so every earlier
check keeps its own code, and a same-process replay keeps `STS-OAUTH-0110`) and keeps the
reservation only when it accepts: `seenJtis`' rule, that only an accepted proof is
remembered, is unchanged. **A caller of `verifyProof()` must pass `req`** for the
cross-node half; one that does not gets the local check only. **The server nonce needs
nothing**: `issuedNonces` is persisted (under each nonce's digest since #614), a nonce is
not single use, the response carrying
one is held by the barrier until it commits, and the retry passes the barrier's catch-up
on whichever node it reaches.

**What is still open.** The code loser's wait is bounded: a winner whose commit takes
longer than five seconds has bought tokens the loser could not find to revoke (it is
refused all the same). The OID4VCI pre-authorized code grant in `tokenGrant()` is the
`oid4vc` family's (`oid4vc.once`), not this one. `tests/oauth_cluster_once.js` holds
all of it in process — including a control store that answers every claim "yes", under
which two concurrent redemptions of one code are both issued, and which fails six of its
assertions.

## CLIENT SECRETS: SEVERAL PER APPLICATION, EACH WITH ITS EXPIRY (2026-09-22, #49 P5; several since 2026-10-01)

**An application holds up to `oauth2.clientSecretsMax` (5) secrets**, each a
RECORD on the multi-valued `oauthClientSecret` — `{id, secret, created,
expires, description}`, Entra ID's shape — read by
`applications.clientSecretRecordsOf()`, newest first; a bare value (an
`ldapmodify`, an older entry) is a record with no expiry. The three
attributes the single secret needed (`oauthClientSecretExpiresAt`,
`oauthClientSecretPrevious`, `…PreviousUntil`) are gone, with no migration
(rcbj's decision). `common/CLAUDE.md` and `applications.js`'s header at
`digestSecretId()` argue the record.

* **Verification accepts ANY unexpired secret**: `client_auth.verify()`
  matches the presented secret against every record (`secretsOf()`, off the
  client's own entry, the registry required lazily), `client_secret_jwt`
  tries each, and `request_object.ts` and `oauth2.ts`'s `id_token_hint`
  check try each as an HMAC key. The answer carries `secretId` and
  `previousSecret` (a match that is not the newest).
* **Expiry is per record**: a secret past its `expires` is refused with
  `invalid_client` and `STS-OAUTH-0558` in product
  (`mode.refusesExpiredClientSecrets()`); in development only the NEWEST
  secret is accepted expired (logged `STS-OAUTH-0559`) — a superseded one
  past its expiry is a rotation's overlap ending and is refused in both.
* **The PRIMARY is the newest unexpired** (`primaryClientSecretOf()`), and
  it is `clientConfigOf().client_secret` — what this service signs an HS256
  ID Token, a JARM response and a Logout Token with, and what RFC 7591/7592
  publish — so no outbound signer changed.
* **Add, remove, rotate, regenerate**: `add-secret` (`lifetimeDays`, 0 to
  730, default `oauth2.clientSecretLifetimeDays`; `description`),
  `remove-secret` (by
  id), `rotate-secret` (a new secret, and every live one's expiry moved to
  the end of `oauth2.clientSecretOverlapS`), `regenerate-secret` (replaces
  all), on the Credentials tab and `/admin-api/applications/{action}`.
  Refusals: the cap `STS-REG-0208`, an unknown id `0209`, the pinned
  `adminApi.clientSecret` `0210`, a bad lifetime or description `0211`.
* **The create sets the first secret's lifetime too (#394)**: `create`
  takes `lifetimeDays` beside `fields.oauthClientSecret`, and the console
  draws it beside Generate Secret. It is read by `clientSecretLifetimeOf()`,
  the add form's own parser, so the two screens cannot accept different
  things. It is days rather than a date because the add form's field is days.
  It applies to a typed secret as well as a generated one, since the create
  cannot tell them apart. Two refusals: a bad lifetime is `STS-REG-0359`, and
  a lifetime with nothing to stamp is `0360` (an empty secret, or a whole
  record handed in, which keeps its own `expires`). The empty default and the
  form's placeholder come from the view's `defaultSecretLifetimeDays`.
  `tests/application_generate_secret.js` 5.
* **Administrators are told**: the daily `oauth2.client-secret-expiry` job
  writes `application.secret-expiring` for an application holding a secret
  that expires within `oauth2.clientSecretExpiryWarningDays`,
  `application.secret-expired` (`STS-REG-0166`) for one whose every secret
  has expired, and REMOVES expired secrets an application holds a live one
  beside — never the last. `tests/client_secret_rotation.js`.


## 3bb. OPENID CONNECT NATIVE SSO, AND RFC 8693's TOKEN TYPES READ (2026-09-23, #130)

rcbj's answers: the device_secret lives as long as the SIGN-ON SESSION and is
never rotated; a client takes part only with `oauthNativeSso` AND an
`oauthNativeSsoGroup` it shares with the other app; RFC 8693's token types
are read for EVERY exchange; and — mid-ticket — devices are first-class
directory entries (`common/devices.ts`, `ldap/CLAUDE.md`).

* **The scope.** `device_sso` is judged by `scope_policy.ts` in every mode
  (STS-OAUTH-0624): granted only to an enabled client. A registration sets
  the flag and group only through a TRUSTED software statement
  (`software_statement.ts` hands `applications.js` what the statement itself
  said) — the group is the boundary, and a client may not choose its own.
* **The first app.** `tokenSet()` mints the device secret on an
  authorization-code grant for `openid device_sso` with a session: a device
  entry owned by the person and linked to the app. A `device_secret` the app
  PRESENTS with its code, for the same person, re-binds that device to the
  new session and is handed back unchanged. The ID Token carries `ds_hash`
  (`halfHash()`, as `at_hash`) and `sid` whatever the logout settings say.
* **The exchange** (`nativeSsoExchange()`, reached from the token-exchange
  branch by the device-secret actor type): the asking client enabled; the
  `audience` the issuer; the ID Token this realm's by signature — an expired
  one accepted, since the first app may have held it for hours and the
  session is what decides — and not revoked; the secret naming a device and
  matching the `ds_hash`; the ID Token's client in the SAME group; the
  device's session the ID Token's `sid`, live and still the owner's. Tokens
  are issued INTO that session, so a sign-out ends them with the rest.
* **Nothing sweeps a secret.** Validity is asked at use
  (`sessionIsLive()`), so a sign-out, an expiry, a disabled account and SSF
  session-revoked all end it for free. `/oauth2/revoke` clears one from its
  device (STS-OAUTH-0634 for a client outside Native SSO); the device stays.
* **RFC 8693 section 2.1, for every exchange** (`exchangeTypeProblem()`,
  `ownTokenKind()`, `kindProblem()`): `subject_token_type` required,
  `actor_token_type` exactly with an `actor_token`, each one of access_token,
  refresh_token, id_token or jwt (0626, 0627); a token this realm VERIFIED
  must be its declared type (0628). **`jwt` is an access token or an ID Token
  of this realm, and nothing else it signs**: a Logout Token, a Command
  Token, a UserInfo response, a client assertion for a partner are messages
  to their reader. An ID Token is known by `azp` in `aud`, `jti` and `exp`,
  which `idToken()` always writes; a new plain-header JWT owes a header
  `typ` of its own. WS-Trust asks the same through `isOwnToken()`. **An
  exchanged token names a person only where the subject_token does**
  (`exchangedUser()`): one about a client has no `username`, its issuance is
  decided for that application (`issuanceSubjectOf()`), and its renewal and
  UserInfo say the same. A reader of a presented token calls
  `userFor()` only with a name the token gives. A foreign
  token development exchanges
  unverified is held only to the list. All `invalid_request`, section 2.2.2's
  error — `unsupported_token_type` is RFC 7009's, not this RFC's.
* **A token whose `sub` only its client is told** (pairwise or ephemeral) is
  exchanged and refreshed for the person behind it (`personBehind()`). A
  pairwise `sub` cannot be turned back, so the issuer tells the token
  register whom the token is about (`person` on the record, `about_person` in
  the options), and that is carried through every exchange and refresh. The
  issuance gate, the role-gated scopes, the delegation policy, their
  `may_act`, their consent and the home cell are asked about that person; the
  token and every refusal go on naming nobody (`unnamed()`, which a new
  refusal built from `issuanceSubjectOf()` owes). A deleted person's token is
  refused, and in product one nobody can be found for (STS-OAUTH-1131). A
  reader of the register asks `stats.holderOfRecord()` or `personNameOf()`
  whose a record is, never its `username` and `sub`. A new grant built on a
  presented token owes the same.
* **An identity assertion asks the home cell in one place**,
  `IdentityContinuation.issue()`, about the person the subject names NOW
  (`nameNow()`) and not a name read off the token beside it: every kind of
  subject token, and every way of naming a person, is covered. **Home is asked
  FIRST and `prepare()` runs after it**, because the answer takes time and may
  itself end what the person has here; a check made before the wait is not
  made again. Home is asked by the `urn:uuid:` subject (`whoIs()`), because a
  person's name can change there. A continuation and its retry keep the same
  order. A `urn:uuid:` subject that is nobody's is refused (STS-AGENT-1013),
  and one the directory could not look up is a 503 (STS-AGENT-0962): neither
  goes on without a name, since every question about a person is skipped for
  one.

`tests/native_sso.js` and `tests/protocol/sts_native_sso.js` (local) hold it.

**The registered device as a fact on the issuance (#164 phase 2,
2026-09-26).** `recognizedDeviceFor(opts)` asks `common/device_recognition.ts`
which device the request came from — the DPoP proof's `jkt`, the RFC 8705
client certificate on the connection, or a Native SSO secret (the one the
exchange presents, the one the first app's code grant presented, or the one
it was just given) — only when there is such evidence, and puts the fact on
`opts.registered_device`: in `issue()` BEFORE `checkIssuance()`, so the
policy phase 6 writes decides on it, and in `tokenSet()` for a door that
mints without `issue()`. It reaches `accessToken()` and `idToken()` there and
changes nothing they emit yet; `ownerMatches` says whether the device is the
token subject's. A recogniser that throws records null (`STS-DEVICE-0029`).

## 3bc. OPENID CONNECT CIBA CORE 1.0 (2026-09-23, #131)

rcbj's answers: the person approves on a PORTAL page (`/portal/ciba`) —
nothing is pushed to a device, which waits for #164, and nothing is mailed
unless the realm sets `oauth2.cibaMailPerson` (#3322); ALL THREE
delivery modes; an approval as strong as `acr_values` asks and no stronger;
and development relaxes NOTHING — an unknown hint is `unknown_user_id` in
both modes, with an `/admin-api` test control that product closes.

* **Off by default** (`oauth2.ciba`, per realm): a new way in is something a
  realm turns on. Off, the endpoint answers 404 and the grant is
  `unsupported_grant_type` (STS-OAUTH-0638), and discovery publishes neither.
  On, the OIDC and RFC 8414 documents carry
  `backchannel_authentication_endpoint`, the three modes,
  `backchannel_user_code_parameter_supported`, the signing algorithms, and
  `urn:openid:params:grant-type:ciba` in `grant_types_supported` — the token
  endpoint refuses any grant that list omits, which is why the grant is added
  there rather than beside the endpoint.
* **The endpoint** (`POST /oauth2/bc-authorize`, `backchannelAuthentication()`)
  authenticates the client in EVERY mode (section 7.1, 0641) — the request is
  an instruction to go and bother somebody — through the token endpoint's
  own client authentication. The client must have registered a delivery mode
  (0642). A client that registered
  `backchannel_authentication_request_signing_alg` must send a signed
  `request` (section 7.1.1, `cibaSignedRequest()`): verified by
  `requestObject`, `aud` the issuer, `iss` the client, `exp`/`iat`/`nbf`/`jti`
  present, at most an hour, and the `jti` spent ONCE EVER through
  `used_assertions.js` (use `ciba-request`) — 0643. Then `openid` in the scope
  (0644), exactly one hint (0645), `binding_message` at most 200 characters
  without control characters (0649), the user code where registered (0650,
  0651), a positive `requested_expiry` cut to `oauth2.cibaMaxExpiryS` (0652),
  and a `client_notification_token` for ping and push (0653).
* **The hint** (`cibaHintPerson()`): a `login_hint` is a username; an
  `id_token_hint` an ID Token this realm signed, EXPIRED ONES INCLUDED —
  it names somebody and grants nothing; a `login_hint_token` a token this
  realm signed and still valid (0647, 0648). A person nobody holds is
  `unknown_user_id` in BOTH modes (0646), and at most
  `oauth2.cibaMaxPendingPerPerson` requests may wait for one person (0635,
  section 14): a client cannot fill somebody's page.
* **The request is a row** (`ciba.ts`, `oauth2.cibaRequests`, per realm,
  persisted where minted rows are), keyed by the DIGEST of a 256-bit
  `auth_req_id` — the only credential the token request needs beside the
  client's (#614). The row's `key` is its handle on the portal and the
  console and on its delivery rows; `ciba.get()` takes either, `poll()` the
  `auth_req_id` only. The id itself stays on a ping or push row
  (`authReqId`) until the notification that must carry it is queued. `pending` →
  `approved` / `denied` → `redeemed`, and `expired`. Only the hinted person
  sees or answers it, and once.
* **A POLL DOES NOT UNDO AN ANSWER (#1590, 2026-12-16)**, here or for a
  device code. A poll writes when it happened on the same row, and until
  then neither store declared a merge: one that had read the request waiting
  was saved over the answer given at another node, which had been answered
  200. Two nodes over PostgreSQL, one client polling without pause at the
  other node, lost 20 of 20 denials and 6 of 20 approvals.
  `polled_request.ts` is both stores' `mergeRow`, with `mergeOnApply`: the
  copy further along stands, a denial over an approval, and a poll moves
  only its clocks. `tests/polled_request_answers.js`.
* **AN ANSWER IS GIVEN ONCE ACROSS THE CLUSTER (#2845)**, here or for a
  device code. The merge above settles which answer a row ends with, but
  two answers given at two nodes inside the replication window were both
  ACCEPTED: an approval at one node and a denial at the other each found the
  request pending, and the denial was told it had worked, though the client
  may already hold the approval's tokens. So `answer()` is asynchronous and
  claims the answer first (`cluster_claims`, scope `oauth.ciba-answer` on
  the request's key, `oauth.device-answer` on the device code's digest, for
  the request's lifetime plus `RETENTION_MS`), as GNAP's `decision` claim
  does (#2802): the second answer is refused as already answered
  (`STS-OAUTH-1032`, `answered: true`), and a claim store that cannot be
  asked refuses it (`STS-OAUTH-1033`, fail closed). A rolled-back answer
  gives its claim back (`writeScope.compensate`). The portal's device page
  does not count an already-answered code as a wrong guess.
  `tests/polled_request_answer_once.js`, and `tests/claims_after_rollback.js`
  for the rollback.
* **Poll** (section 10.1, the grant): `authorization_pending` (0656), and
  `slow_down` sooner than the interval, which then grows by five seconds
  (0657); `expired_token`, `access_denied`, a spent request `invalid_grant`
  (0658–0660). Redemption is a cluster claim (`oauth.ciba`), so one approval
  is one token response however many nodes are polled. A PUSH client may not
  poll (0654). The ID Token carries
  `urn:openid:params:jwt:claim:auth_req_id`, and `rt_hash` beside a refresh
  token (section 10.3.1).
* **Ping and push** (sections 10.2, 10.3): each is a DELIVERY —
  `oauth2.cibaDeliveries`, a persisted row sent once for the cluster under a
  claimed lease (`oauth.ciba-notify`), with the client's
  `client_notification_token` as a Bearer, through
  `federation_http.deliverJson()` so the outbound policy applies to the
  registered endpoint (`oauthBackchannelClientNotificationEndpoint`, https —
  development dials a private address, and product dials one and pins it
  when `security.outboundAllowedHosts` admits it, while a literal public IP
  and a cloud metadata address are refused). A failure
  worth retrying waits `cibaNotifyBackoffMs`, doubling; a 4xx, or
  `cibaNotifyAttempts` failures, is DEAD (0636). A push is minted at the
  moment of approval (`cibaPushTokens()`, reached lazily); a denial, an
  expiry or a push whose tokens the issuance policy refuses sends
  `access_denied`, `expired_token` or `transaction_failed` (0661).
  Back-channel logout's arrangement, argued at 3aq.
* **The sweep** is the `oauth2.ciba-sweep` scheduler job (a cluster job,
  every `oauth2.cibaSweepS`): it retries due deliveries and expires what
  nobody answered, sending a push client `expired_token`. No timer.
* **The approval's strength** (`portal/CLAUDE.md`): a live session approves a
  request with no `acr_values`; one whose `acr_values` the session does not
  meet (`stepUp.assessSession()`) sends the person to sign in again with
  them first. The approval records the session's `acr`, `amr` and
  `auth_time`, which the tokens carry.
* **Registration** (`applications.js`, `cibaMetadataProblem()`, REG-0197):
  section 4's four members, through DCR and on the console — a known mode, an
  https endpoint for ping and push, an asymmetric algorithm, a boolean.
* **The test control** `POST /admin-api/users/answer-ciba-request` approves or
  denies as the person would, open in development and refused in product
  (`mode.opensTestControls()`, ADMIN-0812/0813).

`tests/ciba.js` and `tests/protocol/sts_ciba.js` (local) hold it.


## 3bf. GRANT MANAGEMENT FOR OAUTH 2.0, AND FAPI-CIBA (2026-09-24, #142)

rcbj's answers on #142: Grant Management IN FULL with a register of its own,
every action, the API gated by two scopes tied to the client, a DELETE
revoking the grant's tokens, consent records staying the source of "the
person agreed", a console page and `/admin-api`, on in every mode;
FAPI-CIBA FOLLOWS `oauth2.fapi` with no setting of its own; lodging intent
DOCUMENTED as RAR through PAR (`docs/v1.3.x/oauth-oidc.md`); the conformance suite
a job — which is #176's, where it lives.

* **`grant_management.ts` is the register and every rule** (its header
  argues each): `requestRefusal()` at `vetAuthorizationRequest()` and the
  CIBA endpoint; `planFor()` once the person is known, in
  `issueAuthorizationResponse()` and at `bc-authorize`; `redemptionRefusal()`
  and `apply()` at the token endpoint and the CIBA poll and push. **A grant
  is written only when its tokens are claimed** — a code (or a CIBA row)
  carries the PLAN, so an authorization nobody redeems leaves nothing and
  there is no timeout to run.
* **Two stores, both persisted**: `oauth2.grants` (grant_id → grant) and
  `oauth2.grantIssued` (jti → grant, generation, kind, exp — ONE ROW PER
  TOKEN, for `oauth2_bcp`'s reason: two nodes writing two keys lose
  nothing). `refreshToken()` and `tokenSet()` note each token minted under a
  grant; `apply()` reads the rows back for the grant's `expires_at`.
* **Revocation reaches refresh tokens by the register and access tokens by
  the rows.** A refresh token carries `grant_id` and `grant_gen` inside its
  JWE; the refresh grant asks `refreshRefusal()` before the consent check, so
  a grant revoked — or merged or replaced since, which moves the generation
  — refuses it on every node (STS-OAUTH-0670). A DELETE (or the console's
  revoke-grant) revokes every recorded jti through `admin_stats.revoke()`.
* **A revoked grant is a MARK, not an absence (#1590, 2026-12-16).** Two
  nodes' copies of a grant are merged (`mergeGrants()`, `mergeRow` and
  `mergeOnApply`) and a revocation is final. The mark is kept
  `ENDED_GRANT_KEEP_S`, past the longest token a setting allows
  (`tests/grant_revocation_nodes.js` compares the two). It names no person,
  and no client in `clientId`, so a node on an older build refuses the grant.
  **The mark is also what proves a token's grant was revoked**:
  `admin_stats.isRevoked()` asks `endedGrantOf()`, and an ABSENT grant proves
  nothing (it may not have arrived yet, or have expired). The status list is
  built from what was revoked, so the job `oauth2.grant-management-ended`
  revokes, at EVERY run, every token recorded under a revoked grant that the
  list does not hold yet, and a token recorded under a grant this node
  already knows was revoked is listed at once (`noteIssued()`). **It once
  waited thirty seconds by the revoking node's clock and swept a grant
  once**, so a node whose clock ran ahead had it swept early, and a row that
  arrived after the sweep was never listed (#1590's follow-up). A run that
  finds every token listed writes nothing; about 5 ms over 100,000 rows.
  **An expired token is not listed, and expired means past
  `oauth2.clockSkewS` too**: a verifier accepts a token that long past its
  `exp`, and the leader's clock may run ahead of it.
  **The question reaches one cell**: grants are the cell's, so another cell
  refuses such a token once the job has listed it, within a minute of its
  row arriving. The guarantee holds once every node runs this build.
* **A token revoked because its grant was says so on its revocation**
  (`revokedJtis`' `byGrant`, the fifth argument of `admin_stats.revoke()`),
  and keeps saying so whoever revokes it again: two nodes' revocations of
  one token are MERGED (`mergeRevocations()`, `mergeRow` and
  `mergeOnApply`), the later `exp` and the flag if either has it, so a
  plain one written at once elsewhere cannot take it off. The mark is the grant's
  cell's and the revocation is global, so it is what refuses the NON-SPEC
  restore in a cell that cannot see the grant (`revokedByGrant()`,
  `STS-ADMIN-1132`); a `restore-set` holding such a token restores nothing.
  A node on an older build that revokes the token again writes the stored
  row whole, without it; a node on this build keeps it in its own copy, and
  the grant's own cell still refuses by the mark.
* **A merge carries earlier scopes forward only while consent covers them**
  (`consent.outstanding()`, the `stillConsented` callback), so a withdrawn
  scope is never re-issued unasked.
* **`/oauth2/grants/{grant_id}`** is the realm's (not a named server's):
  `dpop.presentedAccessToken()`, a `typ: Bearer` unrevoked token, the scope,
  `scopePolicy.declares()` asked again (the two scopes are protected, #110),
  and the grant's own client. `last_updated`, not the example's
  `last_updated_at`.
* **Confidential clients only**: known, and declaring a method other than
  `none`. A response type returning an access token from the authorization
  endpoint is refused (a grant_id travels only in a token response).
* **FAPI-CIBA** is `fapi.js`'s `cibaRefusal()` (push, a binding message),
  the profile's client-authentication, assertion-algorithm and timestamp
  checks asked at `bc-authorize` (the shared `authenticateEndpointCaller()`
  does not apply them), `signingAlgRefusal()` and `futureTimestampRefusal()`
  on a signed request, `registrationRefusal()` refusing push
  (STS-REG-0198), and `applyToMetadata()` dropping push and narrowing
  `backchannel_authentication_request_signing_alg_values_supported` — which
  is why the CIBA members are now added in `oidcMetadata()` BEFORE the
  profile is re-applied. **The current FAPI-CIBA text has the server accept
  unsigned requests too** (the ticket said signed ones were mandatory; that
  was an older draft). `request_context` is kept on the row and shown on
  `/portal/ciba`.

**A SIGN-OUT OF EVERYTHING REVOKES THE PERSON'S GRANTS TOO (#432,
2026-10-03).** The register outlived the tokens in it: a global sign-out, an
account disable and a partner's `signal-revoke-grants` revoked every token and
left the grant CURRENT, a `grant_id` a client could still name to merge onto.
`logout/logout.ts` now has an `oauth-grant` family that calls `revoke()` — the
client's DELETE, performed for the person — filed by the grant's `sub`.
`revoke()` takes the door's CAEP initiating entity where it states one
(`policy` for a signal), and keeps `user` / `admin` otherwise.

**THE LIST COUNTS TOKENS IN ONE PASS AND IS PAGED BEFORE IT IS DECORATED
(2026-10-22, #820).** `list()` walked every `issued` row once per grant to
count that grant's tokens — grants times tokens. It counts them by grant in
one pass now, and `list(clientId, { bare: true })` leaves the grant resource
off (keeping `created_at`, so the order is the same) for
`/admin-api/grants`, which filters on the three identifiers, pages, and
builds the resource for the page's rows only (`decorate()`).
`tests/console_delegation_roles_scale.js` (G) holds both.

`tests/grant_management.js` and `tests/protocol/sts_grant_management.js`,
`sts_fapi_ciba.js` (local) hold it. **Not built**: Grant Management through
the device flow (there is none here), `grant_management_action_required`,
sharing a grant between client ids, and FAPI-CIBA's two OPTIONAL
`login_hint_token` type members.

## AN AUTHORIZATION CODE IS PRESENTED ONCE, WHATEVER THE OUTCOME (2026-10-02, #424)

rcbj: *"I want an OAuth2 / OIDC authorization code to only be valid for five
minutes and to only be allowed to be presented once. It doesn't matter why the
request to the Token Endpoint failed."*

* **Spent at its first presentation.** `spendPresentedCode()` runs before
  anything about a Token Request is checked: the body's validation, client
  authentication (rcbj: a failed one burns the code too), every grant check.
  It takes the code out of `authzCodes`, records the presentation in
  `redeemedCodes` in the same tick, and claims the code across the cluster for
  good. The code is therefore spent once on every node.
* **A second presentation is refused `invalid_grant`, whatever it looks like.**
  - If the first redeemed nothing: `STS-OAUTH-0789`, "start a new
    authorization request".
  - If it redeemed something: `STS-OAUTH-0143`, and what it bought is revoked
    (RFC 6749 section 10.5).
  - If it arrives while the first is still being answered: the presentation is
    noted on the record, and `rememberRedemption()` revokes what the first
    goes on to issue.
* **This reverses a deliberate leniency.** A refused request used to leave its
  code redeemable, so a client could fix a wrong `code_verifier` and retry.
  That, and the identical-repeat replay, are now
  `bcp.codeRedemptionRelaxed()`: `oauth2.codeReplayIdempotent` (off by
  default), ignored in RFC 9700 mode and therefore in OAuth 2.1, FAPI and
  product. The test stacks leave it off.
  `tests/protocol/oauth2_sts_endpoints.js` asserts the refusal.
* **At most five minutes.** `oauth2.authorizationCodeTtlS` has `max: 300` (the
  default, as before); FAPI 2.0 still caps it at 60.
* **Tests.** `tests/authorization_code_once.js` covers each kind of failed first
  presentation, the replay, the differing replay, a concurrent pair, expiry,
  the cap and the relaxed control. `oauth_cluster_once.js` and `par.js` were
  adjusted: the first's control now runs relaxed, the second redeems a fresh
  code.

## 3bg. WHAT THE OPENID CONFORMANCE SUITE FOUND (2026-09-24, #176)

The OpenID Foundation's suite runs as a job (`tests/protocol/sts_fapi_conformance.js`,
`tests/CLAUDE.md` has the harness) against four plans: FAPI 2.0 Security
Profile, FAPI 2.0 Message Signing, FAPI 1.0 Advanced and FAPI-CIBA — the
suite has no FAPI 1.0 Baseline plan any more, so `sts_fapi_baseline.js` is
Baseline's only check. Its first
runs failed on six things in this service. Each was a real departure from a
specification, and each fix is in EVERY mode, because none is FAPI's own rule:

* **RFC 9449 section 5 has two halves, and a confidential client's refresh
  token was bound anyway.** "Refresh tokens issued to confidential clients are
  not bound to the DPoP proof public key because they are already
  sender-constrained with a different existing mechanism." `refreshToken()`
  now leaves `cnf.jkt` off when the client AUTHENTICATED on the Token Request
  that minted it — `req.stsClientAuthenticated`, set from
  `observeClientAuthentication()`, true only when a credential verified — so
  a client that declared a method and proved nothing keeps the binding.
  `oauth2.refreshTokenRequireDpop` still binds every refresh token, since its
  redemption check reads the binding (#34). The first attempt skipped the
  COMPARISON at redemption instead, for a client that authenticated there;
  it broke `sts_dpop.js`, whose request helper authenticates every call, and
  was reverted. Deciding at issuance is the section's own wording.
* **RFC 6749's error_description character set was applied only in OAuth 2.1
  mode.** Sections 4.1.2.1 and 5.2 say the value "MUST NOT include
  characters outside the set", which is RFC 6749's and not 2.1's, so
  `oauth21.sanitizeDescription()` now runs in every mode. The prose on the
  wire loses its em dashes and double quotes; a test matching one on the wire
  matches `(?:—|-)` now.
* **RFC 9101 section 4: a request object carrying `request` or
  `request_uri`** was answered by dropping them. `verifyObject()` refuses it,
  `invalid_request_object` (`STS-OAUTH-0676`), which is what RFC 9126 section
  2.1 needs at PAR and what the authorization endpoint now does too.
* **A client assertion naming no client, or two** (`STS-OAUTH-0675`,
  `STS-OAUTH-0677`): RFC 7523 section 3 item B makes `sub` the client_id and
  OpenID Connect Core section 9 makes `iss` it too. An assertion with no
  `sub` and no `client_id`, or whose `iss`, `sub` and `client_id` disagree,
  is `invalid_client` before any grant is read. It went on as a client-less
  or a wrongly named request and was refused later by whatever the grant
  checked first — `invalid_grant` about an authorization code. Read
  UNVERIFIED, which is safe for a refusal; development mode still only
  OBSERVES an assertion that fails its signature.
* **`x-fapi-interaction-id`** (FAPI 1.0 Baseline section 6.2.1 items 11 and
  13) on UserInfo and `/oauth2/grants/{id}` (and the step-up stand-in until
  #593 deleted it): echoed
  when the client sent a UUID, minted otherwise. Every mode, as a middleware
  before the routes — a named server's profile is not entered yet there, and
  the header carries nothing. A value that is not a UUID is replaced rather
  than reflected into a header.
* **Grant Management section 6.6's query after revoke.** The AS SHOULD
  revoke the tokens under a revoked grant, and the client's next question is
  asked with the token it revoked with. That token, asking about the one
  grant it was minted under once that grant is gone, is told 404 (the grant
  does not exist) rather than 401; any other revoked token, or any other
  grant, is refused as before.

What the suite still reports as WARNING, and why it stays:
* **This realm's JWKS carries post-quantum keys** (`kty: AKP`, ML-DSA) the
  suite cannot parse — every module. The suite's gap, not ours; rcbj
  (2026-09-24): PQC support matters more than a clean run. The #187 drivers'
  classical twins (2026-10-23, 3bp) run without it.
* ~~**`claims_supported` names claims no directory attribute answers**~~ —
  closed. `updated_at` and `phone_number_verified` were answered by #187
  (3bp); `middle_name`, `profile`, `picture`, `gender` and `zoneinfo` got
  catalogue rows in #1292 (`middleName`, `profileUrl`, `pictureUrl`,
  SCHAC's `schacGender`, `timeZone`; `oid4vc/vc_claims.ts`), because the
  suite's `VerifyScopesReturnedIn*` conditions want EVERY claim of a granted
  scope whatever `claims_supported` says — so un-listing them would not
  have cleared the warning, and mapping all five was the only default that
  passes (rcbj: "make the default be whatever passes OIDC conformance").
* **`sid` and `address.country_code`** are claims the suite's list lacks;
  both come from specifications (Front/Back-Channel Logout, Identity
  Assurance).
* The error-page REVIEW entries, where this service shows a page rather than
  redirecting an error, which each profile allows.

The discovery document's extension members are named to the suite in
`server.allow_unexpected_metadata_fields`. Five of them — the two
`urn:ietf:params:oauth:client-assertion-type:*_supported` members and the
three `assertion_*_values_supported` — are this service's own inventions,
though the comments in `oauth2.ts` credit RFC 7521 and RFC 7522, which define
no metadata; whether they stay is rcbj's call.
None is a failure; the suite says so itself.

## 3bh. OPENID CONNECT CLAIMS AGGREGATION (2026-09-24, #147)

`claims_providers.ts` is the library; its header argues the design, and this
section is the summary a reader of this directory needs. rcbj's answers on
#147 were every recommendation: both sides, aggregated or distributed per
provider (aggregated by default), a person's tokens sealed on their own entry,
the setup phase the person's own on the portal with the administrator able to
see and revoke, and the latest draft text with Core 5.6.2.

* **The register** is `ou=claimproviders` in the realm's directory tree, one
  `stsClaimProvider` entry per provider (`stsClaimProviderData`, and
  `stsClaimProviderSecret` sealed and withheld). Console
  `/admin/claim-providers` (`claims_providers_admin.ts`), and
  `/admin-api/claim-providers` (`claims_providers_api.ts`, rule 7), which
  both call `view()` and `act()`. A provider may be registered by
  DISCOVERY: the endpoints left empty are filled from its issuer's document.
* **The setup phase** is `/portal/claim-sources`
  (`portal/portal_claim_sources.ts`): an authorization code flow with PKCE
  to the provider, back to `/portal/claim-sources/callback`, the code
  redeemed with the client's secret, and the person's subject AT THE
  PROVIDER read off a signed UserInfo response its keys verify. The tokens are
  one JSON value on the person's entry (`stsClaimSourceTokens`), sealed where
  keys persist and withheld from every read. The flow is bound to the person
  who started it and spent once (`STS-OAUTH-0679`).
* **Delivery**: `idToken()` and `userinfoResponse()` pass the claims the
  `claims` request's member names and the entry did NOT answer to
  `sourcesFor()`. A provider whose declared `claims` include one, and which
  the person linked, is referenced in `_claim_names`, and its source is:
  * **aggregated**, the provider's signed UserInfo JWT, fetched now, VERIFIED
    against its keys, its `iss` the provider's and its `sub` the one linked,
    and only the names that JWT carries referenced;
  * **distributed**, its claims endpoint and the person's access token there.

  A provider that fails is left out with `STS-OAUTH-0682` logged, and so is
  the whole step if the library throws: the rest of the ID Token or UserInfo
  is still owed (Core 5.5.1). UserInfo stays a promise chain, not an `async`
  handler, for the reason its own comment gives. `claim_types_supported`
  lists all three types.
* **The consuming side**: `federation_sp.ts`'s `finishOidc()` gathers
  `_claim_names` / `_claim_sources` from the partner's ID Token and UserInfo,
  takes them out of the bag (they are references, never attributes), and
  `resolve()` honours a source ONLY when it names a provider this realm
  registered — an aggregated JWT by its `iss`, a distributed one by an
  endpoint equal to that provider's claims endpoint — and only when that
  provider's keys verify it. **Nothing a foreign token names is dialled**;
  that is what keeps this off the root `CLAUDE.md`'s list of URLs a caller
  chooses. A resolved value fills only a claim the partner did not send
  itself.
* **Every URL dialled is an administrator's** (a provider's four endpoints),
  through `federation_http.requestConfigured()`: the kill switch, the URL
  policy and the outbound TLS policy apply; the internal-address rule does
  not, as for a federation partner's own configured URLs.
* **The `oauth2.claim-sources-refresh` job** (#49) refreshes a token five
  minutes before it expires and drops setup flows older than ten. A token
  that cannot be refreshed is marked `stale`, never sent, and the person links
  again.
* **What is not built**: aggregated `verified_claims` (Identity Assurance
  section 6, `common/identity_assurance.ts` answers `normal` only), and a
  scope that brings a provider's claims without a `claims` request — a
  source is sent only when a relying party ASKED for the claim by name.

**Tests**: `tests/claims_aggregation.js` (in process: the register, sealing,
a flow finished by another person, a JWT about another subject or by another
key, the consuming side refusing an unregistered issuer and endpoint without
dialling it, refresh, the acts) and `tests/protocol/sts_claims_aggregation.js`
(over HTTP, a second realm of this service as the Claims Provider serving a
configured `credit_score`: registration by discovery, linking on the portal
across both realms, aggregated in the ID Token and UserInfo verified against
the provider realm's JWKS, distributed, revocation). A local stack cannot
dial itself over TLS, so that job publishes the service's own Root in the
directory shared with the service and names it as the OP realm's
`federation.outboundCaFile`.

**A SOURCE THAT GOES IS ANNOUNCED (#238, 2026-09-26).** `unlink()` (the
person on `/portal/claim-sources`, `initiating_entity` `user`, or an
administrator) and `remove()` (for every person who had linked the provider)
send CAEP `token-claims-change` through `ssf/account_signals.ts`:
`_claim_sources` with the provider's member `null`, and `_claim_names` with
each claim it supplied `null` — nested, as a nested claim is. **A source's
value is never sent, old or new**: it is a distributed source's access token
or another issuer's signed claims, and a SET goes to every receiver of a
stream. `tests/caep_claims_doors.js` holds it.

## 3bi. OPENID CONNECT ENTERPRISE EXTENSIONS 1.0 (2026-09-26, #148)

rcbj's answers were every recommendation: a tenant is the trust realm's id
(#151 shares it); a `tenant` naming another realm is refused; sessions stay
absolute; `aud_sub` is recorded per person per client; `domain_hint` is
home-realm discovery. All in every mode.

* **`session_expiry`** is set in `idToken()` from `authn.sessionById()`'s
  `expires` when the token is issued on a session — keyed on
  `opts.session_id`, unlike `sid`, which only the logout features and
  Native SSO switch on.
* **`tenant`** is `realms.current().id`.
* **BOTH ONLY WHEN ASKED FOR, SINCE #1292 (2026-11-03).** rcbj's answer on
  #148 put them in EVERY ID Token; the OpenID conformance suite reports
  that as claims nobody requested
  (`EnsureIdTokenDoesNotContainNonRequestedClaims`, whose allowed list is
  the protocol claims plus the granted scopes' — it reads no claims
  request), and rcbj's instruction for certification was the default that
  passes. Enterprise Extensions defines no scope for them, so the request
  is OIDC Core 5.5's: a name in the claims request's `id_token` member
  (`requestedClaimNames()`). `oauth2.enterpriseClaimsAlways` (off) puts
  both back in every ID Token. They stay in `claims_supported`; `aud_sub`
  is unchanged (it is present only where recorded). Provider Commands
  (#151) reads `tenant` from the realm, never from an ID Token.
* **`tenant` on the request** (section 3) is declared in `AUTHORIZE_QUERY` and refused in
  `vetAuthorizationRequest()` when it names another realm
  (`STS-OAUTH-0688`, redirected `invalid_request`), before the response type
  is read. PAR runs the same vetting.
* **`aud_sub`** is `stsAudSub` on the person's entry, one `<client_id>
  <aud_sub>` per value (`credentials.audSubsOf()` / `writeAudSubs()`),
  written by `usersAction`'s `set-aud-sub` (console form on the person's
  page, `POST /admin-api/users/set-aud-sub`). The learned half — a value a
  client reports — is #151's.
* **`domain_hint`** goes to `authn.beginAuthentication()` as `domainHint`;
  `homeRealmFor()` takes the usable service-provider relationship whose
  `fedHomeRealmDomain` (a new multi-valued federation attribute, lower-cased
  as `fedSubjectDomain` is) lists it — exactly one, or none. An
  application's own auto-redirect partner wins, being the more specific
  configuration. `fedSubjectDomain` stays an ADMISSION rule; this is a
  routing hint.
* **The section 4 launch** (`common/launch_links.ts`,
  `thirdPartyLoginUrl()`, since #426; it was `Portal.initiateLoginLink()`)
  adds `tenant`, `domain_hint` (the realm's DNS domain) and
  `target_link_uri` (the link's `target`, which must be one of the client's
  registered https addresses or the launch is refused — `launch/CLAUDE.md`
  — else the application's registered https home page).

Tests: `tests/protocol/sts_enterprise_extensions.js`.

## 3bj. THE EPHEMERAL SUBJECT IDENTIFIER (2026-09-26, #149)

rcbj's answers were every recommendation: a persisted per-realm mapping
purged by a job, the same `sub` within one authentication, Logout Tokens and
SSF events naming it for that client, nothing relaxed in development.

* **`pairwise_subjects.ts` owns it**, beside pairwise (#118), because both are
  the same indirection: `subjectFor(clientId, localSub, sessionId)`. For a
  client whose `subject_type` is `ephemeral` it returns the `sub` minted for
  that (session, client), minting 160 random bits the first time. The map is
  `oauth2.ephemeralSubjects`: `s|<session>|<client>` to the `sub`, and
  `e|<sub>` to `{ local, client, session, until }`. Every use extends `until`
  by the larger of `authn.sessionLifetimeS` and `oauth2.refreshTokenTtlS`;
  the `oauth2.ephemeral-subjects-purge` job removes what has passed it. A
  grant with no session (no browser) mints afresh on every call.
* **Every client-facing `sub` passes the session**: `idToken()`
  (`opts.session_id`), the implicit response and `noteClient()` (so the
  Logout Token agrees), the `id_token_hint` comparison, and UserInfo (the
  access token's `sid`, or `stats.sessionIdOfJti()`). Access and refresh
  tokens keep the PUBLIC `sub`, which is what this service looks a person up
  by, so a refresh re-derives the same ephemeral one from the same session.
* **Mapping back**: `localFor(sub)` turns an ephemeral `id_token_hint` into
  the person at the authorization and CIBA endpoints. Pairwise has no reverse
  map and still has none: a pairwise hint names nobody here.
* **SSF**: `ssf.ts`'s `subjectForReceiver()` rewrites an `iss_sub` user to
  the `sub` the stream's owning client knows (pairwise or ephemeral), using
  the event's own `session` member; before this a pairwise client's stream
  was told the public `sub`.

Tests: `tests/protocol/sts_ephemeral_subjects.js`.

## THE `did` CLAIM: A PERSON'S PREFERRED DID (2026-10-20, #693 phase 2)

rcbj approved the review's conditions on #693 ("Do all that"): proven DIDs
only, behind their own scope and consent, never in a default set, refused or
opt-in for a pairwise or ephemeral client, not for a disabled account.
`did_claim.ts` is the one place that decides, and `oauth2.ts` calls its
`apply()` LAST on an ID Token (after the claims request and the Claims
Providers) and on a UserInfo response (after the aggregated sources, before
protection).

* **The names**: claim `did`, scope `did`. Neither is in IANA's JWT claims
  registry or among OpenID Connect's scope values, and `did` is what a
  reader guesses; a URI buys nothing a private claim needs. Advertised in
  `scopes_supported` and `claims_supported` only while `oauth2.didClaim`
  (off by default, per realm) is on.
* **The conditions**, first failure wins, the claim ABSENT rather than an
  error (Core 5.5.1's rule for a claim the OP will not release): the
  setting; the scope granted; the client DECLARES `did` on
  `oauthAllowedScope` IN BOTH MODES (`STS-OAUTH-0972`) — development's
  `grantsUndeclaredScopes()` would hand any client under test the scope, and
  a stable identifier needs an administrator's intent; a public subject, or
  `oauthDidClaimWithPairwise` TRUE (`STS-OAUTH-0974`); an account that is not
  disabled (`STS-OAUTH-0976`); **the person's OWN consent record** for
  `(client, did)` (`STS-OAUTH-0973`); a preferred DID they proved
  (`STS-OAUTH-0975`).
* **WHY ONLY THE PERSON'S OWN CONSENT.** `oauthGlobalConsent` is an
  operator saying "agreed for everybody", and `oauth2.consentRequired` off
  means nobody was asked; neither is the person choosing to share a value
  every client told it sees identically. So the claim reads
  `consent.consentsOf()` directly rather than `outstanding()`, and with
  consent turned off nothing is released — documented rather than forcing the
  screen on for one scope, which would have been a second consent rule in the
  authorization endpoint. The screen says what the scope releases
  (`releasesDid` on the row, `consent.scope.did`) instead of calling it an
  ordinary scope. Withdrawing it revokes the client's tokens (the register's
  own rule); UserInfo decides again on every call, so a cleared mark or a
  removed DID is gone from the next response for a token already held.
* **THE PAIRWISE RULE (3bj).** A pairwise or ephemeral `sub` exists so that
  a client cannot correlate the person with any other; one DID at every
  client undoes it, so such a client is never told it unless its entry opts
  in with `oauthDidClaimWithPairwise` (`common/applications.js`; not settable
  by a registration, since the client would be opting itself in). The `sub`
  stays pairwise either way.
* **NO WAY ROUND IT.** `apply()` first deletes a `did` any other layer put
  there — a typed or configured claim, a claims request (5.5; the scope
  claims' 3cj rule that a named claim is its own grant does NOT hold for
  this one), `_claim_names.did` — and `oauth2.ts` never asks a Claims
  Provider for it (`STS-OAUTH-0977`). The rules' value wins where they
  release one.
* **SAML LEFT OUT.** An assertion's attributes have no per-attribute consent
  of the person's; condition 6 could not hold there, so no SP opt-in was
  built.
* **A DID THIS REALM PUBLISHED FOR THE PERSON COUNTS AS PROVED (#1291)**,
  rcbj's decision 4 ("treat it as a proved DID"): the preferred DID may be a
  published one in any custody — `wallet`, or `realm` / `issued`, which the
  person chose on their own portal even though no wallet proved the key —
  because what the claim asserts is the person's choice of identifier, not
  possession of a key (`siop.releasableSubjectsOf()`). An administrator's
  by-value entry still never qualifies, and a deactivated published DID is
  no longer enrolled, so it is never released. A sign-in and a credential
  binding are held to more (`oid4vc/CLAUDE.md`, *A PERSON'S PUBLISHED
  did:web*).
* **LOGGING.** Each omission's code at the front of an info line, at most
  once per (client, code) in ten minutes, the remembered keys capped at the
  insert (no timer) — UserInfo may be polled, and a misconfigured client
  must not write a line per call.

`tests/did_claim.js` holds every condition, both endpoints over HTTP, the
discovery document and the bypasses in process.
**`tests/protocol/sts_did_claim.js`** (local, 2026-11-03) is the HTTP half,
in the stack's mode: a did:jwk proved by the wallet round trip, preferred
from the portal, the claim in the ID Token and at UserInfo after the
person answered the consent screen, never in the access token or
introspection, and left out for a claims request without the scope, a
pairwise client until it opts in, an undeclared client, a cleared
preference and a disabled account. **What has no test**: the consent
screen DRAWING the `did` row (a browser page; the job answers the screen
over `/authn-api`).

## 3bk. RFC 8628 DEVICE AUTHORIZATION AND OPENID CONNECT KEY BINDING (2026-09-26, #150)

rcbj's answers were every recommendation: build RFC 8628 here, since Key
Binding names the device flow; ML-DSA DPoP keys where the JOSE registry
allows; and section 7's proof of possession wherever a bound ID Token is
presented.

* **`device_authorization.ts` owns the device codes**, off by default
  (`oauth2.deviceAuthorization`, per realm) for CIBA's reason. A persisted
  per-realm map, `oauth2.deviceCodes`: `d|<digest of the device_code>` to
  the record and `u|<digest of the USER-CODE>` to the device code's digest
  (#614), the user code normalised before it is hashed; the record holds the
  two digests (`deviceKey`, `userCodeKey`) and neither code, and `create()`
  hands the two codes back beside it for the response. A user code's digest
  is reversible by enumeration (about 34.6 bits) and is hashed anyway. An approval is recorded on
  `/portal/device` (`portal/portal_device.ts`) with the approving session's
  id, acr, amr and auth_time, so the device's tokens end with that session.
  A redemption is a cluster claim, so one approval is one token response on
  any node. The `oauth2.device-code-sweep` job removes what has expired.
* **The endpoint** (`deviceAuthorizationRequest()`) authenticates the client
  through `authenticateEndpointCaller()`, as PAR and CIBA do, requires the
  grant to be registered and asks the scope policy. It accepts RFC 8707
  `resource` indicators, validates their audiences before minting the code,
  and carries the authorized resources through approval to the access token.
  An optional DPoP proof binds the device code to its key.
* **The portal page's two protections are RFC 8628 section 5's.** A code
  only ever brings the request up — the client, scopes, resource indicators
  and a sentence about phishing — and approving is a second POST (section
  5.4). A session
  that types five codes that match nothing is refused for ten minutes
  (section 5.1). The count is per process and capped at the insert.
* **Key Binding** is in `oauth2.ts`, in every mode:
  * `vetAuthorizationRequest()` refuses `bound_key` without `dpop_jkt` or
    outside `response_type=code` (0704, 0705).
  * `boundKeyProofRefusal()` holds the redeeming proof's `c_s256` to the code
    (0702, 0703), at the authorization_code and device_code grants.
  * The `issue()` closure passes `dpopJwk` through. `idToken()` then adds
    `cnf.jwk` and the header `typ: dpop+id_token`.
  * The refresh token carries `kb_jkt` inside its JWE. It is separate from
    `cnf`, because RFC 9449 section 5 leaves a confidential client's refresh
    token unbound (#176), and a bound ID Token must stay with one key (0706).
* **Section 7 is `boundIdTokenRefusal()`**, asked where an ID Token is a
  CREDENTIAL: the token exchange grant, Native SSO's included (0707).
  `id_token_hint` is a HINT, naming a person who is then asked, and it cannot
  carry a DPoP proof from a browser, so it is not held to the key.
* **Post-quantum in DPoP**: `dpop.ts`'s `SIGNING_ALGS` is every asymmetric
  JWS algorithm, so all twelve post-quantum ones. #150 took ML-DSA-44, -65
  and -87 only, the three the JOSE registry names; **rcbj widened it to
  SLH-DSA and the composites on 2026-12-08** ("accept all PQC algorithms
  for DPoP proofs"). Each is an AKP key, whose thumbprint members RFC 9964
  defines, so each binds; the cost, stated in `dpop.ts`, is that eight are
  draft names (the composite revision pinned in `algorithm_registry.js`).
  An AKP key's `priv` is refused like `d`, and its `alg` must match the
  proof's.
* **`bound_key` is a reserved OpenID scope**, beside the six, in
  `scope_policy.ts`, `jwt_access_token.ts` and `protocolScopes()`.
* **`oauth2.keyBinding` turns all of it off, per realm (#315).** Advertising
  `bound_key` and then refusing it broke every OpenID Connect Core relying
  party that asks for each advertised scope (the idptools.com debugger, on
  testidp). Off, `keyBindingOn()` is false and every site above asks it:
  discovery and `defaultScopes()` leave `bound_key` out,
  `vetAuthorizationRequest()` DROPS it from the request instead of refusing,
  `tokenSet()` drops it from what any other grant reports, and nothing is
  bound or held to `c_s256`. It stays a reserved name — an application
  still may not take it as an audience. A grant bound while it was on keeps
  its refresh key check, which reads `kb_jkt`, not the setting.

Tests: `tests/protocol/sts_device_key_binding.js` (section 7 is #315),
`tests/device_key_binding.js` section 4.

## 3bl. OPENID PROVIDER COMMANDS, AND ONE OUTBOUND QUEUE (2026-09-26, #151)

rcbj's answers were every recommendation:

- one shared delivery library;
- automatic commands on the existing events, only where the relying party
  supports them;
- a Server-Sent Events reader;
- `tenant` as the realm id and `aud_sub` from #148;
- a mock relying-party command receiver.

* **`outbound_delivery.ts` is the durable outbound queue** that
  `backchannel_logout.ts` built for itself (3aq), lifted out without changing
  a rule:
  * a persisted, tombstoned row merged by (generation, attempt, fence);
  * a claimed attempt whose claim time is the fence;
  * retries only for a timeout, a connection failure, 5xx, 408 and 429;
  * dead letters retried by hand as a new generation;
  * retention and a row cap;
  * one summary per realm: a warning when a delivery was dead-lettered or
    deferred, and a debug line when the count has neither;
  * one sweep job per kind;
  * **what was sent leaves the row once it lands (#614)**: `finish()` turns
    a `sent` row's `token` and `body` into `tokenDigest` and `bodyDigest`, so
    a landed Logout Token, CIBA push (a whole token response) or Command
    Token is not kept for the retention. Until then both stay, because a
    retry must send the same bytes; a dead letter keeps both for an
    operator's retry.

  Each KIND declares its own store (the realm rule: a store is per realm at
  its declaration) and supplies `prepare()`, and optionally `judge()`,
  `onFinish()` and `onRetry()`. There are three kinds:
  * back-channel logout, unchanged;
  * CIBA ping and push, which gains the fence, the merge, retention, an audit
    row, a retry by hand and four settings (`oauth2.cibaNotify*`);
  * Provider Commands.

  `kindReport()` and `kindRetry()` are Monitoring → Outbound deliveries
  (`/admin/deliveries`) and `/admin-api/deliveries`.
* **`federation_http`** gains two things:
  * `keepBody` on a delivery, for a command's answer;
  * `streamEvents()`, the one Server-Sent Events reader. It uses the same
    policy as `deliver()`, an IDLE timeout, byte and event caps, and
    `Last-Event-ID`.

  `oauthCommandEndpoint` joins `SENDABLE`.
* **`provider_commands.ts`**:
  * Command Tokens are `typ: command+jwt`, signed like the client's ID Token,
    and live at most 120 s. They carry section 5's claims per command, and
    never `nonce`.
  * Account commands and `metadata` are deliveries of the queue. `judge()`
    reads the answer: 200 or 204 with `{ sub, account_state }`, 202 for
    `_async`, and each section 3 error as its own dead letter.
  * The five streaming tenant commands are RUNS, read by `streamEvents()` and
    resumed with Last-Event-ID up to `oauth2.commandStreamResumes`.
  * The register `oauth2.commandAccounts` records what each relying party
    SAID, keyed by the `sub` that client knows (pairwise aware).
  * It and `oauth2.commandMetadata` are written whole by whichever node
    recorded a delivery's answer, so both MERGE to the later recorded copy
    (`ProviderCommands.laterRow()`, `updatedAt` and `learnedAt`, a tie on
    the row's text; #2903): two answers committing out of order no longer
    leave the older standing. Whether two deliveries for one account can
    overlap at all was not shown; the merge holds either way.
  * An ephemeral-subject client (#149) is sent no account command.
* **The issuer** comes from the request that started a command, and is
  remembered per realm. An automatic command uses a pinned `oauth2.issuer` or
  `global.publicBaseUrl`, else the remembered issuer, else it is a dead letter
  (0735).
* **Automatic commands** (`oauth2.commandAutomatic`):
  * `ldap_server.js` gained `addAccountObserver()` beside SSF's slot. A lock
    set sends `suspend`, a lock cleared `reactivate`, a delete `delete`, and
    any other change to the person or their groups `maintain`.
  * `logout.terminate()` sends `invalidate` on a global sign-out.
  * A disable passes `providerCommand: false`, because `suspend` already
    invalidates.
  * A command is sent only to a relying party whose learned
    `commands_supported` lists it, and where the person has an account there:
    by the register, or by a token issued to that client.
* **The callback**, `/oauth2/commands/callback`:
  * Bearer a `callback_token`, stored hashed.
  * It takes an `_async` result, or a relying party's
    `command_requested: metadata | audit_tenant`.
  * It answers RFC 6750's errors.
* **The relying party a test needs is the TEST PEER's** since #596
  (2026-10-12; #591 P5): `tests/peer/peer_commands.js`, at
  `/t/{tenant}/commands` on the peer's TLS listener. The runtime's mock,
  `/oauth2/commands/mock-rp` (`command_mock_rp.ts`), was deleted, and its
  code `STS-OAUTH-0782` is retired.
  * It checks a Command Token as section 9 asks — from the OUTSIDE now:
    the signature against the `jwks_uri` of the realm's OpenID
    configuration, and `iss` against that configuration's `issuer`.
  * It keeps section 6's state machine per account, and invents an `aud_sub`
    for the provider to learn.
  * It streams tenant commands.
  * It answers `_async` through the callback OVER HTTP, at the
    `callback_endpoint` the provider's `metadata` named (the mock handed the
    result over in process), trying a 401 again a few times while another
    process of the provider catches up with the callback token.
  * The registered URL's query carries the knobs `fail`, `drop` and `audsub`.
  * A realm reaches it with the peer's CA as `federation.outboundCaFile`, and
    in development mode, since the peer is on the stack's private network.

Tests: `tests/provider_commands.js`, `tests/test_peer.js` (section G, the
relying party's own correctness) and
`tests/protocol/sts_provider_commands.js` (`testPeer: true`).

## 3by. ASSERTIONS FROM DECLARED ISSUERS AS RFC 8693 SUBJECT AND ACTOR TOKENS (2026-10-03, #114)

`exchange_assertions.ts` is a library (rule 3) over `assertion_grant.js` (3x)
and `saml_assertion_grant.js` (3z); its header is the design. What a
maintainer changing anything near it needs to know:

* **ONE VERIFIER PER FORMAT, NOT A THIRD.** A `jwt` subject or actor token
  this realm did not sign, and every `saml2` / `saml1` one, goes through the
  grant's own `verify()` with `use: 'token-exchange'`. That option changes
  exactly what the exchange decides differently: the grant's on/off switch is
  skipped (an exchange is not the grant), the audience is
  `options.audienceCheck` (`oauth2.tokenExchangeAudience`, `STS-OAUTH-0796`),
  SAML's version is the declared type's (`samlVersion`, `0797`) and a SAML
  `Recipient` may also be one of `options.recipients`. Everything else — the
  declaration, the signature, the chain and revocation, the person-as-issuer
  rule, the lifetime ceiling — is the grant's, unchanged.
* **ONE HISTORY (rcbj).** The spend is the grant's `usedAssertions.claim()`,
  keyed as the grant keys it, `use: 'token-exchange'` only labelling the row.
  So an assertion spent at either door is refused at the other, and it is
  spent only when tokens are issued (`request`). SAML 1.1 is its own format,
  `saml11`, keyed by `AssertionID`.
* **SAML 1.1 IS READ INTO SAML 2.0's SHAPE** (`readSaml11()`), so `verify()`
  decides on one set of facts: the subject the same in every statement or
  none, the 1.1 bearer method, `AudienceRestrictionCondition` and
  `DoNotCacheCondition` as known conditions, no confirmation data (so the
  expiry is the `<Conditions>`'). It is reachable ONLY through the exchange:
  the grant still refuses a non-2.0 `Version` by name, as RFC 7522 says.
* **STRICT BY DEFAULT (rcbj).** `authorization-server` is the grant's
  audience rule, and S — the application the subject's token was issued for,
  which #186's policy needs — is then the exchanging client.
  `any-declared-relying-party` is TOKEN FORWARDING: S is the relying party the
  audience names, the subject's `aud` is that audience (so a self exchange is
  issued for it), and `consumedInput()` writes FORWARDED on the act. The
  setting's description carries the warning.
* **WHO MAY EXCHANGE IS #186's POLICY, NOTHING ELSE (rcbj).** No rule here
  ties an issuer to a client.
* **THE SUBJECT IS A PERSON WITH AN ENTRY.** `assertionSubject()` records the
  authentication as the grant does and asks `provisionedPerson()`; nobody is
  `STS-OAUTH-0798`. As the actor, the person is the actor and `act.sub` theirs.
* **DEVELOPMENT** keeps its unverified read of a `jwt` token that does not
  verify; a SAML token that does not verify is refused in both modes, as
  there is nothing to read unverified.

Tests: `tests/token_exchange_assertions.js` (in process, both modes) and
`tests/protocol/sts_token_exchange_assertions.js` (over HTTP).

## 3bp. WHAT THE REST OF THE CONFORMANCE SUITE FOUND (2026-09-24, #187)

#176's four FAPI plans were one job; #187 runs every other plan of the suite
that applies — OpenID Connect (the certification profiles, `oidcc-test-plan`
per client authentication and response mode, the four logout plans,
Identity Assurance), the FAPI variant matrix, Shared Signals, OpenID
Federation, OpenID4VCI and OpenID4VP — as five more jobs and a longer FAPI
table (`tests/CLAUDE.md`, *The other plans*). Each finding was a departure
from a specification and is fixed in EVERY mode unless the row says
otherwise; each carries its regression check.

**OAuth 2.0 and OpenID Connect** (`tests/oidcc_conformance_findings.js`,
`tests/protocol/sts_oidc_core.js`):
* **RFC 6749 section 6's client binding and scope check** lived behind RFC
  9700 mode (`oauth2_bcp.js`), as if they were that BCP's refinements; the
  suite's oidcc-refresh-token redeemed client 2's refresh token as client 1
  and was given tokens. `coreRefreshRefusal()` now refuses a DIFFERENT
  client's token (STS-OAUTH-0141) and a widened scope (0142) in every mode;
  a refresh naming NO client stays the mode's refusal (0140), since outside
  it there is nobody to compare.
* **RFC 6749 section 4.1.2's single-use code.** An identical repeat was
  answered with the same tokens outside the mode (the courtesy argued at 3a
  above). It is refused and what the code bought revoked in every mode
  (STS-OAUTH-0143); the courtesy survives as `oauth2.codeReplayIdempotent`,
  off by default, a documented weaker option. The test stacks leave it off.
  `tests/protocol/oauth2_sts_endpoints.js` asserts the refusal.
* **The hybrid flow's nonce.** OIDC Core 3.3.2.1 makes `nonce` REQUIRED for
  `code id_token` and `code id_token token` — this file said the hybrid flow
  kept it optional. STS-OAUTH-0562 now covers every response type that
  returns an ID Token from the authorization endpoint.
* **UserInfo's `updated_at`** is the entry's `modifyTimestamp`, and
  **`phone_number_verified`** is `false` beside a `phone_number` (nothing
  here verifies a telephone number, and Core 5.1 says "otherwise, false").
* **A `request_uri` is fetched through the federation outbound policy's TLS**
  (`federation.outboundCaFile`), so a host a private CA certifies can be
  verified; it used node's store alone.
* **Identity Assurance 1.0 section 5.7.4**: `value`/`values` on a claim
  INSIDE `verified_claims` were reported and not enforced; a claim that does
  not fulfil them is now omitted, and an element left with none omitted
  whole (`common/identity_assurance.ts`, `tests/identity_assurance.js` 3g–3i).
  rcbj's decision (2026-09-26), refining #127's answer 5, which had
  enforced them on the verification only; ordinary claims keep OIDC Core
  5.5.1's rule.
* **RP-Initiated Logout 1.0 section 2**: a `post_logout_redirect_uri`
  with neither an `id_token_hint` nor a `client_id` was followed in
  development (#118's acceptance of an unregistered address). Nothing
  confirms such an address, which is the section's MUST NOT, so it is not
  followed in any mode (STS-OAUTH-0785). A NAMED client that registered
  none still has development's leniency.
* **The OP iframe (Session Management, #121)** hashes with a SHA-256 of its
  own where Web Crypto is missing or its digest rejects — the suite's
  browser, HtmlUnit, has a `crypto.subtle` that rejects — so it answered
  `error` where it should have answered `unchanged`.
* **`oauth2.requestUriFragmentCheck`** (on by default): Core 6.2 gives the
  fragment as a cache-version signal and asks no OP to verify it; this OP
  verifies a SHA-256-shaped fragment as an integrity check, which the
  suite's request_uri modules (a fragment hashed from random bytes, the
  suite's own FIXME) cannot pass. The OpenID Connect realms turn it off;
  the default stays the stricter reading. rcbj's call whether to keep it.

**FAPI** (`tests/fapi_advanced_units.js`): under 1.0 Advanced, `code`
without JARM is `invalid_request` (the MODE is wrong, STS-OAUTH-0783, which
RFC 9126 section 2.3 answers at PAR), and a request naming no scope is
refused rather than given a default (STS-OAUTH-0784; RFC 6749 3.3 permits
either, and a signed request object carrying none is usually a client that
put scope outside it). Message Signing KEEPS JARM: section 5.4.1 has an AS
implementing response signing "require use of" it, so the plan's
`plain_response` variant is not run.

**Shared Signals** (`tests/protocol/sts_ssf_conformance.js`): a poll
stream's `delivery.endpoint_url` names its stream (`?stream_id=`); Add
Subject answers an empty 200 (8.1.3.2; remove stays 204);
`critical_subject_members` is omitted rather than `[]`.

**OpenID Federation** (`tests/oidcc_conformance_findings.js` section 4):
section 12.1.1.1's request object claims are asked of EVERY request object
from an automatically registered RP (STS-OIDFED-0067), not only the one
that registered it.

**OpenID4VCI**: the path-inserted `/.well-known/openid-credential-issuer`
and `/.well-known/jwt-vc-issuer` answer the realm whose issuer has that path
(they answered the default realm's, STS-VC-0095); `display` and `claims` sit
in `credential_metadata` (12.2.4); `invalid_nonce`,
`unknown_credential_configuration` and `unknown_credential_identifier` are
the final text's error codes (8.3.1.2); `nbf` and `exp` are rounded to the
hour (RFC 9901 10.1, batch unlinkability), and the signing-key grace grew
by the hour that rounding can add.

**HAIP (#229 in, 2026-09-26)**: the `x5c` of a credential, a Status List
Token and a signed OpenID4VP request leaves the trust anchor out (HAIP 1.0
sections 5, 6.1, 6.1.1), through `withoutAnchor` on those rows of
`common/jose_certificate_header.js` (`tests/jose_certificate_header.js`
C13b); every other token's chain still runs to the Root.

**OpenID4VCI response encryption** (HAIP's plan): the issuer encrypted a
Credential Response with RSA-OAEP-256 only and refused the EC P-256 key the
suite sends; it now takes ECDH-ES to an EC key on P-256, P-384 or P-521 and
advertises both, and honours section 8.2's `zip` DEF (raw DEFLATE before
encryption, advertised in `zip_values_supported`), which the plan's second
happy flow asks for (`oid4vc/vc_issuer.ts`, `common/crypto.js`
encryptJweCompact(), `tests/oidcc_conformance_findings.js` section 6).

**OpenID4VP**: the Verifier speaks `direct_post.jwt` (8.3.1, an ephemeral
ECDH-ES key per transaction named by the JWE kid, STS-VC-0096), and its
requests' `client_metadata` carries only section 5.1's parameters.

**What stays, and why** (each a known warning or a condition-keyed known
failure in its driver):
* `WarnOnUnusableJwksKeys`, and FAILURE conditions that check an algorithm
  list against the suite's JWS table (`ValidateRequestAuthenticationSigning
  AlgValuesSupported`, `VCIValidateProofSigningAlgValuesSupported`,
  `VCIValidateCredentialSigningAlgValuesSupported` (each configuration's
  own list since #664),
  `VP1FinalValidateVpFormatsSupportedInClientMetadata`, `ValidateServerJWKs`,
  and `VerifyNewJwksHasNewSigningKey`, which hands every key of the rotated
  JWKS to nimbus's parser and so fails `oidcc-server-rotate-keys` on an AKP
  key before comparing the rest):
  post-quantum keys and algorithms (SLH-DSA, composite ML-DSA) the suite does
  not know. rcbj on #176: PQC support over a clean run.
  **And every plan of those drivers also runs as a classical twin since
  2026-10-23** (rcbj), in a realm with `keys.postQuantumSigning` off, judged
  WITHOUT these entries — the proof that nothing but the suite's gap is
  behind them (`tests/CLAUDE.md`, *The classical twins*). The classical twin
  still publishes EdDSA (kty OKP, Ed25519 and Ed448). The same condition
  then reported `unknown key type 'OKP'` and stopped before the new-key
  check, and that one message was argued in the OpenID Connect ledger until
  #1292 turned EdDSA signing off by default (`keys.eddsaSigning`,
  `common/CLAUDE.md`): no realm publishes an OKP key unless it asks, the
  entry is gone, and the message is a finding again.
* `VerifyStatusListTokenSignatureUsingEmbeddedJwk`: outside HAIP the suite
  resolves a status list token's key only from a header `jwk`; this realm's
  names it by `kid` and carries its chain in `x5c`, which
  draft-ietf-oauth-status-list allows.
* The OpenID Federation Leaf's `ValidateAbsenceOfAuthorityHints`: the suite
  decides "is this the Trust Anchor" by string prefix, and a realm's URL
  begins with its Trust Anchor's.
* SSF: this service's own two event types in `events_supported`, and CAEP
  events about a session using a complex subject (the suite accepts it,
  openid/sharedsignals#351).
* `VCIValidateFormatOfCredentialConfigurationsInMetadata`: the ldp_vc
  configurations, a format the suite does not test.
* **Gone with #1292 (2026-11-03), rcbj: "make the default be whatever
  passes OIDC conformance"**: `VerifyScopesReturnedInUserInfoClaims` and
  `…InAuthorizationEndpointIdToken` (the five `profile` claims now have
  attributes, 3bg, and the job's person holds all fourteen), and
  `EnsureIdTokenDoesNotContainNonRequestedClaims` (`session_expiry` and
  `tenant` are in an ID Token only when its claims request names them, 3bi).
  Each of the three is a finding now.
* **Session Management's `oidcc-session-management-rp-initiated-logout`**:
  the suite's browser, HtmlUnit 4.17, checks `frame-ancestors` against the
  FRAMED document's own origin (it hands `Policy.allowsFrameAncestor()` its
  two origins the wrong way round), so it refuses to load the OP iframe
  framed from the suite's origin, which this OP lists. Shown by driving
  HtmlUnit directly: refused as served; with the OP's own origin added to
  the header it loads, runs the iframe's script and answers. Listing that
  origin here would mean taking it from the request (the suite reaches the
  OP as `sts:8081`), so the module is argued, and the iframe is held by
  `tests/session_management.js` and `tests/protocol/sts_session_management.js`.
  The job's browser entry for the suite's `session_verify` page stays, so
  the module runs once HtmlUnit is fixed.
* `ekyc-server-one-claim-with-random-value-omitted` /
  `ValidateVerifiedClaimsResponseAgainstSchema`: the module requires
  `verified_claims` to be absent from the ID Token (which passes, 5.7.4)
  and then schema-validates the UserInfo `verified_claims` the same
  omission removes — the suite contradicting itself.

* HAIP's `fapi2-security-profile-final-refresh-token`: the suite redeems
  the refresh token again with the attestation PoP it already spent, never
  harvesting the fresh `OAuth-Client-Attestation-Challenge` nor retrying on
  `use_attestation_challenge`; challenges are single use here (#229).
* HAIP's `fapi2-security-profile-final-attempt-reuse-authorization-code-
  after-one-second` warns in a development realm: the code's tokens are
  revoked, but development does not verify an access token at the
  OpenID4VCI endpoints (the root CLAUDE.md's non-goal; product does).
* OpenID4VP's Request Object payload carried a `typ` claim beside the
  header's (for the token registry's label); OpenID4VP defines no such
  parameter and the suite reported it, so the payload claim is gone and
  the registry is told the kind out of band (`tests/oid4vp_x509_client_id.js`
  1b2).

**Once not run, now run (2026-09-26)**: the HAIP issuer plan, whose every
wallet authenticates with `attest_jwt_client_auth` (#229, 3bm), and the
OpenID4VP verifier plan's `x509_san_dns` and `x509_hash` variants (#230).

## 3bm. OAUTH 2.0 ATTESTATION-BASED CLIENT AUTHENTICATION (2026-09-26, #229)

**draft-ietf-oauth-attestation-based-client-auth-11** (3 September 2026, the
latest revision when it was built), which the OpenID4VC High Assurance
Interoperability Profile calls Wallet Attestation and the OpenID Foundation's
HAIP issuer plan authenticates every wallet with. `client_attestation.ts` is a
library (rule 3) and its header is the design; this is what a maintainer
changing anything near it needs to know.

* **TWO METHODS, ONE PATH.** `attest_jwt_client_auth` (a Client Attestation
  PoP JWT) and `attest_jwt_client_auth_dpop` (the DPoP proof is the PoP,
  section 5.2) are `client_auth.js` methods like the other eight, so the RFC
  9700 policy, the observation, the role gate, product mode's confidential
  client rule and FAPI all treat them as they treat `private_key_jwt`. The
  credential is two HTTP header fields, so `verify()` hands the REQUEST over;
  `oauth2_bcp.js` passes the issuer identifier (the PoP's audience) and hands
  back the verifier's own OAuth error and status, since
  `use_attestation_challenge` and `use_fresh_attestation` are 400s, not 401s.
  `credentialOnFile()` is true for both: the trust is the realm's, not the
  entry's.
* **TRUST IS PER REALM, TWO SETTINGS, EMPTY BY DEFAULT.**
  `oauth2.clientAttestationTrustAnchors` (an `x5c` path to a configured
  anchor, `pki.verifyPathToAnchors()`, leaf never self-signed — HAIP 4.4.1)
  and `oauth2.clientAttestationTrustedKeys` (a JWKS, `kid` narrows). An
  attester vouches for a wallet PRODUCT, not one entry, which is why it is not
  an application attribute. With neither set the methods, the challenge
  endpoint and the section 8 lists are not advertised, and `POST
  /oauth2/challenge` answers 400. Asymmetric algorithms only, post-quantum
  included; a MAC attestation (section 12.2) is refused — there is no shared
  key to verify it with.
* **FRESHNESS: CHALLENGES REQUIRED BY DEFAULT, SINGLE-USE.** A challenge comes
  from `POST /oauth2/challenge` or from the `OAuth-Client-Attestation-Challenge`
  header this service puts on EVERY response to a request carrying an
  attestation (section 6.2, refusals included), which is what makes single use
  workable: the client always holds the one it was handed last. Issued ones are
  a persisted per-realm map (`oauth2.attestationChallenges`, keyed by each
  challenge's digest since #614, a cache-registry
  row, ejected by the scheduler, expiry checked at the read); spent ones and
  each PoP's `jti` go in `common/used_assertions.js` (new format
  `attestation-challenge`, new use `client-attestation-pop`, the PoP keyed by
  the instance key's JWK Thumbprint URI), reserved and kept only on a 2xx.
  The combined mode uses DPoP's own nonce and `jti` instead, and the challenge
  endpoint hands out a DPoP nonce too when `oauth2.dpopNonceRequired` is on.
* **ONE ANSWER PER REQUEST.** `verifyRequest()` keeps its promise on the
  request under a Symbol, `verifiedOnce()`'s reason: the token endpoint asks
  twice and a second verification would find the first one's `jti`.
* **THE COMBINED MODE NEEDS A DPoP PROOF THE ENDPOINT VERIFIED**, so it exists
  at the token and PAR endpoints only, which leave the proof's thumbprint on
  `req.stsDpopJkt`; the verifier never verifies a DPoP proof itself (its
  `jti` would be spent twice). Introspection, revocation and CIBA take the PoP
  mode. A client that DECLARED one method is held to that method's proof
  (`STS-OAUTH-0746`).
* **IN EVERY MODE, AFTER THE OBSERVATION** — `requestRefusal()` at the token and
  PAR endpoints, beside `mtls.declaredRefusal()` and for its reason: a client
  that declared attestation asked to be held to it. An attestation sent by any
  other client (section 7.6's additional signal) is verified where the realm
  trusts an attester and refused if it does not hold; where it trusts none it
  is ignored. Nothing is relaxed in development.
* **BINDINGS.** A refresh token minted on a verified attestation carries
  `attested_jkt` inside its JWE and the refresh grant requires an attestation
  of the same key (section 10.3, `STS-OAUTH-0748`). A push made under one
  records `attestedJkt`; the code minted from that `request_uri` (never from a
  query parameter) carries `attested_jkt` and is redeemed only by that
  instance (section 10.4, `0749`). CIBA's `auth_req_id` is not bound (a
  RECOMMENDED the draft leaves to the artifact).
* **`client_id` MAY BE ABSENT** (section 7.5): `clientFrom()` reads the
  attestation's `sub` unverified to choose the client, as it reads a client
  assertion's, and the verified `sub` must equal it.
* **FAPI 2.0 names mTLS and `private_key_jwt` only** (section 5.3.2.1 item 6);
  HAIP allows Wallet Attestation beneath it. `fapi.js`'s `allowedMethods()`
  adds the two only under a FAPI 2.0 profile with
  `oauth2.fapiAllowClientAttestation` on (off); FAPI 1.0 never.
* **NOT DONE, SAID**: a MAC-protected attestation; `jku`; the revocation of an
  attester's certificate or a Wallet Attestation's status list; the resource
  server half (section 7's RS side — this service's resources ask for none);
  challenge-endpoint rate limiting beyond the store's bound.

Codes `STS-OAUTH-0720`..`0751`. Tests: `tests/client_attestation.js` (in
process) and `tests/protocol/sts_client_attestation.js` (over HTTP).

## 3bo. THE REGISTERED DEVICE IN TOKENS: `device_id`, `urn:sts:acr:compliant-device` AND THE ISSUANCE POLICY (2026-09-26, #164 phase 6)

rcbj's decisions 3 and 8. `common/CLAUDE.md` covers where the device fact
comes from; this section covers what this directory does with it.

* **`device_id`** is a private claim in the ID Token, the access token and
  the introspection answer, from `deviceIdClaimFor()`.
  * **Which device:** the one the token request proved
    (`opts.registered_device`: DPoP `jkt`, client certificate, Native SSO
    secret), else the one the session's sign-in recognised.
  * **Up to date:** it is read again from the register
    (`device_recognition.current()`).
  * **Whose:** only the TOKEN SUBJECT'S OWN device: a person's, or an
    application's for its own `client_credentials` token. Somebody else's
    device is a policy fact, never a statement in this subject's token.
* **Its value is the subject rule's** (`pairwise_subjects.ts`'s
  `deviceIdFor()`), because a device id correlates exactly as a `sub` does:
  * **public:** the register's UUID, the `sub` of the `iss_sub` subject SSF
    names the device by, scoped by the same issuer as the token's `iss`;
  * **pairwise:** HMAC over realm, sector and id under the pairwise secret
    with a label of its own. A client with no sector gets nothing, rather
    than being refused.
  * **ephemeral:** nothing, since a stable device id would link every
    authentication made on that device.
  * **an application's device:** its UUID to everyone, because section 8's
    concern is End-Users.

  SSF follows the same rule: `ssf.ts`'s `subjectForReceiver()` rewrites
  the complex subject's `device` for a pairwise stream owner, and drops it
  for an ephemeral one.
* **What the specifications allow.**
  * RFC 9068 section 2.2 permits claims beyond its own, and a resource
    server ignores one it does not know.
  * FAPI 1.0 and 2.0 constrain what is signed and how, not extra claims.
  * It is in `claims_supported`, which lists what the protocol itself
    puts in an ID Token, as `tenant` and `session_expiry` are.
  * #176's note about listed claims no attribute answers does not apply:
    this one is answered whenever a device is recognised, and a claims
    request for it otherwise gets section 5.5's absence.
* **Not in UserInfo.** It describes the AUTHENTICATION, as `acr`, `amr`
  and `sid` do, and UserInfo returns claims about the End-User. A resource
  server calling UserInfo already holds an access token that states it.
* **`cnf` is unchanged, and it already names the device key when that key
  is the binding key.** A DPoP `jkt` is the device JWK's RFC 7638
  thumbprint, and a certificate's `x5t#S256` is the certificate the device
  was recognised by. No second confirmation is added.
  `tests/protocol/sts_devices.js` 14 holds `device_id` and `cnf.jkt` to
  the same key.
* **`urn:sts:acr:compliant-device`** is in `step_up.ts`
  (`COMPLIANT_DEVICE`, `compliantDeviceOf()`) and in
  `acr_values_supported` after the ladder.
  * **What meets it:** an authentication (at least `1`) whose latest event
    recognised the person's own device, compliant and not compromised, and
    attested where `devices.compliantDeviceAttested` says so. The device is
    read as it stands now.
  * **It is NOT a rung.** It says where the authentication came from, not
    how many factors it had, so it neither meets nor is met by `mfa`.
  * **The sign-in screen cannot produce it.** It is not "producible", so a
    request for it forces no factor: the person signs in once more,
    possibly from the device. A return that still does not meet it is
    `unmet_authentication_requirements`.
  * **A token that met it carries it as `acr`** (section 5). A resource
    server asking for it again is therefore answered by the token itself.
* **`checkIssuance()` passes `opts.registered_device` to the gate** where
  the token request proved a device. Otherwise the gate reads the session's
  device. `xacml/CLAUDE.md` covers the two device rules.

## 3cp. `phr` AND `phrh`: OPENID CONNECT EAP ACR VALUES 1.0, REQUESTED AND ASSERTED (2026-10-19, #723)

A relying party could not ask for a phishing-resistant sign-in or tell from a
token that it got one. EAP ACR Values 1.0 section 2 has two context classes
for it. `common/phishing_resistance.ts` says what earns which
(`common/CLAUDE.md` 3cp). This section covers what `step_up.ts` does with
them.

* **Requested through 3an's machinery, unchanged**: `acr_values`, an
  essential `acr` claims request, a client's `default_acr_values`
  (`oauthDefaultAcrValues`, which is the per-application requirement), and a
  detail type's required acr.
* **A SESSION meets them by its evidence; a TOKEN only by carrying one as
  its `acr`**, and `phrh` states `phr`. This is the behaviour change for a
  resource server: `mfa` with `amr` `hwk` used to meet `phr`. That was the
  dishonest half, because a wallet sets `hwk` too and a synced passkey after a
  password was `phrh`.
* **NOT RUNGS.** `mfa` does not meet them (two phishable factors are still
  phishable), and they do not meet `mfa` (a passkey alone is `acr "1"`). A
  token carrying one meets `0` and `1` (`hadLevelOf()`).
* **THE SCREEN**: a request whose every producible value is an EAP class
  demands `screenDemand('key')`: a security key, alone or as the step after a
  password. `phr mfa` demands nothing in common, by the intersection rule.
  `hwk` keeps password-plus-key.
* **THE REFUSALS**, on the return leg or under the round-trip marker, are
  `unmet_authentication_requirements`:
  * `STS-OAUTH-0970` when nothing phishing-resistant happened;
  * `STS-OAUTH-0971` for `phrh` on a sign-in that earned only `phr`. Its
    description says why (backup-eligible, attestation not trusted, a
    certificate), from `hardwareShortfallOf()`.
  
  A person with no key under `phr` is offered the enrolment as before. The key
  enrolled earns nothing in that act, so that sign-in is refused once and the
  next one, an assertion, is `phr`. EAP section 4 is the reason, and it is a
  decision put to rcbj on #723.
* **WHAT THE TOKEN SAYS** is the value requested and met (3an's decision 3).
  A detail type's required `phr` on a passkey session is now carried as the
  token's `acr` when the session's own `1` would not state it, so the token
  endpoint's detail check meets it (`assessSession()`).
* **Published**: `acr_values_supported` is `0, 1, mfa, phr, phrh,
  urn:sts:acr:compliant-device`.
* **Nothing asked, nothing changes**: `acr` stays `"1"` or `"mfa"`.
* **The operator's floor** is the issuance policy's, not this module's
  (`xacml/CLAUDE.md`).
* **Not done**: SAML `AuthnContextClassRef` and WS-Federation `wauth` keep
  their own tables. GNAP interaction is not covered. `allowCredentials` is not
  narrowed to keys that could earn `phrh`.

`tests/eap_acr_values.js` holds it.

## OPENID CONNECT CORE, READ AGAINST THE CODE (2026-09-22, #118)

The review on #45 found Core bugs that no test had asked about. What changed, and
the decisions rcbj made on #118:

* **`at_hash` / `c_hash` use the hash of the ID Token's own `alg`** (sections
  3.1.3.6 and 3.3.2.11). It was SHA-256 whatever the alg, so a client that
  registered RS384, PS512, ES512 or EdDSA got hashes it could not validate.
  `idToken()` now fixes the alg first. The table lives in `common/crypto.js`'s
  `idTokenHashFor()`, following the rule that crypto code lives there. Where Core
  names no hash, the choice is the same security level: Ed25519 SHA-512;
  ML-DSA-44/65/87 SHA-256/384/512; SLH-DSA-128s SHA-256; a composite uses its
  traditional half (Ed448: SHAKE256/114).
* **Errors go where the success would have gone.** `usesFragment()` is the one
  answer for every redirect, `fail()` and the interstitial's link included: the
  query for `code` alone, the fragment for every token-bearing type (Multiple
  Response Types section 2.1). An explicit `query` for a token-bearing type is
  overridden; refusing it instead, and `response_type=none`, are #125.
* **`POST /oauth2/authorize`** (and `/:as/…`): a form body becomes `req.query`
  before anything reads it. A non-form POST is a 400 (`STS-OAUTH-0564`).
* **Core's request rules, in every mode**, in `vetAuthorizationRequest()` so that
  PAR asks them too:
  * `openid` is required for an ID Token (`invalid_scope`);
  * no scope defaults to `openid` any more;
  * `prompt=none` must be alone;
  * implicit flow: `nonce` is required, and an `http` non-loopback redirect is
    refused (a 400 on this server, never redirected).
* **Development relaxations that were Core MUSTs are enforced in every mode**
  (rcbj):
  * the code is bound to its client, and `redirect_uri` is required at the token
    endpoint (`checkCodeBinding()` in `oauth2_bcp.js`);
  * exact redirect-URI matching applies to any client with redirect URIs **of
    its own** (`STS-OAUTH-0569`);
  * `token_endpoint_auth_signing_alg` is checked on the assertion's header before
    anything else (`STS-OAUTH-0570`).

  **A client_id with nothing registered keeps development's acceptance**:
  rcbj's decision, because the debugger and the suite live on unregistered
  clients, and product refuses those anyway.
* **`id_token_hint`** is verified asynchronously in `withIdTokenHint()`, after
  a request object is resolved. Its verdict is acted on once the redirect_uri
  is vetted:
  * a hint that does not verify: `invalid_request`;
  * a different person signed in under `prompt=none`: `login_required`;
  * a different person otherwise: the person signs in again, marked
    `hint_prompted=1` so that a second mismatch refuses instead of looping.

  An expired hint is still a hint. An encrypted one is refused by name.
* **`select_account`** is the sign-in screen, where whoever signs in is the
  account selected — with `authn.multipleAccounts` off. **On (#561) it is
  the account picker** (`beginAuthentication({ accountChoice: 'always' })`),
  `prompt=login` is `accountChoice: 'never'`, `login_hint` and a verified
  `id_token_hint`'s `sub` and `sid` go to `authn.hintAccount()` before
  `sessionOf()`, and `prompt=none` from a browser whose accounts nothing in
  the request chooses between is answered `account_selection_required`
  (section 3.1.2.6, `STS-OAUTH-0960`). The consent screen resumes the
  authorization request with `authn.accountTicketFor()`, so it acts as the
  account that consented. `authn/CLAUDE.md`, *Several signed-in accounts in
  one browser*, argues all of it. **An essential `acr` in a claims request**
  is a step-up requirement: `step_up.ts`'s `essentialAcrValuesOf()`.
* **A forced second sign-in says why (#1302)**: where a person WITH a
  session is sent to sign in because of `prompt=login`, or because the
  session is older than `max_age` (the request's, or `default_max_age`,
  or, for the console, the portal and the reports application, the shorter
  of `oauth2.maxAuthAgeS` and `authn.sessionLifetimeS` even when the
  request sends none, #825),
  `beginAuthentication()` is given `reauthentication: 'prompt_login'` or
  `'max_age'`, and the sign-in screen draws one line for it
  (`authn/CLAUDE.md`, *Why a second sign-in*). Nothing for a first sign-in,
  `select_account`, a hint naming somebody else or an unmet `acr`. Wording
  only: who is sent to sign in is decided exactly as before. The OpenID
  Foundation's `oidcc-prompt-login` and `oidcc-max-age-1` ask the reviewer to
  see the person "asked to login for a second time".
* **No `redirect_uri` at all is told apart from an empty one (#1302)**: the
  400 page and JSON (`invalid_request`, `STS-OAUTH-0160`) say "This
  authorization request has no redirect_uri, and one is required: without it
  there is nowhere to send the response." for an absent parameter
  (`oidcc-ensure-redirect-uri-in-authorization-request`), and keep "A valid
  absolute redirect_uri is required." for `redirect_uri=`; a malformed one is
  the validator's (`0159`), as it was.
* **`offline_access`** (section 11): `offlineAccessScope()` strips it without a
  code, and without `prompt=consent` or a recorded consent to it. **A refresh
  token without it is online**: it carries `sid` inside its JWE, and the refresh
  grant refuses it once `authn.sessionEnded()` says that session has ended
  (`STS-OAUTH-0568`).
  * A recorded consent counts whether `oauth2.consentRequired` is on or not:
    it is a fact about the grant, and the setting only decides whether a
    missing one is asked for.
  * **The hosted surfaces ask for it and hold it** through their seeded
    `oauthGlobalConsent`. `oidc_rp.ts` keeps a console or portal session
    alive after the sign-on session RUNS OUT, which is section 11's
    definition. It is the register's consent, so an operator who removes the
    value gets online tokens back.
  * **A sign-out still revokes the surfaces' tokens.** It is the one exception
    to the offline exemption in `authn.ts`'s sign-out revocation
    (`applications.HOSTED_SURFACE_CLIENT_IDS`), because the relying-party
    session holding each token ends in the same cascade.
* **Scope claims (section 5.4)**:
  * all four scopes are supported; `address` and `phone` are answered from the
    directory by the claim catalogue;
  * the ID Token carries them only for `response_type=id_token`
    (`scopeClaimsOf()`);
  * no more `typ: 'ID'` claim, and no invented `auth_time`.
* **Pairwise subjects (section 8)**: `pairwise_subjects.ts`.
  * The value is an HMAC under the `oidc-pairwise` cluster secret over realm,
    sector and local `sub`.
  * The sector is the host of `sector_identifier_uri`, or the one host all the
    redirect URIs share.
  * `sector_identifier_uri` is fetched at registration through
    `federation_http.fetchPublished()`, and is the seventh outbound request.
  * The ID Token, UserInfo and the Logout Tokens (`noteClient()`) all name the
    pairwise `sub`. The access token keeps the public one, because UserInfo
    looks the person up by it.
* **A stored `oauthSubjectType` has ONE reading**, `subjectTypeReading()` in
  `common/applications.js`, which `clientConfigOf()` answers as `subject_type`
  and `subject_type_known`. No reader looks at the attribute itself.
  * Nothing or white space is `public`; `public` is taken in any case, since a
    client that spells it so is served correctly; `pairwise` and `ephemeral` are
    taken as they are spelt. Anything else is NOT KNOWN, and `subject_type` is
    then the value held, so nothing takes it for `pairwise`: that would change
    the `sub` its people are known by.
  * **Several values are judged by what they MEAN** (`meantTypes()`): `public`
    beside `Public` or an empty one is `public`, known and not warned of.
    Values that mean different types are NOT KNOWN: `recordFromAttributes()`
    keeps them all on the record, `subject_type` is what the FIRST says (what
    the client was told, for `toldSubject()`), and a write of another attribute
    writes them back.
  * **A value under an attribute option (`oauthSubjectType;binary`) counts as
    one**, after the attribute's own (`optionedSubjectTypes()`), so
    `pairwise` there beside nothing is not known: the client was told public.
    No write stores one, and the registry's next write of the entry drops it.
  * `STS-REG-0396` names the application once per value, realm and process, and
    again if the value comes back after the client was read as known
    (`common/said_once.ts`). It is bounded (`MAX_SUBJECT_TYPE_WARNINGS`) and has
    no timer.
  * **A client whose type is not known is issued nothing about a person**
    (`pairwise_subjects.issuanceRefusal()`, `STS-OAUTH-1133`), as a pairwise
    client with no sector is not. The authorization endpoint and PAR ask it once
    the redirect URI is validated; the token endpoint before a grant spends
    anything; the device and CIBA requests, a CIBA push, UserInfo and the groups
    endpoint ask it too, and so do GNAP (`gnap/CLAUDE.md`) and the two
    OpenID4VCI credential endpoints (`vc_issuer.ts`'s `refusesUntyped()`,
    before a `c_nonce` or a deferred transaction is spent);
    `accessTokenAsync()` and `subjectFor()` hold it behind them.
  * **A `client_credentials` token about the client itself is issued**
    (`untypedRefusal()`), because it tells no `sub` of anybody. It is minted
    from the `client_id`: no lookup by that name, which a person may have too,
    no device, no ID Token whatever the scope. It carries what an administrator
    selected for access tokens like any other token, and in development mode a
    selected directory attribute has an invented value, which is nobody's. One
    that carries anything of
    `NAMES_A_PERSON` is refused, and so is an agent's client, whose token may
    stand on a person's delegation. Every endpoint above still refuses the
    client, so this token opens none of them. No assertion grant is about a
    client: each needs a person or is an agent's.
  * **The authorization code and refresh grants ask it after their replay and
    end-of-grant checks**, which revoke. A code is spent at its presentation
    whatever the outcome (#424), except where `oauth2.codeReplayIdempotent` is
    in force: a first redemption refused there does not spend it. A refresh
    token is not spent, and is good again once the client is corrected. **A
    repeated redemption** (`oauth2.codeReplayIdempotent`) asks it before the
    stored answer is given again, and after every check there that revokes.
  * **What ends access does not ask it**: revocation, sign-out (a Logout Token
    names the `sub` recorded at the sign-in), Shared Signals events (all but
    the three that only announce access, `ssf/CLAUDE.md`), and the
    Provider Commands `suspend`, `archive`, `delete` and `invalidate`, which use
    `toldSubject()`: `subjectFor()` without the question. The other commands are
    not sent.
  * **Introspection answers as before**: its caller is a resource server, the
    token already says what is answered, and `active: false` would be a
    revocation. UserInfo does not: it tells the client a `sub` and claims now.
  * `tests/application_subject_type_read.js`.
* **UserInfo takes the token in a form body** (RFC 6750 section 2.2,
  `presentedAccessToken(…, { formBody: true })`). Both places at once is refused.

Left for their own tickets:
* ~~Session Management's `check_session_iframe`: #121.~~ Built (3ax).
* ~~Aggregated and distributed claims: #147.~~ Built (3bh).
* Self-Issued OP: #129.
* `value`/`values` enforcement for claims other than `acr`.

## OAUTH GRANTS ON CAEP (#239, #240, 2026-09-26)

**A REVOKED GRANT IS A `session-revoked` ABOUT THE GRANT.** The design is in
`oauth_grant_signals.ts`'s header and the receiver's view is in
`docs/v1.3.x/caep-events.md`. What reaches outside that file:

* **The grant is named when a token is issued, not when it is revoked.**
  `issuanceContext()` states `grantId` and `grantRefresh` into `signJwt()`'s
  context, the way it states `setId`. `grantId` is the Grant Management
  `grant_id`, else the refresh-token family, else the token response.
  - The family has to be known before the ACCESS token is signed, so
    `tokenSet()` now picks the refresh token's `jti` and its family
    (`bcp.familyForIssuance()`) first. It hands both to `refreshToken()` as
    `refresh_jti` and `grant_family`.
  - The family a refresh token carries in its `refresh_family` claim is
    unchanged.
* **Every `stats.revoke()` / `stats.revokeWhere()` at an OAuth door states its
  act as a third argument.** The argument is `{ initiatingEntity }` (and
  `replay` for the code and refresh replays), or `{ superseded: true }` for
  rotation and a refused refresh whose Grant Management generation moved on.
  - `consent.revokeIssuedUnder()`, `GrantManagement.revokeIssued()` and
    `logout.terminate()`'s `initiatingEntity` option carry it through.
  - `tests/oauth_grant_signals.js` section C fails any door written without
    one. An unstated one is reported as `system`, which none of them is.
  - **The one door that states nothing on purpose is `authn.dropSession()`'s
    revocation of a session's online refresh tokens.** The sign-out's own
    initiating entity is decided in `authn/`, and until it is explicit there
    (#242) the grants it ends say `system`.
* **CIBA's tokens are issued ON the approving sign-on session** (#239's
  related defect). The portal records the session on the approval
  (`ciba.answer()`'s `facts.sessionId`), and both the poll's issue and the
  push's `cibaPushTokens()` pass it as `session_id`. That was already the RFC
  8628 device flow's arrangement. So `dropSession()`'s revocation of a
  session's online refresh tokens now reaches them, and the ID Token carries
  `sid` where front- or back-channel logout is on.
* **Three doors call `authn.notePresented()`** (#240):
  - the CIBA approval (`portal/portal_ciba.ts`, on approve only);
  - the Native SSO exchange (`nativeSsoExchange()`, after the issue);
  - the pre-authorized OpenID4VCI offer made for the signed-in person
    (`oid4vc/vc_offers.ts`).

  Each honours an existing sign-on session for a client it was not made for,
  with no new authentication, which is what the event means.
  `tests/caep_presented_every_protocol.js` holds all three.
* **The Native SSO `device_secret` is not a token in the revocation set.** Its
  revocation and a device's removal send `credential-change` through the
  device register (#164 phase 4) and are not a grant's end here.

`tests/protocol/sts_caep_oauth_grants.js` drives the whole of it over HTTP.

## THE ACCESS-TOKEN STATUS LIST (#432 phase 2, lane p2b, 2026-10-03)

A resource server that checks an access token ON ITS OWN could not see a
revocation: RFC 9068 and RFC 9767 section 6.3 leave it introspection. Every
RFC 9068 access token now carries draft-ietf-oauth-status-list section 6.1's
`status: { status_list: { idx, uri } }`, and so do GNAP's `jwt-signed` and
`jwt-encrypted` tokens — ONE list per realm for both protocols (rcbj's
decision 4). `access_token_status.ts`'s header argues the list; what a reader
of THIS directory needs:

* **`accessToken()` stays synchronous; the index is reserved before it.**
  Claiming an index is a cluster claim, and four callers read
  `accessToken()`'s answer synchronously (the API explorer and the in-process
  tests among them). So `reserveAccessToken()` mints the `jti`, claims the
  index for it and hands both in `opts` (`access_jti`, `status_ref`), and
  `accessTokenAsync()` is reserve-then-mint. `tokenSet()` and the
  authorization endpoint's implicit and hybrid responses use it, and the API
  explorer became asynchronous for it. A caller that still calls
  `accessToken()` bare gets `allocateInProcess()` — answered only where no
  shared claims table exists — and otherwise a refusal (`STS-OAUTH-0820`)
  rather than a token on an index no other node was asked about. A token that
  cannot get an index is not minted (`STS-OAUTH-0816` store, `0817` full).
* **Indexes come from a LEASED BLOCK since 2026-10-21 (#820)**, not one
  claim each: a process claims a block of 1024 with one cluster claim and
  hands them out itself, skipping an index whose entry is live. A block is
  handed out from for five minutes and its lease outlives that by the
  longest token it served plus the skew, so it is free again only when
  every token from it has expired; a token that would outlive the lease gets
  a block of its own; every allocation goes through a block. The header of
  `access_token_status.ts` argues it.
* **A restart releases the blocks its own origin still holds (#884)**, at
  `service_state.start()`, and `oauth2.access-token-block-reap` releases a
  block whose holder has gone. An index is not returned until its status
  row has committed under that block claim's fence lock, and a new lessee
  skips an index whose row is already in the store. The header of
  `access_token_status.ts` argues it.
* **One commit per response, not per token (#884's review, 2026-11-13).**
  Only the first index of a new block waits for its own commit. A later
  index of that proven block, while this process's origin claim is fresh,
  hands its check to the response's commit
  (`cluster_barrier.deferUntilCommitted()`), so a rotating refresh is one
  synchronous commit again (#886); a row the flush dropped refuses that
  response 503 (`STS-CLUSTER-0166`, `STS-OAUTH-1010`) and the next token
  takes a fresh block. The reap job counts an origin claim lapsed for less
  than `cluster_claims.ORIGIN_LAPSE_GRACE_MS` (90 s) as live, so a late
  renewal no longer costs a live holder its block.
* **The packed list is cached per realm, for this process (#885).** A
  publication reuses the compressed bytes until this process's invalid-bit
  generation for the realm moves, or the earliest INVALID bit's expiry has
  passed. The signed token is still made again at half the ttl, from those
  bytes. A refresh token or an ID token does not move the generation. The
  header of `access_token_status.ts` argues it.
* **The row's expiry is the configured lifetime**, not the FAPI-capped one
  (#138 only shortens it): a row outliving its token costs an index for a few
  minutes, never a wrong bit.
* **The bit is computed** from `admin_stats.isRevoked()`, which every OAuth
  door that revokes already writes, and is never written by a door. A
  revocation the register forgets at `oauth2.maxRevokedJtis` reads VALID
  again here exactly as it does at introspection — one answer.
* **One list per realm means one URI per realm**: a named authorization
  server's token names the realm's list (`realmBaseOf()` strips nothing; it
  rebuilds the realm base from the pinned public base or the base's origin and
  the AMBIENT prefix, so a CIBA push from the scheduler needs no request).
  `status_list_aggregation_endpoint` in every authorization server's metadata
  (section 9.1) is therefore the realm's aggregation, under `base` and not
  `at`.
* **`status` is a reserved claim** (`admin_stats.js`'s `RESERVED_JWT_CLAIMS`):
  a configured one would point every token at a list somebody chose.
* **The path is neutral**, `/status-lists/access-tokens`, because half of
  what it describes is GNAP's. Signed with the realm's RS256 `access-token`
  key (section 11.3: the key the tokens are signed with by default); `ttl`
  `oauth2.accessTokenStatusListTtlS` (60 s — a revoked access token is in use
  now, where the credential lists say 300), `exp`
  `oauth2.accessTokenStatusListLifetimeS`.

Tests: `tests/access_token_status.js` (in process) and
`tests/protocol/sts_access_token_status.js` (the OAuth half over HTTP, the
list verified and read by the job's own code); GNAP's half is
`tests/protocol/sts_gnap_rs.js` section 8.

## 3ca. FAPI 2.0 HTTP SIGNATURES AT THE RESOURCE SERVERS (2026-10-05, #178)

`http_signatures.ts` holds the policy and `common/crypto.js` section 14 the
mechanism: RFC 9421 and RFC 9530, moved there out of `gnap/` in the same
change. The specification of record is the OpenID Foundation's *FAPI 2.0 Http
Signatures*, **draft of 26 June 2026**, cited by date.

**rcbj's four decisions (2026-10-05):**

1. **The switch is a setting of its own**, `oauth2.httpSignatures`
   (`off` | `sign-responses` | `require-requests`, default `off`), plus a
   client flag, `oauthHttpSignedRequests`. It is not a value of `oauth2.fapi`,
   because the draft says nothing about adoption.
2. **Responses are signed with the realm's current signer**, the key the JWKS
   publishes under the `alg` that `oauth2.httpSignatureResponseAlg` names
   (`ES256` by default; ML-DSA offered). RSA is not offered: its JWK says
   RS256, and RFC 9421 section 3.3.7 sends no `alg` parameter for a JWS name,
   so the JWK's `alg` is the only way a client learns the algorithm.
3. **The code lives in `common/`**: `crypto.js` section 14, and
   `structured_fields.ts` for RFC 8941.
4. **It applies at every resource server**, because they share one door,
   `dpop.presentedAccessToken()`, and it is asked last there.

**What is not obvious from the code:**

* **A present `fapi-2-request` signature is verified whatever the setting
  says.** The setting decides only whether an unsigned request is refused and
  whether responses are signed. A response is signed when the setting is not
  `off`, when the client set the flag, or when the request carried a verified
  signature.
* **The signer is armed on `req.res`, not on the response the check was
  handed.** SCIM and Shared Signals hand `presentedAccessToken()` a
  recording stand-in, so a refusal goes there and is translated, while the
  real response is still signed. `tests/fapi_http_signatures.js` holds that.
* **The target URI is `baseUrlOf()`'s origin plus `req.originalUrl`**, never
  `req.url`. The realm middleware and SCIM's mounted router both rewrite
  `req.url`, and the client signed the whole URI.
* **The keys come from the token's client.** The key is read from the
  `client_id` (or `azp`) of the access token that was accepted, through
  `assertion_grant.keysForParty()`. A `jwks_uri` client's keys are fetched on
  arrival by `keyPrefetch()`, which `oauth2.ts` registers beside
  `dpop.proofClaims()`, because the check itself is synchronous. The prefetch
  reads the token unverified and decides nothing.
* **Where the draft and RFC 9421 differ.** Covering a request's Signature
  and Signature-Input by `;req;key` is RFC 9421's NOT RECOMMENDED and the
  draft's "shall". Both are done: the members, AND every component the
  request signature covered, which is what section 2.4 recommends instead.
* **A response that cannot be signed goes out unsigned**, under
  STS-OAUTH-0942. That happens when no key exists for the algorithm, or when
  the response began writing before it ended. A client that requires a
  signature refuses the response, which is the draft's own answer.
* **No registration metadata.** The draft defines none, so the client flag
  is written through the console, `/admin-api` or LDAP, never by RFC 7591.

Tests: `tests/http_signatures.js` (the mechanism, RFC 9421's vectors including
section 2.4's), `tests/fapi_http_signatures.js` (this policy, section by
section), `tests/protocol/sts_fapi_http_signatures.js` (`local: true`, over
HTTP with its own RFC 9421 signer and verifier).

## 3cb. THE ADMIN CONSOLE AS A PUBLIC CLIENT (#446, 2026-10-05)

The console is becoming a static application in the browser that calls
`/admin-api` with the signed-in person's own token: a PUBLIC client, where it
was a confidential relying party run by this process (`common/oidc_rp.ts`).
rcbj reversed #444's D9 for the console on the condition that its tokens are
bound to a key the browser cannot export. Two rules follow. Both are about
that ONE client and neither is a setting.

**UNTIL THE CUTOVER NEITHER APPLIES.** The seeded `sts-admin-console` entry
still declares `private_key_jwt`. Each rule tests the client's id AND its
declared method (`none`), so the confidential console, the portal and every
other client are untouched, and the API explorer's unbound token still works.

* **DPoP IS MANDATORY FOR IT** (`sender_constraints.js`:
  `DPOP_BOUND_PUBLIC_CLIENTS`, `dpopBoundPublicClient()`).
  * The token endpoint refuses a request from it with no DPoP proof
    (`publicClientIssuanceRefusal()`, `STS-OAUTH-0943`, `invalid_dpop_proof`).
    The check is in `tokenGrant()`'s `issue()` closure, which every grant
    mints through, beside the role gate and #34's two settings.
  * Its refresh token needs no new rule: RFC 9449 section 5 already binds a
    public client's refresh token to the proof's key.
  * A resource refuses an UNBOUND access token issued to it
    (`accessTokenRefusal({ clientBound })`, `STS-OAUTH-0944`). `/admin-api`'s
    gate passes `clientBound`, reading the client's entry in the realm that
    issued the token, and only for a client the list names. A BOUND token
    presented without its proof was already refused by every resource.
  * `oauth2.accessTokenRequireDpop` and `oauth2.refreshTokenRequireDpop` stay
    the realm's own question for everybody else (rule 3ao) — at `/admin-api`
    the question of the realm that issued the token (#28).
* **IT IS THE ONE PUBLIC CLIENT A CONFIDENTIAL-ONLY FAPI PROFILE ALLOWS**
  (`fapi.js`: `PUBLIC_CLIENT_EXEMPT`, `publicClientExempt()`).
  `clientAuthenticationRefusal(method, clientId)` lets it past at the token
  and PAR endpoints; the CIBA endpoint passes no client and so exempts
  nobody. FAPI 1.0 Advanced and FAPI 2.0 support no public client, and
  refusing it would leave such a realm with no console. **The console does
  not conform to the profile there**: the two requirement rows
  (`no-public-clients`, `confidential-only`) say so, and so do
  `docs/v1.3.x/oauth-security.md` and `docs/v1.3.x/spec-departures.md`. This qualifies 3av's
  *the hosted surfaces conforming*: the portal still does.

**THE PORTAL JOINED BOTH LISTS ON #568 (2026-10-12)**: rcbj's decision made
it the console's pattern — a static application, the public client
`sts-user-portal`, every token DPoP-bound and audienced to `/account-api` —
where it had kept #444's backend-for-frontend. Same two rules, same
condition (its id AND its declared method `none`), and the same honesty: in a
realm with a confidential-only FAPI profile the portal does not conform
either, and the requirement rows say so. `tests/sender_constraints.js` and
`tests/fapi2_units.js` hold both lists to "the console and the portal,
nothing else".

**AND UNDER A FAPI PROFILE THEY SIGN IN AT ALL (#568)**, which needed seven
more pieces, each found by running the FAPI jobs with the static portal (the
last three on 2026-10-12, `9ee610e7`):

* **PAR (RFC 9126)** where the metadata requires it (FAPI 2.0): the runtimes
  push from the browser (`common/web_spa_client.ts`,
  `authorizationRequestUrl()`), with NO DPoP proof on the push — one there
  binds the code to a key the callback's page load does not hold — and
  FAPI 2.0's *a push authenticates its client* (`parAuthenticationRefusal`)
  exempts the two clients, which have nothing to authenticate with.
* **The advertised-method check** at the token and PAR endpoints
  (`token_endpoint_auth_methods_supported`, STS-OAUTH-0198) exempts them:
  the profile advertises no `none`, so without it the confidential-only
  exemption exempted nothing.
* **The signed request object** a profile requires (FAPI 1.0 Advanced, 2.0
  Message Signing) is not required of them — `request_object.ts`'s
  `signedRequired(client, profile, clientId)`, the one reading every path
  asks: they hold no key to sign one with. An operator's
  `oauth2.requireSignedRequestObject` or the entry's own flag still binds
  them. The requirement rows say so.
* **JARM** where the realm offers only JWT-secured response modes (2.0
  Message Signing): requested, and verified in the browser
  (`openAuthorizationResponse()`: the signature against the realm's JWKS with
  WebCrypto, `iss`, `aud`, `exp`) before its code is believed.
* **A `nonce` on every OpenID request.** FAPI 1.0 refuses an `openid`
  request without one (STS-OAUTH-0575), and neither runtime sent one. Both
  now send `nonce = base64url(SHA-256('nonce:' + PKCE verifier))`
  (`SpaClient.nonceFor()` in `common/web_spa_client.ts`), so nothing extra
  has to cross the redirect, and refuse an ID Token that does not carry it
  (`nonceMatches()`) — the console's re-sign-in popup included. The two test
  helpers (`tests/protocol/console_signin.js`, `portal_signin.js`) derive
  the same value.
* **No `query` response mode under FAPI 1.0 Advanced.** An Advanced realm
  still advertised `query`, so a runtime reading discovery asked for plain
  `code` without JARM and was refused (STS-OAUTH-0783).
  `fapi.applyToMetadata()` drops `query` from `response_modes_supported`
  whenever the profile is `1-advanced`, which leaves the JWT-secured modes.
* **`oauth2.fapiRequireMtls` exempts them, DPoP-bound.** The setting makes
  the sender constraint mTLS only (FAPI 1.0's wording), and a browser has no
  client certificate to present, so the portal's sign-in was refused
  (STS-OAUTH-0583). `fapi.senderConstraintRefusal(binding, clientId,
  method)` lets `publicClientExempt()`'s two clients through when — and only
  when — the token is DPoP-bound and they authenticated with `none`; an
  unbound token is still refused and no other client is affected
  (`tests/fapi_advanced_units.js`). The `sender-constrained` requirement row
  (FAPI 1.0 Advanced 5.2.2 items 5-6) says so: under the setting these two
  clients do not conform either.

**THE BOOTSTRAP ADMINISTRATOR'S CLAIM (#103) IS MADE AT ISSUANCE**, by
`issueAuthorizationResponse()` calling `rolePermissions.noteConsoleSignIn()`
before it narrows the gated scopes, with the session's `amr` and
`authn.latestAuthorityOf()`. `common/CLAUDE.md` (beside *A role authorizes
permissions*) argues it. It changes nothing today: the server-rendered
console's flow asks for no admin scope.

**NOT DONE YET, AND OWED BEFORE THE CUTOVER**: the seed itself (the entry
becoming `none`), the sign-in the browser runs (authorization code, PKCE, a
WebCrypto key), and the registration-time check for the seeded row.

`tests/console_public_client.js` holds the rule end to end, with the entry
declared public in a child process.

## A CLIENT NOBODY REGISTERED GETS NOTHING, IN PRODUCT (#496, 2026-10-06)

rcbj, widening #496: in product an application that is not registered gets
nothing but a 404 or its protocol's own "unknown application" error, and
nothing is learnt from it. "Registered" is #494's word, `appRegisteredBy`
(`IssuerNames.registeredApplication()`): the console, `/admin-api`, RFC 7591,
an OpenID Federation (automatic registration runs BEFORE the authorization
endpoint reads the client, so a federation client is registered by then)
and the seeds. An entry a development sighting filed is a sighting. Behind
`mode.issuesToUnregisteredApplications()`, the `unregistered-oauth-clients`
row on `/admin/mode`. Development is unchanged.

* **The authorization endpoint** (and PAR, through the same
  `vetAuthorizationRequest()`) asked nothing about the client until #496:
  an unknown `client_id` was refused only by the redirect URI rule
  (`STS-OAUTH-0121`), and ACCEPTED where `oauth2.redirectUris` was set.
  `unregisteredClientRefusal()` is asked right after the shape check, as a
  400 on this server and never redirected (RFC 6749 section 4.1.2.1):
  `invalid_client`, `STS-OAUTH-0947`; no `client_id`, `invalid_request`,
  `STS-OAUTH-0948`.
* **The token endpoint** asks the same question before the failed-secret
  counter and the `seen()` that wrote an unregistered entry's grant type and
  scope onto it: 401 `invalid_client`, `STS-OAUTH-0949`. An unknown client
  was refused anyway (`STS-OAUTH-0193`), and a seen-only one only because a
  sighting writes no credential (`STS-OAUTH-0553`). A clientless grant names
  no client and is not asked.
* **RFC 8693's target**: `DelegationPolicy.resolveTarget()` resolves an
  entry with no `appRegisteredBy` to nothing in product, so an exchange to
  an audience development merely saw is the policy's `unregistered-target`
  (`invalid_target`, `STS-OAUTH-0793`); and
  `ExchangeAssertions.applicationNamed()` holds an exchanged assertion's
  audience to a registered application under `any-declared-relying-party`.
* **RFC 8707 `resource` outside an exchange** was left open here and is
  #505's, below.

`tests/unregistered_applications.js` (O1–O3) holds it in both modes.

## AN RFC 8707 RESOURCE NAMES A REGISTERED TARGET, IN PRODUCT (#505, 2026-10-06)

rcbj's follow-up to #496, a ticket of its own: a `resource` value became the
access token's `aud` whatever it named, so in product a client could address
a token to any URI at all — the OAuth gap #496's audit left. Now, in product,
every `resource` at the authorization endpoint, PAR and the token endpoint
must name a **registered target**, and `common/registered_targets.ts` is the
one definition of that phrase, shared with GNAP's locations
(`gnap/CLAUDE.md`):

* **one of this service's own resource servers**, read from the checks a
  token meets rather than listed: the default resource indicator of an
  authorization server published at the request's base (`<base>/resource`,
  or a named one's — `jwt_access_token.ts`'s `isOwnResourceAudience()`,
  which UserInfo, SCIM, Shared Signals, OpenID4VCI, Grant Management and the
  VC-API endpoints all read through `dpop.presentedAccessToken()`); the
  management API, by what `mgmt-api/admin_api.ts` accepts as an audience
  (its new `namesThisApi()` facade over `audienceAccepted()` and
  `realmAudienceAccepted()`); the account API (#568); and the reports API
  (`/report-api`, #956) — the GNAP demonstration resource server was one
  until #593 deleted it;
* **or a registered application** (`appRegisteredBy`), found by its
  `oauthAudience`, client_id, identifier — `resolveTarget()`'s lookups — or
  permission base URI (normalised), the four names
  `applications.audienceNamesEntry()` reads. The embedded debugger's api
  was one (`sts-debugger-api`, under `urn:sts:debugger-api:`) until #1717
  made the debugger accept no access token at all.

Every target is compared whole, because it becomes an `aud` and every
resource server here compares an `aud` whole (RFC 9068 section 4).

* **The authorization endpoint and PAR**: in `vetAuthorizationRequest()`,
  after the client and its redirect_uri are vetted and above the session
  check, so nobody signs in for a request that was going to be refused —
  `invalid_target` (RFC 8707 section 2), REDIRECTED from the authorization
  endpoint and a 400 at PAR, `STS-OAUTH-0950`. A malformed resource is left
  to the shape check that answers it after sign-in (`STS-OAUTH-0154`).
  **REDIRECTED WITH NOBODY SIGNED IN TOO, IN RFC 9700 MODE (#26, rcbj,
  2026-11-15)**, where it was this service's 400 page until then: RFC 9700
  section 4.11.2's authenticate-before-redirect (`redirectPolicyFor()`)
  showed it, so a product client never received the error RFC 8707 asks
  for. The exception is this one refusal, and only where the request's
  client is REGISTERED and its redirect_uri matched one of that client's OWN
  registered URIs (`verifiedRedirect`) — not the service-wide
  `oauth2.redirectUris` list, and not an address RFC 9126 section 2.4 let a
  pushed request through with. A request less verified than that keeps the
  page, which is section 4.11.2's reasoning: a browser forwarded to an
  address nobody vouched for is the open redirector, whatever rides along.
  Every other refusal at the endpoint keeps the rule.
* **The token endpoint**: once above every grant but the token exchange, and
  before anything a grant spends — 400 `invalid_target`, `STS-OAUTH-0951`.
* **The token exchange is not asked**: its `resource` and `audience` are RFC
  8693's targets, which the delegation policy resolves and refuses
  (`unregistered-target`, `STS-OAUTH-0793`) as #496 left it. **The
  definition is not shared with `resolveTarget()`**, deliberately: that
  lookup must answer an APPLICATION to read relationships from, and an own
  resource server has none, so folding the two would change the exchange's
  decisions, which #505 does not ask for.

**IN EVERY MODE, AND FOR EVERY AUDIENCE, SINCE #1140 (2026-10-29).** rcbj:
"It shouldn't be possible to mint an access token that doesn't have an
application object with that audience configured", in both modes. Until then
it sat behind #496's `mode.issuesToUnregisteredApplications()` with a row of
its own, `unregistered-resource-targets`, on `/admin/mode` (gone), and it
asked only a `resource` the request NAMED. Now `accessTokenPlan()` also asks
`RegisteredTargets.unregistered()` of the PLAN's audiences
(`STS-OAUTH-0986`, `invalid_target`), so the default audience, one a scope
or `authorization_details` derived and a client_credentials token's own are
held to it too. Two audiences pass without a registry lookup, each because
an object already holds it: **the client being served** — its client_id,
identifier or `oauthAudience` (`clientAudienceNames()`; rcbj's decision that
a client's own client_id counts, which keeps #550's self-addressed token and
a self exchange working for a client development only SAW) — and **an
identifier the `authorization_details` type's declaring object answers to**
(`audienceFor().identifiers`: its permission base, `oauthAudience`,
client_id and the type's declared locations). This service's own APIs count
only while their #1139 objects exist, matched by PATH under any name this
process is reached by (`registered_targets.ts`, rcbj's decision: the
launchers reach the service as `sts:8081`, the in-process suite as
`127.0.0.1` on a random port). `tests/registered_targets.js` (T1–T7) holds
it.

## THE ACTOR IS THE CALLER'S OWN, AND A CLIENT'S OWN TOKEN IS ADDRESSED TO IT (#550, 2026-10-10)

rcbj's two findings on the #549 chain, decided "both modes, one ticket":

* **`actorTokenProblem()` (in `tokenGrant()`'s token-exchange branch)**,
  asked after the actor_token's signature, type and revocation checks and
  before the delegation policy, in EVERY mode (development applies it to
  the claims it reads unverified). Rule 1, `STS-OAUTH-0955`: the token was
  issued to the exchanging client (`client_id`, else `azp`; with neither,
  `aud` names the client), and a `urn:sts:client:` subject names that
  client. Rule 2, `STS-OAUTH-0956`: `aud` names this authorization server
  (issuer, token endpoint) or the client (`clientAudienceNames()`: its
  client_id, identifier, `oauthAudience`). Before #550 the actor was READ
  from the token and never compared with the caller, so a resource server
  sent another client's access token could act with that client's
  delegation rights. Not asked of an assertion actor (#114) or a Native SSO
  device secret (#130). These are validation of who the actor IS; what it
  may do is still the issuance policy's.
* **`clientCredentialsAudience()`**: a `client_credentials` request naming
  no `resource`, no `authorization_details`, no scope that names an
  application or permission, and no scope of this service's own resource
  server (`protocolScopes()`, `scopePolicy.isProtected()`) gets `aud` = the
  client's `oauthAudience` values, or its client_id — not RFC 9068's
  `<issuer>/resource`. A request naming any of those keeps the old default,
  so every resource server here accepts what it accepted. One consequence:
  another resource server's introspection no longer reports such a token
  active (`introspection_jwt.ts`'s `intendedFor()`), which is right — the
  token is the client's.

## A DELEGATED PERMISSION NEEDS A PERSON; AN APPLICATION'S COMES FROM A ROLE (#551, 2026-10-10)

rcbj's decisions: every mode; role membership (#303/#310), no new attribute;
no `roles` claim and no `.default`. `oauthDelegatedPermission` authorizes a
permission only on a token whose subject is a person. On `client_credentials`
(`issuanceSubjectOf()` answers `application`) every application permission
— not only the ones a resource lists in `oauthRoleGatedPermission` — goes
through `role_permissions.narrowScope()` with the fact
`scope-application-permission`, and the issuance policy's
`application-permission-not-authorized` drops one no held role authorizes
(STS-OAUTH-0957; `invalid_scope` when nothing is left). `tokenSet()` asks
`rolePermissions.asksFor(scope, subject)` rather than `asksForGated()`. The
request-stage `permission-not-granted` no longer applies to
`client_credentials`. An exchange of a client's own token is still judged
as a person's at mint (the subject kind is read off the grant), and the
#549 exchange rule still asks the caller's delegated grant.


## Development only: this family's demonstrations (#585, 2026-10-12)

**None is left.** The RFC 9470 stand-in, `/oauth2/step-up/resource/:application`, was on this list until #593 (2026-10-12) deleted it — see 3an. So was the Provider Commands mock relying party, `/oauth2/commands/mock-rp`, until #596 moved it to the test peer — see 3bl.

**`/dpop/nonce-mode` left the runtime with #597 (2026-10-12)**: deleted, both halves, and `oauth2.dpopNonceRequired` is set the same way in either mode (see *`POST /dpop/nonce-mode` IS PER REALM AND A TEST CONTROL*, above).

## WHAT THIS FAMILY'S STORES KEEP OF A CREDENTIAL (#614, 2026-10-13)

rcbj's rule on #614: **wherever it is feasible, a store keeps the base64url
SHA-256 of a credential (`crypto.credentialDigest()`) and never the
credential**, hashed at the moment it is minted or presented, so a heap
snapshot, a replicated change or a sealed `sts_minted` row yields nothing that
can be presented. No migration: a row of the old shape is not found under its
new key and goes at its own expiry.

| Store | Keyed by | What is still whole, and why |
|---|---|---|
| `oauth2.authzCodes` | the code's digest | nothing; the cluster claim (`oauth.code`) is handed the code and hashes on its own |
| `oauth2.redeemedCodes` | the code's digest | the issued `jti`s; the WHOLE response only under `oauth2.codeReplayIdempotent`, which must resend it (`STS-OAUTH-0958` where there is none). The fingerprint's `code_verifier` is a digest too |
| `oauth2.deviceCodes` | `d\|`/`u\|` + digest | nothing; the user code's digest is enumerable and hashed anyway |
| `oauth2.cibaRequests` | the `auth_req_id`'s digest | `authReqId` on a ping/push row until its notification is queued (the body and the push ID Token carry it); `client_notification_token`, sent back as a Bearer |
| `oauth2.pushedRequests` | the whole `request_uri`'s digest | nothing; the monitor's handle is that digest |
| `dpop.issuedNonces`, `oauth2.attestationChallenges` | the value's digest | nothing |
| `oauth2.claimSourceFlows` | the `state`'s digest | the PKCE verifier, sent to the provider's token endpoint |
| `oauth2.backchannelDeliveries`, `oauth2.cibaDeliveries`, `oauth2.commandDeliveries` | (delivery id) | `token` and `body` until `sent`, then `tokenDigest`/`bodyDigest`; a dead letter keeps both for an operator's retry |

Left whole elsewhere in this family, each for its reason: `request_object.ts`'s
`requestUriCache` (the object is verified again on every pass); a refresh
token, a `jti`, a grant id, a pairwise subject and a GNAP management handle are
identifiers or are already digests; `consent_screen.pending`'s id is bound to
the person's session and answers nothing without it.

## KERBEROS TOKENS IN THE TOKEN EXCHANGE (#658, 2026-11-03)

The six Kerberos Token Profile 1.1 URIs are `EXCHANGE_TOKEN_TYPES` kind
`kerberos` (rcbj's D1: WS-Trust's vocabulary). The token is the AP-REQ (or
its GSS wrapping), base64url. Everything Kerberos is
`kerberos/krb5_tokens.ts`'s; this file has three methods:

* **`kerberosSubject()`**: accepted by the acceptor in every mode, for this
  server's own SPN. A delegated subject is an S4U2Proxy ticket whose last
  transited service's application registers the client's `client_id`
  (`registersClient()`, `0989`), or a FORWARDED one to a client with
  `krb5TrustedForDelegation` (`0990`). Anything else is `0991` (D2), unless the
  ticket's client is the client's own service principal (a self exchange). The
  prior transited services become `act`, the most recent outermost. S is the
  client's application (D3). A person needs an entry (`0992`); a principal of
  another realm is allowed only when a Kerberos token is asked for. The
  subject is recorded there, not by the generic row.
* **`kerberosActor()`**: the ticket's client is the client's own service
  principal (`0993`).
* **`kerberosExchangeToken()`**: one Kerberos target (`0995`). TLS is required
  (`0996`, D5: the subkey goes back as `session_key`). The act chain, innermost
  first, becomes S4U_DELEGATION_INFO (D4 for a party with no SPN). The answer
  is `issued_token_type` the URI, `token_type` `N_A`, and `expires_in` the
  AP-REQ's own window. No refresh token or ID Token is issued.

**WHY `registersClient()` AND NOT `forClientId()`.** A party is matched by
asking whether ITS application registers the client_id. Resolving the
client_id to one application was flaky in testing: another entry registering
the same client_id was found first about one run in nine.

Settings: `oauth2.tokenExchangeKerberosInput` (on, `0987`) and
`oauth2.tokenExchangeKerberosOutput` (off, `0994`), both checked in
`exchangeTypeProblem()`. A `requested_token_type` naming a Kerberos type is
the one value no longer "read as a request and answered with an access
token". Tests: `tests/kerberos_tokens.js` X and
`tests/protocol/sts_kerberos_tokens.js` 4.

## ASVS 5.0.0 IN THIS FAMILY (#1453-#1565, 2026-11-09)

`docs/v1.3.x/product-security.md` is the user's account and `docs/v1.3.x/oauth-oidc.md` the
behaviour; this is why each is shaped as it is. Every product-only rule is a
`common/mode.js` predicate, never `isProduct()`.

* **The grant list and the response-type list narrow together** (#1453 at the
  token endpoint, `STS-OAUTH-0598`; #1479 at the authorization endpoint,
  `0597`). Narrowing only the token endpoint left `response_type=id_token`
  answering for a client the token endpoint held to the code flow. A client
  that declared the `implicit` GRANT counts as having declared the response
  types that grant answers with. ONE switch, `oauth2.allowUndeclaredGrants`,
  lifts both, because a test stack that needs one needs the other.
* **PKCE of a confidential client (#1495, `STS-OAUTH-1002`) sits AFTER the
  public-client refusal in `oauth2_bcp.js` and outside OAuth 2.1 mode**, which
  answers first with its own `pkceDecision()` and its nonce exemption. Product
  does not override that mode's rule.
* **A code replay ends what was refreshed from it** (#1467, #1489). The
  redemption record carries the refresh `family`; a replay revokes every member
  through `stats.revoke()` with `replay: 'authorization-code-replay'` — the one
  act that fills the grant's CAEP `session-revoked` and `risk-level-change` —
  and then `bcp.revokeFamily()`, which is persisted, so the revocation outlives
  the in-memory redemption record. RISC has no event for it:
  `credential-compromise` is about a credential type and `sessions-revoked`
  about the whole account.
* **The refresh chain's limit is an EXPIRY, not a refusal** (#1506). Each
  refresh token carries `chain_iat`, copied from the one it replaced, and its
  `exp` is `min(own lifetime, chain_iat + oauth2.refreshTokenMaxChainS)`. A
  client sees an ordinary expired refresh token, and nothing new is stored.
* **A repeated parameter in product reuses `oauth21.repeatedParameterRefusal()`**
  (#1507 at the token endpoint, #1533 at the authorization endpoint), only
  while OAuth 2.1 mode is off — that mode refuses already, with the same code.
* **`id_token_hint` is refused when it is a Logout Token or an access token**
  (#1531): every token this realm signs is signed with the same keys, so a
  signature that verifies proves nothing about the KIND. `events`, or a `typ`
  of `logout+jwt` or `at+jwt`, is the test.
* **A public client is asked consent every time** (#1522,
  `common/consent.ts`'s `alwaysAsks()`), except a client id starting `sts-`:
  this service's own applications are not third parties. The screen's duration
  (#1519, #1565) is the client's refresh token lifetime, because a recorded
  consent never expires and what IS bounded is one grant of it.
  **The answer given for THIS request counts for this request, once**
  (`fix/product-consent-loop`). 10.7.1 says an EARLIER answer does not speak
  for a public client; it does not say the one just given is ignored, and
  nothing recorded it, so the second pass asked again and the browser looped
  on `/oauth2/consent` for ever. The consent screen now records Allow in RFC
  9396's one-time store under `scopeAnswerDigestOf()` (`scope:` and the
  sorted scopes), and the next pass spends it with `consumeConsented()`
  before `outstanding({ answered })`, exactly as a details Allow is spent. A
  later request finds nothing and is asked again. Callers asking what is ON
  FILE (`offlineAccessScope()`, Grant Management's `stillConsented`) pass
  `recorded: true`, which the rule never forces.
  `tests/consent_public_client_once.js`.
* **A person is found by `sub` first** (#1514, #1536) at `/account-api`,
  `/report-api` and in `common/role_permissions.ts`, and in product a `sub`
  that resolves to nobody is refused rather than matched by username (#1543,
  `helpers.subjectIsGone()`), which may since name somebody else.

## THE REQUEST SHAPES ARE THE MODEL'S (#1579, 2026-11-10)

**`models/oauth/oauth.tsp` is the source of every endpoint's request
parameters**: the authorization request (which PAR's body is checked as
too), PAR's own form, the token request (every grant's parameters in one
form), introspection, revocation, device authorization, `bc-authorize`,
RP-Initiated Logout, UserInfo's claims request, the registered-client and
authorization-server path parameters, and `/oauth2/consent`'s query. Each
property is one parameter: its TypeSpec type says required (not optional),
repeatable (an array) and integer; `@param` says the shared type of
`common/validation.js` it is checked as (`identifier`, `name`,
`redirectUri`, `scope`, `opaque`, `uri`, `base64url`, `integer` or a plain
bounded `string`), its bounds, whether an empty value is no value
(`validation.types.opt()`), and its citation. `@endpoint` says the input
group and whether undeclared parameters PASS THROUGH (the authorization and
token requests do, for the reasons argued above their names in `oauth2.ts`)
or are dropped. `oauth_model.ts`'s `request(id)` builds each zod object from
`models/generated/oauth.json` as THE SAME EXPRESSION the hand-written schema
was — the same shared type, `min`, `max` and `regex` in the order they were
written, `repeatable()` then `opt()` — so a refusal reads word for word as it
did. The twelve hand-written schemas in `oauth2.ts` and the one in
`consent_screen.ts` are gone; the reasoning about each stays above its name.
A new parameter is added to the model, never to a zod object here.

**`models/oauth/oauth_members.tsp` states the members of every answer**: the
two discovery documents (every member either carries in any mode with every
switch on), the token, error, introspection, registration, device
authorization, backchannel authentication and pushed authorization
responses, the claim sets of the ID Token, the RFC 9068 access token, the
Logout Token and the RFC 9701 introspection response, and the error codes
(RFC 6749 section 5.2's and every extension's this family sends). A
`closed` set is every member that may appear; an `open` one is the members a
specification names, others riding along (an administrator's custom claims,
a client's own registration metadata).

**THE MODEL DESCRIBES AND VALIDATES THE WIRE; IT DOES NOT RESHAPE IT.** So
the holding RECORDS and never refuses: `sendAsMetadata()`,
`sendOidcMetadata()` and the token endpoint's `respond()` hold their answer
to its set (`holdToModel()`, `STS-OAUTH-1005`), and `oauthError()` holds the
code (`STS-OAUTH-1006`); the answer is sent as built. A recorded problem is a
model gap to close in the TypeSpec. The open claim sets and the other answers
are held by `tests/model_oauth.js`, against every answer, decoded token and
error code `tests/protocol/oauth_model_wire.snapshot.json` recorded in development,
RFC 9700, OAuth 2.1 and FAPI 2.0 modes, and it builds both discovery
documents with every `oauth2.*` switch on in each FAPI profile — and with an
attester trusted, since attestation-based client authentication's four members
appear only then and no switch says so (they were a gap a stack run found
while this check stayed green, 2026-11-14). A member that only one grant
answers is held where that grant is tested, with
`tests/tools/oauth_model_hold.js` (which also takes the member out of the set
and requires the gap): UMA's `pct` (`uma_claims.js` C6a) and `upgraded`
(`uma_grant.js` U1a), the Kerberos token's `session_key` and
`session_key_etype` (`kerberos_tokens.js` X2a, this service's own). **That is a
decision rcbj may reverse**: refusing (a 500, as the published APIs do with
`STS-API-0139`) would make the model the gate, at the cost of a client
seeing a 500 for a member the model forgot.

**WHAT STAYS IN CODE, AND READS THE GENERATED SHAPE.** What a refusal needs
to know beyond the request's shape stays where it was, run on the value the
generated validator produced: which client is calling and what it
registered (`clientFrom()`, the declared methods, `oauthAllowedScope`),
the realm's mode (`oauth2_bcp.js`'s RFC 9700 table, `oauth21.js`'s
decisions, `fapi.js`'s profiles), and every check that compares two
parameters or reads a store (PKCE's verifier against the stored challenge,
a `redirect_uri` against the registered list, a `request_uri` against PAR's
store). Each answers with its own error and code, as before. The repeated
`resource` at the token endpoint is still read off the raw body by
`bodyValues()`, for the reason argued above `TokenRequest`'s name.

**THE WIRE IS HELD BYTE FOR BYTE.** `tests/oauth_model_wire.js` drives every
endpoint in-process — discovery, the authorization endpoint's refusals and
its hand-off to sign-in, PAR, every grant at the token endpoint and its
refusals, introspection (JSON and RFC 9701), revocation, UserInfo, RFC 7591
and RFC 7592, device authorization, CIBA, RP-Initiated Logout, grant and
session management — in the four modes, and holds the 412 answers (status,
headers, body, decoded JWT claim sets) to the record taken from the tree
before any of this changed. `OAUTH_WIRE_PRINT=1` prints a new record when the
wire is MEANT to change.

**It reaches a signed-in browser too**, in development mode (`flows`): the
code flow through the sign-in screen over `/authn-api`, its redemption,
refresh and replay; the hybrid, implicit, `form_post` and JARM responses; a
signed request object by value and pushed; a DPoP-bound token; a
certificate-bound one over a TLS listener the child opens; a CIBA poll
client; a verifying RFC 7522 assertion; and RP-Initiated Logout ending in
the back-channel Logout Token a relying party in the child receives, whose
claim set `tests/model_oauth.js` holds. And it sends each RFC 7591 member as
a JSON type its definition does not allow. **What it still does not reach**:
the consent screen's answer, encrypted ID Tokens and JARM, a ping or push
CIBA delivery, and the other modes' signed-in paths; the OpenID conformance
harness and the `tests/protocol/` OAuth jobs reach those on a stack.

**A REGISTRATION'S CLIENT METADATA IS THE MODEL'S TOO.** `RegistrationRequest`
in `models/oauth/oauth_members.tsp` states every member this service reads,
from RFC 7591 section 2, OpenID Connect Registration section 2 and each
extension specification, with its JSON type. Every refusal that tests a
member's type — in `common/applications.js`'s `*MetadataProblem()` and
`requestDefaultsProblem()`, and `redirect_uris` here — asks
`OAuthModel.memberFits()` / `itemFits()` (`registrationTypeFits()` there)
and keeps its own words and code; the problems that read a value's meaning
(an algorithm this service signs with, an https URL, a delivery mode, the
RFC 8705 subject grammar in `certificate_subject.js`) stay code. **Every
other member of a wrong JSON type is refused** (rcbj's decision on #1579,
2026-11-11): `registrationTypeProblem()` is the LAST check of a
registration, an RFC 7592 update and an OpenID Federation automatic
registration, so a member a specific refusal tests keeps its words, and the
rest — `jwks: "x"`, `client_name: 5`, `contacts: "x"`, `client_uri: 42`,
`software_id: 5`, the two `*_logout_session_required: "yes"`,
`token_endpoint_auth_method: 5`, `grant_types` / `response_types` as a
string, an array holding a non-string — are `invalid_client_metadata`
(RFC 7591 section 3.2.2), `STS-OAUTH-1007`. Until then each was recorded
under `STS-OAUTH-1005` and accepted. A member the model does not name is
still ignored, as section 2 says.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`OauthOidcProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## An agent's grants (#3028)

**No branch of `tokenGrant()` may issue a token about somebody else to an
agent's client without a live relationship.** The client's credential is
asked before any branch (`agentClientRefusal()`, and again in
`vetAuthorizationRequest()`, `authenticateEndpointCaller()` and
`cibaPushTokens()`, which issue or answer without the token endpoint's gate).
The exchange asks `projectTokenExchange()`, whose refusal is final whatever
`requested_token_type` was sent: it alone reads the session, the act chain
and the approval. A person's own grant asks `applyAgentGrant()`. A new grant
that names a person asks one of the two.

**A registered client that is not an agent is still that question when the
`act` chain names one** (2026-12-28). The chain is a record and grants
nothing (`docs/v1.3.x/agent-tokens.md`), so the projection refuses it as the
grant (`STS-AGENT-0110`). A skip there, tried on 2026-12-28 for a film whose
gateway was a plain client, re-issued an agent's token to any registered
client with no delegation, hold, lifecycle or approval read, and with no
`relationshipId` for introspection to read again.
`tests/agent_own_client_exchange.js` case 9 holds the refusal.

**A GATEWAY IN FRONT OF AN AGENT IS AN APPLICATION, NOT AN AGENT** (rcbj,
2026-12-28): `exchangeIntermediary()`. A client that is no agent, presenting a
token this realm issued to an agent's own client whose `act` names that agent,
stands in for the agent when that client's application lists it in
`oauthDownstreamDelegationActor` (a protected field) and the token's `aud` names the
presenting client itself: its client_id, `urn:sts:client:<id>`, or its
application's identifier or an `oauthAudience` value, and never another
gateway listed beside it. Both applications are found by client_id ONLY
(`applications.registeredForClientId()`), and each must be the one
registered entry: a sighting decides nothing, two entries listing one
client_id leave it nobody's (STS-REG-0026), and an entry merely NAMED like
the agent's client_id gives no stand-in, because a protected field guards an
update and not a create. `oauthDownstreamDelegationActor` is set by an administrator only
in 1.3.0; an agent never names its own gateways.
`appAllowedToDelegateTo` is not read for it: it names where the agent's
client may get a token FOR, and a target listed there is no gateway. A fault
while the exchange is judged, with no agent named, refuses it when the
exchange carries an `act` chain (0110). The projection then decides the
exchange AS THE
AGENT'S, on the delegation the token was issued on, with the host of the
agent's client: nothing wider than the person delegated, and every hold,
approval and lifecycle check the agent's own exchange has. No delegation to
the gateway is made or read. Any other client is still 0110.

**THAT DELEGATION IS THE TOKEN'S OWN, WHEREVER IT CAME FROM** (rcbj,
2026-12-29, `standInHop()`): read by the token's `relationshipId` with
`liveById()`, so expiry, suspension and revocation anywhere up the chain
refuse; the agent must be its delegate; and the chain must begin with the
token's subject (`AgentRenewal.root()`). So a delegation one agent handed on
to another is stood in on as one a person made, and the old test, that the
token's delegation be `live(person, agent)`, refused every handed-on one
(0072, then 0105). **The agent's own token with nobody present**
(`situation: agent-for-sponsor`, the agent its subject and no `act`) is stood
in on when its delegation is the agent's and lets it run so; the agent is
then the subject and nobody but the gateway acts. A token on no delegation is
not stood in on, so nothing falls back to a token no delegation limits.

**WHO THE TOKEN IS ABOUT IS ASKED OF BOTH ITS NAMES, AND AN AGENT IS THE
SUBJECT ON ONE PATH ONLY** (the review of #3659). `TokenParty.of()` reads
`username` before `sub`, so `standInHop()` also holds a `sub` this realm can
name (a `urn:uuid:` or `urn:sts:client:`) to the chain's first delegator; a
pairwise `sub` leaves `username` to say it. The token endpoint names a
person's `urn:uuid:` subject afresh before this (`calledNow()`), so the check
is the backstop for a subject it does not ask about, an agent's included. A token whose `sub` is an agent is
admitted only as the agent's own token with nobody present (no `act`,
`agent-for-sponsor`); one that also carries an `act` is the chain used as the
grant (0105). A stand-in with no delegation to stand in on is STS-AGENT-1024.
**With nobody present the issued `actor` is the sponsor or nobody**
(`agent_exchange.ts`, `actorFor()`), as on the agent's own token, never the
gateway, which is only in `act`. **No refresh token is issued beside a
stand-in**: the refresh grant renews for the agent's own client on its host,
which the gateway is not (0215), so it exchanges the agent's token again,
which decides the delegation again. A token issued from the stand-in's that
does get one keeps `standIns` through the refresh, off the refresh token's
own record.

**THE ISSUED `act` IS THE GATEWAY, OUTERMOST, OVER `onRelationship()`'s
chain of that delegation**, read from the register and not from the chain
the subject token presented, and **THE GATEWAY STAYS IN THE CHAIN OF EVERY
TOKEN ISSUED FROM ITS TOKEN** (rcbj, 2026-12-29): the token register records
`standIns`, `{ sub, relationshipId }`, on the stand-in's token
(`admin_stats.js`, `recordJwt()`; `restsOnOrThrow()` reads it), a token
issued from it carries the ones on its own lineage on (`standInsFor()`), and
`onRelationship()` puts each just outside the agent of the relationship it
stood in on. That is the record of what this realm issued, so the guarantee
that a presented chain is never copied holds; WS-Trust's SAML delegates and
JWT `act` read it the same way (`WsTrust.recordedStandIns()`). The gateway is
an application in those entries: it holds no delegation, adds no depth, and
nothing that counts agents counts it. The Kerberos token's
S4U_DELEGATION_INFO still names the exchange's own `act`. Cases 10 to 14 of
`tests/agent_own_client_exchange.js` hold both halves. A gateway
registered as an agent below the caller's delegation still works (the world's
default, `tests/protocol/agent_e2e_world.js`; `gatewayStandsIn` is the
application form, which `sts_agent_e2e_tutorial.js` uses).

**An assertion reaches an agent only as the kind its header declares**
(`agent_assertion.ts`). The RFC 7523 and 7522 grants, both tokens of an
exchange and UMA's `claim_token` are about people: `barred()` refuses one
that names a local agent, wherever it names it, and one an agent's own client
presents. `assertion_grant.js`'s `verify()` refuses a declared WAG or ID-JAG
before any key is chosen, because the keys it would choose are an
application's or a certificate's. Whoever adds a door that takes another
issuer's word for a name asks `barred()` there. A read of an UNVERIFIED token
(development) asks it too.

**A platform's assertion is valid in code and permitted by policy**
(`agent_platform_grant.ts`). It is verified against its registration's own
keys and spent; then `common/agent_issuance.ts` asks the policies. The registration's
limits and the assertion's own are `limits`, holders of the same coverage
question as each link of the delegation, so no subset is computed there. A
check of authority added to that file is a bug. The Resource Authorization
Server's policy (`narrowed()`) is not that check. It runs after
`agent_issuance` has already permitted the realm's decision, and it is
this server's own allow: the assertion's scopes are inputs, and another
authorization server in the same realm does not inherit them. Deleting it
because this paragraph forbids a coverage comparison would make every
Resource Authorization Server agree with the identity provider.
`tests/workload_grant.js`, `tests/identity_assertion_grant.js`.

**An identity assertion is issued from an ID Token or a refresh token**
(`identity_assertion_issue.ts`). The default authorization server issues
one. A named Resource Authorization Server redeems and does not. The
subject is an ID Token this server issued to the authenticated client, or
a refresh token it issued to that same client. An access token is not
one. The answer has `token_type` `N_A` and carries no refresh token. A
refresh token that fails its own check is recorded under that check.

**Nor is one issued about a person who was never verified here**, in any mode,
nor RFC 10092's JWT authorization grant: a subject token that says
`sts_unverified_subject` (`aboutPerson()`) is `invalid_request`
(`STS-AGENT-1076`). The server it is for sees this service's signature and
nothing of what stood behind it. `subject()` refuses, so `namedBy()` names
nobody and `identity_continuation.ts` asks no home cell and reads no actor's
credential first. `tests/unverified_subject_no_grant.js`.

**A workload grant is issued to an agent about itself** (#3517,
`workload_grant_issue.ts`), from the agent's own token and nothing about a
person. It has a list of servers of its own, `oauthWorkloadGrantAudience`,
apart from `oauthIdentityAssertionAudience`: taking a person's identity to a
server and going there as oneself are two permissions. The policies are asked
with the grant `client_credentials`, not the exchange it arrived as, because
that is what they call an agent asking alone, and their `undelegated` rule
refuses anything else. An agent that may run with nobody present is judged on
that delegation (`mayCarry()`), and one that needs an approval is refused:
the other server has nobody to ask. Two things of the draft are left out on
purpose: the token endpoint's URL as `aud`, which it allows and RFC 7523bis
is removing, and `aud_tenant`, because a realm here is an issuer of its own.
`tests/workload_grant_issue.js`, `tests/protocol/sts_agent_wag.js`.

**Whose keys, who may present one, and what its claims allow** are the
registration's (#3517). `issuer_metadata.ts` answers the WHOLE document of a
registered issuer, asks RFC 8414's address and then OpenID Connect
Discovery's, and does not try the second when the first names another issuer.
`binding` may only be stricter than the assertion's own `cnf`, which always
holds; `none` is for a `wag`. An `id-jag` with no `cnf` is still refused where
`oauth2.identityAssertionBinding` requires one, whatever the registration
says. `rules` are one more holder in `limits` and never a grant.

**An identity assertion may carry ONE transaction, and the person approves
it when it is REDEEMED** (#3028, rcbj's decisions of 2026-12-28). The draft
lets an assertion carry `authorization_details` (section 3.1). Issuing puts
one `agent_transaction` entry in it, asked for by an agent's own client, and
only where the person's delegation to that agent covers its operation on its
resource now (`STS-AGENT-0909` to `0911` otherwise). Nobody is asked then.
Redemption reads the claim (`STS-AGENT-0912` when it is not one transaction)
and settles it through `agent_approvals.ts`'s `settleIssuance()`, as an
exchange does: `authorization_pending` until the person answers, with the
assertion given back so the client presents it again, then one token for that
operation alone, carrying the entry, not renewed, and the approval spent once.
**Why at redemption, not at issuance**: an approval is hashed over the token
it is for, the execution session included, and that token and session exist
only at the Resource Authorization Server. Asking at issuance would approve
something weaker than what is spent. The request's own `authorization_details`
on the redemption are still refused (`STS-AGENT-0631`): the draft's
redemption has none, so what is approved is what was signed.
**Its scopes are the transaction's own** (#3593), and a gateway's scope for
that operation at the service behind it (#3611, `leadsTo()`): only by the
realm's word, `appAllowedToDelegateTo` on the gateway's application
(`AgentDecision.serviceBehind()`, the mapping an approval is carried by) and a
permission of the operation's name on both. A scope whose name is not the
operation's is not guessed at, and one approval is for one place: two gateways,
or a gateway and the service itself, carry no gateway's scope. `tests/identity_assertion_transaction.js`.

**A Resource Authorization Server publishes RFC 9728 metadata only for a
resource it was configured with** (`protectedResources` on the same
`resourceAs` object, still not a discovery member and still absent from
`view()`). Absent or empty, nothing is published: no well-known document
and no `protected_resources` on discovery. The document's
`authorization_servers` is this server's issuer. A resource on another
origin is stored and left out of every document this response serves.
The trust list stays unpublished. Nothing is fetched. A path that names
no configured resource is Express's 404 (`STS-OAUTH-1058`). Setting,
removing or resetting the name `protected_resources` is
`STS-ADMIN-1145`; a list that cannot be stored is `STS-ADMIN-1144`.
**Draft section 4.1's deployment is already what this code does**, and
nothing was added for it. The argument is
`docs/v1.3.x/agent-tokens.md`, *The deployment section 4.1 assumes*. For
each identity provider a Resource Authorization Server is configured to
trust, redemption recognizes that issuer, resolves `sub` to the one linked
person, and binds the assertion to the authenticated client. A SAML assertion
this realm issued to that client's application is a subject since #3513
(section 4.5); an access token stays refused. The pairwise `sub` the
draft describes later is computed only where the audience's record names a
`relyingParty` (#3513), and there is no ID-JAG cache of its own: a spent
`jti` is the used-assertion history.

**The names of the agent delegation use cases are defined once** (rcbj,
2026-12-28), in `docs/v1.3.x/agent-identity.md`, *The kinds of agent
delegation*: whose authority (person-to-agent, sponsor-to-agent,
agent-to-agent, one per `situation`) and where (single-domain, or
cross-domain: direct, continued or chained). Use those words and add no
others.

**CROSS-DOMAIN AGENT DELEGATION (#3513, 2026-12-28)** is this service's name,
never on the wire, for the drafts built over that grant. Each is a setting
naming its draft's revision, off by default except the key binding, and each
module's header argues its part:

| Module | Draft, and what it decides |
|---|---|
| `dpop_assertion_grant.ts` | The key an ID-JAG is bound to and which grant takes it (`oauth2.identityAssertionBinding`) |
| `identity_assertion_targets.ts` | What each other authorization server is told, by whose record (`identity_assertion_targets`) |
| `actor_profile.ts` | OAuth Actor Profile -00: who acts, and the chain (`oauth2.actorProfile`) |
| `identity_continuation.ts`, `continuation_assertion_issuer.ts`, `continuation_policy.ts`, `continuation_register.ts` | Identity Continuation Assertion -02, both ends (`oauth2.identityContinuation`) |
| `assertion_issuer_trust.ts`, `domain_authorized_issuer.ts`, `issuer_authorization_policy.ts`, `federated_issuer.ts` | Trust Framework -01: which issuers are believed (`oauth2.identityAssertionTrustPolicy`) |

**RFC 10092's grant is the same issuing code with `grantKind: 'jwt'`**, for two
domains that share no identity provider. `chainingRequest()` takes a request
for a `jwt` there only where it names one server that the client's own
`oauthIdentityAssertionAudience` lists. Any other is the ordinary exchange, as
before. An access token is a subject of this grant alone, and
`accessClaims()` asks everything of it that a refresh token is asked. One
issued for a transaction is refused (`STS-AGENT-1005`), and no work continues
from it (`continuation_assertion_issuer.ts`, `kept()`): it is for one operation
at its own service (rcbj, 2026-12-28), and either would take it elsewhere. The grant
has a `typ` of its own because without one `ownTokenKind()` called it an ID
Token. `tests/protocol/sts_identity_chaining.js` holds it.

**In a service of cells, a token exchange is answered where its subject's
state is.** `placeBackChannel()` reads a `jti` from most subject tokens. A
continuation assertion's `jti` is the other server's, so it is placed by the
handle, and a SAML 2.0 assertion by its ID; both are stamped where they are
minted. `tests/cell_token_subjects.js` holds it.

**Work an agent began is under the person's delegation to that agent at every
step** (`coveredBy()`, `STS-AGENT-1004`). The draft leaves the limits of later
steps to policy, and the first ID-JAG's scope limits none of them.

**A client's end (#3426) is asked at each of these too**, through
`dpop.endedTokenCode()`: of every subject (`ended()` in
`identity_assertion_issue.ts`), an actor's access token, and every step of a
chain, by the client it was issued to and when (`unusable()`). A SAML
assertion names no client, so `own_saml_subject.ts` answers `azp` and
`origin_at` (its `IssueInstant`, in milliseconds) for it, and
`saml_audience`, the entity ID it was addressed to, which is asked too
(`applications.audienceTokensEnded()`): an entry made since under the same
entity ID is not the one it was issued to. One that ended
is refused at the token endpoint and not read as another issuer's; a Transaction Token's standing carries `origin_at`, when the access
token it was made from was issued. The attester asks through
`token_standing.ts`.

**And what each issues lists the clients it descends from** (`token_origins.ts`).
An identity assertion lists its subject_token's, the client that sent an access
token to this one, and an actor access token's (`descent()`). A chain keeps the
first assertion's list on its anchor, `holds()` asks about it and about the
grant's own client at every step, and an end is written down; a later step's
assertion lists those and the client of every step above it, whatever
`actorDepth` shows of the actors. The list is readable by default. An
application can have it sealed (`oauthSealOriginClients`, #3587, rcbj
2026-12-29) on any assertion issued to it, or listing it, for a server outside
this realm, another realm of this service included (`seals()`); a hop of
another client's hides it too. `oauth2.sealOriginClients` seals it everywhere. An
assertion of this realm's own redeemed by an ordinary client hands the list on
as an agent's does (`forClient()`). More than sixteen are refused,
`STS-OAUTH-1063`.

**Three rules hold across them.** A handle, an assertion and a continuation
are never stored: hashes and register ids are. A policy that is stored while
its setting is off refuses, and never falls back to the list. An actor is
history and proof of who asks, never authority: the person's delegation is
asked for each time. `tests/protocol/sts_cross_domain_agents.js` is the whole
of it over HTTP, in three realms.

**An application mapped to an authorization server is issued an access
token only there** (`oauthResourceAuthorizationServer`, read by
`applications.resourceServerMismatch()`). Empty and `default` are the
realm's default server. A stored id that is not `default` is that
profile even when no such profile is stored. `accessTokenPlan()` asks
it of every audience, including the client's own names, and refuses
`invalid_target` (`STS-AGENT-0905`) when the issuing profile is another
one. An audience that names no registered application is not asked. A
redemption asks the same question in `asked()`, before the assertion is
spent. An identity assertion that names resources is issued only when
`audience` is the issuer of the one profile those resources map to; a
request that names no resource is unchanged. The mapping is not a
member of protected resource metadata.

**An agent is made at its first use only after the policies were asked about
it as it will be** (`wouldIssue()`, with `proposed` for the agent and `rows`
for its delegation). It is `issue()`'s own question, so a new rule about
issuing holds there too, and a refused grant leaves no agent and takes no
place under the limit. `issue()` asks again of the agent that was made: a hold
may have come in between.

**Where work began at another issuer, `sts_origin` says so, and an ordinary
client's token does not**, because that token is on released lines. The token
register keeps it instead (`asserted_by`, `restsOnOrThrow()`), through a
renewal and an exchange, and an agent's token exchange states it. Once the
register has forgotten the token, nothing does. It is never authority.

**A Transaction Token (#3028, section 22) goes through neither of the two**,
because it is no access token and names nobody new.
`transaction_token.ts` takes the request in `tokenGrant()` before
any subject token is read, and refuses it, or answers it, alone. What holds it
apart:

* **Its kind is refused by the verifier.** `helpers.verifyOwnJws()` and
  `verifyOwnCompactJws()` refuse `txntoken+jwt` unless the caller asks for it,
  and refuse everything else when it does, so a new door is closed without
  knowing the type. The doors that read a token some other way ask
  `helpers.isTransactionToken()`: `dpop.ts`, `client_auth.js`,
  `assertion_grant.js`, `verifyIdTokenHint()` and WS-Trust's `readOwnJwt()`.
* **`tctx` is read from the registers**, never from the subject token's word
  alone, and the caller's own is under `requested`.
* **Who may have one is asked of the policy engine twice** (rcbj, 2026-12-23):
  `xacml/transaction_token_policy.ts` for every client, and
  `xacml/agent_verdicts.ts`, with the door `txn`, where an agent acts. A new
  condition is a rule in one of the two and never an `if` here.
* **A replacement asks it all again**, before and after it claims its number
  (`txn#n`, `cluster_claims.ts`): two processes cannot both be the eighth.
* **`sts_origin` is copied off the subject token's claims, whole or not at
  all**: one that is not exactly an issuer and a subject, with the tenant
  where that issuer has several (section 20), refuses (0662),
  because a token without it says the work began here. The token then ends no
  later than its subject token, as an ordinary exchange's does. The issuer is
  a fact of the first policy (`outsideIssuers`, 0663).
* **The token is recorded nowhere**: not in the register of issued tokens,
  not in the log, and the audit row has its `txn`.

**The transaction to approve is the request's `authorization_details`, never
a claim** (`settleTokenExchangeApproval()`). The `agent_transaction` type is
accepted at the token exchange alone, and `withoutStrayTransaction()` refuses
one that no approval covered, because the token would carry it as if one had.

**A person's own grant to an agent's client is an exchange in effect.** The
code, device and CIBA grants, and `cibaPushTokens()`, ask
`agentPersonGrant()` before they spend what they redeem; consent is not a
delegation. `AgentRenewal.personRefusal()` stops the person earlier (rcbj,
2026-12-23): at the authorization endpoint above consent, on the device page
and its approval, and at `bc-authorize`. `refuseUndelegated()` in `issue()` is the backstop: a grant that
names no relationship mints an agent's client nothing but its own
client-credentials token, so a new grant is refused until it asks.

**A renewal is decided again** (`agent_renewal.ts`). `agent_binding`, inside
the refresh token's JWE, names the relationship and what the first token said
of the agent; GNAP's rotation and release ask the same class. Where an
approval was spent there is no refresh token, because the approval was for one
transaction. An execution session that has ended refuses, and the same class
answers introspection and every door a derived token comes back to (`ended()`).
**A token has what its delegator still holds**: introspection and this
service's own resource endpoints read the scope claim through
`AgentRenewal.use()`. A token with no scope left has ended, and so has one
for an API that is no longer passed on: it names all of its audiences wherever
it is presented, so it is never good for some of them. RFC 7662
section 2.2 lets the answer differ from the token. A permission is matched
under its bare name only on a token for its own API.

**A client that becomes an agent's loses what it held** (#3028). The
directory's write of an agent's entry calls
`AuthorizationRevocation.clientBound()` in the turn that stores it, and stores
nothing where that fails, having restored what it had revoked. It ignores
`oauth2.revokeOnAuthorizationChange`: that setting is about a permission, and
this about who the token acts for. Another node may be minting meanwhile, so
no order of the two writes is enough: `AgentRenewal.former()` refuses, where it
is presented, any token that names no agent and whose client an agent's entry
records, and `refuseUndelegated()` marks or refuses every mint. GNAP's
`client_id` is an instance id, not in the register's client index, so a GNAP
token is refused at use and not revoked.

**What the delegation allows is the PDP's to answer** (`xacml/CLAUDE.md`, *THE
TWO AGENT POLICIES*). A grant checks that its request is whole and in time, and
asks `common/agent_issuance.ts` for the rest: `agent_projection.ts` binds the
subject token, `agent_workload_grant.ts` and `agent_identity_assertion.ts` read
theirs, and none compares a scope with a delegation. An agent's own
`client_credentials` token asks too, and carries `sts_agent`, so that a later
use can be decided. **A hold stops a live token while it stands**, and the
same token is good again once it is lifted.

**An agent acting for an agent is issued on the stored row between them**
(`agent_exchange.ts`, `onward()`, at every door). The presented token's
`relationshipId` says which row it was issued on; the next row must be live,
have that one as its parent, and lead back to a delegation the subject made.
Only a token this realm signed is asked (`ownSubject`): development reads
others unverified. The `act` chain is not read for it, because the chain is
not authority.

**The delegator is the party the token was issued about, of the kind it
says** (`common/token_party.ts`, #3028, 2026-12-23). A person and an
application may have one name, and until then each door looked the name up
among people, so an application's own token was served on its namesake's
delegation and never on its own. `TokenParty.of()` reads the kind off the
claims, `dnOf()` looks the name up among that kind only, and `named()` is for
a SAML assertion, which says no kind: a name two parties have is neither.
**Never look a delegator up by a bare name.**

**What the issued `act` says comes from that same row**
(`AgentActChain.onRelationship()`): the presenter, then each row's delegate up
through `parent`. The first live delegation that happens to name the presenter
(`issuedAct()`) is only for a token with no relationship id. **The token names
those rows too, in `relationshipAncestors`** (`ancestors()`), at the three
mints and in both introspection answers. `act` names parties, and a delegation
revoked and made again is another one between the same two, so a tool that
holds a Transaction Token to an access token compares ids. A chain that cannot
be read whole is left out and never cut short. No assertion and no configured
claim may state it or `relationshipId`. GNAP's `act` is
still the chain of deriving clients, each agent's own client named as the agent
(`gnap/CLAUDE.md`). A refresh or a GNAP rotation that carries a scope, an
audience or a resource the delegation no longer passes on is refused rather
than narrowed (`AgentRenewal`, `STS-AGENT-0352`), so a client learns that it
lost something.

## A register that cannot be read (2026-12-24)

"Could not be read" is never "there is none" here, on two sides.

* **A refresh reads what its token rests on once, strictly**
  (`restsOn()`, `admin_stats.restsOnOrThrow()`): the sign-on session and
  whether it was authenticated, before anything is spent. Unread is 503
  `temporarily_unavailable` (`STS-OAUTH-1034`), with a `Retry-After` that
  `oauthError()` adds to every such answer that names no time of its own.
  **An exchange asks it of a token this realm issued, and only an agent's
  exchange is refused** where it cannot be read (`STS-AGENT-0871`), before an
  approval is spent. A `sid` in another issuer's token is not looked at.
* **A revocation by index reads strictly** (`admin_stats.js`'s
  `recordsUnder()`): what can be read is revoked, then it throws an error with
  `unread` and `revoked`, so no caller takes the count as done. `/oauth2/revoke`
  answers 503 (`STS-OAUTH-1035`, RFC 7009 section 2.2.1), the console's
  revocation of a subject is refused (`STS-ADMIN-1139`), and a change of
  authorization, a sign-out and a withdrawal of consent leave the rest to the
  `oauth2.authorization-revocation` job, and so do a compromised device, a
  signal a hosted surface received and a withdrawn signing key, whose
  sessions are ended with the tokens as they can be read. A signal the
  surface COLLECTED stays queued instead (`ssf/CLAUDE.md`, #2614), and only a
  row of it that will not open is left to the job.
* **What was left is a change of its own** in the job's store, with a time
  before which it is not tried again, under a key that is not its `id`. A node
  of an earlier release looks a change up by its `id`, so it leaves these
  alone in a rolling upgrade, where it would have counted a unit it does not
  know as done.
* **A person whose subject the directory could not say is not done either**
  (`helpers.subjectForNameOrThrow()`): their tokens filed under it alone would
  be missed.
* **A write the store refuses gives up only in the act** (`STS-OAUTH-1025`):
  there is no row to come back to. The job keeps the slice under its cursor
  with a wait (`keepSlice()`), holds up the rest of that change and goes on
  to the others.
* **No log line per failure**: an act's own row or answer says it, and a run
  of the job says once how many it could not do.
* **What still counts what it could read**: the family of a replayed code or
  refresh token and of a refresh refused for its consent, where the family's
  own mark is what refuses it.

**More tokens than one question answers (#2614).** A revoked token stays filed
until it expires, so a second question without a cursor would answer the same
rows again.

* **Whoever can wait reads on to the end**: `admin_stats.revokeUnderAsync()`
  (a received signal, the console's revocation of a subject) walks page after
  page (`walkFiled()`) and answers once all are revoked.
* **An act that cannot wait asks once**, revokes what it got, and takes a full
  answer for "not all read": the job does the rest. A global sign-out leaves
  one too (`logout/logout.ts`), for what was issued before it began, by the
  person's name and by their subject: the entry that joins the two may be gone
  when the job runs.
* **The job walks too, about `ROWS_PER_SLICE` records in one run of one
  change**, so that one subject does not hold up a realm. What is left of the
  chunk takes its place, each unit with where it had come to, and the claim's
  value counts such steps, so each is done by one node. No wait is added: the
  next run goes on. A walk that could not read everything says so at its end
  and is tried again from the beginning, as before.
* **The records of one refresh family are all read at once**, synchronously:
  the answer to `/oauth2/revoke` depends on it, and nobody would read the rest
  later.

`tests/unread_revocation.js`, `tests/revocation_beyond_a_page.js`.

## A CLIENT THAT DESCRIBES ITSELF AT ITS OWN client_id (#3516, 2026-12-28)

draft-ietf-oauth-client-id-metadata-document-03, **with every optional part of
it**. Off by default, per realm. Four files: `client_id_url.ts` (the URL's
rules and the administrator's list), `client_id_document.ts` (the document's
rules, pure), `client_id_metadata.ts` (the fetch, the row, what a change
does), `client_id_service.ts` (documents this realm publishes for
developers). Their headers argue each rule; what a reader elsewhere needs:

* **A valid document becomes an ordinary application entry**
  (`applications.register(…, { document: true })`), so consent, redirect
  matching, key authentication, scope policy, the identity assertion grant and
  an agent's credential are the ones every client has. Do not add a branch for
  documents to any of them.
* **It identifies a client and authorizes nothing.** An `agent_registration`
  member is dropped. An administrator binds the client to an agent, or not.
* **One gate, `admit()`, runs before every endpoint that reads a client.** A
  new endpoint that reads a `client_id` goes behind it.
* **What an administrator narrowed stays narrowed** when a changed document is
  written (`clearForDocument()` in `common/applications.js`): the scopes, the
  grant and response types and the authorization details types. The redirect
  URIs, keys and name are the document's to say, and are replaced.
* **Every key replaced is another client** (section 10.5): what it was issued
  so far ends, by the rule of a withdrawn registration (#3426): the instant is
  recorded (`applications.endClientTokens()`), so a token the revocation does
  not reach, a code or a pushed request from before is refused at use. One key
  kept is a rotation. **After a replacement the client is 503 for the margin
  of the end** (`heldUntil`): another process may still issue by the old key
  until it has heard, and may hold an old `jwks_uri` set for longer, so each
  drops a set older than the replacement (`client_jwks.js`'s
  `forgetOlder()`). Where the keys stayed, the client is good again once that
  is committed (`applications.clientRegisteredAgain()`), never before.
* **A `client_id` the realm stops accepting ends the same way.** Its tokens
  are refused at once (`applications.tokensEnded()`), and `endDelisted()`
  records the end when the setting changes, with the clean-up job behind it,
  so listing it again brings nothing back.
* **An address a document names is checked when it is connected to**, every
  time: pass `fromDocument` to `client_jwks.js`, and ask
  `applications.dialsPublicOnly(clientId)` before any other dial to an address
  a client registered. A name may be public when the document is read and
  internal a second later. A key set or request object cached without that
  check never answers for such a client.
* **It is a client registering itself**, so a new one waits while the record
  of ends is full (`STS-REG-0386`), and the clean-up of an unused one is a
  deletion, which ends its tokens. **An entry an administrator made, or one
  that lists the URL as a `client_id`, is never fetched or replaced.**
* **An unreachable host is not a refused document** (section 6.1): the last
  good one serves for a day, and a client that never had one is 503. An
  invalid document is never kept.
* **The fetch and the write are one act** under
  `common/registration_lock.ts`'s cluster claim, outside the request's own
  unit (`writeScope.independent()`), or the first request's own refusal would
  take the client from everybody who waited. An administrator's act that puts
  such a URL on an application takes the same claim (`alone()`), and so do an
  LDIF import and an LDAP add, modify or rename under `ou=applications`
  (`aloneForClientIds()` in `ldap/ldap_server.js`).
* **A registration also claims its `client_id` as an application's name**
  (#3618), the claim every door that names an application takes (#3586,
  `ldap/CLAUDE.md`): the document's claim does not stop a writer that gives
  the URL to another application as a GNAP instance identifier, or an
  OpenID Federation registration of it. It is taken after the fetch and held
  for the write alone; a document that says what it said takes none. **The
  document's claim comes first and the name's inside it, at every door**
  (`admin_actions.ts`, `aloneForClientDocuments()`, for `/admin-api`). A
  name that cannot be claimed is `STS-OAUTH-1114`, a 503 the client may
  repeat, and is never recorded as a fault of its document.
* **Consent is asked every time** (section 10.12), so `prompt=none` is
  `consent_required`; `oauth2.consentRequired` off still turns it off, except
  for an unlisted client (next section).
* **The JWT `typ` of an assertion is checked for these clients only** (section
  5, `STS-OAUTH-1126`): another client that sends an odd one works today.
* **They authenticate in development mode too.** The development rule that a
  credential is observed is about clients somebody registered here.
* **A redirect URI, and every error, of a refused document stays here.** The
  browser is never sent to an address that was not accepted.

Tests: `tests/client_id_metadata.js` in process,
`tests/client_id_name_claim.js` for the claim on the name, and
`tests/protocol/sts_client_id_metadata.js` for the flow.

## MODEL CONTEXT PROTOCOL AUTHORIZATION (#3716, 2026-12-30)

Revision 2026-07-28, this service being the authorization server and the
identity provider and no more: no MCP message is read or sent here.
`docs/v1.3.x/mcp.md` is how to use it. What a maintainer needs:

* **An UNLISTED client is one accepted only by
  `oauth2.clientIdMetadataAnyPublisher`.** It is held to less at one place
  each: `admit()` refuses it wherever no person signs in (`signIn`,
  `STS-OAUTH-1136`), `declaredFlowsOf()` leaves it the code flow, consent is
  asked whatever `oauth2.consentRequired` says, it fills three quarters of the
  client cap at most, and `oauth2.clientIdMetadataInternalAddresses` does not
  reach it. Putting its address on the list makes it an ordinary one.
  The realm also fetches at most `oauth2.clientIdMetadataUnlistedPerMinute`
  of their documents a minute, every host and caller together
  (`STS-OAUTH-1137`), counted after the host and caller limits so a request
  they refused spends none of it.
* **An unlisted client's errors are shown here until the person answers the
  consent page of the request** (`untrustedErrorPage()`, asked from `fail()`
  and from `redirectBack()`), in every mode and before RFC 9700's own rule:
  its redirect URIs are its document's, and nobody here vouched for them.
  `res.locals.stsRedirectTrust.answered` is set by an Allow spent on the pass,
  or by a Deny the consent screen recorded under
  `CONSENT_REFUSED_PREFIX` and the scopes' digest and the endpoint spent; a
  `consent_error` on a URL is not one. A listed client is not affected.
  Both answers are recorded under the scopes' digest AND a one-time
  `consent_answer` the consent round trip carries (`consentAnswerTagOf()`),
  so only the request that showed the screen spends one. "Unlisted" here is
  `applications.unlistedDocumentClient()`: registered from its document,
  never a client an administrator or OpenID Federation registered under an
  https client_id. RP-Initiated Logout follows no post_logout_redirect_uri
  of such a client either (`STS-OAUTH-1138`).
* **A request that names no scope is asked about** for a client that describes
  itself: a consent that skipped it would be the way round the page.
* **`resource` is compared as an address, once**
  (`RegisteredTargets.canonical()`), where the parameter is read. Everything
  after it sees the registered spelling, so nothing else folds case. Two
  applications with one address in two spellings make it name neither.
* **A permission is at its application's address with or without the slash its
  base ends in** (`applications.permissionIsAt()`). `permissionBaseOf()` always
  ends a base in one, and an MCP server's address has none, so until this a
  token for `https://x.example/mcp` could carry none of that server's own
  permissions. The two must be ONE application's.
* **`own_resource_metadata.ts` is the one table of this service's own APIs**
  as protected resources. A new API that takes a token audienced to its own URL
  goes in it, and in `common/hosted_applications.js`'s `OWN_METADATA`, which
  sends the document to the listener its API is on. The challenge gains
  `resource_metadata` as the response leaves (`common/app.js`), never at the
  place that writes it, and a value of several challenges gains it on each
  Bearer and DPoP challenge (`withPointer()`).

Tests: `tests/mcp_authorization.js` in process; `sts_mcp_authorization.js` and
`sts_mcp_agentgateway.js` in `tests/protocol/`, over `mcp_kit.js`, which shares
no code with the service.
