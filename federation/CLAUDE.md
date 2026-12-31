# federation/

Federation relationships: this service as either end of one, in five
sign-in protocols — and a sixth, `ssf` (#374), for a partner that only sends
Shared Signals. A partner's Shared Signals are configured on its
relationship (#373); see *A PARTNER'S SHARED SIGNALS* below.

| File | What it is |
|---|---|
| `federation.js` | **The register.** The schema, the two conversions, the CRUD, the counters, the release filter, and the broker resolver (`identityProviderFor()` / `authenticationFor()` / `usableServiceProvider()`). A library (rule 3): it registers nothing. Directory-backed — `ou=federations` IS the store. |
| `federation_map.ts` | What a foreign identity provider SAID, turned into directory attributes. The default mapping table and the username rule. A library. **Not to be confused with `../admin-ui/federation_diagram.ts`**, which draws the picture — the near-collision is why that file is not called `federation_map.ts` too. |
| `federation_graph.ts` | **This realm's register as a GRAPH**, for `/admin/federation/map`. Three bands, and the bands are a claim about direction. A library: it registers nothing, and nothing here requires it back. |
| `federation_http.ts` | **The first and strongest of this repository's outbound requests.** A library, and the narrowest one here. Since 2026-09-17 also `deliverForm()` (the back-channel Logout Token's POST), `fetchPublished()` (a trusted issuer's status list) and the product-mode internal-address check every outbound requester shares; since #930 `fetchDiscovery()` (a partner's discovery document, from the address `fedPeer` derives). |
| `federation_sp.ts` | The five endpoints. The service-provider half — the one place this service CONSUMES what somebody else issued — and `subjectDecision()`, which says which local person a verified subject may become (#109). Self-registration (#1395) starts at `beginRegistration` (`purpose` and the submitted username on the connect object) and `completeSignIn` returns before `finishConnect` when that purpose is `registration`. |
| `federation_slo.ts` | **A partner's sign-out, in both directions** (#167): `/federation/slo/{id}`, `/federation/backchannel-logout/{id}` and `/federation/frontchannel-logout/{id}`, and what `logout/logout.ts` draws to tell a partner of a sign-out here. See *A PARTNER'S SIGN-OUT* below. |
| `federation_links.ts` | **The link between a partner's subject and a person** (#109): the `federationLink` format, the stable subject a verified response carries, the one check a requested link goes through (console, `/admin-api`, SCIM), and what removing one ends. A static utility class. |
| `federation_blocks.ts` | **A partner's stop on one person** (#373): the (relationship, person) pairs a verified `account-disabled` from the partner's own Shared Signals put there, which `federation_sp.ts`'s `subjectDecision()` refuses (`STS-FED-0156`). A leaf store; `ssf/ssf_transmitters.ts` writes it. |
| `federation_encryption.ts` | **What a partner encrypts to** (#168): each relationship's encryption key — issued under the realm's Intermediate, sealed, rotated with a grace period, retired by the scheduler job `federation.encryption-key-retire`, published — and the policy a partner's `EncryptedAssertion`, `EncryptedID`, `EncryptedAttribute`, WS-Federation token and JWE ID Token or Logout Token is decrypted under. A static utility class. See *A PARTNER'S ENCRYPTED ASSERTION* below. |
| `federation_client_certificate.ts` | **A FAPI 1.0 Advanced relationship's TLS client certificate** (#931): issued from the realm's TLS Client Issuing CA, sealed on `fedClientCertificate`, renewed by the scheduler job `federation.client-certificate-renew`, presented to the partner's token and UserInfo endpoints (RFC 8705), published for the partner to register. A static utility class. See *1-ADVANCED OVER MUTUAL TLS* below. |
| `consumer_providers.ts` | **Consumer and social providers as profiles** (#565): the catalogue (Google, Discord, GitHub, `generic-oidc`, `generic-oauth2`), `apply()` (the defaults written onto an entry at creation), `extract()` (the `source:path` rules read at sign-in) and `issuersFor()`. A leaf static utility class. See *CONSUMER AND SOCIAL PROVIDERS* below. |
| `federation_provision.ts` | **The idle sweep of a relationship's created people** (#358): the cluster job `federation.provision-idle`. A static utility class. It registers the job at load and `federation_sp.ts` calls `registerIdleJob()` again, which finds the job already there. See *DYNAMIC PROVISIONING* below. |

---

## THE ONE FEATURE HERE THAT REFUSES BY DEFAULT, AND WHY THAT IS NOT A GAP

Read the rest of this repository first and every refusal in `federation_sp.ts`
looks like something to relax. `README.md` and every directory `CLAUDE.md` say
the same thing about DEVELOPMENT mode: this service checks no password,
validates no access token and attests no workload. `/oauth2/token` mints a token
for any username. `/saml2/sso` answers any entityID. Every LDAP bind succeeds.
Product mode checks most of that (`common/mode.js`), and several surfaces
require a credential in both modes — SCIM, the SPIRE Server API, the admin
console among them — each with its argument written down.

**This is the fourth, and its argument is different from all three of theirs.**

Those three REFUSE a caller in order to make a client exercise a refusal. They
are turnstiles: anybody can get a token with either SCIM scope, any password but
one passes Basic, anybody can ask the local socket to mint an SVID. Each could
be made permissive tomorrow and the only thing lost would be a client's error
path.

This one refuses because **there is no permissive answer available.**

"Accept any SAML Response" does not mean "be generous". It means: let anybody
who can reach this port POST a document naming themselves as anybody, and get a
browser sign-on session for it. And the session that comes out is **the same
session** `/oauth2/authorize`, `/wsfed`, `/saml2/sso`, `/saml11/sso` and
`/admin` all read. The permissive version of this feature is not a mock of
federation; it is an authentication bypass for every protocol in the process,
reachable with `curl`.

So the shape of the exception is: **a relationship must be configured, and what
it configures is a KEY.**

* Nothing federated works until somebody creates a relationship.
* A relationship is created DISABLED, and enabling is a second, deliberate act.
* An enabled relationship that is missing a field the protocol needs REFUSES
  rather than half-working, and says which field.
* An assertion is refused unless it verifies against the certificate configured
  on that relationship — not against a certificate the document brought with it.
* **Since 2026-09-12, an assertion is refused unless it was ISSUED BY `fedPeer`
  (now required) and ADDRESSED TO this service** — see *Three checks that could be
  skipped* below. Both used to lapse with a warning.

**And since #109 (2026-09-22) the gate is on the SUBJECT too.** It said "the
gate is on the SIGNER, not on the subject" until then, and meant it: any person
a verified assertion named was signed in, matched onto a local entry by NAME,
and the partner's attributes were written onto that entry inside
`authn.startSession()` before any refusal could be reached — so an enabled
partner could sign in `admin` and overwrite admin's `mail` on the way. See
*WHICH PEOPLE A PARTNER MAY ASSERT* below: a partner signs in only the person
its subject is linked to, and nothing is written until that is decided.

**AND SINCE #134 (2026-09-23) THE KEY MAY BE A TRUST ANCHOR'S.** An `oidc`
relationship with `fedTrustAnchor` names only its OP's Entity Identifier and
one of the realm's Trust Anchors (`oidfed/oidfed_rp.ts`). The OP's endpoints
and keys are the `openid_provider` metadata that a chain of signatures,
ending at that anchor's CONFIGURED key, vouches for. So the rule still holds:
nothing is trusted that does not verify against a key an administrator put
here. What has moved is WHICH key — the anchor's, on `/admin/oidfed` — and
everything below it is believed because it is signed. `fedPeer` is still
required, and it is still the issuer an ID Token must name. `fedTokenUrl` and
`fedJwksUri` are still the only attributes dialled. They now carry values the
verified chain supplied, never values a request supplied.

**A relationship's keys are also a truststore use case (#2149)**:
`keysFor()` asks `federation-jwt` which sources count, and with nothing
assigned it is `registeredKeysFor()`, the pre-#2149 read, unchanged. A key
set bound to `federation:<fedId>` adds keys; a bound `jwks_uri` is fetched
under that relationship's own outbound policy. `common/CLAUDE.md`, *Named
truststores*, argues the binding.

---

## 3o. `federation.js` IS A LIBRARY (rule 3) AND ITS DIRECTORY HALF IS INVERTED (rule 6)

It registers no route, so it cannot join a cycle and its position in the require
order is not a position at all. That property is load-bearing rather than
incidental: **several modules reach it, and two of them could not reach
anything heavier.**

| Who requires it | Why | Rule 3e's test |
|---|---|---|
| `common/admin_stats.js` | the release filter, at `jwtClaims()` and `samlAttributes()` | passes both ways: no route moves, no cycle closes |
| `authn/authn.ts` | the partner buttons on the sign-in screen | same, and see below |
| `admin-ui/admin.ts` | `/admin/federation` | same |
| `admin-core/admin_views.ts`, `admin_actions.js` | what `/admin/federation` and `/admin-api` show and do | same; they register nothing either |
| `ldap/ldap_server.js` | fills `setDirectory()` at its own require time | the ordinary direction, exactly as `applications.js` |
| `federation/federation_graph.ts` | the graph `/admin/federation/map` is drawn from | the easiest of them: it registers no route itself, and there is nothing in it this module wants |
| `federation/federation_sp.ts` | the register the four endpoints serve | the ordinary direction; see 4b |
| `mgmt-api/admin_api.ts` | the editable fields, as the enums of `set`, `add-value` and `remove-value` (#86) | the ordinary direction: a cache hit at 19, after `admin-core` loaded it |

### AND IT REQUIRES ONE THING BACK — `common/applications.js`, since 2026-08-26

This paragraph used to say the module requires only `config.js`, `helpers.js`
and `audit.js`. It requires `realms.js`, `error_codes.js` and the applications
registry as well now, and the
direction is worth stating because rule 3o is otherwise entirely about who
requires THIS.

It is a plain require in the ordinary direction rather than a slot, and rule
3e's test is not reached in either direction: `applications.js` registers no
route, and none of what it requires (`config.js`, `helpers.js`, `realms.js`,
`audit.js`, `roles.js`, `keystore.js` and leaves) reaches back here — so nothing
about requiring it can close a cycle or move a route. A slot would have cost a reader an indirection for nothing. It is
the same argument `admin_stats.js` makes above its own require of that file.

**What it is for is ONE question and only one**: *is this application actually
configured to authenticate through this relationship, right now?* — asked at the
moment a per-application use is recorded. See `fedApplicationUse` below, where
the reason it has to be asked at all is the interesting half.

**`authn.js` requires this and NOT `federation_sp.ts`, and that direction is the
arrangement rather than an accident.** `federation_sp.ts` requires `authn.js` —
it has no sign-in screen of its own and calls `startSession()` directly — so a
require back from `authn.js` to that module would close a cycle. The register in
the middle is what both halves can safely reach, and it is why `PATHS` lives in
`federation.js` rather than where the routes are served (see below).

The DIRECTORY half is inverted for `applications.js`'s reason: `ldap_server.js`
is near the end of the require order because requiring it pulls every `/ldap`
route into the router at that point, and a module the SIGN-IN SCREEN reads
cannot drag those routes to the front.

The division of labour is `applications.js`'s exactly: **this module owns the
SCHEMA and both conversions, and `ldap_server.js` owns the directory
mechanics** — where the container is, how an entry is created, what the cap is.
Neither knows the other's half.

### `PATHS` is in the library and not beside the routes

Three things need `/federation/acs/{id}` and only one of them may require the
module that serves it. `admin-ui/admin.ts` must not — `common/protocol_stack.ts`
loads `federation_sp.ts` at position 10c, BEFORE the console, and a require in the
other direction would be the reason a route moved the day somebody reorders the
two. But the console page's whole job is to tell an operator **which URL to
configure at the partner**.

So the strings live in `federation.js`, which both sides may reach. A console
printing `/federation/acs/x` while the router serves `/federation/callback/x` is
the single most expensive mistake this feature could make: the person configures
the wrong URL at the partner, signs in successfully somewhere else, and lands on
a 404 with nothing to point at.

---

## 4b. `federation_sp.ts` MUST COME AFTER `authn/authn.ts`

The same dependency `saml2_sso.ts` and `saml11_sso.ts` have, and **stronger than
either**. Those two have no sign-in screen of their own and reach one through
`beginAuthentication()`. This one does not go through that either: a federated
sign-in ends by calling `startSession()` **directly**, because the person has
already authenticated somewhere else and there is no screen to show them.

No constraint against the four browser SSO profiles in either direction, and
that is the whole design rather than a happy accident: **they know nothing about
federation and federation knows nothing about them.** What joins the two halves
is the SESSION, which is `authn.js`'s — so a federated identity satisfies an
OAuth 2.0 authorization request, a WS-Federation `wsignin1.0` or a SAML
`AuthnRequest` without any of those modules being told this one exists.

It is placed after the four profiles so the route order and
`/admin/sts-metadata` read in the order somebody thinks about them: what this
service ISSUES, and then what it CONSUMES.

---

## ONE RELATIONSHIP IS ONE DIRECTION

A partner this service both consumes from and asserts to is **two
relationships**, not one record with two halves. Everything that configures one
differs by direction — the endpoints are theirs or ours, the certificate is
theirs or ours, the attribute mapping runs inbound or the release list runs
outbound — so a single record would need two of every field and every page and
every form would have to say which half it meant. `fedRole` says it once.

`fieldsForRole()` is the single place that decides which fields apply, and the
console's form and the action's validation both call it. A field belonging to
the other direction is refused BY NAME rather than written and ignored, because
a setting that silently does nothing is worse than one that is refused.

---

## THREE CHECKS THAT COULD BE SKIPPED, AND ARE REFUSALS NOW (2026-09-12)

**In every mode**, because this is the surface the paragraphs above say cannot be
permissive, and each of the three was permissive:

1. **THE AUDIENCE.** An `<Audience>` naming a different service provider was
   logged and ACCEPTED on the argument that a partner configured with another
   name for us is ordinary. It is — and an assertion the partner minted for ANY
   of its other relying parties verifies against the same `fedSigningCertificate`,
   names the same issuer and is inside its window, so accepting it let anybody
   holding one sign in here as its subject. `audienceCheck()` refuses: every
   `AudienceRestriction` must name `ourEntityId()` or `fedClientId` (audiences in
   one restriction are an OR, restrictions an AND — reading only the first
   `<Audience>` refused legitimate multi-audience assertions too). SAML 2.0 with NO
   restriction is refused, because the Web Browser SSO profile requires one;
   SAML 1.1 and WS-Federation with none are accepted with a warning in
   development, because their profiles make it optional, and refused in product
   since #1542 (ASVS 5.0.0 9.2.3, `STS-FED-0241`, `mode.refusesAssertionWithoutAudience()`)
   unless `federation.allowAssertionWithoutAudience` is on. **The WS-Federation path checked no audience
   at all and does now.** The remedy for a partner that calls us something else
   is `fedLocalEntityId`.
2. **`fedPeer`.** Empty, it skipped the issuer check with a warning — any issuer
   the configured key signed for was accepted. It is in every protocol's `needs`
   now, so `readinessOf()` names it and the relationship is not usable; the
   endpoint refuses anyway, because the two checks are in two files. A
   WS-Federation assertion with NO issuer skipped the comparison too, and is
   refused. **Development jobs that create a relationship without `fedPeer` will
   find it unusable** — the parent's `federation_*_sso.js` all set it.
3. **THE PARTNER'S AUTHENTICATION CONTEXT** was read and thrown away
   (`amr: amr.length ? ['federated'] : ['federated']`). `federatedAmr()` keeps
   `federated` FIRST — the fact about what this service did — and the partner's
   values behind it; a SAML partner's class travels on `acr`. `saml/authn_context.ts`
   reads both, so a SAML assertion this service re-issues for a federated session
   carries the partner's class rather than a password. **A federated OpenID
   session's `amr` changed from the partner's list to `['federated', …that list]`**,
   which is visible in an ID Token this service then issues.

**WHAT THIS SERVICE IS CALLED TO A PARTNER** is `ourEntityId()`: derived from
`baseUrlOf(req)` — the same call on both the outbound Issuer / `wtrealm` /
`providerId` and the inbound audience comparison, so they cannot disagree — and
pinned either by `global.publicBaseUrl` for everything, or by the new
**`fedLocalEntityId`** on one relationship. The ACS URL stays derived: it is an
address a browser must reach. **The SAML 1.1 outbound request now sends
`providerId=ourEntityId()`** when `fedSsoUrl` names none, because without it this
service's own IdP guessed the audience as the TARGET's origin — which the audience
refusal would now reject.

**Literals that became settings** (default = the literal): `federation.maxContexts`
(500), `federation.maxApplicationLength` (256), `federation.maxApplicationUse`
(64, and the export is now `maxApplicationUse()`), `federation.releaseIndexTtlMs`
(5000; 0 rebuilds per token), `federation.maxResponseBytes` (262144, read once per
request), `federation.jwtAlgorithms` (the old fixed list, intersected with the
key's family so it can never add `none` or an HMAC), `federation.spNameIdFormat`.
A signed outbound AuthnRequest reads `saml.signatureAlgorithm`. `saml/sp_metadata.ts`
now asks `federation_http.ts` for the outbound policy — the kill switch, the scheme
rule and the certificate switch — rather than keeping a copy that had drifted.

`tests/saml_family_hardcoded.js` section F pins the audience rule both ways, the
OR/AND reading, `fedLocalEntityId`, `federatedAmr()`, the algorithm narrowing and
`fedPeer` in all five protocols.

## THE SERVICE-PROVIDER HALF: SIX DECISIONS

These are in `federation_sp.ts`'s header at length. The short forms, and the one
line each that matters:

1. **The person is authenticated through `authn.js`, not here.** This module
   never writes a session cookie. A session store of its own would have been the
   second store this repository refuses everywhere else, and the one
   `/admin/users` could not see.

2. **One path receives all five protocols.** A SAML assertion consumer service,
   a WS-Federation `wreply` and an OAuth 2.0 `redirect_uri` are three names for
   "where the answer comes back". Five paths would mean five URLs to configure at
   the partner and four ways to configure the wrong one.

3. **The request context is server-side and the partner carries only a handle.**
   `RelayState`, `wctx` and `state` all carry one opaque id; the `AuthnRequest`
   ID, the `nonce`, the PKCE verifier and **where the person was going** live in
   a Map here. Putting the return URL in the parameter would be an open redirect
   operated by whoever can forge a RelayState, which is everybody.

   **That Map is PER TRUST REALM since 2026-08-25 and was one Map before**, which
   meant a handle minted while `acme` was ambient could be spent at the DEFAULT
   realm's `/federation/acs/{id}` — a flow begun in one realm finishing in
   another, on the one surface in this service where a missing check is an
   authentication bypass rather than a fidelity bug. A relationship is an entry
   in the realm's own `ou=federations` and is verified against the certificate
   configured THERE, so the store had to follow the register. Nothing legitimate
   crossed: a handle is minted and spent inside one flow, and every URL in that
   flow carries its realm. The cap moved with it — MAX_CONTEXTS in flight per
   realm rather than for the process — deliberately, because a shared cap would
   let one realm's flood evict another realm's in-flight sign-ins, which is the
   denial of service the cap exists to bound arriving through the door it was
   meant to close.

   **The Map holds the handle's DIGEST, not the handle (#614).** The handle is
   the flow's bearer and is only looked up and spent, so `putContext()` keys
   by `credentialDigest(handle)` and the row carries no `handle` field;
   `takeContext()` hashes what it is handed and answers the record with that
   handle put back on, and `heldContext()` does the same, unspent, for the two
   OpenID Connect paths that build an authorization request (`state`) from a
   context just stored. What stays whole in the row, and why: the
   `pkceVerifier` is sent to the partner's token endpoint later (RFC 7636
   section 4.5), and a linking `result.idToken` becomes the session's
   `id_token_hint`. The cell stamp is read from the presented handle, never
   from the store.

   **The nonce is a DIGEST too (#2866, 2026-12-17; rcbj's standing rule that
   no one-time value is stored raw unless a specification requires it).** It
   used to be minted with the context and kept whole. It is minted now where
   the request that carries it is built — `issueNonce()`, from
   `authorizationParams()` and the Discourse adapter — sent once, and the row
   keeps `nonceDigest`, written back with `contexts.set()` so a persisted map
   records it. The ID Token's and DiscourseConnect's echoes are compared by
   digest in constant time (`nonceMatches()`), and neither nonce is quoted in
   a refusal. OpenID Connect Core 1.0 section 3.1.3.7 step 11 asks only for
   equality, and section 15.5.2 suggests the derived value itself. A context
   that is not held throws rather than send a nonce nothing could check; one
   written by an older build carries `nonce` raw and is checked by its
   digest. **An older node in a rolling upgrade refuses this build's
   contexts**: the build before checks the nonce only when `nonce` is set, so
   every context carries `NONCE_DIGEST_ONLY` there, a value no request sends
   and this build ignores in favour of the digest; an older node compares the
   partner's nonce with it and refuses (`tests/federation_oidc_rp.js` 1a4).
   **The one raw copy left is required**: a Request Object by
   reference (RFC 9101 section 5.2) is a signed JWT of every parameter, the
   nonce among them, held until the partner fetches it.

4. **The return is always a path on this service**, checked the way
   `beginAuthentication()` checks its own AND stored server-side. Both, because
   they fail differently: the check catches a caller's bug and the storage
   catches an attacker.

5. **The ID Token is verified with the relationship's keys and nothing else.**
   No `alg: none` — refused BY NAME, because it is an attack with a name and
   somebody seeing it should know which one. No HMAC where an RSA key was
   configured: the algorithm family comes from the KEY, which is
   `client_auth.js`'s rule and the classic JWT forgery. An unverified value may
   SELECT (which `kid`), never ESTABLISH.

6. **A failure is shown, recorded and not redirected.** Every refusal draws a
   page naming the check and writes `fedLastError` on the relationship. The
   person's sign-in has already succeeded at the partner, so the only
   interesting question is what THIS service disliked about the answer — and
   that is unanswerable from a redirect that has thrown the detail away.

### The signature check is the line

`verifyXmlSignature()` passes `publicCert` explicitly, so a signature carrying
its own `<ds:KeyInfo>` with a certificate inside it is verified against **our**
copy and not against the one it brought. That is the difference between a
signature check and a decoration, and it is the single most important line in
this directory.

It also chooses the signature **over the element it was asked about** rather than
the first one in the document. A Response carrying a signed Assertion has two,
and taking whichever came first is how a check ends up verifying the wrong
element — and reporting success for a document whose assertion was swapped.

The `idAttribute` argument WAS `wsfed.ts`'s trap, made again: SAML 1.1's is
`AssertionID`, which xml-crypto did not look for; and passing `idAttribute:
'ID'` for SAML 2.0, where it was already a default, made xml-crypto refuse a
perfectly good document with a signature-wrapping error. **Symmetry between the
two call sites is what produced that bug.**

**IT IS GONE SINCE 2026-08-27.** `common/crypto.js` resolves every SAML id
spelling from the document, so `verifyXmlSignature()` here takes the ELEMENT to
check and no id argument at all, and the three call sites that used to thread
one around no longer compute a partner's SAML version in advance.

**THE ASSERTION VERIFIED IS THE ASSERTION READ (2026-11-30, ASVS 5.0.0
1.5.3).** The assertion's signature is checked on the very `<Assertion>`
node `openToken()` hands back (`stsCrypto.verifyXmlElementSignature()`),
never on "the first signed <Assertion> in the Response": with that rule, an
unsigned assertion ahead of a genuinely signed one was read while the other
verified. The shared verifier's default is the document's root since the
same day (`common/crypto.js`); a caller that reads an element verifies that
element.

**WHAT DID NOT MOVE IS THE POLICY, AND THAT IS THE PART TO GUARD.** Two rules
stay in this file because they are facts about a RELATIONSHIP rather than about
XML: no `fedSigningCertificate` means nothing is accepted, and the certificate
passed to the verifier is always the relationship's. The second one is load
bearing in a way that is easy to lose — the shared verifier falls back to the
certificate inside the document's own `<ds:KeyInfo>` when it is given no other,
which is correct for a general-purpose tool and would be the whole hole here,
since anybody can sign an assertion and attach the key that verifies it. **This
door reaches that fallback only if somebody stops passing `certPem`.**

**AND SINCE 2026-09-12 A PINNED KEY CAN STILL BE WITHDRAWN BY ITS ISSUER.**
`signerStillAccepted()` asks `common/revocation_status.js`'s
`registeredVerdictFor()` about `fedSigningCertificate` — or the `x5c` of the
partner JWK that verified an OIDC ID Token or a JWT access token — after every
other check has passed and before `completeSignIn()`, and refuses a revoked one
(`STS-PKI-0129`, the reason on the page) under `pki.revocationCheck`. It made the
SAML, SAML 1.1 and WS-Federation branches ASYNCHRONOUS rather than taking a
register-only check, because a partner's certificate is by definition somebody
else's; `consume()` already returned the OAuth branch's promise. Pinning still
decides WHICH key is believed; revocation decides whether its issuer still
stands behind it. A partner key with no certificate is a bare key with nothing
to look up, and the opaque-token OAuth 2.0 path verifies no signature at all.
`tests/revocation_status.js` section 18 asserts the helper and reads the
`completeSignIn()` call sites out of the source.

**A HELD ANSWER IS ASKED AGAIN WHEN ITS STEP RETURNS (2026-10-20).** Three
steps hold a verified answer while the person does something here — the
linking step's local sign-in, #729's step-up on risk and its newcomer's
profile form — and finish it minutes later. Until then they finished on the
check made before the person left, so a key revoked in between still signed
somebody in. Every answer now carries `signer` where its signature was
verified (`certificate`, `jwk` with the key, or `none` for the opaque token's
profile answer), the three returns ask `signerStillAccepted()` again with it
(`heldSigner()`), and a held answer with no `signer` is refused
(`STS-FED-0194`) rather than finished unchecked.

**TEN `completeSignIn()` SITES, SIX WRAPPED, AND THE OTHER FOUR EACH FOR A
REASON OF ITS OWN (#746, 2026-11-05).** The question is whether the answer rests
on a signature whose signer could be withdrawn. Wrapping a site that has none
would only look like an answer, so each unwrapped one says why, and
`tests/revocation_status.js` holds the reason against what that method does:

| Site | Marker | What the answer rests on, and why no signer can be asked about |
|---|---|---|
| the opaque OAuth 2.0 token | the refusal sentence before it | a profile endpoint's answer to a token this service cannot read; no signature was verified |
| Discourse | `no-signer: discourse-hmac` | an HMAC under the relationship's shared secret, which no issuer stands behind; replacing the secret is the withdrawal. No secret verifies nothing: a sealed secret that will not open reads as `''`, and an HMAC under an empty key is one anybody can make |
| Steam | `no-signer: steam-check-authentication` | OpenID 2.0 section 11.4.2: Steam answers `is_valid:true` over TLS about its own signature; its association key is never here |
| Bluesky | `no-signer: atproto-back-channel` | the token endpoint's `sub` over TLS, believed only on `subjectProblem()`'s chain from the DID's document. The profile has no ID Token, the access token is dropped unread, the directory's signed operations are not verified, and the one key is this sign-in's own DPoP key |

**A new site is one of three things**: wrapped, the opaque token's, or a new
reason added to the test's table with evidence it can read. Adding a marker alone
fails the test.

**NO SIGNER IS NOT THE SAME AS NOTHING TO ASK AGAIN (rcbj, 2026-11-05).** What a
held answer rested on can change while the person is away, so two of these carry
it. A Discourse answer holds a fingerprint of the secret (`shared-secret`, an
HMAC under that secret, as every sign-in already shows a browser), and is refused
if the secret was replaced (`STS-FED-0235`). A Bluesky answer holds its DID (`did`)
and asks `subjectProblem()` again, refused if the data server no longer names this
issuer or cannot be asked (`STS-FED-0236`). **Steam and the opaque token carry
`none` and finish on the check already made**: Steam's nonce is spent and its
answer cannot be asked for twice, and the opaque path was left as it was.

---

## HOW THIS SERVICE AUTHENTICATES FOR A PARTNER — `fedAuthnMechanism`, AND THE N-LAYER CHAIN IT MAKES POSSIBLE

The identity-provider half above says it stores a POINTER and nothing else, and
until 2026-08-26 that was the whole of it. Two attributes have joined
`fedApplication`, and they answer a question no other attribute here could:

> When this partner asks this service to authenticate somebody, **what does it
> actually do?**

Before them the answer was always the same one and nothing could change it:
`authn.js`'s sign-in screen. `appFederationRelationship` on an APPLICATION
entry could redirect a sign-in to a partner — but it answers a DIFFERENT
question ("where do this application's people sign in?"), it lives on an entry
somebody registering a relying party owns, and it cannot say anything about the
other four ways this service can check a person.

| Value | What the person meets |
|---|---|
| `password` | the sign-in screen, as always |
| `password-mfa` | the same screen with the second-factor box **ticked and locked**, so the WebAuthn ceremony runs after the password step: `amr ["pwd","hwk"]`, `acr "mfa"` |
| `webauthn` | the same screen with the **passwordless** box ticked and locked: a security key alone, `amr ["hwk"]`, ONE factor |
| `spnego` | **integrated authentication.** `/authn/spnego` — a Kerberos ticket the browser already holds, no screen and nothing typed. What the session claims is read off the TICKET's flags: `amr ["pwd"]` for `pre-authent`, `["hwk"]` for `hw-authent`, both for both, and **nothing at all** for a ticket claiming neither |
| `federation` | **the broker case.** `fedAuthnRelationship` names a SERVICE-PROVIDER-side relationship in this same realm and the person goes THERE |

**The fifth is the one with a name of its own.** A relationship that answers a
SAML 2.0 partner by consuming somebody else's WS-Federation token makes this
realm an **identity bridge**: it authenticates nobody, checks nothing about the
person, and re-asserts what it was handed under its own signature and in a
protocol the party above it does not implement. Nothing bounds the depth —
the realm at the far end can broker again — and nothing in the chain but the
last hop ever draws a password field.

### `spnego` IS THE ONE THAT IS NEITHER THIS SERVICE'S SCREEN NOR SOMEBODY ELSE'S

Added 2026-08-26 with `kerberos/spnego_authn.ts`, and it is worth its own note
because it breaks the shape the other four share. Three of them are a page
here; the fourth is a redirect to a partner. This one is a **credential the
browser already holds** — so a SAML 2.0 partner asking this service to
authenticate somebody can be answered by a Kerberos ticket, and the partner
never learns that Kerberos was involved. That is the same trick the broker case
plays one layer down, with a KDC in the place of a foreign identity provider.

**It is also the only value here that can be switched off service-wide.**
`krb5.spnegoAuthentication` closes that door, and a relationship declaring
`spnego` while it is closed would otherwise send somebody to a 403 in the middle
of a sign-in. `authn.js`'s `declaredMechanismFor()` therefore checks the setting
when the value is READ and reports it on the screen — the same rule
`usableServiceProvider()` follows about a disabled relationship, applied to a
setting instead of an entry. The other four cannot be switched off: the screen
is always there.

**And it is the one mechanism resting on a credential this service genuinely
verifies.** Every other sign-in here takes the name it is given;
`krb5_service.js` decrypts a real ticket under a real long-term key and refuses
a replay. The KDC behind it stays as permissive as Kerberos allows — one
password shared by every user account, an account created for any name on first
sight — so nothing about the mock's posture changes. The VERIFICATION is real
and the account policy is not, and those are two different sentences.

### AN EMPTY MECHANISM IS NOT `password`

It is "this relationship says nothing", which is what every relationship
created before the attribute existed holds. It falls through to the application
entry and then to the screen, so a service upgraded to this build behaves
EXACTLY as it did. Treating empty as `password` would have silently switched
off every `appFederationRelationship` in the field, which is a federated
application quietly authenticating people locally — the failure this directory
is most careful about everywhere else.

### THE TWO SOURCES, AND THE ORDER IS WRITTEN DOWN IN ONE PLACE

There are now two attributes that can redirect a sign-in, and pretending
otherwise would be worse than the cost of saying so. `authn.js`'s
`mechanismFor()` is the ONLY function that reads both, and it reads them in
this order:

1. **the identity-provider-side relationship naming this application**, if one
   is enabled and declares a mechanism. It wins because it is the more specific
   statement: an application entry can be a federation partner AND an ordinary
   OAuth client, registered by two different people, and only one of those
   facts is about the exchange in progress.
2. **the first factors of the named authentication policy the application
   entry names** (`appAuthnPolicy`, #1148; the entry's own
   `appAuthnMechanism` until then) — the SAME closed vocabulary, said by
   whoever registered the relying party rather than by whoever configured
   the partnership. It is the generalisation of the
   attribute below it and it exists because `spnego` had no way of being asked
   for otherwise: the pair below can say "send my people to a federated
   identity provider" and cannot say "my people hold Kerberos tickets". A value
   of `federation` here means the list below, said out loud, and falls through
   to it.
3. **`appFederationRelationship` on the application entry** — home realm
   discovery by configuration. It holds a LIST since 2026-08-26, so this step
   can produce a partner, or a QUESTION: several usable values draw the chooser
   at `/authn/select-idp` rather than redirecting anywhere.
4. the sign-in screen.

`federation.js` supplies the pieces (`identityProviderFor()`,
`authenticationFor()`) and makes no decision; `authn.js` composes them. That
split is 4b's constraint again — this module must not require the sign-in path
— rather than a preference.

### THREE THINGS THAT COST A RUN IF THEY ARE GOT WRONG

* **`identityProviderFor()` walks the register and skips DISABLED entries**,
  which CHANGES WHAT A DISABLED IDENTITY-PROVIDER-SIDE RELATIONSHIP MEANS. It
  used to mean almost nothing — every protocol endpoint here answers a partner
  whether or not a relationship names it, so the flag governed only the release
  list. It now also governs the mechanism, and skipping is the safe direction:
  falling through to the password screen is what this service did before
  anybody configured any of it.
* **A half-configured broker is a MISSING FIELD, not a guess.** `federation`
  with no `fedAuthnRelationship` is named by `readinessOf()` exactly as a SAML
  relationship with no certificate is. The alternative — quietly asking for a
  password — is a broker that has stopped brokering looking precisely like one
  that is working, which is the single most expensive failure this attribute
  could have.
* **`forceMfa` beats `webauthn`, loudly.** `opts.forceMfa` does not come from
  this register: it comes from the request a protocol module is answering (a
  `RequestedAuthnContext`, a `wauth`), and a caller told two factors are
  required does not get a one-factor answer because a relationship preferred
  one. Passwordless WebAuthn is ONE factor however phishing-resistant it is.
  `beginAuthentication()` resolves that and says so in the log.

### THE ENFORCEMENT IS ON THE RECORD, NOT IN THE MARKUP

The screen renders a hidden `webauthn_only` when the mechanism demands one, and
a hidden input is a suggestion: anybody with the developer tools open deletes
it, and the POST that arrives then looks exactly like an ordinary password
sign-in. So `handleLogin()` reads `record.forcePasswordless` as well. **A
configured mechanism a client can opt out of is not a mechanism.**

---

## `fedApplicationUse`: THE SAME COUNTS, SPLIT BY THE APPLICATION THE SIGN-IN WAS FOR

Added 2026-08-26, for `/admin/federation/map`. One value per application on a
SERVICE-PROVIDER-side relationship, packed as
`application|authentications|users|lastUser|lastSeen`.

**Why it had to exist rather than be derived.** `fedAuthentications` answers
*how much has crossed this partner*, and that was the only question worth asking
while one application sat behind one relationship. `appFederationRelationship`
holds a LIST now and a partner is routinely shared, at which point the same
number is two different questions and the register could answer neither: the
relationship's entry has never known which application a sign-in was for, and
the application's entry has never known how many of its sign-ins went through
which partner.

**Nothing else in the process knew the pair either, which is the part worth
following.** A federated sign-in arrives at `/federation/acs/{id}` as a signed
document about a PERSON — it names the partner, the subject and the attributes,
and there is no field in any of the five protocols for the application at THIS
end. `authn.js` knows the pair at the moment it sends the browser away and never
again. So the application id rides on the request context beside `returnTo`
(`federation_sp.ts`'s decision 3, one more field), and `completeSignIn()` spends
it. **Both halves are one function now** — `fromContext()` — because five call
sites build the result `completeSignIn()` is handed and five copies of
`returnTo: (context && context.returnTo) || ''` is five places to remember and
one to forget. A dropped `returnTo` is a sign-in that lands somebody on a page
nobody asked for; a dropped `application` is a count that is quietly short.

### THE APPLICATION IS NOT TRUSTED FROM THE REQUEST, AND THAT IS THE WHOLE DESIGN

`/federation/login/{id}` is — alone in that module — reachable with **no
configuration at all**. So the `application` parameter is a string anybody who
can reach this port chose, and an unchecked write would let them grow an
unbounded list of values of their choosing on **the one entry in this directory
whose contents decide whether an assertion is refused**. That is a smaller
problem than the one at the top of this file and it is the same shape of
problem, which is why it gets the same treatment rather than a shrug.

`recordUse()` therefore writes a value only for a pair this service is
**genuinely configured for**, and configured is read from the LIVE register at
the moment of the write rather than from whatever asked. There are exactly two
ways to be configured for one, and they are `authn.js`'s `mechanismFor()`'s two
sources rather than a third opinion about them:

1. **the application entry names it** — `appFederationRelationship`, the
   ordinary case;
2. **an identity-provider-side relationship brokers to it** — enabled, naming
   this application in `fedApplication`, declaring `fedAuthnMechanism:
   federation`, and pointing `fedAuthnRelationship` here.

**Checking only (1) would have recorded nothing for every brokered sign-in**,
which is the case the identity broker exists for — the application entry says
nothing at all in that arrangement. `applicationConfiguredFor()` answers WHICH
of the two rather than a boolean, because the picture draws them as different
lines.

A pair that is named and not configured is **logged at warn and not counted**.
That is deliberately not silence: it is the shape a mistake takes — an entry
edited after a flow began, a hand-composed login URL — and a count that silently
did not move is the thing nobody can find afterwards.

### THREE SMALLER DECISIONS, EACH OF WHICH IS A TRADE RATHER THAN A MECHANISM

* **`|` IN EITHER FREE-TEXT FIELD BECOMES `~`.** This is a packed counter drawn
  on a picture, not an identifier anything joins on, and the application a row
  is filed under is compared in the same packed spelling throughout — so a pair
  round-trips to itself whatever it is called. Stated rather than discovered,
  which is `appLastUser`'s rule about its own approximation.
* **`users` IS COUNTED AGAINST THE ROW'S OWN `lastUser`, not the
  relationship's.** That is the whole reason the field is repeated per row: two
  applications used alternately by one person would otherwise each see a change
  of user on every arrival and count them as many people. It is still `appLastUser`'s
  approximation — a CHANGE of user rather than a distinct set — and it still
  undercounts somebody alternating between two applications.
* **IT IS SERVICE-PROVIDER SIDE ONLY.** An identity-provider-side relationship
  names exactly one application, so its per-application count IS
  `fedAuthentications` — and a second attribute holding the same number under
  another name is the copy that comes to disagree. See the next section for what
  that means for the picture, where it is NOT a shrug.

### THE COUNTS DO NOT HAVE TO ADD UP, AND THE DIFFERENCE IS A FIGURE WITH A NAME

`fedAuthentications` counts every credential that crossed the relationship;
`fedApplicationUse` counts only the ones that named a configured application. So
the per-application rows sum to LESS, and there are three ordinary reasons:
somebody used the generic partner buttons at the foot of the sign-in screen,
which belong to no application; somebody reached `/federation/login/{id}`
directly; or a sign-in named an application that is not configured for this
relationship and was refused a row.

None of those is a fault, and every one of them makes a column of numbers fail
to add up on a page about counting. `federation_graph.ts` therefore reports
`attributed` and `unattributed` beside the total, and `/admin/federation/map`
prints the remainder rather than leaving a reader to spot it. **Clamped at
zero**, because `ldapmodify` is a door onto these attributes like any other and
a negative remainder would be a second wrong number reported as confidently as
the first.

---

## `/admin/federation/map`: THE REGISTER AS A PICTURE, AND THE ARROW IS THE REQUEST

`federation_graph.ts` builds the model and `../admin-ui/federation_diagram.ts`
draws it; `admin.js` registers the route. The split is `delegation.js` /
`delegation_map.js`'s exactly, and for the same reason: what a box IS belongs to
whoever knows the registers, and it is the one question a layout engine has no
business answering.

**THREE BANDS, AND THE BANDS ARE A CLAIM ABOUT DIRECTION.** Everything on the
LEFT of the hexagon arrives wanting somebody signed in — an application here, or
a foreign service provider. The hexagon is this trust realm. Everything on the
RIGHT is a party this service asks to do the signing in.

**So an identity-provider-side relationship is drawn pointing INTO the hexagon,
which is the one thing about this picture that looks backwards.** This service
ASSERTS to that partner, so the arrow "ought" to leave. It points in because
**the arrow is the REQUEST and not the assertion** — and once it is, the
identity broker draws itself: a foreign service provider asking this realm to
authenticate somebody, and this realm consuming a foreign identity provider's
assertion in order to do it, is ONE straight left-to-right line through the
hexagon. Drawn the other way it is two arrows leaving the same box in the same
direction with nothing joining them, which is a picture of a bridge that does
not show the bridging.

**A PARTNER IS KEYED BY ROLE AND PEER**, which is neither of the two obvious
answers. By RELATIONSHIP would draw two boxes for one partner the moment
somebody registers two relationships to it — the ordinary way to point two
applications at one identity provider under two release policies. By PEER ALONE
is worse and is not obvious until it is drawn: this file is emphatic that a
partner this service both consumes from and asserts to is TWO relationships, and
collapsing those onto one box puts a party in both bands at once, which dagre
resolves by breaking the cycle somewhere arbitrary — so the picture silently
stops being left-to-right and nothing says it has.

**A BROKERED APPLICATION IS DRAWN ONCE.** `applicationsUsing()` reports it as an
application of the ONWARD relationship as well, correctly — its people really
are authenticated there — so the identity-provider side is built FIRST and the
service-provider loop skips the pairs it covered, carrying the counts onto the
arrow that was drawn rather than losing them. Two arrows between one pair of
boxes saying two true things is what a reader reads as one thing said twice.

**THE IDENTITY-PROVIDER SIDE'S OWN COUNTERS ARE NEVER PRINTED AS NUMBERS**, and
that is this file's own non-goal being honoured rather than worked around.
`fedAuthentications` there is not a figure that happens to be low, it is a
figure NOTHING WRITES — so the table shows an em dash with the reason in a
tooltip, and where the relationship BROKERS it shows the pair's counts instead,
marked as belonging to the onward relationship. A bare `0` in that column would
assert that nobody has ever signed in for the partner, in the same column that
means exactly that two rows up.

**IT ADDS NO SCRIPT**, and the argument is made again from scratch in
`../admin-ui/federation_diagram.ts` rather than cited from the delegation
picture — the root `CLAUDE.md`'s rule about a refused candidate is exactly that
"the same as the page next door" is not an argument, and that the second refusal
is not cheaper than the first.

### Tests

`tests/federation_map_bands.js` **in this repository**, which is the exception
this repo's `tests/CLAUDE.md` describes rather than a departure from the rule at
the top of that file. Two halves and two reasons: the DRAWING is a pure function
from a graph to an SVG document, so the cases worth asserting — four
relationship states at once, a broker whose onward partner is disabled, a pair
counted and then un-configured — are ones the running service cannot be made to
produce on demand; and the arithmetic above is a statement about two registers
that a page rounds off, so seeing it over HTTP means having already trusted the
number being checked.

It was mutation-tested against six mutants before it was committed, each caught:
the `asks` arrow reversed, the broker dedupe removed, the layout direction
flipped, a partner shape dropped, `applicationConfiguredFor()` replaced with
"believe the request", and the unattributed remainder stopped being reported.

**What it does NOT cover is the SIGN-IN PATH that fills the attribute** — that
the login endpoint carries the application across the round trip, and that the
five `completeSignIn()` call sites all pass it. That is drivable over HTTP and
belongs in the parent suite by the rule at the top of this file; it was verified
by hand against five real federated sign-ins through a SAML 2.0 partner, and the
counts, the refusal of an unconfigured pair and the resulting remainder are what
this section describes.

---

### WHAT IT DELIBERATELY DOES NOT DO

**It does not touch the counters, and `/admin/federation/map` does not quietly
give it some.** The picture reports the BROKERED PAIR's counts beside an
identity-provider-side relationship — which are `fedApplicationUse` rows on the
ONWARD service-provider-side relationship, recorded where the assertion was
actually consumed, and labelled as belonging to it. Nothing new is written on
this side and this non-goal is unchanged; what changed is that a page stopped
printing a zero as though it meant something.

`fedAuthentications` on an
identity-provider-side relationship has always read zero and still does —
nothing increments it, because what it counts is assertions CONSUMED and this
side issues them. Honouring a mechanism is not an authentication and filing it
as one would make the number mean two things. The evidence that a bridge
brokered is the chain reaching the far realm, which is what
`tests/federation_chain_sso.js` in the parent project asserts, and the mutation
test beside it. Giving this side counters of its own is a separate change with
its own argument.

### Tests

`tests/federation_chain_sso.js` **in the parent project**, beside
`federation_sso.js` and for the same reasons: an OIDC application in
`federation-realm-3`, SAML 2.0 on to `federation-realm-4`, WS-Federation on to
`federation-realm-5`, where the only password field in the whole chain is
drawn. It covers all four mechanisms — the three that draw a screen are
asserted by WHICH BOX the screen locks — plus the half-configured refusal, a
mechanism pointing at a disabled relationship, and a value that is not one of
the four. Its realms are deliberately not `federation_sso.js`'s: that test
asserts its relationship counted EXACTLY ONE sign-in, and sharing a realm
between two jobs in a pool is a flake rather than a failure.

---

## `federation_http.ts`: THE ONLY OUTBOUND REQUEST, AND HOW THE OLD POSITION SURVIVES

Nothing in this repository had dialled anything before this module, and that
was a position taken twice and argued in both places:

* `oauthJwksUri` on an application entry is **recorded and never fetched** —
  `applications.js`'s schema row calls following it "a server-side request
  forgery with a specification citation attached";
* WS-Federation's `wreqptr` gets the same refusal in `wsfed.ts`, and
  `client_auth.js` says holding that position in one file and not the other
  would be no position at all.

**BOTH OF THOSE STAND, UNCHANGED.** The distinction is not "this feature needs
it", which is the argument every SSRF ever shipped was made with. It is:

> **Those URLs are supplied by the CALLER. These are supplied by the
> ADMINISTRATOR.**

`POST /oauth2/register` is unauthenticated and takes any `jwks_uri` anybody
types; a `wreqptr` rides on a query string from a browser. Following either
turns this service into a request-forwarder for whoever can reach the port, with
the destination chosen by the attacker on the spot. A federation relationship is
created through the gated console or through `/admin-api`, and its `fedTokenUrl`
was written down deliberately by somebody configuring a partner. Anybody who can
set it can already do worse things than make this process issue a GET.

**The mechanism that keeps that honest is the API, not the intention.**
`fetchJson()` will not take a bare URL. It takes the relationship and the NAME
of the attribute holding the URL, looks it up itself, and refuses a name outside
`DIALLABLE` — three names, one line, loudly logged as a caller bug. A caller
that has a URL from somewhere else **cannot use this module**. If that ever
needs to change it is a separate argument in a separate function, never a fourth
name quietly added to that array.

Five more things are enforced there and each is a different failure:
`federation.outbound` turns it all off; **https only, with the partner's
certificate verified** — see *The transport policy* below — warned per REQUEST
and not merely per setting wherever it is relaxed; **no redirects are followed** (a 302 from a token endpoint
would hand the credential in the `Authorization` header to whatever `Location`
said — the same SSRF arriving through the front door); the body is capped and the
request is timed out, because a browser is waiting on it; and **nothing that
arrives is trusted** — this module returns parsed JSON and a status and makes no
judgement, because a fetcher that also validated is where both halves of a check
end up half-written.

**IT IS THE FIRST OF THIS REPOSITORY'S OUTBOUND REQUESTS**, in a module of its
own that will not take a URL from anywhere but a relationship entry. It is the
STRONGEST of them and the others each argue their own case rather than citing
it — SSF's is `ssf/ssf_http.ts`, XACML's nudge is `xacml/xacml_pep_http.ts`
(a URL the registering PEP names, so the caller's kind; since 2026-11-14 https
only in every mode, verified against the registering realm's `pep-tls` Issuing
CA with the leaf pinned to it, and never dialled for an `http://` URL),
and the embedded debugger's api, the RFC 9728 import, a registered RFC 9101
`request_uri` and the rest are listed under *The URLs this service dials that
a caller's kind of URL could name*, below.

### `deliverForm()`: the second function, and a second kind of URL (2026-09-17, #36)

OpenID Connect Back-Channel Logout needed this service to POST a Logout Token to
a relying party's `backchannel_logout_uri` — an address that can arrive through
the unauthenticated `POST /oauth2/register`, which is exactly the provenance
the argument above refuses to FETCH from. It is the "separate argument in a
separate function" this section asks for, and the argument is the other
distinction the root index draws: **an address somebody registered to be SENT
something at is not a URL to fetch something FROM.** Nothing that comes back is
used — the status and `Cache-Control` are the whole answer, and the body is
drained to the cap and discarded — and what goes out is a signed statement that
one of that client's own sessions ended.

What is left is the request-forwarder risk, and it is bounded as the RFC 9728
import bounds it: **in product mode (`mode.listsInternalAddresses()`) the
name is resolved once, every address is checked against the loopback, private,
link-local and reserved ranges, and the connection is pinned to the address
that was checked.** That check and that resolution MOVED HERE on the same day
(`internalAddressProblem()`, `vetHost()`), because a second requester needing
them made this module — the owner of the outbound policy — the place for one
copy; `oauth-oidc/protected_resource_metadata.ts` now asks for them and keeps
its own refusal codes. **`vetHost()` also holds the operator's list of hosts,
`security.outboundAllowedHosts` (#1526, #2474, ASVS 5.0.0 13.2.4)**: a public
IP address or a domain name is refused unless the list names it, in either
mode, before it is resolved. `*` allows any host name and does not name a
public IP; the address itself has to be an entry, and a listed public IP is
then dialled and pinned in product (`kind: 'public-ip'` is the miss); a CIDR
holding it does the same. Development skips the address check and the pin
after the list, so a permitted address is dialled unpinned, and dials an
internal address whatever the list says. Product dials a private address and
pins it when `security.outboundAllowedHosts` admits it, refuses a cloud
metadata address before the list (`kind: 'metadata'`, so an empty default
does not turn that refusal into a list miss), and pins a host name the list
allowed that resolves to a public address. A list miss for a name keeps
`kind: 'internal'`. Product defaults the list to `private,loopback`;
development defaults it to `*`.

**EACH RISK DOWNLOAD'S URL SETTING ADMITS ITS OWN HOST, FOR THAT DOWNLOAD
ONLY (#2619, ASVS 5.0.0 13.2.4, 13.2.5; rcbj's option A, 2026-12-11).**
Until then `ownedRiskHost()` let the hosts of `devices.androidStatusUrl`,
`risk.mdsUrl` and `risk.breachApiUrl` through for EVERY caller whatever the
list said, a private or public IP included, and skipped the internal-address
judgement after the lookup. It is deleted, with its per-value cache. Now
the caller names its purpose — `fetchPublished()`'s `ownDownload`, set only
by `refreshAndroidStatus()`, `refreshMds()`, `reloadVersion()` (the same
download from the same setting's URL) and the breach `screen()`, and never
worked out from the URL — and `vetHost()` admits the host that setting
names, in the ambient realm, read at the call, for that call only.
Everything else still applies: the kill switch, https, the metadata
refusal, every resolved address judged against the list in product, the
pin. A host name only: a URL naming an IP literal admits nothing.

**Why not the product default, which #2619 tried first and rcbj rejected:**
an install that had WRITTEN a product list — pre-release develop, an ldif,
an appconfig file — would lose the three downloads on upgrade, since a
written list replaces the default. **Why not a host-wide exemption, which
was the bug:** a client's `jwks_uri` or a GNAP push naming
`android.googleapis.com` would be dialled unlisted. `OWN_DOWNLOAD_SETTINGS`
is the whole set; a fourth row is a new exemption and needs its argument
here first. Clearing a URL turns its download off, which is how its
admission is removed. There is no page that lists the list's entries, so
the visibility is the setting's own description and `communications.md`'s
*The risk downloads*. A refusal is each caller's code — `STS-RISK-0046`
and `STS-RISK-0027` fail their scheduler runs, and `STS-AUTHN-0224` sets
the password unscreened, which fails open as an unanswered API always did.

**THE LIST NAMES THE INTERNAL ADDRESSES TOO (#2587, rcbj 2026-12-10: the list
replaces the private-address switch, and "it still needs to default to
allowing private IPs and loopback interface access").** An entry is `*`, a name, a leading-dot domain, an IP, a CIDR, or
one of four group words — `private` (RFC 1918, RFC 6598, fc00::/7),
`loopback`, `link-local`, `reserved` — which are `INTERNAL`'s ranges filed
by kind (`GROUP_RANGES`), so the union is unchanged. `parseEntry()` reads
one; `writeRule()` refuses a malformed one at every door (`STS-FED-0257`)
and a stored one is not re-judged; `hostList()` builds a list once per
value (bounded, keyed by the value, `listsByValue`); `admitsAddress()` is the
one matcher — an exact address or a CIDR for any address, and `*` or a group
for an internal one — over node's `BlockList`, the structure `INTERNAL`
already was, rather than a second CIDR matcher. In product
(`mode.listsInternalAddresses()`) a literal internal address is a permit
miss (`kind: 'internal'`) unless admitted, and `judge()` holds EVERY
address a name resolves to: one unadmitted internal address refuses the
name, so the pinned address was always admitted. An address an administrator
configured is judged like any other: the list is the whole policy, and the
`private,loopback` default is what keeps an administrator's relay, database
or PEP on a private network diallable. Development judges no internal
address, as before. Link-local and reserved are admissible by word and are
NOT in the default (rcbj named private and loopback; nothing a default
install dials needs them — the metadata addresses are refused anyway and the
platform endpoints are not held to the list).

**THE SWITCH IT REPLACED IS DELETED, NOT DEPRECATED (rcbj, 2026-12-10).**
The product switch that refused internal addresses arrived with #2449 during
1.2.0 and never shipped in a release, so #2587 removed it outright rather
than keep an alias; its warning code `STS-FED-0256` is retired. So is `vetHost()`'s
`internalAllowed`, which mattered only while that switch was on.

**An install upgraded from 1.1.x carries `security.outboundEmptyMeansAny`
(#2481, 2026-12-08; widened by #2587)**, stored by the upgrade scripts,
under which `allowedHostEntries()` reads the EFFECTIVE list as 1.1.x read
it and warns once per realm (`STS-FED-0254`): a list naming no host (empty,
or only the default's groups) is `*`, and a list naming hosts but no
internal destination gains every group, since 1.1.x dialled an
administrator's internal destinations unasked. A list naming both is used
as written. It is a marker rather than a stored list because a stored list
is a runtime override and would replace a narrower list from the
environment or a file.

**EVERY OUTBOUND CALL ASKS THE LIST (#2481, rcbj, 2026-12-08).** Until then
`dial()` (`fetchJson()`, `fetchDiscovery()`) and `requestConfigured()` did
nothing about addresses, and five dialers outside this module asked nothing
of the list. Each now calls `vetHost(host)` and pins the connection to the
answer. Each of these destinations was configured by an administrator and
usually lives on a private network — a Kubernetes API server, a relay, a
directory — so since #2587 the list's internal half judges them too, and the
product default `private,loopback` is what keeps them diallable. The list,
the product metadata refusal and the pin are what is new. `docs/v1.3.x/communications.md`,
*Every outbound call asks the list*, is the user's copy of both tables.

| Dialer | Where it is vetted | Code |
|---|---|---|
| `dial()`: a relationship's token, UserInfo, JWKS, discovery | here, before the request | `STS-FED-0255` |
| `requestConfigured()`: SPIFFE attestors and Sigstore, claims providers, the AuthZEN external PDP, the CSP report forwarder | here, before `exchange()` | the caller's own |
| `scim/scim_client.ts` `exchange()` | before `send()`; the vetted address as `lookup` | `STS-SCIMC-0036` |
| `xacml/xacml_pep_http.ts` `nudge()`, and `urlVerdict()` without resolving | after the signature, before the dial | `STS-XACML-0066` |
| `common/audit_export.ts` `screenHost()` | the list through `outboundList`; its own private and metadata rules kept | `STS-AUDIT-0005` |
| `common/mail_transports.ts` `smtp()` | when the transport is built; `host` the vetted address, `servername` the name | `STS-MAIL-0250` |
| `common/malware_scan.ts` `converse()` | before the socket; connected to the vetted address | `STS-CORE-0187` |
| `common/secrets.js` `vaultRequest()` | before the request, except this service's own Vault origin | `STS-SECDEST-0019` |
| `attribute-sources/attribute_source_drivers.ts` `pool()` | when the pool is built; `host` the vetted address | `STS-ATTR-0016` |
| the cloud SDKs that take an agent (`common/cloud_agent.ts`): AWS KMS, Secrets Manager, SES, the SPIFFE IID attestor and target reconcile; Azure Key Vault, Communication Services, Resource Manager, a destination's client-secret sign-in; Gmail | the agent's `createConnection()`, before the socket; pinned. The provider's own domains (`CloudAgent.SUFFIXES`) pass unlisted for that provider's SDK only, through `vetHost()`'s `implicitSuffixes` | `STS-CORE-0188` |

**A cloud provider's own domains are implicit, and only for its own SDK**
(rcbj on #2515, "do what can be done reasonably"): an agent is made per
provider at the call that uses the provider an operator configured, so
`.amazonaws.com` passes for the AWS clients and nothing else, and an
endpoint override (`AWS_ENDPOINT_URL`, `spiffe.awsIidEndpoint`) must be
listed. China regions and Azure's national clouds are not implied. Two
narrower rules replace the list where it cannot apply:
`CloudMetadata.ecsTaskEndpoint()` lets the three ECS readers dial only an
http IP literal that is the agent's `169.254.170.2` or not link-local
(`STS-CORE-0189`), and `CellChannel.peerAddressProblem()` refuses, in
product, a peer cell that is or resolves to a metadata address or did not
resolve here (`STS-CELL-0070`); every address a cell dials was resolved here.

| Not held to the list | Why |
|---|---|
| the persistence database, and the secret store holding the key-encryption key and the database password (and a Vault destination on that origin) | opened before any setting is read; the list is itself in the database, and the database login's push returns to the store it reads |
| Google Cloud's gRPC clients: Secret Manager, KMS (and the SPIFFE GCP attestor's Compute client) | `@grpc/grpc-js` and google-gax's REST fallback take no node agent; the endpoint is the SDK's own `*.googleapis.com`, which no setting changes |
| the credential providers: the AWS default chain, `DefaultAzureCredential`, Google's application default credentials | they reach the platform's identity endpoint, a metadata address by design |
| ECS task metadata (`common/process_memory.ts`, `cluster/spiffe_targets.js`, `admin-ui/node_health_admin.ts`) | an address the platform hands the process; held to `ecsTaskEndpoint()` instead |
| `common/cell_channel.ts` | the cells of one deployment are one service over mutual TLS; a list edit must not split it. Held to `peerAddressProblem()` and pinned instead |
| unix sockets (`common/request_pool.js`, `requestLocalSocket()`), the PKCS#11 library | nothing leaves the host, or the library dials |
| `debugger/` | its own guard, `debugger.allowedDestinations` |
| `risk/risk_install.ts`, `spiffe/workload_agent.ts`, `common/healthcheck_probe.js` | separate processes, or loopback only |

None of the last five takes the metadata refusal: the database and the
startup secret store are opened before the stored settings are read, the
module and the socket never leave the host, the debugger has its own guard,
and the processes are not this service.

Callers that classify
`public-ip` and `metadata` with `internal` mark them with the same code.
`common/revocation_status.js` reads the same list for the CRL and OCSP addresses
a certificate names (#1550), in either mode, and since #2403 its fetches pass
through `vetHost()` as well — vetted, and pinned through `pinnedLookup()` — so
product dials a private address there too and pins it, when
`security.outboundAllowedHosts` admits it, except a host the operator names in
`pki.revocationInternalHosts`, which is dialled and pinned. A public IP
named only on the outbound list is dialled and pinned; one named on the
revocation list is dialled and pinned too, and is exempt from the
private-address rule and from the outbound list; one named on neither is
refused. **A listed host is never exempt from the metadata rule (#2480)**:
`vetExemptHost()` refuses it in product when it is, or resolves to, a
cloud metadata address, and pins the connection to the address it
checked. Until #2480 a listed host skipped `vetHost()` entirely,
unchecked and unpinned.

**The FIDO MDS3 import admits its own chain's revocation hosts (#3009,
2026-12-19).** rcbj: "The default settings should allow risk scoring data
to be loaded and basic functionality to work without changes." FIDO's BLOB
is signed under GlobalSign's EV chain, and product's outbound list names
neither `ocsp.globalsign.com` nor `crl.globalsign.com`, so under hard-fail
every genuine BLOB was refused until an operator listed them. `verdictFor()`'s
`admitChainHosts: true`, passed by `risk/risk_datasets.ts`'s MDS import
alone and only for a chain that verified to the FIDO root, admits the host
NAMES that chain's own certificates give as CRL distribution points and
OCSP responders, for that one verdict (an AsyncLocalStorage, so a
concurrent verdict sees none of it). It is `vetHost()`'s `chainNamed`, the
same shape as `ownDownload` (#2619): never an IP literal, never from a
request, and the metadata refusal, the resolved-address judgement in
product and the pin all still apply.

**The cloud metadata list is `common/cloud_metadata.ts` (#2480;
`common/CLAUDE.md` argues it).** From #2449 until #2587 product dialled
link-local addresses by default, so that list was all that stood between a
caller's URL and 169.254.170.2, the ECS task credentials `deploy/aws` runs
with; the default list now leaves `link-local` out, and the metadata list
still holds whatever the list says.
`judge()` asks it of every RESOLVED address before the connection is pinned
to the first, which is what defeats a name that answers differently at
connect time. Everything else above holds for `deliverForm()` too:
the kill switch, the transport policy, no redirect,
the cap, a timeout (the caller's, `oauth2.backchannelLogoutTimeoutMs`). **Its
URL comes off a record by an attribute name from its OWN list, `SENDABLE`**
(`oauthBackchannelLogoutUri`), and it refuses a name from `DIALLABLE` exactly as
`fetchJson()` refuses one from `SENDABLE`: neither list borrows the other's
names. It answers a `kind` rather than a code, so the caller names each
failure in its own subsystem (`STS-OAUTH-0532..0540`).

### The transport policy: three settings where there was one (#171, 2026-09-23)

`federation.outboundAllowInsecure` allowed plain http AND turned certificate
verification off, and product mode honoured it — on the one family where a
client secret and an authorization code leave the process. It is three
settings now, asked through `common/outbound_tls.ts` (shared with GNAP, SSF and
XACML; its header argues why the policy lives in `common/` and not here):

* `federation.outboundAllowHttp` — plain http, **development only**. Product
  refuses it whatever the setting says (`STS-FED-0112`): no specification a
  partner speaks names a loopback exception, and GNAP's is GNAP's.
* `federation.outboundSkipTlsVerification` — verification off, **development
  only**, warned on every request. In product it is ignored (`STS-FED-0113`,
  once per process) and refused on write (`STS-CORE-0103`, `common/config.js`'s
  `onlyWhile` marker).
* `federation.outboundCaFile` — a PEM file of CA certificates a partner may
  chain to, beside node's store. A file that cannot be read refuses the request
  (`STS-CORE-0104`, and `kind: 'ca-file'` from `deliverForm()`,
  `fetchPublished()` and `requestConfigured()`).

**Every requester that borrows this policy asks `tlsFor(origin)` here** — the
SAML SP metadata refresh, the RFC 9728 import, the Logout Token, a status list,
the SPIFFE node attestors — rather than reading a setting of its own.
`requestConfigured()` keeps one difference: an `opts.ca` the attestor passes (a
cluster's CA) REPLACES node's store as it always did, and the CA file is asked
only when there is none. `opts.skipVerify` (SPIRE's `skip_kubelet_verification`)
is honoured only while `mode.skipsOutboundTlsVerification()` says so; the
attestor asks first, and says once when product ignores it (`STS-SPIFFE-0116`).
The removed key refuses to start (`STS-CORE-0105`).

### `fetchPublished()`: the third function, and a URL a CALLER supplied (2026-09-17)

`oid4vc/vc_status.ts` fetches a Token Status List or a Bitstring Status List
credential to find out whether a presented credential has been revoked. **That
address comes out of the credential**, which is the caller's kind of URL — the
kind the header at the top of that file says this module will not dial. So
this is a third argument, made in a third function, rather than a name added to
either list:

**WHAT MAKES IT THE ADMINISTRATOR'S IS WHERE IT SITS.** It is inside a document
whose signature has already VERIFIED against a certificate an administrator
wrote into `oid4vp.trustedIssuerCertificates`. The presenter cannot choose it;
the issuer that administrator trusted did. And it is never dialled for a
credential THIS REALM signed — that list is in this service's own store, and a
credential of ours naming somebody else's list is refused rather than followed.
What comes back is verified against the same certificate, so nothing that
arrives is believed on its own say-so (point 5 above).

It keeps every other rule here — the kill switch, the transport policy, the
internal-address check with the
connection pinned in product mode, the body cap, the timeout — and it follows
NO REDIRECT, which the status-list draft's section 8.2 says a client SHOULD do
and its section 11.4 says is where the risk is: a list that has moved is a
failure, and the credential is refused rather than the Location followed. It
sends nothing but `Accept` and answers `{ ok, status, body, contentType, kind,
why, url }`.

### The URLs this service dials that a caller's kind of URL could name

**Moved here verbatim from the root `CLAUDE.md`'s *Things this service
deliberately does not do* on 2026-10-13**, where it was one row of an index
that had grown eighteen exceptions (nineteen since #693, twenty since #1180, twenty-one since #641, twenty-two since #930, twenty-three since #719, twenty-four since #746, twenty-five and twenty-six since #1358 — the dials of #147 and #552, each one older than its row and found undocumented by the #1299 fuzz gate, twenty-seven since #1200, twenty-eight since #1614, twenty-nine since #1590, thirty since #3028, thirty-one and thirty-two since #3513, thirty-three since #3517, thirty-four and thirty-five since #3516); the row is one
line now and points here.
The rule is the row's: this service does not dial a URL a CALLER supplied to
fetch something FROM (`wreqptr`, above) — the URLs it does dial are
addresses somebody asked to be SENT something at. Each exception below is
argued in its own file — `common/CLAUDE.md` (3cf), `common/CLAUDE.md` (3ce), `gnap/CLAUDE.md`, `oidfed/CLAUDE.md`, `oid4vc/CLAUDE.md`, `federation/CLAUDE.md`, `ssf/CLAUDE.md`, `xacml/CLAUDE.md`, `oauth-oidc/CLAUDE.md`, `debugger/CLAUDE.md`, `admin-ui/CLAUDE.md`, `saml/CLAUDE.md`, `spiffe/CLAUDE.md`, `risk/CLAUDE.md`, `common/CLAUDE.md` (3da), `scim/CLAUDE.md`, `authzen/CLAUDE.md`.

* **The one exception is the embedded debugger's api (2026-09-13)**, a separate child process that dials what a console administrator names, allow-listed to this service's own addresses in product mode.
* **The second is the RFC 9728 import on `/admin/applications/new` (2026-09-13)**, an Admin Write act under the federation outbound policy: in product a private address is dialled and pinned when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address is refused.
* **The third is an RFC 9101 `request_uri` (2026-09-13)** — fetched only when the client REGISTERED that exact address, so a request cannot choose it. **Since ASVS 5.0.0 1.3.6 (2026-11-10) it is also dialled under this module's address rules**, because dynamic registration takes one from whoever registers: `federation.outbound` off fetches nothing, `security.outboundAllowedHosts` applies, and product dials a private address and pins the connection to the address it checked when `security.outboundAllowedHosts` admits it, and refuses an unlisted public IP or domain name, or a cloud metadata address (`STS-OAUTH-1004`).
* **The fourth is a STATUS LIST (2026-09-17)** — an address inside a credential, which is a caller's kind of URL; what makes it the administrator's is where it sits, under a signature that verified against a certificate in `oid4vp.trustedIssuerCertificates`, and it is never fetched for a credential this realm signed (whose list is in its own store).
* **The fifth is a SAML MDQ lookup (2026-09-17)** — the operator's `saml2.mdqBaseUrl`, with only a request's entityID as its path, never awaited.
* **The sixth is SPIFFE's `http_challenge` (2026-09-21, #40)** — a host name the attesting agent names, fetched only after it matched the realm's `spiffe.httpChallengeAllowedDnsPatterns` (empty refuses all), private addresses dialled and pinned in product when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address refused, no redirect, 64 bytes.
* **The seventh is an OpenID Connect `sector_identifier_uri` (2026-09-22, #118)** — fetched once, when a client REGISTERS it, through `federation_http.fetchPublished()`, never while issuing.
* **The eighth is a client's registered `jwks_uri` (2026-09-22, #120)** — which the root `CLAUDE.md`'s index named as a refusal until then: fetched when a key is needed, through the same `fetchPublished()`, cached by `oauth-oidc/client_jwks.js`, and never beside an inline `jwks`.
* **The ninth is the Pwned Passwords range API (2026-09-22, #62 P6)** — the operator's `risk.breachApiUrl` with a five-character SHA-1 prefix computed here as its path, product mode only, through `fetchPublished()`; off in every suite stack. Its host is admitted by `risk.breachApiUrl` for this request alone (#2619, `ownDownload`).
* **The tenth is the FIDO MDS3 BLOB (2026-09-23, #105)** — the operator's `risk.mdsUrl`, which no request can name, downloaded by the `risk.mds-refresh` scheduler job through `fetchPublished()` with a cap of its own, its host admitted by `risk.mdsUrl` for this download alone (#2619, `ownDownload`), and imported only after #62's full verification. Since #1157 an administrator's Reload of a removed BLOB dials the same configured address, never another, and only when the version's record names it.
* **The eleventh is a container image's REGISTRY (2026-09-23, #170)** — named by the image a workload runs, so the caller's kind; the docker attestor fetches the image's cosign signature from it only when `spiffe.dockerSigstoreAllowedRegistries` names it (and the token realm, and any blob redirect), https only, every blob checked against its digest.
* **The twelfth is a SIOPv2 `did:web` subject (2026-09-23, #129)** — the presenter's kind of URL, fetched only after it is found ENROLLED on a person's entry (by them, proving the key, or by an administrator), through `fetchPublished()`; an unenrolled one is refused unfetched. Since #693 only for a token whose other checks passed, and its key is held to the one pinned at enrolment (the nineteenth row).
* **The thirteenth is an OpenID Federation Trust Chain (2026-09-23, #132)** — an entity's configuration and each superior its `authority_hints` name, the caller's kind of URL, walked only TOWARDS a Trust Anchor the realm configured, bounded by `oidfed.maxAuthorityHints`, `maxChainDepth` and `maxFetchesPerResolution` with loops refused, through `fetchPublished()`; started by an administrator's act and never by the unauthenticated resolve endpoint.
* **The fourteenth is the Entity Collection crawl (2026-09-24, #136)** — going DOWN the realm's own subtree: a list is fetched only from an entity whose chain to the realm already validated, at the endpoint its resolved metadata names, and each entity on it is only resolved towards the realm; bounded by `oidfed.collectionMaxEntities` and `collectionMaxFetches`, through `fetchPublished()`, started by the `oidfed.collection-crawl` job or an administrator's Crawl now and never by the anonymous collection endpoint.
* **The fifteenth is a FEDERATION PARTNER'S SHARED SIGNALS (2026-09-26, #153; on the relationship since #373)** — the SSF issuer an administrator configured on a federation relationship (`fedSignalsIssuer`, else `fedPeer`); the configuration document is fetched from that issuer's well-known address and must name it, and every endpoint dialled after (stream management, status, subjects, verification, poll, the jwks_uri) is one that document named, through `fetchPublished()`; a request can name none of them.
* **The sixteenth is a GNAP resource server's owner lookup (2026-10-03, #432)** — the administrator's `gnapOwnerLookupUri` template on the resource server's entry, the client choosing only the identifier percent-encoded into its one path segment, through `fetchPublished()`.
* **The seventeenth is a SECRET PUSH DESTINATION (2026-10-06, #221 P3)** — a secrets manager a service account's rotated password is written to: the provider, region, vault URL and address are attributes of a destination's application entry an administrator writes (Admin Write), and no request names one; https only, verified (Vault's request through `outbound_tls.ts` with the destination's own CA), with the destination's own write credential, and never creating a secret. On the no-egress fuzz stack a test push (`POST /admin-api/secret-destinations/test-push`) fails closed at the network, so the refusal carries a DNS marker the `no_outbound_fetch` check allows for that action alone (#1430). The address is the destination's stored endpoint. No other action on that route dials.
* **The eighteenth is GOOGLE'S ANDROID ATTESTATION STATUS LIST (2026-10-06, #256)** — the operator's `devices.androidStatusUrl` (Google's address by default, empty in the suite), which no request can name, downloaded by the `devices.android-status-refresh` scheduler job through `fetchPublished()` with a cap of its own, its host admitted by `devices.androidStatusUrl` for this download alone (#2619, `ownDownload`), and believed only as a list of serials to distrust. Since #1157 an administrator's Reload of a removed list dials the same configured address, never another, and only when the version's record names it.
* **The nineteenth is a SIOPv2 `did:web` BEING ENROLLED (2026-10-20, #693)** — the twelfth's URL, before anybody enrolled it, at two doors only. (1) A person's OWN ENROLMENT TRANSACTION: started from a sign-on session they already hold (`/authn/wallet?siop=1&enrol=1`, refused with no session), answered with an ID Token whose nonce, `aud`, `exp`, `iat`, `iss === sub` and DID syntax have ALL passed before anything is dialled — so the token must answer that transaction, which an unauthenticated caller cannot start — and fetched at most ONCE per transaction (the mark written through the store before the fetch; a second is `STS-VC-0128`). (2) An administrator's by-value enrolment (Admin Write), which fetches the document to pin its `authentication` keys and refuses one it cannot fetch (`STS-ADMIN-0871`) — the checks that need no fetch run first. Both through `fetchPublished()`: the kill switch, https, private addresses dialled and pinned in product when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address refused, no redirect, the body cap and timeout. What it buys is the PIN: the key the proof used is recorded, and the twelfth row's later fetches can no longer hand the sign-in to whoever holds the host next (`oid4vc/CLAUDE.md`, 3ba).
* **The twentieth is an AuthZEN access request's CALLBACK (2026-10-30, #1180; retried since #1202)** — the companion profile's `callback.endpoint`, which the request names, so the caller's kind of URL; what makes it an administrator's is that it must EQUAL one of the URLs registered for the caller (an application's `appAuthzenCallbackUri`, a person's or service account's `stsAuthzenCallbackUri`, written only by the AuthZEN tab's `set-callbacks`, https, no credentials or fragment), checked at the submission, and never one taken from the request alone (rcbj's decision 4). It is SENT to, never fetched from: `federation_http.deliverJson()` under the SENDABLE attribute `authzenCallbackEndpoint` — the kill switch, https verified, no redirect, a private address dialled and pinned when `security.outboundAllowedHosts` admits it, a literal public IP and a cloud metadata address refused, the cap — with a 300-second JWT the realm signs as the Bearer, carrying no `result`. A network error, a timeout or an HTTP 5xx is tried again by the `authzen.access-requests` job, up to `authzen.callbackAttempts`, the wait starting at `authzen.callbackBackoffS` and doubling up to a day (`appAuthzenCallbackConfig` may set either for one of an application's URLs). Each failed try is `STS-AUTHZEN-0091`. A 4xx or a URL the outbound policy refuses is not tried again. When the delivery will not succeed the task's own status is unchanged and the give-up is `STS-AUTHZEN-0135`, because the status endpoint is the record (`authzen/CLAUDE.md`).
* **The twenty-first is an AUDIT EXPORT DESTINATION an administrator names (2026-11-01, #641)** — a webhook URL, a Splunk HEC URL, or a syslog TLS host, SENT to, never a caller-supplied fetch. `https` by default (`common/outbound_tls.ts`); product mode refuses plain `http`; skip-TLS is development-only and ignored in product mode; a CA file sits beside node's store; no userinfo. Loopback, link-local and private addresses, including RFC 6598 `100.64.0.0/10`, are refused in product mode unless `auditExport.allowPrivateDestinations` is on. Cloud metadata addresses are refused in every mode, and while that setting is on. Development mode still allows a loopback host whose every resolved address is loopback. The name is resolved before connect, a private answer is refused, a lookup failure at send pauses the destination, and a redirect is left unfollowed (`common/audit_export.ts`, `common/CLAUDE.md` 3da).
* **The twenty-second is a PERSON'S WEBFINGER (2026-11-03, #930, rcbj's decision)** — `/federation/webfinger/{id}`, where a person types an identifier and this service asks the host it names who their OpenID Provider is (OpenID Connect Discovery 1.0 section 2). The host is the caller's to choose, which is why it is an exception: OFF by default per relationship (`fedWebFinger`, with `fedDiscovery`), through `fetchPublished()` (https only, verified; private addresses dialled and pinned in product when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address refused with the connection pinned; no redirect; the cap and timeout); the issuer it names must lie WITHIN `fedPeer` — parsed, never a string prefix: the same scheme, host and effective port, no userinfo, query or fragment, and `fedPeer`'s path or one below it at a `/` boundary (`FederationSp.issuerWithin()`) — so it selects only within the partner an administrator configured; its discovery document must name it exactly; and nothing continues until the person follows the link the answer shows. The registration endpoint and the discovery document after it are the administrator's kind (named by a document of an issuer bounded by `fedPeer`). A FAPI 2 profile's pushed authorization request endpoint is the same kind (#931): that document names it, `fetchPublished()` dials it, and it is not a directory attribute and not in `DIALLABLE`. So are the `mtls_endpoint_aliases` a `1-advanced` relationship dials instead of the token and UserInfo endpoints (#931, RFC 8705 section 5): the issuer's own document names them, and they are dialled as the attributes they replace.
* **The twenty-third is a PARTNER'S PROFILE PHOTO (2026-11-05, #719, rcbj's ticket)** — the `pictureUrl` a configured partner's signed assertion or verified token mapped onto a person, so a URL an administrator's partner names and not a request. Dialled only after that sign-in has a session, never awaited (`federation_sp.ts` `copyPartnerPhoto()`, `common/profile_photo.ts` `noteFederated()`), through `fetchPublished()`: the kill switch, the transport policy, private addresses dialled and pinned in product when `security.outboundAllowedHosts` admits it, and a literal public IP or cloud metadata address refused with the connection pinned, no redirect, `profilePhoto.maxStoredBytes` as the cap, ten seconds. What comes back is an image or it is dropped, the bytes deciding (`STS-FED-0221`), and it is rewritten without its metadata before it is kept. Off with `profilePhoto.cacheFederated`; not asked again of the same address within a week. Failing leaves the partner's address on the claim, as before #719.
* **The twenty-fourth is a BLUESKY ACCOUNT'S DATA SERVER (2026-11-05, #746)** — named by a DID's document, so the caller's kind of URL; what bounds it is that it is reached only with a DID the relationship's own issuer answered, a did:plc read from the operator's `federation.atprotoPlcDirectory`, through `fetchPublished()`, and only to ask whether that server names this issuer. `atproto_client.ts`. A did:web is refused rather than dialled.
* **The twenty-fifth is an OpenID CONNECT CLAIMS PROVIDER (#147, 2026-09-24; named here #1358)** — OpenID Connect Claims Aggregation (`oauth-oidc/CLAUDE.md` 3bh). When an administrator registers or updates a provider on `/admin/claim-providers` (`POST /admin-api/claim-providers/add-provider`, `update-provider`), and when a claim is later aggregated, `oauth-oidc/claims_providers.ts` dials the PROVIDER'S own addresses — its `.well-known/openid-configuration`, `jwksUri`, `tokenEndpoint` and `claimsEndpoint`, all configured by the administrator, none named by a request — through `federation_http.requestConfigured()` (the outbound kill switch, https only in product, the outbound TLS policy). On the no-egress fuzz stack the dial fails closed at the network, so the refusal carries a `getaddrinfo`/`ENOTFOUND` the `no_outbound_fetch` check now allows for this route alone.
* **The twenty-sixth is an OUTBOUND SCIM SERVICE (#552, 2026-10; named here #1358)** — `scim/scim_client.ts`, this service PROVISIONING INTO somebody else's directory. A reconcile (`POST /admin-api/scim/clients/reconcile`, and the `scim-client.reconcile` job), a connection test (`POST /admin-api/scim/clients/test-connection`, #1405) and every queued change dial the SCIM endpoint an administrator configured on the client's entry (its base and `/Users`, `/Groups`, `/ResourceTypes`), SENT to with the client's own bearer, never a request-named URL, through `common/outbound_tls.ts` and `oauth-oidc/outbound_delivery.ts`. `scim/CLAUDE.md` argues it. As above, the no-egress refusal carries a DNS marker the check allows for the reconcile and the connection test, and for no other action on this route.
* **The twenty-eighth is a GNAP PUSH FINISH URI (#171; named here #1614, 2026-11-24)** — RFC 9635 section 4.2.2, where the client asks to be told by POST that interaction has finished, so the caller's kind of URL, and SENT to, never fetched from. Registered on the client's entry in product (`gnapFinishUri`), held to GNAP's own transport policy, and since ASVS 5.0.0 1.3.6 dialled under this module's address rules too: `federation.outbound` off sends nothing, `security.outboundAllowedHosts` applies, and product dials a private address and pins the connection at the push when `security.outboundAllowedHosts` admits it, and refuses an unlisted public IP or domain name, or a cloud metadata address, at the grant request and again at the push (`STS-GNAP-0606`, `gnap/CLAUDE.md`).
* **The twenty-ninth is a PARTNER'S `registration_client_uri` (#1590, 2026-12-16)** — RFC 7592's client configuration endpoint, named by the registration answer of the partner an administrator configured, so the partner's kind of URL and never a request's. Dialled once at most per attempt, with DELETE, only to remove a client this service registered and could not record, with the registration token kept sealed until then, through `fetchPublished()` and every rule it applies.
* **The thirtieth is an AGENT PLATFORM'S `jwks_uri` (#3028, 2026-12-23)** — the key URL a Security Administrator wrote on the platform's registration, https only; an assertion chooses the registration by its issuer and names no URL that is read. Fetched and cached by `oauth-oidc/client_jwks.js`, like the eighth.
* **The thirty-first is a DOMAIN'S ISSUER AUTHORIZATION POLICY (#3513, 2026-12-28)** — the domain of the email address in an identity assertion, so the asserting issuer's kind of host, which is why it is an exception. Asked only while `oauth2.identityAssertionTrustPolicy` is on, on a server whose `trustPolicy` lists `domain_authorized_issuer`, and after the assertion's signature verified. The DNS question goes to the operator's `oauth2.trustPolicyResolver` alone and has to come back validated by DNSSEC; the https address the record names is then read through `fetchPublished()` under this module's address rules, with a cap, no redirect and a cache (`oauth-oidc/issuer_authorization_policy.ts`).
* **The thirty-second is the PUBLIC SUFFIX LIST (#3513)** — the operator's `oauth2.publicSuffixListUrl`, which no request can name, fetched through `fetchPublished()` when a policy first asks about a domain and at most once a day (`common/public_suffix.ts`). In product both hosts have to be in `security.outboundAllowedHosts`.
* **The thirty-third is an AGENT PLATFORM'S METADATA (#3517, 2026-12-28)** — RFC 8414's or OpenID Connect Discovery's address derived from the issuer a Security Administrator registered, https only, and only when that registration says its keys are found there; then the `jwks_uri` that document names, https only. The document's `issuer` has to be the registered one exactly. An assertion chooses the registration by its issuer and names no URL that is read. `oauth-oidc/issuer_metadata.ts`, cached, through `fetchPublished()`.
* **The thirty-fourth is a CLIENT'S OWN `client_id` (#3516, 2026-12-28)** — the URL of its Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03). It is the closest of all to the thing the rule refuses, since the URL arrives in the request, so what makes it argued is what stands in front of it: `oauth2.clientIdMetadataDocuments` is off by default, and **nothing is dialled unless an administrator's list names the exact URL or its origin** (`oauth2.clientIdMetadataAllowed`; an entry by origin does not admit a query). A request therefore chooses among addresses an administrator chose, **unless `oauth2.clientIdMetadataAnyPublisher` is on (#3716), off by default**: then it is any PUBLIC address, `oauth2.clientIdMetadataInternalAddresses` or not, and one source address may cause 120 fetches a minute. https only, no redirect, `application/json` only, `oauth2.clientIdMetadataMaxBytes`, five seconds for the WHOLE call (`fetchPublished()`'s `deadlineMs`), one fetch of a URL at a time across the cluster and sixty a minute to one host. **Stricter than the other dials about addresses**: `publicOnly` refuses an internal one in development mode too and whatever `security.outboundAllowedHosts` says, unless `oauth2.clientIdMetadataInternalAddresses` is on. That holds for the document, its logo and **every address the document names** (`jwks_uri`, `sector_identifier_uri`, `request_uris`, and the logout, command and CIBA addresses, and a Shared Signals push endpoint it names on a stream), at each connection and not only when the document is read (`applications.dialsPublicOnly()`). The act *Register from a document* dials a URL an administrator typed, by the same function and the same bounds. Its `jwks_uri` is the eighth. `oauth-oidc/CLAUDE.md` argues the rest.
* **The thirty-fifth is that client's `logo_uri` (#3516)** — only while `oauth2.clientIdMetadataLogos` is on, and only for a client on `oauth2.clientIdMetadataReviewed`. Dialled by this service so that a person's browser never is told to (section 10.9), under the same bounds and 128 KB, held to be an image from its own bytes, and served from here.
* **The twenty-seventh is an EXTERNAL AUTHZEN PDP (#1200)** — `authzen.externalPdpUrl`, the `POST /access/v1/evaluations` an administrator configured, never a request. This authorization server dials it through `federation_http.requestConfigured` before it issues an OAuth access token for an RFC 8693 exchange, and only while `authzen.externalPdp` is on. Mutual TLS, absolute https only (plain http is refused even when `federation.outboundAllowHttp` is on), no userinfo, query or fragment. No answer means no token. `authzen/CLAUDE.md` argues it.

---

## `federation_map.ts`: THE OIDC HALF IS DERIVED, NOT WRITTEN

`../oid4vc/vc_claims.ts`'s `VC_ATTRIBUTES` already carries, for every LDAP
attribute this service knows how to put on a person, the OpenID Connect claim
name it corresponds to — the credential issuer needed exactly that mapping in
the other direction. Writing a second table here would be writing the same
twenty-five pairs again, and the copy would be the one nobody updated when a row
was added. So the OIDC direction is **inverted from that catalogue at require
time.**

The SAML `urn:oid:` names and the AD FS claim URIs ARE written here, and they
have to be: nothing else in this repository has ever had to READ one. This
service emits attributes under names its own console chose; a partner emits them
under names its own product chose, and the two vocabularies overlap only by
accident.

### Three layers, and layer 3 is the decision most likely to be undone

1. the relationship's own `fedAttributeMap` — a statement about THIS partner, so
   it wins;
2. the default table;
3. **nothing.** An unrecognised name is NOT written to the entry. It is recorded
   as unmapped, listed on the result page, logged at INFO and shown on
   `/admin/federation`.

The tempting alternative is to write it under its own name, which would make the
feature look better on the first run. It is refused because **this directory has
no schema** — an attribute nobody defined is accepted silently everywhere here —
so nothing downstream would ever report that the name was wrong. Listing them as
unmapped is what turns a partner's fifteenth claim into a line somebody can act
on, and mapping it is one form field away.

**The list on `/admin/federation` was promised here and not built until #94
(2026-09-28).** It is `federation.js`'s `recordUnmapped()` / `unmappedOf()`: a
per-realm persisted store (`federation.unmapped`, in `sts_minted`) of the names
each relationship's partner sent and nothing wrote, at most 50 per
relationship, written only when a name is new, its reason changed or an hour
has passed. It is drawn under `fedAttributeMap` as *Sent and not written*, each
row with a Map form holding `<name>=`, and returned as `unmappedAttributes` by
`GET /admin-api/federation?id=`.

Two nodes recording names for one relationship each wrote the list they
read, so the store MERGES (`mergeUnmapped()`, #2903): the union of the
names, each as seen last, the earlier `first`, the cap applied by `last`.

### A mapping may not target what this service keeps (#94)

Until #94 a `fedAttributeMap` target was not looked at. `groups=memberOf`
put a partner's value into a person's group memberships, which grant console
roles. `x=pwdAccountLockedTime` disabled them. `x=stsTotpCredential` replaced
their second factor. **`common/sourced_attributes.ts` is the rule**, shared
with #94's attribute sources:
* **refused by prefix:** `sts*`, `app*`, `fed*`/`federation*`, `pwd*` and
  `hoba*`, so the next credential attribute is covered without an edit;
* **refused by name:** `uid`, `objectClass`, `memberOf`, `userPassword` and the
  operational attributes.

**`mail` is not refused**: a partner's `email` is the default table's ordinary
target. It is held at three points:
* `update()` refuses the mapping on write (`STS-FED-0151` not a mapping,
  `STS-FED-0152` a refused target). Removing one is never refused, so a mapping
  written before #94 can be taken off.
* `federation_map.ts`'s `mapIncoming()` drops it at sign-in as unmapped, with
  the reason (`STS-FED-0153`).
* `ldap_server.js`'s `applyFederatedAttributes()` refuses it at the write.

### Two names for one attribute: values concatenated, each kept once (#189)

Two incoming names that map to one directory attribute have their values
CONCATENATED — a directory attribute is multi-valued — but **an identical value
is kept once**, because an LDAP attribute's values are a set (RFC 4512 section
2.3). It was a blind concatenation until #189 made this service's own identity
provider send `mail` both as the AD FS claim URI and as the X.500/LDAP profile's
`urn:oid:0.9.2342.19200300.100.1.3` (Shibboleth reads one, AD FS-configured
providers the other); a relationship in front of it then wrote `mail: [x, x]`,
which `tests/protocol/sts_federation_realms.js` caught and
`tests/saml_interop_findings.js` (section H) now holds.

### The username is the one mapping that cannot be got wrong quietly

Everything else on the entry is decoration; the username decides WHICH ENTRY.
Getting it wrong means either a second entry for somebody who already has one
or — far worse — a foreign partner's `alice` landing on the local `alice`.

That second case is the confirm lookup and `any-existing`, and this service
answers it with **`federation.usernamePrefix`**: empty by default, so those
two share the local namespace, because a mock exists to be pointed at things
and a prefixed confirm-name misses the local person. Set it the moment that
lookup must not meet a local account. It is applied AFTER the username is
chosen and reduced, so changing it cannot change WHICH incoming value was
used. It is not the name an entry is created under. Since #358 that uid is
`<relationship>~<subject>` (`provisionedName()`), prefix or not; the paragraph
*Creating anybody* below is that rule.

---

## THE IDENTITY-PROVIDER HALF IS NARROW ON PURPOSE

Every protocol endpoint here already issues to anybody that asks, so an
identity-provider-side relationship changes nothing about whether a partner is
ANSWERED. It adds two things: the partner is marked as a federation partner
rather than a test client, and **`fedRelease` decides which attributes are
released to it.**

`releaseFilterFor(context)` is consulted by `admin_stats.js` at its two existing
funnels — `jwtClaims()` and `samlAttributes()` — **and by nothing else.** What it
can remove is exactly what those two functions ADD: the typed claims, the
directory-attribute claims and the groups claim. It cannot remove `sub`, `iss`,
`exp`, a NameID or anything else a protocol module puts in an artifact itself,
and that is not a limitation to fix later:

* those are the protocol's own, not attributes about a person, and a
  partner-specific `exp` is a lifetime rather than a release rule;
* every one of them is what makes the artifact verifiable at all, so a release
  list that could drop `iss` would be a form producing assertions that fail to
  verify with nothing pointing back at the page — which is exactly the argument
  `setClaimSet()` already makes for refusing the reserved names on the way IN.

**A relationship with NO release list declared filters nothing.** That is the
difference between "release nothing to this partner" and "this partner has no
release policy", and they must not be the same state: the second is what every
partner is on the day it is created, and treating it as the first would mean
registering a partner silently stopped it receiving what it received the day
before. The console says so where the list is empty, and so does the API.

**A LIST THAT MOVES IS A CLAIM CHANGE FOR TOKENS ALREADY ISSUED (#238,
2026-09-26).** `update()` and `remove()` compare the relationship's policy
before and after (`releasePolicyOf()`: an enabled identity-provider-side
relationship naming an application and a list, or none), and when it moved,
`announceReleaseChange()` sends CAEP `token-claims-change` to each person
holding a live artifact for that application — the names whose
released-or-not answer changed, with what the artifact would carry now —
through `admin_stats.announceClaimsReshaped()`, lazily (rule 3o: that module
requires this one). A relationship is created disabled, so `create()` moves
nothing. `ssf/CLAUDE.md` has the fan-out.

**It applies LAST**, after the three layers that produce claims, because it is a
filter rather than a source. Applied earlier, a typed claim could lose to an
attribute claim purely because the typed one had already been filtered out.

The index is rebuilt on a five-second timer rather than kept up to date, and
both halves of that are deliberate: **rebuilt**, because there are four doors
onto these entries and only two come through this module, so an index this
module maintained would be wrong exactly when somebody had just edited the entry
by hand; **on a timer**, because the alternative is walking the register on every
token issued.

### What it deliberately does NOT store

An identity-provider-side relationship names an application (`fedApplication`)
and stops — plus, since 2026-08-26, the two attributes that say HOW this
service authenticates for that partner; see `fedAuthnMechanism` below, which is
the one thing on this side that is not a pointer and not a filter. That partner's entityID, its assertion consumer service, its redirect
URIs and its signing certificate are on the `ou=applications` entry, where every
protocol module already reads them. **Copying any of them here would be the
two-stores failure this repository is arranged to avoid, and the copy would be
the one an operator edited.**

The service-provider side is the opposite case and holds everything, because
there is nothing on the other side to hold it: `ou=applications` is "what this
service has been ASKED ABOUT", and a foreign identity provider asks this service
for nothing at all.

---

## WHAT A FEDERATED SIGN-IN WRITES, AND THE ONE FUNNEL IT GOES THROUGH

`completeSignIn()` does five things in an order that is not arbitrary: map,
then **check the subject** (#109 — `subjectDecision()`, which writes nothing and
may send the person to sign in here first), then the relationship's counters,
then the partner's application record, then the session — **last**, because it
is the thing that has an effect outside this process and everything above it is
a record of why. The identity funnel runs inside that last step, as the next
paragraph explains, and it is where the LINK and the partner's attributes are
written — which is why the subject check has to come before it. The last three
are `finishSignIn()`, which the linking step calls too.

**It calls `authn.startSession()` and NOT `stats.recordAuthentication()`.** It
was written the other way round first and produced TWO authentication records
for one federated sign-in: `/admin/users` counted every arrival twice and the
audit log carried a duplicate of each, because `startSession()` has always
recorded the authentication itself. That is what `startSession()`'s **sixth
argument** exists for, and its own header carries the reasoning:

* `methodPhraseFor()` answers "sign-in screen (password)" for an `amr` it does
  not recognise, which is exactly wrong for somebody who never saw that screen;
* the mapped attributes have to ride the funnel to the directory, and there is
  no other way in.

A caller passing nothing behaves exactly as every existing caller did.

### The `federation` field on the observer payload, and why it is not a slot

`admin_stats.js` passes `federation` through to `ldap_server.js` untouched, on
the payload the user observer already carries. That is rule 3e's test applied
rather than skipped:

* a new EVENT would be wrong on its own terms — this IS an authentication, and
  filing it as something else would take a federated sign-in off `/admin/users`,
  which is precisely where somebody looks for one;
* a new SLOT would be an indirection bought for nothing. `certificate` and
  `linkedTo` already established that a family with an extra fact about the
  identity puts it on this payload, and this is the third.

### `applyFederatedAttributes()` OVERWRITES, and that is the opposite of the sweep beside it

`applyVcAttributes()` fills only what is ABSENT. This one ASSIGNS, and the two
have to differ: that one writes an INVENTED persona and this one writes what a
real identity provider actually asserted. Merging would mean
`alice@example.invalid` — invented the first time anybody named alice — beating
the address her employer's identity provider just sent, permanently, with
nothing on any page saying why. Accumulating would mean one `mail` value per
sign-in.

It never touches `uid`: that is what `namePlan()` put in the RDN, and a partner
sending a different one would leave an entry whose DN and whose `uid` name two
different people.

An attribute that was on the entry and is NOT in this assertion is left alone. A
partner that stopped releasing `title` has not said the person has no title.

**`federationAttribute` is the useful one and has no analogue anywhere else
here.** A federated `mail` and an invented `mail` are indistinguishable on the
entry — both are ordinary directory attributes — and telling them apart is
exactly the question a person reading a federated directory entry has.

**It is TOLD since #94 (2026-09-28).** A write that changed a value describing
a person who already existed calls `noteAccountChange('updated', …)` with the
entry before and after. That call reaches:
* CAEP `token-claims-change`, for what their live tokens carry;
* RISC, for an identifier;
* the former address, told of a new `mail`, the mail flow's notice;
* Provider Commands.

Until then this was the one silent door onto a person's attributes: a partner
could change someone's address and nothing downstream heard. It fires once
per write, and not for a sign-in that changed only `federationLastSeen` or
the provenance attributes. It does not fire for an entry the sign-in
created, because its creation is announced by the create.

---

## THE FIVE PROTOCOLS, AND WHERE EACH IS GENUINELY DIFFERENT

(A sixth, `ssf`, signs nobody in and is not among them: see *A PARTNER'S
SHARED SIGNALS* below.)

**SAML 2.0** is the ordinary case: an `<AuthnRequest>` out, a `<Response>` back
on the POST binding. `ProtocolBinding` asks for HTTP-POST always, because a
Response on the Redirect binding is DEFLATEd into a URL and a signed assertion
of a few kilobytes does not reliably fit in one. The outbound request is
unsigned on the Redirect binding even when `fedSignRequest` is on, and it says
so in the log rather than dropping it silently: that binding signs the QUERY
STRING with a `Signature` parameter rather than carrying an enveloped
`ds:Signature`, which is a different construction this service does not build.

**WHAT IS READ OF A SAML 2.0 ANSWER IS READ FROM THE SIGNED ASSERTION
(2026-12-23).** A partner may sign the assertion alone, and then the
`<Response>` around it is anybody's to write: its `Issuer` was compared instead
of the assertion's, and its `InResponseTo` stood in for one the assertion did
not carry. `confirmationCheck()` asks the assertion's own bearer confirmation
for `Recipient`, `NotOnOrAfter` and `InResponseTo` (saml-profiles-2.0-os
section 4.1.4), in every mode, and the Response's `Issuer` and `Destination`
are checked IN ADDITION, where it has them.

**`refusedFlow()` IS THE ONE PLACE A FLOW IS HELD TO ITS BROWSER AND ITS
RELATIONSHIP**, for all five protocols: WS-Federation had neither check and SAML
lacked the second. `takeContext(handle, kind)` answers and spends only a
context of the kind asked for, so a handle of one step is nothing at another's
door. **`claimAssertionOnce()` passes `keepBelow: 400`**, because a sign-in that
resumes what the person was doing ends in a 303 and a claim by itself is kept
only by a 2xx, and it remembers for exactly as long as `conditionsCheck()`
accepts (`assertionEndsAt()`, the skew included). A sign-out's claim is bound to
its answer the same way, so a partner told 503 may send the token again.

**SAML 1.1 has no request message at all**, so there is nothing for a response
to be `InResponseTo`. The browser goes to an inter-site transfer service
carrying a `TARGET`, the handle rides on that, and `fedAllowUnsolicited` is
forced ON at creation — written onto the entry rather than special-cased at the
endpoint, because a reader of the entry should not have to know that.

**THE `shire` IS THE PLAIN ACS URL, AND THE HANDLE RIDES ONLY IN `TARGET`
(#2979).** Until #2979 the shire carried `?fedctx=<handle>` too, so that a
partner ignoring TARGET still returned it on the query; a product-mode partner
compares the shire EXACTLY against the address it registered (this service's
own SAML 1.1 IdP does), no registration holds a per-flow handle, and realm-to-
realm SAML 1.1 was refused. `TARGET` stays a URL — this relationship's ACS
address with `?fedctx=` — and `saml11HandleOf()` reads the handle from the
posted TARGET only when its PATH is that address, for both the cell relay and
`consumeSamlResponse()`; any other TARGET (a partner-initiated sign-in's
resource) names no flow and is served unsolicited. `fedctx` on the query is
still read after it, for a flow started before the upgrade.

**WS-Federation** wraps a SAML 1.1 **or** SAML 2.0 assertion in an RSTR, and
which one decides the id attribute the signature reference resolves through. See
the trap above.

**OpenID Connect** runs the authorization code flow by default;
`fedResponseType: id_token` with `response_mode=form_post` is the shape that
needs **no back channel at all**, which is the only way to federate with an OIDC
partner from a deployment with no egress. PKCE is ALWAYS sent, in both
OAuth-shaped protocols and whatever the partner advertises, and there is no
setting to turn it off — the one thing worse than not sending PKCE is a flag
that stops. The `nonce` check is OpenID Connect Core section 3.1.3.7 step 11,
and it is the check `oauth2_bcp.js` records as `enforced: 'no'` on the ISSUING
side because nothing there can observe a client doing it. Here this service IS
the client, so it does it. **Since #930 the other five response types and the
fragment response mode are taken too, and a token without the nonce is refused
from either endpoint** — see *THE OPENID CONNECT RELYING PARTY PLANS* below.

**OAuth 2.0 is a distinct protocol here rather than OIDC with a flag**, because
what identifies the person is a different artifact — and getting that wrong is
the whole of what goes wrong when people use OAuth 2.0 for authentication.
Neither of its two shapes is authentication in the sense OIDC means: an access
token says a client was AUTHORIZED, not that a person signed in just now. It is
supported because real deployments do it, and **it warns on every sign-in**,
because doing it silently would be this repository teaching the mistake.

### A PARTNER'S JWT ACCESS TOKEN IS HELD TO RFC 9068 (#2980, 2026-12-19)

**Where the relationship reads the person off a JWT access token, it is that
token's RESOURCE SERVER, and RFC 9068 section 4 is what a resource server
must check.** `finishOauth2()` did steps 2, 3 and 5 through
`verifyForeignJwt()` (issuer, signature, expiry) and not steps 1 and 4, so a
token the partner minted for ANY of its APIs — or an ID Token signed by the
same key — signed a person in here. `FederationSp.accessTokenRefusal()` now
does both, after the signature, in every mode (oauth-oidc/CLAUDE.md 3ah's
reasoning: the profile is what the token IS, and this service's own resource
servers check it in every mode too):

| Step | Refusal |
|---|---|
| 1, the header `typ` is `at+jwt`, read and compared through `jwt_access_token.ts` (RFC 7515 4.1.9's case and `application/` rules) | `STS-FED-0272` |
| 4, `aud` contains `fedAccessTokenAudience`, compared WHOLE (an array is any-of) | `STS-FED-0273` |
| 4 with nothing to compare — the field cleared while a sign-in was at the partner | `STS-FED-0274` |

**`fedAccessTokenAudience` HAS NO DEFAULT, AND THE KEYS WITHOUT IT ARE NOT
READY.** Nothing here can be derived: section 3's default audience is the
authorization server's choice and unknown to the client, and `fedClientId`
names the client, not a resource — a token addressed to its own client is
exactly the confusion step 4 exists to stop. So `readinessOf()` names the
field once `fedJwks` or `fedJwksUri` is set on an `oauth2` relationship (the
keys are what select the JWT path; without them the token goes to
`fedUserinfoUrl` and is never read, and nothing changes there). That turned
existing relationships of this kind not-ready on upgrade, and was meant to:
the alternative was a default that let the gap stay open.

**ONE VALUE, NOT A LIST.** A relationship is one resource server with one
identifier, and the identifier is also what is ASKED for (below); a list
would widen what is accepted to tokens addressed to several APIs, which is
the thing being closed.

**THE AUDIENCE IS ASKED FOR AS WELL AS CHECKED, WHERE THE SPECIFICATION
ALLOWS IT.** An absolute URI with no fragment is sent as RFC 8707's
`resource` in the authorization request (`authorizationParams()`) and the
token request (`redeemCode()`), through `FederationSp.resourceIndicatorOf()`
— the standard way to have a token minted for a resource. A partner that does
not implement RFC 8707 ignores it (RFC 6749 section 3.1), and one that does
and does not know the resource answers `invalid_target`, which is right: the
token it would otherwise mint could not pass step 4. **A value that is not an
absolute URI is checked and NOT sent**, because RFC 8707 section 2 takes
nothing else and sending it would be an invalid request; partners address
tokens by an API's name too — this service's own authorization server does,
when a scope names another application's client id (oauth-oidc/CLAUDE.md,
*A SCOPE THAT NAMES ANOTHER APPLICATION IS AN AUDIENCE TOO*), so a
relationship to an iya-sts realm whose `fedScope` names `hrcloud-api` sets
the audience to `hrcloud-api`. `resource` is not added to
`RESERVED_AUTHORIZE_PARAMS`: an administrator's `fedAuthorizeParams`
`resource=` is still sent where this service sends none, and never beside
the one it does (`authorizationParams()` sets its own first).

Tests: `tests/federation_jit.js` 7c-7j.

---

## THE ERROR AND OUTCOME PAGES OF THIS SERVICE'S OWN FLOWS (#580, 2026-10-12)

#569 converts every page this service defines for itself into a static
surface, and **never touches what a specification's endpoint answers**
(rcbj, 2026-10-12). #580 is the error and outcome pages, and its first step
was this inventory: every candidate page, which kind it is, and so whether
it is converted.

| Page | Where it is drawn | Kind | Converted |
|---|---|---|---|
| The federation landing page, `GET /federation` | `federation_sp.ts` `indexEndpoint()` | this service's own | **yes** |
| `/federation/login/{id}`'s refusals — off (404), no such relationship (404), the other direction (400), signals only (400), disabled (403), not fully configured (409), the OpenID Federation OP not trusted (502), a failure while starting (500) | `loginEndpoint()`, through `refuse()` and `page()` | this service's own (the START of an outbound request is not a protocol endpoint: nothing a specification defines arrives there) | **yes** |
| `/federation/link/{handle}`'s refusals — off (404), no link waiting (400), unusable relationship (403), another browser (403), the local sign-in ended (403), no fresh local sign-in (403), the subject now names somebody else (403), the subject decision refusing again, the session refused (provisioning, risk, the issuance policy, an attribute source) — and its OUTCOME, the signed-in page where nothing asked to be returned to | `linkEndpoint()`, and through it `refuseSubject()`, `finishSignIn()` and `startFederatedSession()` | this service's own (#109's linking step is this service's invention) | **yes** |
| The outbound HTTP-POST binding page (`postBindingPage()`) on `/federation/login/{id}` | `federation_sp.ts` | a protocol document (SAML 2.0 HTTP-POST binding; #569's list of eight) | no |
| The assertion consumer service `/federation/acs/{id}`: its refusals, `beginLinking()`'s, and the signed-in page with no `returnTo` | `consume()`, the same `refuse()` and `startFederatedSession()` | a specification's endpoint (SAML ACS, WS-Federation `wreply`, OAuth `redirect_uri`) | no — #580's body lists it |
| `/federation/metadata/{id}` and `/federation/jwks/{id}`'s 404 pages | `metadataEndpoint()`, `jwksEndpoint()` | a metadata endpoint's answer; not a page a person is sent to | no (left server-drawn) |
| `federation_slo.ts`: `refuse()` and every signed-out, confirm and front-channel page | `federation_slo.ts` | a specification's sign-out endpoints | no — #580's body lists `refuse()` |
| The emailed factor's end pages (`endPage()` in #580's body) | `authn/email_factor.ts` | this service's own | **already**, by #573: `endAnswer()` answers `/authn-api`'s JSON and `authn/web_authn_email.ts` draws it |
| The wallet sign-in's error and closed pages (`failed()`, `closedPage()` in #580's body) | `oid4vc/vc_signin.ts` | this service's own | **already**, by #574: `refuse()`/`closed()` answer `/authn-api/wallet`'s views and `oid4vc/web_vc_signin.ts` draws them |
| The authorization endpoint's error interstitial (`sendRedirectInterstitial()`) | `oauth-oidc/oauth2.ts` | RFC 6749 §4.1.2.1 / RFC 9700 §4.11.2 | no — #580's body lists it |
| `/oauth2/logout`'s pages (`logoutAnswer()`), the front-channel fan-out, `/oauth2/check_session` | `oauth-oidc/oauth2.ts` | specification endpoints (#577 narrowed) | no |
| `samlError()` (SAML 2.0 and 1.1), `wsfedError()` | `saml/`, `ws-federation/` | a SAML Response or a WS-Federation fault | no — #580's body lists them |
| Express's `Cannot GET /path` | Express | the 404 the root `CLAUDE.md` forbids replacing | no |
| `/tls/*` and the SPNEGO diagnostics; the demonstration issuer and verifier; the mock relying parties; the endpoint description pages | `tls/`, `kerberos/`, `oid4vc/`, the RPs, every family | other tickets (#583, #582, #581, #584) | not here |

So what #580 converts is all in this directory: three pages of
`federation_sp.ts`'s own flows. The rest of the section says how.

**THE ASSERTION CONSUMER SERVICE'S REFUSALS ARE `common/error_page.ts`'s
PAGE SINCE #1327** (still server-drawn, never the shell): `refuse()` off the
surface, and `consume()`'s two 404s, draw through `refusalPage()` — the
sentence for the code marked (`federationErrors.refusal.<code>`, else
`federationErrors.refusal.general`), the "refuses rather than accepts" note
collapsed, the portal, and the diagnostics (relationship, partner,
RelayState / state / wctx, who is signed in, the English `what` and `why`).
`refuse()`'s sixth argument is DATA since then, `{ error, rows }`: a value
the partner sent (a SAML StatusCode, an OAuth `error`) for the box, and
diagnostics rows (the attributes it sent, the configured certificate's
prefix). Status, error code, `fedLastError` and the audit row are as they
were; the page gains `Cache-Control: no-store` and loses the console and
`federation/CLAUDE.md` pointers. The metadata and key-set 404s stay
English: a program fetches those documents. `tests/federation_pages.js` 4a–4c.

**A partner's sign-out refused in a browser is the same page (#1327)**:
`federation_slo.ts`'s `refuse()` and `relationshipFor()`'s two 404s draw it
in the person's language, the sentence chosen by the code marked
(`federationSloErrors.refusal.<code>`, then a general one), "no session was
ended" kept below the box, the English `what` and `why` among the
diagnostics. The back channel's JSON (`refuseJson()`) is unchanged. **The
two 200 outcome pages are NOT the error page** — "Signed out here, and not
at the partner" (`STS-FED-0125`) and "Nothing to sign out" (`STS-FED-0122`,
for WS-Federation and inside the Front-Channel Logout frame) are outcomes,
not refusals — **but they are translated too (rcbj, #1327)**, in their own
layout and status, from `federationSloErrors.outcome.*`, with the language
chooser (the 0125 page's returns to the front door, since the partner's
answer it drew is spent; the frame has none, nobody reads it). The
partner's name, StatusCode and StatusMessage are data.
`tests/federation_signout.js` 5c-ii, 5m, 5n.

### Each is the shell, carrying its view (`federation_pages.ts`)

**A page that only SAYS something has nothing to fetch**: the landing page's
facts, a refusal and a sign-in's outcome exist only on the response that
carries them. So each of the three answers the federation pages' shell
(`common/shell_document.ts`) with its view in `data-sts-state` —
`kerberos/spnego_authn.ts`'s arrangement (#575), which GNAP's refusals follow
(#578) — and `/federation/pages.js` draws it. There is no API and no act: the
one form on these pages is the language chooser, which posts to
`/authn/language` and draws the page again from the same view.

**What does not change**: each page's STATUS (404, 400, 403, 409, 500, 502,
200), the error code marked on the response and the audit row, `fedLastError`
on the relationship, and that nothing redirects. The one header that changes
is the policy (`script-src 'self'`, `connect-src 'self'` plus the sign-in
service's origin where it is on another listener, `style-src 'self'`), through
`app.contentSecurityPolicy()`. `Cache-Control: no-store` is on every one,
where the two 404s had none.

**WHICH RESPONSE IS A PAGE OF THIS SURFACE IS DECIDED BY THE ENDPOINT, not by
the helper that draws it.** `refuse()`, `refuseSubject()` and
`startFederatedSession()`'s signed-in page are shared by the login and linking
endpoints and the assertion consumer service, whose answers are a
specification endpoint's and stay server-drawn. So `loginEndpoint()`,
`linkEndpoint()` and `indexEndpoint()` call `FederationPages.mark(res)` first,
and the shared helpers ask `FederationPages.onSurface(res)`. A new caller of
`refuse()` from the ACS needs nothing; a new endpoint of this service's own
marks its response.

**`what` AND `why` ARE TEXT NOW.** A refusal's sentence is escaped by the
browser's renderer, so the three that carried markup or escaped their own
values (`<code>fedEnabled</code>`, the OpenID Federation resolution's reason,
a thrown message) carry plain text — which is also what `fedLastError` always
should have held. The ACS's refusal page escapes them as it always did.

### The views, and who draws their words

| `kind` | Page | Words |
|---|---|---|
| `index` | `GET /federation` | the `federationPages` catalogs, in every base catalog |
| `signedIn` | `/federation/link/{handle}`'s outcome where nothing asked to be returned to | the `handoff` catalogs' `federation.signedIn.*` — the same keys `signedInPage()` still draws for the ACS |
| `refused` | every refusal of the surface's endpoints: `what`, `why`, the relationship | the `refusals` catalogs' `federation.*` since #2006 (English, #539's decision 6, until then): `refuse()` takes `Sentence`s and the view carries `whatMessage` and `whyMessage`; a partner's or a library's words (`got.why`, an exception's message) are drawn as sent |
| `off`, `noRelationship` | the two 404s | the `refusals` catalogs (#2006) |

The renderers are `web_federation_views.ts`, the table
`web_federation_pages.ts` (every row `embedded`) and the runtime
`web_federation_surface.ts`, which leaves every link to the browser — each of
these paths is answered by the server, never drawn in place. **The refusals
and the 404s go through `common/web_outcome.ts`, the one renderer of an error
or outcome page** (#580's second step), which the emailed factor's `end` page
(`authn/web_authn_email.ts`, #573) now uses too, to the same bytes.

**NOT `web_federation.ts`**, which is the console's federation page (#446).
The bundle is `federation/federation-pages-spa.js` and never
`federation_pages.js`, which is `federation_pages.ts` compiled.

### Tests

`tests/federation_pages.js` asks each page for its status and headers and
then its shell and state, the ACS's refusal of the same relationship for the
page it always drew under `script-src 'none'`, the script, each renderer, and
the runtime drawing the landing page from its shell in French while asking
for catalogs and nothing else. `tests/web_surfaces.js` holds the renderers'
bundle to this process's drawing for every kind of view (the row in
`tests/tools/web_surfaces.js`). `tests/federation_subject_policy.js` and the
`local: true` jobs `sts_federation_subject_policy.js` and
`sts_federation_realms.js` read the linking step's and the login endpoint's
pages from the state.

## NO CSP RELAXATION, AND THE SCRIPTED PAGE THAT IS NOT

`app.js` sets `script-src 'none'` for the whole service, and a few server-drawn
pages relax it by naming one resource (the root `CLAUDE.md`'s *Pages with a
script* lists them, beside the static surfaces). **This feature
adds no such page.** Since #580 three of its pages are a STATIC SURFACE
instead — the landing page and what the login and linking endpoints say —
which run `/federation/pages.js` under `script-src 'self'` by the
static-surface rule, not by an argument of their own (*THE ERROR AND OUTCOME
PAGES OF THIS SERVICE'S OWN FLOWS*, above); the assertion consumer service
and every protocol document stay under `script-src 'none'`. The one policy
change it makes is on the front-channel logout page
(#167), which is loaded in the PARTNER's iframe: `frame-ancestors` names the
partner's origin there, through `app.framedContentSecurityPolicy()` —
narrowed, never dropped — and that page carries no script either.

The obvious candidate is the outbound HTTP-POST binding, which everywhere else
in this service auto-submits. It is a REAL FORM WITH A REAL BUTTON here, and the
difference from the auto-submitting ones is the argument rather than an
oversight: those auto-submit because the person has already decided and a click would be
ceremony. This one is a person **leaving this service for a foreign identity
provider**, which is exactly the moment a deliberate click is worth having.

---

## Things this half deliberately does not do

| It does not | Why |
|---|---|
| ~~Decrypt an `<EncryptedAssertion>`~~ — **reversed 2026-09-23 (#168)** | See *A PARTNER'S ENCRYPTED ASSERTION*. Product mode now refuses a PLAINTEXT one unless `fedAllowUnencrypted`. |
| Verify the partner's certificate against a CA, or check its validity dates | `fedSigningCertificate` is trusted because an administrator pasted it there. It is a pinned key, not a chain, and pinning is the stronger of the two for this purpose. **Its REVOCATION is checked since 2026-09-12** — the one question a pin cannot answer — see *The signature check is the line*. |
| ~~Consume a federated SIGN-OUT~~ — **reversed 2026-09-23 (#167)** | See *A PARTNER'S SIGN-OUT*. The ACS still refuses a sign-out sent to it (`STS-FED-0024`) and names the path that consumes one. |
| ~~Refresh anything~~ — **reversed by rcbj on #930 (2026-11-03), for a relationship that turns `fedRefreshTokens` on** | The default is unchanged: the tokens a partner issues are used once, to learn who the person is, and discarded. See *A PARTNER'S REFRESH TOKEN* below for what the switch does. |
| Re-verify a person on a later request | The session is this service's from the moment it is created, and nothing here polls the partner. What reaches it since #167 is what the partner SENDS — its sign-out, which ends the session — and what it SAID at sign-in: a SAML `SessionNotOnOrAfter` bounds the session. |
| Act as an OpenID Connect Session Management relying party (#167, rcbj's decision 3) | Polling a partner's `check_session_iframe` needs a script in this service's page, the root `CLAUDE.md` admits a script only where a page cannot work without one, and Back-Channel Logout already tells this relying party what that script would find out. The logout plan's session-management module is argued in #930's ledger on this decision. |
| ~~Register itself at a partner, discover a partner by WebFinger, or send a request object~~ — **built by rcbj's decision on #930 (2026-11-03)**, each behind a switch that is off by default | See *SELF-REGISTRATION, REQUEST OBJECTS AND WEBFINGER* below. |
| ~~Restrict WHICH people a partner may assert~~ — **reversed 2026-09-22 (#109)** | See *WHICH PEOPLE A PARTNER MAY ASSERT*. |
| Federate the ADMIN CONSOLE's roles | A federated sign-in produces a session like any other, so a federated identity holding `admin-write` in the directory reaches `/admin`. The partner does not decide that — `ldap_server.js` and `admin_rbac.js` do, from group membership, exactly as for a local sign-in. |

---

## Tests

**IT IS IN THE PARENT PROJECT'S SUITE, and it used to be here.**
`tests/federation_sso.js` over there drives a federated sign-in end to end: the
debugger's OAuth2/OIDC workflow stands in for an application registered in the
trust realm `federation-realm-1`, which is an OpenID Provider to it and the SAML
2.0 SERVICE PROVIDER of a relationship with `federation-realm-2`, where a name
is actually typed.

**It was `../federation-e2e/` until 2026-08-26 — three containers, two instances
of this service and a web application written for the purpose — and TRUST REALMS
are what made that unnecessary.** A realm is a whole logical copy of this
service on the same socket under a path prefix, so ONE process is both identity
services now; and the debugger is already a web application that has never heard
of federation, which is exactly the third party the old stack had to build one
to get. That leaves nothing in this repository that needs several copies of it,
so the exception that kept a test here has closed and the rule in the root
`CLAUDE.md`'s *Tests* section — a protocol test goes in the parent suite —
applies to this feature like every other. `tests/` here is unaffected: it
asserts module contracts in process and drives nothing.

**WHAT THE MOVE GAVE UP, said plainly.** The old stack had two DNS names and two
origins, so it could prove the front-channel / back-channel distinction — a URL
a BROWSER follows against a URL this SERVICE dials — which is the hard part of
federating between containers and is the thing `federation_http.ts` exists to
get right. Two realms on one origin cannot make that distinction at all. What it
bought is that the test now runs in the ordinary suite, on every stack, in about
four seconds, instead of in a stack somebody has to remember to bring up.

**AND SINCE 2026-08-26 THERE IS A FOURTH JOB OVER THERE, WHICH IS THE ONLY ONE
THAT DRIVES AN APPLICATION WITH MORE THAN ONE PARTNER.**
`tests/federation_choice_sso.js` registers `webapp-sso-1` in
`federation-choice-1` naming BOTH a SAML 2.0 relationship and an OpenID Connect
one to `federation-choice-2`, so `authn.js` draws `/authn/select-idp` instead of
redirecting — and it signs in TWICE, once through each button.

**The second sign-in is the whole point.** Both relationships work, and the
three jobs above already prove that; running either again from a page with two
buttons on it would assert nothing new. What is new is that a choice was
OFFERED and HONOURED, and the only assertion that can tell those apart from a
service that ignored the click is arithmetic on the counters: after the first
sign-in the SAML relationship has counted ONE and the OpenID Connect one ZERO,
and after the second, one each. A mock that drew the page and then federated
through whichever relationship it found first passes every other assertion in
that file. It also asserts the page carries no `username`, `password`,
`kc-login` or `<form>` — the chooser is not the sign-in screen with its form
suppressed — and mutation-tests the feature by REMOVING one value, after which
no page may be drawn at all.

**It covers exactly ONE of the refusals below**, as its predecessor did. What it
proves is that the pieces fit — that a federated identity satisfies a flow the
application started, that the ID Token the application verifies comes from the
SERVICE PROVIDER rather than from the partner and names the partner NOWHERE,
that the directory entry and the counters record what actually happened, and
that a forged, unsigned assertion naming the configured partner is refused 401
on the signature, recorded, and does not count as a sign-in.

**And it covers one thing the old one could not**: both realms are the same
ORIGIN and the session cookie has one name, so a session minted at the identity
provider is PRESENTED to the service provider and must not be honoured there.
That is the per-realm session store being load-bearing rather than tidy.

**The old test found a real defect on its first run**, which is worth keeping
here because the fix is in this directory: a foreign `sub` reached
`startSession()` unnormalised, so `userFor()` applied this service's own subject
prefix a second time and every downstream token carried
`urn:sts:user:urn:sts:user:alice`. The doubling was the symptom; the
bug was that the identity funnel normalises and the session did not, so
`/admin/users` said `alice` while the tokens said something else. It would have
happened with any partner whose subject carried an `@`. See `usernameFor()`,
where the three steps and their order are now written down.

**What it does not cover is everything below**, and that list is still the gap:

**There are none for the refusals, in this repository or the parent, and this is
the surface where that costs most** — because it is the only one here whose bugs are
security bugs rather than fidelity bugs. What a test would have to cover is
almost entirely NEGATIVES, and a happy path proves close to nothing: an
assertion that verifies against the key it was signed with is not evidence that
anything would have been refused.

The list, in the order they would actually go wrong (**the audience and the
empty-`fedPeer` cases are asserted in process since 2026-09-12**, in
`tests/saml_family_hardcoded.js`, at the function; the end-to-end HTTP half is
still the parent's to write):

* an assertion signed by **nobody**; by a **different key**; by the right key
  but naming a **different issuer**; with the signature over a **different
  element** than the one being trusted; with its own `<ds:KeyInfo>` carrying a
  certificate that is NOT the configured one — that last is the one that must
  fail, and it is the one a naive implementation passes;
* an assertion **outside its validity window** at both ends, and one with no
  `<Conditions>` at all, which must be ACCEPTED for SAML 1.1 and WS-Federation
  in development (refused in product since #1542) while its `IssueInstant` is
  within `federation.requestTtlMin`, and
  is REFUSED for SAML 2.0 since 2026-09-12, because it then carries no audience
  restriction and that profile requires one;
* a `RelayState`/`wctx`/`state` that this service never minted, one that
  **expired**, and one **replayed** — the second use must fail even where the
  partner's own replay window is still open;
* an `InResponseTo` naming a different request, and the same run with
  `fedAllowUnsolicited` on, which must accept it;
* an ID Token with `alg: none`; one nominating **HS256 against an RSA key**;
  one whose `kid` names a key the set does not have; one with the **wrong
  `aud`**, the **wrong `iss`**, and the **wrong `nonce`**;
* the OAuth 2.0 branch with an opaque token and no `fedUserinfoUrl`, which must
  refuse rather than sign somebody in as nobody;
* every refusal in `federation_http.ts`: outbound off, an `http://` URL with
  the setting off, a redirect, an oversized body, a timeout, and an attribute
  name outside `DIALLABLE`;
* a relationship **disabled**, and one **enabled and half-configured** — which
  must refuse and NAME the missing field;
* and the whole run again with `federation.enabled` off, where every route must
  404 with no relationship changed.

Beside those, the things only a test can pin down about the DIRECTORY: that one
person federating twice is ONE entry; that a partner's `mail` OVERWRITES an
invented one and an invented one never overwrites a partner's; that `uid` is
never written from an assertion; that an attribute the partner stopped sending
is LEFT ALONE; that `federationAttribute` names exactly the attributes that came
from the partner; that `fedAutocreateUsers` off REFUSES a person nobody provisioned
and signs in one who was (`tests/federation_provisioning.js`, 2026-09-14);
and that `federation.usernamePrefix` changes the NAME and not which incoming
value was chosen.

And the release filter, which is the identity-provider half and needs three
assertions rather than one: **no release list changes nothing**, a list filters
the custom claims, and **the protocol's own claims are untouched in both
cases** — that third one is what catches a "simplification" that filters the
whole payload.

Drive it the way `tests/protocol/sts_dpop.js` is driven: write the partner side rather
than importing this one. If both ends of the exchange came from this
implementation, a shared misunderstanding about, say, which element the
signature covers would pass and interoperate with nobody — and on this surface
that misunderstanding is not a fidelity problem, it is the hole.

## A PARTNER'S SIGN-OUT (#167, 2026-09-23)

The partner is the authority on the person's sign-on, and its sign-out message
is the only signal that reaches this service when it ends a session — a
sign-out there, an account disabled at the source. Until #167 that message was
refused at the ACS and dropped, and the partner's SAML `SessionNotOnOrAfter` was
never read, so a session here — and every token issued from it — outlived the
partner's by hours. `federation_slo.ts` is the fix, and its header carries the
five decisions; what follows is what a reader of this directory needs beside
them.

**WHAT A SIGN-IN KEEPS.** `federation_sp.ts`'s `partnerSessionOf()` builds
`fedPartnerSession` — the relationship, the protocol, the issuer, the SAML
NameID whole (format and both qualifiers) and SessionIndex, the OpenID Connect
`sub` and `sid`, and the ID Token itself only while `fedEndSessionUrl` is set
(it is the `id_token_hint`, and a signed statement about a person is not held
for nothing) — and `authn.startSession()` keeps it ON THE SESSION
(`authn.ts`'s `bindPartnerSession()`). The session store is persisted and
replicated, so any node can match a partner's sign-out, and no index beside
the store can disagree with it. `sessionBoundOf()` reads `SessionNotOnOrAfter`
(a SAML 2.0 token inside WS-Federation too) with the clock-skew allowance an
assertion's window gets, refuses one that has passed (`STS-FED-0131`), and
hands the rest to `startSession()` as the session's latest end — the absolute
expiry `sessionEnded()` already reads, so nothing else had to learn it.

**WHAT IS MATCHED, AND ONLY THAT** (rcbj's decision 4): the federated sessions
of THIS relationship carrying the NameID (and one of the SessionIndex values,
where the request lists any — saml-core-2.0-os section 3.7.3.2) or the `sid`
(and the `sub`, where the token carries one). A local sign-in of the same
person is untouched, and so is a session another partner started. A verified
sign-out that matches nothing is recorded (`STS-FED-0122`) — a partner looping
on a sign-out for a session that already ended looks exactly like one that
works — and answered `Requester`/`UnknownPrincipal` (SAML) or 200 (the two
OpenID Connect channels: there is nothing left to end, and a 400 would make
the partner retry forever). A failed read of the session index is not that
no-match (`STS-AUTHN-0338`): nothing is ended and `STS-FED-0122` is not
recorded.

**HOW IT ENDS: `logout/logout.ts`'s `endPartnerSession()`**, a selective
`terminate()` of the session and the relying parties riding on it, so the
cascade is the one every sign-out has — this service's own Back-Channel Logout
Tokens and CAEP `session-revoked` from `authn.dropSession()`, and, where a
browser brought the message, the front-channel iframes, cleanup images and
LogoutRequest links drawn on the page before the answer goes back to the
partner. The `federation-partner` row is never selected there: it would send
the partner its own sign-out back. `federation.signout` is the audit row.

**THE REPLAY HISTORY IS THE ASSERTION HISTORY** (rule 3ae): a LogoutRequest's
`ID` (format `saml-message`) and a Logout Token's `jti` are spent in
`common/used_assertions.js` under the use `federated-logout`, until the
message's own expiry or `federation.requestTtlMin` past its issue instant,
whichever is later — the same span the freshness check allows, so there is no
gap. Fail closed: a history that cannot be asked refuses (`STS-FED-0121`,
503, and the partner retries). Its expired rows go by that module's own
scheduler job; nothing here arms a timer.

**TELLING THE PARTNER.** `/logout` in the person's browser runs the
`federation-partner` family (`endOrder` 13, before the session it reads), whose
`partnerLogoutFor()` mints a context in `federation_sp.ts`'s request-context
store — decision 3 there, and one store: a LogoutRequest in flight is an
in-flight flow exactly as a sign-in is — and draws a link or a form: a signed
`<LogoutRequest>` (the Redirect binding's detached signature from
`common/crypto.js`'s `signQueryString()`, or an enveloped one on a real form),
RP-Initiated Logout with `id_token_hint`, or `wsignout1.0`. The answer comes back
to `/federation/slo/{id}` and is matched once — `InResponseTo` and `RelayState`,
or `state` (`STS-FED-0124`, `STS-FED-0134`). `/admin/logout` and the API have no
browser of the person's to send there, so the row is listed and not terminable.

**THE RELATIONSHIP'S FIVE FIELDS** — `fedSloUrl`, `fedSloBinding`,
`fedEndSessionUrl`, `fedAcceptSignout` (on by default; off refuses every
sign-out, `STS-FED-0123`) and `fedRequireSignedLogout` (on by default; off is
development only, `mode.acceptsUnsignedFederatedLogout()`, and refused on write
in product, `STS-FED-0132`) — are schema rows, so the console and
`/admin-api/federation/set` take them alike (rule 7); the two switches are drawn
with the others. The relationship view (`endpoints`) names what to register at
the partner: `singleLogout`, `signOutCleanup`, or `backchannelLogout`,
`frontchannelLogout` and `postLogoutRedirect`.

**WHAT IS NOT HERE.** SAML 1.1 and OAuth 2.0 define no sign-out
(`STS-FED-0135`). An `<EncryptedID>` in a LogoutRequest and an encrypted Logout
Token are DECRYPTED since #168 — with the relationship's own key, after the
signature over the ciphertext has verified for the first and before the
signature inside is verified for the second. A Logout Token is verified by
`verifyForeignJwt()`, so it admits
exactly the algorithms an ID Token does — RSA and EC, narrowed by
`federation.jwtAlgorithms`; a post-quantum partner JWT is not verified there yet.
A SAML logout message is verified by `common/crypto.js`'s section 1a, which does
cover ML-DSA and SLH-DSA.

`tests/federation_signout.js` holds it in process, in both modes (a genuine
Logout Token from another realm's OpenID Provider among it);
`tests/protocol/sts_federation_signout.js` over HTTP.

## A PARTNER'S ENCRYPTED ASSERTION (#168, 2026-09-23)

**AND A POST-QUANTUM KEY FOR AN OpenID Connect RELATIONSHIP (#82,
2026-09-27).**
* **The key types.** `fedEncryptionKeyType` may be `x-wing` (HPKE-10-KE,
  ML-KEM-768 + X25519) or `ml-kem-768` (ML-KEM-768), each doing exactly the
  one management algorithm its AKP key names.
* **JOSE only.** A SAML 2.0 or WS-Federation relationship is refused them
  (`STS-FED-0143`), because XML Encryption defines no post-quantum key
  transport.
* **Certificate-less rows.** Such a key has NO certificate: no X.509 profile
  exists for X-Wing, and pki.js issues none. So its row carries `kem` (the
  alg) and the AKP JWK, with its private half sealed as JSON where a
  classical row seals a PEM. A partner reads the key from the relationship's
  JWKS.
* **Everything else is unchanged.** `rotate()` makes the key with
  `crypto.generateJweKemKeyPair()` and hands it to the SAME `store()` a
  classical key goes through: sealing, current and previous, the grace
  period, retirement. The cryptography is `common/CLAUDE.md`'s
  *crypto.js section 4a*.

Until #168 an `<EncryptedAssertion>` was refused as "no assertion", a JWE ID
Token was read as a JWS and failed on the key, and no key was published — so
the only way to federate was for the partner to send the person's NameID, mail
and groups IN CLEAR through their browser. `federation_encryption.ts` is the
fix; its header carries the argument, and what follows is what a reader of this
directory needs beside it.

**ONE KEY PER RELATIONSHIP** (decision 2 on the issue): a SAML 2.0,
WS-Federation or OpenID Connect service-provider-side relationship gets a key
pair when it is CREATED — the console's and `/admin-api`'s create, which is why
`admin-core`'s `federationAction()` is asynchronous now — issued by
`common/pki.js`'s `issueEncryptionKeyPair()` under the realm's Intermediate:
keyEncipherment for RSA 3072, keyAgreement for EC P-256, never
digitalSignature. A relationship created by `ldapmodify` has none until it is
rotated. SAML 1.1 has no encryption construct and a plain OAuth 2.0
relationship reads no ID Token, so neither has a key or the four fields.

**THE KEY TABLE IS `fedEncryptionKey`**, one JSON row per key: kid, key type,
`current` or `previous`, the certificate and chain, `retiresAt`, and the
private key — sealed (`keystore.seal()`, label `federation-encryption-key`)
wherever keys persist and refused rather than written in clear where they
persist and nothing can seal. It is not editable, is in `ldap_server.js`'s
`SECRET_ATTRIBUTES`, is shown on `/admin/ldap/directory` with the private key
taken out, and is `(set — not returned)` in the API's `fields`; the
`encryption` member of the relationship view is the public half. **The key
type is a column** so a hybrid post-quantum row can sit beside a classical one
when a method is registered — there is none yet for XML Encryption, and JOSE's
(draft-ietf-jose-pqc-kem) is a draft.

**THE FOUR FIELDS** — `fedEncryptionKeyType` (rsa-3072 for SAML 2.0 and
WS-Federation, ec-p256 for OpenID Connect), `fedKeyManagementAlgorithm`
(`rsa-oaep` — XML Encryption 1.1's, SHA-256 and MGF1-SHA-256 — or `ecdh-es`;
`RSA-OAEP-256`, `RSA-OAEP`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A256KW`),
`fedContentEncryptionAlgorithm` (`aes256-gcm`/`aes128-gcm`,
`A256GCM`/`A128GCM`) and `fedAllowUnencrypted` — are written onto the entry at
create and are what the relationship ACCEPTS: exactly one of each, the one its
metadata or JWKS publishes. AES-CBC in either family and `rsa-1_5`/`RSA1_5`
are refused in every mode, on the write (`STS-FED-0139`) and on a document
(`STS-FED-0139`, before any key operation); a value the key cannot do is
`STS-FED-0143`. Setting a new key type issues a key of that type at once, as a
rotation.

**EC P-384 (`ec-p384`, #2660, rcbj 2026-12-12)** is a key type beside the two
defaults, for a partner held to CNSA 1.0. A key is matched to a document by
the model's `keyManagementForKeyType` pairing (`keyTypeFits()`), never by one
key type per algorithm: until #2660 ECDH meant `ec-p256` by name, which would
have left a P-384 key nothing to open. So an EC key on either curve decrypts
an ECDH-ES document, a P-256 key replaced by a P-384 one keeps decrypting
through its grace, and a change between the curves keeps a key management
the new key can do (`ECDH-ES+A256KW` stays) instead of resetting it.

**DECRYPTING** is `common/crypto.js`'s `decryptElement()` and
`decryptJweCompact()` under the relationship's allow-list. The SAML path opens
the token first (`openToken()`: one assertion or one encrypted one, never
both, `STS-FED-0147`), verifies the assertion's signature on its PLAINTEXT and
the Response's on the ciphertext as it arrived, and only then decrypts an
`<EncryptedID>` or `<EncryptedAttribute>` in it (`openEncryptedParts()`). The
OpenID Connect path decrypts and requires a signed JWT inside (Core section
10.2; `STS-FED-0141`), then verifies it exactly as an unencrypted one; the
signed token from inside is what is kept as the `id_token_hint`, as
RP-Initiated Logout 1.0 section 2 asks. **Every decryption failure is `STS-FED-0138` with one
sentence**, so the ACS is no oracle; which step failed is in the log. A JWE
access token at a plain OAuth 2.0 relationship is `STS-FED-0141`.

**PLAINTEXT** is refused in product (`STS-FED-0140`,
`mode.acceptsUnencryptedFederatedAssertions()`) for what crosses the browser —
a SAML 2.0 Response, a WS-Federation wresult, an id_token by form_post — unless
`fedAllowUnencrypted`, whose schema row carries the warning. An ID Token
redeemed at the partner's token endpoint crosses no browser and is not asked
about (a narrowing of the issue's plan, argued in mode.js). In product a
relationship that would refuse plaintext and holds no key is NOT READY and says
`fedEncryptionKey`.

**ROTATION** (`rotate-key` on the console and `/admin-api`) makes a new key
current and keeps the one it replaced for `federation.encryptionKeyGraceS`
(one previous key, never two); past it the key decrypts nothing — checked at
the read — and `federation.encryption-key-retire` (cluster, realm, five
minutes) removes it. Only the current key is published.

**PUBLICATION**: `KeyDescriptor use="encryption"` with the EncryptionMethods
accepted, in the SAML 2.0 metadata and in the WS-Federation relationship's own
metadata document (a `fed:ApplicationServiceType` RoleDescriptor, WS-Federation
1.2 section 3.1, new with #168); `/federation/jwks/{id}` for OpenID Connect,
`use: enc`, `no-store`; the certificate PEM, the JWKS URL and the two
registration members on the relationship's page.

**THIS SERVICE'S OWN IDENTITY PROVIDER ENCRYPTS TO IT**: `rsa-oaep` joined
`saml2.keyTransportAlgorithm`, and an EC `samlEncryptionCertificate` is
encrypted to by ECDH-ES rather than failing into plaintext (`STS-SAML-0012`).

`tests/federation_encryption.js` holds it in process, in both modes;
`tests/protocol/sts_federation_encryption.js` over HTTP, with an XML
Encryption and JWE implementation of its own.

## HOME REALM DISCOVERY, and it is NOT in this directory

Nothing here decides who gets sent to a partner. A relationship says how to
talk to a foreign identity provider and, until 2026-08-26, the only thing that
said WHO should go there was a person pressing one of the buttons
`authn.js` draws at the foot of its sign-in screen — home realm discovery
performed by the user, once per sign-in.

The answer lives on the APPLICATION now: `appFederationRelationship` on an
entry under `ou=applications`, with `appFederationAutoRedirect` beside it, both
read by `authn.js`'s `federationFor()` and by nothing in this directory. See
`common/CLAUDE.md` and `authn/CLAUDE.md`.

**AND IT IS A LIST, WHICH PUT THE USER'S CHOICE BACK — NARROWED.** An
application may name SEVERAL service-provider-side relationships, in different
protocols, and when more than one is usable `authn.js` draws
`/authn/select-idp`: one button per partner, no password field. That is not a
retreat to the buttons at the foot of the sign-in screen and the difference is
the whole point of the attribute. Those offer EVERY relationship this service
has, which is a question nobody can answer sensibly about an unfamiliar
service; these offer the ones this application was configured with, which is
the question a real deployment actually asks. Configuration decides the SET;
the person decides WITHIN it.

**This directory supplies one function for it and makes no decision.**
`usableServiceProviders()` is `usableServiceProvider()`'s four checks over a
list, keeping the unusable rows with the sentence written about each — because
a list of three whose middle value is disabled draws two buttons, and two
buttons is exactly what a correct list of two draws. Which page gets drawn is
`authn.js`'s, for 4b's reason.

**There is a SECOND answer since 2026-08-26 and it is in this directory after
all** — `fedAuthnMechanism`, above — but it is not home realm discovery and
saying so matters. That attribute does not decide who gets sent to a partner;
it decides what this service does when a partner has ALREADY sent somebody
here. The two never compete for the same sign-in on their own terms, and
`authn.js`'s `mechanismFor()` is the one place their order is written down.

**It is in that direction on purpose.** This module cannot require the
registry: `federation.js` is a library that `authn.js` requires (see 4b), and
the register has to stay reachable from both halves of the sign-in path. Put
the other way round, the question "where do this application's people sign in?"
is a fact about the application, and the entry that answers it is the one an
operator is already looking at when they ask.

**What it changes here is nothing.** A relationship is still created disabled,
still refuses until it is fully configured, and still verifies every assertion
against `fedSigningCertificate` and nothing else. An application naming a
relationship that is disabled, half-configured, identity-provider-side or
absent gets an error banner rather than a silent fallback to the password box —
which is the failure worth being loud about, because a federated application
authenticating people locally looks exactly like a federated application
working. **With a list that matters MORE rather than less**, and the banner
moves with the page: on the chooser when there is still a choice to be made,
and on the sign-in screen when there is not.

**One case shows nobody anything, and it is the log's job.** One usable value
with the auto-redirect on is a redirect, so an entry naming three partners of
which two are disabled works perfectly and draws no page at all. There is no
banner to put those two problems on, and the flow succeeding is exactly why
nobody would go looking — so `beginAuthentication()` writes them at INFO.

## WHICH PEOPLE A PARTNER MAY ASSERT (#109, 2026-09-22)

**THE LINK.** A person carries one `federationLink` value per partner subject
that signs them in, `<relationship> <issuer> <subject>` (`federation_links.ts`).
The issuer is the partner the relationship names and every protocol branch has
already verified (`fedPeer`); the subject is its stable identifier for the
person. OpenID Connect Core section 5.7: "`sub` and `iss`, used together, are
the only Claims that an RP can rely upon as a stable identifier for the
End-User", and `email` and `preferred_username` MUST NOT be used as unique
identifiers — a relationship whose `fedUsernameSource` is `email` folded onto
whichever local entry had that name. SAML 2.0 Core section 8.3.7 scopes a
persistent NameID to one identity provider and one service provider and has it
LINKED to a local account; how and when is the service provider's, and this
service picks the strictest mapping. A transient NameID (section 8.3.8) is
refused `STS-FED-0096`: nothing about it outlives the exchange. The relationship
id is IN the value so that a link is a statement about one relationship —
deleting it, or pointing its `fedPeer` at somebody else, and its links stop
matching rather than following the id. `federationSubject`, which recorded
subjects without saying which partner asserted each, was dropped with no
migration (rcbj).

**THE DECISION** is `federation_sp.ts`'s `subjectDecision()`, asked right after
the mapping and before the session:

1. **A link is found first, whatever the policy.** It signs in the person it
   names even where the partner's name for them has changed — which is 5.7's
   whole point. A link carried by two entries is refused (`STS-FED-0097`).
2. **An unlinked subject is `fedSubjectPolicy`'s** — rcbj's four:
   `link-at-first-sign-in` (the default, and what an empty value means): one
   naming an existing person sends that person to THIS service's sign-in screen
   (`beginLinking()`), the name locked on the pending record, a password and a
   second factor wherever one is held or required — `authn.ts` asks exactly as
   it asks anybody — and only when that comes back to `/federation/link/{handle}`
   (`linkEndpoint()`) is the link recorded, the partner's attributes written and
   the federated session started; one naming nobody gets
   `<relationship>~<subject>` when `fedAutocreateUsers` is on, and is refused
   `STS-FED-0090` when it is off.
   `pre-linked`: refused (`STS-FED-0091`). `jit-namespaced`: a NEW entry
   `<relationship>~<subject>`, never an existing person (a namespaced name already
   taken without the link is `STS-FED-0098`). `any-existing`: the old name
   match, development only — `mode.matchesFederatedNames()`; product refuses
   the value at `update()` (`STS-FED-0095`) and a relationship carrying it
   anyway at the sign-in (`STS-FED-0094`). An unknown value (only `ldapmodify`
   can write one) reads as `pre-linked`, the strictest.
3. **The rules and the administrator refusal apply to every answer, a link
   included** (`subjectRules()`): `fedSubjectGroup`, `fedSubjectDomain` (the
   address the partner SENT and the entry's own), `fedSubjectPattern` (the
   entry's DN, whole; bounded where it is written — `subjectPatternProblem()`
   — because node has no regex timeout) — all `STS-FED-0092`; and a member of
   the realm's console roster or a holder of `REMOTE_PEPS` is refused
   `STS-FED-0093` unless `fedMayAssertAdministrators`, rcbj's decision 2: a
   partner's signing key must not be a key to the console, link or no link.

A refusal writes an audit row naming the relationship, the subject and the rule,
draws the refusal page, and **writes nothing on any entry** — the ordering bug
the plan found was the partner's attributes written inside `startSession()`
before `STS-FED-0090` or `STS-FED-0044` could be reached.

**WHY THE LINKING STEP IS A RETURN ADDRESS AND NOT A SLOT.** The verified
response is held in the request-context store under a single-use handle, the
pending sign-in's `returnTo` is `/federation/link/{handle}`, and the sign-in
screen does what it always does. The linking step then asks five things
(`linkEndpoint()`'s header): the handle; **the browser** — a cookie,
`sts_fed_link`, whose SHA-256 is on the context, set when the partner's
response arrived (`STS-FED-0111`), because without it the step is
account-linking CSRF: somebody signs in at the partner under a name they
chose, hands the victim the sign-in screen's address, and the victim's own
password links the attacker's partner account to the victim; no `authn_error`
(Cancel is `STS-FED-0099`); a session whose LATEST authentication event is a local one
made through that screen (`via` `Federation link`), as that person, after the
partner answered (`STS-FED-0101`), and the subject decision again. No hook from
`authn.ts` back into this module (4b forbids the require), and no state a
cluster node could not read.

**AN ENTRY A SIGN-IN CREATED IS STAMPED `stsProvisionedBy:
federation:<relationship>` (2026-10-20)**, once, by `autoCreateUser()`'s
create branch. An enterprise partner and a consumer provider are stamped
alike, since they share one funnel. A link, a confirm and a returning person
write nothing, so a person created here who links a partner stays native.
No door may write or remove the stamp, and an entry without one is native
(no backfill). `/portal/delegate`'s search finds only native people.
`ldap/CLAUDE.md`, *`stsProvisionedBy`*, argues it.

**CREATING ANYBODY** is the decision's call as well as the switch's: the
funnel carries `create` and `autoCreateUser()` makes nobody without it, so a
sign-in sent to an existing person can never create one because the entry
went in between. Every entry a sign-in creates is namespaced — rcbj's
"development's auto-create becomes this shape". **Product mode creates too,
since 2026-09-29 (#325, rcbj)**, for a relationship whose `fedAutocreateUsers`
is on: that switch is the operator's own, per partner, and until then
`autoCreateUser()`'s `mode.autoCreates()` gate made product refuse every
federated newcomer `STS-FED-0090` whatever the switch said. **A NEW
relationship is written ON in development and OFF in product** (#358,
`mode.defaultsFederatedAutocreate()`): `create()` stores `TRUE` or `FALSE`,
a stored value always wins, and a relationship that already stores `TRUE`
keeps creating. The created uid is `FederationLinks.provisionedName()` —
`<relationship>~<subject>`, with a `urn:uuid:` subject becoming
`sub-<uuid>` — and `fedUsernameSource` is only the confirm-link and
`any-existing` name, so two partners' `alice@a.example` and
`alice@b.example` are two people.
Every reader keeps that name whole, as it does any other (#3215,
`ldap/CLAUDE.md`). The confirm-link and `any-existing` name is the one that
may be cut, by `FederationMap.lookupName()` and only where no entry here
holds the whole value: a value somebody here is called is that person.
`federation.usernamePrefix` is not part of that name. A subject that cannot
be a DN (empty, or `/[,=+<>#;"\\]/`) is refused `STS-FED-0090` rule
`namespace` rather than escaped. Nothing else
creates in product mode, and an entry created there carries only the
identity and what the partner sent — no invented value
(`mode.inventsClaimValues()`). **It overrides `ldap.autocreateUsers` as
well (rcbj, 2026-09-30)**: a relationship with the switch on creates its
newcomers even in a realm whose `ldap.autocreateUsers` is off, in either
mode; with the switch off it creates nobody, and every other door still
reads the realm setting (`tests/federation_provisioning.js` 7c). The name
the testidp run refused is this shape with the username taken from the
subject: a partner `urn:uuid:` subject is filed as `sub-<uuid>` and then
namespaced to `<relationship>~sub-<uuid>`. A sign-in whose
`fedUsernameSource` is `preferred_username` never makes that name.
`tests/federation_subject_policy.js` 1n does, in both modes, with
`ldap.autocreateUsers` off.

**UNLINKING** — the console's *Federation links* panel, `POST /admin-api/users/
federation-unlink`, SCIM, `ldapmodify` — goes through the directory's write
hook (`noteAccountChange()`), which hands every removed value to
`federation_links.ts`'s `linksRemoved()`: after the write is answered, every
live session whose authentication events name that relationship and subject is
ended through `authn.endSessionById()`. `account_state.ts`'s arrangement for a
lock, and for its reason: the consequence must not depend on the door.

`tests/federation_subject_policy.js` holds all of it in process, in both modes;
`tests/protocol/sts_federation_subject_policy.js` over HTTP.

## DYNAMIC PROVISIONING, PRE-PROVISIONING, AND WHETHER A PARTNER'S ATTRIBUTES WIN (2026-09-14)

rcbj wants both shapes on the service-provider side of every relationship, each a switch
on the relationship's page (the same list of switches every protocol's relationship draws):

| Switch | On | Off |
|---|---|---|
| `fedAutocreateUsers` | the first sign-in CREATES the person's entry — `<relationship>~<subject>` and linked, since #358 (it was `<relationship>~<name>` until then) — no SCIM needed. A new relationship is written on in development and off in product (`mode.defaultsFederatedAutocreate()`); a stored `TRUE` or `FALSE` always wins | the entry must ALREADY exist (SCIM, `/admin/users/new`, `/admin-api`) and be linked, or be linked at first sign-in; a sign-in for somebody who has none is refused 403 *has not been provisioned* (`STS-FED-0090`, with `STS-AUTHN-0180` on the session refusal) |
| `fedUpdateUserAttributes` | a returning person's attributes are overwritten from the latest assertion or token — what this service always did. On by default | the partner's values are written only when the sign-in CREATES the entry; a pre-provisioned or since-edited person keeps what the directory says |
| `fedProvisionGroups` | on every successful federated sign-in, a group name in the partner's token becomes a membership, written through the group object. A group this relationship creates is marked `federationrelationship = [<fedId>]`, and a later sign-in may add people only to groups carrying that mark. A name that collides with a group this relationship did not create is ignored, the sign-in continues, and the audit records `federation.group-ignored` (`STS-FED-0161`). **A name that grants something by being held is refused before either path, existing or not** — `STS-FED-0164` on the same audit action; see *A partner's token never buys a group that grants something*, below. `fedSubjectGroup` is an admission rule and is not satisfied by this flag. Off unless the relationship stores it | the token's group names change no membership |
| `fedProvisionCap` | empty or `0` means unlimited (the default). A positive count is how many distinct people this relationship may have created; the next newcomer is `STS-FED-0090` rule `cap`. A person already linked still signs in. Junk on `update()` is `STS-FED-0163` | — |
| `fedProvisionIdleMinutes` | empty or `0` means off (the default). A positive count is how long `federationLastSeen` may sit before the cluster job `federation.provision-idle` disables a person whose only sign-in path is this relationship (`account_state.setDisabled`, the link and the entry kept). A missing or unparsable `federationLastSeen`, a person already disabled, a local `userPassword`, or a link through another relationship is left alone. A passkey with no password is not seen as another path. A disable that fails is `STS-FED-0162` and the sweep continues. Junk on `update()` is `STS-FED-0163`. The job is per cell and is not in `persistence/tiers.js`'s `GLOBAL_JOBS` | — |

**Off used to mean "a session and no entry", and a stable subject is why it cannot.** A
person's `sub` is their entry's `entryUUID` now (`authn/CLAUDE.md`, *What an authenticated
identity is here*), so a session with no entry has no subject. And the old check ran before
the entry was looked up, so a person SCIM had already provisioned was never folded onto —
the pre-provisioned shape did not work at all. `ldap/CLAUDE.md` carries the directory half.

**The username a pre-provisioned person is confirmed under is whatever the relationship
maps them to** — `fedUsernameSource` (a `preferred_username` or an `email`), or the
subject. That mapped name is the confirm-link lookup and the `any-existing` name.
**An entry a sign-in CREATES is `<relationship>~<subject>`**
(`FederationLinks.provisionedName()`), and `fedUsernameSource` does not choose it:
the confirm-link name may be cut at the last `@`, so two partners' subjects
that share a local-part used to become one `rel~alice` (`STS-FED-0098`).
**A partner's `urn:uuid:` subject becomes `sub-<uuid>`** on both names and is never
looked up as a raw URN: it names an entry in the PARTNER's namespace, and resolving
it here would file the person under a raw URN or, worse, find a local person holding
that value (`federation_map.ts`'s `usernameFor()`). Another instance of this service
issues exactly that form, so a relationship to one wants `fedUsernameSource` set
when the operator means to confirm-link onto a local uid.

**A PARTNER'S TOKEN NEVER BUYS A GROUP THAT GRANTS SOMETHING (#358's review).** The
first cut of `fedProvisionGroups` refused only a name that already EXISTED unmarked, so a
token naming a group that did not exist yet — but whose NAME already stood for something
here — had it created, marked and joined. `admin-ui/CLAUDE.md` holds that a group grants
nothing by being a group; the exceptions are exactly what `ldap_server.js`'s
`federatedGroupAuthority()` asks about, before the existing-or-create split:

* a group a SETTING names — a console roster (in a realm, its own) or the group of a
  built-in role held through one — from `common/roles.js`'s `GROUP_SETTINGS` (#3274),
  the one list ownership's own protection reads;
* a group an entry names, by cn or DN, in `roleMemberGroup`, `owner`, `appOwner`,
  `stsServiceAccountOwner`, `appDelegationSubjectGroup` or `fedSubjectGroup` — a dangling
  value included, since re-creating a deleted group would restore what it named;
* a group an XACML policy names as an attribute value.

A register that cannot be read answers "it grants". `STS-FED-0164`, audited
`federation.group-ignored` with the reason; the sign-in stands.
`tests/federation_group_authority.js` holds it, and `tests/federation_provisioning.js` 8
holds the console's `admin-write` refused through a real sign-in.

**AND IN A WINDOWED DIRECTORY THE STORE IS ASKED (#1306, 2026-11-04).** The check
walked only what the process held, and in a windowed process (`ldap/CLAUDE.md`, the
default on postgres) that is not the directory: a service account's
`stsServiceAccountOwner` under `ou=users` was seen only while the window held that
person, and any entry another process wrote — a role naming a member group, a group
naming an owner — only once the change log reached this one. Since #1306 the codec
keys every value of the six attributes as the derived `grantinggroup` key in
`value_keys` (`persistence/directory_codec.js`: trimmed, lower-cased, a DN also in its
normalised form, the one reading both halves use), and `federatedGroupAuthorityAsync()`
asks the store two `byAttribute` questions, the name and the DN, `LIMIT 1` each,
through the bridge's `queryAsync()`: constant in the directory's size and off the
event loop. Any row answers "it grants", whatever this process holds of that entry; a
store that cannot answer does too (`STS-LDAP-0205`, logged when it stops and when it
answers again). The walk of what this process holds still runs first, for its own
writes not yet flushed. Outside a window nothing is asked. So `applyFederatedGroups()`
is a promise, and `startFederatedSession()` waits for it before the browser goes on.
~~A row written before #1306 carries no `grantinggroup` key until it is next written
(rcbj's no-migration rule, as on #636 and #1061).~~ **Since #1311 such a row is keyed
by a one-time backfill**, rcbj's decision on #1306's open point: the cluster job
`persistence.granting-key-backfill` walks each database's directory a page at a time
and writes the keys the codec derives, then a done mark (`persistence/CLAUDE.md`, *The
`grantinggroup` keys of rows written before #1306*). Until its mark is written a row it
has not reached is still missed. `tests/federation_group_authority.js` section W, and
`tests/granting_index_backfill.js` for the backfill.

**AND IN PRODUCT, A NEWCOMER THE ATTRIBUTE POLICY REFUSES IS `STS-FED-0158` ON THE PAGE
(#396 with #358)** — once the newcomer's form (#701) could not supply what is
missing; see *A NEWCOMER THE ATTRIBUTE POLICY WOULD REFUSE*. `ldap_server.js`'s `autoCreateUser()` writes `refusedWith` and the
missing attributes on the sign-in's own `federation` object, and `startFederatedSession()`
answers that before the generic `STS-FED-0090` *the directory declined*.
`tests/federation_subject_policy.js` 1m-0. **This said, until #1306, that a directory
reached in another process could not write there and that sign-in got 0090; no such
directory exists, so the sentence went.** `autoCreateUser()` is
`admin_stats.recordAuthentication()`'s synchronous observer, installed by
`ldap_server.js` in every process that loads the stack — the front and each request
worker; the surface pool serves no federation path — and `startSession()` hands it the
`federation` object by reference (`statsExtra` is a shallow copy), so the refusal is
always written where the page reads it. 0158 is the right code whenever the attribute
policy refused; 0090 stays the case where nothing says why. A future observer that
copies the payload, or a directory reached over a channel, owes this a way back.

**Known limits of #358's provisioning, recorded rather than fixed:**

* `provisionedCount` counts people linked by confirm-at-first-sign-in too, not only people the relationship created, so `fedProvisionCap` fills sooner than its name says.
* The cap check is not atomic across nodes or cells: two first sign-ins at once can each see room and both create.
* `groupByFederatedName()` walks every group on each sign-in that names a group not at its DN; so does `federatedGroupAuthority()`'s walk over what the process holds (resident entries only, in a window; it runs before the store is asked, for this process's unflushed writes).
* Groups are only ever added: a name the partner stops sending leaves the membership in place.
* The idle sweep ignores passkeys: a person whose other path is a passkey alone is still disabled.
* ~~`federatedGroupAuthority()` reads resident entries only, so in a windowed directory a person-side owner value (`stsServiceAccountOwner`) that is not resident is not seen.~~ Fixed by #1306: the store is asked (above); a row written before #1306 is keyed by #1311's one-time backfill.

`tests/federation_provisioning.js` drives a real OIDC federated sign-in between two realms
of one process — the default realm's OpenID Provider and a service-provider realm of its
own — through dynamic provisioning, a refused unprovisioned person, a person pre-provisioned
over SCIM, and the refresh switch in both positions.

## THE WS-FEDERATION RELATIONSHIP'S METADATA WAS SCHEMA-INVALID (#188, 2026-09-24)

`wsfedMetadata()` published a `fed:ApplicationServiceType` RoleDescriptor
holding only `fed:PassiveRequestorEndpoint`. WS-Federation 1.2's schema makes
`fed:ApplicationServiceEndpoint` REQUIRED (`minOccurs="1"`) and first in that
type's sequence, so a validating importer refused the document outright. It
now carries both, naming the relationship's one address, as AD FS's own
relying-party documents do. `tests/protocol/sts_xml_schema_validation.js`
found it and validates every document this module emits — the SAML 2.0,
SAML 1.1 and WS-Federation relationship metadata, the outbound AuthnRequest
on both bindings and the outbound LogoutRequest — against the published
OASIS schemas (`tests/CLAUDE.md`, *The published XML Schemas*).

## IN A SERVICE DEPLOYED AS CELLS (#98 D10, 2026-09-28)

**EVERY FLOW HANDLE NAMES ITS CELL.** `putContext()` stamps the handle
(`'fed-' + cellLocator.stamp(randomId(18))`, 40 characters — inside the
`^fed-[A-Za-z0-9_-]{1,64}$` pattern the three readers hold and SAML's 80-byte
RelayState). So `/federation/link/{handle}` is an `artifact` row the edge
places by its path segment, and the ACS (`consume()`) relays a partner's
answer whose RelayState, fedctx (on SAML 1.1's TARGET since #2979), wctx or
state names another cell, before the
response is verified or anything in it spent. A browser pinned elsewhere was
placed at the edge already.

**A PARTNER'S SIGN-OUT REACHES EVERY CELL** (`federation_slo.ts`,
`endAtPeers()`). The sessions a relationship started are held wherever the
person signed in, one person may hold several in several cells, and a
sign-out arrives at one cell naming WHAT to end and not where. The cell it
arrives at verifies it and spends it — once, in the global used-assertion
history — ends what it holds, and calls `federation-partner-signout` on every
peer with the match as data; each side builds the one predicate from it
(`FederationSlo.matcherOf()`), so a peer ends exactly what this cell would
have. It applies to the Back-Channel Logout Token, the SAML LogoutRequest and
the Front-Channel Logout (whose iframe carries no affinity cookie a browser
blocking third-party cookies would send). A peer ends on the back channel:
its sessions' Logout Tokens and CAEP events go from their end, and a browser
fan-out it cannot draw counts as partial.

**What the partner is told when a cell cannot be reached** (`STS-CELL-0122`):
Back-Channel Logout section 2.8's 400, unless the token named one session by
`sid` and that session ended; a LogoutResponse's PartialLogout; the
front-channel page says it signed out nothing it could reach. **The sessions
in that cell last until they end by themselves** — the durable, retried
revocation push is the design's section 5, not built yet. WS-Federation's
confirmed cleanup is bound to the session in THIS browser, which the edge has
already placed, and needs nothing more.

**A PARTNER ASSERTING A PERSON HOMED IN ANOTHER CELL RESTARTS THE FLOW
THERE (D9)** — `completeSignIn()`, before `subjectDecision()`, which reads
this cell's directory: residents, and projections of people homed elsewhere
that are not residents. `homeOfSubject()` finds the home the way the
decision would find the person: the person a local federationLink names (a
projection's home from the routing index); with no local holder, a RESIDENT
of another cell carrying the link (`federation-link-home`, asked of every
peer, because the index keeps names and entryUUIDs and not links); then the
names the policy would sign in or create (the mapped username under
any-existing and link-at-first-sign-in, the namespaced name under every
policy that creates one) from the index. A home elsewhere is answered by
`authn.restartPendingAtHome()`: the browser is pinned home and sent back to
where the flow started — the sign-in screen's pending record, whose id rides
on the partner button (`&authn=`, multi-cell only), or a RESTART-ONLY record
home realm discovery mints when it goes straight to the partner — so home
re-runs the flow and the partner, holding its own sign-on session, answers
again at home's consumer. The verified assertion is dropped unused; nothing
about the person is written, carried or provisioned in the flow's cell, and
a link-at-first-sign-in happens at home. A peer that cannot be asked about a
link is skipped (`STS-CELL-0123`). Held in process by `tests/cell_saml_federation.js`.

## A PARTNER'S SHARED SIGNALS, AND THE PARTNER THAT ONLY SENDS THEM (#373, #374, 2026-10-01)

**rcbj's call on #373: a foreign Shared Signals transmitter is a federation
partner in spirit**, so it is configured here rather than in a register of
its own (#153's `ssf.foreignTransmitters`, dropped with no migration). The
receiver — discovery, the stream, poll and push, verification, the policy's
reactions — is `ssf/ssf_transmitters.ts`, and `ssf/CLAUDE.md` (*A PARTNER'S
SHARED SIGNALS*) argues it. What lives here:

* **The fields.** `fedSignalsEnabled` (off; written ON for an `ssf`
  relationship), `fedSignalsIssuer` (empty = `fedPeer`; needed for a SAML or
  WS-Federation partner, whose entityID is not its SSF issuer URL),
  `fedSignalsDelivery` (poll | push), `fedSignalsEvents`, and the token
  client — `fedSignalsTokenUrl`, `fedSignalsClientId`,
  `fedSignalsClientSecret`, `fedSignalsScope`, or `fedSignalsBearer` — whose
  first three fall back to `fedTokenUrl`, `fedClientId` and
  `fedClientSecret`. **The two signals credentials are sealed** under the
  key-encryption key wherever keys persist (`sealSignalsSecret()`,
  `sealed:` on the entry); `fedClientSecret` is sealed since 2026-10-01
  (`sealClientSecret()`, label `federation-client-secret`), but only under a
  DURABLE key-encryption key, and read through `clientSecretOf()` — the
  token request in `federation_sp.ts` and the signals fallback.
  `signalsCredentialOf()`, `signalsIssuerOf()`, `signalsEnabled()`
  and `signalsReadinessOf()` are the one reading of them.
* **`ssf` is a sixth protocol, service-provider side only** (create refuses
  the other role). `fieldsForRole(role, mode, protocol)` narrows it to
  `SIGNAL_FIELDS` and `update()` refuses a sign-in field on it by name
  (`STS-FED-0068`); `readinessOf()` asks `fedPeer` and the signals
  credential. **`signsIn()` is the question every sign-in path asks besides
  the role**: `signInOptions()`, `usableServiceProvider()`, the login and
  linking endpoints (`STS-FED-0155` at login), the assertion consumer service
  and the two sign-out paths all refuse an `ssf` relationship, which is
  usable — enabled and ready — only as a transmitter.
* **Its people.** It verifies no assertion, so `federationLink`s through it
  are written by an administrator and name what its events carry:
  `<id> <iss> <sub>` for an iss_sub subject (any `iss` —
  `FederationLinks.resolveRequest()` drops the fedPeer check for `ssf`) and
  `<id> opaque <id>` for an opaque one (`FederationLinks.OPAQUE`). A sign-in
  relationship's links are the ones its sign-ins wrote, under `fedPeer`.
* **The block** (`federation_blocks.ts`): a sign-in partner's verified
  `account-disabled` refuses its sign-ins of that person and nobody else's
  — their password, their key and every other partner keep working —
  until its `account-enabled` or an administrator lifts it. Locking the
  whole account would let any partner switch a person off everywhere, which
  is more than its own statement covers.
* **The console.** The relationship page draws a *Shared Signals from this
  partner* section (`AdminConsole.federationSignalsSection()`) with the
  fields, the stream and its acts, the blocks and the latest arrivals; an
  identity-provider-side one draws, read only, the streams its application
  owns on this service's transmitter (`federationOutboundSection()`). Every
  act is `federationAction()`'s `signals-*`, handed to the receiver; a
  delete forgets the relationship's stream there first. The map marks a
  relationship receiving signals on its consuming arrow.

## THE ACS RESUMES WITH A SELECTION TICKET (#561, 2026-10-19)

`finishSignIn()` sends the browser on to `returnTo` itself rather than
through `authn.returnToCaller()`, so it mints what that function mints: with
`authn.multipleAccounts` on, `authn.accountTicketFor(req, returnTo,
{ sid })` for the session just started. Without it a browser holding several
accounts would land on the account picker after signing in through a
partner. Unchanged with the setting off. Federation's own Single Logout and
`endPartnerSession()` are already per session and did not change.

**Two doors that asked `sessionOf()` alone were made to name their person**
(review of #561, with the setting on; off, each is what it was):

* **The linking step** (`/federation/link/{handle}`) hands the name it is
  linking to `authn.hintAccount()` before asking for the session, so the fresh
  local sign-in it checks is THAT person's whatever else the browser holds —
  never the default, who may be somebody else, and never nobody because two
  accounts are live. The sign-in also returns with a selection ticket
  (`returnToCaller()`), which comes first; the hint is what holds where a
  ticket is not spent.
* **WS-Federation's confirmed sign-out** (`browserFederatedSession()`) looks
  through the browser's live sessions (`authn.accountSessionsOf()`) for the
  one this relationship signed in — the browser's own answer first, otherwise
  the most recent of the set's — and the confirmed POST must name the session
  the confirmation was drawn for, still live in this browser's set. The
  cookie is then handled by `authn.afterAccountSignOut()`: cleared only where
  the default ended.

## WHAT ASVS 5.0.0 LEVEL 2 ADDED TO THE SERVICE-PROVIDER HALF (#1497-#1499, #1523, #1541, #1542, #1554)

`docs/v1.3.x/federation.md` says what each refuses; this is why each is shaped so.

* **The browser that started the flow (#1497, product only,
  `bindsSignInSteps()`).** The context was found by its handle alone, so a flow
  an attacker started could be finished in a victim's browser.
  `bindFlowToBrowser()` sets a cookie PER FLOW (`sts_fed_flow_<random>`, its
  hash on the context), so two tabs signing in at once do not undo each other.
  It is `SameSite=None` because a SAML or `form_post` answer arrives as a
  cross-site POST that a Lax cookie would not ride. A context with no binding
  is one the mode did not bind, and passes (`STS-FED-0237`).
  **Cleared with the answer, and at most eight (#2139).** None was ever
  cleared, so repeated starts grew the Cookie header to node's 16 KiB and the
  browser got 431. `consume()` puts the clear on whatever the ACS answers
  for the flow its parameters name (`releaseFlowCookieAtAnswer()`), once,
  rather than at each of the protocols' exits — AT THE FLUSH, because a
  successful sign-in ends in `authn.ts`'s `setCookieHeader()`, which replaces
  every Set-Cookie before it. A start that finds `MAX_LIVE_FLOW_COOKIES` (8)
  live clears the oldest (the name carries the start time, base 36); refusing
  the start instead would lock out a person whose cookies are abandoned
  flows, which is the very failure. Not cleared: an answer refused before
  the flow handle is read (federation off, the relationship unusable), which
  the cookie's own Max-Age ends.
* **The partner the flow was started for (#1498, every mode).** The state's
  relationship is compared with the one whose endpoint received the answer, and
  RFC 9207's `iss` with the partner's issuers wherever one is sent — it was
  checked only for Bluesky before. A tenant-templated `fedPeer` is skipped here
  and checked on the token, the only place the tenant is known (`STS-FED-0238`).
* **An assertion is good once (#1499, then #1541).** #1499 claimed the ID of an
  assertion that had no request context to spend. #1541 claims it EVERY time
  (`claimAssertionOnce()`, `used_assertions`, until `NotOnOrAfter`), because a
  context stops a replay only where the response names it, which SAML 1.1 and
  WS-Federation may not (`STS-FED-0239`).
* **The partner's authentication time (#1523, then #1554).**
  `federation.maxPartnerAuthAgeS` is off at 0, and while set a partner that
  gives no time is refused, its age being unknown (`STS-FED-0240`). #1554 made
  the session's `authTime` the partner's (`authn.backdateAuthentication()`, which
  only ever moves it earlier), so `max_age` is judged on the real age, and asks
  the partner for a fresh one (`prompt=login`, `ForceAuthn`, `wfresh=0`) when
  the pending step was a re-authentication. A partner that answers such a
  request with an authentication more than `FRESH_SIGN_IN_SKEW_S` (60) older
  than the request is refused (`STS-FED-0242`): accepting it would send the
  person straight back round the same loop.

## A NEWCOMER THE ATTRIBUTE POLICY WOULD REFUSE (#396, 2026-10-19)

Where `fedAutocreateUsers` lets a first sign-in create the person, product mode
holds the entry it would write — the plan's attributes and the partner's
mapped ones, a `cn` made of the names — to the realm's attribute policy
(`common/CLAUDE.md` 3co, `ldap/CLAUDE.md`). One missing a required attribute
creates nobody (STS-FED-0158, logged), and `authn.startSession()` refuses the
sign-in as it refuses an unprovisioned person. rcbj's choice on #396 was this
refusal over exempting the door. **Since #701 (2026-11-04) the person is ASKED
first, for every relationship**: `startFederatedSession()` sends any newcomer
the policy would refuse to `/federation/profile/{handle}`, the step #729 built
for consumer providers (*CONSUMER AND SOCIAL PROVIDERS*, below, has the
mechanics), so STS-FED-0158 is left for a required name nobody can be given a
value of, and for a form's return whose values still leave the policy unmet —
a return is never asked again, because a fresh form would reset the five-try
cap.

## CONSUMER AND SOCIAL PROVIDERS (#565, 2026-10-19)

**A consumer provider is a relationship, not a subsystem.** It is an `oidc`
or `oauth2` service-provider relationship carrying `fedProvider`, which names
a profile in `consumer_providers.ts`, and the CATEGORY is derived from it
(`categoryOf()`): naming a provider is consumer, naming none is enterprise.
There is no `fedCategory` to disagree with it. Being a relationship is what
makes it usable wherever an enterprise partner is (the sign-in screen, an
application's `appFederationRelationship` list, a broker's
`fedAuthnRelationship`, links, `subjectDecision()`, cells, Shared Signals)
without a second copy of any of them. rcbj's ten decisions are on the ticket.
The ones a reader of this directory needs:

* **A PROFILE IS USED AT TWO TIMES.** Its `defaults` (endpoints, `fedPeer`,
  scope, `fedTokenAuth`) are WRITTEN ONTO THE ENTRY at `create()` and are
  ordinary attributes from then on. Every URL dialled is still an attribute an
  administrator owns, so `federation_http.ts`'s argument does not move. Its
  extraction rules (where the subject, the named claims and `email_verified`
  come from, as `source:path`) are READ LIVE at sign-in by
  `FederationSp.consumerReading()`, never copied: a provider's departures
  from OpenID Connect are a fact about the provider, fixed in one place.
* **THE PROFILE BUILDS A CLAIM BAG AND NOTHING ELSE.** The bag then goes
  through `federation_map.ts` exactly as a partner's does (`fedAttributeMap`,
  the default table, #94's reserved targets), into the entry, and from there
  through the release rules into what this service issues. A NAMED claim is
  authoritative even when it finds nothing. GitHub's `/user` `email` is the
  public address, and the profile reads `email` from `/user/emails`. When that
  call fails, the raw `email` is removed rather than left to arrive under a
  name the profile said not to read.
* **AN OPENID CONNECT SUBJECT IS ALWAYS THE ID TOKEN'S `sub`** (Core 5.7),
  whatever a profile says. A plain OAuth 2.0 profile names its subject, and a
  rule that finds nothing is nobody (`STS-FED-0177`), never the old guess. An
  ENTERPRISE `oauth2` relationship keeps the guess (`sub`, `id`, `user_id`)
  unless `fedSubjectClaim` names a path. rcbj withdrew the plan's "replace
  the guess": no existing relationship changes behaviour.
* **THE REALM SWITCH IS A READINESS QUESTION.** `federation.consumerProviders`
  (off) appears in `readinessOf()`'s `missing`, so every door that asks
  readiness refuses through the answer it already asks for. The login
  endpoint and the ACS name it by its own code (`STS-FED-0175`), and
  `create()` and enabling refuse (`STS-FED-0171`). Enterprise relationships
  are untouched in either position.
* **THE CONSUMER DEFAULTS** are written at creation: `jit-namespaced`,
  auto-create on, `fedUsernameSource` empty, and `fedProvisionCap` from
  `federation.consumerProvisionCap` (10000; rcbj's decision 1 on #729: a
  consumer relationship keeps creating people, but never without limit by
  default). `provisionCapOf()` reads a consumer relationship's EMPTY cap as
  that setting, so one written by `ldapmodify` is bounded too; `0` is an
  administrator saying unlimited, and an enterprise partner's empty cap is
  still unlimited. So a newcomer is
  `<relationship>~<subject>` and an address is never a matching key.
  `any-existing` is refused on a consumer relationship in EVERY mode
  (`STS-FED-0172`). A consumer relationship encrypts nothing
  (`encrypts()`), so it is issued no key.
* **THE ADDRESS IS UNVERIFIED UNLESS THE PROVIDER'S OWN STATEMENT SAYS TRUE**,
  which is the reverse of an enterprise partner, whose address counts as
  verified unless it says `email_verified: false`.
* **A PROVIDER'S `amr`/`acr` SATISFY NOTHING** unless its profile's `mfa`
  rule trusts them (none of the first three does). The session is
  `['federated']` with no `acr`, and what was claimed is kept on the bag as
  `provider_amr`/`provider_acr`. Every federated sign-in now hands the risk
  engine `credential: { kind: 'federation', id: fedId, relationship: fedId }`.
  The `id` is fingerprinted into the history as every credential's is, so
  each partner is a credential of its own (`new-federated-provider`), and the
  plain `relationship` is what an operator's `federation:<id>=<factor>` in
  `risk.signalFactors` names. **A sign-in that would CREATE the person is
  assessed under a provisional subject**, `urn:sts:federation-newcomer:<digest
  of the relationship and the partner subject>`, because there is no entry
  yet. Without it, the newcomer, the sign-in the evidence signals matter most
  for, was never assessed at all (`authn.assessSignIn()` answered null for a
  name with no `sub`). Before the session, a newcomer's sign-in is also the
  issuance policy's `create-account` question (`STS-FED-0179`).
* **A STEP-UP ON RISK IS ANSWERED HERE** (`/federation/stepup/{handle}`). The
  policy may answer a federated sign-in of an EXISTING person with a step-up.
  The partner's verified answer is then held under a single-use handle,
  bound to the browser by `LINK_COOKIE` as the linking step's is, and
  `authn.beginSecondFactorAfterFederation()` asks for an authenticator app or
  a security key the person holds here. It is never a password and never an
  enrolment, and holding neither is `STS-RISK-0018`. The step returns to the
  handle. A session whose latest event is that second factor, as that
  person, just now, finishes the sign-in with `amr` `['federated', <factor>]`
  and `acr` `mfa`; otherwise it is `STS-FED-0178`. A newcomer is not offered
  one, since they hold nothing.
* **A NEWCOMER IS ASKED FOR WHAT THE ATTRIBUTE POLICY NEEDS AND THE PROVIDER
  DID NOT SEND** (rcbj's decision 2 on #729). In product mode the attribute
  policy (#396) refuses a create missing a required value (`STS-FED-0158`),
  which a consumer provider that sends no surname — or Apple, which sends
  the name on the FIRST authorization only — would hit at the door. Nothing
  in the policy is relaxed: `startFederatedSession()` asks the policy of the
  entry this sign-in would write (`profileMissing()`, `cn` never asked since
  it is made of the names) BEFORE the session, and a consumer newcomer is
  sent (303, `STS-FED-0188`) to `/federation/profile/{handle}`, a page of
  the federation surface (common/CLAUDE.md 3cl, script required, the shell's
  CSP) asking for exactly those values. The partner's answer is held under a
  single-use handle, bound by LINK_COOKIE, and the form carries a token held
  with it (`STS-FED-0189`). The POST spends the handle; each value is held
  to `ldap/person_editor.ts`'s `checkCreateValues()` (an address to its
  shape), and a bad one draws the form again under a new handle
  (`STS-FED-0190`), five times at most (`STS-FED-0191`). The values then ride
  `profileSupplied` back through `completeSignIn()`, so the subject decision,
  the creation question and the policy are asked again, and only onto an
  entry this sign-in CREATES (`withProfileValues()`). A typed address is
  unverified. **#729 kept the refusal for an enterprise partner, on the
  argument that its mapping is where a missing attribute is supplied; #701
  reversed that (rcbj's choice, 2026-11-04)**, and every relationship's
  newcomer is asked. The mapping still wins wherever it says anything:
  `withProfileValues()` never replaces a value the partner sent, and the
  form asks only what is missing. `profileContext()` no longer asks the
  category either.
* **NO SESSION OUTLIVES A REFUSED SIGN-IN** (rcbj's decision 3 on #729). The
  step-up's second factor starts a local session before the browser returns
  to `/federation/stepup/{handle}`; `holdStepUpSession()` holds it on the
  response when the STEP started it (latest event the step's, first event no
  older than the step), and any refusal of the federated finish — the
  endpoint's own, or one `completeSignIn()` reaches through `refuse()` —
  ends it through `authn.endSessionById()` (the sign-out's cascade) and
  clears the cookie (`STS-FED-0192`). A refusal drawn elsewhere is caught on
  the response's `finish`, server-side. A person already signed in keeps the
  session they had.
* **THE PORTAL'S DISCONNECT NEVER REMOVES THE ONLY WAY IN** (rcbj's decision 4
  on #729, `portal/portal_connected_accounts.ts`): refused (409,
  `STS-PORTAL-0614`) unless the person keeps a password or a passkey that
  signs in (`credentials.mechanismsFor().usable`) or a link through another
  enabled relationship, with a sentence telling them to add another way
  first.
* **ISSUER ALIASES** (Google's bare `accounts.google.com`) are accepted only
  while `fedPeer` is still the profile's: a relationship pointed elsewhere has
  no business accepting Google's spelling. `common/crypto.js`'s
  `checkJwtClaims()` takes a list of issuers for it.
* **`fedEmailsUrl` IS THE FOURTH DIALLABLE NAME**, argued in
  `federation_http.ts`'s header (the same provenance as `fedUserinfoUrl`). It
  is asked only for a profile that reads the `emails` source. Its failure is
  `STS-FED-0176` and costs the address, never the sign-in.
* **NO PROVIDER'S OWN LIBRARY IS USED.** rcbj's order is: an existing
  TypeScript module, then JavaScript, the provider's own first, and our own
  code last. The first three were evaluated and rejected, each for bypassing
  the outbound policy or the one-crypto rule, and the table is in
  `consumer_providers.ts`'s header. The next profile asks the question again.

The adapters (what a source and a path cannot say) are a CLOSED set named in
the profile. `github-verified-email` is the first. Apple's client-secret JWT
and `user` field, the Microsoft tenant issuer and TikTok's `client_key` are
the next. Which platforms can be supported is
`../docs/v1.3.x/federation-consumer-providers.md`.

### Steam is the one provider that is not OAuth (#746, 2026-11-05)

**The `steam-openid2` adapter replaces both halves of the flow**, because OpenID
2.0 has no client, no code and no token, and a profile cannot say that. It is an
`oauth2` relationship rather than a seventh protocol: everything after the
assertion is the same funnel, and a new protocol would have touched every table
keyed on one for a single provider. `fedTokenUrl` is the OP Endpoint, already
diallable, and `fedClientId` is a placeholder the protocol's `needs` wants and
no request sends.

**What stands in for the signature** is `check_authentication`: this service
holds no association, so the OP says whether it signed the assertion. What is
this service's own is section 11, in `steamAssertionProblem()`, and the check
worth protecting is that `claimed_id`, `identity`, `return_to` and `op_endpoint`
are inside `openid.signed`, because anything outside it is the browser's to
write. The claimed identifier is held to Steam's host by a pattern, and it is
**never dialled**: OpenID 2.0 discovery on a caller's identifier would be
exactly the fetch `wreqptr` refuses, and only Steam's fixed endpoint is asked.

**The Web API key goes on the URL**, as Steam takes it, so `steamSummary()` logs
neither the URL nor `why`. `fetchPublished()`'s `why` can quote a redirect's
`Location`, which is why that matters.

### The other three that a profile cannot say (#746 Tier 2, 2026-11-05)

**`query-access-token`** is Stack Exchange's API and OSChina's, which read no
bearer header. The address then holds a credential, so `queryTokenProfile()`
answers `fetchJson()`'s shape with the query taken off and never quotes
`fetchPublished()`'s `why`, since both reach the refusal page.

**`discourse-connect`** dials nothing. The signature is checked in constant time
before a byte of the payload is read, and readiness excuses the token and
profile endpoints the protocol would otherwise ask for.

**`atproto-oauth`** is `atproto_client.ts`, whose header is the argument. Its one
step that must not be weakened is `subjectProblem()`: anybody can run an
authorization server in that protocol, so without it any server could name any
person. It is a public client on purpose, since nothing outlives the sign-in. It
adds one more URL a caller's kind of value could name, a DID document's data
server, which is dialled only after a named issuer's answer and through
`fetchPublished()`. `beginConnect()` refuses it because that door answers an
address synchronously and this protocol's request is a dial; making the door
asynchronous would lift that.

### Tests

`tests/federation_consumer_providers.js` drives a Discord, a GitHub and a
Google sign-in in one process against provider-shaped servers. It covers the
client authentication each takes, PKCE, `/user/emails` failing, the Google
issuer rules, the collision case (a provider's person named and addressed as
a local one lands on an entry of their own), the realm switch at every door,
`fedSubjectClaim`, the provider's MFA claim and the credential fingerprint.
`tests/protocol/sts_federation_consumer.js` (`local: true`) drives the
category over HTTP between two realms of one service through the
`generic-oidc` profile. It covers the realm switch at creation and at the
login endpoint, creation from the profile, the list's category, a newcomer's
own entry with a namesake left alone, and any-existing refused. The first
file's section N holds rcbj's #729 decisions 2-4, and its A11 decision 1.
Its sections O and P drive #746's providers the same way, with Steam's,
Discourse's and Bluesky's refusals. `tests/social_idp_signins.js` signs in
through a dummy of each named provider that `companion/social_idps.js`
serves, one assertion each.
**Not covered yet:** a consumer provider on an application's chooser beside
an enterprise partner, the details form after Apple's second authorization
(the mechanism is the generic one N drives), and any profile against its
live provider.

### Sign in with Apple (#565)

Three adapters, each in `federation_sp.ts` where its flow is:

* **`apple-client-secret`.** `appleClientSecret()` mints an ES256 JWT per
  token request (`iss` the team id, `sub` the Services ID, `aud` Apple, five
  minutes), signed through `common/crypto.js` with `fedClientSigningKey`.
  That key is sealed with label `federation-client-signing-key` (the same
  durable-key rule as `fedClientSecret`) and is read through
  `clientSigningKeyOf()`. It is redacted from every view by `sensitive`.
  A key that is missing or will not sign is `STS-FED-0185`.
* **`apple-user-form-field`.** The `user` field posted beside the code on the
  FIRST authorization is kept on the context (bounded) and read through the
  profile's `form` source. It is unsigned, so it is a display value through
  the mapping and never identity.
* **`apple-notifications`.** `POST /federation/notifications/{id}` takes
  Apple's `{ payload }` JWT, verified against the relationship's keys only
  and spent once ever by `jti` (use `provider-notification`). Apple's
  carries `iat` and no `exp`, so one with no `exp` must have an `iat`
  within a day (`NOTIFICATION_MAX_AGE_S`) and its history row lives that
  long: an end invented from the moment of acceptance let a captured
  notification be accepted again once its row was purged.
  `consent-revoked` and `account-delete` REMOVE that subject's link through
  this relationship, and the write hook ends its sessions. The entry is
  never removed. `email-*` is recorded.
  **In a service deployed as cells (#727)**, the cell the notification
  arrives at verifies and spends it, removes the links it holds
  (`unlinkHere()`), and asks every peer to do the same:
  `federation-provider-notification`, carrying `{ realm, relationship,
  type, sub }` as data, which is the partner sign-out's shape
  (`endAtPeers()`). The once-ever claim is BOUND TO THE RESPONSE. A peer
  that cannot be reached makes the answer 503 with `Retry-After`
  (`STS-CELL-0211`), so the claim is released and the provider's retry is
  accepted and fanned out again. Removing a link is idempotent, so the cells
  that acted the first time change nothing the second. Whether Apple retries
  on a 5xx is its own behaviour and has not been verified here.

**`fedResponseMode` `form_post`** (OAuth 2.0 Form Post Response Mode) is what
Apple requires with a name or address scope, and it is any `oidc`
relationship's to set. Its answer is a cross-site POST, so a connect's
binding cookie is `SameSite=None; Secure` there, over https only. Over http
it fails closed.

## Federated device-bound sessions are not implemented (#741, 2026-10-25)

#725 binds a sign-on session to a key on this origin. The W3C Editor's
Draft of Device Bound Session Credentials (8 September 2026,
https://w3c.github.io/webappsec-dbsc/, read 2026-10-25) describes, in
sections 9.5, 9.6 and 11.6 and in the registration algorithm, reusing one
session's key at a relying party on another origin. That is not built
here. The grammar is not stable enough to parse without guessing, and
section 3.3's own example does not agree with itself.

What was read:

* The document's status is "Don't cite this document other than as work
  in progress." Section 1 says "Note this is a very early drafting for
  writing collaboration only." Section 12 says "This is an early draft of
  the spec."
* Section 3.3's narrative is "Suppose the owners of `example.com` also
  run `example.co.uk`." The next sentence is "When extending the DBSC
  session to `example.com.uk`."
* Section 9.6's session instructions define `session_identifier`,
  `refresh_url`, `continue`, `scope`, `credentials` and
  `allowed_refresh_initiators`. They do not define `provider_key`,
  `provider_session_id` or `provider_url`. Those names are parameters of
  the `Secure-Session-Registration` header (section 9.1 and algorithm
  8.11), not fields of the instructions.
* Section 11.6 says "This endpoint must serve a JSON-encoded dictionary.
  Three keys are defined:" `registering_origins`, `relying_origins`, and
  "`provider_origin` is an optional string." The relying-party example is
  `"provider_origin": "https://example.com/"` and the example object has
  trailing commas, so it is not JSON. Algorithm 8.11 step 16 returns
  failure when the provider document "contains the key `provider_origin`"
  (16.3) or "does not include the key `relying_origins`" (16.4). Step 21
  returns failure when the relying party's document "contains the key
  `relying_origins`" (21.3) or "The value of the key `provider_origin`
  is not the origin of provider URL" (21.5). The HTML origin of
  `https://example.com` has no trailing slash, so the 11.6 example
  `"provider_origin": "https://example.com/"` fails 21.5. 11.6 calls
  `provider_origin` optional and puts `registering_origins` beside
  `relying_origins` in one object; 8.11 treats those two keys as
  belonging to opposite ends. `registering_origins` is the site-scoped
  registration check (algorithm 8.9 step 11.8), not federation.
* Section 9.5's `Secure-Session-Skipped` list is a different feature and
  is parsed (#743). It is not this one.

No `.well-known/device-bound-sessions` document is served, and no
`provider_*` parameter is accepted. The portal and the console are this
origin. A later draft that makes 11.6, 9.6 and algorithm 8.11 describe
one grammar can be scoped to configured federation partners; it must not
dial a URL a caller supplies.

## THE OPENID CONNECT RELYING PARTY PLANS (#930, 2026-11-02)

**The OpenID Foundation's suite plays the OpenID Provider, and this service
is its relying party through an inbound OpenID Connect relationship** — the
one way this service is somebody's relying party (`common/oidc_rp.ts`, the
embedded debugger's client, is not the target). `docs/v1.3.x/conformance.md` said
the relying-party plans were not run because "this service is no one's
relying party but its own"; federation made that untrue, and
`tests/protocol/sts_oidcc_rp_conformance.js` runs eleven of them
(`tests/CLAUDE.md`, *THE OPENID CONNECT RELYING PARTY PLANS*). What the plans
needed, built here:

* **THE ID TOKEN'S CLAIMS** (`verifyIdToken()`), beyond the signature, the
  issuer and the audience `jwt.verify()` already checked: `sub`, `iat` and
  `exp` PRESENT (`STS-FED-0195`, `0196` — a token with no `exp` never
  expired); `azp` equal to `fedClientId` where it is sent, and sent where
  there are several audiences (`0197`); and **the nonce present and equal,
  from either endpoint (`0198`, `0039`)**. A code-flow ID Token without the
  nonce was ACCEPTED with a warning until #930, on the argument that the
  state and the PKCE verifier protect the code flow too. Core 3.1.3.7 step 11
  draws no such line ("If a nonce value was sent ... a nonce Claim MUST be
  present"), this service always sends one, and a partner that drops it is
  now refused by name. Nothing in the in-process suite relied on the old
  acceptance.
* **USERINFO'S `sub`** must be the ID Token's (Core 5.3.2), or the sign-in is
  REFUSED (`0202`) rather than finished without UserInfo's values: a
  mismatch is an access token belonging to somebody else, and the ID Token
  beside it no longer accounts for anything. A UserInfo that does not answer
  is still not a failure (`STS-FED-0040`).
* **THE OTHER FOUR RESPONSE TYPES** — `id_token token`, `code id_token`,
  `code token`, `code id_token token` — beside `code` and `id_token`.
  `federation.js`'s `responseTypeParts()` is the one reading of a response
  type. Whatever the authorization endpoint sent is verified FIRST, with
  `c_hash` REQUIRED beside a code (`0199`) and `at_hash` beside an access token
  (`0200`), so a code is never redeemed for an answer this service is about to
  refuse; then `redeemCode()` redeems it, and the token endpoint's ID Token
  must name the front one's `iss` and `sub` (`0201`, Core 3.3.3.6). The access
  token UserInfo is asked with is the token endpoint's, else the front one.
  PKCE goes with every code. Only an ID Token that crossed the browser must be
  encrypted where `encryptionRequired()` says so (`openIdToken()`'s
  `frontChannel`): a hybrid relationship's token-endpoint ID Token comes over
  TLS, as a code-flow one always has.
* **THE FRAGMENT RESPONSE MODE** (`fedResponseMode: fragment`), the
  specification's DEFAULT for every response type carrying an ID Token or an
  access token. form_post stays this service's choice and is still asked
  for unless the relationship says `fragment`; `query` with those types is
  "not ready" (OAuth 2.0 Multiple Response Type Encoding Practices section
  5). A fragment never reaches a server, so the bare GET at the ACS is
  answered — only for a relationship that chose it — with a page carrying
  ONE named script, `/federation/fragment.js`, which reads the fragment,
  removes it from the address and the history entry, and posts it back to the
  same address, where it is consumed as form_post's is. The root `CLAUDE.md`'s
  test for a scripted server-drawn page is met: no markup can read a URL
  fragment, so, like the OP iframe, there is no submit button to fall back on.
  The suite's plain implicit and hybrid plans answer by fragment whatever is
  asked, which is why this exists; the cost — the ID Token in the browser's
  history until the script replaces the entry — is the schema row's warning.
* **DISCOVERY** (`fedDiscovery`, off by default): the endpoints and
  `jwks_uri` are read from `{fedPeer}/.well-known/openid-configuration` at the
  start of EVERY sign-in, kept on the flow's context, and used for its
  response, so a partner's change takes effect at the next sign-in and a
  response is verified against what its own request used. The document's
  `issuer` must be `fedPeer` exactly (Discovery 4.3, `0204`); one that cannot
  be read, or names no authorization endpoint or `jwks_uri`, is `0203`. **It
  is the fifth thing a relationship dials, and `federation_http.ts`'s
  `fetchDiscovery()` rather than a fifth name in `DIALLABLE`**: the address is
  not an attribute but is DERIVED from `fedPeer`, which an administrator
  configured, and nothing a request carries can change it. `fedEndSessionUrl`
  is still configured by hand.
* **A SIGN-IN THE PARTNER STARTS** (`/federation/initiate-login/{id}`, Core
  section 4; `fedInitiateLogin`, OFF by default): `iss` REQUIRED and equal to
  `fedPeer` (`0206`), `login_hint` passed on as the authorization request's,
  `target_link_uri` followed only to a path on this service — section 4's
  "MUST verify ... to prevent being used as an open redirector" — and dropped
  otherwise. Off refuses (`0205`), because the endpoint is a door any page
  can send a browser through, and section 4 asks a relying party to guard
  against a third party signing somebody in without their knowledge; the
  strongest guard is not to answer for a partner that never asked to start
  sign-ins. It goes through `loginEndpoint()`, so every check of an ordinary
  start is met. The relationship's view names it (`endpoints.initiateLogin`).

* **THE REGISTERED ALGORITHM** (`fedIdTokenSignedResponseAlg`, the first
  full run, 2026-11-03): an ID Token or a Logout Token signed under any
  algorithm but the one the relationship registered is refused
  (`STS-FED-0208`), even when one of the partner's own keys verifies it —
  Core 3.1.3.7 step 7, and Back-Channel Logout 2.6's "in the same way that an
  ID Token signature is validated". The back-channel logout's wrong-alg
  module found it: a Logout Token signed ES256 by the partner's EC key was
  accepted beside RS256 ID Tokens. `verifyForeignJwt()` takes the
  expectation as `expectAlg`, so the plain OAuth 2.0 JWT access token is not
  held to it. Empty keeps the key-family rule alone, and the schema row warns
  against leaving it so.
* **AN ADMINISTRATOR'S `check-partner`** (console and `/admin-api`, rule 7):
  the discovery document where it is read and the key set, fetched and
  reported, nothing written. Two discovery modules end the moment those are
  read, so the plans' person does not sign in for them — a sign-in would
  reach a FINISHED module, which the suite records as a failure.

**WHAT IS NOT BUILT, AND IS ARGUED IN THE JOB'S LEDGER INSTEAD** (the ticket
allows either, and each of these is a decision recorded here, not a gap
noticed):

* **Session Management** — rcbj's decision 3 on #167, above; the logout
  plan's one module that needs it.

`tests/federation_oidc_rp.js` pins each refusal's code in process, and that
nothing is dialled after it — no UserInfo after a refused ID Token, no token
request after a refused front channel.

### A PARTNER'S REFRESH TOKEN (#930, rcbj's decision, 2026-11-03)

rcbj decided the refresh-token plan is built. **It is a switch,
`fedRefreshTokens`, OFF by default**, because what it adds is a long-lived
credential at another service held by this one; off, nothing changed.

* **HELD FOR ONE SESSION.** The refresh token the token endpoint returns at
  sign-in is sealed at once (`federation.js`'s `sealPartnerToken()`, the
  client secret's arrangement under a label of its own — under a durable
  key-encryption key, in clear where keys do not persist) and carried on the
  sign-in's result, so a held step (linking, step-up, profile) never holds
  it in clear. When the session starts, `holdPartnerRefresh()` writes it to
  `federation_sp.partnerRefresh`, keyed by the SESSION's id: per realm,
  persisted, cell-minted (`persistence/tiers.js`), as the session is.
* **USED BY A SCHEDULER JOB**, `federation.partner-refresh` (per realm,
  every fifteen seconds; rcbj's directive that periodic work is a job). It
  reads that store alone — never the session store, so it is no scan of the
  sessions — and refreshes an entry when it is due: `fedRefreshEverySeconds`
  after the last, else the access token's `expires_in`, else an hour. The
  client authentication is the code redemption's (Basic, the body, a public
  client, or an OpenID Federation OP's `private_key_jwt`); a consumer
  provider's own adapters are not repeated.
* **WHAT IT HOLDS THE ANSWER TO** is Core section 12.2: a new ID Token is
  verified as any is (the registered algorithm included) and must name the
  session's `iss` and `sub`; UserInfo, asked with the new access token, must
  answer for that `sub`. The person's attributes are NOT rewritten on a
  refresh: what it keeps current is that the partner still vouches for the
  subject.
* **A FAILED REFRESH ENDS THE SESSION** — the partner refusing it
  (`STS-FED-0210`), the token not opening, the new ID Token failing
  (`STS-FED-0211`), UserInfo naming another `sub` (`STS-FED-0202`) —
  through `logout.ts`'s `endPartnerSession()`, so the cascade is the one
  every sign-out has. An RP that can no longer show the partner vouches for
  the person has nothing to keep the session on. A refresh that could not be
  MADE (no answer at all, a 5xx) is not the partner's answer and is tried
  again a minute later.
* **IT DIES WITH THE SESSION.** An entry whose session is gone — ended here,
  by the partner, by expiry — is dropped the next time the job reads it, and
  so is one whose relationship turned the switch off.
* **ONE RUN PRESENTS A TOKEN, HOWEVER MANY SAW IT DUE** (run 28,
  2026-11-14). The scheduler lets a Run now of the job overlap a scheduled
  run in the same realm, and both read the same entry as due: both
  presented its refresh token, the suite had rotated it at the first, and
  the second was refused ("Invalid refresh_token parameter"), failing the
  invalid-sub module and ending the session (`STS-FED-0210`) while the first
  was still checking the answer (`STS-FED-0211`). A rotating partner may
  read a second use of a spent token as theft (RFC 9700 section 4.14.2).
  So `refreshOnce()` claims the entry's STATE (session, sealed token, due)
  through `cluster/cluster_claims.js` before `refreshOne()` dials, and never
  releases it: every outcome writes a new due or deletes the entry, so the
  next run claims a different value, and a run holding the old state — in
  this process or another node's — skips it. A run that died half-way holds
  the token for the claim's five minutes, then it is tried again.

**Signed and encrypted UserInfo** came with it (the dynamic plan's
`userinfo-signed` module asks for it): a UserInfo answer that is a JWT is
decrypted where it is a JWE, verified against the partner's keys under
`fedUserinfoSignedResponseAlg` where one is registered, its `iss` and `aud`
held to the partner and this service where present, and then used as a JSON
answer is (`userinfoClaims()`). One that does not verify is not used, which
costs its attributes and not the sign-in, as an unanswered UserInfo always
has.

### SELF-REGISTRATION, REQUEST OBJECTS AND WEBFINGER (#930, rcbj's decision, 2026-11-03)

rcbj decided the dynamic plan is built, all of it. Each piece is a switch on
an OpenID Connect relationship, **off by default**, and each needs
`fedDiscovery`, which is what names the endpoints involved.

* **`fedRegister` — THIS SERVICE REGISTERS ITSELF** (Dynamic Client
  Registration 1.0, RFC 7591) at the `registration_endpoint` of the
  partner's discovery document, whenever the relationship holds no
  `fedClientId` or holds one `fedRegisteredIssuer` says belongs to another
  issuer — at the start of a sign-in (`ensureRegistered()`) or by an
  administrator's `register-partner` (console and `/admin-api`, rule 7). What
  is registered is the relationship: its ACS, response type and grant types,
  `fedTokenAuth`, the algorithms it pins, its sign-out and login-initiation
  addresses, its `fedScope` as RFC 7591's `scope` (#2169: that member is the
  client's declaration, and an OP that issues a client only what it
  declared — this service's own in product, `openid` alone for a client
  declaring none, #1589 — refused everything else; a FAPI profile's
  `openid` included, nothing sent when `fedScope` is empty), and for signed
  Request Objects ONE public key — the realm key
  that signs them, as `jwks` by value, so nothing else of the realm's key set
  (its post-quantum keys among them) is handed over. The answer's
  `client_id` and secret are written through `federation.update()`, so the
  secret is sealed as any `set` seals it. A failure refuses the sign-in
  (`STS-FED-0212`, `0213`). No RFC 7592 management: to register again,
  clear `fedClientId` or press register-partner.
  **THE POST IS MADE BETWEEN TWO UNITS (#1590)**, through
  `persistence/remote_intents.js`: an intent is committed, the partner is
  called with no unit open, and `settleRegistration()` writes the client in
  a unit of its own, every field or none. A settle that fails, or a
  process that stops before it, has `recoverRegistration()` DELETE the
  client at the partner (RFC 7592 section 2.3) with the registration token,
  which is sealed in the intent's row (`sealPartnerToken()`) and kept no
  longer than that row. A partner that answers no configuration endpoint
  leaves a client nobody can delete from here, and the audit row names it
  (STS-STORE-0213). Two registrations of one relationship are one:
  register-partner beside a sign-in waits for the other's client.
  **Registering again still leaves the replaced client at the partner**, as
  it always has.
  **AND AGAIN WHEN WHAT THE CLIENT SIGNS WITH CHANGES (#2737)**: until then
  a changed `fedFapiSigningAlg` or `fedRequestObjectSigningAlg` (or the
  key under it, or `keys.postQuantumSigning` flipping a post-quantum
  choice) was never registered, and every sign-in failed at the partner.
  The registration records what it registered that the signing depends on
  in `federation_sp.registrations` (keyed by relationship, with the
  client_id and issuer it describes), and a sign-in that would register
  something else registers again — fresh, there being no RFC 7592. A client
  with no row (registered before #2737, or by hand) is ADOPTED, not
  registered again. Two sign-ins at once register once: a
  `cluster_claims` claim, the loser waiting for the winner's client
  (`STS-FED-0271` when it does not appear). `ensureRegistered()`'s comment
  argues all three, and why the record is a store and not an attribute.
* **`fedRequestObject` — REQUEST OBJECTS** (Core section 6, RFC 9101): the
  authorization request's parameters as the claims of a JWT, `iss` the
  client and `aud` the partner's issuer, five minutes, a `jti`, signed with
  the realm's key under `fedRequestObjectSigningAlg` (RS256 by default,
  PS256, ES256), or `none` — UNSIGNED, a warning on the row, and only by
  reference over https as Core 6.2 allows. By value it is `request`; by
  reference the object is held in the flow context store behind a handle of
  its own and answered ONCE at `/federation/request/{id}/{handle}`
  (`STS-FED-0218` after that). The parameters stay on the query too, as
  Core 6.1 requires. A realm with no key for the algorithm refuses
  (`STS-FED-0214`). An OP found through an OpenID Federation still signs its
  own (`oidfed_rp.ts`).
* **`fedWebFinger` — A PERSON'S WEBFINGER**, the argued exception above
  (the twenty-second URL): `/federation/webfinger/{id}` asks for an
  identifier, normalises it as Discovery 2.1 says (`acct:` for an address,
  `https://` for a host), asks the host it names, and holds the issuer found
  within `fedPeer` (`STS-FED-0215`..`0217`). **The bound is a PARSED
  comparison** (`issuerWithin()`, fixed before hand-off on 2026-11-03): a raw
  string prefix let `https://op.example` admit `https://op.example.evil.com`,
  `https://op.example:8443` and `https://op.example@evil`, whose keys would
  then have been discovered and trusted. Scheme, host (case-insensitive) and
  effective port must be identical, neither side may carry userinfo, the
  issuer no query or fragment, and its path must be `fedPeer`'s or extend it
  at a `/` (`/tenant` admits `/tenant/7`, not `/tenant2`). The handle the
  confirmation page carries is checked with the same function. The page that names the
  issuer is a view of the federation pages' surface with a link and no
  submit of its own: following it reaches `/federation/login/{id}?found=`,
  whose handle names the issuer server-side, so a request cannot choose
  one. The discovery, registration and sign-in then run against that
  issuer, which `context.discovered` carries as `fedPeer` for the response.
* **Signed and encrypted UserInfo** — under *A PARTNER'S REFRESH TOKEN*
  above.

**Post-quantum.** Request Objects are signed with a classical realm key and
only that key is registered, so nothing post-quantum reaches the suite. The
dynamic plan still runs as its classical twin too (rcbj), with
`PQ_ONLY` empty, and both are expected clean.

**What the plans' harness had to do differently** is in `tests/CLAUDE.md`:
the registration and the WebFinger modules end at the registration or the
discovery document, so the person does not sign in for them.

### THIS SERVICE AS A FAPI CLIENT (#931)

An inbound OpenID Connect relationship can be held to a FAPI profile the
partner enforces. The partner is a bank, or another financial OpenID
Provider, that refuses an ordinary code-flow client and a client secret.
The person still starts here. After the partner answers, this service's own
applications see only this service: the partner's tokens are not handed on.
`oauth2.fapi` is the other role, this service as the authorization server
(`tests/protocol/sts_fapi_conformance.js`). Empty `fedFapi` is the relying
party above, unchanged.

`federation/fapi_client.ts` names the profile and signs. `federation_sp.ts`
dials. A profile is ignored when the protocol is not OpenID Connect and when
`fedTrustAnchor` is set, because that path is an OpenID Federation OP and
signs its own request.

* **`1-advanced`** — FAPI 1.0 Advanced. `code id_token`, PKCE S256, a PS256
  request object by value on the browser URL (RFC 9101, the parameters stay
  on the query as Core 6.1 requires), and `private_key_jwt` — or
  `tls_client_auth` where `fedTokenAuth` says so. Configured endpoints are
  enough. **Its access tokens are bound to a TLS client certificate**
  (RFC 8705 section 3, the profile's normative sender constraint; rcbj's
  decision of 2026-11-13): see *1-ADVANCED OVER MUTUAL TLS* below. It sends
  no DPoP: a proof to an authorization server that does not advertise DPoP
  fails the plan.
* **`2-security`** — FAPI 2.0 Security Profile. `fedDiscovery` is required
  and is not turned on for it (`STS-FED-0243` when it is off, or when the
  document names no `pushed_authorization_request_endpoint`). The
  authorization request is pushed (RFC 9126) through `fetchPublished()` to
  the endpoint the document names — not a directory attribute, not in
  `DIALLABLE` — and the browser is sent only `client_id` and `request_uri`.
  `code`, PKCE S256, `private_key_jwt`, and a DPoP-bound access token
  (RFC 9449) on the push, the token request, the refresh and UserInfo.
* **`2-message-signing`** — the same, plus a PS256 request object inside
  the push (it does not ride on the browser URL) and `response_mode=jwt`.
  The JARM response is verified, and `state` / `code` / `error` taken out of
  it, before the code is redeemed (`STS-FED-0246`). `state` is read
  unverified only to relay the request to the cell that holds the flow; the
  signature is checked there, where the discovered keys are.

`private_key_jwt` is this realm's RSA key as PS256. `iss` and `sub` are
`fedClientId`. `aud` is `fedPeer`, the issuer, not the token endpoint, and
the assertion lives 60 seconds. The same bound is on the request object.
That is not `oidfed_rp.ts`'s `clientAssertion()`, whose audience is the OP's
Entity Identifier and whose lifetime is five minutes. A profile forces
`private_key_jwt` whatever `fedTokenAuth` says, except `tls_client_auth` on
`1-advanced` (below). Registration, where
`fedRegister` is on, sends that method, the PS256 key alone, and PAR, DPoP
or JARM where the profile uses them.

The DPoP key is made for the sign-in (ES256, the public JWK in the proof's
header) and kept on the flow context, as the PKCE verifier is. One retry
when the partner answers `use_dpop_nonce` with a different nonce — in the
JSON body from the authorization server (RFC 9449 section 8), in
`WWW-Authenticate` from UserInfo (section 9, scheme and parameter
case-insensitive) — and the same nonce is not sent again. **Each attempt is
signed afresh**: a new client assertion and, for message signing, a new
request object, never the first attempt's again (RFC 7523 section 3's
`jti`). **The authorization server's nonce and UserInfo's are kept apart**
(`fapiNonce` / `dpopNonce` for the push, token and refresh requests,
`fapiResourceNonce` / `dpopResourceNonce` for UserInfo): the first UserInfo
call of a sign-in sends none and answers the challenge. A success that
omits `DPoP-Nonce` keeps the nonce that was sent. UserInfo presents `Authorization: DPoP` and hashes the access
token as `ath`. A missing key is `STS-FED-0247`, not a bearer request. When
`fedRefreshTokens` is on, the key is sealed with the refresh token
(`sealPartnerToken`) and opened for the refresh; the same key is kept across
a rotation. A signing failure is `STS-FED-0245`. A push the partner refuses
is `STS-FED-0244`.

**WHAT A PROFILE HOLDS THE ANSWER TO, BESIDE A PLAIN RELATIONSHIP'S
CHECKS (#931's review, 2026-11-13).** An independent review found four
client-side checks the profiles owed and did not make. Each is a refusal of
its own, asked only when `FapiClient.profileOf()` names a profile, so a
relationship with no profile behaves exactly as before:

* **`s_hash`, for `1-advanced`** (FAPI 1.0 Advanced Part 2, 5.1.1 and
  5.2.2.1). The front-channel ID Token is a detached signature over the
  response, `state` included, so it must carry `s_hash`, the left half of
  the state's hash under the token's own algorithm — the `c_hash` rule
  (`STS-FED-0248`, before the code is redeemed). A plain hybrid
  relationship still ignores `s_hash`, as Core does not require it.
* **`iss`, for a 2.x profile** (FAPI 2.0 Security Profile 5.3.2.2, RFC
  9207). An authorization response with no `iss` is refused
  (`STS-FED-0249`) before anything is spent; a plain relationship still
  checks `iss` only when it is sent. Under JARM the `iss` is the response
  JWT's, verified against `fedPeer` by `openJarm()` before it is merged, so
  `2-message-signing` passes on that and a bare query `iss` is not needed.
  A partner's ERROR response is not asked: it is refused as the partner's
  error (`STS-FED-0025`) whatever it names, and nothing is redeemed.
* **JARM's `exp`** (JARM 4.4). `jwt.verify()` checks `exp` only when it is
  present, so a response JWT without one is refused (`STS-FED-0250`)
  rather than good for ever. `FapiClient.jarmExpiryProblem()`.
* **`token_type` DPoP, for a 2.x profile** (RFC 9449 section 5). A token
  response whose `token_type` is not `DPoP` (case-insensitive) is a token
  the partner did not bind: at the sign-in it is refused 502
  (`STS-FED-0251`) and UserInfo is never asked with it, and at a refresh
  the session is ended under the same code. Bluesky's path makes the same
  check for its own profile (`STS-FED-0231`).

**WHAT THE CONFORMANCE SUITE'S FIRST RUN FOUND (2026-11-13, develop
9300a96d1, memory mode).** Of ~156 modules, 3 passed:

* **Every 2.x module failed `CheckForClientAssertionJtiReuse`.** The
  `use_dpop_nonce` retry at the push and at the token endpoint resent the
  first attempt's client assertion. Each attempt now signs its own (above).
* **Every 2.x module that reaches UserInfo timed out.** The suite's UserInfo
  answers `401` with `WWW-Authenticate: DPoP error="use_dpop_nonce"` (and
  `dPoP` in one module) and a nonce of its own; `withNonce()` read only a
  JSON body, so UserInfo was never asked again and the sign-in stood on
  the ID Token alone. `FapiClient.asksForNonce()` reads both.
* **An ID Token issued before the sign-in began, or in the future, is
  refused** (`STS-FED-0253`, every relationship, not only a profile): the
  FAPI 1.0 Advanced plan's `iat-is-week-in-past` module, OpenID Connect
  Core 3.1.3.7 step 10. The range is the flow's own — from when its
  context was stored to now, each end widened by `oauth2.clockSkewS`.
* **THIS CLIENT CALLS NO RESOURCE SERVER, AND THE PLANS' POSITIVE MODULES
  WAIT FOR ONE.** Each finishes only when the client calls the suite's
  `accounts_endpoint`. A relationship is a relying party: the person is
  authenticated by the ID Token and UserInfo (Core 3.1.3, 5.3), and the
  partner's tokens are used to learn who the person is and are never
  handed on (*THIS SERVICE AS A FAPI CLIENT*, above), so there is no API
  call to make. The suite itself ends a module at UserInfo for the profiles
  whose resource UserInfo is (`userInfoIsResourceEndpoint()`). So
  `tests/protocol/sts_fapi_client_conformance.js` stops a positive module
  once the suite has answered its UserInfo `200` and judges it `REACHED
  RESOURCE` — passed only with no FAILURE logged, its warnings judged as
  any module's. Calling a partner's API on a person's behalf would be a
  feature of its own, with its own argument.

**WHAT THE SECOND RUN FOUND (2026-11-14, develop 48e343c65, memory mode).**
The 2.x plans passed. Every POSITIVE FAPI 1.0 Advanced module (the plain
one, both encrypted-ID-Token ones, `valid-aud-as-array`,
`no-scope-in-token-endpoint-response`, `missing-athash`, in all four
plans) TIMED OUT, the suite's log ending at
`SendAuthorizationResponseWithResponseModeFragment`: the client never
reached the token endpoint.

* **The fragment page was decided on the STORED response type.**
  `awaitsFragment()` read `responseTypeParts()` of the record as stored,
  and a `1-advanced` relationship stores `code` (the default) while
  `FapiClient.shapedRecord()` asks for `code id_token`. So the bare GET
  the fragment answer arrives as was not recognised: it was refused 401
  (`STS-FED-0021`, no state) and nothing was posted back. It now reads
  the shaped record, as `consumeOauthResponse()` and
  `authorizationParams()` already did (`tests/federation_oidc_rp.js`
  10ao).
* **The negative modules had passed for nothing.** A negative passes when
  the client dials nothing after the bad answer, and a client that never
  received the answer dials nothing too. Their passes in that run say
  nothing about the client; the next run is the first that does.
* **The suite's FAPI 1.0 Advanced discovery document names no
  `response_modes_supported`**, so form_post is not offered (the default is
  `query` and `fragment`, OpenID Connect Discovery 1.0 section 3). The job
  sets `fedResponseMode=fragment`; a `1-advanced` relationship left empty
  still asks for form_post, the operator's choice for a partner that
  supports it.

**WHAT THE THIRD RUN FOUND (run 27, 2026-11-14, develop 522bce127, memory
mode).** The 2.x plans passed. In all four FAPI 1.0 Advanced plans the five
positive modules got past the token endpoint and FAILED on `Got unexpected
HTTP (using mtls) call to userinfo`. Read from the suite's source
(release-v5.3.1, `AbstractFAPI1AdvancedFinalClientTest`):

* **Its discovery document names UserInfo twice and serves it once.**
  `GenerateServerConfigurationMTLS` (the `condition.as` one) publishes
  `userinfo_endpoint` on the plain host and the same in
  `mtls_endpoint_aliases`. `handleHttp()` answers the plain `userinfo`;
  `handleHttpMtls()` answers only `token`, the accounts endpoint and `par`,
  and throws for anything else. A positive module finishes only in
  `accountsEndpoint()` (`resourceEndpointCallComplete()`); UserInfo on
  either host leaves it waiting. This client is right to dial the alias:
  its access token is bound to its certificate, and RFC 8705 section 5 has
  such a client use the aliases.
* **So `fedUserinfo` exists, on by default.** `FALSE` asks no UserInfo at
  sign-in (`completeOidc()`) or at a refresh (`refreshOne()`), whatever
  `fedUserinfoUrl` or the discovery document names
  (`federation.asksUserinfo()`), and the person's claims are the ID
  Token's. OpenID Connect Core 1.0 section 5.3 makes UserInfo the relying
  party's to ask. The four FAPI 1.0 Advanced plans set it; the 2.x plans
  and the RP plans keep the default, and rcbj's decision that a 2.x
  positive module ends at UserInfo stands.
* **The FAPI 1.0 Advanced end condition is the token endpoint.** The job
  stops a positive module once the suite's log shows the token endpoint
  answered 200 AND the relationship shows the outcome: its sign-in count up
  (judged `REACHED TOKEN`), or a refusal on `fedLastError` (FAILED). A
  NEGATIVE module whose answer this client signed somebody in on is FAILED
  whatever the suite says, because without UserInfo a client that accepted
  a bad ID Token at the token endpoint calls nothing more, and that is
  exactly what the suite passes a negative module for.

#### 1-ADVANCED OVER MUTUAL TLS (#931, rcbj's decision of 2026-11-13)

**The root `CLAUDE.md`'s row "authenticate to a partner with a client
certificate" is REVERSED FOR THIS PROFILE ONLY.** A plain relationship, the
2.x profiles (DPoP) and every other protocol present nothing, as before.
`federation_client_certificate.ts` is the whole of it beside the dials:

* **ONE CERTIFICATE PER RELATIONSHIP**, a `clientAuth` leaf of the realm's
  TLS Client Issuing CA (`pki.issueFederationClientKeyPair()`, through
  `certify()`, so OCSP and the CRL know it), its only subjectAltName a
  `urn:sts:federation:<id>` — which `tls_client_certificates.js`'s gate
  reads as nobody, so it signs nobody in at this service — and its subject
  fixed per relationship (`CN=federation <id> client`, the realm's O and C),
  so a renewal keeps the DN a partner registered. It is one JSON row on
  `fedClientCertificate` (sensitive: withheld from LDAP in product and from
  every page and reply), the private key SEALED wherever keys persist
  (label `federation-client-certificate`, a class on `/admin/encryption`)
  and refused rather than written in clear there, as `fedEncryptionKey`'s.
* **WHEN IT IS MADE.** When `fedFapi` becomes `1-advanced` through the
  console or `/admin-api` (`federationAction()`'s `set`), so the
  administrator can register it before the first sign-in; at the first
  token request that finds none usable (`materialFor()`, one issue per
  relationship in flight per process, `issueOnce()`), which is what keeps a
  relationship that was `1-advanced` before this change signing in; and by
  the cluster job `federation.client-certificate-renew` (hourly, per realm),
  which also renews one `federation.clientCertificateRenewDays` (30) before
  its end. A renewal overwrites the row: a token bound to the old
  certificate stops working at the partner, which is why it is weeks early.
* **WHERE IT IS PRESENTED.** The token request, the refresh and UserInfo
  (`fapiTokenRequest()`, `userinfoFetch()`), as node's `cert`/`key` on the
  https request (`federation_http.ts`'s `clientCertificate`, never on plain
  http). Where the discovery document names `mtls_endpoint_aliases`
  (RFC 8705 section 5), those token, UserInfo and PAR addresses replace the
  plain ones (`discovered()`). A certificate that cannot be issued, written
  or opened is `STS-FED-0252` and nothing is dialled: 500 at a sign-in, the
  session ended at a refresh.
* **`tls_client_auth`** (`fedTokenAuth`, RFC 8705 section 2.1): the token
  request carries the `client_id` and nothing else to authenticate. Named
  on a relationship that is not `1-advanced` it is not ready (the
  certificate exists only for that profile). A registration (`fedRegister`)
  sends `tls_client_auth`, `tls_client_auth_subject_dn` (the certificate's
  RFC 4514 subject) and `tls_client_certificate_bound_access_tokens`;
  `private_key_jwt` registrations send the last as well.
* **WHAT THE ADMINISTRATOR READS** (rule 7, both doors): the relationship's
  console page draws a *TLS client certificate* section, and
  `GET /admin-api/federation?relationship=` answers `clientCertificate` —
  the certificate and chain as PEM, the subject DN, the `x5t#S256` a bound
  token carries, the validity and when it renews. Never the private key.
* **What this client does NOT check**: an access token is opaque to it, so
  the partner's `cnf.x5t#S256` is not read here; the binding is the
  partner's to enforce, and the client's part is presenting one
  certificate everywhere.

`tests/federation_oidc_rp.js` 10ad-10al holds it against an in-file partner
on a listener that asks for a certificate and binds the token to it.

There is no CIBA client. `POST /oauth2/bc-authorize` is this service as the
authorization server, which `sts_fapi_conformance.js` already certifies.
`fapi-ciba-id1-client-test-plan` is not a plan this service can run. The
three client plans run in `tests/protocol/sts_fapi_client_conformance.js`
(`tests/CLAUDE.md`, *THE FAPI CLIENT PLANS*), FAPI 1.0 Advanced twice —
`private_key_jwt` and `tls_client_auth`, both over the certificate.

`tests/federation_fapi_client.js` holds the profile, the proof and the
retry. `tests/federation_oidc_rp.js` case 10 holds the three sign-ins, the
two `STS-FED-0243` refusals, a refused push (`STS-FED-0244`), the JARM
refusals (`STS-FED-0246`, and a partner error as `STS-FED-0025` that does
not redeem the code), the DPoP nonce on the wire, the registration
metadata, `beginConnect`'s refusal of a profile (`STS-FED-0184`), the
refresh of a DPoP profile and of 1-advanced, the four refusals above
with the accepted path beside each (10v–10ab), and (10am, 10an) a partner
demanding nonces at the push, the token request, the refresh and UserInfo
with no assertion or request object jti sent twice and the two servers'
nonces kept apart. 1h and 1i hold `STS-FED-0253`.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`FederationProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## A sign-out asks after its signer too (2026-12-23)

`federation_slo.ts`'s `signerRefusal()` asks the revocation verdict of the key a
LogoutRequest, a LogoutResponse or a Logout Token verified against, as
`federation_sp.ts` asks it of a sign-in (`STS-PKI-0129`), and before the message
is spent, so a refusal does not use it up. An absent issuer and an unreadable
`NotOnOrAfter` are refused. `tests/federation_signout.js` 2i-ii, 5g-ii, 5g-iii
and 5h-ii.

## A sign-in is not decided while the routing index cannot be read (2026-12-29)

`homeOfSubject()` reads the index strictly. "Nobody has that name" is what an
account would be created on, so an index that cannot answer is a 503
(`STS-CELL-0056`) and the person starts again. A person resident here is found
without the index. `tests/cell_home_unanswered.js`.
