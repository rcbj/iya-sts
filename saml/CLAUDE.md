# saml/

The two assertion builders — and, since 2026-08-24, **a browser-facing identity
provider for each of them**.

| File | What it is |
|---|---|
| `saml2.ts` | A SAML 2.0 assertion: build, sign, encrypt, and the attribute statement. Registers nothing. |
| `saml11.ts` | The same for SAML 1.1, whose profile splits a claim URI into a namespace and a name. Registers nothing. |
| `saml2_sso.ts` | **The SAML 2.0 Web Browser SSO profile**: the Single Sign-On service over both request bindings, the Response over all three, the SOAP Artifact Resolution Service, Single Logout, identity-provider-initiated SSO and the SOAP attribute authority (#189), and the per-service-provider metadata. **This one registers routes.** |
| `saml11_sso.ts` | **The SAML 1.1 browser profiles**: the inter-site transfer service, Browser/POST and Browser/Artifact, the SOAP SAML responder behind the second (which is also an attribute authority), and the per-relying-party metadata. **This one registers routes.** |
| `sp_metadata.ts` | A service provider's metadata: parsing it (an EntitiesDescriptor aggregate included), fetching it — through `../federation/federation_http.ts`'s outbound policy, product-mode address check included — by an explicit refresh, the Metadata Query Protocol or the BACKGROUND REFRESHER, CONSUMING it (`consume()`, against the realm's trust anchors), and saying how current it is (`freshness()`: fresh, stale, expired). Registers nothing; the refresher is the scheduler job `saml2.sp-metadata-refresh` (#49), which `startRefresher()` registers. What a Metadata Query answer may REGISTER is decided by who started the lookup (#112). |
| `request_signature.ts` | **Whether a service provider's request is signed by that service provider** (2026-09-17, #37): the verification policy for an AuthnRequest, LogoutRequest or LogoutResponse on the Redirect, POST and POST-SimpleSign bindings, whether a signature may be absent, and who is calling a SOAP responder that hands out an artifact (`authenticateSoapCaller()`). Registers nothing. |
| `authn_context.ts` | **How a session authenticated, in both SAML vocabularies, once** (2026-09-12). Read by both SSO profiles, WS-Federation and WS-Trust. Registers nothing. |
| `document_settings.ts` | **The signature algorithm, the canonicalization and `<md:Organization>`** every signed document here asks the configuration for (2026-09-12). Registers nothing. |
| `return_address.ts` | **Where a response may be delivered**: anything in development, a registered address in product (2026-09-12). Shared with WS-Federation. Registers nothing. |
| `person_attributes.ts` | **The persona facts an assertion carries**, invented in development and read off the directory entry (or omitted) in product (2026-09-12). Registers nothing. |
| `saml_cells.ts` | **Where a SAML back-channel request is answered in a service deployed as cells** (#98 D10, 2026-09-28): the cell tag inside an artifact's handle, and the peer holding the session a query names (the `saml-session-holder` inter-cell operation). Registers no route. See *IN A SERVICE DEPLOYED AS CELLS*, at the end. |
| `saml_model.ts` | **The SAML model, as both identity providers read it (#1579).** Every vocabulary term, the AuthnRequest's and LogoutRequest's attributes as they are read, the order every builder writes its attributes and children in, SAML 1.1's browser parameters, and the holding of every built message to its model. One instance of `../common/xml_model.ts`, the reader WS-Trust and WS-Federation share (#1579). A leaf. See *THE MESSAGES ARE THE MODEL'S*, at the end. |
| `listener_keys.ts` | **The certificate the back channel presents, as a metadata key** (#248): every leaf the main port presents — every live cluster node's — as a `use="signing"` KeyDescriptor for both profiles' metadata. Registers nothing; reaches `tls/tls_server.js` lazily. See *THE BACK CHANNEL'S TLS CERTIFICATE IS IN THE METADATA*, at the end. |

## THE TWO PROFILES ARE SEPARATE IMPLEMENTATIONS, NOT ONE WITH A VERSION FLAG — rule 4b

This is the first thing to know before reading either file, because everything
else follows from it and because "surely most of that is shared" is the change
somebody will propose. It was considered and it is wrong: **SAML 1.1 has no
request message at all.** There is no `<AuthnRequest>` — the browser profiles are
identity-provider-initiated, and a flow begins when a browser arrives carrying a
`TARGET`.

Six things follow, and each is a branch that would have had to exist in every
function of a merged implementation:

| | SAML 2.0 (`saml2_sso.ts`) | SAML 1.1 (`saml11_sso.ts`) |
|---|---|---|
| the relying party names itself | `<saml:Issuer>` on the request | it cannot — `providerId`, the path segment, or GUESSED from the TARGET's origin |
| a failure goes | to the service provider, as a Response with a status | to a PAGE — there is nothing to answer |
| Single Logout | both directions | **does not exist in the protocol** |
| `ForceAuthn`, `IsPassive`, `RequestedAuthnContext` | all three implemented; the EAP class URIs are #736 | **no spelling in the protocol.** The non-spec `authnContextClassRef` parameter carries those URIs (#736) |
| the artifact | 44 bytes, type 0x0004, stands for a MESSAGE | 42 bytes, type 0x0001, stands for an ASSERTION |
| the SOAP endpoint answers | ArtifactResolve | four request types, including an attribute authority |

And the spellings differ almost everywhere the two overlap: `AssertionID` not
`ID`, an `Issuer` ATTRIBUTE not an element, a status code that is a **QName**
(`samlp:Success`) not a URI, `AudienceRestrictionCondition` not
`AudienceRestriction`, and a signature that goes LAST in an assertion and FIRST
in a response.

**BOTH PROFILES' ERROR PAGES ARE `common/error_page.ts`'s SINCE #1327**
(rcbj's design on #1326). Each `samlError()` keeps its signature, its status
and its callers' codes, and draws the shared page: the sentence in the yellow
box in the page's language, chosen by the code the caller marked
(`samlErrors.refusal.<code>`, a caller's `pageKey`, then
`samlErrors.refusal.general`), why it is a page and not a Response collapsed
(`samlErrors.background.saml2` / `saml11`, plus a case's own key — `paos`,
`authnFailed`, `noAuthnContext`, `policy`), the start-over note and the
portal, and the Diagnostics: the service provider or `providerId`, the ACS URL
or `shire`, the binding or profile, `RelayState` or `TARGET`, who is signed
in, and the caller's English title and detail AS DATA. No error value sits in
the box: these pages send no protocol error, and the STS code is never shown.
**A new refusal code here owes a `samlErrors.refusal.<code>` sentence in every
base catalog**; without one the general sentence is drawn, which says
less. The text/plain 404 of `refusedUnregistered()` (a scoped path for an
unregistered service provider, shared with metadata) is not a page and is
unchanged. `tests/saml_initiation.js` A2b and C1b hold the shape.

What IS shared is shared deliberately and is exactly three things: the
application registry, the session, and `slugOf()` — which `saml11_sso.ts`
requires FROM `saml2_sso.ts` rather than reimplementing, because the slug is a
handle for an application and two spellings of it would make
`/saml2/metadata/app-1a2b3c` and `/saml11/metadata/app-9f8e7d` name one entry in
one directory.

## THE SENTENCE THIS FILE USED TO OPEN WITH IS GONE, AND THAT IS THE HEADLINE

It said **THERE IS NO SAML 2.0 WEB SSO PROFILE** — no SingleSignOnService, no
AuthnRequest, no Response — and that it was deliberate rather than an omission.
That was true for years and it is not true now. The same claim was asserted in
seven other places and every one of them was **qualified rather than deleted**,
because the reason each existed is still worth a reader's attention:

| Where | What it says now |
|---|---|
| `README.md` | the profile, its three bindings, and what is still absent |
| the root `CLAUDE.md` | the non-goals table row is gone; the require-order table has 10a |
| `../ws-federation/wsfed.ts` | its federation metadata still publishes no `IDPSSODescriptor`, which is now a fact about THAT document — the IDPSSODescriptor is at `/saml2/metadata` |
| `../sts_metadata.ts` | the `saml2` coverage note, and the protocol card that said NO ROUTE OF ITS OWN |
| `docs/` | the user-facing half |

If any of them still reads as though this service has no browser SAML profile,
that one is the bug. See `reversing-a-documented-non-goal` — the shape of this
change was mostly a prose sweep.

---

## What is still absent, and each is stated rather than left to be discovered

* ~~**No assertion is encrypted.**~~ **REVERSED 2026-08-27** — see *SAML 2.0
  encryption* below. The reason this said no was that there was no recipient
  certificate to encrypt to unless SP metadata was consumed; the answer was to
  consume it, in one direction and for one value, and to fall back to the
  signing certificate off a signed AuthnRequest when there is none.
* ~~**No AuthnRequest signature is verified.**~~ **REVERSED 2026-09-17 (#37)** —
  see *A SERVICE PROVIDER'S SIGNATURE, AND ITS METADATA* below. A present
  signature is verified against the service provider's REGISTERED certificate in
  every mode; the certificate off `ds:KeyInfo` is OBSERVED, never trusted.
* ~~**No SP metadata is consumed** beyond the encryption certificate an explicit
  refresh writes.~~ **REVERSED 2026-09-17 (#37)** — the same section. The
  SPSSODescriptor's endpoints, keys, NameIDFormats and the two flags are
  consumed by the refresh and by an upload, and used.
* ~~**No ECDSA request signature is verified**~~ **REVERSED 2026-09-17 (#37
  follow-up)** — every family `common/crypto.js` section 1a verifies, EC,
  EdDSA and the post-quantum ones included; see *THE #37 FOLLOW-UP* below.
* ~~**A consumed document's `validUntil` and `cacheDuration` are not
  ENFORCED**~~ **REVERSED 2026-09-17 (#37 follow-up)** — past the effective
  validUntil the service provider's requests are refused, and past the
  cacheDuration the background refresher fetches the document again.
* ~~**No POST-SimpleSign binding**~~ **REVERSED 2026-09-17 (#37 follow-up)** —
  accepted and sent, and published.
* **No service provider's metadata URL is dialled WHILE ISSUING** — a fetch is
  an operator's action, the background refresher's, or an MDQ lookup a request
  STARTS and never waits on, so no sign-in waits on somebody else's web
  server.
* ~~**No identity-provider-initiated SSO**~~ **REVERSED 2026-09-24 (#189)**:
  `/saml2/unsolicited[/{sp}]` sends an unsolicited Response — see *What four
  independent service providers found*, below — **to a service provider that
  opted in** since #711 (*WHO MAY START A SIGN-IN*, below). ~~**No Assertion Query and
  Request profile**~~ **its attribute query is answered since #189**, at
  `/saml2/aa`, under a release policy (same section).
* **No ECP profile and its PAOS binding, no Name Identifier Management, and no
  AuthnQuery or AuthzDecisionQuery.** PAOS is refused BY NAME rather than
  quietly answered over HTTP POST — a service provider that asked for PAOS and
  got a form post would conclude that PAOS worked.

**And what `saml11_sso.ts` does not do**, which is a shorter list because most
of what is missing there is missing from the PROTOCOL rather than from this
implementation:

* **No AuthorizationDecisionQuery**, the fifth SAML 1.1 request type. Refused by
  name at the responder: this service makes no authorization decisions, and
  answering one would be inventing a policy nothing here has.
* **No assertion is encrypted**, the same as 2.0 and for a stronger reason:
  there is no request to carry a recipient certificate in even in principle.
* **Nothing authenticates a caller at the responder**, which matters more than
  the equivalent sentence about `/saml2/ars`. An artifact is protected by its
  twenty random bytes and the one-shot rule, but **an AttributeQuery is protected
  by nothing at all** — in development mode anybody who can reach the port can ask
  for an assertion about anybody, by name. A real attribute authority uses mutual
  TLS and an attribute release policy. Every query is logged saying so, **and
  the answer carries `sts_unverified_subject`** (`assertion_subject.ts`), both
  queries' and again by its id: another realm that trusts this one's
  certificate signs nobody in on it. A party that authenticated gets none, its
  answer resting on a session. **Product
  mode refused both query types outright** from 2026-09-12 — not gated on a
  client certificate, because with no release policy a certificate gate answers
  any holder of any trusted certificate about anybody — **and since #189 it
  answers under the release policy that was missing**: a registered relying
  party, authenticated (a signed Request or its registered certificate at the
  TLS handshake), asking about a subject it holds a live session for from this
  service, by the NameIdentifier it was given (`STS-SAML-0039`, `0096`).
* **No Single Logout, and it is not a gap.** SAML 1.1 has none.
  `session.saml11RelyingParties` is still recorded, and nothing reads it — it is
  there so `/admin/saml11` can show which relying parties hold an assertion
  nothing here can recall.

---

## Six decisions in `saml2_sso.ts`, and the two most likely to be undone — rule 4a

The file's own header argues all six at length. Two of them are the ones somebody
will try to "fix":

**1. THERE IS NO SIGN-IN SCREEN IN THIS DIRECTORY, and that was once the
deliberate difference from `../ws-federation/wsfed.ts`.** That module had a
screen of its own because section 13.2.1 lets a WS-Federation sign-in request
arrive as a cross-site form POST, which `SameSite=Lax` keeps the session cookie
off — so it could not read the session it would need in order to skip the
screen. The HTTP POST binding has exactly the same problem and this profile
answers it differently: **hold the request and 303 to a GET on the same
endpoint**, which is a top-level GET navigation and therefore DOES carry a Lax
cookie. What follows is single sign-on with OAuth in one session, a WebAuthn
ceremony available at the screen, and one fewer place asking for a username.
**WS-Federation gave up its own screen for the same funnel on 2026-08-26**
(`wsfed.ts` says why), so the asymmetry is gone the right way round. Do not give
this profile a screen of its own.

**2. THE METADATA IS PER SERVICE PROVIDER AND, IN DEVELOPMENT, IS MINTED FOR
ANYTHING ASKED FOR.** `/saml2/metadata/{sp}` publishes this identity provider
with endpoints under that same segment. Its entityID is the realm's ONE name,
its OAuth issuer, for every service provider (*ONE ENTITY, ONE NAME, ONE
DOCUMENT*, below); it was `urn:sts:idp:{slug}` per service provider until #523.
In development it **404s for nothing**: an entityID
nobody registered is registered by the ask. **In product (#112) every `{sp}`
path of both profiles is a 404 for a name that is not a registered provider of
that profile** — see *AN UNREGISTERED SERVICE PROVIDER IN PRODUCT* at the end
of this file. The ENDPOINTS are per application, which is what makes the
documents worth having separately.

The slug is the entityID where it is safe in a URL path segment and
`app-<12 hex of its sha256>` where it is not — the same device
`../common/applications.js`'s `shortName()` uses on an RDN, with the same
consequence: **a slug is not reversible**, so resolving one means asking the
registry which application has it. That is a scan of a mock's in-memory
directory, and it is why `/admin/saml2` exists — nobody derives that digest by
hand.

**THE PARENT PROJECT'S LAUNCHERS COMPUTE THAT SEGMENT THEMSELVES, WITH
`sha256sum`**, because the metadata URL carries the digest and the document is
published per service provider. Until #1280 this file made a change to
`slugOf()` an obligation to move those three scripts in the same change; rcbj
ended that with the rest of what this repository owed the parent, so keeping
them in step is the parent's business. Nothing is provisioned for
the `sts` side of those jobs — any entityID is accepted, the metadata is minted
on the ask, and the application entry is created by the first valid AuthnRequest
— which is why there is no `configureX` step for it anywhere in those launchers,
and why the digest is the only thing they have to know.

The other four: any entityID is accepted — and, since 2026-09-17, a service
provider's signature IS verified (decision 3 was "nothing is verified" until
#37); the assertion is built by `saml2.ts` and not by that file; the Response is
signed as well as the assertion and both are settings; and an artifact is
one-shot.

### An artifact is one-shot ACROSS THE CLUSTER (2026-09-14, #46) — capability `saml.artifacts-once`

The one-shot rule was a `get` and a `delete` on `artifacts`, a
`realms.map({ persist })`: once in one process, and once PER NODE against one
store, because the delete reaches another node through the change log a moment
later. A service provider retrying its ArtifactResolve through a load balancer,
or anybody racing it with an artifact read out of a browser history, landed both
requests inside that moment on two nodes and got the assertion twice.

Both profiles now keep the map check first and unchanged, delete, and then SPEND
the artifact through `cluster/cluster_claims.js` (scopes `saml2.artifact` and
`saml11.artifact`) before answering. `resolveArtifact()` → `spendArtifact()` in
`saml2_sso.ts` and the artifact branch of `respond()` in `saml11_sso.ts`, both
now asynchronous at that point. What is decided, and why:

* **The claim lives for the artifact's remaining lifetime plus 60 s** of clock
  disagreement between nodes — as long as a node that has not caught up could
  still find it.
* **Nothing releases it.** The delete has already spent the artifact in this
  process whatever the answer, and a claim given back without the map restored
  would only license another node to resolve it.
* **A store that cannot be asked refuses** (fail closed). Since #160 that
  refusal, like a used artifact, is the EMPTY response — see *AN ARTIFACT
  THAT DOES NOT RESOLVE IS ONE ANSWER* below; it was `Responder` and
  `Requester` until then.
* Codes: `STS-SAML-0057` (2.0, resolved elsewhere), `0058` (1.1), `0059` (the
  store), `0060` (the answer failed after the spend) — renumbered from
  0055–0058 when feature/46 was rebased onto develop, which had taken 0055 and
  0056 for the ForceAuthn and RequestedAuthnContext refusals. The capability is provided
  from `saml2_sso.ts` for both profiles, because the row names it and
  `saml11_sso.ts` requires that module.

`tests/cluster_single_use_protocols.js` section 1 holds both profiles: a node
still holding a resolved artifact is refused, the same restore against an empty
claim store resolves (the control), a store that throws refuses, and two
concurrent resolutions answer once.

### The artifact stores keep digests, are bounded, and refuse when full (2026-10-13, #614)

* **The key is `credentialDigest(artifact)`** (`common/crypto.js`), in both
  `saml2_sso.artifacts` and `saml11_sso.artifacts`, computed in
  `stashArtifact()` and again where the artifact is presented. The
  MessageHandle / AssertionHandle is the bearer secret and the store only
  looks it up and spends it, so no copy of it is in the map, a heap
  snapshot, an `sts_minted` row or an `sts_changes` name. **The VALUE stays
  whole** — resolution hands the message (2.0) or the assertion (1.1) back.
  No migration: a row under the old key is not found and expires.
* **What still sees the artifact**: the 303 to the service provider (that is
  the binding), the cluster claim (`cluster_claims.digestOf()` digests it), the
  first twelve base64 characters on the info/warn lines (TypeCode,
  EndpointIndex and the start of the SourceID — public, no handle byte), and
  the debug-level whole-message log of the ArtifactResolve, which logs the
  ASSERTIONS themselves at the same level by design.
* **`saml2.maxArtifacts` / `saml11.maxArtifacts` (10000 per realm)**: the
  expired go first, then `cacheRegistry.makeRoom(..., { policy: 'refuse' })`.
  A store full of live artifacts REFUSES the next one rather than evict an
  unresolved one — `used_assertions`' stance: an artifact dropped before its
  party resolved it is a sign-in lost after it succeeded. **The refusal is a
  503 page (`samlError()`), `STS-SAML-0110`, and nothing goes to the service
  provider**: a Responder `<samlp:Response>` (section 3.2.2) would itself have
  to travel as an artifact on that binding, and switching to another binding
  at an endpoint declared for HTTP-Artifact is not the identity provider's
  choice. SAML 1.1's browser profiles have no failure message at all.
* **Expired is refused AT THE READ** in both resolvers (`STS-SAML-0018`,
  `0037`) and deleted. Until #614 only the sweep in `stashArtifact()` removed
  one, so an artifact past its lifetime resolved until the next stash.
* **Both are on `/admin/caches`** (`saml2.artifacts`, `saml11.artifacts`,
  kind `replay`, keys drawn by `digestKey()`), with an `eject` on the
  `caches.eject-expired` scheduler job.
* **A resolved artifact is deleted on every node already**: the delete
  journals the digest key, the minted flush DELETEs the `sts_minted` row and
  logs a change, and every other process's `persistence_minted.applyChange()`
  finds the row gone and calls the store's `remove()` (`persistence/CLAUDE.md`,
  *A MINTED WRITE ASKS FOR A FLUSH*). Nothing needed changing; `tombstone`
  was not added, because nothing writes an artifact's key a second time.
* **`saml11_sso.assertionsById` holds `{ xml, expires }`** and expires at the
  assertion's `<saml:Conditions NotOnOrAfter>` — or `saml11.assertionCacheTtlS`
  (3600) after it was kept when it carries none, which no assertion this
  service builds does. Checked at the read (`STS-SAML-0038`, and the entry is
  deleted), ejected by the scheduler job, still capped by
  `saml11.assertionCacheMax`. A row of the old shape (a bare string) is not
  found.

`tests/saml_artifact_digests.js` holds all of it.

---

## `buildSamlAssertion()` GREW SEVEN OPTIONS AND IS STILL ONE BUILDER

The Web Browser SSO profile needs things WS-Trust and WS-Federation genuinely do
not: a NameID format and value, a bearer `SubjectConfirmationData` (section
4.1.4.2 makes it a MUST — a service provider that checks it, and most do, refuses
an assertion without one, and the refusal reads as a signature problem), a
session index, an authentication instant, an issuer, and the ability to return
unsigned.

They are **options rather than a second builder**, and the reason is the one this
directory always gave: one assertion writer means one place where the element
order, the namespace and the signature location are decided, and those are
exactly what a service provider's parser is strict about. It also means **the
custom SAML 2.0 attributes configured on `/admin/saml-attributes` reach an
assertion issued by this profile with no wiring at all** — the same
`stats.samlAttributes('saml2', …)` line that puts them in a WS-Trust or
WS-Federation assertion puts them in this one. A second builder would have
silently lost that, and nothing would have said so.

**`issuer` is the option most easily thought unnecessary.** It defaults to the
realm's one issuer at the ambient request's base (#523). A caller that read the
name for its request passes it, so the Response around the assertion, the
metadata and the assertion cannot be read at different bases: a service
provider checks the assertion's `Issuer` against the entityID in the metadata
it was configured from, and the refusal reads as a trust-store problem.

---

## `buildSaml11Assertion()` GREW OPTIONS TOO, AND ONE OF THEM IS THE PROFILE

The same growth `buildSamlAssertion()` took, for the same stated reason — one
assertion writer means one place where the element order, the attribute spelling
and the signature location are decided — and with the same payoff: **the custom
SAML 1.1 attributes configured on `/admin/saml-attributes` reach a browser-profile
assertion with no wiring at all.**

They are `issuer`, `nameIdFormat`, `nameIdValue`, `nameQualifier`,
`confirmationMethod`, `subjectLocality`, `doNotCache` and `sign`, and — since
2026-09-12, for the attribute authority — `authenticationStatement`. Every
default reproduces what WS-Trust and WS-Federation were already getting.

**`confirmationMethod` is the one that is not a preference.**
saml-profile-1.1 section 4.1.1.4 requires `urn:oasis:names:tc:SAML:1.0:cm:artifact`
for Browser/Artifact and 4.2.1.4 requires `...:cm:bearer` for Browser/POST. The
confirmation method is the assertion's own statement of HOW it reached the
relying party, so an artifact-profile assertion confirmed as `bearer` claims to
have travelled through the browser when it did not. A relying party that checks
refuses it; one that does not check works perfectly with either — which is why
this needed a decision rather than a line of code, and why the test peer's
relying party checks it (the mock relying party did until #592 deleted it).

---

## THE `Id="_0"` BUG THAT WAS THERE ALL ALONG, AND WHAT SURFACED IT

Worth reading before touching either signer, because the file said the opposite
in a comment for a long time and the comment was persuasive.

`signSaml11Assertion()` used to say that SIGNING does not care that SAML 1.1's id
attribute has an unusual name and that only verification does. That is true of
the DIGEST and false of the DOCUMENT. xml-crypto's `ensureHasId()` looks for the
first of `Id`, `ID`, `id` on the node being signed; finding none — and
`AssertionID` is none of them — it **invents `Id="_0"` and rewrites the reference
URI to match**. So every SAML 1.1 assertion this service ever issued carried an
attribute the schema does not have, and a signature reference naming it instead
of the AssertionID.

It verified anyway, which is why it survived: a verifier resolving `#_0` finds
the injected attribute. **The browser profiles broke it**, because a
Browser/POST response is TWO signed documents in one — the Response and the
assertion inside it — and both got `Id="_0"`. xml-crypto then refuses to verify
either, reporting *"multiple elements with the same value for the ID / Id / Id
attributes"*: its signature-wrapping guard, firing on a document this service
built itself.

The fix WAS one option in each signer — `idAttribute: 'AssertionID'` in
`saml11.ts`, `'ResponseID'` in `saml11_sso.ts`'s `signDocument()`. Then the real
attribute is found, nothing is injected, and the reference names the id a SAML
1.1 relying party expects. **WS-Federation's assertions changed as a result and
are more correct for it**; `/wsfed/rp`, the mock relying party #592 deleted,
verified them check by check and was used to prove it.

**It was only safe because neither name was already on that default list.** The
opposite case was recorded in `saml2_sso.ts`: naming `ID` for SAML 2.0 unshifts a
DUPLICATE onto the list and trips the very same guard on a document that has
nothing wrong with it. Two spellings of one argument, each of which had to be
got exactly right in opposite directions at six call sites.

---

**ON 2026-08-27 THAT ARGUMENT STOPPED EXISTING, AND THAT — NOT THE LINE COUNT —
IS WHAT `common/crypto.js` BOUGHT.** Every signer and verifier here now goes
through one module over `common/crypto_impl/xmldsig.js`, which resolves `ID`,
`AssertionID`, `ResponseID` and `RequestID` from the document itself. There is
no list to be told about, nothing is ever invented, and **there is no longer a
parameter to get wrong** — `signDocument()` in `saml11_sso.ts` and
`verifyAssertionSignature()` in `wsfed.ts` both lost theirs.

The story is kept rather than deleted because it is the best argument this
repository has for a single signer: a defect that produced a schema-invalid
attribute in every SAML 1.1 assertion for months, verified anyway, and then had
to be fixed six times. **Do not read the paragraphs above as instructions** — the
option they describe is gone. `tests/crypto_module.js` asserts that no document
this service signs carries an invented `Id="_0"`, and that its reference names
the element's real id, for all seven document shapes.

---

## SAML 2.0 ENCRYPTION: WHAT IS ENCRYPTED, WHOSE KEY, AND WHAT HAPPENS WITHOUT ONE

Added 2026-08-27, and it reverses the first line of *What is still absent*.

**WHAT CAN BE ENCRYPTED IS TWO THINGS, AND THE SECOND IS THE WHOLE OF "REQUEST
ENCRYPTION" IN THIS PROTOCOL.** There is no `EncryptedAuthnRequest` in SAML 2.0
— a request is SIGNED, not sealed — so the only encryptable thing in a request
is `<saml:EncryptedID>` where a `<saml:NameID>` would go, which saml-core-2.0-os
section 3.7.1 allows in a LogoutRequest. Both directions:

| | Outbound | Inbound |
|---|---|---|
| Response | `<saml:EncryptedAssertion>`, per application | as a federation SERVICE PROVIDER only (#168): `federation/CLAUDE.md`, *A PARTNER'S ENCRYPTED ASSERTION* |
| LogoutRequest | `<saml:EncryptedID>`, per application | `<saml:EncryptedID>`, **always** decrypted |

**THE INBOUND HALF HAS NO SETTING AND THAT IS DELIBERATE.** Every switch here
governs what this service SENDS, because a service provider may be unable to
read what we send. Nothing equivalent applies in the other direction: this
service publishes an encryption key in its metadata, and refusing to understand
a message somebody encrypted to that key would make the key a lie.

**A PINNED XML KEY IS THE KEY PARTNERS ENCRYPT TO (2026-09-27, #263).** Where
a realm signs with pinned keys (`pki.pinnedSigners`), a key pair pinned into
the `xml` slot is ONE key for both uses — not a second decryption pin, because
a partner sees one certificate, and two lifecycles for it would be two leads,
two graces and two announcements to keep in step. The IdP metadata's
`use="encryption"` KeyDescriptor comes from
`helpers.ownXmlEncryptionCertificates()`: the generated XML key's certificate
as before, the pinned one BESIDE it while the pin is in its publication lead,
and the pinned one alone once it signs. `decryptOwnElement()` — which every
inbound `EncryptedID` goes through — tries the pinned key first, and goes on
opening what was encrypted to the generated key until the pin's
`supersedesUntil` (activation plus the unit's grace); unpinned, the pinned key
decrypts until its own grace ends. SAML 1.1 has no encryption construct and
publishes none. `common/CLAUDE.md` (*A PINNED KEY PAIR AS A REAL SIGNER*) has
the model; `tests/pinned_signers.js` X holds it.

**SIGNED FIRST, THEN ENCRYPTED.** The signature lives inside the ciphertext, so
what a service provider verifies is what it decrypted. The other order produces
a document that verifies without anybody being able to say what was signed.

**THE CERTIFICATE COMES FROM FOUR PLACES, MOST SPECIFIC FIRST**:
`samlEncryptionCertificate` (which consuming the metadata writes, or a person
types), then a REGISTERED `samlSigningCertificate`, then — **in development mode
only since 2026-09-17** (`mode.encryptsToObservedCertificates()`) — the OBSERVED
`samlObservedSigningCertificate` off a signed AuthnRequest, so a service provider
that signs its requests needs no configuration there, then nothing. Until #37 the
third was the second: the request's own certificate was written straight onto
`samlSigningCertificate`, and product encrypted to a key anybody could have put
in a request.

**AND "NOTHING" IS THE CASE THE DESIGN TURNS ON, AND IT IS A MODE.** In
DEVELOPMENT, with encryption turned on and no certificate, the document goes out
IN CLEAR and is logged at WARN, every time, naming the application and what to
do — a mock that stopped issuing when a key was missing is useless exactly when
somebody is setting this up, and silently sending plaintext would be worse. In
PRODUCT (since 2026-09-12) it is REFUSED: a Response carrying Responder and no
assertion (`STS-SAML-0011`). **WHEN ENCRYPTION IS WANTED is the setting OR the
service provider** (#37 follow-up): consumed metadata that publishes a
`use="encryption"` KeyDescriptor sets `samlSpWantAssertionsEncrypted`, and the
assertion is encrypted to that key in both modes whatever
`saml2.encryptAssertion` says — SAML 2.0 metadata has no attribute for the
request, and the key is how the interoperability profiles read it.

### The algorithms are a choice, and one of them is broken on purpose

Four block ciphers (`aes256-gcm`, `aes128-gcm`, `aes256-cbc`, `aes128-cbc`) and
three key transports (`rsa-oaep-mgf1p`, `rsa-oaep`, `rsa-1_5`), service-wide
with per-application overrides. `rsa-oaep` (#168) is XML Encryption 1.1's with
SHA-256 and MGF1-SHA-256 — what a federation relationship of this service
publishes and requires — performed by node rather than forge, which has no
named-digest OAEP. **A service provider whose encryption certificate is EC is
encrypted to by ECDH-ES key agreement** (ConcatKDF, `kw-aes256`; XML Encryption
1.1 section 5.6.4) whatever the key transport says; until #168 that certificate
made the encryption throw and the assertion went out in clear
(`STS-SAML-0012`). The default key transport is still `rsa-oaep-mgf1p`, which
is what most deployed service providers read. **One whose encryption
certificate is ML-KEM is encapsulated to** (#2601; `common/CLAUDE.md`, *XML
Encryption with ML-KEM*): `sp_metadata.ts`' `certificateProblem()` takes RSA
or ML-KEM and nothing else, so an ML-DSA or EC key in an unqualified
KeyDescriptor is still a signing key only.

**`rsa-1_5` IS BLEICHENBACHER-BROKEN AND IS OFFERED ANYWAY — IN DEVELOPMENT
MODE**, because a great many deployed service providers accept nothing else and
a client library is entitled to be tested against the world as it is.
**Since #181 (2026-09-23) product never uses it**: the row carries
`onlyWhile: 'usesBrokenAlgorithms'` with `onlyWhileValues: ['rsa-1_5']`, so a
product realm refuses the write (`STS-CORE-0103`, and `STS-REG-0193` on an
application's `saml2KeyTransportAlgorithm`) and reads a stored one as
`rsa-oaep-mgf1p` — `applications.settingFor()` is the one funnel, so the
setting and the override are guarded in one place. The INBOUND half is
`common/crypto.js`'s: an `EncryptedID` whose key is wrapped `rsa-1_5` is
refused before any RSA operation (`STS-KEYS-0070`, recorded on the logout in
place of `0020`), because the unwrap is the oracle, and XML Encryption 1.1
section 6.1.3 adds that decrypting PKCS#1 v1.5 under a key that also signs —
this realm's XML key does both — lets signatures be forged.
`saml.signatureAlgorithm`'s `rsa-sha1` is held the same way
(`saml/document_settings.ts` reads it as in force).

**CBC IS UNAUTHENTICATED AND THAT IS NOT A DEFECT HERE.** It was MEASURED, not
assumed: flipping one character of a CBC cipher value produces a plaintext that
`finish()` accepts and that comes back TRUNCATED mid-tag, with no error
anywhere. GCM's tag catches the same edit. `decryptElement()` therefore parses
its output and refuses anything that is not well-formed XML — which is not
integrity, cannot be, and turns the ordinary corruption into one refusal with a
sentence instead of a crash two frames later.

### Two bugs this feature found in itself, both by decrypting its own output

**A DECRYPTED FRAGMENT HAS NO PARENT.** The first `<saml:EncryptedID>` this
service emitted wrapped a `<saml:NameID>` that relied on the LogoutRequest three
levels up for its `saml:` prefix. Once encrypted there is no LogoutRequest — the
service provider decrypts a standalone fragment — so it parsed as a
NamespaceError on the other side. What this service emits now declares its own
namespace, and `parsesAsFragment()` tries a wrapped parse before calling
somebody else's fragment corrupt, because their document is not ours to dictate.

**A CATCH THAT NAMED THE WRONG CAUSE.** That NamespaceError was reported as "the
wrapped key could not be unwrapped… fetch the metadata again", because one
`catch` covered the decryption and the parse and assumed every failure was the
key. It sends somebody to re-fetch a certificate over a bug in a parser three
lines away. The message is now chosen from the error.

---

## FOUR SETTINGS GROUPS

The *SAML* group held TWO rows from 2026-08-27 — `saml.issuer` (retired by
#523) and `saml.clockSkewS` — and five more since 2026-09-12: `saml.signatureAlgorithm`,
`saml.canonicalizationAlgorithm` and the three `saml.organization*` rows
(`document_settings.ts`). What they have in common is the entry test for that
group: each is read by what BOTH profiles sign and therefore reaches WS-Trust
or WS-Federation as well. See *The validity window* below for
`saml.clockSkewS`.

The *SAML* group governs what every assertion shares with WS-Trust and
WS-Federation. The `saml2.*` rows (group *SAML 2.0*) and the
`saml11.*` rows (group *SAML 1.1*) govern how this service behaves as an
identity provider in each browser profile. Folding any of them together would
make a change to one look like a change to the assertions WS-Trust hands out,
which it is not.

**The two profile groups are separate from EACH OTHER for a reason of their
own**, and it is not symmetry: SAML 1.1 and SAML 2.0 are different
specifications, and a shared `signResponse` would mean two things. Their NAME
is not one of their settings any more: both are the realm's issuer (#523).

---

## ONE ENTITY, ONE NAME, ONE DOCUMENT (#523, 2026-10-08)

rcbj, on #523: one issuer per realm, the OAuth issuer URL, in every protocol
and with no override — so `saml2.entityId`, `saml2.perApplicationEntityId`,
`saml11.providerId`, `saml11.perApplicationProviderId` and `saml.issuer` are
retired, and `common/issuer_names.ts`'s `issuer()` is every name:
`saml2_sso.idpEntityId()` and `saml11_sso.providerId()` ask it, at the
ambient request's base. It is never empty, so `STS-SAML-0004` and
`STS-SAML-0027` (product with no name) are retired.

**The consequence rcbj chose ("merge the documents"):** SAML 2.0 and SAML 1.1
now name ONE entity, and saml-metadata-2.0-os gives one entity one
`<EntityDescriptor>`. Two documents under one entityID are a duplicate a
relying party reading both must resolve — the Shibboleth SP's chaining
provider keeps one and the other profile stops working. So
`saml2_sso.metadataFor()` builds the one document from both profiles —
`saml11_sso.metadataParts()` gives SAML 1.1's protocols, its
ArtifactResolutionService (index 1, the SAML 1.0 SOAP binding; SAML 2.0's is
index 0, the EndpointIndex every 2.0 artifact carries), its three
SingleSignOnService profile URIs, its AttributeService and NameID formats —
and `/saml11/metadata[/{rp}]` serves the same document (`STS-SAML-0034`,
the 1.1 document's signing failure, retired into `STS-SAML-0014`). The
Shibboleth peer is handed one file, `idp.xml`.

**The SourceID is the realm's issuer for both artifact types**, so every
resolver of a realm answers for every artifact of that realm; `STS-SAML-0098`
now refuses another ENTITY's artifact (another realm's, or one minted at
another base), still answered empty and left unspent.

**Pin `global.publicBaseUrl`.** The name is read at the request's base, as
the OAuth issuer is; unpinned, a back channel arriving under another host
name computes another name and another SourceID.

**AND WS-FEDERATION'S VIEW ADDS ITS ROLE (#524).** The same entity is
WS-Federation's security token service, so `metadataFor(base, sp, true)` also
asks `../ws-federation/wsfed.ts`'s `roleDescriptor(base)` (lazily) and puts
that `fed:SecurityTokenServiceType` RoleDescriptor first among the roles; the
WS-Federation paths serve that view. The SAML paths do NOT carry it: its
`xsi:type` resolves only with the WS-Federation schema, and SimpleSAMLphp's
metadata validator refused the whole document over it (the Shibboleth SP
accepted it). rcbj chose "two views, one entity" — one entityID, one signer,
the WS-Federation view a superset — over one document everywhere.

**Every view carries the Algorithm Support profile's `alg:SigningMethod` and
`alg:DigestMethod` (#1368).** They sit in the `md:Extensions` of the one
`md:EntityDescriptor` and describe the entity. `ws-federation/CLAUDE.md` records
rcbj's decision for the WS-Federation view.

---

## FOURTEEN OF THESE SETTINGS ARE PER APPLICATION, AND `settingFor()` IS THE ONLY PLACE THAT IS DECIDED

Since 2026-08-27 five settings in each profile, and the four SAML 2.0
encryption settings, are DEFAULTS rather than decisions. An application entry may carry its own answer, and where it does,
that answer wins for that application alone:

| Setting | Attribute on the application entry |
|---|---|
| `saml2.assertionLifetimeMin` | `saml2AssertionLifetimeMin` |
| `saml2.signAssertion` | `saml2SignAssertion` |
| `saml2.signResponse` | `saml2SignResponse` |
| `saml2.nameIdFormat` | `saml2NameIdFormat` |
| `saml2.artifactTtlS` | `saml2ArtifactTtlS` |
| `saml11.*` | `saml11*`, the same five |
| `saml2.encryptAssertion`, `saml2.encryptionAlgorithm`, `saml2.keyTransportAlgorithm`, `saml2.encryptLogoutNameId` | `saml2EncryptAssertion`, `saml2EncryptionAlgorithm`, `saml2KeyTransportAlgorithm`, `saml2EncryptLogoutNameId` |

`saml.clockSkewS` is NOT among them, and the section below says why.

**BOTH MODULES HAVE A LOCAL `settingFor()` AND NEITHER READS THESE SETTINGS ANY
OTHER WAY.** It delegates to `applications.settingFor(id, key, config)`, which
finds the attribute from the SCHEMA row's own `overrides` member, parses it with
`config.parseAs()` — the same type check the console form and the management API
run — and falls back to the setting when the entry says nothing. A
`config.value('saml2.signAssertion')` left anywhere in either file is a bug: it
is an application's setting read as though it were the service's.

**WHICH STRING IDENTIFIES THE APPLICATION IS THE THING TO GET RIGHT, AND IT IS
NOT THE OBVIOUS ONE.** It is the SERVICE PROVIDER's entityID (`spEntityId`, or
`rpId` in 1.1) and never `idpEntityId` / `providerId`. Those two are THIS
service's own name (the realm's issuer, #523), no application's — so passing
one would compile, find no entry, and silently use the service-wide default
every time. Both
`buildResponse()` implementations take the service provider as its own member
(`opts.sp` / `opts.rp`) for exactly this reason, rather than reusing the issuer
that was already there.

**THREE FUNCTIONS HAD TO BE HANDED THE APPLICATION**, and that is the whole cost
of this feature in these two files: `buildResponse()`, `redirectUrlFor()` and
`stashArtifact()` were reached from paths that knew the service provider and
were not carrying it. `deliver()` already had `opts.spEntityId`, which is what
made the artifact and redirect cases cheap. A caller with nothing to pass passes
`''` and gets the service-wide value — which is what this service did everywhere
before this existed, and is what keeps an autocreated service provider working.

**AN UNPARSEABLE VALUE IS IGNORED AND LOGGED, NEVER REFUSED.** An `ldapmodify`
can put `"yes"` on `saml2SignAssertion`. The resolver warns — naming the entry,
the attribute and the reason — and uses the setting. This follows
`applications.js`'s own rule that the directory here is a VOCABULARY rather than
a constraint; an identity provider that stopped issuing because somebody typed
the wrong word would be a mock that stopped answering. It also means the write
is accepted at `POST /admin-api/applications/set` and only complained about when
it is read, which is deliberate and is the same bargain every other attribute in
that directory makes.

**SINGLE LOGOUT FOLLOWS THE ASSERTION.** `buildLogoutRequest()` and
`buildLogoutResponse()` take the service provider too, so a LogoutRequest for an
application whose assertions are unsigned is unsigned as well. One application,
one answer.

---

## THE VALIDITY WINDOW: TWO LIFETIMES, ONE SKEW, AND WHY THAT IS NOT AN INCONSISTENCY

`buildSamlAssertion()` and `buildSaml11Assertion()` each compute three instants,
and only one of them moved when `saml.clockSkewS` arrived on 2026-08-27:

```
IssueInstant  = now                          <- NOT moved
AuthnInstant  = the session's authTime        <- NOT moved
NotBefore     = now - saml.clockSkewS
NotOnOrAfter  = now + lifetime + saml.clockSkewS
```

**THE TWO THAT DID NOT MOVE ARE THE POINT.** `IssueInstant` and the
authentication instant state WHEN SOMETHING HAPPENED. Backdating those would be
a lie about an event rather than an allowance about a clock, and a relying party
that reads `AuthnInstant` to enforce a re-authentication age — WS-Federation's
`wfresh` does exactly that — would be told the person authenticated earlier than
they did. Only the `Conditions` move.

**So the window an assertion states is the lifetime plus TWICE the skew**, which
is why `/admin/saml-assertions` and `GET /admin-api/saml-assertions` both report
`saml2WindowS` and `saml11WindowS`: no single setting states the figure a
relying party actually experiences, and somebody setting a one-minute lifetime
with a five-minute skew to watch an assertion go stale would otherwise wait
eleven minutes and conclude the lifetime does not work.

**AT THE DEFAULT 0 THE DOCUMENTS ARE BYTE-FOR-BYTE WHAT THIS SERVICE ALWAYS
ISSUED**, `NotBefore` equal to `IssueInstant`. That is the contract to preserve
if either builder is touched.

**WHY ONE SKEW AND TWO LIFETIMES.** The lifetimes are per profile because 2.0
and 1.1 are consumed differently — the section above argues why the two groups
are separate at all — and a browser-profile assertion consumed in seconds wants
a different number from one a WS-Federation session is read under. The skew is
not about a profile: it is how far out the clocks in the estate this service
issues into are allowed to be, which a deployment decides once. Putting it in
the *SAML* group rather than in either profile's is that fact expressed in the
table.

**IT IS APPLIED IN THE BUILDERS, NOT AT THEIR CALLERS**, which is the same
choke-point argument `recordAssertion()` makes: WS-Trust, WS-Federation and both
browser profiles come through these two functions, so the setting reaches all
four without any of those modules knowing it exists. What the two WS-* modules
wrap an assertion in — `wsu:Lifetime` — still states the lifetime WITHOUT the
skew. That is deliberate and conservative: the envelope describes what was asked
for, the assertion states what it is actually valid for, and a relying party
trusting the envelope discards early rather than late.

**THE CONFIRMATION'S EXPIRY IS THE BUILDER'S.** When `subjectConfirmation` is
present and `notOnOrAfter` is omitted, `SubjectConfirmationData/NotOnOrAfter`
is the Conditions instant (`exp`), the same string. Two `iso()` calls are two
`Date.now()` reads, and they disagreed by a millisecond
(`tests/wsfed_saml2_token.js`, 2026-11-01). The Web Browser SSO profile and
WS-Federation both omit it. A caller that passes its own expiry has to be
that same instant — that is the one thing about this feature that is not
automatic.

**AND IT IS NOT `oauth2.clockSkewS`.** That one is a TOLERANCE applied wherever
this service READS a document back, including an inbound partner assertion at
`/federation/acs/{id}` — where `federation/federation_sp.ts` argues that a
reading tolerance is decided once and reuses it on purpose. `saml.clockSkewS` is
what this service WRITES into a document it issues. Merging them would take away
a deployment's ability to read strictly and issue forgivingly, which are
independent choices.

---

## A SAML ATTRIBUTE IS MULTI-VALUED and both builders say so

`values` is an array of `<AttributeValue>` children under one `<Attribute>`;
`value` is untouched and is what every existing caller passes. One element per
value with the same name is not a multi-valued attribute — it is a relying party
reading the first and silently seeing one where there are four. That is also why
the precedence rules in `../common/claim_attributes.ts` and
`../common/group_claims.ts` are written as a FILTER in these two builders rather
than as an assignment order: an assertion is a list of elements, so a duplicate
name is not an overwrite.

**WHAT EACH BUILDER PUTS IN IS CONFIGURED ON `/admin/saml-attributes`** — *Custom
SAML attributes*, under the console's SAML group; it was four sections of
`/admin/claims` before 2026-08-24. Neither file changed when it moved. Two things
about the context are worth knowing before writing prose about it anywhere: **it
is `{ subject, audience }`**, so a value carrying `${username}` reaches the
assertion as the characters it was written as — `${subject}` and `${audience}`
are the two that expand, and an unknown placeholder names itself (see
`expandValue()`) — and the RESERVED CLAIM NAMES enforced for a JWT set are **not**
enforced for these two, because `exp` collides with nothing in an assertion.

---

## The require order

`saml2.ts` and `saml11.ts` require only libraries — `../common/helpers`,
`../common/config`, `../common/crypto`, `../common/error_codes`,
`../common/admin_stats`, and this directory's `document_settings.ts` and
`authn_context.ts` — none of which requires them back, so they cannot join a
cycle and their position is not a position at all.

### 4a. `saml2_sso.ts` comes after `authn/authn.ts`, and has no screen of its own

**`saml2_sso.ts` is position 10a in `common/protocol_stack.ts` (the require
order `server.js` loads) and has one real constraint**: it
must come after `../authn/authn.ts`, and it is a STRONGER dependency than
WS-Federation's rather than a weaker one — that module signs users into the
session `authn.js` owns, and this one has no sign-in screen at all and reaches
that service's through `beginAuthentication()`. It has no constraint against
`wsfed.ts` in either direction; the two share the session and know nothing about
each other. It sits between them and OID4VC so that the two browser SSO profiles
read together in the route order and on `/admin/sts-metadata`.

`../admin-ui/admin.ts` (and `../admin-core/`) require it in the ORDINARY
direction — a plain require, not another inverted slot — and rule 3e's test is
why: `common/protocol_stack.ts` requires this module at 10a and those at 18 or
later, so a require from there closes no cycle and moves no route.

### 4b. `saml11_sso.ts` comes after `authn/authn.ts` and after `saml2_sso.ts`

**`saml11_sso.ts` is position 10b and has TWO constraints**, the second of which
is the only require between the two profiles. It must come after
`../authn/authn.ts`, for exactly the reason 10a must — no sign-in screen of its
own, and `beginAuthentication()` is how it reaches one. And **it must come after
`saml2_sso.ts`**, because it takes `slugOf()` from it: one application must have
one handle across both profiles, or the console shows one directory entry as two.
That require is in the ordinary direction, so it closes no cycle and moves no
route. Nothing else passes between the two modules.

**It needs no POST-to-GET dance, and that is worth knowing before somebody adds
one for symmetry.** Decision 2 of the 2.0 module is one of the most load-bearing
paragraphs in this directory: the HTTP POST binding delivers an AuthnRequest as a
CROSS-SITE form POST, which `SameSite=Lax` keeps the session cookie off, so that
module holds the request and 303s to a GET. A SAML 1.1 flow arrives as a
top-level GET navigation, which Lax does carry — so the session is visible on the
first request and there is nothing to stash. The POST route exists only because
somebody's relying party will post a form at it anyway.

---

## `/saml2/autopost.js` IS THE FIFTH SCRIPTED PAGE

`../common/app.js` sets `script-src 'none'` as the service-wide default. The
HTTP POST binding (bindings section 3.5) **is** a self-submitting form — that is what keeps
a response of several kilobytes of signed XML out of a URL, a log and a Referer
header — so there is no version of this binding without a script. The exception
is the same shape as the other four and no wider: `script-src 'self'` naming ONE
resource, never `'unsafe-inline'`, and the page carries a **real submit button**
because with scripting off the button is the whole mechanism. `form-action` stays
out of the policy, here as everywhere: the form posts to the assertion consumer
service, which is by definition another origin.

The root `CLAUDE.md` asks for that argument to be made again rather than by
analogy for each new scripted page. It is made in `saml2_sso.ts`, above
`AUTOPOST_SCRIPT`.

## `/saml11/autopost.js` IS THE SIXTH, AND THE ARGUMENT IS MADE A SIXTH TIME

This is the case where the rule earns its keep, because the fifth scripted page
is the one next door and "the same as that" is the most tempting and least useful
thing that could be said. It is made again in `saml11_sso.ts` and it stands on
its own: the **Browser/POST profile IS a self-submitting form in its own older
specification** — saml-bindings-1.1 section 4.1.2 describes the identity provider
returning a document containing a form whose action is the assertion consumer and
which submits itself. That is a separate specification that arrived at the same
shape independently, and it would still be here if SAML 2.0 had never been
written. Same exception, same width, same real submit button.

---

## SAML 1.1 has a test of its own; SAML 2.0 has only the browser pair

Hand-verified end to end on 2026-08-24 against a throwaway instance: 90 checks
over all three bindings, the SOAP back channel, the one-shot artifact rule, the
per-application metadata, the registry entry, the custom-attribute path, the
NameID formats, `ForceAuthn`, `IsPassive`/`NoPassive`, the PAOS refusal, Single
Logout and the mock service provider's own verification (that mock was
deleted by #592). The parent project's
`tests/saml_sso.js` and `tests/saml_logout.js` now take `SAML_IDP=sts` and drive
this profile with the same assertions they drive Keycloak with, which is the
arrangement `tests/wsfed_sso.js` already had — and the one that catches a mock
being quietly more permissive than the real thing.

**The request-signature and metadata negatives are covered in process** since
2026-09-17: `tests/saml_request_signatures.js` (see the section at the end of
this file). What is still missing for **2.0** is the other negatives that are
awkward from a browser: an artifact resolved twice, an artifact minted for one service provider
and resolved by another, a RelayState past 80 bytes, a Response over the Redirect
binding long enough to be truncated, and the `saml2.*` settings turned off one at
a time — especially `signAssertion`, since an unsigned assertion being ACCEPTED
by a service provider is the finding that matters and no happy path shows it.

**The parent project's `../id-proto-debugger/local-run-tests.sh --saml-only=sts`
IS THE FAST LOOP** (that launcher, not this repository's of the same name,
which was removed on 2026-09-16) and needs no Keycloak at all — four SAML 2.0 jobs and the SAML 1.1 one, against this service
alone.

**`tests/saml_encrypted_sso.js` IS DELIBERATELY NOT PAIRED**, and that is a
decision rather than a gap: that job's profile encrypts no assertion, so an
`sts` half of it could only ever fail or skip. Pairing a job with
`SAML_IDP=keycloak|sts` is worth doing when both identity providers can be held
to the SAME assertions; where they cannot, a skipping half is a job that reports
green having checked nothing.

**AND THE PAIRING HAS NO SAML 1.1 EQUIVALENT, WHICH IS WHY THAT TEST WRITES ITS
OWN RELYING PARTY.** Keycloak has spoken no SAML 1.1 for years, and **the
debugger has no SAML 1.1 service provider either** — `saml_tools.html` composes
and signs a 1.1 assertion, and the WS-Trust and WS-Federation response pages
consume one, but that project's SAML workflow is SAML 2.0 SP-initiated and
returns an XML comment where a 1.x request would be. So the relying party in
`tests/saml11_sso.js` is the only one there is.

**SAML 1.1 already has exactly that test and it is the model for this one.**
`tests/saml11_sso.js` in the parent project drives `/saml11` over HTTP with a
relying party it writes itself and no browser at all — 131 checks, mostly
negatives, the settings one at a time, the one-shot artifact rule, and the
confirmation method neither profile's happy path can show. It goes THERE rather
than here for the reason the root `CLAUDE.md`'s *Tests* section gives: a second
suite in this repository is a second runner, a second report and a second place
to forget. The 2.0 equivalent should be written the same way and in the same
directory, and it can borrow that file's whole harness.

---

## THE 2026-09-12 SWEEP FOR HARD-CODED VALUES, AND WHAT IT CHANGED HERE

An audit found development-mode behaviour written as literals with no mode
check, so product mode shipped it. Four new libraries in this directory carry
what was fixed, each a leaf that registers no route; `tests/saml_family_hardcoded.js`
pins all of it (ten mutants, all caught) and the rest of this section is the
record of the decisions.

### Fixed in EVERY mode, because each was wrong in every mode

* **THE AUTHENTICATION CONTEXT LIED.** Three copies — `saml2_sso.ts`,
  `saml11_sso.ts`, `wsfed.ts` — plus both builders' defaults called every
  session that was not two factors or a key alone a PASSWORD: a TLS client
  certificate (amr `swk`), a Kerberos ticket over SPNEGO, a federated sign-in and
  the unauthenticated session. `authn_context.ts` is the one reading now, in this
  directory rather than `common/` because both vocabularies are SAML's, and in
  this direction because `wsfed.ts` already required `saml/`. **An ordinary
  password sign-in, a key alone and two factors produce byte-for-byte what they
  did** — the contract the parent's paired SAML jobs rest on. The builders'
  defaults are `unspecified` now; every caller passes a class.
* **THE SAML 1.1 RESPONDER SIGNED SIGN-INS THAT NEVER HAPPENED.** An
  AuthenticationQuery about anybody answered `am:password` at the instant of the
  query; an AttributeQuery's assertion carried the same invented
  AuthenticationStatement. Now an AuthenticationQuery is answered from a live,
  authenticated session (`authn.sessionsOf()`) or with Success and NO assertion,
  and an AttributeQuery omits the AuthenticationStatement
  (`buildSaml11Assertion`'s new `authenticationStatement: false`). The vendored
  `tests/protocol/sts_saml11.js` asserted the old AuthenticationQuery answer
  about a person who never signed in; the parent has since updated it to ask
  about a user who really signed in.
* **NO SIGNER PASSED AN ALGORITHM.** `saml.signatureAlgorithm` and
  `saml.canonicalizationAlgorithm` reach all ten signers across `saml/`,
  `ws-federation/` and `federation/` through `document_settings.ts`, and the
  Redirect binding's `SigAlg` is read ONCE per message for both the parameter
  and the signature. Exclusive c14n only — the verifier here refuses inclusive
  c14n on a nested element, and every assertion is nested.
* **`sp_metadata.ts` HAD ITS OWN COPY OF THE OUTBOUND POLICY AND IT WAS WRONG**
  four ways: `federation.outbound` ignored, `outboundAllowInsecure` applied to the
  scheme but not the certificate, no User-Agent, and a `|| 5000` timeout fallback
  that disagreed with the setting's 15000. It asks `federation_http.ts` now —
  since #171 its `tlsFor()`, so the certificate is verified in product whatever
  `federation.outboundSkipTlsVerification` says, and a private CA is reached
  through `federation.outboundCaFile`.

### Product mode only, each behind the predicate that names the question

| What | Predicate | Development |
|---|---|---|
| ACS URL / `shire` must be a registered `samlAssertionConsumerService`, exact match, no mock fallback — and an address a development sighting wrote is still marked OBSERVED and does not count until confirmed (`applications.returnAddressesOf()`, `STS-REG-0049`) | `acceptsUnregisteredAddresses()` | unchanged, and the sighting is marked |
| Given name, surname, mail, display name come off the directory entry or are omitted | `inventsClaimValues()` (via `userFor()` and `person_attributes.ts`) | unchanged |
| SAML 1.1 AttributeQuery / AuthenticationQuery refused | `opensTestControls()` | answered |
| SAML 2.0: an assertion configured to be encrypted that cannot be is a Responder status, not plaintext | `sendsWeakerThanAsked()` — it used `opensTestControls()` for an hour, for want of a predicate that named the question | plaintext + WARN |

**A refusal for an unregistered address is a PAGE and not a SAML Response**: the
address a Response would go to is the address in question.

**The console's SAML 1.1 registration takes the ACS at the same time as the
relying-party identifier** (`/admin/saml11`, #291): `shire` is required and is
stored as `samlAssertionConsumerService` on that entry. The application
registry validates it as an absolute HTTP(S) URL at every write door; an OAuth
native-app callback scheme is not a SAML endpoint. This makes a newly
registered relying party immediately usable in product mode, where an
unregistered `shire` has no mock fallback.

### The literals that became settings (default = the old literal)

`saml2.requestTtlMin` (10), `saml2.mockSpContextTtlMin` (30, deleted with the
mock service provider by #592),
`saml2.redirectWarnLength` (8000), `saml2.spMetadataMaxBytes` (524288),
`saml11.requestTtlMin` (10), `saml11.assertionCacheMax` (500) — and, new
rather than converted, `saml2.maxArtifacts` / `saml11.maxArtifacts` (10000) and
`saml11.assertionCacheTtlS` (3600) (#614, above),
`saml.organizationName` / `saml.organizationDisplayName` / `saml.organizationUrl`
— an emptied name OMITS `<md:Organization>` in either mode, because half an
Organization is schema-invalid and a setting silently ignored in one mode would
be a setting that lies on the console. The two "ten minutes" refusal pages are
built from the value.

## ONE TRIP TO THE SIGN-IN SCREEN PER REQUEST (2026-09-14)

**`ForceAuthn="true"` LOOPED FOR EVER, AND SO DID CANCEL.** `singleSignOn()` holds an
AuthnRequest while the person is at the sign-in screen, and the return address
(`?rid=`) reads the request again from its XML — so on the way back `ForceAuthn` was
exactly as true as on the way in, the session the person had just made changed nothing,
and they were sent to the screen again. A RequestedAuthnContext the sign-in could not
meet (a federated partner that authenticated with one factor) had the same shape. Cancel
looped for a different reason: `authn_error` was checked AFTER the session, and a person
who cancels has no session, so step 4 sent them back to the screen before the
cancellation was ever read. An in-process probe counted twelve redirects and still going
for both; the section above calling `ForceAuthn` hand-verified was true of the first leg
only.

**The fix is the RFC 9470 step-up shape** (`oauth-oidc/step_up.ts`'s `step_up_honoured`),
with the marker on the SERVER's copy of the request so a browser cannot claim the trip:

* the redirect to the screen stamps `forcedAt` on the held request;
* a request back from that trip is **never redirected again**. It is answered from a
  session authenticated at or after `forcedAt` (whole seconds, because `authTime` is one),
  and otherwise a Response goes to the service provider: **`NoAuthnContext`**
  (`STS-SAML-0056`) where the context is still unmet, **`AuthnFailed`**
  (`STS-SAML-0055`) where no fresh authentication happened or there is no session;
* **`authn_error` is read before step 4**, so a cancellation is reported as one
  (`STS-SAML-0009`, with the screen's own reason) — the rule above would also answer
  `AuthnFailed`, but as "came back with no session", which is a different fact.

`ForceAuthn` with an existing session still shows the screen, once; the re-authentication
keeps the session and moves `auth_time` (`authn/CLAUDE.md`), which is what the fresh
`AuthnInstant` in the Response comes from. `tests/saml2_force_authn.js` pins all of it
over HTTP; four mutants, all caught — the cancellation one only after the test asserted
HOW the cancellation was reported.

## THE EAP PHISHING-RESISTANT CLASSES (#736, 2026-10-25)

A `RequestedAuthnContext` that names the OpenID Connect EAP ACR Values 1.0
class URIs is the same demand `acr_values=phr` / `phrh` is. The URIs are
registered by that profile's section 5 (IANA Level of Assurance Profiles),
and they live on `common/phishing_resistance.ts` — `URI_PHR`, `URI_PHRH` —
rather than in a second table here:

* `http://schemas.openid.net/pape/policies/2007/06/phishing-resistant` (`phr`)
* `http://schemas.openid.net/acr/2016/07/phishing-resistant-hardware` (`phrh`)

**Comparison is read as exact, which is the specification's default:** any
named class can satisfy. `signInFor()` therefore forces a key only when every
`AuthnContextClassRef` is one of those two URIs, and sets `phishingClass`
`phrh` only when every one of them is the hardware URI. A list that also
names `PasswordProtectedTransport`, or any class in `AC_MFA_DEMANDS`, does
not force the key: that other class can answer the request, and the
multi-factor demand keeps the behaviour it already had. When the request
names neither URI, the assertion's `AuthnContextClassRef` is the value
`authn_context.ts` already produced. When it names one and the session
earned it, the assertion carries that URI — `phrh` when both were asked and
both were earned.

An unmet EAP-only list takes the one trip above and then `NoAuthnContext`
(`STS-SAML-0116`), the same shape as an unmet multi-factor class
(`STS-SAML-0056`). `IsPassive` still answers `NoPassive` (`STS-SAML-0008`).

**SAML 1.1 has no `RequestedAuthnContext`.** The non-spec
`authnContextClassRef` parameter is the same device as `format` and
`profile`: absent, `AuthenticationMethod` is unchanged; present and naming
only an EAP URI, one trip and then a page (`STS-SAML-0117`), because this
profile has nowhere to put a status. `tests/eap_acr_values.js` (F) holds the
leaf, and `tests/saml2_force_authn.js` (7–10) holds both profiles over HTTP.

---

## A SERVICE PROVIDER'S SIGNATURE, AND ITS METADATA (2026-09-17, #37)

**THIS REVERSED A DOCUMENTED NON-GOAL**, and the root `CLAUDE.md`'s row *Verify
a SAML AuthnRequest's signature, or consume SP metadata — both recorded, neither
checked* is struck for it. rcbj's direction was that the list of things this
project does not do is being eliminated. `request_signature.ts` is the policy
and its header argues it; `sp_metadata.ts`'s `consume()` is the metadata half.
What follows is what a reader needs before changing either.

### The signature: verify when a certificate is known, in every mode

| A request that is… | Development | Product |
|---|---|---|
| signed, and verifies against a REGISTERED certificate | accepted, `verified` | accepted, `verified` |
| signed, and verifies against none of them | **refused**, `STS-SAML-0061` | **refused**, `STS-SAML-0061` |
| signed, and not checkable (an algorithm nothing verifies, wrapping, no octets) | **refused**, `STS-SAML-0062` | **refused**, `STS-SAML-0062` |
| signed with SHA-1, `saml.allowSha1Signatures` off (the default) | **refused**, `STS-SAML-0073` | **refused**, `STS-SAML-0073` |
| from a service provider whose consumed metadata has EXPIRED | **refused**, `STS-SAML-0074` | **refused**, `STS-SAML-0074` |
| signed, and nothing registered | accepted, `no-certificate` | **refused**, `STS-SAML-0063` |
| unsigned | accepted, `unsigned` | **refused**, `STS-SAML-0063` |

The last two rows are `saml2.requireSignedAuthnRequests` — `auto` (the default,
`mode.acceptsUnsignedSamlRequests()`), `on`, `off` — and a service provider whose
consumed metadata says `AuthnRequestsSigned="true"` is in the product column
whatever the setting says. **The same table governs a LogoutRequest and a
LogoutResponse from a service provider** (saml-profiles-2.0-os section 4.4.3.1),
and a refused LogoutRequest ends no session. A refusal is a PAGE (403), not a
Response: the AssertionConsumerServiceURL a Response would go to is part of what
the signature protected. **This was judged in scope rather than deferred**,
because "the service provider's signatures are checked" is not true while a
forged LogoutRequest can end somebody's session.

**Four things to keep, and each is the thing somebody will propose changing:**

* **The anchor is `samlSigningCertificate` and never the request's `ds:KeyInfo`.**
  `common/crypto.js`'s verifier falls back to the document's own certificate when
  it is given none, so every call here passes `certPem`. There is NO implicit
  anchor (#592): the one there was, this service's own certificate for its own
  mock service provider (`<base>/saml2/sp`), went with that mock, and
  `request_signature.ts` no longer takes an `implicitCertificates` list.
* **The Redirect binding's octets are the RAW query string**, read off
  `req.originalUrl` — section 3.4.4.1 signs the parameters as they arrived,
  URL-encoded, and a service provider that percent-encodes in lower case would
  otherwise fail every time. RelayState is in the octets when the parameter is
  present. The check runs ONCE, on the first arrival — the only moment the raw
  query exists — and its outcome rides on the held request (`pendingRequests`),
  which is the server's copy.
* **SHA-1 is a setting, `saml.allowSha1Signatures`, off in both modes, and ON
  is development's (#181)** — a product realm refuses SHA-1 whatever is
  stored. It is enforced in `common/crypto.js` rather than here, so this family and every
  other XML signature path give one answer; with it on, SHA-1 verifies and is
  marked `weak`. Every family that file verifies is accepted, with either
  canonicalization (`STS-SAML-0064`, which refused inclusive c14n, is retired:
  the signed element is the message root).
* **The outcome is recorded three ways**: `samlAuthnRequestVerification` on the
  entry (`<outcome> <binding> <SigAlg> [weak]`, AuthnRequests only), an audit
  row `saml2.request.signature` for EVERY checked message (with the code on a
  refusal), and the detail on the sign-in screen and `/admin/saml2`.

### The observed certificate, and the storage shape

`samlSigningCertificate` was single-valued and written from every signed
request's `ds:KeyInfo`. **It is multi-valued now and nothing a request carries is
written to it.** The certificate a request brings goes on
`samlObservedSigningCertificate` — ONE value, the last, so a stream of requests
carrying invented keys cannot grow the entry — and verifies nothing in either
mode. An operator CONFIRMS it (it moves onto `samlSigningCertificate` in one
save; an explicit add of the same value does the same) or DISCARDS it, on
`/admin/saml2` or `/admin-api/saml2/confirm-signing-certificate` and
`/discard-signing-certificate`. **This mirrors the observed return address**
(`appReturnAddressObserved`) and differs from it in one deliberate way: the
return-address mark sits on a value in the trusted attribute and development
believes it anyway, while an observed certificate lives in an attribute of its
own and development does NOT verify against it — a return address a mock
believes is a test case, and a signing key a mock believes is a forgery nobody
can see.

**What changed for encryption**: the observed certificate is still the
zero-configuration encryption fallback in DEVELOPMENT; product encrypts to it
only once it is confirmed (`mode.encryptsToObservedCertificates()`).


### Consuming the metadata, and why an operator's refresh is the trust act

`consume()` writes, in ONE save through `applications.replaceSamlMetadataFields()`
(whose attribute list is closed, because it writes derived attributes no door may
edit): the document, every AssertionConsumerService (`samlAcsEndpoint`, and its
location on `samlAssertionConsumerService`), every SingleLogoutService
(`samlSloEndpoint`, and `samlSingleLogoutService`), every signing certificate
(`use="signing"` or no `use`) as the REPLACEMENT registered set, the encryption
certificate, `samlSpNameIdFormat`, `samlSpAuthnRequestsSigned`,
`samlSpWantAssertionsSigned`, `samlSpMetadataValidUntil`,
`samlSpMetadataCacheDuration`, `samlSpMetadataConsumedAt` and
`samlSpMetadataSignature`. A later consumption retires the endpoint locations
the previous one wrote and leaves the ones an operator added by hand. Without
an explicit family, it reads the SAML 1.1 SPSSODescriptor only for an
application declared for `saml11` and not `saml2`; all other entries keep the
SAML 2.0 selection. An administrator's upload from the application's SAML 1.1
or SAML 2.0 sub-sub-tab supplies that declared family explicitly, so a
dual-protocol application consumes the matching descriptor. The shared ACS
representation is what lets `saml11_sso.ts` infer Browser/POST versus
Browser/Artifact from the registered `shire`, without a `profile` parameter.
**Every door that writes a document onto an entry consumes it** — the
create, the upload, and since run 22 (2026-11-13) `set` / `add` of
`samlSpMetadata` and the field grid's save (`admin_actions.ts`'s
`consumeWrittenMetadata()`, `STS-ADMIN-0935` when refused). A document stored
without being consumed registers no endpoint, so a shire registered on
artifact-01 was answered on Browser/POST; `tests/saml11_metadata_written.js`
holds it.

**It is a trust act because only an operator can cause it**: a refresh dials the
URL an administrator put on the entry (never one from a request), when an
administrator presses the button, through the federation outbound policy; an
upload is a document an administrator chose. That is what pasting a certificate
into the entry is, and what every identity provider's "import metadata" is. No
request reaches `consume()`, and nothing issuing dials anything.

**A metadata signature is verified only against a TRUST ANCHOR** — the entry's
`samlSpMetadataSigningCertificate` or the realm's `saml2.metadataTrustAnchors`
(a federation operator's keys, since the #37 follow-up) — and with any anchor
set, an unsigned document is refused too. Without one a signed document is
recorded `signed-not-verified`: verifying it against a key inside the same
document would be the decoration the request check refuses.

**Refused, writing nothing**: not an EntityDescriptor (or an
EntitiesDescriptor holding exactly one for this entity) with the SPSSODescriptor
for the application's declared profile; an entityID that is not this
application's (`STS-SAML-0066`); a passed validUntil (`0068`); an unusable
encryption certificate (`0053`, as
before); a metadata signature that does not verify (`0065`); an upload over
`saml2.spMetadataMaxBytes` (`0067`). **A document with no encryption certificate
is no longer refused** — it was, while the encryption certificate was the only
thing a refresh wrote — and it leaves `samlEncryptionCertificate` as it was; an UNQUALIFIED key that
is not RSA is a signing key and is simply not used for encryption.

### What the SSO and SLO services do with it

* **The assertion consumer service** (`registeredAcsFor()`): once metadata is
  consumed, an `AssertionConsumerServiceIndex` selects an endpoint and its
  binding (`0069` for an unknown one); an `AssertionConsumerServiceURL` must be
  a registered location **in every mode** (`0070`) — the operator registered the
  endpoints, so development's "anything goes" no longer applies to this service
  provider; neither selects the default (isDefault, else the first not marked
  false, else the first; `0072` when none is deliverable). The chosen address
  then passes `return_address.ts` like any other.
* **NameIDPolicy**: a Format the consumed metadata does not declare is a Response
  with `InvalidNameIDPolicy` (`0071`); `unspecified` always passes. With no
  Format asked for, the default comes from the declared list when the setting's
  value is not in it.
* **WantAssertionsSigned** signs the assertion even with `saml2.signAssertion`
  off — in product (`mode.sendsWeakerThanAsked()`); development honours the
  setting, which is the test case, and logs that the service provider asked.
  **Since #181 product signs EVERY assertion**, asked or not:
  `saml2.signAssertion`, `saml11.signAssertion` and `saml11.signResponse` off
  are development's (`mode.issuesUnsignedAssertions()`), read as ON through
  `applications.settingFor()` and refused on write. The decision is the
  profiles' text: saml-profiles-2.0-os 4.1.3.5 and 4.1.4.5 require the
  assertions in a POST-delivered Response to be signed (the errata let a
  Response signature stand in, and over Artifact they MAY be), and
  oasis-sstc-saml-bindings-1.1 4.1.2.4 requires the SAML 1.1 Browser/POST
  RESPONSE to be signed (its assertions MAY be). Signing the assertion in every
  binding satisfies both texts and protects one that leaves its Response;
  `saml2.signResponse` off stays allowed in product because the profile asks
  no more once the assertion is signed. `mode.js`'s predicate argues it.
* **WantAuthnRequestsSigned** in `/saml2/metadata[/{sp}]` is the table above's
  product column: true when the setting (or, per service provider, its metadata)
  requires signed requests.
* **Single Logout** answers at the consumed SingleLogoutService — its
  ResponseLocation for a response, on the arrival binding where published —
  before the declared one, the setting and the guess.

### The tests

`tests/saml_request_signatures.js`, in process — a Redirect signature verified
and recorded, RelayState and SigAlg tampering refused, a POST enveloped
signature verified, an altered request and a wrapping attempt refused, a
KeyInfo-only certificate observed and not trusted (and confirmable), the setting
in both modes and its product default, `WantAuthnRequestsSigned` following it,
metadata consumed into the entry with index, URL and default selection, the
NameIDPolicy refusal, and a LogoutRequest's signature. No parent-owned vendored
job signs an AuthnRequest or relies on the KeyInfo certificate:
`sts_saml_encryption.js` sets `samlEncryptionCertificate` directly and sends
unsigned requests, which development still accepts.

---

## THE #37 FOLLOW-UP (2026-09-17): EVERY ALGORITHM, SHA-1, METADATA OVER TIME, THE ARTIFACT'S CALLER, SIMPLESIGN

rcbj's review of #37 found three gaps — RSA-only verification, SHA-1 accepted,
and metadata expiry unenforced after consumption — and widened the change to
five more. What each is, and what to keep:

### Every signature family, and SHA-1 as a setting

`common/crypto.js` section 1a (argued in `common/CLAUDE.md`, rule 3r) verifies
RSA PKCS#1 v1.5 and PSS, ECDSA, EdDSA Ed25519/Ed448, DSA, ML-DSA and SLH-DSA
with node's OpenSSL, behind the vendored canonicalizer; this directory only
reads its answer. So a registered or consumed signing certificate may carry any
of those keys (`applications.samlCertificateProblem()` asks that file), and the
Redirect, POST and SimpleSign signatures, the metadata signature and the
ArtifactResolve signature all verify in every family. **The post-quantum
identifiers are a DRAFT's** (draft-eastlake-rfc9231bis-xmlsec-uris, as the
vendored registry names them); no W3C or IETF standard has any. **HSS/LMS, XMSS,
the MACs, MD5, Whirlpool, ESIGN and pre-hashed EdDSA are not verified** and are
refused as not checkable (`STS-SAML-0062`), each with its reason.

`saml.allowSha1Signatures` (off, both modes; on only in development, #181)
refuses a SHA-1 SignatureMethod or
DigestMethod before any cryptography — `STS-SAML-0073` here, `STS-KEYS-0062`
underneath — on every XML signature path in the service, because the rule is in
the one verifier. The setting is in the `SAML` group, so it is drawn on both
this directory's console pages.

### Metadata over time

`sp_metadata.ts`'s `freshness()` is the one reading: **expired** (the effective
validUntil — the earliest on every enclosing EntitiesDescriptor, the
EntityDescriptor and the SPSSODescriptor — has passed), **stale** (the
effective cacheDuration, the shortest in the chain, has elapsed since
consumption; with none, halfway to validUntil), or **fresh**.

* **A `validUntil` that is not a date is refused at consumption**
  (2026-12-22, `STS-SAML-0068`), and counts as earlier than any other in the
  chain, so it hides no value that has passed.
* **Expired refuses, in every mode** (`STS-SAML-0074`): `saml2_sso.ts`'s
  `checkSignature()` asks first, so an AuthnRequest, a LogoutRequest, a
  LogoutResponse and an ArtifactResolve are all refused on a page (or a SOAP
  Requester status) that says the metadata expired. The console and
  `GET /admin-api/saml2?sp=` show `state`.
* **Stale is refreshed in the background** where it can be — a
  `samlSpMetadataUrl`, or an entry imported by MDQ — by the CLUSTER scheduler
  job `saml2.sp-metadata-refresh` (#49 P5; `cluster/CLAUDE.md`, *The
  scheduler*), every `saml2.spMetadataRefreshIntervalS` on the leader, switched
  by `saml2.spMetadataRefresh`. It was a timer `server.js`'s `announce()`
  started in every process until #49; `server.js` still calls
  `startRefresher()`, which now only registers the job — and since #704 the
  module's wire step registers it first, in every process, so the scheduler
  may run its body on a request worker. The refresh STATE
  `refreshStatus()` answers stays per process, as it always was for a
  worker answering the page. The `cluster_claims`
  claim keyed by realm, entity and the consumption it replaces stays, as the
  guard against a refresh asked for by hand at the same moment. **A failed refresh changes nothing**, so the old
  document works until it expires; the failure is a STATE
  (`refreshStatus()`, drawn on the page), logged on the change and summarised
  hourly (`STS-SAML-0076`) — never a line per attempt. An UPLOADED stale
  document is shown stale and keeps working.
* **Nothing is dialled while a request is answered.** A request from a
  service provider with no consumed metadata STARTS an MDQ lookup on the next
  turn of the event loop and is answered with what is known now; one lookup
  per entity at a time, and a failure is not retried inside the interval.

### Whose signature a metadata document may carry, and where it comes from

* **Realm trust anchors** (`saml2.metadataTrustAnchors`, per realm): with any
  set, every consumed document must verify against one of them or the entry's
  own `samlSpMetadataSigningCertificate` (`STS-SAML-0065`).
* **Aggregates**: an EntitiesDescriptor is read for the ONE entity the
  application is (refused when it holds none or several), verified by its own
  signature where it has one and otherwise by the entity's — never by
  whichever signed entity comes first.
* **MDQ** (draft-young-md-query and its SAML profile): `saml2.mdqBaseUrl`;
  `<base>/entities/<percent-encoded entityID>`; the `mdq-import` action on the
  console and `/admin-api/saml2/mdq-import` creates the entry only when the
  answer describes that entity, and removes it again if consuming fails; an
  entry with no URL refreshes from MDQ. **In product what an answer may
  REGISTER depends on who started the lookup** (#112) — see the last section.
* **The address rule now applies here too**: every fetch asks
  `federation_http.ts`'s `vetHost()`, so product mode dials a private
  address and pins the connection to the address it checked, when
  `security.outboundAllowedHosts` admits it (`STS-SAML-0079`). A literal
  public IP or cloud metadata address is refused. The SP-metadata fetcher
  had never asked.

### The artifact's caller (SAML 2.0 and 1.1)

`/saml2/ars` and `/saml11/responder` hand an assertion to whoever presents the
artifact, and until the follow-up they asked nobody who that was — and SAML 2.0
logged, then ANSWERED, a resolver that was not the service provider the
artifact was minted for. Now, before the artifact is spent (a refused caller
leaves it resolvable by the right one):

* the resolver must be the artifact's party — the ArtifactResolve's Issuer,
  or for SAML 1.1 (whose Request names nobody) any responder path segment —
  in every mode (`STS-SAML-0078`);
* its metadata must not have expired (`STS-SAML-0074`, SAML 2.0);
* the artifact's SourceID must be the SHA-1 of THIS resolver's entityID
  (SAML 2.0) or providerID (SAML 1.1) (#160) — the realm's one issuer since
  #523, so an artifact another entity minted is answered with the empty
  response and left unspent (`STS-SAML-0098`). Checked after the cell relay, so the minting cell
  decides; a value that is not a 44-byte type 0x0004 (42-byte 0x0001)
  artifact names no SourceID and is the unknown artifact it looks like;
* it must be AUTHENTICATED where signed requests are required
  (`saml2.requireSignedAuthnRequests`; product by default) — an enveloped
  signature on the message verifying against its registered certificates, or
  one of those certificates as the TLS client certificate (the handshake is the
  proof of possession, and metadata `use="signing"` keys are what SAML names
  for TLS client authentication, self-signed as a rule, so no chain is asked
  for; a revoked chain counts as none) — else `STS-SAML-0077`. A signature
  that is present and wrong is refused in every mode.

### AN ARTIFACT THAT DOES NOT RESOLVE IS ONE ANSWER (#160)

saml-core-2.0-os section 3.5.3 and saml-bindings-1.1 section 4.1.1.6 leave
the resolver one answer for every artifact it does not hand over: Success,
nothing embedded. The SAML 2.0 text names a replay and a requester that
"cannot authenticate itself as the original intended recipient"; the 1.1 text
a replay ("the same message as … an unknown artifact") and an artifact issued
to another destination site. So every refusal above, an unknown, expired or
replayed artifact, another entity's SourceID, a replay seen through the
cluster claim, a claim store that cannot be asked and an answer that failed
after the spend all answer `empty()` in `resolveArtifact()` (2.0) and
`respond()` (1.1): Success, no message or assertion, **no StatusMessage**,
identical whatever the reason, so the answer says nothing about whether an
artifact exists or whom it was for. The reason is the error code, the log
line and the audit row. Until #160 each was `Requester` (or `Responder`) with
a sentence naming the reason, which neither specification allows. `Requester`
is kept for a request that is not an artifact resolution at all (not XML, no
ArtifactResolve or Request, no Artifact). **Owed to the parent project**: its
`tests/protocol/sts_saml11.js` resolves a per-relying-party artifact at the
unscoped `/saml11/responder` and expects a replay to be `samlp:Requester`
naming the one-shot rule; both now fail here until that copy is changed and
synced.

### HTTP-POST-SimpleSign

Accepted for AuthnRequest, LogoutRequest and LogoutResponse — detected by a
POST carrying `Signature` and `SigAlg`, verified over
`SAMLRequest=<value>[&RelayState=<value>]&SigAlg=<value>` built from the FORM
VALUES (form-decoded, not base64-decoded), a repeated control making it
uncheckable — and SENT when a request's ProtocolBinding or a consumed ACS
endpoint names it: the POST form, the Response's own enveloped signature taken
off, and `SigAlg`/`Signature` over the same octets where
`saml2.signResponse` holds. Published for SingleSignOnService and
SingleLogoutService in `/saml2/metadata`. The optional `KeyInfo` form field is
ignored: it is a key the message brought with it, which is exactly what this
service never trusts.

### The tests

Three in-process files, sharing `tests/tools/saml_signing_kit.js` (keys and
hand-built certificates in every family, a signer written independently of the
verifier's table, and the route plumbing):

* `tests/saml_signature_algorithms.js` — every family on POST and Redirect,
  single logout for a subset, metadata signatures, registration and
  consumption of the certificate; SHA-1 by method and by digest, refused then
  accepted-and-weak, in both modes; the other paths (federation ACS, RFC 7522
  with EC, Ed25519 and ML-DSA certificates this realm issued, and WS-Trust,
  WS-Federation, SAML 1.1 and GNAP for SHA-1 — those four verify against this
  service's own RSA key, so a non-RSA signature cannot be theirs to accept);
  and the refusals by name.
* `tests/saml_metadata_lifecycle.js` — expiry (SSO, SLO, product, the chain
  minimum, the view), the background refresh against a local HTTP server
  (success, failure recorded and harmless, the switch), uploaded stale
  documents, realm anchors and aggregates, MDQ (success, 404, the product
  address refusal, the lazy lookup and its deduplication), and encryption by
  mode and by metadata.
* `tests/saml_artifact_and_simplesign.js` — the artifact's caller on both
  profiles (unsigned, wrong key, SHA-1, wrong party, no Issuer, TLS mapped and
  not, expired, development and product defaults, not spent by a refusal) and
  SimpleSign both ways and in the metadata.

`tests/saml_request_signatures.js` changed where the behaviour did: an ECDSA
SigAlg swapped onto an RSA signature is now a WRONG signature (0061), RSA-MD5 is
the not-checkable case, SHA-1 is refused unless the setting is on, and an
inclusive-c14n signature verifies.

---

## AN UNREGISTERED SERVICE PROVIDER IN PRODUCT (2026-09-23, #112)

Two things answered for any name in product until #112: the per-provider
paths of both profiles, and an MDQ lookup an anonymous AuthnRequest started,
whose answer created the application entry signed or not. Two predicates,
because they answer different questions — one about CREATING something, one
about PUBLISHING something:

| Predicate | Development | Product |
|---|---|---|
| `registersFromMetadataQuery()` | an MDQ answer registers an unknown entity (held to `saml2.metadataTrustAnchors` only when set) | see below |
| `publishesMetadataForUnregisteredProviders()` | `/saml2/{metadata,sso,slo,ars}/{sp}` and `/saml11/{metadata,sso,responder}/{rp}` answer for any name | 404, text/plain, `no-store`, for a name that is not a registered provider OF THAT PROFILE (`STS-SAML-0082`, `0083`) |

**What an MDQ answer may do in product**, decided in `sp_metadata.ts`'s
`mdqImport()` by `options.origin` — `'request'` (the default, the stricter)
from `queueMdqLookup()`, `'operator'` from the console and the API:

* a REQUEST's lookup for an unknown entity with no realm anchor is **not
  made** (`STS-SAML-0080`) — an unverifiable answer could only be refused;
* with anchors, the answer is **verified against a realm anchor before the
  entry exists** (`STS-SAML-0081` otherwise) — create-then-delete would be a
  registration an anonymous request made, however briefly;
* an OPERATOR's import with no realm anchor is **refused** (`STS-SAML-0084`)
  unless `saml2.mdqImportWithoutAnchors` is on — the most-secure default rcbj's
  decision on #112 chose over the plan's "allow with a warning". With it on,
  the reply carries `warnings` and the log says so every time;
* an entry that EXISTS is refreshed from MDQ as before, in both modes.

The spec basis is thin and stated as such: draft-young-md-query-25 section
6.1 RECOMMENDS integrity checking and draft-young-md-query-saml-25 section 4.1
RECOMMENDS a signature embedded in the document; neither asks a requester to
trust an unsigned answer to a lookup nobody authenticated.

**The refused entityIDs are STATE, not log lines** (the standing rule against
a line per event, since the requests are anybody's): a bounded per-realm store
(`MDQ_REFUSALS_MAX`, the oldest dropped at the insert), one row per entityID
with a count, drawn on `/admin/saml2` (*Metadata Query lookups
refused*) and as `mdqRefused` / `mdqRefusedPaging` in `GET /admin-api/saml2`
(`mdqRefusedPage`). A realm is logged once when it starts refusing, an audit
row is written the first time an entityID is refused, and a summary is logged
at most hourly (on the next refusal, or from the refresher's sweep). **Unlike
the refresher's state the list is a persisted `realms.map()`
(`saml2.mdqRefusals`, 2026-09-23)**: a refusal is recorded by the request worker
that answered the AuthnRequest and read by whichever answers `GET
/admin-api/saml2`, and as a map per process it was empty on the others
(`sts_saml_unregistered`, single-node). The log-once and hourly-summary state
stays per process.
Two nodes refusing one entityID each wrote the row they read plus one, so
the rows MERGE (`SpMetadata.mergeRefusal()`, #2903): the larger count, the
earlier first and the later last refusal, and the later reason. Display
only; nothing decides on it.

**"Registered" means a provider of that profile** — an entry of the kind, or
one declared for the family in `appAllowedProtocol` — not any application whose
slug matches: an OAuth client's name is not somebody this identity provider
has agreed to publish itself to, and a SAML 2.0 service provider is not a SAML
1.1 relying party.
**And, since #496, one somebody REGISTERED** (`appRegisteredBy`, #494's
word): a development sighting writes the kind onto an entry, so the kind
alone let an entry development had merely seen through every per-SP path in
product. Both helpers add it in product only.

## A SERVICE PROVIDER NOBODY REGISTERED GETS NOTHING, IN PRODUCT (#496, 2026-10-06)

rcbj, widening #496: in product an unregistered application gets nothing but
a 404 or its protocol's own "unknown application" error, and nothing is
learnt from it. #112 closed the per-provider paths; the GENERIC doors still
answered any Issuer, refused only later by the signature or the return
address rule — after the signature check had written its audit row, and, on
a signature refusal, after `recordServiceProvider()` had filed a sighting on
whatever entry the Issuer named. Behind `mode.issuesToUnregisteredApplications()`
(the `unregistered-saml-providers` row on `/admin/mode`):

* **`/saml2/sso`**: an AuthnRequest whose Issuer (or path segment) is no
  registered service provider is a **403 page, `STS-SAML-0103`**, on its
  first arrival, before the signature check. A page and not a SAML
  Response: no Response may go to an AssertionConsumerService nobody
  registered, which is the signature refusal's reason too. **The one thing
  still started is an MDQ lookup for an entityID with NO entry**, through
  `queueMdqLookup()` and its trust-anchor rule above — the operator's
  responder is consulted and nothing is taken from the request, and a
  verified answer is a registration (`createApplication()` stamps it). So
  `sts_saml_unregistered`'s request-started lookup keeps its shape.
* **`/saml2/slo`**: a LogoutRequest from an unregistered Issuer ends
  nothing, **403 page, `STS-SAML-0104`**, before the signature check and the
  session lookup. With signed requests not required, an unsigned one from an
  Issuer nobody registered ended the browser's session.
* **`/saml11/sso`**: a browser flow for a relying party that is not
  registered (named by `providerId`, the segment, or inferred) is a **403
  page, `STS-SAML-0105`**, before its addresses are read.
* **`sp_metadata.ts`**: "known" is "registered" for `mdqImport()` and
  `queueMdqLookup()`, so a lookup a request starts for an entityID only a
  sighting filed is gated as for an unknown one (`STS-SAML-0080` with no
  anchor). Such an entry stays unregistered after a verified refresh — the
  refresh updates it and does not create it — and is registered by an
  operator.

`tests/unregistered_applications.js` (S1–S5) holds it in both modes.

**The parent project's paired SAML jobs** (decision 2 above) run against a
development service, where nothing changed. `tests/protocol/sts_saml11.js` (a
parent copy) asserts a document is minted for an identifier nobody registered;
in product that is now a 404, which is owed to the parent.

Tests: `tests/saml_metadata_lifecycle.js` section F (both modes, every
refusal, the positive product case against a realm anchor — its transport
stubbed, because product refuses the loopback responder before any
connection) and `tests/protocol/sts_saml_unregistered.js` over HTTP, in a
product realm and a development realm of one service, with an MDQ responder
the job serves itself.

## WHAT FOUR INDEPENDENT SERVICE PROVIDERS FOUND (#189–#192, 2026-09-24)

The Shibboleth SP 3, pysaml2, SimpleSAMLphp and Keycloak's SAML broker are
driven against this directory by four jobs (`tests/CLAUDE.md`, *The SAML
peers*), in a development and a product realm, with each peer's own log as
the error source. A round trip between two copies of this service's own
understanding could not have found any of this. Every fix is held in process
by `tests/saml_interop_findings.js` (the SimpleSign one by
`saml_artifact_and_simplesign.js`):

| Found by | What | Where it is fixed |
|---|---|---|
| Shibboleth | **HTTP-POST-SimpleSign signed the base64 text** where the binding (section 2.5) signs the RAW XML — in both directions, so it agreed only with itself and Shibboleth refused every SimpleSign Response | `request_signature.ts` `simpleSignOctets()`, `saml2_sso.ts` `simpleSignFields()` |
| Shibboleth | **SAML 1.1 metadata did not name `urn:mace:shibboleth:1.0`** in the IDPSSODescriptor's protocolSupportEnumeration, so no Shibboleth SP would start a SAML 1.1 sign-in from it | `saml11_sso.ts` (`PROTOCOL_SHIB1`) |
| Shibboleth | **Shibboleth's request profile spells `target` in lower case**; the Browser/POST form went without a TARGET, which Shibboleth refuses | `saml11_sso.ts` `interSiteTransfer()` |
| Shibboleth | **The SAML 1.1 profile ignored the shire**: an artifact consumer got a POST form. The shire's registered binding now chooses | `saml11_sso.ts` `profileFor()` |
| Shibboleth | **No attribute reached a stock attribute map**: SAML 2.0 sent Keycloak's and AD FS's names only, and SAML 1.1 split `urn:mace:dir:attribute-def:uid` into namespace and name. SAML 2.0 now also sends the X.500/LDAP attribute profile's `urn:oid:` names (with FriendlyName); SAML 1.1 sends the whole URN under `urn:mace:shibboleth:1.0:attributeNamespace:uri` | `saml2_sso.ts`, `saml2.ts`, `saml11_sso.ts` `attributesFor()` |
| Shibboleth | **`<DoNotCacheCondition/>`**, which the Browser/POST profile does not ask for (its single-use policy is the relying party's), is refused by Shibboleth's stock policy — a setting, `saml11.doNotCacheCondition`, **default OFF (decided 2026-09-26 on #189: spec first — the condition is optional and single use is the relying party's; a default kept only for a test is a shim)**. The parent-owned `sts_saml11.js` accepts its absence (rcbj/id-proto-debugger#307) | `saml11_sso.ts`, `common/config.js` |
| Shibboleth | **No identity-provider-initiated SSO** and **no SAML 2.0 attribute authority** — both now exist (below) | `saml2_sso.ts` |
| Shibboleth | **An attribute query answer must STRONGLY match the query's Subject** (saml-core 3.3.4), qualifiers included | `attributeQuery()` echoes NameQualifier and SPNameQualifier |
| pysaml2 | **An AuthnRequest addressed elsewhere, stale, of another Version, or REPLAYED was answered.** Now refused: `STS-SAML-0085` (and a SIGNED request with no Destination, bindings 3.4.5.2/3.5.5.2), `0086`, `0087`, `0088` — the issuer and ID claimed through the cluster's claim store for the freshness window (`saml2.requestTtlMin`), fail-closed `0089`. A LogoutRequest's envelope is held to the same rule | `saml2_sso.ts` `singleSignOn()`, `envelopeProblem()`; `cluster/cluster_claims.js` `claimInProcess()` |
| SimpleSAMLphp | **An HTTP-Artifact SingleSignOnService was advertised** that no request can arrive on; SimpleSAMLphp reads it literally and sent its AuthnRequest AS an artifact. It is no longer published | `saml2_sso.ts` `metadataFor()` |
| Keycloak | **A back-channel LogoutRequest ended nothing** and answered Success. It now ends the session its SessionIndex names when that session gave the service provider that NameID; otherwise UnknownPrincipal (`STS-SAML-0090`) and nothing ends | `saml2_sso.ts` `singleLogout()`, `sessionNamedBy()` |
| Keycloak | **Identity-provider-initiated LogoutRequests went over HTTP-Redirect with only an enveloped signature** — no SigAlg, no Signature. The Redirect binding now strips the XML signature and signs the query string (3.4.4.1), for every message it carries | `saml2_sso.ts` `redirectUrlFor()`, `logoutTargetsFor()` |
| Keycloak | **They also named the username in the configured format** whatever NameID the service provider had been given; the session now records each service provider's NameID | `issueSignInResponse()`, `logoutTargetsFor()` |
| (found while fixing the above) | **A LogoutResponse's second-level status (PartialLogout) was computed and never sent** | `buildLogoutResponse()` |

**IDENTITY-PROVIDER-INITIATED SSO** (`/saml2/unsolicited[/{sp}]`,
saml-profiles-2.0-os 4.1.5): `providerId` (or the path segment), `shire`,
`target` and `binding`, the Shibboleth identity provider's parameter names.
Held to what a solicited request is: a registered service provider in
product, an ACS its consumed metadata or entry registered, the endpoint's own
binding (never HTTP-Redirect), the issuance policy. The Response and
assertion carry no InResponseTo. ~~`saml2.unsolicitedSso` turns it off for a
realm~~ — **off until a service provider opts in since #711**, the next
section.

**THE ATTRIBUTE AUTHORITY** (`/saml2/aa[/{sp}]`, an
AttributeAuthorityDescriptor in the per-SP metadata): the Assertion Query and
Request profile's AttributeQuery over SOAP. The release policy SAML 1.1 never
had: the caller authenticated as its Issuer (the artifact resolver's rule);
the subject one a LIVE SESSION here gave that service provider, by the NameID
it was given — which is also what makes a transient NameID answerable; the
issuance policy; and what that sign-in released, narrowed to what the query
names. No AuthnStatement, no SubjectConfirmation (`attributeQuery` in
`saml2.ts`). The SAML 1.1 responder's product policy is the same rule.
Where the caller's rule lets nobody in particular ask (`via: 'none'`), the
answer carries `sts_unverified_subject`.

**Exceptions recorded on the tickets, not fixed here**: a SimpleSAMLphp SP
cannot use the artifact profile at all (it sends an artifact-ProtocolBinding
request over the artifact binding and publishes no ArtifactResolutionService
— #191); ECP is not claimed (#190). ~~SimpleSAMLphp's SOAP client pins the
back channel's TLS certificate to the metadata's signing keys, which this
service's listener certificate is not~~ — **decided and built on #248**: the
metadata carries it now (the next section), so that pin would pass; with the
artifact profile out of SimpleSAMLphp's reach there is still nothing of its
to exercise it with.

## WHO MAY START A SIGN-IN (#426, #711, 2026-10-19)

**Two switches per profile, each a realm default an application's entry
overrides, both read through the local `settingFor()`** (the section on the
fourteen per-application settings is why that is the only way to read them):

| Setting | On the entry | Default | Refused with |
|---|---|---|---|
| `saml2.idpInitiatedSso` | `saml2IdpInitiatedSso` | **off** | a 403 page, `STS-SAML-0091` |
| `saml2.spInitiatedSso` | `saml2SpInitiatedSso` | on | `Responder` / `RequestDenied`, `STS-SAML-0111` |
| `saml11.idpInitiatedSso` | `saml11IdpInitiatedSso` | **off** | a 403 page, `STS-SAML-0113` |
| `saml11.spInitiatedSso` | `saml11SpInitiatedSso` | on | a 403 page, `STS-SAML-0114` |

**IDENTITY-PROVIDER-INITIATED IS OFF UNTIL AN APPLICATION OPTS IN** — rcbj's
decision 1 on #426, which reversed `saml2.unsolicitedSso`'s ON and renamed it
with no alias. An unsolicited Response carries no InResponseTo, so the
service provider cannot tell one it was sent from one pushed into a browser,
and that is a choice made per relying party. The unsolicited path refuses
on a PAGE, not a Response: the service provider never asked and has not
said it accepts one, so it is exactly the one not to post to. The check sits
after the registration check, so an unregistered service provider in product
is still the 404 every per-SP path answers.

**AN AuthnRequest FROM A SERVICE PROVIDER WHOSE OWN START IS OFF** is
answered `RequestDenied`, the policy refusal's shape, after the request is
understood and its sighting recorded and BEFORE the sign-in screen — a person
is not made to sign in for a refusal.

**SAML 1.1 HAS NO REQUEST MESSAGE, SO `shire` IS THE ONLY TELL.** A request
carrying one is the Shibboleth 1.3 AuthnRequest profile, the relying party's
start; a link with only a TARGET (and `providerId` or the path segment) was
always the inter-site transfer service's own start. **That request is an
unsigned URL**: anybody can write one with a `shire`, or leave it off, so the
service-provider switch closes a door and proves nothing about origin. Both
refusals come before the relying party's sighting is recorded and before the
screen.

**AN IDENTITY-PROVIDER-INITIATED ISSUANCE RUNS WHAT A SOLICITED ONE RUNS**
(#426's decision 4), in the same order: `sessionOf()` or
`beginAuthentication({ application, protocol })`, `gate.check()` with the
session, `notePresented()`, and `issueSignInResponse()` /
`issueSignIn()` — which write `session.saml2ServiceProviders` /
`saml11RelyingParties`, what `/logout` and back-channel logout read.

**A STEP-UP ON RISK IS A SIGN-IN, NOT A REFUSAL, ON BOTH IDP-INITIATED
PATHS** — the authorization endpoint's branch (`oauth-oidc/oauth2.ts`),
copied: a Deny whose risk obligation is `step-up`, not observe-only, on an
authenticated session, marks `STS-RISK-0017` and sends the person to
`beginAuthentication()` with `forceMfa` / `forceKey` for the factor named,
back to the same link. **The solicited SAML 2.0 path does NOT step up** and
was left alone: it refuses on risk with `STS-SAML-0010` as before, and #711
was about the identity provider's start.

**ONE TRIP PER LINK.** The mechanism re-prompt (#457) and the step-up share
it. SAML 1.1 marks its held flow (`mechanismAt`, `steppedUpAt`) — the
server's copy, as SAML 2.0's solicited path marks `forcedAt`. SAML 2.0's
unsolicited link has no request to hold, so the trip is marked IN THE URL,
`reprompted=1` appended to the return address: a forged mark only gets the
person the refusal a trip sooner, and a stripped one only sends them round
again as following the link would — the guard stops a loop, not an
attacker, and the policy is asked afresh either way. Back from the trip and
still denied: `RequestDenied` with `STS-SAML-0112` (risk) or `0100` / `0107`
(mechanism); SAML 1.1's page with `STS-SAML-0115` or `0102` / `0109`.

`tests/saml_initiation.js` holds all of it over HTTP, risk included (a
session's risk put in place directly, with `risk.enforceInDevelopment`),
and runs the risk step-up a second time in product mode (#715).
**`tests/protocol/sts_idp_initiated_saml.js` is the product-mode
coverage of the rest** (#715): the two switches of both profiles, the
realm setting, InResponseTo absent, the relying party in the logout
inventory and the mechanism re-prompt, over the wire in `single-node`
and `cluster`, with real passwords and registered addresses.
The local jobs that send an unsolicited Response — the three SAML peers and
`sts_xml_schema_validation.js` — and `sts_global_logout.js`'s TARGET-only
SAML 1.1 flow set the entry's switch on the application they create.

## EVERY DOCUMENT HERE IS VALIDATED AGAINST THE PUBLISHED SCHEMAS (#188, 2026-09-24)

`tests/protocol/sts_xml_schema_validation.js` makes both profiles emit
everything they emit — the metadata, the Response on each binding with and
without an EncryptedAssertion, the ArtifactResponse, the error Responses,
logout in both directions (with an EncryptedID), the federation module's
outbound AuthnRequests (the mock service provider's, until #592), the SAML 1.1
Browser/POST Response and every answer of the
responder — in a development and a product realm, and validates each with
`xmllint` against the OASIS SAML 2.0 / 1.1 and W3C XML Signature and
Encryption schemas (`tests/CLAUDE.md`, *The published XML Schemas*). The
first run found nothing wrong in this directory. The one thing it found in a
SAML document was a schema's, not the document's: `cm:CryptoMetadataLocation`
in the metadata's `md:Extensions` (#42) was declared by no schema, and
`/crypto/metadata.xsd` declares it now. **A new SAML document owes a
scenario in that job.**

## THE BACK CHANNEL'S TLS CERTIFICATE IS IN THE METADATA (#248, 2026-09-26)

rcbj's decision on #189: **both identity providers' metadata publish the TLS
certificate the SOAP endpoints present** — the ArtifactResolutionService and
the AttributeService of SAML 2.0 (`/saml2/ars`, `/saml2/aa`) and the SAML 1.1
responder, which is both. A service provider that authenticates the
back-channel peer from metadata — the Shibboleth SP's ExplicitKey engine,
SimpleSAMLphp's SOAP client — then needs no key handed to it some other way.
`listener_keys.ts` is the rule and its header the argument; what a reader
needs before changing it:

* **`use="signing"`, in a KeyDescriptor of its own, LAST in the role.**
  saml-metadata-2.0-os 2.4.1.1 has two uses and "omitted" means both; a TLS
  key is not one anybody may encrypt to — nothing here decrypts with it — so
  omitting `use` would invite an EncryptedID under a key whose holder does not
  open XML Encryption. TLS server authentication is a signing use of a key and
  is where every metadata-reading TLS engine looks. Last, so a consumer that
  takes the first signing certificate for XML signatures still takes the XML
  key (`tests/protocol/sts_xml_schema_validation.js` is one such consumer).
  A reader that keeps one certificate per `X509Data` keeps the LAST instead.
  pysaml2 7.5.5 does (cardinality max 1, and a later element overwrites),
  which is why `helpers.x509DataXml()` repeats the signer's certificate
  after the Root: that reader still holds the leaf, and this TLS descriptor
  stays a separate key the same reader may try and reject. `common/CLAUDE.md`
  (3w) argues the chain.
* **In BOTH roles**: the IDPSSODescriptor (artifact resolution) and the
  AttributeAuthorityDescriptor (the attribute query), because a service
  provider looks up the keys of the role whose endpoint it is calling.
* **What the cost is**: a consumer that verifies XML signatures against every
  signing key will accept one made with the listener's key. That key is held by
  the process that holds the XML key — except a `tls.certificateFile` an
  operator supplied and shares with something in front of this service, which
  then holds a key this metadata vouches for.
* **Which certificates**: every leaf the main port presents
  (`tls.certificateAlgorithms` may name two, and OpenSSL picks per client), AS
  THE SOCKET PRESENTS THEM — `tls_server.presentedCertificatePems()`, which in
  a request worker answers the front process's leaves (the extra ones now
  travel with the hand-off and each re-issue's bundle) rather than the
  certificates that worker made for itself; and in a cluster every LIVE node's
  (`cluster/cluster.js` carries each node's on its membership row's `info`,
  read back at most a heartbeat behind), because each node presents a leaf of
  its own and a balancer sends a service provider to any of them. **None when
  the main port is plain HTTP** (`global.https` off).
* **It follows the certificate**: nothing is cached, every document asks at
  request time, so after `build-root` re-issues the listener (`tls/CLAUDE.md`)
  the next document names the new leaf. A service provider that cached the
  old document has to fetch it again — which `no-store` already tells it.
* **Nothing is refused**: a certificate that cannot be read is a document
  without that key, logged under `STS-SAML-0097`.

**What authenticates the back channel in each peer harness now**: Shibboleth
from the metadata ALONE — its StaticPKIX engine and the anchor the job handed
it are gone, the job checks the published key is the one the service
presents, and a development-realm control strips the key and sees the SP
refuse to resolve an artifact or run an attribute query. **pysaml2 and
Keycloak still get the anchor**, as documented exceptions: pysaml2 verifies
TLS with `requests` against `ca_certs`, Keycloak with its Java truststore, and
neither reads a metadata key for TLS. Held in process by
`tests/saml_listener_key.js`.

## IN A SERVICE DEPLOYED AS CELLS (#98 D10, 2026-09-28)

Every browser endpoint of both profiles is an `affinity` row of
`common/cell_placement.ts` — a pinned browser is served where it is pinned,
and a sign-in whose person is homed elsewhere restarts there (D9) with the
AuthnRequest or the inter-site transfer re-sent. **The three SOAP endpoints
are `handler` rows, because a service provider's SERVER calls them and it
reaches the cell nearest IT.** `saml_cells.ts` argues the design; what each
handler does, before it authenticates, counts or spends anything:

| Endpoint | Finds the owning cell by | And |
|---|---|---|
| `/saml2/ars` | the artifact's MessageHandle, whose last four bytes are the minting cell's keyed tag | relays the whole ArtifactResolve there (`relayToCell()`) |
| `/saml11/responder`, an AssertionArtifact | the AssertionHandle, the same way | the same |
| `/saml11/responder`, an AssertionIDReference | the AssertionID, stamped by `saml11.ts` when the assertion is built (twelve base64url characters; still an `xsd:ID`) | relays to the cell that holds the assertion |
| `/saml2/aa`, and `/saml11/responder`'s queries in product | the cell holding the live session that gave the asking party that NameID — here first, then every peer (`saml-session-holder`) | relays there; a NameID no cell holds a session for is refused where it arrived, as before |
| `/saml11/responder`'s queries in development | the NameIdentifier, read as the login name it is there | relays to that person's home |

A peer that gives no answer to `saml-session-holder` is logged
(`STS-CELL-0121`) and the query is answered without it, because refusing would
let one cell that is down fail every query for a NameID nobody holds (#3312).

**WHY THE TAG IS INSIDE THE HANDLE, AND FOUR BYTES**: both artifact layouts
are fixed and decoded by length, and SourceID is the service provider's index
of the issuer, so nothing can be appended and SourceID cannot carry a cell.
Sixteen random bytes remain — saml-bindings-2.0-os section 3.6.4's floor —
and `common/cell_locator.ts` says what the short tag is weaker at (a collision
between two cells' tags is served where it lands, `STS-CELL-0120`).

**WHY A QUERY IS PLACED BY ITS SESSION AND NOT BY ITS PERSON**: both
attribute authorities answer only about the subject of a live session that
gave the asker that exact NameID. A transient NameID maps to nobody outside
that session, a persistent one is a keyed derivation with no index, and a
session may be held away from the person's home (D4). A peer that cannot be
asked is skipped (`STS-CELL-0121`) and the query is answered here, which for
a session only that peer holds is the UnknownPrincipal it would always have
been.

## The mock service provider and relying party — deleted (#592, 2026-10-12)

`/saml2/sp` and `/saml11/rp` were development-only demonstrations (#585)
whose pages #581 had made a static surface. #592 deleted both — the routes,
the start views, the verifiers that existed only to show a verdict (both
`verifyResponse()`s), the in-process artifact resolution, the RelayState store
(`saml2_sso.spContexts`) and its lifetime, and **the mock SP's implicit trust
anchor** (`implicitCertificatesFor()`, and `request_signature.ts`'s
`implicitCertificates`) — because the runtime ships no demonstration code
(#591). The console's SAML pages and the description pages name neither. A
browser flow naming no assertion consumer, with none registered, is refused
in development too now (`return_address.ts`; SAML 1.1 on its own page,
`STS-SAML-0028`). `STS-SAML-0021`, `0022`, `0042` and `0043` are retired.
The service provider and relying party a test needs are the test peer's
(`tests/peer/peer_saml.js`, #586). `common/CLAUDE.md` 3cm has the record.

## SEVERAL SIGNED-IN ACCOUNTS IN ONE BROWSER (#561, 2026-10-19)

`authn/CLAUDE.md`, *Several signed-in accounts in one browser*, is the
design. With `authn.multipleAccounts` off nothing here changes; on:

* **THE AUTHNREQUEST'S `<saml:Subject>` NAMEID IS THE HINT**
  (`accountHintOf()`), handed to `authn.hintAccount()` before `sessionOf()`
  at step 4 — the `login_hint` of this protocol, read as a login name
  because `nameIdValueFor()` answers the username or the mail address. A
  NameID naming nobody live here answers no session, never another
  account, and the sign-in screen is drawn with it filled in. **A
  `transient` NameID is no hint** (`subjectHintFormat`): it names a session
  of some other sign-in, nobody's account.
* **`ForceAuthn` is `accountChoice: 'never'`**: a fresh sign-in, never the
  picker; signing in as an account already in the set re-authenticates that
  session.
* **`IsPassive` with a choice to make is `NoPassive`**: the picker is user
  interface. **The status message is generic and says nothing about the
  browser's accounts** — no count, not even that there are several (rcbj's
  decision on #561, batch 10): the Response reaches the service provider and
  whatever page sent the passive request, so a count would tell any site how
  many people use the browser. One sentence for every account-choice case;
  `authn.noteAccountAmbiguous()` writes the `account.ambiguous` row, which
  is where the operator reads how many. With the setting off the
  no-session sentence is unchanged. An `IsPassive` request with a `<Subject>` naming a live account is
  answered as that account.
* **Front-channel Single Logout ends the session of the set** its
  SessionIndex names (checked against this service provider and the NameID
  by `sessionNamedBy()`), else the one that was issued the NameID there
  (`sloAccountOf()`); otherwise the browser's default, as always. The back
  channel is unchanged.
* **SAML 1.1 has neither a hint nor `IsPassive`** (decision 1 above), so a
  browser with several accounts reaches the picker through
  `beginAuthentication()` with no change here; the identity-provider-
  initiated sign-ins and the mechanism re-prompts likewise.

`tests/multi_account_protocols.js` 4–5 and `tests/multi_account_logout.js` 7.

## The description page is a static surface's shell (#584, 2026-10-12)

`GET /saml2` and `GET /saml11` are this service's own documentation, at a path no specification defines, so #584 made it the description pages' shell (`common/description_pages.ts`, `common/CLAUDE.md` 3cl): the view in `data-sts-state`, drawn in the browser by `saml/web_saml_description.ts` from the `describeSaml2` and `describeSaml11` catalogs, with `/saml2/description.js` and `/saml11/description.js` — the one bundle the six description pages share — served on this family's own path. `?format=json`, or an `Accept` preferring JSON where the query names no format, answers the JSON form. Neither page had a JSON form before; it is the view, which names no mock service provider or relying party since #592. The bare `GET /saml2/sso`, `/saml2/ars`, `/saml11/sso` and `/saml11/responder` descriptions are a specification's endpoints answering a parameterless GET and stay server-drawn. The protocol endpoints beneath are not converted (#569's rule). `tests/description_pages.js` holds it.

## Under paranoid PKI mode an administrator's act names the anchor (rcbj, #1360)

**`consume()` tells the two kinds of document apart by `this.quiet`**, which is
true only for the refresher and a lookup a request started. A document an
administrator gives or asks for, with no anchor yet, is accepted unsigned and
its first signing certificate is written to
`samlSpMetadataSigningCertificate`. A quiet fetch never names one: it verifies
against what is held, a certificate set by hand included, and is otherwise
refused (`STS-SAML-0118`), or whoever answers for the URL would choose the key.
A verified quiet fetch may rotate `samlSigningCertificate`, so the anchor is the
separate field and rotation does not move it; over a hand-set certificate, the
one it answered to is pinned there. An administrator's unsigned document is taken
while it keeps a held anchor or names no signing key, because real providers
publish unsigned metadata and nothing new is trusted (`keptAnchor()`); one naming
only another key is refused, and replacing an anchor is setting that field. With
realm anchors configured every document must verify, as it always did.
`saml2.mdqImportWithoutAnchors` still gates an operator's MDQ import, and the
import it lets through is an administrator's act like any other. Nothing else
can write these attributes: no OAuth registration door names them, and a sighting
goes to the observed attribute, never to the registered one.
`tests/saml_metadata_lifecycle.js` F1c holds it, against nine mutants.

## THE MESSAGES ARE THE MODEL'S (#1579, 2026-11-10)

**`models/saml/saml2.tsp` and `saml11.tsp` are the source of both
profiles' vocabularies, of what is read off a request, and of the order
every message and metadata document is written in.** SAML is XML, so
nothing there is a JSON Schema: the model states the protocol as FACTS,
`models/lib/saml_lib.mjs` writes them into `models/generated/saml.json`,
and `saml_model.ts` reads that file.

* **A vocabulary (`@vocabulary`)** is a closed list of values, a property
  per term: the namespaces, the bindings (what each carries, which a
  request may ARRIVE on — never HTTP-Artifact, #191 — and which a Response
  is DELIVERED on), SAML 2.0's top- and second-level status codes
  (saml-core-2.0-os section 3.2.2.2) and SAML 1.1's QNames, the NameID
  formats (`advertised` is the metadata's list, in order), the attribute
  name formats, the confirmation methods, the authentication context
  classes (`mfaDemand` is what `AC_MFA_DEMANDS` was) and SAML 1.1's methods
  (`equivalent` is what `authn_context.ts`'s two translation tables were),
  SAML 1.1's profiles, protocols and request types (`answered: false` is
  the AuthorizationDecisionQuery refused by name). **Every constant in this
  directory is `SamlModel.term(vocabulary, name)`**, so a URI is written
  once. A term no code writes is `readOnly` and stated for a reader (every
  second-level code, holder-of-key, PAOS).
* **A message (`@message`)** is one element: its attributes (`@attribute`)
  and children (`@element`) **in the schema's sequence**. Reading:
  `SamlModel.read(id, element)` answers the attributes the model marks
  `read` — an xs:boolean true for `"true"` or `"1"`, anything else its text, ''
  when absent — and `readAuthnRequest()`, the LogoutRequest's envelope and
  the NameIDPolicy are read through it, and so are a service provider's
  `md:SPSSODescriptor` flags and endpoints where `sp_metadata.ts` consumes
  them (`md.SPSSODescriptor`, `md.Endpoint`); `accepts()` is the Version
  `envelopeProblem()` holds a request to. Writing: every builder —
  `buildSamlAssertion()`, `buildSaml11Assertion()`, both `buildResponse()`s,
  the ArtifactResponse, both logout messages, the Status, and the metadata's
  `md:EntityDescriptor`, `md:IDPSSODescriptor` and
  `md:AttributeAuthorityDescriptor` — passes its start tag's values to
  `SamlModel.attributes()` (the model's order, a `fixed` value always,
  anything empty omitted, escaped as `helpers.xmlEscape()` escapes) and
  its children's text to `SamlModel.children()` (joined in the model's
  order). **A part the model does not name, or one it says the builder
  never writes, throws**: ds:Signature is `signer: true, written: false`,
  because `common/crypto.js` inserts it at that place.
* **Holding**: `SamlModel.hold(id, xml, where)` parses what was built —
  after signing — and checks the root, its attributes and fixed values,
  its children and their order and repetition, recursively where a child is
  a declared message; a gap is logged under **STS-SAML-0121** and the
  document is sent unchanged. Every Response, ArtifactResponse,
  LogoutRequest, LogoutResponse and metadata document is held.
* **SAML 1.1's browser profiles have no request message (rule 4b)**, so
  what a relying party sends is a parameter set, `saml11.browser` (`@params`).
  The binding registered for the `shire` picks the profile; there is no
  `profile` or `format` parameter.

**Byte for byte**: `tests/saml_model_wire.js` recorded both identity
providers before the switch — every metadata document, sign-in on each
binding, artifact resolution, each AuthnRequest refusal, the attribute
authority, single logout both ways, SAML 1.1's profiles and every request
the responder answers, in a development and a product realm with
`saml2.signResponse`, `signAssertion`, `requireSignedAuthnRequests` and
`nameIdFormat` turned — three runs, identical, and the switched tree answers
the same record. `tests/model_saml.js` holds the build's refusals, no SAML
URI, QName or advertised list written in `saml/` outside the model, the
readers and writers, and every recorded message held with nothing to say.

**What stays in code, and why.** XML parsing (`common/xml_parser.js`),
canonicalisation, signing and encryption (`common/crypto.js`, so the
`Id="_0"` story above cannot recur: no builder hands the signer anything but
the document). Every check that needs state: whose signature a request
carries (`request_signature.ts`), whether an address or a provider is
registered, whether a session meets a context, freshness and replay, the
artifact's one spending. The element-level text of a NameID, an
AudienceRestriction, an Attribute and an endpoint element is still written
where its values are, inside a part the model orders. **The console's browser
bundle (`web_saml.ts`) keeps the two profile URIs it labels**: a `web_*.ts` may require only other `web_*.ts` (root `CLAUDE.md`,
*Pages with a script*), so the model's reader cannot reach them. **The
federation module reads a partner's SAML with its own reader**
(`federation/federation_sp.ts`) and shares only `request_signature.ts` and
`document_settings.ts`, which the switch did not change.

**THE DECORATORS AND THE READER ARE NOT SAML'S ALONE (#1579, the WS
families).** SOAP, WS-Trust and WS-Federation are XML messages too, and
`models/ws/*.tsp` is written with `saml_lib.tsp`'s decorators;
`saml_lib.mjs`'s `FAMILIES` reads each family into its own file by the
prefixes of its ids (`saml.json`: `saml2.`, `saml11.`, `md.`). The code of
`read()`, `attributes()`, `children()` and `hold()` is
`../common/xml_model.ts`'s, and `SamlModel` is its instance over
`saml.json`, its statics unchanged. What the WS families added to the
decorators — `namespaces` (a message in the request's namespace), an
element's `xmlns` (two children of one local name, a SAML 1.1 and a SAML
2.0 Assertion), `anotherPartys`, `inSignedBody`, `relative`, a term written
as another vocabulary's property — changes nothing of SAML's, and a term
here they need is added here (`previousSession`), not copied there.

**An xs:boolean is read as XML Schema Part 2 section 3.2.2 says** (rcbj's
decision on #1579, 2026-11-11): `true` and `1` are true, after the
whitespace is collapsed (`XmlModel.booleanTrue()`). Until then only `"true"`
was, so `ForceAuthn="1"` and `IsPassive="1"` were read as false — a fresh
sign-in or a passive answer asked for and not given. Every attribute the
model reads as `boolean` changed with them: `AllowCreate`, and a service
provider's `AuthnRequestsSigned` and `WantAssertionsSigned`; so did an
`AssertionConsumerService`'s `isDefault` in `sp_metadata.ts`, and WS-Trust's
`Forwardable` and `Delegatable` (`ws-trust/CLAUDE.md`).


## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`SamlProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## A SIGNATURE THAT FAILED IS NOT A SIGNATURE SWITCHED OFF (#1865, 2026-12-19)

**Until #1865 seven signers here caught a signing failure, logged it, and
sent the document UNSIGNED, in every mode**: both assertion builders
(`STS-SAML-0023`, `0024`), both profiles' `<samlp:Response>` (`0013`,
`0033`), the LogoutRequest and the LogoutResponse (`0013`), and the
realm's one metadata document (`0014`). The comments argued that "an
unsigned response that a relying party rejects is a diagnosable failure".
That assumes the relying party checks, and the profiles require the
signature exactly because one may not: sstc-saml-bindings-1.1 section
4.1.2.4 (the Browser/POST Response MUST be signed), saml-profiles-2.0-os
section 4.1.3.5 (every assertion protected by a signature on it or on the
Response; with the signer broken, both fell back together), section 4.4
(Single Logout's front-channel messages authenticated, which is the
signature). And it was the one road to an unsigned document that product
mode never saw: `saml11.signResponse` off is refused in product, a signer
that FAILED reached the same wire in any mode.

**Every one of them now THROWS `SigningFailure` (`signing_failure.ts`)**,
which writes the `log.error` under the signer's code and a
`protocol.failure` audit row where the failure is detected, so a caller
that only catches and answers records nothing twice. **No mode predicate
weakens it.** `sign: false`, `saml2.signResponse` / `saml11.signResponse`
off and the assertion-signing settings stay the only ways to an unsigned
document, so the unsigned case is still testable on purpose.

**The door decides the answer, and each was chosen from what the
specification gives it and what can still be said:**

| Where | The answer | Why |
|---|---|---|
| SAML 2.0 SSO, the assertion or the Response (`issueSignInResponse()`) | a Response carrying `Responder` and NO assertion, delivered to the ACS, signed as every Response for that SP is (`signingFailedAnswer()`); if that cannot be signed either, the error page, nothing posted | saml-core-2.0-os 3.2.2 gives an identity provider that cannot do what was asked `Responder`; the ACS is known here, so the protocol's own answer comes first. With one key signing both, the page is the usual outcome |
| SAML 2.0 refusal Responses elsewhere on `/saml2/sso` and `/saml2/unsolicited` | the error page (the route's `SigningFailure.guard()`) | the Response that could not be signed already WAS the protocol's error |
| `/saml2/slo` | the error page, no LogoutResponse posted or redirected | an unsigned front-channel logout message is what 4.4 forbids, and an unsigned "Success" would be worse than none |
| a LogoutRequest in `logoutTargetsFor()` | the row kept with `url: ''` and `notSigned: <code>`; the IdP-initiated page says why | the session is ended either way; the SP is named, and no unsigned request is offered |
| SAML 1.1 Browser/POST (`/saml11/sso`) | the error page, nothing posted | there is no request, so no error Response exists to send |
| the SOAP back channels (`/saml2/aa`, `/saml11/responder`) | `soapSigningFailed()`: an UNSIGNED Response, `Responder`, NO assertion, InResponseTo from the request | the channel is the caller's own connection, authenticated before anything was built; a Response with nothing in it carries nothing a signature protects, and signing it would fail the same way. A spent artifact stays spent: the assertion is not released unsigned on a retry |
| the metadata (`/saml2/metadata`, `/saml11/metadata`, `wsfed.sendMetadata()`) | `metadataSigningFailed()`: 500, `text/plain`, no document | an unsigned document in place of the signed one is one nothing vouches for; a consumer keeps the copy it holds |
| WS-Federation (`tokenNotSigned()`) | its error page, no wresult | section 13 has no error message to post; the same answer as a token that cannot be encrypted |
| WS-Trust | the `soap:Receiver` fault it always gave an exception, marked with the builder's code instead of `STS-WSTRUST-0015` | the fault is already the protocol's answer |
| the PEP proxy (`pepProxyResponse()`) | `{ ok: false, policy: false, errorCode }` | the proxy's own refusal (`STS-XACML-0235`) |
| GNAP's SAML assertion, federation's SP-side AuthnRequest and SLO messages, `/crypto/metadata` signed.xml, WS-Trust's message signature | unchanged: none of them ever caught the failure, so it already propagated to a 500 or to the family's own refusal (`STS-WSTRUST-0086`) | nothing unsigned left by those roads before #1865 |

**`SigningFailure.guard()` wraps a route**: a signing failure it throws or
rejects with is marked and answered; every other error goes on exactly as
before, and a handler that answers synchronously still does (the in-process
tests read the response without awaiting). **The pages show no code and no
library message**: the code is marked on the response and the reason is in
the log under it, as `wsfed.refuseUnencrypted()` already argued. The page's
sentence is `samlErrors.refusal.signingFailed` and its background
`samlErrors.background.signingFailed` alone (`caseBackgroundOnly`), because
the profile's own background ("the request never named somewhere to send
one") is not why.

The assertion record (`admin_stats.recordAssertion()`) is made before the
attempt and corrected to `signed: false`, as before. A SAML 2.0 session
records no sign-in to a service provider before both signatures exist; a
SAML 1.1 session has recorded the relying party (`saml11RelyingParties`,
which only the console reads) before `deliver()` signs the Browser/POST
Response, and keeps that row when it cannot.

`tests/saml_signing_fail_closed.js` drives every row above with a signer that
throws, handed to each instance through its deps, in development and in
product.

## Whose an assertion is, in its ID (`assertion_subject.ts`, 2026-12-29)

A NameID is a name, and a name may be given to somebody else. An assertion
issued on a sign-on session says whose it is through its `SessionIndex`; one
of the token service's has none (its `SessionIndex` is its own ID). So an
assertion's ID carries a digest of itself and of the subject its NameID named
at the issue: `_<32 hex>.p<32 hex>`, before a cell's tag. The signature
covers it, nothing is stored, and any process or cell can ask whether whoever
has the name now is its person: `isAbout()` answers true, false, or null
where the ID does not say (nobody the directory held, or an assertion from
before this). WS-Trust, GNAP and `POST /xacml/pep/identity` ask it, and none
takes one that neither says nor names a live session for a person of this
directory. A directory that cannot be read issues no assertion. **An ID is
opaque to everybody else**: a relying party compares it whole.
`tests/renamed_person_sessions.js`.

## Whom a query is answered about (`SamlCells.subjectNow()`, 2026-12-29)

A query carries no cookie, so nothing before its handler asked a person's
home cell or read their name again. `/saml2/aa` and `/saml11/responder` do
both once the session is chosen, before the issuance policy is asked. An
AuthenticationQuery reads only the sessions of that subject. The NameID
answered with stays the one the party was given in SAML 2.0.
`tests/renamed_person_sessions.js`, `tests/cell_home_unanswered.js`.
