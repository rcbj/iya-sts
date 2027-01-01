# oid4vc/

OpenID4VCI 1.0 (the Credential Issuer), OpenID4VP 1.0 (a mock Verifier), and W3C
DID Core with DIF domain linkage.

| File | What it is |
|---|---|
| `vc_configs.ts` | The credential configurations. Exists to break a require cycle. |
| `vc_offers.ts` | The Credential Offer's state and the pre-authorized codes, `makeOffer()` (the portal's offer, #589) and `/oid4vci/credential-offer/{id}`. Exists to break a require cycle. The demonstration issuer's pages left for `companion/` on #594. |
| `vc_claims.ts` | Which LDAP attribute types an issued credential carries, plus the invented persona. |
| `vc_verifier_config.ts` | What the mock Verifier ASKS FOR, and in which of the three formats. |
| `vc_issuer.ts` | The three credential endpoints. |
| `vc_verifier.ts` | The OpenID4VP Verifier: the request object, the response endpoint, every check — what `POST /admin-api/verifications/start` starts (`startVerification()`, `completionUriFor()`) and every sign-in's request goes through. The bar door's pages left for `companion/` on #594. |
| `vc_issued.ts` | The register of credentials this realm issued for a person on an access token it verified (rule 3ar). A library. |
| `vc_signin.ts` | Signing in with a wallet: the shells `/authn/wallet` and `/authn/wallet/wait`, and the `/authn-api/wallet` operations `authn/authn_api.ts` hands it — the start, the wait view, the collection and the Digital Credentials API answer (#574). |
| `web_vc_signin.ts` | The wallet's pages drawn in the browser (#574): the start, the wait page, the QR code (`common/web_qr.ts`), a refusal — and `WalletFlow`, what they run: the start, the poll, the Digital Credentials API call. A `web_` module in the sign-in surface's bundle. |
| `vc_status.ts` | The status lists every issued credential names, and the check the Verifier makes against them (rule 3as). A library and four routes. |
| `vc_status_codec.ts` | Their encodings: the compressed byte array, CBOR, COSE_Sign1, the JWT and CWT tokens, and the W3C bitstring (rule 3as). A pure library. |
| `vc_data_integrity.ts` | The holder's Data Integrity proof on a presentation (`ecdsa-jcs-2019`, `eddsa-jcs-2022`, `mldsa44-jcs-2024`, `slhdsa128-jcs-2024`), `did:jwk` and `did:key` (rule 3at). A pure library — and since 2026-09-22 (#43) also the signer and verifier of a GNAP zcap token's JCS proof (`gnap/token_zcap.ts`), through `signDocument()`, `multikeyOf()` and a caller-supplied `resolveVerificationMethod`; and since #195/#196 the RDFC suites (`eddsa-rdfc-2022`, `ecdsa-rdfc-2019`), `ecdsa-sd-2023` (through `vc_ecdsa_sd.ts`), proof sets and chains (`verifyAllProofs()`) and the realm's own keys as did:keys (`realmKeyFor()`) — asked for by name, never the default. |
| `vc_did.ts` | `did:web`, `did:jwk`, and the domain linkage document. |
| `vc_algorithms.ts` | Which JWS algorithms OpenID4VCI and OpenID4VP offer, sign with and accept, and the wallet compatibility mode `oid4vc.walletCompatibility` (#657). A static utility class; *POST-QUANTUM REQUEST OBJECTS, TRUSTED ISSUERS AND THE WALLET COMPATIBILITY MODE* below. |
| `vc_jsonld.ts` | The CLOSED JSON-LD loader (the contexts in `contexts/` and `../common/crypto_impl/contexts/`, each held to its SHA-256; nothing is fetched) and RDFC-1.0 over it (#194-#196). A library. |
| `vc_data_model.ts` | The VC Data Model 2.0 and 1.1 MUSTs a credential or presentation is refused for (#194). A library. |
| `vc_ecdsa_sd.ts` | `ecdsa-sd-2023`: base proofs, derived proofs and their verification, the specification's own steps (#196). A library `vc_data_integrity.ts` dispatches to. |
| `vc_jose_cose.ts` | VC-JOSE-COSE's envelopes: `vc+jwt`, `vc+sd-jwt`, `vc+cose` and the `vp` forms, secured and verified (#198). A library. |
| `vc_did_resolver.ts` | DID Core section 7: resolve, resolveRepresentation and dereference for `did:key`, `did:jwk` and this realm's `did:web` (#199). A library. |
| `vc_api.ts` | The W3C VC API (VCALM, `/vc-api/*`) over everything above (#194-#199) — a product surface since #598, OFF by default (`vcApi.enabled`). *The W3C VC API* below. |
| `contexts/` | The JSON-LD contexts `vc_jsonld.ts` answers from, fetched once from their URLs; `vc_jsonld.ts`'s header is their provenance. |

**`vc_configs.ts` and `vc_offers.ts` exist to break require cycles, not to group
code** — see rule 2 in the root `CLAUDE.md`. The credential configurations are
read by both the issuer and the authorization server; the Credential Offer's
pre-authorized codes are minted by the offer pages and redeemed at the token
endpoint. In `common/protocol_stack.ts` (positions 11–14), `vc_offers` is
required before `vc_issuer`; both read `vc_configs`, which is why that module
exists. **Its ROUTES are registered earlier than that line, just before
`oauth-oidc/oauth2`'s** (#50's R1): `oauth2.ts` requires `vc_offers.ts`, and
until R1 that require was what registered the offer pages, so the composition
root's `register()` for `vc_offers` sits where they always landed.

**`vc_claims.ts` is read from many points of the require order and from
eight directories** — `vc_issuer.ts` and `vc_verifier_config.ts` here,
`../common/claim_attributes.ts`, `../oauth-oidc/oauth2.ts`,
`../federation/federation_map.ts`, `../admin-ui/admin.ts`,
`../admin-core/admin_actions.ts` and `admin_views.js`,
`../ldap/ldap_server.js` and `../scim/scim_map.ts` — so it must stay a
library. It is in this directory rather than in `common/` because the
catalogue is defined by what a CREDENTIAL carries; the readers elsewhere are
consumers of that definition, not co-owners of it.

3a. **`vc_claims.ts` is a library like `dpop.js` too, and it is read from several
   different points of the require order.** It holds which claims an issued
   Verifiable Credential carries — a catalogue of LDAP ATTRIBUTE TYPES, not of claim
   names, because a claim's value is the value on that person's directory entry —
   plus the invented, DETERMINISTIC persona that fills what an entry lacks.
   `vc_issuer.ts` (early), `admin.js` (late) and `ldap_server.js` (later) all read it,
   so it must stay a library: it registers no route and requires only `helpers.js`,
   four leaves (`realms.js`, `mode.js`, `error_codes.js`, and since #128
   `country_codes.js`)
   and `admin_stats.js` (for `personKeyOf()`, so that `alice`
   and her `urn:uuid:<entryUUID>` — or the retired
   `urn:sts:user:alice` — are one invented person and one entry). The DIRECTORY half is inverted the usual way — `setDirectory()` is filled
   by `ldap_server.js` at ITS require time, because that module cannot be required
   from a module `vc_issuer.ts` reads without dragging every `/ldap` route to the
   front of the router. Two things there are load-bearing and easy to undo: the
   ISSUER METADATA is built from the same selection the credential is (an issuer
   advertising five claims and minting fourteen teaches every wallet author that the
   metadata is not worth reading), and `ldp_vc` carries only the terms the vendored
   JSON-LD context defines — `bbs2023.js` canonicalizes with `safe: true`, so an
   undefined term does not go missing, it THROWS inside a cryptosuite at issuance
   time. `buildLdpVc()` filters against the context it actually loaded rather than
   trusting the hand-kept list.

   **THE IDENTITY ASSURANCE CLAIMS REGISTRATION (#128, 2026-09-23)** lives in
   the catalogue, and brought two new kinds of row. rcbj's answers: the JOB
   title is `job_title` and `title` is the registration's honorific
   (`schacPersonalTitle`); `nationality` was REPLACED by `nationalities`; the
   birth names, `also_known_as`, `salutation` and the three `place_of_birth`
   members are this service's own attribute types. `mobile_phone_number`
   became the registered `msisdn` (E.164 digits). **`multi`** makes a claim
   an ARRAY of every value the attribute holds (`nationalities`, each an ICAO
   Doc 9303 code — `common/country_codes.js`, where Germany is `D` rather
   than ISO's `DEU`). **`also`** makes one attribute a SECOND claim — `c` is
   `address.country` as it always was and `address.country_code` (ISO 3166-1
   Alpha-3) — because the catalogue is keyed by attribute and a second row
   for `c` would be a second selection of one fact.
   `common/claim_attributes.ts` resolves a request for the second claim
   through `ALSO_PATH`; `federation/federation_map.ts` maps `place_of_birth`
   by DOTTED member, so its `country` and `locality` are not taken from the
   address's. `tests/ida_claims_registration.js`.

3a-ii. **`vc_verifier_config.ts` is the same kind of library, and it holds the
   OTHER end of that catalogue.** `vc_claims.ts` says what an issued credential
   CARRIES; this says what the Verifier ASKS FOR, and which of the three credential formats it asks in. Both ends read
   it (`vc_verifier.ts` early, `admin.js` and `admin-core/` late), so it
   registers no route and requires only `helpers.js`, `realms.js`, `config.js`,
   `vc_claims.ts` and `vc_configs.ts`, none of which registers anything
   either. Four things in it are load-bearing:
   its catalogue is `vc_claims.ts`'s rows GROUPED BY CLAIM rather than listed as
   attribute types, because `buildSdJwtVc()` makes one Disclosure per top-level
   claim and `address` is therefore one unit of disclosure however many attributes
   feed it; the DCQL query is built HERE and `vpDcqlQuery()` in `vc_verifier.ts` is
   now only the caller that logs it, so the console's preview and the real request
   cannot drift; the ldp_vc paths use the VENDORED CONTEXT'S TERM and not the OIDC
   claim name (`birthDate`, and four flat terms where the others have `address`),
   which was silently wrong while the Verifier could only ask for the two claims
   whose spellings coincide; and `formatById()` reads a SPACE AS A PLUS, because
   `dc+sd-jwt` is a format id containing the one character a query string spells a
   space with — `?format=dc+sd-jwt` arrives as `dc sd-jwt`, which cost nothing
   while an unrecognised format fell back to a constant and costs the bar door's
   own button the moment that fallback is configuration.
   The claims a request asks for are FROZEN onto the transaction in
   `buildVpRequest()` and every check reads them from there: the list is editable
   while a presentation is in flight, and judging what came back against a list
   changed after the question was asked refuses a wallet for answering correctly.

---

## What it deliberately does not do

* **The values in an issued credential are invented IN DEVELOPMENT, and nothing
  verifies them.** `/admin/vc` says which LDAP attributes a credential carries;
  the value is read from that person's directory entry, and what the entry lacks
  is generated from their username — deterministically, so one username is one
  invented person across restarts, and in obviously fictional ranges (RFC 2606
  mail domains, `555-01xx` numbers, streets called `Placeholder`). A verifier that
  believed a birthdate from here would be believing a web form. **In product mode
  (`mode.inventsClaimValues()` false) nothing is generated since 2026-09-12**: an
  attribute the entry does not hold is ABSENT from the credential, and
  `generatedFor()` hands the populate sweep nothing to write onto an entry —
  gating only the credential would have let an invented value reach the
  directory one step earlier and come back out as a `directory` value. Nothing reads a credential claim back either:
  no token, assertion or PAC carries one and no endpoint decides anything on one.
* ~~**A presentation that VERIFIES is not a sign-on either.**~~ — **reversed
  2026-09-17 (#38)** for one door, and for every credential format it mints
  since the follow-ups; *Signing in with
  a wallet* below is the argument. **The bar door still is not one.** The
  OID4VP Verifier checks properly — issuer signature, every Disclosure digest
  against `_sd`, the Key Binding JWT including `sd_hash`, the nonce, the
  audience, the validity window and whether the claims asked for arrived — and
  a presentation made to a verification an administrator started (the bar
  door at `/oid4vp/verifier` until #594) is decided and stops: nobody there asked to be signed in, and a session started because a
  bar door was shown a credential would be one nobody requested. **It IS
  recorded, which is a different claim and the two must not be merged** — the
  holder goes through `recordAuthentication()` like every other accepted
  credential, so it appears on `/admin/users` and the directory seeds an entry
  for it; what the row says is that an identity presented a credential here
  and it verified, and nothing more. What it asks for is configuration
  (`/admin/vc-verifier-config`) and
  is deliberately a SEPARATE setting from what the issuer mints (`/admin/vc`), so
  that asking for a claim no credential here carries stays reachable: that is the
  only way to exercise a wallet's "I cannot satisfy this request" path, and one page
  setting both would make it impossible to produce. Asking for NO claim is a setting
  too — DCQL reads an absent `claims` member as the whole credential.

---

## SIGNING IN WITH A WALLET (2026-09-17, #38)

rcbj's direction for the issue was *we are eliminating the list of things this
project does not do*, and the row *Turn a verified presentation into a sign-on*
went with it. What replaced it is deliberately narrow, and each narrowing is a
decision with a reason.

### The door, and why it is here

`/authn/wallet?authn={id}` and `/authn/wallet/wait` are `vc_signin.ts`'s, and
the shape is `kerberos/spnego_authn.ts`'s followed on purpose: a door in
`/authn/*` whose two paths `authn.ts` declares (`WALLET_PATH`,
`WALLET_WAIT_PATH`) and links to from the sign-in screen, reached only with an
`?authn=` naming a pending record, and leaving through `startSession()` and
`completeAuthentication()`. So every protocol that reaches the screen through
`beginAuthentication()` — OAuth/OIDC, SAML 2.0 and 1.1, WS-Federation, the
console, the portal — can be answered by a wallet without being told one
exists. It lives in this directory because what it drives is the Verifier
(`buildVpRequest()` with `signIn`, `transactionFor()`, `saveTransaction()`,
`signInOutcome()`), required at 11–14; `authn.ts` at #8 requires nothing here,
so no slot and no cycle — rule 3e's test answered the way SPNEGO answered it.

**It needs a pending record.** SPNEGO can be used directly and says who you now
are; a wallet sign-in cannot, because the transaction has to be bound to
something the browser started and the record is that something. A door reached
with nothing pending answers `STS-VC-0053`.

### Whom it signs in: rule 3ar, `vc_issued.ts`

**Only a holder-bound SD-JWT VC this realm issued, and only as the directory
entry it was issued for.** The obvious reading — the credential's `sub` is
`urn:uuid:<entryUUID>`, so sign in whoever that names — is wrong, and the
reason is in `vc_issuer.ts`: in development mode the credential endpoint
accepts access tokens it did not issue and reads their claims unverified
(product mode refuses one it cannot verify, and a revoked one, since
2026-09-18 — `presentedIssuerToken()`). A token anybody wrote,
carrying alice's subject, gets a credential signed by this realm, naming
alice, bound to the writer's key. `tests/oid4vp_sign_in.js` 6e–6g issue exactly
that credential and present it.

**A DISOWNED TOKEN IS NOT A VERIFIED ONE (2026-09-17).** A sign-out marks the
session's access tokens revoked, and a token inside its `exp` still verifies.
Until this date `signInSubjectOf()` counted it, so whoever still held a
signed-out person's token could mint a credential and sign that person back in
at `/authn/wallet` — a sign-out undone by the token it was meant to cut off.
In development mode the credential is still ISSUED on a disowned token (the
credential endpoint consults revocation only in product mode, since
2026-09-18); it no longer gets the register row.
`tests/oid4vp_sign_in.js` 6g-ii–6g-iv, and the same test without the check
signs the person in.

So the fact is recorded where it is known: at issuance. `rememberIssued()`
writes a row — keyed by the SHA-256 of the issuer-signed JWT, holding the
subject, the holder key's RFC 7638 thumbprint, the format and the expiry, never
the credential — only when `subjectFromToken()` says the token (a) verified
against this realm's key and was NOT DISOWNED — its `jti` is not marked
revoked (`stats.isRevoked()`) — (b) names a `urn:uuid:` subject, (c) whose entry
exists now and has that subject, and (d) was granted for credential issuance
(one of `VCI_CONFIGS`' scopes or an `openid_credential` authorization detail —
without (d), any access token a client holds for somebody would be convertible
into a way to sign them in). A deferred issuance decides this on the ORIGINAL
request and carries it on the deferred record. **The credential is unchanged**:
nothing a claim in it could say is something any party but this realm, which
holds the register, could check.

`signInOutcome()` then asks, in order: the presentation verified (so the Key
Binding JWT verified against the credential's `cnf` key, for this nonce and this
audience, fresh, over exactly these bytes — `STS-VC-0061`); this realm's key
signed it, not a certificate in `oid4vp.trustedIssuerCertificates`
(`STS-VC-0058`); the register holds it (`STS-VC-0059`); its subject and holder
key agree with the row (`STS-VC-0066`); the subject still names an entry with
that subject (`STS-VC-0060`). The issuance policy is asked by `startSession()`
as at every door (`STS-VC-0064`). **A DISABLED ACCOUNT IS REFUSED THERE TOO (2026-09-17)**:
`startSession()` asks `common/account_state.ts` before anything else, so a
wallet presentation for somebody an administrator disabled — or a SCIM
`active: false` did — signs nobody in. **There is no status list**: the issuer publishes none, and the
register's expiry and `forget()` are the closest thing.

~~**Only `dc+sd-jwt` is asked for**~~ — **reversed in the follow-ups; every
format signs in now**, and the paragraph that was here is the argument for
what each one had to grow: `jwt_vc_json`'s VP JWT had no freshness check and
`ldp_vc`'s derived proof had no holder key at all. See *Every format signs in*
below. The request is always BY REFERENCE (signed, so a wallet can show where
it is presenting) and names this issuer's own credential whatever
`oid4vp.expectedVct` says (frozen on the transaction as `expectedVct` for the
SD-JWT query).

**Another realm's credential** fails twice: its signature does not verify here,
and this realm's partition of the register never held it.

### What the session says

`amr ["pop"]`, `acr "1"` — **unless a key attestation says more, and unless a
second factor follows; see *A wallet is a factor* below.** RFC 8176's `pop` is proof of possession of a key
whose storage is unspecified, which is exactly what is known — a JWK says
nothing about hardware, and the issuer accepts no key attestation — so `hwk` or
`swk` would claim knowledge nobody has, and `user` would claim a presence test
nobody made. One factor, so the button is withheld under `forceMfa` and the door
refuses such a record (`STS-VC-0054`). `authn.ts`'s `methodPhraseFor()` grew a
`pop` branch. The presentation is RECORDED by `startSession()` when the session
is started, and not by the response endpoint as well — two records for one
sign-in is the defect federation and SPNEGO each fixed; a presentation that
signs nobody in is recorded at the response endpoint exactly as before.

### The browser it belongs to

The wallet's `direct_post` is the wallet's request, so the session is minted on
the browser's next collection — `POST /authn-api/wallet/{state}/status`, the
wait page's poll since #574 — and only in the browser that started the sign-in: `sts_wallet_binding` (HttpOnly, SameSite=Lax, one per
browser, reused) is hashed onto the transaction and compared in constant time
(`STS-VC-0055`). A same-device wallet is answered with a `redirect_uri`
carrying a one-time `response_code` (OpenID4VP section 8.2; its hash is kept)
— the wait page, whose runtime collects with it at once — and a collection
carrying one must carry the right one (`STS-VC-0065`). The `redirect_uri`
names a second-factor step's `mfa` too since #574, which the wait page must
name to be admitted. The
transaction lives `oid4vp.signInTtlS` — enforced at the response endpoint too
(`STS-VC-0056`; every other transaction's expiry is as well since 2026-12-22,
`STS-VC-0036`) — and is answered once and finished once (above).

~~**The cross-device relay is not prevented, and says so**~~ — **answered in
the follow-ups**: the plain QR code is the one path it works on, it is OFF by
default in both modes now, and the Digital Credentials API path it was replaced
by cannot be relayed. *The Digital Credentials API* below is the argument.

**A browser holding a DIFFERENT person's session** has it replaced, not joined:
`startSession()`'s `sameIdentity()` decides, as for every door
(`tests/oid4vp_sign_in.js` 5b).

### The pages are routes of the sign-in surface (#574, 2026-10-12)

The wait page had no script, and argued that it needed none: a `<meta>`
refresh was the poll, and the answer was a page this server drew. **The
Digital Credentials API changed that** — a browser API call
(`navigator.credentials.get({ digital: … })`) that no markup, form or link
can make — and it got one script, `/authn/wallet.js`, as the root
`CLAUDE.md`'s exception, with a real submit button for a browser without it
and the `<meta>` refresh moved to a QR page of its own (`?qr=1`), because a
reload throws the browser's credential dialog away.

**Since #574 both pages are routes of the static sign-in surface** (#569:
script is required, and no server-drawn fallback is kept), and the argument
above is the surface's rule rather than an exception:

* **`/authn/wallet` and `/authn/wallet/wait` answer the surface's shell**
  (`authn.signInShell()`, for the pending sign-in's application), and both are
  `ARRIVAL_PATHS`, so a browser arriving there — a second factor's *Use your
  wallet instead*, the portal's *Enrol a wallet*, a same-device wallet's
  return — holds the `sts_session` cookie every act is bound to.
* **The acts are `/authn-api/wallet`'s** (`authn/authn_api.ts` binds them —
  JSON, an Origin of this service, the X-CSRF-Token — and hands each to
  `vc_signin.ts`): `GET /authn-api/wallet` (the start page's view, which
  creates NOTHING: a GET is followed by prefetchers), `POST /authn-api/wallet`
  (the start: the transaction, the binding cookie, `go` to the wait page),
  `GET /authn-api/wallet/{state}` (the wait view, for the browser that started
  it; the record, step and enrolment are the transaction's), `POST
  …/{state}/status` (the collection) and `POST …/{state}/dc-api`.
* **The drawing is `web_vc_signin.ts`'s**: the start page (which starts at
  once and REPLACES itself in the history, so Back does not start a second),
  the wait page, the QR code — drawn in the browser by `common/web_qr.ts`,
  the portal's encoder, from the request's text — and a refusal, whose `view`
  of kind `refused` carries the heading (`headingMessage`), the
  presentation's checks and the ways on, under its sentence — all drawn in
  the page's language since #2006, a check's own name and detail excepted.
* **The poll is the runtime's**: on the QR page every `pollSeconds`, where
  the `<meta>` refresh was (a browser timer, `tests/no_periodic_timers.js`'s
  recorded exception); once at once on a same-device return with its
  `response_code`; and on *Check now*. **The plain wait page does not poll by
  itself**, as it never did: a same-device wallet that comes back opens the
  wait page in its own tab, and a poll in the tab left behind would collect
  the sign-in first and leave the returning tab to say it was already used.
  The poll pauses while the browser's credential dialog is open, so it never
  races the API's answer to finish one sign-in.
* **The client callback is the waiting tab's.** The return tab collects the
  `response_code` and, where a second factor follows, finishes that factor.
  The authorization response then lands in the return tab. That tab does not
  hold the portal's or the console's PKCE record (`sts-portal-signin`,
  `sts-console-signin`, sessionStorage, the tab that called `beginSignIn`).
  It offers the callback on `sts-spa-callback`
  (`SpaClient.handCallbackToStarter()`); the waiting tab loads it and
  redeems the code. A QR poll and the Digital Credentials API finish in the
  tab that started them, which already holds the record, so they do not
  offer it. No ack within a second, and the return tab starts the sign-in
  again. The session the wallet just established accepts that request,
  which is what the Sign in link under the old refusal did.
  `tests/spa_callback_handoff.js`.
* **What a refusal says is JSON** (`{ ok: false, next: 'refused', errors }`,
  English, no code, with `messages` beside `errors` for a
  `refusals.wallet.*` sentence, #2006), and the codes are the ones the pages were marked with.
  `STS-VC-0081` is now an answer sent with nothing in it — the form posted
  without the script is gone.

### The Digital Credentials API (rcbj's decision for the relay)

`vc_verifier.ts`'s `dcApiRequest()` builds a SECOND request for the same
transaction — one nonce, one DCQL query, answered once:

* **`openid4vp-v1-signed`** (Appendix A.1), as `{ request: <JWS> }`: the signed
  form, so the wallet can authenticate this Verifier and — with
  **`expected_origins`** naming this service's origin, which a signed request
  MUST carry (A.2) — refuse the request if a page on another origin hands it
  over. That is the relay, refused at the victim's phone.
* **`response_mode` `dc_api.jwt`** by default: the answer travels through the
  page's script, so it is encrypted (section 8.3) to an ephemeral key made
  for this transaction and published in `client_metadata`.
  * **Since #82 (2026-09-27) there is a key per alg in
    `oid4vp.responseEncryptionKeyAlgs`.** The default puts HPKE-12-KE
    (ML-KEM-1024 + P-384) first and the P-256 ECDH-ES key HAIP requires
    second (#3753). It was X-Wing (HPKE-10-KE) first, rcbj's decision on
    #82, and X-Wing stays selectable. `direct_post.jwt` does the same.
  * The ECDH-ES key keeps the transaction's kid. Every other key's kid is
    that kid plus `.<alg>`, which `transactionKidBase()` strips.
  * `openResponse()` opens a response only with the key its kid names, and
    only by that key's own alg.
  * Each private half lives on the transaction, SEALED under the
    key-encryption key where there is one, and dies with it. The
    cryptography is `common/CLAUDE.md`'s *crypto.js section 4a*.
  `oid4vp.signInDcApiResponseMode` asks for `dc_api` instead, for a wallet
  that cannot encrypt.
* **No `response_uri`, `redirect_uri` or `state`**, which A.2 does not define
  for this API.
* **THE AUDIENCE IS THE ORIGIN.** A.4 fixes it at `origin:<origin>` *even for
  a signed request*, so the Key Binding JWT's `aud`, the VP JWT's `aud` and the
  Data Integrity proof's `domain` are checked against that and not against the
  Client Identifier. A presentation made for the `direct_post` path therefore
  signs nobody in here, which `tests/oid4vp_dc_api.js` holds.

`POST /authn-api/wallet/{state}/dc-api` takes what the page sends (it was the
form POST `/authn/wallet/dc-api` until #574). It is bound as every act on
`/authn-api` is — JSON, an Origin this service answers on, the X-CSRF-Token —
and admitted exactly as the collection is — the binding cookie, the
transaction, the pending record — and then: the `Origin` header must be THE
origin the request named, this service's own (`STS-VC-0074`; another site's
is refused at the door first, `STS-AUTHN-0326`); the
answer must be a `DigitalCredential` in the protocol the request named
(`STS-VC-0073`); an encrypted one is opened with that transaction's key; and
the sign-in is finished IN THAT REQUEST, because it is the browser's own — no
poll, no `response_code`, nothing to collect.

**What is not implemented**: the unsigned and multi-signed request forms
(A.3.1, A.3.2.2) — this door always signs, and an unsigned request carries no
`expected_origins` at all — and `transaction_data`.

### A wallet APP, and a request it can act on (2026-10-12, rcbj: "the goal is to actually have this button be usable")

Until that day **Open your wallet on this device** sent the browser to
`oid4vp.walletUrl` + `oid4vp.walletPresentationPath`, whose defaults were the
embedded debugger's web wallet (`http://localhost:3000/vc-presentation-1.html`)
— an address no person's wallet is — and the request was signed under the
`pre-registered` Client Identifier (`sts-verifier`) and answered by plain
`direct_post`. A wallet that had never heard of this service could open
neither the link nor the request. Four changes, each a default a real wallet
needs, each a setting an operator can move back:

* **THE LINK IS THE SCHEME** (`oid4vp.walletInvocation`): the request by
  reference (`client_id`, `request_uri`, `request_uri_method=get`) under
  `openid4vp://` — OpenID4VP 1.0's scheme for a Verifier that does not know the
  wallet — or `haip-vp://` (OpenID4VC HAIP 1.0 section 5.1, a MAY). SIOPv2's ID
  Token alone stays `siopv2://`. `vc_verifier.ts`'s `walletScheme()` is the one
  place it is decided, and the QR code and a verification start's `requestUri`
  read it too. **No `web` value**: a web wallet is not a scheme. It is offered
  BESIDE the app link (`webWallet` in the wait view) where `oid4vp.walletUrl`
  configures one, and replaces it only where a start NAMED one (`wallet`,
  `tx.signIn.walletNamed`) — the caller's explicit choice. The three wallet
  URL settings are EMPTY by default; `vpWalletFor()` answers `''` with nothing
  configured or named.
* **THE CLIENT IDENTIFIER IS `x509_hash`** (`oid4vp.signInClientIdPrefix`,
  HAIP 1.0 section 5: "the Verifier MUST use" it). It is a sign-in setting and
  not `oid4vp.clientIdPrefix`, which stays `pre-registered` for an
  administrator's verification: changing that default would have moved every
  start and the conformance plans for no reader's benefit. `x509_hash` needs
  no DNS name, so product mode can use it unconfigured (the nameless
  certificate, *The x509 prefixes* below). The certificate is issued before
  the build (`prepareSignedClientId()`), and a certificate or request that
  cannot be made is now a REFUSAL with the builder's code (`unbuildable()`,
  500) — `start()` used to await it unguarded.
* **THE ANSWER IS ENCRYPTED** (`oid4vp.signInResponseMode`, `direct_post.jwt`,
  HAIP section 5.1: "Response encryption MUST be used"), to the keys
  `oid4vp.responseEncryptionKeyAlgs` offers, ECDH-ES P-256 among them. The
  Response URI's response-mode check, which skipped sign-ins, now holds them
  too: a plaintext answer to a sign-in that asked for `direct_post.jwt` is
  `STS-VC-0096`. Never `form_post` (the binding cookie, above).
* **THE PAGE SAYS WHAT TO DO WHEN NOTHING OPENS** (`wallet-no-app`): a link
  under a scheme nothing registered for does nothing at all.

What a real wallet still needs from its operator, and what nothing here can
check without one (`tests/oid4vp_sign_in.js` 2h-iv to 2k-v hold the request):
**the wallet must trust this service's Root** for the `x5c` chain
(`/oid4vp/verifier-certificate`); its DCQL matcher must accept a query whose
`dc+sd-jwt` claims path is the non-disclosable `sub`, beside `jwt_vc_json`
and `mso_mdoc` queries it may not understand (name `ldp_vc` to ask for
bbs-2023; `oid4vp.signInFormats=dc+sd-jwt` narrows the request); and it
must hold a credential THIS realm issued, which
the portal's offer is for (`portal/CLAUDE.md`, `/portal/wallet`).

### Every format signs in

The DCQL query carries one credential query per format in
`oid4vp.signInFormats` and a `credential_sets` saying any ONE of them answers
(section 6.2), so a wallet presents whichever it holds. Each format proves the
holder in its own way, and the guarantee is the same one every time — a FRESH
proof, by the key the credential is bound to, for THIS request's nonce and THIS
audience. The default list is `dc+sd-jwt`, `jwt_vc_json` and `mso_mdoc`;
naming `ldp_vc` asks for bbs-2023 as well (#3486):

| Format | The holder proof | What the register is keyed by |
|---|---|---|
| `dc+sd-jwt` | a Key Binding JWT: `nonce`, `aud`, `iat` within `oid4vp.kbMaxAgeS`, `sd_hash` over exactly the bytes presented | the SHA-256 of the issuer-signed JWT |
| `jwt_vc_json` | a VP JWT signed by the credential's `cnf` key, with `nonce`, `aud` and an `iat` held to the same bound (added here: without it a VP could be kept and replayed for the transaction's whole life) | the SHA-256 of the embedded credential JWT |
| `ldp_vc` | a W3C `VerifiablePresentation` whose Data Integrity proof (`challenge` = the nonce, `domain` = the audience, B.1.3.2.5) is made by the `did:jwk` the credential names as its subject | the HOLDER KEY and the person |

**`ldp_vc` IS THE ONE THAT NEEDED A DESIGN.** A bbs-2023 derived proof is
unlinkable to the credential by design and has no holder secret at all: anyone
holding the base credential can derive one, and it binds the nonce and nothing
about who derived it. So the sign-in asks for a presentation AROUND it, and
three of the credential's own statements with it — the subject (the holder's
`did:jwk`), the `issuer` and the validity window:

* the derived proof says THIS REALM SIGNED a credential whose subject is that
  `did:jwk` (the BBS key is the service's, one for every realm, which is why
  the `issuer` statement is what tells two realms apart);
* the Data Integrity proof says the presenter HOLDS that key;
* the register's row for that key and that person says this realm issued it on
  a verified token, and the `(validFrom, validUntil)` pair says WHICH
  credential of that person's it is — which is what a revocation needs, since
  nothing in the proof itself identifies one.

A holder key recorded for two people signs nobody in (`STS-VC-0066`): the proof
shows the key and the key names both. A key no cryptosuite covers — RSA,
secp256k1, Ed448, a composite — is refused AT ISSUANCE (`STS-VC-0080`), because
a credential bound to it could never be presented.

**The bar door still accepts a bare derived proof**, and its query now says so
(`require_cryptographic_holder_binding: false`): that door admits nobody, so a
proof that binds only the nonce is a fair thing to let it verify.

**POST-QUANTUM, ON BOTH SIDES.** The issuer signature and every holder proof
are checked asynchronously now, so `oid4vci.credentialSigningAlgorithm` may
name ML-DSA, SLH-DSA or a composite and the Verifier accepts the result as this
realm's (`verifyIssuerSignatureAsync()` finds the realm's AKP key by `alg` and
`kid` and hands the check to the worker pool); a holder may bind a credential
to an ML-DSA-44 key and prove a Key Binding JWT, a VP JWT or — through
`mldsa44-jcs-2024` — a Data Integrity proof with it; and since 2026-09-22 an
SLH-DSA-SHA2-128s key through `slhdsa128-jcs-2024`, the draft's other JCS suite
for an algorithm this service holds (its FALCON-512 and SQIsign-I suites have
multicodec codes the draft itself calls preliminary and unregistered). A
trusted issuer CERTIFICATE with a post-quantum key verifies too since #657
(*POST-QUANTUM REQUEST OBJECTS, TRUSTED ISSUERS AND THE WALLET COMPATIBILITY
MODE*, below); this sentence said node could not read one. What is NOT
possible: an ldp_vc holder key of any other post-quantum kind, because no
cryptosuite defines one.

### What the reports read off this family (#1021, 2026-10-27)

rcbj asked how many people hold credentials from a web wallet, from a
native wallet, and self-issued subjects from either, by algorithm; the
reports application's `credentialHolders` source answers it
(`report/CLAUDE.md`), and this family records three things for it,
each where the fact is known:

* **`Issued.holderAlg`** — the holder key's algorithm as
  `Credentials.keyAlgorithm()` names a passkey's (ES256, EdDSA,
  ML-DSA-65), read off the holder JWK at `rememberIssued()`.
* **`Issued.channel`** — `VcIssuer.channelOf(req)`: `web` when the
  credential (or deferred) request carried a browser `Origin` header, `app`
  otherwise. A browser must send one on a cross-origin POST and a native
  wallet sends none; nothing the wallet says about itself is read, and
  the value is a note for the reports, never a gate.
* **A self-issued value's `keyAlg`** — `verifyIdToken()` answers the
  proof's header `alg`; the sign-in's enrolment hands it to `enrol()` as
  `options.keyAlg`, kept on the value beside `location`. A did:jwk and a
  did:key spell their key; this is for the did:web and the thumbprint,
  which do not.

A row or value written before carries none of the three, and the report
says nothing for it rather than something wrong.

### A wallet is a factor

A presentation proves possession of one key, and #38 answered that by
WITHHOLDING the wallet from any request that demanded two factors. The
follow-ups answer it properly, and `authn/CLAUDE.md` carries the mechanics:

* **a wallet, then a second factor** — `authn.beginSecondFactorAfterWallet()`
  is asked once a presentation has named somebody, and draws their
  authenticator app, their security key or their PASSWORD
  (`/authn/password-factor`, new, no script); the session then says
  `amr ["pop","otp"]` (or `"pwd"`, or `"hwk"`) and `acr "mfa"`;
* **a password, then a wallet** — every second-factor screen carries a *Use
  your wallet instead* link, `/authn/wallet?mfa=<step>`, and
  `authn.finishWithWallet()` finishes the step for a credential issued to THE
  SAME PERSON and refuses anybody else's (`STS-VC-0084`);
* **two factors in one act** — where the issuer verified a KEY ATTESTATION
  (OpenID4VCI Appendix D) saying the key storage resists Moderate attack
  potential, the session adds `hwk`; where the USER AUTHENTICATION guarding
  the key is attested too, it adds `mfa` and `acr` is `"mfa"`, because the
  wallet asked the person for something they know or are before it would sign.
  Nothing a presentation says about itself is believed: only what the issuer
  recorded at issuance (`vc_issued.ts`'s row).

`oid4vci.keyAttestationRequired` requires an attestation of every proof and
advertises it (`key_attestations_required`); `oid4vci.keyAttestationTrusted‑
Certificates` is who may sign one. The `attestation` proof type (Appendix F.3)
is accepted as well as the `jwt` proof's `key_attestation` header.

### Disowned: what stops a credential signing in

Three acts, all of them read through `vc_issued.disownedFact()` (and
`disownedReason()`, its sentence):

* an administrator's GLOBAL sign-out — `/admin/logout`, `/admin-api/logout` —
  or the `wallet-credential` row ticked on `/logout` (`logout/CLAUDE.md`). It
  stamps the row, and every credential issued up to that instant stops
  signing in; one issued AFTER, on a fresh token, signs in again. The
  person's own Global logout on `/logout` leaves the credential, and the DID
  it is bound to, valid;
* an administrator's revocation of the credential on `/admin/tokens` (the
  issued register's own mark, read by handle, so a restore undoes it);
* a status-list entry that is not VALID — set by either of those, or by
  `/admin/vc/monitor` (Monitoring → Verifiable Credentials);
* its holder's Remove on `/portal/wallet` (#661), of one copy or of every
  copy of one issuance (#670): `removeForSubject()` stamps each copy
  removed, sets its entry INVALID and revokes its register row.

**A refusal says WHICH act, WHEN, and what to do (#653).** It once said only
"Token Status List index 48658 is INVALID", and a person could not tell that
their own earlier global sign-out had done it. `disownedFact()` answers
`{ kind, reason, at, via, reissue }`, with `at` read from the act's own
record: the row's `disownedAt`, the copy's `removedAt`, the issued
register's mark, or the status list's last change (`vc_status.changeOf()`,
counted only when it set the status that is read now). Two places use it:

* `vc_verifier.ts`'s `statusCheck()` asks it of a JOSE credential this realm
  signed whose status refused it, one lookup by digest, and appends
  `— why: <reason>` to the *Credential status* check. An `ldp_vc`'s row is
  found by its holder key, which only a sign-in does (`signInOutcome()`), so
  its reason reaches the wallet from the sign-in outcome's `disowned`;
* `signInOutcome()`'s STS-VC-0071 carries the fact as `disowned`. The
  `/oid4vp/response` refusal ends with `Get a new credential issued at
  <base>/portal/wallet`, and the browser's refused view carries `reissue:
  '/portal/wallet'`, which `web_vc_signin.ts` draws as a link.

`reissue` is false for a SUSPENSION alone, because an administrator may lift
it and a new credential would not explain it. A batch's copies are rows of
their own, and a global sign-out stamps each, so every copy gives the same
answer. The `/oid4vp/response` refusal is a protocol answer and stays
English; the wallet page's refusals are catalog sentences (#2006).

**An ordinary session sign-out disowns nothing.** `/oauth2/logout`, SAML Single
Logout, `wsignout1.0` and the console's and portal's Sign out end one session
through `authn.dropSession()`, which never reaches this register: a person who
signs out of an application signs back in with the wallet they hold.

**And the issuance-time check is the other half** (`signInSubjectOf()`): a
credential minted on a DISOWNED access token gets no register row at all, so a
sign-out cannot be undone by the token it was meant to cut off.

### The status lists

`vc_status.ts` publishes them and `vc_status_codec.ts` encodes them:

* **Token Status List** (draft-ietf-oauth-status-list-21) for the JOSE
  formats, at `/oid4vci/status-lists/1` — `application/statuslist+jwt`, or
  `application/statuslist+cwt` (a COSE_Sign1, not CWT-tagged) when `Accept`
  asks for it — two bits per credential, with `ttl` and `exp`, and an
  aggregation endpoint at `/oid4vci/status-lists`. `?time=` answers 501: no
  historical lists are kept.
* **W3C Bitstring Status List** for the W3C formats, one list per purpose at
  `/oid4vci/status-lists/bitstring/{revocation,suspension}`, each a
  `BitstringStatusListCredential` secured as `application/vc+jwt`, 131,072
  entries (the specification's minimum) — **or, since #197, as JSON-LD with
  an `eddsa-rdfc-2022` proof** by the realm's Ed25519 key, issued as its
  did:key, when `Accept` asks for JSON-LD or JSON and not the JWT first
  (`bitstringFormFor()`): a verifier of embedded-proof credentials reads
  JSON, not a JWT string, and the W3C suite reads the list exactly so. The
  JWT stays the default.

**ONE INDEX PER CREDENTIAL, THE SAME IN EVERY LIST**, taken at random (the
draft's linkability guidance) through a cluster claim, and free again when the
credential expires. **A bit is COMPUTED**, never stored twice: the entry's own
status, or INVALID because the issued register's mark says an administrator
revoked it — so `/admin/tokens`, `/admin/vc/monitor`, an administrator's
global sign-out and the sign-in door cannot disagree. The person's own
Global logout on `/logout` sets no bit.

**INVALID IS FINAL ON EVERY NODE (#1590).** An entry is one row every node
and cell holds a copy of, and `setStatus()` can only read its own. Until the
merge below, a suspension or a reinstatement made at another node at the same
moment could be written over a revocation. Three parts:

* **The merge** (`VcStatus.mergeEntries()`, at the save and at the apply):
  INVALID wins whoever says it; otherwise the copy that counts more changes
  (`gen`, never a clock) does, and the latest expiry is kept. A copy of
  another allocation of the index is another credential, and the later one
  is kept — **but if the earlier one was revoked and still lives, the index
  reads INVALID until it expires** (`earlier`, logged `STS-VC-0199`): one
  index given to two live credentials happens only when cells or builds
  allocated apart, and a verifier cannot tell the two apart. `earlier` is
  kept per allocation, so the merge stays the same in any order.
* **The doors** (`changeStatus()`: the management API, which the console
  uses, and the VC API): a suspension or reinstatement claims its step from
  one status to the next, so of two made at once one answers 409
  `STS-VC-0197`, or 503 `STS-VC-0198` when the claim store cannot be asked.
  **A revocation is never refused for either.** One that meets a
  reinstatement which was first follows it: both answer 200 and the
  credential ends revoked. The holder's removal and an administrator's
  sign-out only ever revoke, and call `setStatus()`. No job changes a status.
  A revocation of a revoked credential succeeds and changes nothing.
* **A revocation in the issued register comes FIRST** (`statusOf()`, the
  lists and `counts()`): a credential revoked there and suspended reads
  INVALID, not SUSPENDED, so a verifier reading only the revocation bits
  finds it; and the doors refuse to suspend or reinstate it (`revoked`).
* **A rollback** undoes a suspension or a reinstatement and gives its claim
  back. A revocation stands.

**The lists follow the merged entry**: each is computed from this process's
copy when it is asked for, and a signed one is served again only while the
bytes are the same. A verifier may keep the list it has for
`oid4vci.statusListTtlS` (300 s by default) from when it was fetched.

**AN ENTRY LASTS AS LONG AS ITS CREDENTIAL** (#1590). It was given the
plain `oid4vci.credentialLifetimeS` whatever the format, so an mdoc
(`oid4vci.mdocValidityDays`, a year) outlived its entry by eleven months and
a JWT (whose `exp` is rounded up to the hour) by up to an hour; once the
entry was ejected the list said VALID for a revoked credential, and the
index could be given to another one. `VcIssuer.statusExpiryFor()` gives each
format's own expiry and a minute for the signing, and `attach()` raises it to
what was signed. **An entry made before reads the same**: `liveUntil()`
takes an mdoc's validity from its allocation and a JWT's expiry rounded up to
the hour, so every entry still held at the upgrade lasts as long as its
credential; only one already ejected is lost (the release note says what an
operator does then). An mdoc's comes from the setting as it is now, so
lowering `oid4vci.mdocValidityDays` shortens the entries made before; a
JWT's gets an hour past its rounded hour, because its `exp` was taken a
moment after the entry's expiry and can round to the next hour.
**A credential with no end has an entry with none** (`expiresAt: 0`): the VC
API's credential with no `validUntil` never expires, and its revocation must
not lapse either. Its document is never given a `validUntil`, which would
change what the caller asked to have signed. Each holds one of the list's
131,072 indexes for good (`STS-VC-0075` when none is free), and the issued
register keeps it for good too, within `MAX_ISSUED`.

**An index, and a change of its status, are claimed in the GLOBAL tier**
(`persistence/tiers.js`), as the entries are: the index claim was the cell's,
so two cells could give one index to two credentials inside the replication
delay. The claim lasts as long as the credential, at most 30 days, which is
the longest a claim can; after that the entry itself keeps the index taken.
**So allocating an index needs the global tier's claim store**: a cell that
cannot reach it issues no credential with a status (`STS-VC-0075`).

**During an upgrade** a node on an older build writes its own copy whole. A
node that holds the revocation keeps it and puts it back with its next write
of that entry, so a revocation is final once every node is upgraded.

**The Verifier CONSULTS it** for every presentation that otherwise verified
(section 8.3's order): a credential this realm signed is read from this realm's
own entries; one a TRUSTED FOREIGN issuer signed has its list fetched through
`federation/federation_http.ts`'s `fetchPublished()` — the fourth outbound
exception, argued in the root `CLAUDE.md` — verified against the same
certificate that verified the credential, and cached for its `ttl` (bounded by
`oid4vp.statusListMaxCacheS`). **What is cached is a VERDICT, so it is kept per
realm, verifying key (or an mdoc's anchors) and status purpose as well as
address** (2026-12-22, `fetchList()`): by address alone, one issuer's list
answered for another's credential, and a failure under one issuer's key
refused the owner's (`tests/vc_status_cache.js`). A list that cannot be
fetched or verified means
NO STATEMENT CAN BE MADE, and the credential is refused (`STS-VC-0072`) rather
than let through.

**A CREDENTIAL WITH NO REFERENCE AT ALL IS A POLICY QUESTION, AND THE ANSWER
IS NO (#165, 2026-09-23).** Section 8.3 of the Token Status List draft starts
from "the existence of a `status` claim" and leaves its absence to the relying
party; the Bitstring Status List says nothing about a missing
`credentialStatus`. Until #165 a FOREIGN credential with none was accepted, and
— the worse half — an `ldp_vc` whose derived proof did not disclose its
`credentialStatus` returned from `statusCheck()` before anything was asked, so
a revoked `ldp_vc` of THIS realm passed the bar door by withholding its entry.
Now:

* `oid4vp.requireStatusReference` — `all` (default, both modes), `own-only`,
  `off` — read through `mode.valueInForce()`; `off` is development only
  (`mode.acceptsCredentialsWithoutStatus()`, the `onlyWhile` marker with
  `onlyWhileValues: ['off']`, because `own-only` is allowed in product). A
  foreign credential with no reference is refused under `all`
  (`STS-VC-0088`, from `checkPresented()`); one of this realm's with none
  is refused under anything but `off`.
* `oid4vp.statusOptionalIssuers` exempts one trusted issuer by the SHA-256
  thumbprint of the CERTIFICATE that verified the credential (any of
  `certificateThumbprint()`'s three spellings) — not by `iss`, which the
  credential asserts about itself. It covers a MISSING reference only.
* The bar door's `ldp_vc` DCQL query asks for `credentialStatus`
  (`vc_verifier_config.ts`), and a presentation that did not disclose it is
  refused (`STS-VC-0089`) unless the rule is `off`. A bbs-2023 proof cannot
  tell "absent" from "withheld", and every `ldp_vc` issued here carries the
  entries, so the Verifier asks and refuses. **The sign-in door keeps its
  exception**: it asks for the entry too, and reads that credential's status
  from the register (`disownedReason()`) whether or not it was disclosed.

The response endpoint marks the refusal with `verified.statusErrorCode`
(0088, 0089, or 0072 for a status that is not VALID or cannot be read).

**THE CONSOLE'S COUNTS AND PAGE COME FROM AN INDEX (2026-10-22, #820).**
`entries` is indexed: a status that is not VALID (`s:<value>`), the
issued-register row an entry is for (`a:<key>`), and the UTC day it was
allocated (`d:<day>`) and expires (`x:<day>`). `counts()` reads the live
count from the store's size less the held entries past their expiry (the
`x:` days of the last week; `caches.eject-expired` removes older ones),
SUSPENDED and explicit INVALID from `s:`, and the register's revocations
(`stats.revokedArtifactKeys()`) joined through `a:`. `newestRows(offset,
limit)` walks the allocation days back from today until the page is full.
So `summary(req, page)` and Monitoring → Verifiable Credentials build only
the page's rows, where they built and sorted every live entry. **A change
writes a COPY** (`setStatus()`, `attach()`): the partition re-files a row on
`set`, and a row mutated in place stays filed under its old values.
`tests/console_tokens_metrics_scale.js` section V.

### Settings

`oid4vp.signIn` (on), `oid4vp.signInTtlS` (300), `oid4vp.signInPollS` (3),
`oid4vp.signInCrossDevice` (**OFF**, in both modes: the relayable path),
`oid4vp.signInFormats` (all three), `oid4vp.signInDcApiResponseMode`
(`dc_api.jwt`), `oid4vp.signInClientIdPrefix` (`x509_hash`),
`oid4vp.signInResponseMode` (`direct_post.jwt`), `oid4vp.walletInvocation`
(`openid4vp`), `oid4vp.walletUrl` and `oid4vp.walletPresentationPath`
(empty), `oid4vp.statusListMaxCacheS` (3600),
`oid4vp.requireStatusReference` (`all`; `off` development only) and
`oid4vp.statusOptionalIssuers` (empty) — group OID4VP; and
`oid4vci.statusListTtlS` (300), `oid4vci.statusListLifetimeS` (86400),
`oid4vci.keyAttestationRequired` (off) and
`oid4vci.keyAttestationTrustedCertificates` (empty) — group OID4VCI. (A key
attestation's `x5c` leaf is trusted only through `pki.verifyIssuedDirectly()`
since #201 — issued directly by a trusted attester AND the two-certificate path
holding RFC 5280, where it was `checkIssued()` and a signature: an expired leaf,
a CA as the leaf or an unimplemented critical extension vouched for the key.) So
`/admin/oid4vp`, `/admin/oid4vci` and `/admin-api/config` carry them, and
`/admin/vc/monitor` is where the lists themselves are read and changed. **On by default in both modes**: the screen
offers every mechanism the service supports, and this one signs in only an
entry this realm issued a credential for on a token it verified — in product
mode, a token from a person who signed in with a verified credential of their
own, since the offer page is gated there.

### Logout and signals

Nothing new: the session is an `authn.ts` session, so `/logout`,
`/admin/sessions` and CAEP see it as they see every other
(`logout/CLAUDE.md`). `tests/oid4vp_sign_in.js` 3f checks the live-session
list.

### What has no test

**A native wallet IS run since #694 (2026-11-04)**:
`tests/protocol/sts_oid4vc_wallet.js` drives rcbj/oid4vc-wallet from its
command line — a portal offer accepted, an OpenID4VP sign-in approved and
refused, the JWK thumbprint, `did:jwk`, `did:key` and a wallet-custody
did:web (#1291) enrolled and signing in, a removed subject and a revoked
credential refused (`tests/CLAUDE.md` has the row). **What it cannot
reach**, because the wallet does not do it: an offer by reference (the QR
code), deferred issuance, the Digital Credentials API, a `jwt_vc_json` or
`ldp_vc` presentation, and DID holder binding (its key proofs carry a
`jwk`).

**The parent project's wallet has not been RUN against this door**, and cannot
be from here: its presentation code (`client/src/sd_jwt_vp.js`,
`vc_presentation_*.js`) is not among the files vendored into `tests/protocol/`,
so nothing in this repository can load it. What IS held
(`tests/oid4vp_sign_in_formats.js` section 5) is its SHAPES, built with the
vendored `tests/protocol/jws.js` that wallet signs with: its Key Binding JWT
and its VP JWT sign in, and its `ldp_vc` envelope — a bare derived proof — is
refused by name. Three things that wallet would need before it could drive
this door are recorded here rather than guessed at: it reads only the FIRST
DCQL credential query (so it answers the first format
`oid4vp.signInFormats` names), it signs with ES256 only, and it speaks only
`direct_post` — no Digital Credentials API, and no `ldp_vc` holder proof.

---

## 3ba. `siop.ts`: SIOPv2, THE RELYING PARTY'S HALF (#129, 2026-09-23)

rcbj's four answers: **the relying party only** (this service is never the
Self-Issued OP); a self-issued subject — a DID or an RFC 9278 JWK thumbprint
URI — is **ENROLLED on the person's entry** (`stsSelfIssuedSubject`, withheld
from LDAP reads), by the person or by an administrator; **an unenrolled
subject is refused in BOTH modes**, so there is no `mode.js` predicate; and a
signed request may use **all four Client Identifier prefixes** — six since
#230 added `x509_san_dns` and `x509_hash` (the section below).

* **The person enrols by PROVING the key.** `/portal/self-issued`'s *Enrol a
  wallet* is `/authn/wallet?siop=1&enrol=1`: `vc_signin.ts` starts a SIOPv2
  transaction for the person the browser's sign-on session names
  (`tx.signIn.enrol`), `vc_verifier.ts`'s `answerSelfIssued()` accepts any
  VERIFIED subject for it, and `finish()` enrols it (`siop.enrol()` refuses one
  held by somebody else) and goes back to the portal — no session is started.
  A pasted DID could be somebody else's; a proved one cannot. The admin door
  enrols by value (Admin Write), as it creates any other credential.
* **An enrolment records WHERE THE KEY CAME FROM** (2026-10-20, rcbj on
  `/portal/self-issued`): `location: { kind, value }` on the value.
  `vc_signin.ts`'s `locationOf(tx)` reads it off the transaction the proof
  answered — `dc_api` (the origin asked for) where the answer came that
  way; `web` (the CONFIGURED `walletUrl`, never what a wallet said) where
  the first fetch of the Request Object came by the web wallet's link;
  otherwise `app`, named by the product tokens of that fetch's User-Agent
  (`siop.reportedName()`: printable ASCII, no comments, at most 80
  characters; `''` where nothing usable came). An administrator's value is
  `admin`. **How the web link is told apart**: `waitView()`'s web-wallet
  links carry `?via=web` on the `request_uri`, and the `GET
  /oid4vp/request/:id` handler records `tx.signIn.fetchedBy` from it
  (`noteFetch()`, first fetch wins, nothing written on a re-fetch) and
  answers exactly what it answers without it — the id is the path's, the
  Request Object carries no `request_uri`, and nothing compares one. The
  scheme link and the QR code carry no marker. Proving a subject again
  writes the location afresh; `enrol()` checks it (`siop.locationOf()`)
  whoever passes it.
* **`answerSelfIssued()` is one handler for `direct_post` and `form_post`**:
  the body is the same form either way; only the reply differs. A sign-in is
  always `direct_post`, because its binding cookie is SameSite=Lax and a form
  posted from the wallet's page would not carry it. With `vp_token id_token`
  the ID Token's key must be the presentation's holder key
  (`siop.sameHolder()`), and the person is the credential's.
* **A did:web is fetched only when it is enrolled** (`didKey()` asks
  `ownerOf()` first): it is the presenter's kind of URL, and the enrolment is
  what makes it the person's or the administrator's — `federation/CLAUDE.md`'s
  list of URLs this service dials carries it (the twelfth row; the
  nineteenth since #693, below).
* **The prefixes live in `signedClientId()`**: the DID URL `kid`
  (`helpers.signJwt()`'s `kidDid`), the Verifier Attestation in the `jwt`
  header (a configured one is checked against this realm's key and refused
  with `STS-VC-0092` rather than sent), and the realm's Entity Identifier
  for `openid_federation:`. **The Entity Configuration moved to `oidfed/` on
  2026-09-23 (#132)**, when the realm became a federation entity in every
  role: `vc_verifier.ts` now contributes only its entity type,
  `federationVerifierMetadata()` — the `openid_credential_verifier` metadata
  naming the request-signing key, a PROTOCOL key, never the Federation Entity
  Key (`oidfed/CLAUDE.md`).
* **Not built, by argument**: the `fragment` response mode (a Verifier
  chooses its mode, and a fragment needs a script on a page here) and dynamic
  discovery of a Self-Issued OP (the static `siopv2:` configuration).
* **A did:web this realm publishes for the person (#1291)** is enrolled
  here too, with provenance `wallet`, `realm` or `issued`, and resolved from
  the realm's own history rather than fetched — *A PERSON'S PUBLISHED
  did:web*, below.

### #693's four prerequisites (2026-10-20, rcbj: "Do all that")

The review on #693 found four things to fix before a DID is released in a
claim or bound to a credential (phase 2). All four are built:

1. **A did:web's key is PINNED.** `siop.ts` fetched `did.json` on every
   sign-in with no memory of what it said, so whoever controlled the host
   later — a new owner, a hijacked domain — held the sign-in key, and nothing
   noticed. Each did:web value now carries `pinnedKeys`, RFC 7638 SHA-256
   thumbprints: by proof, the key that signed the enrolment's ID Token; by
   value, every `authentication` method with a `publicKeyJwk` the document
   named WHEN the administrator enrolled it. **By value fetches then, and a
   document that cannot be fetched or names no such key is REFUSED
   (`STS-ADMIN-0871`)** rather than enrolled unpinned — the choice the review
   left open; an unpinned did:web is exactly what this removed, and an
   administrator who can name a DID can name one whose host answers. A later
   token whose key the pin does not name is refused in BOTH modes
   (`STS-VC-0126`, audited `siop.key.refused`), and the person re-enrols by
   a fresh proof. `did:jwk`, `did:key` and thumbprints are their key and pin
   nothing. **A value from before #693 has no pin**:
   `mode.pinsSelfIssuedKeysOnFirstUse()` (REQUIREMENTS `siop-did-web-pin`) —
   development pins the key it signs in with (trust on first use, a log line
   and `siop.key.pinned`; `STS-VC-0129` if the write fails, the sign-in
   standing), product refuses (`STS-VC-0127`, audited). Since the admin path
   is now `async` (`siop.enrolByValue()`), `usersAction()` returns a promise
   for that one act and `/admin-api`'s users handler waits for a thenable
   (`STS-API-0136` if it rejects, which it is written not to).
2. **PROVENANCE.** Each value says `proof: 'wallet'` (the person proved it,
   with `provedAt`) or `'admin'` (by value, unproven). A value from before
   #693 is read as `wallet` when its `by` is the self path's `self (SIOPv2)`
   and `admin` otherwise — conservative, so nothing unproven is ever read as
   proved. `list()` fills it in, `/admin/users`, `/admin-api` and
   `/portal/self-issued` show it, and **`siop.provenSubjectsOf(username):
   Json[]`** — the proved rows only — is what phase 2's claim and binding
   read. A sign-in reads neither: an administrator's entry signs in as it
   always did.
3. **A did:web can be enrolled BY PROOF.** `didKey()` refused an unenrolled
   did:web, so only an administrator could add one. Now
   `verifyIdToken(token, { clientId, nonce, enrolment })` resolves one inside
   a person's own enrolment transaction (`vc_verifier.ts`'s
   `answerSelfIssued()` passes `enrolment` only for `tx.signIn.enrol`, never
   with a `vp_token`), and **only after every check that needs no key has
   passed** — `iss === sub`, the DID's syntax, then `aud`, `nonce`, `exp` and
   `iat`, which are now judged BEFORE the key and still reported after it —
   so a token for another transaction, a replay or a stale one dials
   nothing. **One fetch per transaction** (`mayDial()`, its mark written
   through the store before the fetch); a second, or a failed fetch, is
   `STS-VC-0128`. That rule applies to every did:web fetch, not just an
   enrolment's: an enrolled did:web is no longer fetched for a token whose
   other checks failed. The enrolment is not held to a pin — it is where the
   pin is made — and **proving a subject already yours proves it again**
   (`again`, CAEP `update`): the re-pin flow, and how an administrator's
   entry becomes a proved one. `federation/CLAUDE.md`'s nineteenth row is the
   argument for the new dial.
4. **The wallet enrolment is AUDITED**: `portal.siop.enrol` from
   `vc_signin.ts`'s enrol branch, the removal's shape — success, or failure
   with the code (`STS-VC-0094` refused by `siop.enrol()`, or the
   transaction's own code when the proof did not verify).

`tests/siop.js` holds the library and the request builder in process —
since #693 also the pin, provenance, the per-mode legacy rule, the
enrolment-only fetch, the internal-address refusal in product and the
by-value refusals (sections 5, 8-11); `tests/protocol/sts_siop.js` (local)
drives the sign-in, both enrolments, the refusals and the bar door's
`form_post` over HTTP, and the provenance and the enrolment's audit row.
**A did:web enrolled by proof end to end over HTTP is
`tests/protocol/sts_siop_did_web.js`** (local, `testPeer: true`, 2026-11-03):
it had no https document host on the service's network, and a did:web must
be https (`didWebUrl()`), until the test peer grew a `did` role
(`tests/peer/peer_did.js`) that publishes the document the job hands it and
records every fetch. It holds the one fetch per enrolment, the pin, a token
failing its other checks dialling nothing, the sign-in, a rotated key
refused under the pin, the re-proof, a withdrawn document, and product
never dialling the peer's private address. With no peer (an AWS target) it
is skipped; `tests/siop.js` keeps the stubbed and internal-address halves.

### #693's phase 2: the preferred DID and the `did` claim (2026-10-20)

* **ONE PREFERRED DID, AND ONLY A PROVED ONE.** `siop.setPreferred(username,
  subject)` marks one value `preferred: true` and clears it from every
  other ('' clears all); `siop.preferredSubjectOf(username)` is the one
  reader. It refuses a subject enrolled by value (`not-proved`), a JWK
  thumbprint (`not-a-did` — it names a key, and a claim called `did`
  carrying one would say something false) and one not enrolled. **`list()`
  reads `preferred` as false on any row that is not `proof: 'wallet'`**,
  whoever wrote it, so a hand-edited entry cannot make an administrator's
  value releasable. The mark lives ON the existing JSON value rather than in
  a second attribute, so removing the subject removes it and the one-writer
  rule (`enrol()`, `remove()`, now `setPreferred()`) holds. **Proving the
  subject again keeps the mark** (`enrol()` carries it across a re-proof):
  re-pinning a did:web is not a change of mind. Setting the mark sends no
  CAEP event — it changes nothing that signs anybody in.
* **Two doors, the portal's rule and rule 7**: `/portal/self-issued`'s POST
  takes `action: prefer | unprefer` beside `remove` (the identity is the
  token's; `STS-PORTAL-0615`, audited `portal.siop.prefer`), and the
  console's users page and `POST /admin-api/users/set-preferred-self-issued-subject`
  are one act (`STS-ADMIN-0872`, audited `admin.siop.preferred`; an absent
  `subject` clears).
* **What releases it is `oauth-oidc/did_claim.ts`** — the scope, the
  consent, the pairwise rule and the rest are argued in
  `oauth-oidc/CLAUDE.md` (*The `did` claim*). It reaches this library
  LAZILY, at the decision.
* **Holder binding** (the other half of phase 2) reads
  `provenSubjectsOf()` too; it is built separately.

`tests/did_claim.js` holds both doors, the refusals, the by-value row's own
`preferred` ignored, the re-proof and the removal in process.

### #693 phase 2b: the person's proven DID as the holder (2026-10-20)

The review's second row: a credential bound to a DID the person PROVED,
for `did:jwk` and `did:key` only. Four pieces:

1. **A KEY PROOF BY DID** (`vc_issuer.ts`, `verifyProofJwt()` and
   `proofKeyOfKid()`). OpenID4VCI 1.0 Appendix F.1 lets a `jwt` proof name its
   key with `kid`: "If the Credential shall be bound to a DID, the kid refers
   to a DID URL which identifies a particular key in the DID Document". It also
   says that each of `kid`, `jwk` and `x5c` "MUST NOT be present if" another
   is, so `jwk` with `kid` is refused (`STS-VC-0140`). The `kid` has to be a
   DID URL with a fragment naming a did:jwk or did:key method (`STS-VC-0141`).
   It is resolved by `vc_did_resolver.ts`, from the identifier and with no
   fetch, and only once the typ, alg, aud, iat and c_nonce checks have passed.
   The method has to be in the document's `authentication` (`STS-VC-0144`).
   **The specification names no relationship**, and `authentication` is DID
   Core section 5.3.1's for proving control, which is what a proof of
   possession does. That choice also refuses a did:jwk whose key says
   `use: "enc"`. A did:web `kid` is refused outright (`STS-VC-0142`). A
   configuration bound to a KEY binds to the key a `kid` names in the same
   way as to a `jwk`, so nothing about it changed.
2. **THE BINDING IS OPT-IN PER CONFIGURATION**: `oid4vci.didHolderBinding`, a
   `csv` row whose closed set is `vc_configs.ts`'s ids (`OID4VCI_CONFIG_IDS`,
   held equal by `tests/closed_setting_values.js`), empty by default.
   `vciHolderBindingOf(id)` answers `key` or `did`. It is a setting rather
   than a field of `VCI_CONFIGS` because the configurations are constants and
   the realm's choice is configuration, which gives the console and
   `/admin-api` parity for free (rule 7). For a `did` configuration,
   `didBindingRefusal()` runs at the request, before the c_nonce is spent, and
   again when a deferred one is collected. Every proof must name a DID
   (`STS-VC-0145`, which also covers the `attestation` proof type). The person
   is `signInSubjectOf()`'s VERIFIED subject (`STS-VC-0146`): a development
   token this realm did not verify could name anybody, and `holderNameFrom()`
   reads one unverified. Their account must not be disabled (`STS-VC-0147`).
   Each DID must be in `siop.provenSubjectsOf()`: one enrolled for nobody,
   never or since removed, is `STS-VC-0148`; one an administrator enrolled by
   value is `STS-VC-0149`; and somebody else's is `STS-VC-0150`. **`siop.ts`
   is unchanged**: the issuer reads it, lazily, through its deps. The codes
   start at 0140 so that the DID claim (phase 2a), built beside this one,
   could take the numbers after 0129.
3. **WHAT THE CREDENTIAL CARRIES.**
   * `dc+sd-jwt`: `cnf: { kid: <DID URL> }`, which is RFC 7800 section 3.4's
     `kid` confirmation method. SD-JWT VC's `cnf` is "as defined in
     [RFC7800]", with a JWK only RECOMMENDED. `sub` is unchanged because
     SD-JWT VC says "There is no requirement for a binding to exist between
     sub and cnf claims".
   * `jwt_vc_json`: `credentialSubject.id` and `sub` are the DID, since
     VCDM 1.1's JWT encoding has `sub` represent `credentialSubject.id`, and
     `cnf.kid` is the DID URL.
   * `ldp_vc`: `credentialSubject.id` is the DID. For a did:jwk that is what
     it always was.
   The metadata's `cryptographic_binding_methods_supported` is
   `["did:jwk","did:key"]`, set after the DID variants clone their sibling,
   because the binding is each configuration's own. `proof_types_supported`
   is unchanged. The issued register keeps the DID as `holderDid` in every
   format. **The Verifier reads `cnf.kid` and a did:key subject**
   (`cnfKeyOf()`, `ldpFacts()`), only for did:jwk and did:key and never by a
   fetch, so a DID-bound credential signs in like any other. The sign-in
   compares a JOSE credential's `sub` with the register row, and accepts the
   `holderDid` recorded for that credential as well as the person's subject,
   because a DID-bound jwt_vc_json's `sub` is the DID.
4. **THE TRADE IS LINKABILITY.** Every copy of a batch, and every later
   credential from that configuration, carries the same DID, which is what
   per-copy keys and the rounded validity times exist to prevent. That is why
   the binding is a configuration's opt-in and never a default. The nonces and
   `unlinkableTimes()` are unchanged.

**did:web is excluded, and why — except the did:web this realm publishes
(#1291).** Phase 1 pins a did:web's key at enrolment, which protects a
SIGN-IN. A credential is checked later, by a relying party who resolves the
DID itself. The host can change its document between the proof here and that
check, so a credential bound to a did:web says nothing durable about the key.
Building it needed the relying party's half of the pin, and #1291 built it for
the one case where it can exist: a did:web THIS REALM publishes for the
person keeps every version of its keys and never rewrites one, so a
credential bound to it names the VERSION (`<did>?versionId=<n>#<key>`) and
stays checkable from that history. A did:web hosted anywhere else is still
`STS-VC-0142`. *A PERSON'S PUBLISHED did:web*, below, has the rules.

`tests/oid4vci_did_binding.js` holds all of it in process: the kid proofs and
their five refusals, the metadata, each format's output, the batch, every
refusal above including a DID removed after the token and during a deferral,
and the sign-in in every format. **Over HTTP, `tests/protocol/sts_did_claim.js`**
(local, 2026-11-03) section 5: the metadata, a `kid` proof's dc+sd-jwt and
jwt_vc_json, the four `invalid_proof` refusals, the key-bound configuration
and a removed DID. **What has no test**: a real wallet sending a `kid`
proof, and a DID-bound credential PRESENTED at the sign-in over HTTP (in
process only).

## AN ISO mdoc AT THE VERIFIER, AND THE HAIP VERIFIER PLAN (#935, 2026-11-02)

**`mso_mdoc` is the Verifier's fourth format** (OpenID4VP 1.0 Appendix B.2,
ISO/IEC 18013-5:2021 section 9.3.1), because OpenID4VC HAIP 1.0 names it
beside the SD-JWT VC and the conformance suite's HAIP verifier plan
(`oid4vp-1final-verifier-haip-test-plan`) has an `iso_mdl` variant. rcbj's
standing rule (spec compliance including the optional parts) made building it
the answer rather than recording it as a gap. **This realm issues an mdoc**
(`IdentityCredentialMdoc`, #1862): `mso_mdoc`, COSE ES256 (`-7`) or ESP256
(`-9`), proof still a `jwt` of ES256. The format is a row of
`vc_verifier_config.ts`'s `FORMATS` whose `configs` names that configuration,
and the start's format list is the issuer's formats plus the Verifier's
(`START_FORMATS`).

* **`vc_mdoc.ts` is the whole check**, a library the composition root builds
  after the codec. Its header lists the steps; the ones a reader would get
  wrong: the document signer is CHAINED (`pki.verifyPathToAnchors()`) to
  `oid4vp.mdocTrustAnchors`, not used as a key — ISO's trust model is the
  IACA, and the document signer rotates (the suite mints a new one at run
  time) — which is why it is a setting of its own rather than more rows of
  `oid4vp.trustedIssuerCertificates`, whose certificates ARE the keys. Empty
  trusts nobody except this realm's own IACA once one has been minted
  (`GET /oid4vci/mdoc-iaca`). `VcMdoc.verify` itself does not append that
  IACA; `verifyMdoc` and the status check do.
* **Digests and the device signature are over the bytes RECEIVED.** The
  codec's decoder keeps every tag's encoding on `Tagged.raw`, and its encoder
  writes it back unchanged; re-encoding an IssuerSignedItemBytes or the
  DeviceNameSpacesBytes in shortest form would refuse an issuer whose CBOR is
  valid and not canonical.
* **The session transcript is built from the TRANSACTION** — `clientId`,
  `nonce`, the Response URI frozen on `record.mdoc`, and for
  `direct_post.jwt` the RFC 7638 thumbprint of the key the JWE's `kid` named
  (`openEncryptedResponse()` now answers the kid, the response endpoint passes
  it as `ctx.kid`). That is B.2.6.1's binding, and it is what stops a
  presentation made for another Verifier or another request.
* **COSE ECDSA is r||s**, so `common/crypto.js`'s `verifyCoseSignature()`
  grew `ecdsaEncoding: 'ieee-p1363'`; WebAuthn's DER stays its default.
  ML-DSA (-48..-50) is offered and accepted only while
  `keys.postQuantumSigning` is on (`vc_mdoc.coseAlgs()`), as the JOSE lists
  are by `helpers.offeredJwsAlgs()`.
* **Refused**: `deviceMac` (`STS-VC-0159`; its key is agreed with a reader's
  ephemeral key that no OpenID4VP request carries), a device-signed element
  the MSO's `keyAuthorizations` do not name, more than one Document. Codes
  `STS-VC-0156`..`0160`, logged where each is found; the Response URI answers
  `STS-VC-0041` as for any refused presentation.
* **Status**: an MSO's `status.status_list` is a COSE reference
  (`codec.referenceOfCose()`), resolved by `vc_status.ts`'s `foreignCwt()`;
  the CWT's key is the leaf of ITS `x5chain` once that chains to the same
  anchors (`vc_mdoc.statusListKey()`, passed as `cwtKeyFor`, which is why
  `fetchList()` awaits its parser now). No reference is decided by
  `oid4vp.requireStatusReference` as for any foreign credential; the issuer
  is exempted by its ANCHOR's thumbprint in `oid4vp.statusOptionalIssuers`,
  the document signer's being useless for a key that rotates.
* **The authority is minted once per realm under a cluster claim**
  (`mdoc_authority.ts`), and a process that loses the claim finds the
  winner's pair through the keystore's held rows — certificates AND the
  document signer's private key by the HELD row's kid. Until CI run #532 the
  key was looked up through the kid of the caller's own key-set row, which
  only the minting process has, so in every store-backed mode each loser
  waited the whole 15 s (`STS-PKI-0288`) and minted a second authority, and
  `GET /oid4vci/mdoc-iaca` timed out under `sts_route_inputs`. The requests
  of one process share one mint (`inFlight`), as `credential_signer.js`'s
  do. `tests/mdoc_authority_held.js` holds both.
* **A sign-in of an mdoc this realm issued** (#1862): the register is keyed
  by the base64url of `issuerAuth`'s `#6.24` payload, and the sign-in
  requires the presented device key's thumbprint to be the one recorded.
  It does not require an OIDC `sub`. A foreign mdoc still signs nobody in.
  The Digital Credentials API (OpenID4VP Appendix A, ISO 18013-7 Annex C)
  stays later. A SIOPv2 `vp_token id_token` answer that carries an mdoc over
  `direct_post.jwt` is refused (`answerSelfIssued()` passes no `kid`);
  nothing asks for that combination.
* **An accepted mdoc records nobody** on `/admin/users`: it carries no
  subject (`verified.sub` is empty), which the funnel already treats as
  nothing to record.
* **A POST-QUANTUM mdoc: ACCEPT ON, OFFER OFF (#2687, rcbj 2026-12-12,
  reversing #2632's exemption).** `cose.mdoc` names ML-DSA-44/65/87 and the
  five -07 composites, so `vc_mdoc.ts` accepts all eight on `issuerAuth` and
  `DeviceAuth` while `keys.postQuantumSigning` is on and wallet compatibility
  is off — the same rule as ML-DSA before. An AKP device key signs only in
  the algorithm it names (`coseVerifies()`). The ISSUER signs ES256 unless
  the realm setting `oid4vci.mdocSigningAlgorithm` names one of the eight.
  **Why a realm setting and not one per configuration**: a realm has one mdoc
  configuration and every other mdoc knob is an `oid4vci.mdoc*` realm row;
  the offer may still choose `-7`, because the metadata lists the chosen
  algorithm first and `-7`, `-9` after it. **Why a second IACA, ML-DSA-87**:
  a chain is as strong as its weakest signature, and no CA here may hold a
  composite key (`pki.md`), so every post-quantum document signer — ML-DSA
  or composite — chains to one ML-DSA-87 IACA (`mdoc-iaca-pq`); the P-256
  pair is untouched and `currentPem()` still names only it. `currentPems()`
  is both, which `/oid4vci/mdoc-iaca` publishes and `mdocAnchors()` trusts.
  **One document signer per algorithm** (`mdoc-ds-<alg>`), each minted under
  a cluster claim of its own (`<issuer>:mdoc:<alg>`, the IACA's
  `:mdoc-iaca-pq`) and a per-process `inFlight` key that includes the
  algorithm, so two algorithms never wait on each other and two processes
  never mint the same one twice. **The status list follows the MSO**:
  `/oid4vci/status-lists/mdoc?alg=<name>` is signed by that algorithm's
  document signer; a request mints only the configured algorithm's signer,
  and answers 404 `STS-VC-0196` for any other one not held. **A refusal is
  never a fallback**: a post-quantum choice under wallet compatibility
  (`STS-VC-0152`) or with post-quantum signing off (`STS-VC-0195`) signs
  nothing. `tests/vc_mdoc_pq.js` signs every wallet signature and checks
  every issuer signature with noble and the kit's composite code.
  **Over the wire (#2716)**, `tests/protocol/sts_oid4vp_mdoc_pq.js` drives
  ML-DSA-65 and ML-DSA-87-ES384 through a portal offer, OpenID4VCI with a
  proof by a device key of the same algorithm, and OpenID4VP by
  `direct_post`, checks the MSO and its chain to the ML-DSA-87 IACA by hand,
  and asserts the two refusals and the ES256 default before and after. Its
  wallet is `tests/protocol/mdoc_wallet_kit.js` (its own CBOR, DER and
  session transcript; `pqc.js` for every post-quantum signature), held to
  this issuer and Verifier in process by `tests/mdoc_wallet_interop.js` so a
  wallet bug fails without a stack. Its first run found that **this
  realm's own mdoc had its status fetched from its own public URL**, and
  was refused wherever the service does not trust its own listener
  certificate; the Verifier now passes `ownCose` where the mdoc chained to
  one of this realm's IACAs and `vc_status.ts`'s `ownCwt()` reads the
  index from the entries (`tests/vc_mdoc_own_status.js`). **The HAIP plan
  below cannot carry a post-quantum mdoc**: its wallet and its mdoc's issuer are both the
  suite's, ES256 only, so no mdoc this realm issues reaches it.

**The HAIP verifier plan** runs in `tests/protocol/sts_oid4vp_conformance.js`
(`vp-haip`, `vp-haip-mdoc`, and their classical twins): the plan fixes
`haip`, `x509_hash` and `request_uri_signed` and offers only
`direct_post.jwt`. The realm sets `oid4vp.walletInvocation` `haip-vp`, the
mdoc realm trusts the suite's IACA root (`/mdoc-iaca-root.pem`, fetched at
run time), and each start names a `redirect_uri`, because HAIP section 5.1
requires the Response Endpoint to answer one (#594 made that the starter's
choice). `tests/vc_mdoc.js` is the in-process half, with an issuer and wallet
of its own.

## THE x509 CLIENT IDENTIFIER PREFIXES: `x509_san_dns` AND `x509_hash` (#230, 2026-09-26)

Found by #187: the OIDF `oid4vp-1final-verifier-test-plan` has signed
variants only for these two, and the Verifier had four other prefixes. Both
are OpenID4VP 1.0 section 5.9.3. The Request Object is signed with the key of
a certificate whose chain it carries in `x5c`, and the wallet validates the
chain to an anchor it trusts. Then `x509_san_dns:<name>` must be a dNSName of
the leaf, and `x509_hash:<b64url SHA-256 of the leaf's DER>` must be its hash.

* **THE CERTIFICATE IS `common/pki.js`'s `certifyVerifierKey()`** (rules 3w
  and 3r: new PKI code goes there, never here). It is issued from the realm's
  JOSE Issuing CA over the realm key `helpers.signJwt()` signs
  `oid4vp.x509SigningAlgorithm` with (ES384 by default since #3753; ES256
  stays selectable, and HAIP has every wallet accept it). The profile is
  `digital-signature` narrowed to
  `digitalSignature`, with no EKU and a SAN dNSName. That function's header
  argues each choice: the realm's key rather than a new one, the JOSE CA
  rather than a use case of its own, and why not `tls-server`. There is one
  slot per DNS name, sixteen at most per realm (`STS-PKI-0205`).
* **ISSUED BEFORE THE BUILD, READ DURING IT.** Issuing a certificate is
  asynchronous and `buildVpRequest()` is not. So `prepareSignedClientId()`
  is awaited first by `startVerification()` (`POST
  /admin-api/verifications/start`, #587), by `/authn/wallet` and
  by the
  verifier-certificate document. It issues the certificate, or answers the
  one in place when it is over the same key and more than a day from
  expiry. `x509Material()` then reads it synchronously and refuses
  (`STS-VC-0112`) where it is missing or over another key. A rotated realm
  key is certified again on the next request, and the old certificate is
  superseded.
* **`x5c` STOPS BELOW THE ROOT**: it carries the leaf, the Issuing CA and the
  Intermediate. The Root is the anchor a wallet is configured with. The
  request carries no `x5u` either (`signX509Request()`, and a
  `certificate-header: none` exemption). `oid4vp.requestObjectCertificateHeader`
  would name the realm's other certificate for the same key, so a wallet
  would be handed two chains that disagree about who the Verifier is.
* **THE NAME IS THE RESPONSE URI'S HOST, OR THE REQUEST IS NOT BUILT.**
  Section 5.9.3 has a wallet that does not otherwise trust the Client
  Identifier require the `response_uri`'s FQDN to be it. A configured
  `oid4vp.x509DnsName` that is not the host is refused (`STS-VC-0111`), and
  so is an IP address, rather than sent to be refused by every wallet.
* **PRODUCT NEVER CERTIFIES A `Host` HEADER** (`mode.certifiesRequestHost()`,
  `STS-VC-0110`). The name is `oid4vp.x509DnsName`, else the host of a
  pinned `global.publicBaseUrl`, else (development only) the request's
  host. The Response URI is built from that same host, so certifying it
  would hand whoever sent the header a Request Object this realm signed,
  under a certificate wallets trust, that sends presentations to their
  host. `x509_hash` needs no name, and signs under a nameless certificate
  where none can be had, so it works unconfigured in product.
* **PER REALM OR PER REQUEST.** `oid4vp.clientIdPrefix` is the realm's
  choice, and a start's `client_id_prefix` is one request's choice
  (section 5.9 has the Verifier choose per request). Naming a prefix makes
  the request signed. The sign-in's Digital Credentials API request is
  signed under the same certificate.
* **`GET /oid4vp/verifier-certificate`** is what a wallet, or the
  conformance suite playing one, is configured from. It gives both Client
  Identifiers, each with its `x5c` and `trust_anchor_pem`, and is
  `no-store`. Asking for it certifies the Verifier as a request would. Where
  no name can be had, `x509_san_dns` is `null` with the refusal.
* **A RENEWAL KEEPS THE NAME.** `certify()` now records how a leaf was
  issued (`issuedAs`: profile, keyUsage, extensions), and
  `recertifyUseCase()` and `recertifyOrphanedSlots()` pass it back. Before
  this, renewing the JOSE or `pep-tls` Issuing CA's certificates re-minted
  a named leaf WITHOUT its subjectAltName.
* **POST-QUANTUM SINCE #657.** It read *NOT BUILT* here: the Request Object
  is signed on the request path, and the post-quantum keys sign on libuv's
  thread pool. The answer is a deferred signature
  (`buildVpRequestAsync()`), and `x509Signer()` certifies the realm's
  post-quantum key for the algorithm — *POST-QUANTUM REQUEST OBJECTS*, below.

`tests/oid4vp_x509_client_id.js` holds this in process.
`tests/protocol/sts_oid4vp_x509.js` (local) checks each prefix over HTTP as a
wallet does, using only node's `crypto`, and refuses the mismatches.

**What the conformance driver (#187) sets.** The realm is set as for the
`redirect_uri` variant. The suite's configuration gets
`client.client_id` = the bare DNS name for `x509_san_dns` (the suite adds the
prefix itself) and `client.request_object_trust_anchor_pem` = the
`trust_anchor_pem` from `/oid4vp/verifier-certificate`. The variant is
`request_method: request_uri_signed`. A verification is started at `POST
/admin-api/verifications/start` with `client_id_prefix: <prefix>`. In product mode, also set
`oid4vp.x509DnsName` to the realm's host.

## POST-QUANTUM REQUEST OBJECTS, TRUSTED ISSUERS AND THE WALLET COMPATIBILITY MODE (#657, 2026-11-02)

The ticket said the post-quantum algorithms were missing from OpenID4VP's
drop-down, which was `oid4vp.x509SigningAlgorithm`. rcbj's scope: every
credential format that can carry a post-quantum JWS — `dc+sd-jwt` and
`jwt_vc_json`, and the Request Object — and NOT `ldp_vc`, which stays
bbs-2023 with its holder cryptosuites unchanged. And a switch that turns off
everything a wallet would refuse today or that no published specification
defines, as a backwards compatibility mode. `tests/oid4vc_pq_algorithms.js`
holds all of it, for each of the eleven algorithms.

* **THE REQUEST OBJECT IS SIGNED AFTER THE BUILD.** `buildVpRequest()` stays
  synchronous: everything it does but the signature is fast, and its callers
  and the tests read its record. `signRequestObject()` is the one door every
  Request Object goes through (the request, and a sign-in's Digital
  Credentials API request). A classical algorithm is signed there, exactly as
  before. A post-quantum one is pushed onto `opts.deferred` with `''`
  standing in. `buildVpRequestAsync()` signs each with
  `helpers.signJwtAsync()`, which signs post-quantum since #657, writes the
  JWS back and stores the transaction again. A failure DELETES the stored
  transaction, so a wallet never fetches an unsigned request. A synchronous
  caller of a post-quantum configuration is refused (`STS-VC-0113` or
  `-0155`), never answered unsigned. The two production callers,
  `startVerification()` and `vc_signin.ts`, call the async one.
* **ONE KEY, NAMED IN EVERY PLACE.** `helpers.ownPublicJwkFor(alg, useCase)`
  answers the key `signJwt()` (classical) or `signingKeyFor()`
  (post-quantum) picks, in the same order (pinned, signer group, own), so
  the published key and the signature cannot differ. It never MAKES a
  post-quantum key (keyListFor()'s reason). `ownPublicJwkForAsync()` does,
  and `prepareSignedClientId()` awaits it before the build. That is already
  awaited by every caller for the x509 prefixes, and now runs
  `prepareRequestSigner()` for the others. The Entity Configuration awaits
  `prepareRequestSigner()` too, because `federationVerifierMetadata()` is
  synchronous.
* **x509.** `x509Signer()` certifies the realm's post-quantum key through
  `pki.pqSubjectPublicKeyPem()`, with the X.509 `keyAlg` `certifyPqKeys()`
  gives it, under the same classical Issuing CA.
* **THE OTHER SIGNED PREFIXES got a setting**,
  `oid4vp.requestObjectSigningAlgorithm`, RS256 by default. That is what they
  were all signed with, `requestSigningJwk()` having been the RSA key. The
  key is in `/oauth2/jwks`. `vc_did.ts` adds it to the DID document where it
  is not already there (decentralized_identifier's `kid` is a DID URL). It is
  the self-issued attestation's `cnf` and the Entity Configuration's
  `jwks`. The self-attestation itself is still signed RS256: it is not the
  request. **A configured `oid4vp.verifierAttestation` must name the new
  key** when the setting changes.
* **TRUSTED ISSUERS WITH A POST-QUANTUM KEY.** `pki.pqJwkFromCertificate()`
  is `pqSubjectPublicKeyPem()` backwards: an ECDSA composite's X.509 point
  loses its `0x04`. `trustedIssuerPqKeys()` adds them to
  `verifyIssuerSignatureAsync()`'s candidates after this realm's own.
  `trustedIssuerKeys()` (the synchronous, classical list) skips them, where
  node failed to read a composite one and logged `STS-VC-0031` for a good
  certificate. A post-quantum key with no JOSE name (another SLH-DSA
  parameter set) is `STS-VC-0154`. `statusCheck()` hands `vc_status.ts` the
  AKP JWK and that one algorithm. `fetchList()`'s parse is awaited, so a
  foreign list verifies on libuv's thread pool.
* **THE WALLET COMPATIBILITY MODE** (`oid4vc.walletCompatibility`, off,
  per realm) is `vc_algorithms.ts`'s, and turns off the whole `pq` family.
  ML-DSA is RFC 9964's, but no wallet accepts it, so it fails one test. SLH-DSA
  and the composites are drafts, so they fail both. The classical algorithms
  stay, ES256K included (RFC 8812). Off, in the metadata:
  `vciSigningAlgsFor()`, the JOSE configurations' proof types and
  `vpFormatsSupported()`. Refused when SIGNING (`signingRefusal()`,
  `STS-VC-0152`), never replaced: `buildCredentialFor()` answers
  `credential_request_denied` (section 8.3.1.2), and `x509Signer()` and
  `requestObjectAlgorithm()` refuse the build. Refused when ACCEPTED
  (`acceptanceRefusal()`, `STS-VC-0153`): the issuer signature, the KB-JWT,
  the VP JWT, the proof of possession and a foreign status list. It narrows
  inside these two protocols only. `keys.postQuantumSigning` is still the
  realm-wide switch, and `offered()` applies both.
* **`vciSigningAlgsFor()` is narrowed now** (by both switches). So a
  `/portal/wallet` offer's default is the first algorithm left when the
  configured one is turned off. A credential the person chooses that way is
  their choice. The wallet-initiated path, which names none, is refused.

**What has no test:** an HTTP job (`tests/protocol/`, `local: true`), and a
real wallet reading a post-quantum Request Object (none exists).

## A CREDENTIAL ABOUT AN AGENT (#3028, section 20): `vc_agent.ts`

`AgentCredential` and `DelegationCredential`, off by default
(`oid4vci.agentCredentials`). The file's header argues who is issued one and
why it grants nothing. What a change elsewhere can break:

* **The token is verified in every mode for these two**, unlike every other
  configuration in development: `configurationRefusal()` and `callerOf()` are
  strict. The request's `agent_id` and `delegation_id` name the object, never
  the caller.
* **Both decisions are the embedded PDP's.** Who may have one: `barred()`,
  kind `agent-credential` of `common/agent_administration.ts`, where `self` is
  sent only for the agent's own token. Whether the agent is good now:
  `common/agent_issuance.ts`, `mayIssue()` when one is issued and `mayUse()`
  when one is presented, with the grant word `agent-credential`, which the
  boundary's `undelegated` rule knows. `standing()` decides nothing: it is
  what the status list publishes about the register.
* **A deferred row keeps the request and is decided again at collection.**
* **The status is DERIVED.** `VcStatus.statusOf()` asks `standing()` for a row
  with `about`, so a suspension needs no write to the list. `counts()` reads
  the rows only and does not count a derived status.
* **`vciConfigIds()` is the list of what is offered**; reading `VCI_CONFIGS`
  directly shows both with the setting off.
* **Holder binding is always a key**: `oid4vci.didHolderBinding` cannot name
  them, since the DID there is a person's.
* They are kept off `vc_issued.ts`, so no wallet sign-in can use one.

`tests/oid4vc_agent_credential.js`, `tests/oid4vc_agent_presentation.js`,
`tests/protocol/sts_agent_credential.js`.

## AN APPLICATION'S DID (rcbj, 2026-10-01)

A DID describing an APPLICATION, where until then the only DIDs here were the
realm's own `did:web` and the people's enrolled self-issued subjects. An
application declared for the `did` family (its own checkbox, `applications.js`
`PROTOCOLS`) has `did:web:<host>[:realm:<id>]:applications:<identifier>`, and
`vc_did.ts` serves its document at `/applications/:application/did.json`.

* **The DID is derived, never stored** (`applicationDid()`), for the realm
  DID's reason: it names the address the request arrived on. The identifier is
  one component, percent-encoded beyond ALPHA, DIGIT, `.`, `-`, `_`.
* **The document is built from three attributes** (`applicationDidDocument()`):
  `didPublicKeyJwk` (JsonWebKey2020 methods, `#<kid>` or the RFC 7638
  thumbprint, under `authentication` and `assertionMethod`), `didService`
  (`<type>|<url>`) and `didAlsoKnownAs`. `applications.didValueProblem()`
  checks every write as a resolver would read it (`STS-REG-0204`), and
  `didDuplicateProblem()` refuses a value already there:
  * a key: imported by node's crypto (an EC point off its curve is refused),
    a signing key only (no X25519 or X448), RSA of 2048 bits or more, an `alg`
    that belongs to the key, no private member, and not the same key (by
    thumbprint) twice;
  * a service: a type the W3C DID Specification Registries define (`DID_SERVICE_TYPES`)
    or an absolute URI, so a typo of a registered type is refused, with the
    near one named; an https endpoint (http on localhost only), with no
    credentials in it; a LinkedDomains endpoint an origin;
  * an alsoKnownAs: an https URL, a URN or a DID.

  The builder skips anything an older write left behind.
  404 with `STS-VC-0114` for an unknown, undeclared or keyless application.
* **`generate-did-key`** (`admin_actions.ts`, `POST /admin-api/applications/
  generate-did-key`) makes the pair with `crypto.js`'s
  `generateSigningJwkPair()` (ES256, ES384, EdDSA), adds the public JWK, and
  returns the private key once. **It also KEEPS the private key, sealed**, in
  `didPrivateKeys` (a JSON array of private JWKs, `SEALED_FIELDS`, withheld
  from LDAP reads, not in the grid) — rcbj's choice on 2026-10-01, over
  signing only at generation or pasting the key in, so the Domain Linkage
  Credential below can be signed whenever it is asked for. The console
  answers with a one-time page.
* **The Domain Linkage Credential** (`applicationDomainLinkage()`, action
  `sign-domain-linkage`): the DIF Well-Known DID Configuration resource for
  one `LinkedDomains` origin, the JWT form self-issued by the DID with
  `credentialSubject { id, origin }`, signed with a kept key the document
  still publishes (matched by kid or thumbprint), for
  `oid4vci.domainLinkageLifetimeS`. The console's *Download
  did-configuration.json* hands it over as a file to host at
  `https://<origin>/.well-known/did-configuration.json`; nothing is written.
  `STS-VC-0115` for no document, an origin not listed, or no kept key — a key
  pasted into `didPublicKeyJwk` by hand cannot sign. The
  published keys and the Generate form are on the application's DID
  configuration tab AND its Credentials tab (`applicationDidPanel()`, drawn
  twice), so every credential an application has is in one place.
* **Not built**: resolving an application's DID for anything (a client
  assertion verified against its keys, a pre-registered verifier); controller
  and keyAgreement members; other DID methods; fetching an origin's hosted
  did-configuration.json to check it (that would be dialling an operator's
  URL, the root `CLAUDE.md`'s row of URLs this service dials).

`tests/application_did.js` holds it.

## A PERSON'S PUBLISHED did:web (#1291, 2026-11-03)

#693 let a person NAME a DID they control; #1291 has the realm CREATE and
PUBLISH one for them. rcbj's four decisions are the specification: custody
in all three modes, chosen per realm (`did.personCustody`: `wallet`, the
default, `realm`, `download`); a random identifier minted per DID
(`did:web:<host>[:realm:<id>]:users:<rid>`, `<rid>` 128 bits in base64url,
and in a service deployed as cells the minting cell's `cell_locator.stamp()`
tag appended — the index is cell-tier and a random id names no cell, so
`common/cell_placement.ts`'s `/users` row relays a fetch by the tag, as it
does an offer's or a link handle's);
deactivate and keep the URL; and "treat it as a proved DID". `person_did.ts`
is the library and its header the design; what follows is what a change to
it has to keep.

* **THE DID IS FIXED AT CREATION AND STORED**, unlike the realm's and an
  application's DIDs, which are derived from each request's base. A person's
  DID is an identifier other parties keep, so it cannot follow a `Host`
  header: it is minted on `baseUrlOf(req, 'oid4vc')` and written into the
  record. **Product refuses an unpinned base** — `global.publicBaseUrl` or
  the oid4vc application's advertised listener —
  `mode.mintsPersonDidsOnRequestAddress()` (REQUIREMENTS `person-did-base`,
  `STS-VC-0168`). `/users` is the oid4vc application's
  (`common/hosted_applications.js`).
* **STORAGE**: one JSON value per DID in `stsPublishedDid` on the person's
  entry (`ldap/CLAUDE.md` argues the attribute), and the per-realm persisted
  index `did.personDids` (`<rid> -> { did, sub }`, cell-tier in
  `persistence/tiers.js`) — the person's `urn:uuid:` subject, so a rename
  does not lose it, and a row is never removed: the address answers 410 for
  good and an id is never drawn twice. **A lookup, never a walk** (rcbj's
  rule): the index is one `get()`, and the entry one `locateEntry()`.
* **VERSIONS ARE APPENDED AND NEVER REWRITTEN** (`append()` is the one
  writer after creation): `versionId`, `created`, `change`, `keys` (each
  keyed by its RFC 7638 thumbprint, which is also its fragment, so one key
  keeps one id across versions) and `authorizedBy`. `versionOf()` answers
  `versionId` and `versionTime` for the document's address, the resolver
  (`vc_did_resolver.ts`, whose `didDocumentMetadata` has created, updated,
  versionId, nextVersionId, deactivated), and a versioned DID URL. At most
  `MAX_VERSIONS` (50) per DID (`STS-VC-0176`); at most `MAX_RECORDS` (25)
  records per person, deactivated ones included, besides the active cap
  `did.personMaxPerPerson`.
* **THE DOCUMENT** is `GET /users/:rid/did.json`, the JSON representation
  (`application/did+json`, no `@context`, the resolver's reading of DID Core
  6.2/6.3.1), `no-store`. **Deactivated** — by the person (`deactivate`, or
  removing the subject from the self-issued list, which routes to it), by an
  administrator (`deactivate-published-did`), or while the account is
  disabled (decided at SERVE time by `stateOf()`, never written, so
  re-enabling restores it) — it is 410 `{ id, deactivated: true }`
  (`STS-VC-0162`), and the resolver answers `deactivated: true` with no
  document. A deactivation also drops a realm-custody key and removes the
  self-issued subject (CAEP `delete`).
* **IT IS ALSO A SELF-ISSUED SUBJECT**, enrolled through `siop.enrol()` with
  the provenance its custody gives — `wallet`, or the two #1291 added to
  `siop.ts`, `realm` and `issued` — and the CURRENT version's keys pinned;
  `append()` re-pins it on every version (`again`, CAEP `update`). Who reads
  which provenance:

  | Reader | `wallet` | `realm` | `issued` | `admin` |
  |---|---|---|---|---|
  | `setPreferred()`, `preferredSubjectOf()`, the `did` claim | yes | yes | yes | never |
  | `signInOutcome()` (a self-issued sign-in) | yes | `STS-VC-0164` | `STS-VC-0164` | yes, as before |
  | `provenSubjectsOf()`, holder binding | yes | `STS-VC-0165` | `STS-VC-0165` | `STS-VC-0149` |

  An `issued` DID becomes `wallet` by the ordinary enrolment round trip,
  signing AS the did:web with the downloaded key: `enrol()`'s re-proof.
* **A HOSTED did:web IS RESOLVED FROM THE HISTORY, NEVER FETCHED**: `siop.ts`
  `didKey()` asks `deps.hostedKey()` (the CURRENT version — a sign-in or a
  change's authorization), the issuer's `proofKeyOfKid()` (current, and the
  credential then names the version), the Verifier's `cnfKeyOf()` (the
  version the `cnf.kid` names; a versionless hosted `kid` is no key), and
  the resolver. Dialling yourself would be a fetch the product internal-
  address rule refuses, and the history is what makes the answer durable.
* **`wallet` CUSTODY RIDES THE ENROLMENT ROUND TRIP**, with a marker:
  `/authn/wallet?siop=1&enrol=1&did_act=<act>` — `publish`,
  `authorize-add.<rid>`, `authorize-rotate.<rid>`, `key.<rid>` — carried by
  `authn/web_authn_pages.ts`, `web_vc_signin.ts` and `authn_api.ts`'s start
  body to `vc_signin.ts`, which checks it at the START (`actProblem()`, so a
  wallet is never asked to prove what will be refused) and hands `finish()`'s
  verified outcome (now carrying the proved `jwk`) to `finishWalletAct()`
  instead of enrolling. **A change takes TWO proofs**: the authorization,
  signed AS the DID by a key its current version names, kept as `pending`
  for `PENDING_TTL_S` (600 s); then the new key, proved by the wallet's own
  did:jwk, did:key or thumbprint subject (never a did:web, never another
  person's, never a key already in the version — `STS-VC-0170`, and never
  a key already enrolled for this person as a sign-in key — `STS-VC-0178`,
  #775: the published DID is its own subject and can sign in, and the
  document does not publish a key the person already signs in with). **And
  the other way round** (the review of #775, 2026-11-13): `siop.ts`'s
  enrolment refuses, as a did:jwk, did:key or thumbprint subject, a key
  ANY version of the person's published DIDs named (`STS-VC-0179`,
  `person_did.publishedThumbprints()`, the person's own entry, reached
  lazily through the `publishedKeys` dep) — every version, since none is
  rewritten. A subject they already hold is not asked; a person who held
  both before 9bf3187ce keeps both, and nothing reports it yet (a realm-wide
  report would walk every holder: a follow-up). A new key
  without a live authorization is `STS-VC-0171`, at the start and at the
  finish. Both proofs are the new version's `authorizedBy`.
* **`realm` CUSTODY** generates with `crypto.js`'s
  `generateSigningJwkPair(did.personKeyAlgorithm)` and seals the private JWK
  with `keystore.seal(…, 'person-private-key')` where the key-encryption key
  persists — `applications.js`'s `didPrivateKeys` rule, kept as written in
  development (`STS-VC-0175` when sealing fails). Nothing reads it back yet:
  it is kept so the realm can sign as the DID later, never answered. Add and
  rotate are one portal act each, authorized by the signed-in person; a
  rotated-out key is dropped. **`download` CUSTODY** answers the private JWK
  ONCE as `view.fresh.file` (#671's one-time pane) and keeps only the public
  half; its key changes wait until the person proves it (`STS-VC-0173`).
* **HOLDER BINDING** to a hosted did:web needs `did.personPublishing` on (else
  `STS-VC-0142`), a JOSE format (an `ldp_vc` names the bare DID with no
  version, `STS-VC-0166`), and `wallet` provenance. The metadata adds
  `did:web` to a DID-bound dc+sd-jwt or jwt_vc_json configuration's
  `cryptographic_binding_methods_supported` while publishing is on.
  `holderDid` everywhere strips `?versionId=` as well as the fragment.
* **WHAT IS NOT BUILT**: signing anything with a realm-custody key; a
  `service` or `alsoKnownAs` in a person's document; reactivating a
  deactivated DID (a new one is published instead).
* **A PERSON RE-HOMED TO ANOTHER CELL** (`common/cell_rehome.ts`; rcbj
  asked for it on 2026-11-03): the address never changes, so the cell the
  id's tag names still receives every fetch. Its index row stays; when the
  person it names is not homed there, `servedAnywhere()` asks the ROUTING
  INDEX for the subject's home (one indexed read) and fetches the document
  from that cell over the channel (`person-did-document`), since a relayed
  request is never placed again; unreachable is 503 `STS-VC-0177`, nobody's
  is 410. No forwarding row is written, so a second move or a move back is
  found the same way and a half-failed move cannot leave a wrong forward.
  `lookup()` answers null for such a row unless `{ away: true }` asks, so
  `resolve()`, `isHosted()` and `keyOfDidUrl()` treat it as not hosted
  there. The move carries the records on the entry like every attribute;
  a realm-custody private key is sealed under the CELL's key INSIDE the
  JSON, where `cell_rehome.ts`'s attribute walk cannot see it, so
  `movingOut()` opens it (`STS-CELL-0046` if it will not) and `movingIn()`
  seals it again at the target, which then writes its own index rows
  (`indexMovedIn()`). `tests/person_did.js` 10a–10e hold it with two
  instances; `tests/protocol/sts_cells_rehome.js` section 6 over two cells.

`tests/person_did.js` holds it in process (every custody end to end, the
two-proof change, versions, binding, deactivation, every code);
`tests/protocol/sts_person_did.js` (local) drives it over HTTP.

## THE 2026-09-12 HARD-CODED-VALUE SWEEP

The literals became `config.js` rows whose `dflt` is the old value, read per
use: credential lifetimes, the proof `iat` window, the c_nonce and offer
lifetimes, the issuer display name, the wallet pages, the encryption `enc`
lists, the Domain Linkage lifetime (and `/did/generate`'s, until #594), the Verifier's request
lifetime, expected `vct` and claim cap. The credential CATALOGUE — configuration
display names and colours, the `VCI_*` identifiers — stays code on purpose: it
is what `vc_configs.ts` exists to hold, and a setting per string would be a
second catalogue. What is more than a number, and what
`tests/oauth_oid4vc_hardcoded.js` pins:

* **THE TRANSACTION CODE** is `crypto.randomInt()` in every mode — it was
  `Math.random()`, whose generator is recoverable from its outputs and this
  service prints its outputs on a page — of `oid4vci.txCodeLength` digits with no
  leading zero, compared in constant time by `vc_offers.checkTxCode()`. **In
  product mode** a wrong code is counted — in cluster claims since 2026-09-14,
  see the section below — and the one that reaches `oid4vci.txCodeMaxAttempts`
  SPENDS it.
* **A PERSON'S OWN PRE-AUTHORIZED OFFER IS THE PORTAL'S (#589, 2026-10-12)**,
  and since #594 the demo issuer that minted one for anybody is not this
  service's at all. A
  cross-device or deferred offer carries a pre-authorized code, which IS an
  authorization: minting one for `oid4vci.offerUsername` for anybody who loads
  the page is H.2's demo, and a test control, which development keeps. From
  2026-09-12 product made the page mint for the person SIGNED IN instead;
  rcbj decided on 2026-10-12 that this is a real self-service feature — a
  person putting a credential about themselves into their own wallet — and it
  moved to the user portal: `/portal/wallet`, over
  `GET /account-api/credentials/offerable` and
  `POST /account-api/credentials/offers` (`portal/portal_wallet.ts`, drawn by
  `portal/web_wallet.ts`, the QR code by `common/web_qr.ts`), and
  `STS-VC-0027` (a "continue without signing in" session refused there) is
  retired. **The `/issuer` pages were development-only from #585 and left
  for the development companion on #594** (`companion/`), which links a
  person to `/portal/wallet` for a pre-authorized offer and makes the
  same-device one — which grants nothing — itself.
  **ONE FUNCTION MAKES EVERY OFFER**: `VcOffers.makeOffer()` — the
  CAEP presentation, `buildCredentialOffer()`, the sweep of expired state, the
  reference stored and cell-stamped, the `openid-credential-offer://` URI and
  the wallet link — called by the portal's operation (and by `/issuer/offer`
  until #594). **The portal's offer is CAEP's
  `session-presented`** (#240, 2026-09-26): it is made on the authority of the
  sign-on session the portal's token was issued on (`caller.signOn`, #568),
  since the pre-authorized code authorizes a credential about the person and
  nobody authenticated for it; `makeOffer()` calls
  `authn.notePresented(session, 'OpenID4VCI', req)`, requiring `authn.js`
  inside the call because this file is a store module `oauth2.js` requires. A
  token whose sign-on session is no longer known, or a session that continued
  without signing in, is refused (`STS-PORTAL-0590`) rather than offered on
  nothing.
  `tests/portal_wallet.js` holds the operations and the page;
  `sts_caep_oauth_grants.js`, `sts_oid4vci_preauth_subject.js` and
  `sts_oid4vci_conformance.js` (the pre-authorized plan) make their offers
  there.
* **THE PERSON IS RESOLVED WHEN THE CODE IS REDEEMED, NOT TAKEN FROM THE OFFER
  (#158, 2026-10-05).** The offer records `userFor()` when it is MINTED. In
  development that person is `oid4vci.offerUsername`, who may have no entry
  yet, so the record held `sub: ''`, and that empty value went into the access
  token. `oauth2.ts`'s pre-authorized grant now records the authentication
  first, which creates the entry, and then asks `provisionedPerson()`, the way
  the password and assertion grants do. A directory that still holds nobody
  refuses the grant with `invalid_grant` (`STS-OAUTH-0938`). An offer made on a
  session keeps the session's subject, so a rename after the offer cannot move
  it. **An anonymous wallet is named `urn:sts:oid4vci:anonymous-wallet` in the
  TOKEN only** (`ANONYMOUS_WALLET_CLIENT_ID`, passed as `token_client_id`):
  RFC 9068 section 2.2 requires `client_id`, and section 6.1 lets the wallet
  omit it. The scope policy, the lifetime and the token registry still read the
  unnamed client, because giving them a defined value would judge an
  unregistered client as if it were one. `tests/protocol/sts_oid4vci_preauth_subject.js`
  holds both.
* **A TOKEN BUYS ONLY THE CONFIGURATIONS IT AUTHORIZES (#2583, ASVS 5.0.0
  10.3.2), IN PRODUCT.** Until #2583 a `credential_configuration_id` was
  checked for EXISTENCE only, so any verified token addressed to this issuer —
  one a relying party got for `openid profile` — bought any credential about
  its subject. `VcIssuer.configurationRefusal()` now asks that the token's
  `scope` carry the configuration's `scope` (section 8.2) or that its
  `authorization_details` hold an `openid_credential` entry for that id, and
  refuses anything else `unknown_credential_configuration` (`STS-VC-0188`), the
  counterpart of `unknown_credential_identifier` for an identifier the token
  response did not grant. What each grant puts there: the authorization code
  carries the scope the wallet asked for, narrowed in product by its client's
  declaration (a wallet that names a client must DECLARE its credential scopes
  in `oauthAllowedScope`); `authorization_details` grant identifiers, which
  never reach this check; the pre-authorized code carries the offer's scopes
  (`offerScopesOf()`, #2169), kept for an anonymous wallet and narrowed by the
  declaration of one that names a client. **Development issues whatever
  exists** (`mode.issuesUnauthorizedCredentialConfigurations()`): it reads a
  token from any authorization server unverified, and such a token's `scope`
  names that server's scopes. The DEFERRED endpoint asks nothing again: its
  `transaction_id` was minted by a Credential Request that passed this check,
  and its record carries the configuration. `tests/oauth_oid4vc_hardcoded.js`
  (6k–6k-v) and `tests/protocol/sts_oauth_oid4vc_hardcoded.js` (6b, 6g–6g-iv)
  hold both halves.
* **THE `wallet` PARAMETER IS AN OPEN REDIRECT IN PRODUCT** and is refused unless
  it is the configured wallet or listed in `oid4vci.allowedWalletUrls` /
  `oid4vp.allowedWalletUrls` (`mode.acceptsUnregisteredAddresses()`).
* **CREDENTIALS SIGN WITH `oid4vci.credentialSigningAlgorithm`** — RS256 by
  default and exactly the old path; any other synchronous algorithm this realm
  holds a key for through `helpers.signingKeyFor()`. The metadata names it, the
  DID document publishes that key beside the RSA one, the Domain Linkage
  Credential uses it (and `/did/generate` did, until #594), and the Verifier's
  `verifyIssuerSignature()` finds the realm's key by `alg` and `kid` — plus
  anything in `oid4vp.trustedIssuerCertificates`, used as keys and nothing more.
  **NEVER ONE `keys.signingAlgorithms` LEAVES OUT** (#2771, rcbj,
  2026-12-16): `VcAlgorithms.credentialRefusal()`, `STS-KEYS-0166`, asked in
  `buildCredentialFor()` before a status index is taken, in
  `vc_status.ts`'s `signerAsync()` and in `didSigner()`. Refused, never
  replaced, though the other settings #2529 moved to ES384 fall back
  (`usableSigningAlg()`). The CONFIGURED algorithm is asked even where an
  offer chose a listed one, because it signs the status list. A write of the
  LIST is not refused for leaving it out: a realm that issues no credential
  narrows its tokens without touching this setting, and #2533 says a rule
  judges the field written. The DID document KEEPS the key, which
  credentials already issued are verified with; the DID Configuration is
  404. An `ldp_vc` is bbs-2023 and is not
  asked. `tests/credential_signing_list.js`.
  **A PORTAL OFFER MAY CHOOSE ANOTHER** (rcbj, 2026-10-16): `/portal/wallet`'s
  `signingAlg`, one of `vc_configs.ts`'s `vciSigningAlgsFor(configId)` — every
  value the setting allows for a JOSE configuration, the configured one and
  RS256 for a DID-named one (its DID document publishes only those two keys),
  bbs-2023 alone for ldp_vc. It rides the pre-authorized code record
  (`signingAlg`) to the token endpoint, which notes it against the access
  token's DIGEST (`vc_offers.signingAlgTokens`, `deferredAccessTokens`'
  arrangement — never a claim in the token, which development mode would
  take unverified), and the credential endpoint and the deferred record pass
  it to `buildCredentialFor()`, which checks it against the list again. The
  metadata's `credential_signing_alg_values_supported` is that list, the
  default first. **The Status List Token keeps the configured algorithm**,
  so a credential signed with another names a key its list is not signed
  with. And `signing_rotation.ts`'s `credentialUnit()` stretches a retired
  key's grace to the credential lifetime for the CONFIGURED algorithm's key
  only: a credential signed with another may outlive its key's grace after a
  rotation.
* **THE TRUSTED LIST** (rcbj, 2026-10-17, `vc_trusted_list.ts`): ETSI TS
  119 602's List of Trusted Entities at `/oid4vci/trusted-list`, in the
  standard's JSON binding and nothing wallet-specific ("reusable across
  wallets"), naming the service Root as the anchor of both kinds of service.
  KEPT, not rebuilt per request: the realm's row is answered while its
  content digest matches and `NextUpdate` is not near. Its signer's `x5c` is
  the `vci-trusted-list` certificate-header use case.
* **NO SCANS FOR ONE PERSON** (rcbj, 2026-10-17: "lists are maintained as
  you go"): `vc_issued.ts` indexes rows by subject and credentials by
  `notification_id` as they are recorded and drops them where it deletes a
  row — the size bound's evictions included, read before `makeRoom()` takes
  them. **A READER NEVER PRUNES A KEY FOR A ROW IT CANNOT SEE** (2026-10-20):
  a `realms.map()` store is this process's copy, and `get()` answers
  `undefined` alike for a row that is gone and for one that has not arrived
  (another process's write still in the change log, a row the restore could
  not open) — there is no "absent" to tell from "not here", so until then a
  transient miss pruned the person's entry for good and their history read
  as empty. Now a key is dropped only where this module deleted the row
  itself, or where the row IS here and names another subject (or no longer
  carries the notification); a read that throws keeps the entry and logs
  `STS-VC-0151` once per read. A key left behind costs a dead lookup and
  ends with the entry's own `expiresAt`. The backfill mark moved to
  `#indexed-v2` the same day, so each realm is indexed once more and gets
  back what an older reader pruned (`indexRow()` adds a key once).
  `tests/vc_issued_index.js` holds all of it. Still scanning, and
  older than the indexes: `sweep()` on every `record()`, `lookupHolder()`
  (an `ldp_vc` sign-in) and `rowsForSubject(null)` (everyone's, for a global
  sign-out).
* **A BATCH IS ONE ISSUANCE, ON SEVERAL ROWS** (#670, rcbj 2026-10-17).
  With `oid4vci.batchSize` over one, a Credential Response carries one
  credential per proof, each bound to a different holder key (OpenID4VCI
  1.0 section 8.2) with its own status-list entry and issued-register row.
  `rememberIssued()` records each as before, so the register holds them as
  SEPARATE rows — a JOSE row is keyed by its credential, an `ldp_vc` row by
  its holder key — and nothing groups them but the response's
  `notification_id`, minted once per response (and once per deferred
  response) and kept on every copy since #661. That is the specification's
  own name for the credentials of one response, so it is the issuance:
  `issuancesForSubject()` groups a person's copies by it, oldest copy
  first; a credential recorded before #661 has none and is an issuance of
  its own. No new field was added for the grouping. Three things followed:
  * **the notification index names EVERY row** a response reached
    (`keys`), because it named the first only and a wallet's report reached
    one copy in four; an entry from before is read as a list of one;
  * **a DID-bound copy keeps its holder's `did:jwk`** (`holderDid`); the
    key every copy is bound to was already the row's `jkt`, the RFC 7638
    thumbprint of the proof's key, since #38 — so every copy's key is known,
    including those issued before #670 (`keyNotRecorded` is for a row
    without one, which this issuer does not write);
  * **CAEP is told once per issuance and once per removal**: `record()`
    announces only the first copy (`announce: false` for the rest), and
    `removeForSubject()` sends one signal however many copies it removes.
  `removeForSubject()` takes a copy's id or an issuance's — digests of
  different strings — and removes that copy or every copy still good.
  `portal/CLAUDE.md` has the page.
* **THE KEY BINDING JWT ACCEPTS WHAT THE ISSUER BINDS TO** — every asymmetric
  non-post-quantum algorithm. It accepted four while the issuer bound credentials
  to keys of eleven, so a wallet with an EdDSA key was issued a credential and
  refused for presenting it. A bug in every mode.
* **`stsDid()` IS DERIVED FROM `baseUrlOf(req)`**, so a trust realm's DID is
  `did:web:host%3A8081:realm:acme` and resolves at `/realm/acme/did.json` (a new
  route that 404s for a DID with no path), a pinned `global.publicBaseUrl` is
  honoured, and the default realm's DID is byte-for-byte what the Host header
  produced.
* **THE REQUEST-ENCRYPTION KEY IS A MEMBER OF THE REALM'S KEY SET — IN EVERY
  PROCESS AND IN PRODUCT MODE ACROSS A RESTART.** This bullet said the key was
  per realm "where it can be": the default realm kept a process key generated
  when `vc_issuer.ts` loaded, the request pool handed ONE key down the fork in
  `STS_VCI_REQUEST_ENC_KEY_PEM`, so in a pooled process every realm shared it and
  a realm's issuer decrypted requests encrypted to another realm's published
  key, and no kind survived a restart. It is `vciRequestEncKey` on
  `helpers.stsKeysFor`'s set now (`common/helpers.js`'s
  makeRequestEncryptionKey()), and the set already had every property the key
  lacked — per realm, written down SEALED in `sts_keys` in product mode,
  decrypted only while used (`keys.plaintextRetention`), agreed across the front
  process and every request worker by the key channel's first-generator-wins.
  `vc_issuer.ts` makes no key: `requestEncryptionKeys()` asks
  `helpers.requestEncryptionKeyFor()` for the AMBIENT realm's, so
  `credential_request_encryption.jwks` at `/realm/<id>/.well-known/openid-credential-issuer`
  publishes that realm's key and only that realm's key decrypts. **What a
  wallet sees is unchanged**: one RSA-OAEP-256 key, kid `sts-req-enc-<thumbprint>`,
  `use: enc`, `key_ops: ["encrypt"]`, of `oid4vci.requestEncryptionKeyBits` read
  in the realm the set is made for. **It is a plain key, not a leaf of the PKI
  hierarchy**: section 10 publishes a bare JWK a wallet trusts because it read it
  out of the issuer's own metadata over TLS, nothing looks for a certificate on
  it, and every certificate `pki.js` issues from a use case is a SIGNING
  certificate while this key only decrypts. A set written by a build from before
  the key joined it is BACKFILLED once on first use — asking the store and the
  shared blob first, so a process adopting a sibling's backfill does not make a
  second key — written down, and offered on as an enrichment
  (`keystore.enriches()`). `tests/vci_request_encryption_key.js` pins all of it.
* **THE LAST-REQUEST RECORD IS PER REALM TOO (2026-09-12)** — `/oid4vci/last_request`
  until #594, `GET /admin-api/oid4vci/last-request` since. It was one `let`, so
  a realm's debugging endpoint reported however another realm's last Credential
  Request had arrived, kid included. **Persisted since 2026-09-14 (#46)**
  (`vc_issuer.lastCredentialRequest`, one key): behind a balancer the wallet's
  request and its read-back land on different nodes, and the other node said
  `seen: false` to a wallet that had encrypted. And **`vc_offers.deferredAccessTokens` is a
  persisted `realms.map()`** keyed by a SHA-256 of the token: it was a `new Set()`
  beside four per-realm stores, so a deferred token minted in one realm was
  deferred in every realm, and in a dispatched service on one worker only.

---

## SPENT ONCE ACROSS THE CLUSTER (2026-09-14, #46) — capability `oid4vc.once`

Three values were a check and a delete (or a write) on a replicated
`realms.map({ persist })`, so once per NODE against one store. Each keeps its
in-memory check first and is then spent through `cluster/cluster_claims.js`;
`vc_issuer.ts` provides the capability, which the row names.

* **The pre-authorized code** — `vc_offers.spendPreAuthorizedCode()`, called by
  the token endpoint in `oauth2.js` right after its delete (scope
  `oid4vci.pre-authorized-code`). Refused `invalid_grant`, `STS-VC-0049`.
  Nothing releases it: a refused token request spent the code before this too.
* **The c_nonce** — `vc_issuer.spendProofNonces()`, now asynchronous, once per
  distinct nonce of a request (scope `oid4vci.c_nonce`). Refused
  `invalid_proof`, `STS-VC-0050`. This also closed the same race INSIDE one
  process: `verifyProofJwt()` awaits the signature, so two concurrent requests
  could both find the nonce before either deleted it.
* **Transaction Code failures** — `checkTxCode()` is asynchronous and counts in
  CLAIMS, not on the record: each wrong code claims the next free slot
  `<code>#1 … #limit` (scope `oid4vci.tx-code-failure`), and the slot it won is
  its number, so concurrent failures on N nodes take different slots and share
  one budget. The record's `txCodeFailures` is only where the probe starts —
  safe because a node writes n only after winning slot n — and what the console
  shows. The last slot spends the code through `spendPreAuthorizedCode()`, so a
  node still holding the record refuses the right code too. **A claims variant
  rather than a counter table** because the limit is at most 100 (five by
  default): no schema, no driver statement, and memory mode counts exactly as
  the record did.

Every claim lives for the value's remaining lifetime plus 60 s of clock
disagreement. A store that cannot be asked refuses (`STS-VC-0051`): the
redemption, the proof, or the wrong-code attempt uncounted.
`tests/cluster_single_use_protocols.js` section 2 holds each against a node
still holding the value, with the empty-store control.

**The bar door's `request_uri` is not in this list, and not by omission**: it
is served as often as it is fetched. Its VERDICT is since 2026-12-22, below.

**A SIGN-IN'S TRANSACTION IS, since 2026-09-17 (#38)** — scope
`oid4vp.sign-in`, the same capability. The response endpoint refuses a second
`direct_post` for it (`STS-VC-0057`), because there the verdict decides whom a
waiting browser is signed in as, and `/authn/wallet/wait` claims the state before it
starts a session, so two polls on two nodes cannot both sign somebody in
(`STS-VC-0062`; a store that cannot be asked, `STS-VC-0063`).

**THE ANSWER ITSELF IS CLAIMED since 2026-12-22** (`takeAnswer()`, scope
`oid4vp.answer`). "Already answered" was read off a verdict that is written
only once an awaited verification has finished, so two answers arriving
together both passed and the later was recorded. A sign-in's is claimed
BEFORE it is verified, since its verdict has always been final, good or bad.
Any other verification's is claimed when an answer has VERIFIED: a refusal
may be tried again and what was accepted is not replaced. Both, and the
Digital Credentials API door, refuse with `STS-VC-0057`; a store that cannot
be asked, `STS-VC-0200`.

**A DEFERRED CREDENTIAL IS CLAIMED TOO** (scope `oid4vci.deferred`,
`STS-VC-0203` when the store cannot be asked), and is its holder's: the
transaction keeps the access token's digest, subject and client, and another
token collects it only for the same subject and client, because section 9.1
lets a wallet return with a refreshed one. Anybody else is answered as for a
transaction nobody issued (`STS-VC-0202`).

## WHAT THE STORES KEEP: DIGESTS, NOT CREDENTIALS (#614, 2026-10-13)

Every store in this family is a declared `realms.map({ persist })`:
journalled, replicated into every request worker and node, and sealed into
`sts_minted` in product mode. #614 (rcbj: a SHA-256 digest instead of a
credential **wherever it is feasible**) has each one keep
`crypto.credentialDigest()` — base64url SHA-256, the one helper — of a
bearer value it only looks up, spends or compares, and drop a whole token
nothing read back. **No migration**: a row persisted before is under the raw
value, is never found under its digest, and expires on its own `expires`.

| Store | Keeps | Why it is safe to |
|---|---|---|
| `vc_offers.preAuthorizedCodes` | keyed by the code's digest; `txCodeDigest`, never `txCode` | the token endpoint looks the code up and spends it; the Transaction Code is compared, digest to digest, with `bytesEqualConstantTime()` |
| `vc_offers.issuerStates` | keyed by the `issuer_state`'s digest | the authorization endpoint only asks whether it knows the value |
| `vc_offers.credentialOffers` | keyed by the offer id's digest; the offer itself WHOLE | the id is looked up; the offer is the exception below |
| `vc_offers.deferredTransactions` | keyed by the `transaction_id`'s digest; no `accessToken` | the deferred endpoint looks the id up; the token was read only to be copied onto the notification row |
| `vc_offers.deferredAccessTokens` | keyed by the token's digest (since 2026-09-12) | membership is the only question |
| `vc_offers.signingAlgTokens` | keyed by the token's digest (2026-10-16) | the algorithm a portal offer chose, looked up by the token |
| `vc_issued.bySubject`, `vc_issued.byNotification` | keyed by the subject's digest, and by the `notification_id` (2026-10-17) | the issued register's two indexes, so a person's history and Remove and a wallet's notification are lookups, never scans |
| `vc_trusted_list.state` | one row per realm (2026-10-17) | the signed trusted list, its content digest and sequence number |
| `vc_issuer.vciNonces` | keyed by `vc_issuer.nonceKey()`, the nonce's digest | a proof's nonce is looked up and spent |
| `vc_issuer.notificationIds` | the id WHOLE; no `accessToken` | the token was never read; the id is an identifier, like a `jti` |
| `vc_verifier.vpTransactions` | a verdict's `presentationDigest` and verified claims; never the presentation | the presentation was read only by `?state=` and the log |

**The four `vc_offers` stores are a facade, `DigestKeyedStore`**, that hashes
whatever `get`/`set`/`has`/`delete` are given, because two of their readers
are not this family's — `oauth-oidc/oauth2.ts` reads the codes and the
issuer states — and a caller that SET a raw key would put the credential
back. That is `deferredAccessTokens`' argument again. Iteration is
`forEachDigest()` and removal by what it hands out is `deleteDigest()`,
named so nobody passes a digest to `delete()` and hashes it twice;
`logout/logout.ts`'s pre-authorized-code row is the one outside walker.
`vciNonces` is hashed at its call sites instead, because the cache
registry's ejector and rows walk the plain store. The cluster claims a code,
a nonce and a Transaction Code failure are spent through hash their own
value (`cluster/cluster_claims.js`), so they are handed what arrived.

**THE TRANSACTION CODE'S DIGEST IS NOT A SECRET, AND THE COMMENT SAYS SO.**
Five digits by default: ninety thousand hashes recover it from the row,
offline, in well under a second. What `txCodeDigest` buys is that the row no
longer carries the code beside the pre-authorized code it unlocks; the
protection against guessing is the online attempt limit
(`oid4vci.txCodeMaxAttempts`) and the offer's short life.

**What stays whole, and why:**

* **The offer served by reference** (`credentialOffers`' value), pre-authorized
  code and all: OpenID4VCI section 4.1.3 has the wallet fetch it, so the
  exact document is served from here for `oid4vci.offerTtlS`.
* **The Request Object** (`vpTransactions`' `requestObject`): served to the
  wallet by reference.
* **`notification_id`**: it authorizes nothing but reporting what the wallet
  did with one credential, behind a token this issuer signed.
* **OpenID4VP `state` and the request id** (`vpRequests`): public
  identifiers rather than bearer values. `state` travels in the Authorization
  Request — by value in the wallet URL or QR code, by reference to anybody
  holding the `request_uri` — and back in the wallet's answer; it is the
  console's handle for a verification (`GET /admin-api/verifications?state=`,
  the open list). Holding it lets nobody do more than answer with a
  presentation, which must still carry this request's nonce and audience and
  a holder proof. A sign-in's credentials on the same record are already
  digests (`bindingHash`, `responseCodeHash`).

**The log follows the store**: the presentation's `logArtifact()` lines name
it by `presentationDigest` (and an SD-JWT's part count), never the
`vp_token`. `tests/vc_store_digests.js` drives each flow and then reads each
store for the raw value, as a key and anywhere in a row's JSON.

---

## THE BBS KEY IS THE REALM'S, AND ROTATES (2026-09-22, #49 P5, rcbj's D6 answer)

The key bbs-2023 proofs are signed with was one pair for the whole service (a
cluster secret, handed to workers in an environment variable at fork), so it
could never change while the service ran. It is a member of each realm's key
set now — `helpers.bbsKeyPair()` makes it on first use, the post-quantum
keys' way — and the signing unit `bbs:BBS`: a next key published ahead, a
promotion, and retired keys verifying through their grace. Because it signs
only credentials it rotates on `signing.credentialRotationIntervalDays` and
its grace outlasts every credential lifetime (`common/signing_rotation.ts`).

**AN ldp_vc NAMES ITS KEY BY KID** — `#bbs-<kid>` in the DID document,
`/bbs/keys/<kid>` without a DID — where it named `#bbs-1` and `/bbs/keys/1`,
which after a rotation would have resolved to a key the credential was not
signed with. The DID document and `/bbs/keys/<kid>` publish every live
generation; `/bbs/keys/1` is kept as the name of the current one. The
Verifier checks a W3C derived proof under the generation its
`verificationMethod` names by kid, and under no other (STS-VC-0184, #1878);
it tries the pre-1.1 envelope against the named one first, then the rest.
**Realms no longer share one BBS key**, which the header note in
`vc_verifier.ts` about the issuer being disclosed already assumed was not
needed to tell them apart.


---

## bbs-2023 IS W3C's CRYPTOSUITE (#1878, 2026-11-17, rcbj: "Bad to have things that are not spec compliant")

**UNTIL 1.1.0 THIS SERVICE'S `bbs-2023` WAS ITS OWN FORMAT under the W3C
name**: every canonical statement a BBS message, the header the proof
options' N-Quads, the proofValue the raw signature, and a presentation an
envelope `{ cryptosuite, proof, disclosedStatements, disclosedIndexes,
proofOptions }` beside a raw BBS proof. Nothing else could verify what it
issued, and it could verify nothing else; every test was a round trip through
its own code, which is exactly how a private format passes.
id-proto-debugger's wallet and Verifier had copied it (rcbj/id-proto-debugger
#470, B1) and move with it.

**`vc_bbs.ts` IS THE CRYPTOSUITE NOW**, W3C Data Integrity BBS Cryptosuites
v1.0 (CRD 2026-09-10), baseline, step for step: Create Base Proof (3.3.1-2,
serialized 3.2.1, `0xd95d02`), Add Derived Proof (3.3.3, 3.2.3, `0xd95d03`),
Verify Derived Proof (3.3.4-5). Its generic steps — skolemize, selectJsonLd,
canonicalize-and-group, label replacement — are `vc_ecdsa_sd.ts`'s (which
exports two more of them for it); what is bbs-2023's own is the SHUFFLED
label map (`b` + the rank of each label's HMAC), the header (proofHash ‖
mandatoryHash), the two CBOR encodings (the label map compressed to
integers) and the BBS calls, which are `common/crypto.js`'s door to
`common/crypto_impl/bbs2023.js` (rule 3r). That file keeps the primitives,
the Multikey and, READ ONLY, the old format. The at-risk features (headers
0x04-0x09) are refused by name, not misread.

* **The issuer** (`buildLdpVc()`) signs with mandatory pointers per
  configuration (`oid4vci.ldpVcMandatoryPointers`,
  `oid4vci.ldpVcDidMandatoryPointers`, `/issuer,/type,/validFrom,/validUntil`
  by default — the three statements a sign-in needs, made mandatory rather
  than left to the holder) and verifies its own base proof before handing it
  out (`verifyBaseProof()`, which no section defines because no verifier is
  ever given one). A pointer that names nothing refuses the issuance
  (STS-VC-0180). **No `created`** (the privacy considerations; Digital
  Bazaar drops it too) — so two issuances are told apart by `validFrom`, and
  no two proofs are alike anyway: each draws its own HMAC key.
* **The key** is vc-di-bbs 2.1.1's Multikey (`z`, base58btc, `0xeb01`,
  96 bytes — `zUC7…` usually, `zUC6…` for a key whose first bytes are
  low, so a test decodes it rather than matching a prefix, run #478), at
  `/bbs/keys/<kid>` and in the DID document.
  It was `u` and the raw bytes.
* **The Verifier** (`verifyLdpVc()` → `verifyBbsRevealDocument()`) reads its
  facts from the statements IT rebuilt from the reveal document, never from
  a list the holder sent. A bare derived proof's presentation header must be
  the nonce (its only replay protection); inside a VP — whose own proof binds
  challenge and domain, B.1.3.2.5 — it may be the nonce or empty, never
  anything else (STS-VC-0185).

**THE TRANSITION IS rcbj's DECISION (#1878, 2026-11-17).** By default a
realm issues and accepts only W3C bbs-2023, and the old envelope is refused
BY NAME as the pre-W3C, non-standard format (STS-VC-0181), whatever it is
labelled (a 1.0 wallet labels it `bbs-2023`). Credentials issued by 1.0
cannot be presented; their holders need a reissue. **`oid4vc.bbs2023LegacyFormat`**
(per realm, off; "add a flag to use the old format per realm") makes a realm
USE the old format, which here means BOTH halves: it ISSUES `ldp_vc` in it
(`bbs2023.legacyIssue()`, self-checked by `legacyVerifyBase()`, STS-VC-0183
per credential) and ACCEPTS the envelope (`verifyLegacyBbsEnvelope()`,
STS-VC-0182 per presentation), W3C presentations still accepted beside it.
Both, because the only reason for the flag is a wallet that speaks only the
old format, and such a wallet needs a credential it can derive from as much
as a Verifier that reads what it derives; verify-only would serve nobody
once the 1.0 credentials (30 days by default) expired. **The old format is
never named `bbs-2023`**: the credential's proof says `iya-bbs-2023-legacy`,
and so do the issuer metadata's `credential_signing_alg_values_supported`
(`vciSigningAlgsFor()`) and the Verifier's `cryptosuite_values` (beside
`bbs-2023`). A 1.0 wallet that checks the proof's label would not take such a
credential: the price of that rule, and named in the flag's description.

**THE TESTS ARE AGAINST WHAT NOBODY HERE WROTE** (`tests/vc_bbs2023.js`):
the specification's TestVectors, byte for byte for everything but the BBS
proof itself (randomized; the vectors' mocked random scalars could not be
reproduced through `@digitalbazaar/bbs-signatures`' mock hook with either
DST the drafts name, so B10 re-serializes the vector's own BBS proof with
this file's label map and indexes and compares the whole proofValue), and
Digital Bazaar's `@digitalbazaar/bbs-2023-cryptosuite` both ways — pinned by
w3c/vc-di-bbs-test-suite's lockfile, in the tests image only. Two vector
quirks are worth knowing: the `prc` set's `prCredUnsigned.json` at the top of
TestVectors/ was edited after its intermediate values were made, so the test
takes the unsigned document from `prc/addSignedSDBase.json`; and the
vectors' base proofs carry `created`, so the test passes it.

---

## 3bn. THE W3C VC API AND THE W3C SUITES (#194-#199, 2026-09-26; A PRODUCT SURFACE SINCE #598, 2026-10-12)

The Verifiable Credentials and DID Working Groups' own test suites — VC Data
Model 2.0, Data Integrity EdDSA and ECDSA, Bitstring Status List,
VC-JOSE-COSE and DID Core — drive an implementation through the W3C CCG
VC-API: an issuer that secures a credential it is HANDED, verifiers, a
status change. OpenID4VCI never secures a document a caller wrote and
OpenID4VP judges a presentation against its own query, so `vc_api.ts` is an
ADAPTER — and what it adapts to is this directory's machinery, not a copy:
the cryptosuites are `vc_data_integrity.ts`'s, the keys are the realm key
set's Ed25519, P-256 and P-384 members (`realmKeyFor()`, named by their
did:key), a credential's status is an index `vc_status.ts` allocates, and a
status change is `vc_status.changeStatus()` — the act `/admin/vc/monitor`
performs, one of the three that DISOWN a credential (*Disowned*, above).

**A PRODUCT SURFACE SINCE #598 (rcbj's decision 2 on #591), AND OFF BY
DEFAULT.** It was a test control — development-only under #585's
demonstration mark (removed by #599), because an endpoint that signs whatever it is handed with a
realm's key is what a conformance suite needs. Making it a surface a
deployment may expose changed six things, each argued in `vc_api.ts`'s
header:

* **`vcApi.enabled`, per realm, off.** Off, every route answers **501**
  (`STS-VC-0120`) with the VC API's error shape before a token is read —
  `scim.enabled`'s, `ssf.enabled`'s and `xacml.enabled`'s answer, not
  Express's 404: the feature is off, the URL is not wrong, and
  `/admin/sts-metadata`'s list stays true in every realm (each row's
  `effect` says so). The setting is drawn on `/admin/vc`'s OpenID4VCI tab
  (the `W3C VC API` group, `SETTING_HOMES`).
* **KEYS OF ITS OWN** — the realm key set's `vcApiKeys` member
  (`common/helpers.js` makeVcApiKeys(), `vc_data_integrity.ts`
  `vcApiKeyFor()`): Ed25519, P-256 and P-384, made with the set, sealed in
  product, shared across processes like the browser device keys, carried
  over a rotation unchanged (a did:key IS its key), and never published or a
  candidate of `ownCandidatesFor()`. It signed with the realm's token keys
  (`extraKeys`) until then, and a `jose-p256` issue was a compact JWS over a
  document the caller wrote: any `iss`/`sub`/`aud` it liked, signed by a key
  `verifyOwnJws()` tries for any kid it does not know (RFC 8725 section
  3.12). `realmKeyFor()` still signs the status lists' JSON-LD form.
* **TWO HYBRID `vc+cose` ISSUERS (#2635, part of #2632)** —
  `cose-ml-dsa-87-es384` and `cose-ml-dsa-65-es384`, a COSE_Sign1 under
  draft-ietf-jose-pq-composite-sigs-07's PROVISIONAL identifiers. Their keys
  are DERIVED, not made (`helpers.js` vcApiCompositeKeyFor(): HKDF-SHA-384
  over the VC-API P-384 private key, then `pq_jose.js` generateFromSeed()),
  so they need no new key-set member, no arbitration and no claim: every
  worker and node derives the same key from the agreed input, and a set the
  store refused takes its derivation with it (the cache is a WeakMap on the
  input KeyObject). Named by a did:jwk (`#0`), because no multicodec names a
  composite key. OFF until `cose.algorithms` NAMES the algorithm with
  `keys.postQuantumSigning` on (`signature_policy.ts`; `STS-KEYS-0186`,
  `STS-KEYS-0282`): until then they are left out of `GET /vc-api/issuers`
  and an issue or a proof with them is refused before an index is allocated
  (`hybridRefusal()`). The `vc+cose` verifier accepts the two only while
  `keys.postQuantumSigning` is on (`VcJoseCose.coseAlgorithms()`); a `vc+jwt`
  keeps `ALGORITHMS`. **The Status List Token is exempt**: the codec's
  `SIGN1_ALGS` names the hybrids for an envelope, and `cwtInput()` refuses
  anything outside the status list's own `COSE_ALGS`.
* **AUTHENTICATED IN EVERY MODE**, as before: an OAuth 2.0 access token this
  realm issued, verified, not revoked, carrying `vc-api:issue` or
  `vc-api:verify` — PROTECTED scopes (`common/scope_policy.ts`), issued only
  to a client an administrator declared them on, re-checked on every call
  (`STS-VC-0101`). The file reads no mode predicate at all.
* **RATE LIMITED** after the token, per client and per address, per realm
  (`vcApi.maxPerWindow`, `STS-VC-0121`) — `xacml.pipMaxPerWindow`'s
  arrangement, because signing and canonicalizing cost CPU.
* **AN OPTION IT DOES NOT UNDERSTAND IS REFUSED** (`STS-VC-0122`), as
  VCALM says it MUST be, each known option's shape checked. That closed a
  hole the test control had: `securedByEnvelope`, the verifier's own
  "an envelope already verified this", was read from the CALLER's options,
  and a verify carrying it was `verified: true` with no proof checked. It is
  an argument now. A private member under `verificationMethod` is refused
  rather than ignored. The DID queries go through `validation.check()`.
* **THE STATUS-LIST PUBLISH LEFT** for `POST /admin-api/vc-status/publish`
  (Admin Write) and a *Publish now* button on Monitoring → Verifiable
  Credentials (`admin-ui/vc_status_admin.ts`): it was the suites' hook beside the list,
  a list here is computed on every read, and an act that only says so is an
  operator's.

`vc_api.issued` (credential id → status index) moved to the GLOBAL tier
(`persistence/tiers.js`) beside `vc_status.entries`, so a status change
reaches its index from any cell; `/vc-api` stays `local` in
`common/cell_placement.ts`, since nothing it reads is a person's.

**NOTHING IS FETCHED, WHICH IS WHY THE RDFC SUITES COULD BE ADDED AT ALL.**
`vc_data_integrity.ts`'s header argued JCS for the holder proof because an
RDFC suite needs every `@context` resolved. `vc_jsonld.ts` resolves them
from the files it ships and refuses every other URL, so a document naming
an unknown context is refused with the URL named, and a verification method
must be a `did:key` or `did:jwk` (the adapter's DID resolver likewise
answers only those and this realm's own `did:web`). The RDFC suites are
still NOT the default: `SUPPORTED_CRYPTOSUITES` is the JCS four, and the
sign-in's holder proof asks for no other.

**`ecdsa-sd-2023` IS P-256 ONLY**, because section 3.5.8 fixes a derived
proof's base signature at 64 bytes and its labels at 32; it is implemented
from the specification's steps (a derived proof from its base proof is
byte for byte its Appendix vector — `tests/vc_rdfc_suites.js`), not with
the Digital Bazaar library the suite derives with, so the two check each
other (`vendored/bbs2023.js`'s argument, made again).

**A SIGNATURE COVERS THE WHOLE DOCUMENT, OR THERE IS NONE (2026-12-22).**
Two ways it did not:

* The selective-disclosure steps replaced blank node labels anywhere in an
  N-Quad's LINE, literals included, as a plain `/_:\S+/` does. A claim of
  `code _:alpha` was signed as `code _:undefined`, and a holder could disclose
  `code _:beta` under the same proof, in `ecdsa-sd-2023` and `bbs-2023` alike.
  `vc_ecdsa_sd.ts`'s `LABELS` and `SKOLEMS` match a literal and an IRI first
  and hand them back, and a label the map does not name is an error.
* A `@vocab` value that expands to nothing (`@something`, a term the context
  sets to null) is dropped by the conversion to RDF and passes safe mode.
  `VcJsonLd.expand()` refuses it (STS-VC-0205) and `canonize()` works from
  that expansion, so signing and verifying agree. A JSON `null` is still
  dropped, as JSON-LD defines it.

**AND CHECKING ONE HAS A LIMIT**, because all of it runs on the thread that
serves everybody, before the signature is known to be good:
`common/crypto_impl/jsonld_bounds.js` bounds a document's values, depth and
text (STS-VC-0204), `MAX_PROOFS` a set, and `bbs2023.js`'s `proofProblem()`
the messages a BBS proof claims to be about (STS-VC-0206), at over 2 ms each.
Issuing holds to the same bounds. The array of mandatory indexes is read into
a `Set` for the same reason. `ecdsa-sd-2023` signs for itself, so it asks the
realm's `vc.cryptosuites` and `vc.acceptedCryptosuites` itself too.
`tests/vc_signed_whole.js`.

**WHO SIGNED IT IS A WARNING, NOT A REFUSAL, AT THIS VERIFIER.**
Verification is that every proof verifies against a key its method's
controller authorizes (Data Integrity); whether that controller is the
credential's `issuer` is validation (VCDM 2.0 section 7.2), and the
specifications' own vectors name an https issuer and sign with a did:key.
The sign-in door keeps its stricter rule.

### What the suites found, and what changed

| Found by | Defect | Fixed in |
|---|---|---|
| VC Data Model 2.0 | a `name` or `description` with `@direction` could not be canonicalized: safe mode refused it as lossy without `rdfDirection: 'i18n-datatype'` | `vc_jsonld.ts` |
| Data Integrity EdDSA | a proof CHAIN (`previousProof`) was refused outright | `vc_data_integrity.ts` `verifyAllProofs()` |
| Data Integrity ECDSA | requiring the proof's controller to be the issuer refused the specification's own vectors | `vc_api.ts`, a warning |
| ecdsa-sd-2023 vectors | jsonld 9 reads rdf-canonize's options from `canonizeOptions`; `canonicalIdMap` passed at the top level was silently ignored, so every label was `undefined` | `vc_jsonld.ts` |
| VC-JOSE-COSE | `typ` and COSE header 16 are SHOULDs: a missing one was refused, and only a CONTRADICTING one may be | `vc_jose_cose.ts` `kindOf()` |
| DID Core (fixture generation) | the did:web document published `Multikey` methods under a context that defines neither `Multikey` nor `publicKeyMultibase` | `vc_did.ts` |

The documented exceptions — each a suite fixture disagreeing with a
specification, recorded with its clause in the job and on the ticket: the
VC Data Model suite's enveloped presentation carries a `vp` claim
VC-JOSE-COSE section 1.1.2.1 forbids (#194, three tests); the VC-JOSE-COSE
suite's "unknown extensions" are defined by the examples context's `@vocab`,
its presentation fixture expired in 2024 (RFC 7519 section 4.1.4), and two
presentations carry a credential signed by a key it does not supply or that
is not a JWS at all (#198, four tests); the DID suite asks an UNSUCCESSFUL
resolveRepresentation for a contentType and a parseable stream (#199, one).

### Not built

zcap authorization (OAuth only); VCALM's workflows and exchanges,
challenges, credential and presentation storage, its `operation:path`
scopes, and issuer instances configured per realm (they are fixed, one per
mechanism and curve); a Key Binding JWT on an SD-JWT presentation is
reported, not checked; `ecdsa-sd-2023` over P-384 (see above); DID
parameters (`service`, `versionId`, …) and any did:web but the realm's own;
Bitstring Status Lists of the `message` purpose (`statusSize` > 1); the
bbs-2023 suite at the adapter (no ticket asks for its suite).

`tests/vc_jsonld.js`, `tests/vc_rdfc_suites.js`, `tests/vc_data_model.js`,
`tests/vc_jose_cose.js` and `tests/vc_api.js` hold the libraries in process;
the six `tests/protocol/sts_*_suite.js` jobs run the W3C suites
(`tests/CLAUDE.md`, *The W3C VC and DID suites*).

## THE DEMONSTRATION LEFT THE SERVICE (#594, 2026-10-12)

**The OpenID4VC demonstration is the development companion's** (`companion/`,
rcbj's decision 1 on #591): the issuer's page `/issuer`, the offer
`/issuer/offer`, the bar door `/oid4vp/verifier`, its start `/oid4vp/start`,
its closing page `/oid4vp/done`, their script `/issuer/demo.js` and API
`/vc-demo-api` (the static surface #582 made them), and the non-spec
`/oid4vp/result/:state` are no longer routes of this service in any mode.
`companion/CLAUDE.md` argues the companion; what changed HERE:

* **A VERIFICATION STARTS ONLY AT `POST /admin-api/verifications/start`**
  (#587) and is read at `GET /admin-api/verifications?state=`.
  `startVerification(req, asked, where, options)` is everything the start
  page did before it sent anything — the `OID4VC_QUERY` check
  (`checkParsed()`), `prepareSignedClientId()`, `buildVpRequest()`,
  `vpRequestQuery()` and `vpWalletFor()` — and returns `{ ok, record,
  query, wallet, walletUrl, requestUri, mode }` or `{ ok: false, status,
  code, error }`; `verificationOutcome(state)` reads the store directly (not
  `transactionFor()`, which removes an expired transaction: "what did it
  decide" outlives "may it still be answered"); `recentVerifications()`
  lists the open ones for the console and the bare `GET`, never a sign-in's;
  `START_VOCABULARY` is the operation's closed sets (#86). The companion's
  bar door is an application calling these.
* **THE RESPONSE ENDPOINT'S `redirect_uri` IS THE STARTER'S** (OpenID4VP 1.0
  section 8.2). It named `/oid4vp/done?state=…` for every verification that
  was not a sign-in — a demonstration page, so a product verification sent
  the person to a 404. The start now names it (`redirect_uri`, checked by
  `completionUriFor()`: the calling client's registered redirect URIs where
  only registered addresses are accepted, any absolute http(s) URL without a
  fragment elsewhere, `STS-VC-0123` otherwise), it rides on the transaction
  as `completionUri`, and `afterResponseUri()` answers it. A start that
  named none is answered `{}` — no `redirect_uri` — and a SIOPv2
  `form_post` answer with no page is told in plain text that it arrived. A
  SIGN-IN's transaction is unchanged: its wallet goes back to the sign-in's
  own page with the `response_code`.
* **NOBODY HERE MAKES A SAME-DEVICE OFFER ANY MORE.** `makeOffer()` and
  `buildCredentialOffer()` keep the H.1 branch (an `issuer_state` the
  authorization endpoint honours), and the portal makes the two
  pre-authorized ones (#589); the companion makes its same-device offer
  itself with no `issuer_state`, which section 4.1.1 allows. `walletFor()`
  and `oid4vci.allowedWalletUrls` went with the offer page — the portal's
  link goes to the configured wallet only (`configuredWalletUrl()`).
* **THE ISSUER'S READBACKS ARE ADMIN READ OPERATIONS**: `GET
  /admin-api/oid4vci/last-request` (`lastCredentialRequest()`, the record
  per realm and persisted as before) and `GET
  /admin-api/oid4vci/notifications?id=` (`notificationRecord()`, 404
  `STS-VC-0024`). They were `/oid4vci/last_request` and
  `/oid4vci/notification/:id`, answered to anybody in a development realm.
* **`/did/generate` IS GONE**, with `oid4vci.generatedDidCredentialLifetimeS`:
  it minted a did:jwk and a credential signed by it for tests, and test
  tooling makes its own keys (`sts_did_test_suite.js` makes its did:jwk from
  a P-256 key of its own).
* **RETIRED CODES**: `STS-VC-0025`, `0026` (the offer page's query and
  wallet), `0046` (`/did/generate`'s method), `0116`–`0119` (`/vc-demo-api`'s
  binding). Never reused.

The protocol endpoints are unchanged: the issuer metadata, the credential,
nonce, deferred and notification endpoints, the token endpoint's
pre-authorized grant, `/oid4vci/credential-offer/{id}`, the request object,
the response endpoint (but for the `redirect_uri` above), the DC API and the
status lists.

`tests/admin_api_verifications.js` holds the start and the outcome,
`tests/oid4vp_sign_in.js` section 7 the starter's page and its absence,
`tests/oauth_oid4vc_hardcoded.js` 6a that none of the demonstration's
routes exists, and `tests/companion.js` the companion.

## This family's demonstrations (#585, #591)

Nothing of this family is a demonstration any more: the OpenID4VC
demonstration left for the development companion on #594 (above), and the W3C
VC API, the last one here, became a product surface on #598. **Not ever**
`/oid4vp/request/{id}`, `/oid4vp/response` or `/oid4vp/verifier-certificate`,
which a real feature (`/authn/wallet`, `POST /admin-api/verifications/start`)
uses and #569's rule keeps unchanged. The development-only mark #585 put on
the rest was removed by #599 with nothing left to carry it (`common/CLAUDE.md`,
`mode.js`); `tests/demo_endpoints.js` guards that none comes back.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`Oid4vcProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## THREE THINGS READ TOO KINDLY (2026-12-22)

* **A proof's `iat` must be a number.** Every comparison with NaN is false,
  so one that was no number was always inside the window.
* **A proof's `jwk` may carry no private member** (Appendix F.1,
  `STS-VC-0201`; `PRIVATE_JWK_MEMBERS`): it is copied into the credential's
  `cnf`, which everyone the credential is shown to reads.
* **An encrypted answer belongs to the transaction whose key opened it**; an
  inner `state` naming another is refused (`STS-VC-0096`).

## A wallet is issued nothing its holder's home did not confirm (2026-12-29)

`homeRefuses()` asks `cell_sessions.confirmSubject()` about the access token's
person at the credential endpoint, before a nonce is spent, and at the
deferred endpoint, before the transaction is read. Unanswered is a 503
`temporarily_unavailable`, refused is `credential_request_denied`, both
`STS-CELL-0056`. `tests/cell_home_unanswered.js`.
