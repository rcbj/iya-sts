---
title: OpenID4VP
---

# OpenID for Verifiable Presentations, wallet sign-in and DIDs

iya-sts is a **Verifier** for
[OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html),
using DCQL queries. It verifies what a wallet presents, check by check, in all
four credential formats its [issuer](oid4vci.md) mints, including an
ISO/IEC 18013-5 mdoc (`mso_mdoc`). A foreign mdoc is accepted from an issuer
you trust. A verified presentation is also **a way to sign in**: *Sign in with a wallet* on
the sign-in screen, including through the
[W3C Digital Credentials API](https://www.w3.org/TR/digital-credentials/). The
issuer has a [DID](https://www.w3.org/TR/did-core/) of its own, published as a
`did:web` document and linked to its origin by a
[DIF Well Known DID Configuration](https://identity.foundation/.well-known/resources/did-configuration/).
Every [trust realm](trust-realms.md) has its own Verifier, sign-in register,
DID and settings.

## Features

### Two Verifiers, one set of checks

There are two ways into the Verifier, and they differ in what a presentation
that verifies leads to.

* **A verification** started through the management API is a relying
  party's presentation request. A presentation there is verified, the verdict
  is recorded, and nobody is signed in, because nobody there asked to be. The
  holder is still recorded on `/admin/users`, as every accepted credential is.
* **The wallet sign-in** at `/authn/wallet` builds its request through the same
  Verifier and starts a session when the presentation passes its extra rules
  (see *Signing in with a wallet*).

The Verifier's endpoints:

| Path | What it is |
|---|---|
| `GET /oid4vp/request/{id}` | the signed Request Object, fetched by reference (`request_uri`) |
| `GET /oid4vp/verifier-certificate` | the Verifier's `x509_san_dns` and `x509_hash` Client Identifiers, its certificate chain and the trust anchor (see *The x509 prefixes*) |
| `POST /oid4vp/response` | the Response URI (`response_mode` `direct_post`, or `direct_post.jwt` when the start asks for it: the request then carries one ephemeral key per algorithm in `oid4vp.responseEncryptionKeyAlgs` in `client_metadata.jwks`, and the wallet posts one `response` encrypted to one of them), where the `vp_token` arrives and is verified. The request's `client_metadata` carries only what OpenID4VP 1.0 section 5.1 lists (`vp_formats_supported`, and `jwks` with `encrypted_response_enc_values_supported` for an encrypted response) |

**A verification is started through the management API** (#587), in every
mode: `POST /admin-api/verifications/start` (Admin Write) takes `format`,
`by`, `client_id_prefix`, `response_type`, `response_mode`, `mode`, `wallet`
and `redirect_uri`, all optional, and answers JSON: the `state`, the
`walletUrl` a same-device start sends the holder to, the `requestUri`
(`openid4vp://`, or `siopv2://` for an ID Token alone) a cross-device QR code
carries, the `request_uri` of a request by reference, and the `redirectUri`
it was given. `GET /admin-api/verifications?state=` (Admin Read) answers the
verdict, with `found: true`, and 404 for a state with no record; without
`state` it lists the realm's open verifications, newest first, each with what
it asked and what it decided (claim names, never a value). A wallet sign-in is
not listed there. The console's twin is the *Start a verification* form and
the *Open verifications* list on the Verifiable Credentials page's Verifier
request tab.

**`redirect_uri` is the starter's own page** that the Response Endpoint sends
the wallet to once it has answered (OpenID4VP 1.0 section 8.2). Where only
registered addresses are accepted (product mode), it must be one of the
calling client's registered redirect URIs, matched whole; otherwise any
absolute `http` or `https` URL without a fragment. Anything else is refused
400 (`STS-VC-0123`). When a start names none, `POST /oid4vp/response` answers
`{}`, with no `redirect_uri`, and a SIOPv2 `form_post` response gets a 200
`text/plain` message saying it was received instead of a 303. Until #594 the
service always named its own `/oid4vp/done?state=…` page.

```bash
curl -s -X POST "$STS/admin-api/verifications/start" \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"format":"dc+sd-jwt","by":"reference"}'
curl -s "$STS/admin-api/verifications?state=$STATE" \
     -H "Authorization: Bearer $TOKEN"
```

The service draws no verifier page of its own. In development, the
[companion](docker-compose.md#the-companion-development-only)'s bar door is a
click-through verifier: it starts a verification with these two operations,
naming its own completion page as the `redirect_uri`. Until #594 the service
drew that page at `/oid4vp/verifier`, `/oid4vp/start` and `/oid4vp/done`.

A request **by value** uses the `redirect_uri:` client identifier prefix. A
request **by reference** uses the configured `oid4vp.clientId` and a Request
Object ([RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)) signed with this
realm's key, whose certificate chain is named as
`oid4vp.requestObjectCertificateHeader` says. The `client_metadata` advertises
all four formats, an mdoc's algorithms as COSE identifiers. The `dcql_query` states what this request wants.

### What the Verifier checks

For an **SD-JWT VC** (`dc+sd-jwt`, [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)
section 7.3 and OpenID4VP's Key Binding rules):

* the issuer-signed JWT verifies against the issuer's key, and its `typ` is an
  SD-JWT VC media type;
* every Disclosure presented hashes to a digest in `_sd`;
* the Key Binding JWT has `typ` `kb+jwt`, is not `alg: none`, and verifies
  against the `cnf` key **in the credential**;
* its `sd_hash` covers exactly the bytes presented;
* its `nonce` is this request's, its `aud` is this Verifier, and its `iat` is
  no older than `oid4vp.kbMaxAgeS`;
* the credential is inside its validity window, its `vct` is
  `oid4vp.expectedVct`, and every claim the query asked for is present. A claim
  asked for and not presented fails by name.

For **`jwt_vc_json`** the Verifiable Presentation JWT must be signed by the
credential's `cnf` key and carry this request's `nonce`, `aud`, and a fresh
`iat`. For **`ldp_vc`** the presentation is a W3C `bbs-2023` reveal
document (W3C Data Integrity BBS Cryptosuites v1.0): the Verifier
canonicalizes it, relabels it with the proof's label map, and verifies the
derived proof against the realm's BBS key that its `verificationMethod`
names. Presented on its own, the derived proof's presentation header must be
the request's nonce. Where the query asks for holder binding, a W3C
`VerifiablePresentation` around it must carry a
Data Integrity proof (`challenge` = the nonce, `domain` = the audience) made by
the holder's `did:jwk`, and the presentation header may then be the nonce or
empty. A presentation in the non-standard format iya-sts 1.0 used is refused
(`STS-VC-0181`) unless the realm has `oid4vc.bbs2023LegacyFormat` on
([Verifiable credentials](verifiable-credentials.md#credentials-issued-before-110)). Three cryptosuites are accepted for that proof:
`ecdsa-jcs-2019`, `eddsa-jcs-2022` and `mldsa44-jcs-2024`.

For an **ISO mdoc** (`mso_mdoc`, OpenID4VP Appendix B.2 and ISO/IEC 18013-5
section 9.3.1), the presentation is a base64url `DeviceResponse` with one
document:

* the document signer certificate in `issuerAuth`'s `x5chain` chains to a
  certificate in `oid4vp.mdocTrustAnchors`, and is checked for revocation;
* `issuerAuth` verifies against that certificate's key;
* the Mobile Security Object names the document's `docType`, which is
  `oid4vp.expectedDoctype`, and is valid now, and it was signed while the
  document signer certificate was valid;
* every disclosed element hashes to the digest the Mobile Security Object
  holds for it;
* the `deviceSignature` verifies against the Mobile Security Object's device
  key over the session transcript (Appendix B.2.6.1), which binds this
  request's Client Identifier, nonce, Response URI and, for
  `direct_post.jwt`, the key the response was encrypted to. A `deviceMac` is
  refused;
* a device-signed element is accepted only where the issuer authorized it;
* every element the query asked for, in `oid4vp.mdocNamespace`, is present.

With `oid4vp.mdocTrustAnchors` empty, a presentation is trusted only once
this realm's own Issuing Authority CA has been minted (the first issuance,
or `GET /oid4vci/mdoc-iaca`). A wallet sign-in accepts an mdoc only when
this realm issued it. The Digital Credentials API does not carry an mdoc.

The Key Binding JWT accepts every asymmetric algorithm the issuer binds
credentials to. A holder may bind a credential to an ML-DSA-44 key, and this
realm may sign credentials with ML-DSA, SLH-DSA or a composite; the Verifier
checks all of them, unless the realm is in
[wallet compatibility mode](#wallet-compatibility-mode).

### Post-quantum algorithms

For the `dc+sd-jwt` and `jwt_vc_json` formats, and for the Request Object, the
Verifier speaks twelve post-quantum and composite JWS algorithms beside the
classical ones:

| Algorithm | Defined by |
|---|---|
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | RFC 9964 (registered for JOSE) |
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | draft-ietf-cose-sphincs-plus |
| `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519` | draft-ietf-jose-pq-composite-sigs-07 |
| `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | draft-ietf-jose-pq-composite-sigs-03 (dropped by -07, still accepted and signed) |

Each can sign the Request Object (`oid4vp.x509SigningAlgorithm` for the x509
prefixes, `oid4vp.requestObjectSigningAlgorithm` for the others), and each is
accepted on a credential this realm or a [trusted issuer](#trusted-issuers)
signed, on that issuer's status list, and on a Key Binding JWT or VP JWT.
`ldp_vc` is not affected: its credential is `bbs-2023`, and its holder
cryptosuites are listed above.

No wallet in use today accepts these algorithms, and OpenID4VC HAIP has a
wallet accept ES256. Sign Request Objects with one only for a wallet you know
reads it.

### Wallet compatibility mode

`oid4vc.walletCompatibility` (off by default) turns every algorithm in the
table above off for OpenID4VCI and OpenID4VP in the realm. They are the ones
a wallet would refuse today, or that only an Internet-Draft defines. With it
on:

* The issuer's and the Verifier's metadata name none of them for the JOSE
  formats.
* A Request Object or a credential named for one is refused, with
  `STS-VC-0152` in the log. Nothing is signed with another algorithm in its
  place: set a classical one.
* A credential, Key Binding JWT, VP JWT, proof of possession or foreign status
  list signed with one is refused (`STS-VC-0153`).

`ldp_vc` and every other protocol are unchanged. `keys.postQuantumSigning`
is the switch that turns post-quantum signing off for the whole realm.

### Trusted issuers

By default the Verifier trusts **this realm's own issuer** alone. PEM
certificates in `oid4vp.trustedIssuerCertificates` add issuers whose SD-JWT VC
or `jwt_vc_json` signatures are accepted. A certificate is used as a key. No
chain is built, but the certificate's revocation is consulted when it verifies
a credential, under `pki.revocationCheck` (see [PKI](pki.md)).

A certificate may hold a post-quantum key: ML-DSA, `SLH-DSA-SHA2-128s`,
`SLH-DSA-SHAKE-128s`, or a composite ML-DSA key. It then verifies credentials
and status lists signed with that algorithm. A certificate whose key is an
SLH-DSA parameter set with no JOSE algorithm is ignored, with `STS-VC-0154` in
the log.

An mdoc's issuers are trusted differently: `oid4vp.mdocTrustAnchors` holds
Issuing Authority CA (IACA) certificates, and the document signer must chain
to one of them. The setting is empty by default, so no mdoc is accepted until
you add one.

### Status checks

For every presentation that otherwise verified, the Verifier reads the
credential's status (see [status lists](oid4vci.md#status-lists)):

* a credential **this realm** signed is looked up in the realm's own store;
* a credential a **trusted foreign issuer** signed has its status list fetched,
  verified against the same certificate that verified the credential, and
  cached for its `ttl`, bounded by `oid4vp.statusListMaxCacheS`.

A credential whose status is not VALID is refused. So is one whose status
cannot be established, because a list that cannot be fetched or verified means
no statement can be made (`STS-VC-0072`).

**A credential must name its status** (#165). `oid4vp.requireStatusReference`
says what a credential with no status reference means, and it is `all` by
default in both modes:

* `all` refuses any credential that names no status (`STS-VC-0088`) — a
  credential with no reference can never be shown to have been revoked;
* `own-only` accepts a **foreign** credential with no reference. **Warning:**
  a credential its issuer has taken back then goes on being accepted here;
* `off` also accepts this realm's own credential with no reference, and an
  `ldp_vc` that withheld its status. It is for development only: product mode
  refuses to set it (`STS-CORE-0103`) and reads a stored `off` as `all`.

A trusted issuer that publishes no status is exempted one at a time, by the
SHA-256 thumbprint of its certificate in `oid4vp.statusOptionalIssuers` (hex,
colon-hex as `openssl x509 -fingerprint -sha256` prints it, or base64url).
The exemption covers a missing reference only: a credential that does name a
status is still checked against it.

An `ldp_vc` is a bbs-2023 derived proof, which discloses only what the holder
chooses beyond the issuer's mandatory statements. The Verifier's DCQL query therefore asks for `credentialStatus`, and
a presentation that does not disclose it is refused (`STS-VC-0089`): every
`ldp_vc` this realm issues carries it, so its absence means it was withheld. A
wallet sign-in asks for it too, and reads that credential's status from the
sign-in register whether or not it was disclosed.

### What the Verifier asks for

What the Verifier asks for, and in which format, is configuration, set on the
Verifier request tab at `/admin/vc#vc-tab-verifier-request`. Two properties of
it matter:

* It is **separate** from what the issuer mints (the Credential claims tab at
  `/admin/vc#vc-tab-claims`). Asking for a
  claim no credential here carries is how a wallet's *I cannot satisfy this
  request* path is reached. Asking for no claim at all is also a valid choice,
  and DCQL reads it as the whole credential.
* The claims a request asks for are **frozen onto that request** when it is
  built. A change made while a presentation is in flight does not change how
  that presentation is judged.

`oid4vp.claims` is the list the page starts with and the list its **Reset**
returns to. It is not the live list.

### Signing in with a wallet

The sign-in screen offers **Sign in with a wallet** to every request that
reaches it: an OAuth authorization request, a SAML `AuthnRequest`, a
`wsignin1.0`, the console, the portal. After the sign-in the waiting flow
continues. The door needs a pending sign-in; `/authn/wallet` reached with
nothing pending is refused (`STS-VC-0053`).

Both pages are part of the sign-in screen's application: the browser loads
the page, and its script calls the sign-in API. Scripts are required.

```
GET  /authn/wallet?authn={id}                 the page
     page: GET  /authn-api/wallet?authn={id}  what is being started
     page: POST /authn-api/wallet             Set-Cookie: sts_wallet_binding=…
           -> /authn/wallet/wait?…            the Digital Credentials API page
     page: GET  /authn-api/wallet/{state}     the request, the links
     browser: navigator.credentials.get({ digital: … })
     page: POST /authn-api/wallet/{state}/dc-api
           the answer, verified; Set-Cookie: sts_session=…
  -> the original request
```

Every `POST` to `/authn-api` is JSON, from this service's own origin, with the
`X-CSRF-Token` the page was given for the browser's session.

**Whom it signs in.** Only a **credential this realm issued, recorded in the
issued-credentials register**, and only as **the directory entry it was issued
for**. The [issuer](oid4vci.md#the-issued-credentials-register) writes that
record when the access token verified, was not revoked, named an existing entry
and was granted for credential issuance. The credential's own `sub` is never
trusted to name somebody. In order, a sign-in needs:

1. the presentation verified, including a fresh holder proof for this nonce and
   audience;
2. this realm's key signed it, not a trusted foreign issuer
   (`STS-VC-0058`);
3. the register holds it (`STS-VC-0059`), with the same subject and holder key
   (`STS-VC-0066`);
4. the subject still names that entry (`STS-VC-0060`);
5. the account is not disabled, and the issuance policy allows the session.

A credential from another realm, a trusted partner, a foreign token, or a
deleted entry still verifies and is recorded as before, and signs nobody in.
The page says why, and the refusal is recorded under its error code
(`STS-VC-0058` to `STS-VC-0060`, `STS-VC-0066`; a presentation that did not
verify at all is `STS-VC-0061`).

**Every format signs in**, each with its own proof of the holder key:

| Format | The holder proof |
|---|---|
| `dc+sd-jwt` | a Key Binding JWT: `nonce`, `aud`, `iat` within `oid4vp.kbMaxAgeS`, `sd_hash` |
| `jwt_vc_json` | a VP JWT signed by the credential's `cnf` key, with `nonce`, `aud` and `iat` |
| `ldp_vc` | a `VerifiablePresentation` with a Data Integrity proof by the `did:jwk` the credential names |
| `mso_mdoc` | a device signature (`deviceAuth.deviceSignature`) by the MSO's `deviceKey`; only an mdoc this realm issued signs somebody in |

The default list is `dc+sd-jwt`, `jwt_vc_json` and `mso_mdoc`. Name `ldp_vc`
in `oid4vp.signInFormats` to ask for bbs-2023 as well.

The DCQL query carries one credential query per format in
`oid4vp.signInFormats`, and a `credential_sets` entry that accepts any one. The
request is always signed and by reference, under the `x509_hash` Client
Identifier by default (`oid4vp.signInClientIdPrefix`), and is answered
encrypted with `direct_post.jwt` (`oid4vp.signInResponseMode`) — what
[OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
section 5 has a Verifier send. A plaintext answer to such a request is refused
(`STS-VC-0096`).

#### Using a wallet app

**Open your wallet on this device** is the request by reference under
`openid4vp://` (`oid4vp.walletInvocation`; `haip-vp` for HAIP's
`haip-vp://`): `client_id` and `request_uri`, which any OpenID4VP wallet the
device has registered for the scheme opens. No web wallet is offered unless
`oid4vp.walletUrl` names one, and then it is a second link beside the first.
If nothing opens, the page says the device has no wallet app for the link,
points at the Digital Credentials API button and — where it is on — the QR
code, and says how to get a wallet and a credential.

To sign in with a third-party wallet (the EU Digital Identity reference wallet,
walt.id, Lissi, a browser or platform wallet over the Digital Credentials
API):

1. **Trust this service's Root in the wallet.** An `x509_hash` request carries
   the Verifier's certificate chain in `x5c` (leaf, Issuing CA, Intermediate);
   the wallet validates it to an anchor it holds. `GET
   /oid4vp/verifier-certificate` shows the certificate, the chain and the
   anchor. A wallet built for development often accepts any chain.
2. **Put a credential this realm issued into the wallet**: the portal's
   **Add to your wallet** page (`/portal/wallet`, [OpenID4VCI](oid4vci.md#wallet-initiated-and-issuer-initiated-issuance)),
   scanned or opened with the wallet, and the Transaction Code typed in. Only
   such a credential signs anybody in.
3. **Sign in**: *Sign in with a wallet* on the sign-in screen, then the
   Digital Credentials API button or **Open your wallet on this device**. The
   wallet shows what is asked for, sends the answer encrypted, and sends the
   browser back to the wait page, which finishes the sign-in.

A wallet that cannot encrypt needs `oid4vp.signInResponseMode=direct_post`; a
wallet that knows this Verifier out of band can use
`oid4vp.signInClientIdPrefix=pre-registered`. A wallet that answers only
`dc+sd-jwt` uses the first query of the credential set.

**The Digital Credentials API is the way in.** The wait page asks the browser
for a credential with a signed `openid4vp-v1-signed` request (OpenID4VP
Appendix A) whose `expected_origins` names this service. A wallet refuses such
a request if it is handed over by a page on another origin. The answer comes
back through the page, encrypted by default (`dc_api.jwt`, to one of the keys
made for this one sign-in, one per algorithm in
`oid4vp.responseEncryptionKeyAlgs`: HPKE-12-KE (ML-KEM-1024 + P-384) first
and ECDH-ES on P-256 second, and X-Wing stays selectable;
`oid4vp.signInDcApiResponseMode` can ask for
`dc_api` in the clear). For this path the audience is `origin:<origin>`, so a
presentation made for another path does not sign in here.
The answer's `Origin` header must be this service's own (`STS-VC-0074`). A wallet on another device is reached by the platform over
a transport that proves it is near that browser, which is what a relayed QR
code cannot be.

**The page needs its script**, because no markup can make a browser ask a
wallet. In a browser without the Digital Credentials API the page says so, and
the same-device link (**Open your wallet on this device**) is the way on.

**A plain QR code for a wallet on another device is off by default**
(`oid4vp.signInCrossDevice`). The QR code is the one path that can be relayed:
an attacker shows their own code to a victim, the victim scans it, and the
attacker's browser is signed in. Where it is turned on, the page says so, and
the QR page (`?qr=1`) draws the code in the browser and asks the sign-in API
every `oid4vp.signInPollS` seconds:

```
GET  /authn/wallet?authn={id}                the page; it starts the sign-in
     page: POST /authn-api/wallet            Set-Cookie: sts_wallet_binding=…
GET  /authn/wallet/wait?authn={id}&state=…&qr=1
                                             "Open your wallet" + QR code
     wallet: GET /oid4vp/request/{id}        the signed request, by reference
     wallet: POST /oid4vp/response           verified; whom it signs in decided
     page: POST /authn-api/wallet/{state}/status
                                             every oid4vp.signInPollS seconds;
                                             once answered, Set-Cookie:
                                             sts_session=…
  -> the original request
```

**The session goes to the browser that started it.** An `sts_wallet_binding`
cookie (HttpOnly, SameSite=Lax) is bound to the transaction and compared in
constant time (`STS-VC-0055`). A same-device wallet is also given a one-time
`response_code` (OpenID4VP section 8.2), which it brings back to the wait page,
and the page sends with its collection (`STS-VC-0065`). A transaction lives `oid4vp.signInTtlS` seconds and is
answered once and finished once, across the cluster.

### What the session says

* A presentation alone: `amr ["pop"]`, `acr "1"`. It proves possession of one
  key whose storage is unknown.
* Where the issuer verified a **key attestation** at issuance saying the key
  storage resists ISO 18045 Moderate attack potential, `hwk` is added. Where
  the user authentication guarding the key is attested too, `mfa` is added and
  `acr` is `"mfa"`. Only what the issuer recorded is believed, never what a
  presentation says about itself.
* **A wallet, then a second factor.** When the request, the realm
  (the authentication policy's `requireSecondFactor`) or the account demands two factors, the person is then
  asked for their authenticator app, their security key, or their password at
  `/authn/password-factor`. The session then says, for example,
  `amr ["pop","otp"]` and `acr "mfa"`.
* **A password, then a wallet.** Every second-factor screen links to *Use your
  wallet instead*. It accepts only a credential issued to the same person
  (`STS-VC-0084`).

See [Authentication](authentication.md) for the second factors.

### Disowning a credential

A credential stops signing anybody in after any of these:

* an administrator's **global** sign-out (`/admin/logout`,
  `/admin-api/logout`), or ending the wallet-credential row, which disowns
  every credential issued up to that moment. The person's own Global logout
  on `/logout` leaves the credential, and the DID it is bound to, valid;
* an administrator's revocation on `/admin/tokens`;
* a status that is not VALID, set on Monitoring → Verifiable Credentials
  at `/admin/vc/monitor` or by either of the above.

An ordinary sign-out of one application disowns nothing, and the person signs
back in with the wallet they hold. A credential minted on an access token that
had already been disowned is never put in the register.

**A refusal says which of these happened, and when.** When a credential this
realm issued is refused for its status, the wallet's `invalid_request`
answer from `/oid4vp/response` and the browser's refusal page both name the
act (a global sign-out, the holder's removal, an administrator's revocation
or a status change), who or what did it, and the time. Apart from a
suspension, both also say where to get a new credential issued: the
person's **Wallet** page in the portal, `/portal/wallet`. The wallet gets
the absolute address, and the browser page a link. A suspension instead says
that an administrator may reinstate it. A credential issued in a batch has
one status-list entry per copy, and a global sign-out disowns every copy,
so each copy gives the same answer.

### DID Core and domain linkage

| Path | What it is |
|---|---|
| `GET /.well-known/did.json` | the issuer's `did:web` document (DID Core 1.0) |
| `GET /did.json` | the same for a DID with a path, which is what a trust realm's DID is: `did:web:host%3A8081:realm:acme` resolves at `/realm/acme/did.json` |
| `GET /.well-known/did-configuration.json` | the DIF Well Known DID Configuration: a Domain Linkage Credential, in the JWT form, signed by the DID and naming this origin |

The DID is derived from the address the service was reached at, and honours
`global.publicBaseUrl`. The document publishes the credential signing key and
every live generation of the BBS key. Both documents are served
`Cache-Control: no-store`, because in development the keys behind them are new
on every start. `did:key` is not generated here, and neither is a holder's
`did:jwk`: a wallet or a test makes its own (`did:jwk:` followed by the
base64url of the public JWK).

### Self-issued ID Tokens (SIOPv2)

This service is also a **relying party of a Self-Issued OpenID Provider**
(SIOPv2): a wallet answers with an ID Token it signs with its own key. It is
never the Self-Issued OP itself.

* **Signing in.** With `oid4vp.signInSelfIssued` on (off by default), the
  sign-in screen offers *Sign in with a self-issued ID*. It starts a signed
  request with `response_type=id_token` and `scope=openid`, carrying
  `subject_syntax_types_supported` (the JWK Thumbprint syntax, `did:jwk`,
  `did:key`, `did:web`) in `client_metadata`, answered by `direct_post` at
  `/oid4vp/response`. A QR code uses the `siopv2://` scheme.
* **Only an enrolled key signs anybody in, in both modes.** Nobody vouches
  for a self-issued key, so it signs in only the person who enrolled it:
  * **the person**, on `/portal/self-issued`, by answering a SIOPv2 request
    from the session they already hold — the key is proved, never typed;
  * **an administrator**, on the person's page under Directory → Users, or
    with `POST /admin-api/users/enrol-self-issued-subject` (and
    `remove-self-issued-subject`, `GET /admin-api/users/self-issued-subjects`).

  A subject belongs to one person per realm, and a person may hold ten.
  **Each enrolment records how it was made**: `proof: "wallet"` (the person
  proved it) or `"admin"` (by value, unproven), shown on both pages and in
  the API's list. Proving a subject already enrolled for you proves it
  again — that is how an administrator's entry becomes a proved one. A
  wallet enrolment is audited (`portal.siop.enrol`).
* **What is checked** (SIOPv2 section 11.1): `iss` equals `sub`; a JWK
  Thumbprint subject is the thumbprint of `sub_jwk` (a private key there is
  refused); a DID subject's `kid` is one of its authentication methods; the
  signature (never `none`); `aud` is this Verifier's Client Identifier;
  `nonce`; `exp`; and `iat` no older than `oid4vp.siopIdTokenMaxAgeS`. A
  `did:web` is fetched only once it is enrolled — or for its own enrolment,
  below — through the outbound policy every fetch here obeys, and only for
  a token whose `aud`, `nonce`, `exp` and `iat` already passed.
* **A `did:web`'s key is pinned.** Its document lives on a host whose owner
  can change, so the enrolment records the RFC 7638 thumbprint of the key:
  the one that signed the proof, or — enrolled by an administrator — every
  `authentication` key the document names at that moment (the document is
  fetched then, and an enrolment it cannot be fetched for is refused,
  `STS-ADMIN-0871`). A later ID Token signed by any other key is refused in
  both modes (`STS-VC-0126`) and audited (`siop.key.refused`); the person
  enrols the DID again on `/portal/self-issued`, which re-pins it. A
  `did:web` enrolled before pinning has no pin: development pins the key it
  next signs in with, product refuses it (`STS-VC-0127`) until it is
  enrolled again. `did:jwk`, `did:key` and JWK thumbprints are their key.
* **A `did:web` can be enrolled by proof.** Inside a person's own
  enrolment — started from a session they hold — a `did:web` nobody has
  enrolled is resolved, once per enrolment, after the token's other checks
  passed (`STS-VC-0128` if it cannot be fetched, or for a second fetch).
  In product mode a private address is dialled and pinned when
  `security.outboundAllowedHosts` admits it, and a literal public IP or cloud
  metadata address is refused.
* **A preferred DID, released as a claim.** A person may mark ONE DID they
  proved with their wallet as *preferred* on `/portal/self-issued` (an
  administrator may too, from the person's page or with
  `POST /admin-api/users/set-preferred-self-issued-subject`). An entry
  enrolled by value, or a JWK thumbprint, cannot be preferred
  (`STS-PORTAL-0615`, `STS-ADMIN-0872`); removing the preferred subject
  clears the mark, and proving it again keeps it. Both acts are audited
  (`portal.siop.prefer`, `admin.siop.preferred`). With `oauth2.didClaim` on
  (off by default), the preferred DID is released as the `did` claim to a
  client allowed the `did` scope that the person consented to — see
  [Configure OIDC flows](configure-oidc-flows.md#release-a-persons-did-as-a-claim)
  for every condition. It is never released in a SAML assertion.
* **A did:web this realm publishes.** Where `did.personPublishing` is on, a
  person can have this realm create and publish a `did:web` for them on
  `/portal/self-issued`. The key it is published with is not one already
  enrolled for sign-in. It is enrolled as one of their self-issued subjects,
  its key is resolved from the realm's own history rather than fetched, and
  the pin follows each new version of its keys. See
  [Published DIDs](person-dids.md).
* **With a presentation** (`response_type=vp_token id_token`), the ID Token
  must be signed by the presentation's holder key.
* **A verification start** takes `response_type` `id_token` (or `vp_token
  id_token`) and `response_mode` `form_post`, to exercise a Self-Issued OP
  without signing anybody in.

Not offered: the `fragment` response mode (a Verifier chooses its response
mode, and reading a fragment would need a script on a page here), and dynamic
discovery of a Self-Issued OP's metadata — the static `siopv2:` configuration
is assumed.

### How a signed request names its Verifier

`oid4vp.clientIdPrefix` chooses the Client Identifier of a signed request
(OpenID4VP section 5.9); a verification start's `client_id_prefix` chooses
it for one request, and makes that request signed. An unsigned request always
uses `redirect_uri:`.

| Value | Client Identifier | How the wallet finds the key |
|---|---|---|
| `pre-registered` (default) | `oid4vp.clientId` | out of band |
| `decentralized_identifier` | `decentralized_identifier:` + the realm's `did:web` | the `kid` is a DID URL into the realm's DID document |
| `verifier_attestation` | `verifier_attestation:` + the attestation's `sub` | the Verifier Attestation JWT in the request's `jwt` header, whose `cnf` is the signing key. `oid4vp.verifierAttestation` holds one an attestation issuer signed; empty, this realm attests itself, which only a wallet that already trusts this realm accepts |
| `openid_federation` | `openid_federation:` + the realm's Entity Identifier (its issuer) | the realm's Entity Configuration at `/.well-known/openid-federation`, which carries the `openid_credential_verifier` metadata and the realm's place in the federation — see [OpenID Federation](oidfed.md) |
| `x509_san_dns` | `x509_san_dns:` + a DNS name — `oid4vp.x509DnsName`, else the host of `global.publicBaseUrl`, else (development only) the host the request arrived at | the `x5c` header: the Verifier's certificate, whose subjectAltName carries that name, and its chain to the service Root |
| `x509_hash` | `x509_hash:` + the base64url SHA-256 of that certificate's DER | the same `x5c` header |

#### The x509 prefixes

The Verifier has a certificate of its own for them (OpenID4VP 1.0 section
5.9.3), issued from the realm's JOSE Issuing CA over the realm key for
`oid4vp.x509SigningAlgorithm` (ES384 by default). It is issued the first
time a request needs it, renewed a day before it expires, and replaced when
the realm's key rotates. A request under either prefix is signed with that
key and carries the chain in `x5c`: the certificate, the Issuing CA and the
Intermediate. The service Root is not included, because it is the anchor a
wallet is configured with.

* **The DNS name must be the Response URI's host.** Section 5.9.3 has a
  wallet that does not otherwise trust the Verifier check that the
  Response URI's host is the Client Identifier's name. A configured name
  that is not refuses the request, and an IP address cannot be a DNS name.
* **In product mode the name is never taken from a request.** Without
  `oid4vp.x509DnsName` or a pinned `global.publicBaseUrl`, an `x509_san_dns`
  request is refused. Otherwise whoever sent the `Host` header could choose
  where a signed, trusted request sends presentations.
* **`x509_hash` needs no name.** Where no name can be certified, it signs
  under a certificate with no subjectAltName.
* **`GET /oid4vp/verifier-certificate`** answers what a wallet is configured
  with: both Client Identifiers, each with the certificate, the `x5c` and the
  trust anchor (`trust_anchor_pem`).
* **When the certificate changes, `x509_hash` changes.** That happens on
  renewal, key rotation, or when `oid4vp.x509SigningAlgorithm` changes. A
  wallet configured with the hash must then be given the new one.
* **Post-quantum.** `oid4vp.x509SigningAlgorithm` may name any algorithm in
  [the table above](#post-quantum-algorithms). The certificate is then over
  the realm's key for it: an ML-DSA, SLH-DSA or composite key, under the
  same classical Issuing CA.

#### The other signed prefixes

A signed request under `pre-registered`, `decentralized_identifier`,
`verifier_attestation` or `openid_federation` is signed with
`oid4vp.requestObjectSigningAlgorithm` (ES384 by default). The key is the
realm's key for that algorithm. `/oauth2/jwks` publishes it, the DID document
lists it, a self-issued Verifier Attestation names it in `cnf`, and the Entity
Configuration's `openid_credential_verifier` metadata carries it in `jwks`. A
configured Verifier Attestation must name that key too.

### What is not built yet, and why

The record of each item below, with why it is missing and whether it is coming, is [What is not built yet](spec-compliance-roadmap.md#openid4vp).

* The unsigned and multi-signed request forms of the Digital Credentials API
  (Appendix A.3.1, A.3.2.2), and `transaction_data`.
* An `ldp_vc` holder key of any post-quantum kind other than ML-DSA-44.

## Development and product mode

| | Development | Product |
|---|---|---|
| The `wallet` a verification start names | Any URL | Only `oid4vp.walletUrl` or one in `oid4vp.allowedWalletUrls`; anything else is an open redirect and refused |
| The `redirect_uri` a verification start names | Any absolute `http` or `https` URL without a fragment | Only one of the calling client's registered redirect URIs, matched whole (`STS-VC-0123`) |
| The `x509_san_dns` name, when neither `oid4vp.x509DnsName` nor `global.publicBaseUrl` names one | The host the request arrived at, one certificate per host, sixteen at most per realm | Refused |
| The password offered as a second factor after a wallet | Not checked, like every password in development | Verified |
| Which credentials can sign in | Only those in the register, so only ones issued on a token this realm verified | The same; and since a pre-authorized offer in product is made only on `/portal/wallet`, for the person signed in, the token belongs to someone who already signed in |

The Verifier's checks, the sign-in rules, the browser binding and the status
check are the same in both modes. See
[What is not checked](what-is-not-checked.md).

Under [paranoid PKI mode](pki.md#paranoid-pki-mode), on by default in product mode, an mdoc's document signer must carry the ISO 18013-5 extendedKeyUsage, and its chain is asked about revocation. A certificate in `oid4vp.trustedIssuerCertificates` must be in date, must not be known to be revoked, and must chain to this realm's signer truststore unless it is self-signed. One that fails is left out and named in the log. A chain naming no list is refused here, as `pki.revocationCheck` says. `pki.paranoidVcIssuer` turns this row off.

## Configuration

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `oid4vp.clientId` | `OID4VP_CLIENT_ID` | `sts-verifier` | yes | The `client_id` the Verifier presents, and the `aud` a Key Binding JWT must name. |
| `oid4vp.walletUrl` | `OID4VP_WALLET_URL` | *(`oid4vci.walletUrl`, empty)* | yes | A web wallet offered beside the wallet app link, where one is configured; falls back to the OID4VCI web wallet. |
| `oid4vp.walletInvocation` | `OID4VP_WALLET_INVOCATION` | `openid4vp` | yes | The scheme a wallet app is handed a request under: `openid4vp` or `haip-vp`. |
| `oid4vp.walletPresentationPath` | `OID4VP_WALLET_PRESENTATION_PATH` | *(empty)* | yes | The page under the web wallet's URL a request is handed to (`/vc-presentation-1.html` for the embedded debugger's). |
| `oid4vp.allowedWalletUrls` | `OID4VP_ALLOWED_WALLET_URLS` | *(empty)* | yes | In product mode, the other wallet URLs a verification start's `wallet` may name. |
| `oid4vp.requestObjectCertificateHeader` | `OID4VP_REQUEST_OBJECT_CERTIFICATE_HEADER` | `x5u` | yes | Whether the signed Request Object names its key's chain: `x5u`, `x5c`, `both` or `none`. |
| `oid4vp.kbMaxAgeS` | `OID4VP_KB_MAX_AGE_S` | `600` | yes | How old a Key Binding JWT's `iat` may be. |
| `oid4vp.claims` | `OID4VP_CLAIMS` | `given_name,family_name` | yes | The Verifier's starting request, and what its Reset returns to. |
| `oid4vp.maxRequestedClaims` | `OID4VP_MAX_REQUESTED_CLAIMS` | `40` | yes | The most claims the Verifier request page lets a request name. |
| `oid4vp.expectedVct` | `OID4VP_EXPECTED_VCT` | `urn:iya:sts:sd-jwt-vc:identity` | yes | The `vct` required of a presented SD-JWT VC. |
| `oid4vp.trustedIssuerCertificates` | `OID4VP_TRUSTED_ISSUER_CERTIFICATES` | *(empty)* | yes | PEM certificates of other issuers whose signatures are accepted. |
| `oid4vp.mdocTrustAnchors` | `OID4VP_MDOC_TRUST_ANCHORS` | *(empty)* | yes | IACA certificates an mdoc's document signer must chain to. Empty trusts nobody, except this realm's own IACA once it has been minted. |
| `oid4vp.expectedDoctype` | `OID4VP_EXPECTED_DOCTYPE` | `urn:iya:sts:mdoc:identity` | yes | The `docType` an mso_mdoc request asks for and requires. The default is the type this realm issues. |
| `oid4vp.mdocNamespace` | `OID4VP_MDOC_NAMESPACE` | `urn:iya:sts:mdoc` | yes | The namespace an mso_mdoc request's claims are asked for in. The default is the namespace this realm issues. |
| `oid4vp.presentationRequestTtlS` | `OID4VP_PRESENTATION_REQUEST_TTL_S` | `600` | yes | How long a presentation request waits for a wallet's response. |
| `oid4vp.maxTransactions` | `OID4VP_MAX_TRANSACTIONS` | `5000` | yes | How many waiting requests a realm keeps; past it the oldest is dropped. |
| `oid4vp.statusListMaxCacheS` | `OID4VP_STATUS_LIST_MAX_CACHE_S` | `3600` | yes | The longest a foreign issuer's status list is kept; `0` fetches every time. |
| `oid4vp.requireStatusReference` | `OID4VP_REQUIRE_STATUS_REFERENCE` | `all` | yes | Whether a presented credential must name its status: `all`, `own-only` (foreign credentials exempt — **warning:** one its issuer revoked is accepted), or `off` (development only). |
| `oid4vp.statusOptionalIssuers` | `OID4VP_STATUS_OPTIONAL_ISSUERS` | *(empty)* | yes | SHA-256 thumbprints of trusted issuer certificates whose credentials may name no status. **Warning:** such a credential can never be shown revoked. |
| `oid4vp.signIn` | `OID4VP_SIGN_IN` | `true` | yes | Offer *Sign in with a wallet* and answer `/authn/wallet`. |
| `oid4vp.signInTtlS` | `OID4VP_SIGN_IN_TTL_S` | `300` | yes | How long a wallet sign-in waits for the wallet and for the browser to collect the session. |
| `oid4vp.signInPollS` | `OID4VP_SIGN_IN_POLL_S` | `3` | yes | How often the QR-code page's script asks `POST /authn-api/wallet/{state}/status` whether the wallet has answered; the page does not reload. |
| `oid4vp.signInCrossDevice` | `OID4VP_SIGN_IN_CROSS_DEVICE` | `false` | yes | Offer a plain, relayable QR code for a wallet on another device. |
| `oid4vp.signInFormats` | `OID4VP_SIGN_IN_FORMATS` | `dc+sd-jwt,jwt_vc_json,mso_mdoc` | yes | The formats a sign-in asks for, in order of preference. Name `ldp_vc` to ask for bbs-2023 as well. An mso_mdoc signs somebody in only when this realm issued it. |
| `oid4vp.signInDcApiResponseMode` | `OID4VP_SIGN_IN_DC_API_RESPONSE_MODE` | `dc_api.jwt` | yes | Whether a Digital Credentials API answer is encrypted (`dc_api.jwt`) or in the clear (`dc_api`). |
| `oid4vp.responseEncryptionKeyAlgs` | `OID4VP_RESPONSE_ENCRYPTION_KEY_ALGS` | `HPKE-12-KE,ECDH-ES` | yes | The ephemeral keys a `direct_post.jwt` or `dc_api.jwt` request offers, one per algorithm, in order. The default is HPKE-12-KE then the P-256 ECDH-ES key HAIP requires. X-Wing stays selectable. Leaving out `ECDH-ES` refuses every wallet that has only it; empty is read as `ECDH-ES` alone. |
| `oid4vp.signInClientIdPrefix` | `OID4VP_SIGN_IN_CLIENT_ID_PREFIX` | `x509_hash` | yes | The Client Identifier prefix of a sign-in's signed request (HAIP 1.0 requires `x509_hash`). |
| `oid4vp.signInResponseMode` | `OID4VP_SIGN_IN_RESPONSE_MODE` | `direct_post.jwt` | yes | `direct_post.jwt` (encrypted, HAIP 1.0) or `direct_post` for a sign-in answered by link or QR code. |
| `oid4vp.signInSelfIssued` | `OID4VP_SIGN_IN_SELF_ISSUED` | `false` | yes | Offer *Sign in with a self-issued ID* (SIOPv2) and the enrolment on `/portal/self-issued`. |
| `oid4vp.siopIdTokenMaxAgeS` | `OID4VP_SIOP_ID_TOKEN_MAX_AGE_S` | `300` | yes | How old a self-issued ID Token's `iat` may be. |
| `oid4vp.clientIdPrefix` | `OID4VP_CLIENT_ID_PREFIX` | `pre-registered` | yes | How a signed request an administrator starts names this Verifier: `pre-registered`, `decentralized_identifier`, `verifier_attestation`, `openid_federation`, `x509_san_dns` or `x509_hash`. A sign-in's is `oid4vp.signInClientIdPrefix`. |
| `oid4vp.x509DnsName` | `OID4VP_X509_DNS_NAME` | *(empty)* | yes | The DNS name of the `x509_san_dns` Client Identifier. It must be the Response URI's host. Empty: the host of `global.publicBaseUrl`, else (development only) the request's host. |
| `oid4vp.x509SigningAlgorithm` | `OID4VP_X509_SIGNING_ALGORITHM` | `ES384` | yes | The algorithm an `x509_san_dns` or `x509_hash` request is signed with: `ES256`, `ES384`, `ES512`, `PS256`, `RS256`, `EdDSA` or one of the [post-quantum algorithms](#post-quantum-algorithms). |
| `oid4vp.requestObjectSigningAlgorithm` | `OID4VP_REQUEST_OBJECT_SIGNING_ALGORITHM` | `ES384` | yes | The algorithm a signed request under the other prefixes is signed with: an RS, PS or ES algorithm, `EdDSA`, or one of the [post-quantum algorithms](#post-quantum-algorithms). |
| `oid4vc.walletCompatibility` | `OID4VC_WALLET_COMPATIBILITY` | `false` | yes | [Wallet compatibility mode](#wallet-compatibility-mode): no post-quantum or composite algorithm in OpenID4VCI or OpenID4VP. |
| `oid4vp.verifierAttestation` | `OID4VP_VERIFIER_ATTESTATION` | *(empty)* | yes | A Verifier Attestation JWT for the `verifier_attestation` prefix. **Warning:** empty, this realm attests itself. |
| `oid4vp.signInRegisterMaxEntries` | `OID4VP_SIGN_IN_REGISTER_MAX_ENTRIES` | `10000` | yes | Rows the sign-in register keeps per realm; past it the oldest is dropped, which fails closed. **The oldest still-valid credential then signs nobody in**, and its holder has to be issued another; raise it for a realm that issues more. |

The DID documents' lifetimes and signing algorithm are `oid4vci.*` settings;
see [OpenID4VCI](oid4vci.md#configuration). See
[Configuration](configuration.md) for how a value is resolved. Every `oid4vp.*` setting is on the OpenID4VP settings tab at
`/admin/vc#vc-tab-oid4vp` in the realm it applies to, and can be changed with
`POST /admin-api/config/set`.

## Design decisions

* **The Verifier checks everything it can, in every mode.** A verifier that
  accepted anything would leave a wallet author nothing to test against. It
  also verifies from first principles and does not ask the issuer's code what
  it produced, so the two cannot share a mistake.
* **A verification signs nobody in.** A session started because a relying
  party was shown a credential would be one nobody asked for. Recording the holder, which
  it does, is a different claim.
* **Whom a presentation signs in is decided by the issuance register, never by
  the credential.** In development the credential endpoint accepts tokens it
  did not issue, so a credential's `sub` could name anyone. Only this realm's
  record of a verified issuance can.
* **A credential issued on a disowned token gets no register row.** Otherwise
  whoever still held a signed-out person's access token could mint a credential
  and sign that person back in.
* **The wallet door needs a pending sign-in.** The transaction must be bound to
  something the browser started, so unlike SPNEGO it cannot be used on its own.
* **The Digital Credentials API is the default and the QR code is off.** A
  signed request with `expected_origins` lets the victim's wallet refuse a
  relayed request, and the answer arrives only in the page that asked. The
  plain QR code cannot prevent a relay, so it is off in both modes.
* **The audience on the Digital Credentials API path is the origin.**
  Appendix A.4 fixes it even for a signed request, so the holder proof is
  checked against `origin:<origin>` and not against the client identifier.
* **A wallet is one factor, unless an attestation says more.** `pop` is the
  honest RFC 8176 value for a key whose storage nobody here knows. `hwk` or
  `mfa` would claim something nobody checked, so they come only from a key
  attestation the issuer verified. A second factor can follow a wallet, and a
  wallet can be the second factor after a password.
* **`ldp_vc` needed a presentation around its proof.** A `bbs-2023` derived
  proof binds the nonce and nothing about who derived it, and anyone holding the
  base credential can derive one. The sign-in therefore requires a Data
  Integrity proof by the holder's `did:jwk`. A verification still accepts a bare
  derived proof and says so in its query
  (`require_cryptographic_holder_binding: false`).
* **An unknown status is a refusal.** If a status list cannot be fetched or
  verified, the credential is refused rather than let through.
* **What the Verifier asks for is a separate setting from what the issuer
  mints.** Otherwise the "request cannot be satisfied" path could never be
  produced.
* **The domain linkage is served because `did:web` alone is circular.**
  Resolving `did:web:example.com` means fetching from `example.com`, so the DID
  document cannot vouch for the origin. The Domain Linkage Credential is signed
  by the DID's own key, so a verifier can check it independently.
* **Fetching a status list is one of the few outbound fetches, and it is
  bounded.** The address sits inside a credential whose signature verified
  against a certificate an administrator trusted, and this realm's own lists
  are never fetched.

## In the running service

* **Protocols → Verifiable Credentials** (`/admin/vc`) is one tabbed page.
  The **Metadata** tab lists the issuer and verifier endpoints. The
  **OpenID4VP** tab
  holds the Verifier's settings — client identifier, wallet address, Key
  Binding age, default claims — and the wallet sign-in settings. API:
  `GET /admin-api/oid4vp-settings`.
* Its **Verifier request** tab holds what the Verifier asks for and in which
  format, as the `dcql_query` of the next Authorization Request, with each
  catalogue row showing whether the issuer mints that claim. API:
  `GET /admin-api/verifier-request` and
  `POST /admin-api/verifier-request/{select,add,remove,defaults,format}`.
* **Monitoring → Verifiable Credentials** (`/admin/vc/monitor`) lets an
  operator suspend, reinstate or revoke a credential, which stops it signing
  in. It was the Credential status tab of `/admin/vc` until #752.
* **Sessions** (`/admin/sessions`): wallet sign-ins appear as any other
  session, and end through the same sign-out doors.
* **Users** (`/admin/users`): every holder whose presentation verified.
* `/admin/sts-metadata` lists every endpoint; see [Endpoints](endpoints.md).
  Failures are recorded under `STS-VC-NNNN` codes; see
  [Error codes](error-codes.md).


## Post-quantum support

**Yes.** The verifier accepts the twelve post-quantum and composite JWS
algorithms on credentials, status lists, Key Binding JWTs, VP JWTs, and can sign
the Request Object with them ([Post-quantum algorithms](#post-quantum-algorithms),
above). An mdoc's `issuerAuth` and `DeviceAuth` verify with ML-DSA-44, ML-DSA-65
and ML-DSA-87 and the five COSE composites, by a document signer's certificate
or a device key of that kind; ISO/IEC 18013-5 lists none of them. A `vc+cose` credential or a status list in CWT form verifies
with ML-DSA and with the five composites that have a COSE identifier, while
`keys.postQuantumSigning` is on. Responses can be encrypted with ML-KEM through HPKE (X-Wing
first, by default). Wallet compatibility mode turns the post-quantum algorithms
off.

**A post-quantum mdoc is presented end to end in the test suite.** A wallet
that holds an ML-DSA-65 or ML-DSA-87-ES384 mdoc from this realm's issuer, and
a device key of the same algorithm, presents it by `direct_post` with a
DeviceAuth in that algorithm, and the verifier accepts it. Under wallet
compatibility mode, or with `keys.postQuantumSigning` off, the same
presentation is refused `invalid_request`, and the verdict fails the issuer
signature. The OpenID Foundation's HAIP verifier plan cannot test this: in
that plan the wallet and the mdoc's issuer are both the suite's, and both
sign with ES256 only.

**Every algorithm, by name:** [JOSE](supported-algorithms.md#jose-jws), [COSE](supported-algorithms.md#cose) on [Supported algorithms](supported-algorithms.md). **What a running realm signs with and accepts:** `GET /crypto/metadata` (no sign-in), or **Cryptography → Algorithms, by surface** at `/admin/crypto-metadata`. **Every use case:** [Post-quantum cryptography support](post-quantum.md).

## Related

* [Verifiable credentials and wallets (OID4VC)](verifiable-credentials.md):
  the overview, the recipes, and connecting a web or native wallet
* [OpenID4VCI and status lists](oid4vci.md)
* [Authentication](authentication.md), for the sign-in screen and second
  factors
* [Sessions](sessions.md) and [Signing out](signing-out.md)
* [OAuth 2.0 and OpenID Connect](oauth-oidc.md)
* [PKI](pki.md), for revocation of trusted issuer certificates
* [Trust realms](trust-realms.md)
* [What is not checked](what-is-not-checked.md)
