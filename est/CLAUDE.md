# CLAUDE.md — `est/`

**Enrollment over Secure Transport** (RFC 7030, with RFC 8951's clarifications),
added 2026-09-13 as one of the three certificate-enrollment families beside
`acme/` and `scep/`. `docs/v1.2.0/est.md` is the user-facing half; this is why it is
built the way it is.

**EVERYTHING THAT IS NOT A WIRE FORMAT IS `common/cert_enrollment.ts`'s.** Who
may be issued a certificate for whom, which names it may carry, whether a
request proves possession, the profiles and the five refused ones, what the
certificate contains, where it is kept, revocation and host names are decided
there and nowhere here. A second reading of any of it in this directory would be
the first of three that come to disagree. `common/CLAUDE.md` argues the core;
the contract it was built to is rcbj's four 2026-09-13 decisions (keys kept only
when generated here, native authentication, CA/OCSP/KDC refused, host names only
when registered).

## The modules

| Module | What it is |
|---|---|
| `est.ts` | The routes. Six operations at `/.well-known/est/` and under `/.well-known/est/:label/`, the checks every operation makes before a credential is read, EST's own authentication, and the answers. Requires `./est_admin` itself, so the family is ONE require in `common/protocol_stack.ts` (23f), followed by two `register()` calls — `est`, then `est_admin` (#50's R1: neither registers anything when required). |
| `est_codec.ts` | **The four wire shapes EST adds and nothing else**: a request body decoded strictly (RFC 8951), a certs-only CMS message, the CSR attributes document and the `multipart/mixed` server-key response. A LIBRARY (rule 3): no route, requires only `helpers.js`. |
| `est_console.ts` | The view and action model both admin doors render — `estView()`, `estMonitorView()`, `estAction()`. No route, no `res`, no markup (`gnap/gnap_console.ts`'s arrangement; `tests/admin_actions_layer.js` allows it to require `admin-core/admin_views`). |
| `est_admin.ts` | `GET/POST /admin/est` (Protocols) and `GET /admin/est/monitor` (Monitoring), drawn in the console shell through `admin.respond()`. |
| `est_api.ts` | `module.exports = { ROUTES }` — `GET /admin-api/est`, `GET /admin-api/est/monitor`, `POST /admin-api/est/:action` — spread into `mgmt-api/admin_api.ts`'s table. Requires `./est_console` LAZILY inside each handler (rule 1). |

## WHAT EACH OPERATION TAKES AND ANSWERS IS THE MODEL'S (#1579, 2026-11-10)

EST's bodies are ASN.1, and the DER work stays in `est_codec.ts`.
**`models/enrollment/est.tsp` states the facts the code reads**: each
operation's methods (`OPERATIONS`, and so the routes and the 405's `Allow`),
the media type it reads and writes and whether it is authenticated; the
media types (`MEDIA`); the refusal statuses, and which of them count against
a caller (`COUNTED_STATUSES`); the subjectAltName name types a CSR
attributes answer asks for, by profile; the empty query every operation
takes; and the one JSON exchange, the nonce request (the draft's CDDL, built
into the validator `nonceRequestOf()` uses, with its "must be a
dotted-decimal OID" message) and its answer, held as it is sent: a member
the model does not allow is recorded under `STS-EST-0037` and the answer
sent unchanged. The labels are `common/enrollment_profiles.js`'s
`EST_LABELS`, not repeated. What stays in code: the strict base64 decoding,
the PKCS#10 and CMS work, authentication, the label and realm reading, the
signature algorithms a CSR attributes answer lists (the codec's), and every
decision the core makes. `tests/enrollment_model_wire.js` holds each
operation's answers and refusals to the record taken before the switch.

## The decisions

* **A LABEL IS A PROFILE, NOT A CA.** RFC 7030 section 3.2.2 lets a server give
  its CAs labels; here there is one EST Issuing CA per realm, and the label says
  what kind of certificate is asked for. An unknown label is 404 (the RFC's
  answer for a label a server does not have); a label naming a refused profile
  or one `est.allowedProfiles` leaves out is 403 through `core.checkProfile()`.
  An UNLABELLED `/cacerts` or `/csrattrs` is never refused for the default
  profile being disallowed — a client asking for the CA is not asking for a
  profile. An unlabelled `/simplereenroll` renews as the profile the renewed
  certificate was issued for.
* **A REALM IS REACHED THROUGH THE LABEL POSITION TOO (#251, rcbj's decision
  on #209, 2026-09-26).** `/.well-known/est/<realm>/[<profile>/]<op>` is the
  realm `<realm>`, entered by `common/realms.js`'s `matchPath()` in
  `app.js`'s first middleware and rewritten to `/.well-known/est/…` before
  the router — so this directory still knows nothing about realms (common
  3m). The reason is the clients: RFC 8615 puts the well-known URI at the
  origin's root, and an EST client is given a host, a port and at most one
  label; libest's `est_parse_path_seg()` refuses a label with a slash in it.
  `/realm/<id>/.well-known/est` is a path no such client can be told.
  **The collision rule is a REFUSAL, not the realm-label pair alone.** The
  pair (`/.well-known/est/<realm>/<profile>/<op>`) is served, but it cannot
  be the rule, because it is exactly what estclient cannot send: a realm must
  be nameable by ONE segment, so that segment must mean one thing. A realm
  may not be called by any label — the nine profiles and the five refused
  (`STS-CORE-0107`, the names from `common/enrollment_profiles.js`) — and a
  realm created with such a name before the rule is never read in the label
  position: the label reading wins, so no URL that meant a profile yesterday
  means a realm today. **A request names its realm once**: a label that
  names a realm here — after the prefix, or after a first label that already
  named one — is 404 `STS-EST-0022`, never read as a second realm or as a
  profile. `/admin/est` shows each endpoint's label-form URL in a realm
  other than the default (`estView().labelForm`), and `GET /realms` carries
  each realm's `estLabelUrl`.
* **THE ORDER OF THE CHECKS IS A DECISION.** Query string, `est.enabled`,
  transport, label, the operation's own setting, the rate limit, the media type
  and the size are all decided with no credential read and no body decoded; then
  authentication; then the body. An unauthenticated client is never why this
  service parses and verifies a CSR.
* **A BASIC USERNAME IS A PERSON FIRST.** Then an application's `client_id`;
  and a name that is neither still goes to `core.authenticatePerson()`, because
  an administrator of the SERVICE may have no entry in the realm and that is
  where that case is decided. So a person and an application sharing a name
  authenticate as the person. With no `Authorization` header a TLS client
  certificate authenticates (`core.authenticateCertificate()`); with neither, 401
  and `WWW-Authenticate: Basic realm="EST"`.
* **THE CERTIFICATE BEING RENEWED** is the TLS client certificate when one is
  presented (and its entry is the target, so a Basic principal must be that
  entry or an administrator); with Basic alone it is found among the target's
  VALID EST certificates by the subject and names the request repeats — and the
  target is authorized BEFORE its certificates are searched, so a refusal says
  nothing about what somebody else's entry holds. "Repeats" is RFC 7030 section
  4.2.2's "identical": the subject compared attribute by attribute in encoded
  order (`subjectOfCertificate()` reads the certificate with pkijs in
  `parseCsr()`'s own `type=value` spelling), and the subjectAltName compared as a
  set, case-folded where the name is case-insensitive. The renewed serial is
  handed to the core as `replaces`, which supersedes it on the EST CRL.
* **`/serverkeygen` AUTHENTICATES BEFORE IT ASKS `est.serverKeyGeneration`
  (#36, 2026-11-15)**: the switch is asked by `enrollmentRequest()`'s
  `afterAuthentication` hook, once the credential is checked and before the
  template is read. It was asked first, before anybody was authenticated, so
  an anonymous caller was told the realm's setting (501, `STS-EST-0005`)
  where every other refusal asks for a credential, and its two exceptions —
  an administrator, an application whose `estServerKeyGeneration` turns it on
  — never applied, `ctx.principal` being empty. `sts_enrollment_codes` F.
* **A KEM KEY IS CERTIFIED FOR `key-encipherment` ONLY**, in `/serverkeygen` and
  in the console's issue-server-key. The core would issue an ML-KEM key under a
  `digitalSignature` profile; a certificate whose key usage its key cannot
  perform is refused here (`STS-EST-0017`).
* **THE CODEC WRITES DER BY HAND.** pkijs re-encodes a `Certificate` from its
  parsed fields when it serialises one, and a certs-only message must carry each
  certificate as the CA signed it. `tests/est_codec.js` asserts that byte for
  byte with an ML-DSA certificate.
* **A REQUEST BODY IS DECODED STRICTLY.** RFC 8951 made whitespace legal and no
  other byte; node's lenient base64 skips whatever it does not recognise, which
  turns half a PEM header into a DER value that happens to parse. So: the
  alphabet, `=` at the end, SP/HTAB/CR/LF anywhere, a length that is a multiple
  of four, and a re-encoding that matches (which catches non-zero bits before
  the padding). `application/pkcs10` is in `common/app.js`'s raw-parser list so
  the bytes checked are the bytes sent.
* **REFUSALS ARE PLAIN TEXT, ONE SENTENCE** — RFC 7030 section 4.2.3 asks for "a
  human-readable error message". `estError(req, res, ctx, status, sentence,
  headers)` is the one writer; the code is marked on `res` on the line before
  and read back for the monitor, never put in the body. A refusal at
  400/401/403/409/413/415 is counted against the caller with
  `core.countFailure()` — or, where the throttle is shared across nodes (#46),
  `core.countFailureShared()`, whose answer can turn the refusal into the
  throttle's 429; a 404 label, 405, 501 or 503 is the server's own shape and is
  not.
* **THE WRONG METHOD IS MIDDLEWARE, NOT `app.all()`.** Express 4 records `all` as
  every method it knows on the ROUTE, so `sts_metadata.ts` would list thirty-four
  methods per EST path. A middleware after the routes answers 405 with `Allow`.
* **THE CONSOLE'S ISSUE-SERVER-KEY ANSWERS A 200 PAGE**, not a 303, because its
  answer carries a private key; every other EST action goes through
  `admin.respondToAction()`. The console principal is an administrator by
  construction (the gate required Admin Write for the POST); the API principal
  is `admin-api` (the token gate required `admin:write`).

## The `device` label (#164 phase 2, 2026-09-26)

`/.well-known/est/device/simpleenroll` issues the `device` profile — a
certificate to a DEVICE entry, decided by `core.issueForDevice()`
(`common/CLAUDE.md`, 3ag's *The `device` profile*): the request's
`id-aa-attestation` values reach the core as `attestations`, the answer's
`target` is the device (`urn:sts:device:<id>`). The label check accepts it
beside the nine; `/simplereenroll` and `/serverkeygen` under it are refused
by the core (`STS-DEVICE-0025`). `tests/protocol/sts_devices.js` drives it.

## `/nonce`: attestation freshness (#257, 2026-10-06)

**draft-ietf-lamps-csr-attestation-29 section 6.2 defers freshness to
draft-ietf-lamps-attestation-freshness-08, whose section 5 says a compliant
EST server MUST provide `/nonce`.** It is the one operation here with two
methods: GET carries no content; POST carries
`application/est-attestation-freshness+json` `{ len?, reqTypeInfo? }`. Both
answer 200 `{ nonce, expiry }` in that media type. `OPERATIONS` carries
`method: 'GET, POST'`, and `methodsOf()` is what registers both methods and
builds the 405's `Allow`. rcbj's decisions, all four recorded on #257:

* **It is AUTHENTICATED, exactly as an enrollment is**, and in the same
  order of checks: placement, throttle, media type and size, credential,
  then the body. Section 5.1 says the server "MAY request HTTP-based client
  authentication". Section 8 says nonce state should be tied to an
  authenticated requester. An anonymous `/nonce` would be a route that
  creates state for anyone.
* **The binding is a cookie AND the principal.** Section 5.1 requires "a
  session-maintenance mechanism", either the same TLS session or an HTTP
  cookie. A TLS session does not survive a request worker or a second
  node, so the binding is a cookie. `sts_est_nonce` holds a random handle,
  never the nonce, and is scoped to the EST paths as the client addressed
  them. The row goes in `devices.challenges` with purpose
  `csr-attestation`: `sessionId` is the handle and `username` is the
  principal's `kind:id`. So a nonce another principal fetched does not
  count, even when that principal sends the same cookie. `simpleenroll`
  hands the handle to the core as `attestationSession`. The core spends the
  TPM statement's extraData against it (`common/CLAUDE.md`, 3ag's
  *Freshness*).
* **The empty nonce** (the draft's "no freshness proof required") answers a
  label naming a non-`device` profile, because nothing it issues reads an
  attestation. The unlabelled path always gets a real nonce, since an
  application's own default profile may be `device`.
* **`len`** is the client's choice within 8..64, raised to 16 octets
  (`crypto.RANDOM_TOKEN_MIN_BITS`). The draft's "SHOULD provide a nonce of
  that size" allows that, and every TPM takes 16. The default is 32 octets,
  a SHA-256 digest's size, which every TPM 2.0 accepts as qualifyingData.
* **`reqTypeInfo`**: this service defines no type, so any request naming one
  is answered 503 (`STS-EST-0036`), as in "unable to supply its respInfo".
  A malformed request is 400 (`STS-EST-0034`), and so is another media type
  (`STS-EST-0035`): section 5.1 answers every error 400, which is why this
  is not 415 like `simpleenroll`'s.
* **The mode split is the core's**, not this file's:
  `mode.requiresFreshKeyAttestation()`. Product refuses an unproven
  statement (`STS-DEVICE-0050`); development records it.

## A second-factor person's Basic password (2026-09-22, #101)

`common/cert_enrollment.ts`'s three verifications (`authenticatePerson()` and
both halves of `adminFor()`) pass `door: 'est'`, so in product a person who
holds or must hold a second factor — an administrator enrolling for somebody
else included — is refused their own password with the one 401 a wrong
password gets, counted by the enrollment throttle as one, and uses an app
password scoped to `est` or a realm-issued client certificate. The principal
records `appPassword` when one was used. `authn/CLAUDE.md` owns the rule.

## RFC coverage

| RFC 7030 section | Status |
|---|---|
| 3.2.2 operation paths and labels | implemented; a label is a profile |
| 3.2.3 HTTP Basic | implemented (person password, application client secret) |
| 3.3.2 TLS client certificate | implemented (a certificate this realm issued and the entry holds) |
| 3.5 tls-unique channel binding | **not implemented** — TLS 1.3 has no tls-unique (RFC 8446 C.5, RFC 9266); `challengePassword` is ignored |
| 4.1 CA certificates | implemented: EST Issuing CA, realm Intermediate, service Root |
| 4.2.1 simple enrollment | implemented |
| 4.2.2 re-enrollment | implemented, subject and SAN must repeat the renewed certificate |
| 4.2.3 enrollment response | implemented; **202 + Retry-After never sent** |
| 4.3 Full CMC | **not implemented** — 501 |
| 4.4 server-side key generation | implemented, PKCS#8 + certs-only in `multipart/mixed` |
| 4.4.1.2 / 4.4.2 encrypted private key (DecryptKeyIdentifier, AsymmetricDecryptKeyIdentifier) | **not implemented** — refused 501, as the RFC requires, never answered with a clear key |
| 4.5 CSR attributes | implemented, unauthenticated (4.5.1 permits either) |
| RFC 8951 base64 + CTE on responses and parts | implemented; whitespace tolerated in requests |
| draft-ietf-lamps-attestation-freshness-08 5.1 `/nonce` | implemented (GET, POST, `len`, `expiry`, the empty nonce, 400/503, a cookie binding); **no reqTypeInfo type** — 503; EST over CoAP (5.2) not served |

### Profiles and approaches that cannot be issued over EST

* `root-ca`, `intermediate-ca`, `issuing-ca`, `ocsp-responder`, `kdc` — refused
  over every enrollment protocol by the core, each with its `why`.
* `/admin/pki`'s cryptographic approaches beyond a single key: EST certifies ONE
  public key per request, so the workbench's hybrid (alternative-key) and
  composite-by-construction approaches have no request shape here. (A composite
  ML-DSA key presented in a CSR goes through the core's proof-of-possession
  check like any other; no test here drives one.)
* An ML-KEM key through `/simpleenroll` (no proof of possession, RFC 9935
  section 7) — `/serverkeygen` generates one, for `key-encipherment` only.
* Every requested key usage, extended key usage and basic constraint in a CSR is
  ignored: the profile decides.

## Cells: where an enrollment is served (#98 D10, 2026-09-28)

`Est.placeRequest()` runs first in `enrollmentRequest()` — before the
throttle, the credential and the body — and relays the request WHOLE to the
home cell of the person its credential names: an HTTP Basic username, or,
with no Authorization header, the `urn:sts:person:` (or a service account's
`urn:sts:sa:`, #1827, `common/CLAUDE.md` 3df) of the TLS client
certificate (read, not verified; the channel forwards the certificate, so
the home cell checks it as its own). An application's client_id is served
where it arrives: its entry is the global tier's. The certificate is then
issued and written onto the entry in the cell that holds it
(`common/cert_enrollment.ts`'s `issue()`), which is the only cell whose
directory has it. `cacerts` and `csrattrs` are the same everywhere and are
never relayed.

**The documented exception — an administrator enrolling for a person homed
in another cell.** The request is placed by the ADMINISTRATOR's credential,
checked at the administrator's home; the certificate must be written at the
TARGET's. One relay cannot reach both, so it is refused **403
`STS-CELL-0101`** with a sentence saying why (rather than
`STS-ENROLL-0012`'s "no such person", which would be false). The person
enrolls as themselves, or an administrator homed in their region does it.

## The monitor counts; the console decorates its page (#352, 2026-09-29)

`/admin/est/monitor`'s four certificate tiles (held, valid, revoked, expired)
built the whole list and filtered it four times; they are
`certificateCountsInRealm()` now, the same records and `publicRecord()`'s same
state rule, and no rows. `/admin/est` already sliced before `certificateRow()`.
The listing underneath reads holders in one walk and never parses another
family's records (`common/CLAUDE.md`, 3ag); `tests/certificate_listing_bounds.js`
holds the counts equal to the list's.

## Error codes

`STS-EST-0001`–`0022` for the protocol surface, `0030`–`0033` for the console
and `/admin-api`, `0034`–`0036` for `/nonce` (#257), `0037` for a nonce answer that is not its model's (#1579, recorded only); refusals decided by the core keep their `STS-ENROLL-*` code.
`tests/error_codes.js` carries `estError(req, res` as a failure pattern.

## Tests

| File | What it holds |
|---|---|
| `tests/est_codec.js` | the strict body decoder (the non-canonical case included), OID encoding, a certs-only message read back by pkijs with each certificate BYTE FOR BYTE (EC and ML-DSA), csrattrs structure, multipart framing |
| `tests/est_wire_headers.js` | over a raw socket, as libest asks (#2236): each answer's Content-Length is the bytes sent, and it carries at most 13 header lines, no `Reporting-Endpoints` and no `ETag`. **libest's estclient reads at most SIXTEEN header lines** (`MAX_HEADERS` in `est_client_http.c`) and takes the rest for the body, so a seventeenth — #2164's `Reporting-Endpoints` and #2181's CORP, then HSTS and a dispatching pool's pin cookie — failed every dispatched product `/cacerts` with "Content Length and body length mismatch". The budget leaves room for HSTS, the pin cookie and one more; a header added to every response trips it here first. EST answers go out through `Est.sendBytes()` (no ETag) |
| `tests/est_handlers.js` | in a child process: every refusal's STATUS AND CODE, plain HTTP answered in development and refused in a product-mode realm, product-mode passwords, a DecryptKeyIdentifier template (501), re-enrollment by client certificate and the supersede, the realm boundary of the certificate listing and the monitor, the Basic header's malformed shapes, the view model's refusals and that no view carries a private key, and `/nonce` (#257): authenticated, the media type and the JSON, the cookie (a handle, scoped, HttpOnly, Secure), the binding to principal and cookie spent once, every refusal's code, the empty nonce, the 405's Allow |
| `tests/protocol/sts_est_libest.js` | **Cisco's libest estclient, the reference client** (#209), in the DEFAULT realm and — since #251 — in a throwaway realm reached by `--path-seg <realm>` (the label form), whose own people, CA and CRL are asserted to be that realm's: `-g` bootstrapped from the Root and the answer used as the trust anchors after it, `-a` under a label, `-e` by Basic and by a certificate, `-e` with an `openssl` CSR for a registered host (CN the host, UID the entry), `-z`, `-r` and the superseded certificate then refused, `-q` with the key matching the certificate, and the refusals — none, a wrong password (product only), an unknown label, `root-ca`, an unregistered host, a self-signed certificate, `--auth-token`, `--srp` |
| `tests/protocol/sts_est_enrollment.js` | over HTTPS with `est_client.js` (nothing from `est/`): every profile labelled, the application for itself, an administrator for another person, both `/serverkeygen` templates, re-enrollment and the CRL, revocation through `/admin-api`, and the negatives — cross-realm credentials and certificates, a non-enrolled certificate, refused and disallowed profiles, unregistered names, bad PoP, KEM keys, 413/415/400/404/405/501/503, throttling, product-mode wrong password and secret |

Mutants confirmed caught: the canonical base64 check removed and a dropped
certificate (codec); the media-type check removed, the re-enrollment subject
comparison removed, the transport refusal removed, the DecryptKeyIdentifier check
removed, and the KEM-profile check removed from the console (handlers); the
`WWW-Authenticate` challenge removed (protocol job).

## What libest's estclient found (#209, 2026-09-24)

* **`-q` failed "OSSL error: (null)"** and wrote nothing usable: a
  `multipart/mixed` part's last base64 line reached the client unterminated —
  RFC 2046 section 5.1.1 gives the CRLF before a delimiter to the delimiter —
  and OpenSSL 1.1's base64 BIO drops such a line. `est_codec.ts` now ends each
  part's base64 with a CRLF of its own (whitespace RFC 8951 tells a reader to
  tolerate); `tests/est_codec.js` holds it. estclient STILL prints `OSSL
  error: (null)` on a successful `-q`: libest's
  `est_client_verify_key_and_cert()` dumps the (empty) error queue at its
  `end:` label whatever happened. The job accepts that exact line.
* **A realm other than the default could not be reached by any RFC 7030
  client**: the well-known URI is at the root (RFC 8615) and estclient takes
  only a host, a port and a label. rcbj decided it on #209: the label
  position names a realm (#251, *The decisions* above), and the job now runs
  in a throwaway realm that way.
* **Three warning lines are the client's**: its note that it has no
  certificate, the `HTTP auth failure` of the 401 that asks for Basic (it never
  sends credentials unasked), and — with only the Root as its trust anchors —
  "unable to get local issuer" on every `-r`, which the RFC's bootstrap (use
  `/cacerts` as the anchors) removes.

## Traps

* **`alice` exists in every development realm** (demo data), so a realm-boundary
  test using her proves nothing: `tests/est_handlers.js` uses a unique name.
* **The address rate-limit bucket is shared by every realm** — it is keyed by the
  client address, not the realm — so a job refusing many requests on purpose
  trips the default 60 in a realm it has not touched. The protocol job raises
  `est.attemptsPerAddress` in each of its realms.
* **The console's user page dumps the whole directory entry**, and in
  development mode nothing is sealed — so `stsEnrolledPrivateKey` was visible
  there when this family was first built. It is WITHHELD now, from every dump
  and every search in every mode (`cert_enrollment.withheldValues()`, called by
  `ldap/ldap_server.js`), and the enrollment attribute names are in
  `ldap_server.js`'s canonical list, so they no longer come back lower-cased.
  The EST view carries no private key either.
* **node's `X509Certificate` cannot read an ML-KEM key**, so the protocol job
  reads the SubjectPublicKeyInfo OID out of the DER itself.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`EstProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.
