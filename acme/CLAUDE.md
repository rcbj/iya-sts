# CLAUDE.md — `acme/`

**The Automatic Certificate Management Environment** (RFC 8555), with RFC 9773
renewal information, RFC 8738's `ip` and RFC 8823's `email` identifier types,
draft-ietf-acme-profiles and draft-ietf-acme-device-attest's
`permanent-identifier` type, added 2026-09-13. `docs/v1.2.x/acme.md` is the user-facing
half; this is why it is built the way it is.

**It is one of three enrollment families** — ACME, EST (`est/`) and SCEP
(`scep/`) — and everything about a certificate that is not a wire format is
`common/cert_enrollment.ts`'s: who may be issued what, what the certificate
says, where it is kept and how it is revoked. This directory is forbidden from
deciding any of that, and `common/CLAUDE.md` is where the core is argued. The
shared contract the three were built against is recorded in the session that
built them; its decisions are restated below where ACME applies them.

## The four decisions, as ACME reads them

| Decision (rcbj, 2026-09-13) | What it means here |
|---|---|
| A private key is kept only when this service generated it | ACME is CSR-only. The CA never sees a key, and nothing on an entry holds one for an ACME certificate |
| Authentication is protocol-native | **External Account Binding is REQUIRED** (`meta.externalAccountRequired: true`). An EAB key is issued for ONE person or application — by that person on the portal, or by an administrator on `/admin/acme` or `POST /admin-api/acme/create-eab` for any entry in the realm — and the account it binds is bound to that entry FOR LIFE |
| The CA, OCSP and KDC profiles are refused | `root-ca`, `intermediate-ca`, `issuing-ca`, `ocsp-responder`, `kdc` answer `invalidProfile` with the reason from `core.REFUSED_PROFILES` |
| A host name is issued only when REGISTERED on the entry | **No challenge dials out.** An identifier the bound entry owns gets a `valid` authorization at `newOrder`; one it does not own fails `newOrder` with `rejectedIdentifier` |

**THE ADMINISTRATOR'S PATH IN ACME IS AN EAB KEY**, and nothing else. EST and SCEP
let an Admin Write holder authenticate and name another entry in the request;
ACME has no such door, because an account is bound to one entry and every
identifier is checked against THAT entry. An administrator issues for somebody
else by creating an EAB key for their entry and handing it to whoever runs the
client. The certificate then names that entry and is kept on it, and the core
records the principal as the entry itself (`admin: false`, `hasEntry: true`).

## The modules

| Module | What it is |
|---|---|
| `acme_jws.ts` | The envelope, read strictly: the media type, the flattened JWS, strict base64url, the protected header, account keys and their RFC 7638 thumbprint, the signature (through `common/crypto.js`), the Replay-Nonce, the External Account Binding, the payload schemas (the model's since #1579), contacts, RFC 9773 certificate identifiers. A LIBRARY — no route, no state |
| `acme_store.ts` | Seven `realms.map({ persist })` stores: accounts, the key → account index, orders, authorizations, the certificate index, the renewal index, spent nonces |
| `acme.ts` | The fourteen routes under `/enroll/acme`, and `require('./acme_admin')` so the family is one require in `common/protocol_stack.ts` (23e), followed by two `register()` calls — `acme`, then `acme_admin` (#50's R1: neither registers anything when required) |
| `acme_console.ts` | The view and action model both admin doors render (no route, no `res`, no markup), `gnap/gnap_console.ts`'s arrangement |
| `acme_admin.ts` | `/admin/acme` (Protocols) and `/admin/acme/monitor` (Monitoring) |
| `acme_api.ts` | `ROUTES` for `/admin-api/acme`, `/admin-api/acme/monitor` and `/admin-api/acme/:action`, spread into `mgmt-api/admin_api.ts` |

## The routes, and the RFC sections behind each

| Route | RFC | Notes |
|---|---|---|
| `GET /enroll/acme/directory` | 8555 7.1.1, 9773, profiles | `meta.externalAccountRequired`, `website` (`/admin/acme`), `profiles` = the allowed ones of the nine with a description; a POST is 405 |
| `HEAD\|GET /enroll/acme/new-nonce` | 8555 7.2 | 200 / 204 |
| `POST /enroll/acme/new-account` | 8555 7.3, 7.3.1, 7.3.4 | `jwk`; existing key → 200 + Location; `onlyReturnExisting`; `contact` mailto: only; EAB required |
| `POST /enroll/acme/account/:id` | 8555 7.3.2, 7.3.6 | POST-as-GET, contact update, `status: deactivated` |
| `POST /enroll/acme/account/:id/orders` | 8555 7.1.2.1 | the non-invalid orders, `?page=`, `Link rel="next"` |
| `POST /enroll/acme/new-order` | 8555 7.4, 8738, 8823, device-attest, profiles, 9773 5 | identifiers `dns`/`ip`/`email`/`permanent-identifier`; `profile`; `replaces` |
| `POST /enroll/acme/order/:id` | 8555 7.1.3 | status derived on read |
| `POST /enroll/acme/order/:id/finalize` | 8555 7.4 | CSR names exactly the order's identifiers; issued through `core.issue()` |
| `POST /enroll/acme/authz/:id` | 8555 7.5, 7.5.2 | one `sts-entry-binding-01` challenge; deactivation |
| `POST /enroll/acme/challenge/:id` | 8555 7.5.1 | `{}` answers it; `Link rel="up"` |
| `POST /enroll/acme/cert/:id` | 8555 7.4.2, 9.1 | `application/pem-certificate-chain`: leaf, ACME Issuing CA, realm Intermediate — never the Root |
| `POST /enroll/acme/revoke-cert` | 8555 7.6 | by an account bound to the certificate's entry, or by the certificate's own key |
| `POST /enroll/acme/key-change` | 8555 7.3.5 | inner JWS by the new key; a key bound elsewhere → 409 + Location |
| `GET /enroll/acme/renewal-info/:id` | 9773 4 | window = last third of the validity, or an hour in the past when revoked; `Retry-After: 21600` |

Every other method on those paths answers 405 with `Allow`, as section 6.3
requires, rather than Express's `Cannot GET`.

**EVERY ACME RESPONSE CARRIES A FRESH `Replay-Nonce`, `Link rel="index"` AND
`Cache-Control: no-store`** — refusals and the directory included. Section 7.2
asks it of `newNonce`; the rest follows from the nonce being a single-use
credential.

## THE REQUEST SHAPES ARE THE MODEL'S (#1579, 2026-11-10)

**`models/enrollment/acme.tsp` is the source of every JWS-protected
document**: the flattened JWS JSON object, the protected header, the External
Account Binding's header and each resource's payload (newAccount, an account
update, newOrder and its identifiers, finalize, revokeCert, an
authorization's deactivation, keyChange's inner payload, a challenge
response) and the orders list's query. Each is a `@body` model whose
properties are its members: the TypeSpec type says required, array, boolean,
integer, literal or nested object (a `@shape`, strict or loose), and
`@field` the bounds and the citation. `common/enrollment_model.ts`'s
`body('acme', id)` builds each zod object from `models/generated/enrollment.json`
as THE SAME EXPRESSION the hand-written schema was — `min`, `max`, `regex`
in that order — because `zodSentence()` quotes zod's first issue in the
problem's `detail`, and `tests/enrollment_model_wire.js` holds every refusal
to what the hand-written schemas said. The thirteen schemas in
`acme_jws.ts` and `ORDERS_QUERY` in `acme.ts` are gone. A new member is
added to the model, never to a zod object here.

**The registers `acme/` branches on are the model's too**, and the code keeps
only what each row does: the error types (RFC 8555 section 6.7's whole table,
RFC 9773's `alreadyReplaced`, draft-ietf-acme-profiles' `invalidProfile`,
each with its citation; a row marked `counted: false` — `badNonce` and
`rateLimited` — does not count against the throttle), the identifier types,
the challenge type, the account and EAB algorithms in the order
`badSignatureAlgorithm` lists them, the subscriber's revocation reasons, and
the resources' paths and methods (the 405's `Allow`). The routes themselves
stay `app.get()`/`app.post()` calls in `acme.ts`: a handler is code.

**Every resource this service answers and the problem document are
`@answer` models**, closed: the directory and its `meta`, an account, an
order, an authorization, a challenge, the orders list, RFC 9773's renewal
information, the problem and its subproblems, each member with its type (an
enumerated status's values too). **THE HOLDING RECORDS AND NEVER REFUSES**,
OAuth's arrangement and for its reason: `held()` holds each answer as it is
built and `sendProblem()` holds every problem document and its type
(`holdProblem()`), recording a gap under `STS-ACME-0100` (a member) or
`STS-ACME-0101` (an undeclared type), and the answer is sent as built.
`tests/model_enrollment.js` holds every answer the wire record holds, and
every type a funnel here names.

**WHAT STAYS IN CODE, AND WHY.** Everything that needs a store, a key, the
realm or a second value: the strict base64url and the JSON walk before a
document reaches its validator, `crit` and the other refused header members
(named, not shaped), exactly one of `jwk` and `kid` (which one a resource
takes is the resource's), the account key's shape against `alg` and its
thumbprint, the signature, the Replay-Nonce's MAC and its spending, a
contact's scheme and address, an identifier's value against its type,
ownership, the profile, `notBefore`/`notAfter`, `replaces` and the CSR. The
console's actions (`acme_console.ts`) check each body against its own
operation in the Management API OpenAPI document (`ModelZod.body()`), the one
`/admin-api` holds the request to first; `est_console.ts` and
`scep_console.ts` do the same, and SCEP's two views read their operations'
queries. `MIN_RSA_BITS` is a policy number, not a shape, and stays.
`PROFILE_DESCRIPTIONS` is display text; the profiles' names are
`common/enrollment_profiles.js`'s, which the model does not copy.

## The decisions inside the family, and the reason for each

### The request pipeline's ORDER is the contract

`authenticate()` in `acme.ts`: media type → size → flattened JWS → protected
header → `alg` → the jwk/kid rule → the nonce's MAC and expiry → `url` → the
account (kid) or the key (jwk) → **the signature** → **the nonce spent** → the
per-identity throttle → the payload. Cheap refusals come first, and the nonce
is SPENT only after the signature verifies: a forged request cannot burn a nonce
a client is holding, and two copies of one signed request cannot both pass.

### The Replay-Nonce carries its own proof

A nonce has to be accepted by whichever process answers the NEXT request — the
front process or any request worker — and a replicated store arrives half a
second to a second late. So a nonce is `version | expiry | 16 random bytes |
MAC(realm, expiry, random)` under the `acme-nonce` secret
`cluster/cluster_secrets.ts` declares, put into `STS_ACME_NONCE_SECRET` before
any worker forks (`ssf/ssf_receivers.ts`'s channel). Any process can check it
with no lookup.

**Single use is the store half** (`acme.usedNonces`, keyed by the nonce's
`credentialDigest()` since #614, so the store holds no nonce — a Replay-Nonce
is public and MAC-bound, but the issue's rule is every one-time value) and it CONVERGES rather
than synchronises — the DPoP `jti` set's trade. What a replay inside that window
can achieve is bounded by every resource's own state: an order finalizes once, a
certificate revokes once, an EAB key binds once. A nonce from before a restart
fails its MAC and is answered `badNonce` with a fresh one, which a client
retries (section 6.5).

**Several INDEPENDENTLY started processes behind one load balancer** — the
cluster (#46) — agree on the secret since 2026-09-14: on a postgres store it is
generated once, kept sealed in the store, and read by every node before it
serves (`cluster/CLAUDE.md`). On a store that cannot share it (memory, ldif) it
is per run, and each such process would refuse the others' nonces; the forked
request pool inherits its front process's value, and an operator can set the
variable on every node.

### `sts-entry-binding-01`, and why an authorization is created valid

Section 8's challenges prove control of a name by the CA fetching something.
This service does not dial an address a caller supplied (the root `CLAUDE.md`
non-goal row stays true). Ownership is `core.namesFor()`, run as a DRY RUN per
identifier, so there is one definition of *the entry owns this name* for all
three families: a registered host name, the person's `mail`, the entry's own
identifier. An unowned identifier fails `newOrder` with subproblems rather than
leaving a `pending` authorization no client could ever complete. The challenge
type's name says what happened.

### `permanent-identifier` names the ENTRY

draft-ietf-acme-device-attest defines it for a device serial. Here its value is
the bound entry's username or application identifier (or its `urn:sts:` URN),
and it becomes the certificate's `urn:sts:` subjectAltName — which the core adds
to EVERY certificate anyway, so the identifier is how an order asks for a
certificate that names nothing else.

### The CSR must name exactly the order's identifiers

Section 7.4, read as a set: every dNSName, iPAddress, rfc822Name and `urn:sts:`
URI in the CSR, plus the common name if there is one, must each be an identifier
of the order, and every identifier of the order must be named. A name of a kind
an order cannot contain is `badCSR`. **The one exception is the UPN otherName on
a `smartcard-logon` order**: it is not an ACME identifier type, and the core
holds it to the entry's `userPrincipalName` or `mail` (a person created through
`/admin-api` has no `userPrincipalName`, so it is the mail). The certificate's
content is built from the ORDER's identifiers and the entry, never copied from
the CSR.

### Profiles that need an identifier say so at `newOrder`

`tls-server` and `tls-server-client` need a `dns` or `ip` identifier, `email`
needs an `email` identifier, and `smartcard-logon` needs a person with
`userPrincipalName` or `mail`. The core would refuse all three at finalize; saying
so at `newOrder` (`malformed`, `STS-ACME-0045`) is what a client can act on.

### Revocation reasons a subscriber may give

0 `unspecified`, 1 `keyCompromise`, 3 `affiliationChanged`, 4 `superseded`,
5 `cessationOfOperation`, 9 `privilegeWithdrawn`. Refused as
`badRevocationReason`: 2 and 10 (an AUTHORITY's compromise), 6 (the one
reversible reason; nothing here un-holds), 7 (unassigned), 8 (delta CRLs only)
and anything above 10. The console and `/admin-api` action accepts every RFC
5280 reason, because an operator is not a subscriber.

**A revokeCert names a certificate by its DER, and the DER must be the one
recorded** — a certificate with the right serial and different bytes is not this
service's certificate and answers 404.

### RFC 9773 `replaces` does not revoke

The core's `replaces` supersedes (revokes) the old certificate. ARI's `replaces`
is a statement about renewal, and a client rolling over needs the old
certificate to keep working until it deploys the new one. So the order records
it, the old certificate index row gets `replacedBy`, a second order replacing it
is `alreadyReplaced` (409), and nothing is revoked.

### Account keys

RS256–RS512, PS256–PS512, ES256/384/512 (curve pinned to the algorithm) and
EdDSA (Ed25519). RSA of at least 2048 bits. `none`, every HMAC and ES256K are
`badSignatureAlgorithm` with the list. **Every post-quantum JOSE algorithm is an
account algorithm while `keys.postQuantumSigning` is on (#2685)**, read from the
algorithm registry rather than the model's register: an account is found by its
key's RFC 7638 thumbprint, and an `AKP` key HAS one, over `alg`, `kty` and `pub`
(RFC 9964 section 3) — the old refusal said it had none, which was wrong. So an
AKP account is a key for one algorithm: the header's `alg` must be the key's,
and with the switch off an account opened with one can no longer sign. Its
`pub` is held to its algorithm's length (`crypto.js`'s `akpPublicKeyProblem()`)
before the thumbprint is taken, and a revoke-cert signed by a post-quantum
certificate's own key is matched through the X.509 spelling of its JOSE name
(`spkiOfJwk()`). A `jwk` with a private member (`priv` included) is
`badPublicKey`, and only the required public members are stored.

### An empty payload needed one line in `common/crypto.js`

`verifyCompactJws()` parsed the payload as JSON after the signature verified, so
a POST-as-GET — whose payload is the empty string — would have been refused after
verifying. It takes `emptyPayload: true` now, which answers `claims: null` for an
empty payload and changes nothing for any caller that does not pass it. ACME
still never hand-rolls a signature check.

**An account is bound to an ENTRY, not to a name (2026-11-16, #1612's rule:
a holder deleted and made again under the same name inherits nothing).** The
account recorded its entry by kind and name, so the deleted holder's ACME
client, still holding its account key, ordered certificates for a namesake
and could revoke theirs. The account now also records the entry's
`entryUUID` (`entryUuid`, from `cert_enrollment.resolveEntry()`'s `uuid`),
and `sameHolder()` refuses a new-order (`STS-ACME-0048`, the entry is gone)
and a revoke-cert by account when the entry under the name has another one.
An account made before carries none and is answered by the name, as before
(no migration: it cannot be told after the fact which entry it meant).

## The documented exceptions

**Parts of the specifications not implemented, and why:**

| Not implemented | Why |
|---|---|
| `http-01`, `dns-01`, `tls-alpn-01` (RFC 8555 section 8, RFC 8737) | No challenge dials out; ownership is the directory entry (rcbj's decision) |
| `email-reply-00` (RFC 8823 section 3) | Nothing is sent to the address; an address is owned when it is the person's `mail` |
| `device-attest-01` and the attestation statement | Only the identifier type is used, to name the entry |
| `notBefore` / `notAfter` in an order | Refused `malformed`: the validity is `acme.certificateLifetimeDays`, clamped to the Issuing CA |
| `newAuthz` pre-authorization (7.4.1) | Not advertised: every authorization is created by the order that needs it |
| `termsOfService` in `meta` | This service has none; `termsOfServiceAgreed` is accepted and recorded |
| Alternate certificate chains (`Link rel="alternate"`, 7.4.2) | There is one chain per realm |
| The `processing` wait with `Retry-After` on finalize | Issuance is synchronous; the order is `valid` in the finalize response |
| Wildcard `dns` beyond an exactly registered `*.name` | A wildcard is issued only when written so on the entry |
| A non-mailto contact | `unsupportedContact`; section 7.3 lets the server choose |
| Account key recovery, and orders listed across deactivation | Out of scope for a service whose accounts are bound to entries an operator manages |

**`/admin/pki` profiles and approaches that cannot be issued over ACME:**

| Not over ACME | Why |
|---|---|
| `root-ca`, `intermediate-ca`, `issuing-ca` | The holder could issue certificates for anybody (`core.REFUSED_PROFILES`) |
| `ocsp-responder` | A delegated responder could sign `good` about a revoked certificate |
| `kdc` | The holder could impersonate the realm's KDC over PKINIT |
| A key-encapsulation key (ML-KEM) | It cannot sign, so it cannot make the CSR's proof of possession (RFC 9935 section 7) — `badPublicKey`. EST `/serverkeygen` is the route |
| A server-generated key pair | ACME is CSR-only by decision; EST `/serverkeygen` |
| An X.509 attribute certificate, a CA-signed CSR template, arbitrary extensions | The certificate's content is decided by the profile and the entry, never the CSR (`core` ignores requested KU/EKU/BC) |

## Several nodes: the nonce, the finalize and the EAB binding (2026-09-14, #46)

Three things this family spent by reading a replicated store and writing it
back, which two nodes both did inside the change log's window:

* **A Replay-Nonce** — `authenticate()` is ASYNCHRONOUS now (every handler
  that calls it is `async` and awaits it) because the nonce is spent through
  `acme_store.spendNonceOnce()`: the local `usedNonces` map first (no round
  trip for the ordinary replay), then a claim in the store. A claim another
  request holds is the replay it always was (`STS-ACME-0018`); a store that
  cannot be asked is `serverInternal` (`STS-ACME-0099`) — never `badNonce`, which
  would send a client round a retry loop against a store that is down.
* **A finalize** — the "ready" check and the "processing" write are an await
  apart (the CSR parse), so two finalizes of one order, each with its own fresh
  nonce, issued TWICE even on one node. The order is claimed once everything
  that refuses without side effects has run; a claimed order is
  `orderNotReady` (`STS-ACME-0098`), and a refused issuance gives the claim back
  with the order.
* **The EAB binding** — `core.bindEabOnce()` (`common/CLAUDE.md`). Its one
  cost: the same account retrying newAccount at a second node before the
  binding has replicated is refused once as a second account.

## One account, changed at two nodes (#1590, 2026-12-16)

**Two nodes' copies of an account are MERGED** (`AcmeStore.mergeAccounts()`,
declared `mergeRow` and `mergeOnApply`): a deactivation is final, the key and
the contacts are those of the copy that counts more changes of them (`keyGen`,
`contactGen`, never a clock), and the orders are both copies', the oldest
dropped at the cap. Every change goes through a method of `acme_store.ts` that
edits the row as it is held NOW; there is no `saveAccount()`.

* **A request acts for the account as it is after its last wait.**
  `Acme.standing()` reads it again at the end of `authenticate()`, after a key
  change's claim, and in the finalize immediately before `core.issue()`.
  A new await between one of those and what it protects owes the question
  again.
* **One change per key, across the cluster**: a key change claims
  `acme.key-change` for the key it replaces. The claim is given back when the
  change is rolled back (`writeScope.compensate()`), and not when only its
  answer failed. With `persistence.atomicUnits` off there is no rollback, so
  it is given back with any answer but a success, which is a weaker rule.
* **One account per key, across the cluster**: an account that opens with a
  key or changes to it holds the key's lock (`Acme.lockNewKey()`,
  `common/holder_lock.js`, scope `acme.new-key`) in the realm it was asked
  in, until its unit has ended and its handler has too (a client that hangs
  up ends the first and not the second). Who comes second waits, catches up
  with the store and finds the key's account. The lock is
  not kept after that, so a key an account has left is free at once. Neither
  claim may be made for the service instead of the realm: an account's id
  comes from its key alone, and one key may have an account in two realms.
* **The account's own key is the proof, not the key index**, two separate
  rows: `accountByThumbprint()` answers only an account whose `thumbprint` is
  the one asked about.
* **One account key, and one External Account Binding key, opens one account.**
  Its id is derived from its first key, so it is the same row at every node,
  and `accountOpenedBy()` and `accountOfEab()` refuse a newAccount whose key or
  binding opened an account that has another key now (`STS-ACME-0103`). A
  newAccount cut off after the binding was recorded is opened by its retry, as
  before. The binding on the entry follows the account
  (`core.moveEabBinding()`): the accounts may be kept only for the process
  (a directory in ldif, with no database) while the entry is not, and the
  binding then says what became of one. Two limits: the
  guarantee is for accounts opened by this build, and where the accounts are
  kept only for the process it is as good as the directory's last write
  (`moveEabBinding()` does not fail a change over one).

The guarantee holds once every node runs this build.
`tests/acme_account_nodes.js`, and `acme_protocol.js` section 7b for what
changes while a request waits.

## Cells: where an ACME request is served (#98 D10, 2026-09-28)

Everything ACME mints is **cell tier** (`acme.*` in `persistence/tiers.js`):
an account, its orders, authorizations and certificates live in the cell that
made them. A request that reaches another cell is sent there WHOLE, before the
gate, the throttle, the signature or the nonce — because a Replay-Nonce and an
EAB key are spent where they are checked. Single-cell mode does none of it.

* **Every identifier is stamped.** `acme_store.newId()` appends
  `cell_locator.ts`'s twelve-character tag, so an account, order,
  authorization, challenge and certificate id names its cell (28 or 32
  characters, inside `ID_PATTERN`). The placement table's
  `/enroll/acme/<kind>` rows read it off the path at the edge.
* **`Acme.placeRequest()`** is the `/enroll` handler row: a `kid` names the
  account's cell; a newAccount's EAB key id names the entry it was issued for
  (`common/cert_enrollment.ts`'s `credentialId()`) — a person's request goes
  to their HOME, an application's to the cell that minted the key, whose
  binding claim is held there; a revokeCert signed by the certificate's own
  key goes to the home of the person its `urn:sts:person:` (or a service
  account's `urn:sts:sa:`, #1827) names. A `permanent-identifier` or CSR URI
  `urn:sts:sa:` naming somebody who is not a service account is refused,
  STS-ENROLL-0097 (`common/CLAUDE.md` 3df).
* **Two requests carry nothing that says where**: a newAccount naming only
  its key (RFC 8555 section 7.3.1, `onlyReturnExisting`) and RFC 9773's
  renewal-info (its certID is AKI and serial). Both are asked of every other
  cell over the channel — the `acme-held` operation, a lookup that spends and
  records nothing — and relayed to the one that holds the row. A cell that
  cannot be asked makes it **503 `STS-CELL-0100`**, not "no such account":
  a cell that could not know must not say so (#98 D6). The renewal-info row
  was `local` and wrong — the certificate is looked up in the issuing cell's
  store — and is a handler row now.
* **THE REPLAY-NONCE IS BOUND TO ITS CELL** (`AcmeJws.nonceMac()` folds the
  cell id in, multi-cell only). The MAC secret is the global tier's and the
  spent set each cell's own, so without it one nonce could be spent once per
  cell. The cost is one retry per move between cells: a request relayed to
  the owning cell carries a nonce another cell issued, is answered
  `badNonce` there **with a Replay-Nonce of that cell** (every problem
  carries one, and the relay pipes the headers back untouched), and the
  client's retry — placed on the same cell by the same rule — is accepted.
  That is RFC 8555 section 6.5's own recovery, and every client implements
  it; a client that stays on one cell never pays it.

## The console pages before it decorates (#352, 2026-09-29)

`/admin/acme` sorted and counted its three lists whole — which is what the
paging needs — and then turned EVERY row into what the page shows: an account
lookup (`store.accountByThumbprint()`) per EAB key and a certificate lookup
(`store.certificateBySerial()`, for the account that ordered it) per
certificate, to draw twenty-five of each. `paged()` takes the decoration as an
argument and applies it to the rows of the page asked for and no others; the
paging and the rows are what they were. `/admin/acme/monitor`'s
*certificates held* tile is `certificateCountsInRealm()`, which counts without
building the list. The listing underneath reads holders in one walk and skips
another family's records before the parse (`common/CLAUDE.md`, 3ag).
`tests/certificate_listing_bounds.js` counts the lookups.

## Error codes

`STS-ACME-NNNN` in `common/error_codes.js`, between `// ===== ACME ====` and
`// ===== EST ====`. The core's own `STS-ENROLL-*` codes are kept on a refusal
the core made (a CSR it could not verify, a name it would not issue, the
transport rule, the throttle) — `coreRefusal()` maps its status onto an ACME
error type and marks the core's code.

| Range | Where |
|---|---|
| 0001–0003 | the gate: turned off, transport and throttle fallbacks |
| 0010–0028 | the envelope and resource ownership |
| 0030–0038 | accounts and the External Account Binding |
| 0040–0049 | orders |
| 0050–0056 | finalize, authorizations, challenges |
| 0060–0065 | revocation |
| 0070–0074 | key change |
| 0080–0082 | renewal information, the orders list |
| 0090–0097 | the console, the management API, an unexpected throw |
| 0098–0099 | several nodes: a finalize already claimed, a claim store that could not be asked |
| 0103 | a newAccount whose binding key opened an account that has another key now (#1590) |
| 0100–0101 | the model (#1579): an answer or problem that is not its model's, an undeclared error type — recorded, never sent |

`tests/error_codes.js` carries `acmeProblem(ctx` and `refusal('<type>', <status>`
as failure patterns.

## Tests

| File | What it holds |
|---|---|
| `tests/cluster_single_use_credentials.js` | a nonce another node claimed refused here, and one EAB key bound by one of two concurrent accounts, against a stub store with postgres's semantics |
| `tests/enrollment_model_wire.js` | the wire held byte for byte (#1579): every resource's success, every envelope and payload refusal with its `detail`, switched off and in product mode, against the record taken before the shapes moved into the model; `ENROLLMENT_WIRE_PRINT=1` prints a new record when the wire is MEANT to change. EST's and SCEP's too |
| `tests/model_enrollment.js` | the model's build-time refusals, no hand schema or register copy left in the family's files, and every recorded answer, error type, capability and CertRep value held to the model |
| `tests/acme_jws.js` | the envelope's refusals one by one, RFC 7638's and RFC 9773's published values, the nonce's proof (another realm, a flipped bit, a version, an expiry at a chosen instant), the EAB's five shapes and a wrong MAC key, identifier values, and the seven stores per realm and purged with it |
| `tests/acme_account_nodes.js` | an order at one node beside a deactivation, a key change or new contacts at another, an older build's copy, and twenty at once |
| `tests/acme_protocol.js` | a CHILD PROCESS running the whole stack on a plain-HTTP port, driven by the independent client: every refusal by type, realm isolation at the door, finalize and the chain verified by OpenSSL, revocation (by account, by key, alreadyRevoked), key change and its 409, deactivation, renewal information, the monitor, `acme.enabled`, **product mode refusing plain HTTP** (which the HTTPS job cannot reach), and the console pages through their own handlers — the EAB key answered once on a 200 no-store page and absent from every view |
| `tests/protocol/sts_acme_enrollment.js` | over HTTPS against the running service: all nine profiles chained to the realm Intermediate and the Root with their EKUs, the UPN equal to the person's mail, an application for itself, OCSP `good` then `revoked`, the serial on `/pki/crl/{realm}/acme.crl` after revokeCert and after the console action, every refusal the brief lists, the expired nonce and the expired EAB key, the throttle, and a product-mode realm over TLS |
| `tests/protocol/sts_acme_certbot.js` | **EFF's certbot 5.8.0, the real client** (#207): EAB registration and its two refusals, `certonly` with no profile (serverAuth, #252), `--required-profile` and `--preferred-profile`, a profile not offered and an unregistered host refused, `renew --force-renewal` (same names, same profile) and a plain `renew` that renews nothing and consults `renewalInfo`, `revoke --reason keycompromise` onto the CRL, `update_account`, `unregister`, and no WARNING or ERROR in certbot's own DEBUG log |
| `tests/protocol/sts_acme_lego.js` | **go-acme's lego v5.5.2** (#208): EAB registration, `run --profile`, a bare host order issued `tls-server` (#252), `--not-after`, a profile not offered and an unregistered host refused, `renewalInfo` consulted, `--renew-force`, `accounts keyrollover` and an order under the new key, `certificates revoke --reason 4` onto the CRL, and no `level=WARN`/`ERROR` beyond lego's own back-up-your-keys notice |
| `tests/protocol/acme_client.js` | the independent client: RFC 8555 flattened JWS signed with node's crypto (RS256, PS256, ES256, ES384, EdDSA), RFC 7638, the EAB MAC, the badNonce retry, key change, RFC 9773's identifier; CSRs through the vendored `x509.js` and a KEM CSR built with pkijs |

## What the two real clients found (#207, #208, 2026-09-24)

* **Every certbot and lego renewal failed** `rejectedIdentifier`: both read a
  certificate's names back as its CN plus its dNSNames, and the CN was the
  entry. Fixed in the core (`common/CLAUDE.md` 3ag, *a certificate that names
  a host*).
* **Not exercised, by decision**: `http-01`, `dns-01`, `dns-persist-01` and
  `tls-alpn-01` (the table above), and **certbot's key rollover, which does
  not exist** — certbot has no RFC 8555 section 7.3.5 command at all; lego
  drives it.
* **An order naming no profile got `acme.defaultProfile`** (`tls-client`), so
  a bare `certbot certonly` was issued a clientAuth-only certificate for a web
  server. rcbj decided it on #207 (#252, 2026-09-26): see *An order naming no
  profile*, below.
* lego keeps the account key a REFUSED registration generated, and the next
  `register` in the same `--path` asks for the account by that key
  (`onlyReturnExisting`) and is answered `accountDoesNotExist` — correct; the
  job uses a separate path for its refusal.

## An order naming no profile (#252, 2026-09-26)

**A named profile always wins** — checked by `core.checkProfile()` before an
identifier is read, as it always was, and refused `invalidProfile` when the
realm does not allow it. **An order naming none has its profile chosen from
its identifiers, by the core** (`core.profileForIdentifiers()`, rule 3ag — the
profiles are the core's, so the rule is too), after they are parsed and before
ownership is checked:

* every identifier `dns` or `ip` → `tls-server`, when `acme.allowedProfiles`
  holds it. RFC 8738's `ip` names a host exactly as `dns` does;
* any `email` or `permanent-identifier`, alone or MIXED with host names →
  `acme.defaultProfile`, as before. A mixed order names an entry as well as a
  host, and which of the two the certificate is for is exactly what it did not
  say — so it is not guessed;
* a realm that leaves `tls-server` out of `acme.allowedProfiles` has decided it
  issues no server certificate, so a host-only order there keeps the realm
  default: the choice never reaches past the allowed list.

The chosen profile is then checked by the same `checkProfile()` a named one is
(`STS-ACME-0044` on a refusal). `tests/acme_protocol.js` holds all three
branches; `sts_acme_certbot.js` and `sts_acme_lego.js` assert serverAuth on a
bare host order.

## Things that cost real time, and would again

* **The CSR set check first compared in ONE direction.** Every order identifier
  had to be named, and nothing checked that every CSR name was an identifier —
  so a CSR with an extra `dNSName` finalized, and the extra name simply did not
  appear (the core builds from the order). `tests/acme_protocol.js` found it on
  its first run; `csrNamesProblem()` checks both directions now.
* **`res.type('application/pem-certificate-chain')` on a string body appends
  `; charset=utf-8`**, which section 9.1's registration does not have. The
  header is set exactly and the body sent as a Buffer.
* **A JSON value written through the `Write` tool with `\u0000` in a regex
  arrives as a literal NUL byte**, which makes the file invisible to `grep`
  (`common/CLAUDE.md` records the same trap). The patterns here use `\x00`.
* **`acme_console.ts` cannot require `acme.ts` at load**: `acme.ts` requires
  `acme_admin.ts`, which requires the console model, so a require at load hands
  back the half-built exports. The console model reads the URLs lazily.
* **`acme_admin.ts` may not require `admin-core/admin_views.ts`**
  (`tests/admin_actions_layer.js` names the files that may), so the console
  session's actor is read through `acme_console.consoleActorOf()`.
* **The console's POST handler is asynchronous** (a revocation awaits the CA),
  so it answers from a promise and catches into a 303 rather than letting an
  unhandled rejection hang the request.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`AcmeProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.
