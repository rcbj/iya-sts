# kerberos/

Kerberos v5 — a KDC on raw TCP and UDP 88 and over MS-KKDCP, an acceptor over
HTTP as SPNEGO (RFC 4559/4178), and **a way of signing in with it**. (The
Kerberos-protected demonstration service and pages left for the development
companion on #595 — *The demonstration left the runtime*, at the foot.) Twenty-two files, and they divide into three groups — the
two stored-key modules of 2026-09-12, the two FAST modules of 2026-09-22, the
krbtgt rotation of 2026-09-23, the two PKINIT modules of 2026-10-05 and the
trust register of 2026-10-19 (#430, `krb5_trusts.ts`) belong to the service
group and are described at the foot.

**The codec**, which knows nothing about this service: `krb5_primitives.js`,
`krb5_asn1.js`, `krb5_crypto.js`, `krb5_messages.js`, `krb5_ndr.js`,
`krb5_pac.js`, `krb5_gss.js`, and since #2647 P2 `krb5_bytes.js`. The guarded
`require(process.env.CONFIG_FILE)` at the top of each is so that it loads in a
test with no configuration of its own.

**EVERY KERBEROS CRYPTOGRAPHIC OPERATION IS A CALL OF `common/crypto.js`
(#2647 P2, 2026-12-11; rcbj: "Everything passes through the crypto
module").** The two ENGINES are `krb5_crypto.js` (RFC 3961/3962/8009) and
`krb5_primitives.js` (MD4, MD5, HMAC-MD5, RC4, n-fold, the engine's
constant-time compare), and **only `crypto.js` requires them**, through
`common/crypto_impl/door_kerberos.js`; they require bunyan and
`krb5_bytes.js` and nothing else, so `crypto.js` stays a leaf. Everything
else here — the KDC, the acceptor, FAST, PKINIT, S4U, the trust and
person-key registers, WS-Trust's tokens, and the codecs that make GSS
tokens (`krb5_gss.js`), PAC signatures (`krb5_pac.js`) and read etype names
(`krb5_messages.js`, `krb5_spnego.js`) — asks `crypto.js`: `krb5Encrypt`,
`krb5Decrypt`, `krb5Checksum`, `krb5VerifyChecksum`, `krb5StringToKey`,
`krb5RandomKey`, `krb5RandomBytes`, `bytesEqualConstantTime`, the PRF and
KRB-FX-CF2 that were already there, and for what a caller READS about an
etype `krb5Etype(id)` (a frozen description with no methods), `krb5EtypeName`,
`krb5IsSupportedEtype` and the tables `KRB5_KEY_USAGE`,
`KRB5_DEFAULT_ETYPE_PREFERENCE` and `KRB5_ETYPE_IDS`. **The engine's etype
object is never handed out**, because its methods perform the cryptography;
a new need is a new function in the door, not a profile returned. Each
operation takes the etype NUMBER and throws an unknown one synchronously,
as `etypeById(x).decrypt(...)` did, so a caller's `try` sees the same error
at the same place. **The byte plumbing (`toBytes`, `utf8`, `fromUtf8`,
`utf16le`, `concat`, `xor`, `toHex`, `fromHex`) is `krb5_bytes.js`**, split
out of `krb5_primitives.js` the same day because it is not cryptography;
every module that wants bytes requires it. `tests/crypto_centralised.js`
exempts only the two engines from its node-crypto claim now, and
`tests/tools/crypto_discovery.js` counts a require of either from anywhere
but the engine layer as a site. Tests may still require the engines
directly — they drive the KDC as an independent client.

**THEY ARE THIS SERVICE'S OWN SINCE #1280 (2026-11-02), and so is
`krb5_spnego.js` below.** Until then the eight were byte-identical copies of
the parent project's `common/krb5/*.js`, written by its
`common/krb5/sync-to-mock-sts.sh` and held to byte equality by its
`tests/krb5_codec_sync.js`, and could not be edited here. rcbj ended that
after #663: they are edited here, follow this repository's rules (SPDX lines,
Entering/Leaving, 80 columns, `tests/error_codes.js` scans them), and are not
re-synced. The parent's sync script and byte-compare test are the parent's
business, and a sweep over this repository no longer skips them.

**The service**: `krb5_principals.js` (the principal database and every long-term
key in it), `krb5_kdc.js` (AS and TGS, plus `/KdcProxy`; `/krb5/principals` until #595),
`krb5_service.js` (the acceptor; its TCP socket and `/krb5/service` until
#595).

**THE AES ENCTYPES ARE A COMPOSITION OVER OPENSSL, HELD TO THE RFCs'
VECTORS (#2617, ASVS 5.0.0 11.2.1).** `krb5_crypto.js` runs every AES block,
HMAC and PBKDF2 of enctypes 17 to 20 through Web Crypto, which is OpenSSL in
node; what it writes itself is the arrangement MIT krb5 also writes over its
AES — CBC ciphertext stealing, `krb5_primitives.js`'s n-fold (of public
constants only) and string-to-key. That is why the crypto inventory has no
row for them and does for etype 23. `tests/kerberos_rfc_vectors.js` holds the
composition to RFC 3962 Appendix B (CTS both ways, string-to-key for 17 and
18) and RFC 3961 Appendix A.1 (n-fold); a change to any of the three that
moves a byte fails there, which is the point — do not "fix" a vector.

**`krb5_spnego.js` is the eighth**, and is called out separately only because
it sits beside `spnego.js` and the two are easy to confuse: `krb5_spnego.js` is
the RFC 4178 codec, `spnego.js` the sign-in's page shell. None of the eight is
in `../common/crypto_impl/`, because they belong to the codec they sit beside
and moving them would put the whole Kerberos wire format in a directory that
has nothing else Kerberos in it.

**NOTHING IN THIS DIRECTORY IS OWED TO THE PARENT PROJECT ANY MORE (#1280,
2026-11-02).** Until then `krb5_kdc.js`, `krb5_service.js` and `spnego.js`
were called *locked*: the parent's `tests/Dockerfile` COPYs them and the
transitive closure of what they require, and runs them as JavaScript in its
in-process Kerberos jobs, so each had to stay JavaScript (#50 could not
convert it) and a new `require` reachable from one owed the parent a COPY
line in the commit that bumped its `sts/` pin. rcbj ended that with the rest
of the vendoring: what the parent copies, and whether its four in-process
jobs keep loading these files, is the parent's business. **So the three may
be converted to TypeScript under #50 like any other route module, and a
require reachable from them owes nothing.** Several designs here were placed
to keep that closure small (a slot instead of a require, an install from
`server.js` rather than `krb5_kdc.js`, a hand-rolled lazy require in
`helpers.js`); they still work and are not undone by this, but none of them
is a constraint any more, and the next change to one may move it.

**`spnego.js` stays after `krb5_service.js` in the require order.** Until
#595 that was a dependency — it called that module's `accept()` for every
Kerberos check — and since #595 it registers nothing and calls nothing: it is
the sign-in's page shell (`page()`, `checksTable()`), and
`spnego_exchange.js` is what calls the acceptor. Note the naming:
`krb5_spnego.js` beside it is the RFC 4178 codec and `spnego.js` the page
shell. Do not merge the two — one is a wire format that knows nothing about
this service, the other is this service's page.

**`spnego_authn.ts` must stay after `spnego.js` AND after `authn/authn.ts` in the
require order.** It draws with `spnego.js`'s page shell and negotiates through
`spnego_exchange.js`; and it calls `authn.startSession()`, which is why the
endpoint is HERE and not in `authn/` — a require the other way would drag the
KDC's routes ahead of `oauth2.js` and close a cycle.

---

## SPNEGO IS THREE FILES SINCE 2026-08-26, BECAUSE THERE WERE TWO DOORS

`spnego.js` used to be the whole of it: the negotiation, the HTML and the one
endpoint. It became the last of four layers, each adding exactly one thing —
and since #595 (the demonstration door gone to the companion) the layers are:

| File | What it adds | Registers |
|---|---|---|
| `krb5_service.js` | the AP-REQ. Every Kerberos check, over any transport. | nothing since #595 (`/krb5/service` and the TCP socket until then) |
| `spnego_exchange.js` | RFC 4178 and the RFC 4559 header. No Kerberos code, no HTML, no session. **A LIBRARY** — rule 3, so its position is not a position. | nothing |
| `spnego.js` | the sign-in's page shell and check table. | nothing since #595 (`/spnego`, `/spnego/protected` until then; `spnego_pages.ts` and `/spnego/pages.js`, #583, went with them) |
| `spnego_authn.ts` | **a session, and the identity that goes in it.** | `/authn/spnego` |

What follows argues the split with both doors in it, as it was made; the
argument stands for the one left, which is the sign-in.

**The split was forced by the second door and it is not tidiness.**
`/spnego/protected` documented a handshake (until #595); `/authn/spnego` performs the same
handshake and mints the browser session sixteen protocol families read. Those
two have to be IDENTICAL rather than similar, because one of them is the
documentation of the other — a second copy of the negotiation would be a page
describing a check the sign-in does not make, with nothing anywhere to fail.
This is the promise `krb5_service.js`'s own header made when `spnego.js` was
written (*"the acceptor logic here is written as its own function so that phase
adds a transport and no protocol code"*), kept a second time one layer up.

**`negotiate()` RETURNS A VERDICT AND NEVER A RESPONSE.** It does not take a
`res`. Fifteen outcomes, named in that module's `OUTCOMES` table, each carrying
the HTTP status and the complete `WWW-Authenticate` value — because that header
is the part the PROTOCOL specifies and two spellings of it would be two
acceptors. Both doors are renderers over it. A branch added to `spnego.js` that
DECIDES something rather than describing it belongs one file over.

### `spnego_authn.ts`: the one sign-in here that checks a real credential

Everywhere else in this service the username typed IS the identity. Kerberos
cannot work that way — the password there is the key — so this door verifies a
service ticket against a real long-term key, refuses a replay, and gives the
principal inside a session. The KDC behind it stays as permissive as the
protocol allows (see the section below); **the verification is real and the
account policy is not**, and those are two different sentences.

Five things about it are load-bearing:

* **IT NEEDS NO INVERTED HOOK, and rule 3e's inventory already holds many
  slots, so one more is the obvious move.** `authn.js` has to know two things
  about this door: the PATH, which is in the `/authn/*` space that module
  already owns, so it declares the constant and this file imports it; and
  whether the door is open, which is `krb5.spnegoAuthentication` and is read
  from `config.js` by both. Rule 3e's test is whether a require would close a
  cycle or move a route — here nothing has to point anywhere.
* **The require goes ONE WAY**: this file requires `authn/authn.ts` for
  `startSession()`, `pendingFor()` and `completeAuthentication()`, and that
  module requires nothing in this directory and must not. `authn.js` is #8,
  ahead of `oauth2.js` which reads the session it owns; a require in the other
  direction would drag the KDC's routes to the front of the router.
* **The acceptor does not record the authentication for this caller.**
  `accept()` takes `record: false`, which has exactly one call site. The act
  here is a ticket accepted AND a session minted, `startSession()` is the funnel
  that records exactly that with the `sessionId` on it, and two records would
  make `/admin/users` count one sign-in twice — the defect federation shipped
  with and fixed the same way. Everything else (the parent project's real-DC
  jobs; the raw socket and `/spnego/protected` until #595) still records in
  the acceptor.
* **THE REALM IS STRIPPED FROM THE PRINCIPAL, AND ONLY THE LOCAL ONE.**
  `alice@EXAMPLE.COM` becomes a session for `alice`, because the session's
  username is the name the directory entry — and so the `sub`
  (`urn:uuid:<entryUUID>` since 2026-09-14) in every token that follows — is
  found under, and leaving the realm on would make a typed sign-in and a
  ticket sign-in two entries for one person. A FOREIGN realm is kept whole — `bob@PARTNER.COM` is
  not this service's `bob` — and the asymmetry is deliberate. The directory
  reads the whole name too (#3215): he is a person of his own where the realm
  creates people or somebody created him, and otherwise nobody, with no session.
* **`amr` AND `acr` ARE READ OFF THE TICKET'S OWN FLAGS**, which is the only
  place in this service where they are derived from something a credential
  actually says. `pre-authent` → `pwd` (RFC 4120 section 2.1: the KDC verified
  PA-ENC-TIMESTAMP, a timestamp under a key derived from a password);
  `hw-authent` → `hwk`; both → `acr "mfa"`; **neither → an EMPTY `amr` and
  `acr "0"`**, because filling in `pwd` there would be telling a relying party
  a password was checked when nothing knows whether one was. `initial` is
  reported on the page and used for nothing — it says where the credential was
  minted, not what was checked. **Since #173 the RFC 8129 indicator `otp`** —
  read by the acceptor from an AD-CAMMAC that verifies under its own key, and
  counted only from this realm's tickets — adds `otp` to `pwd` and makes it
  `acr "mfa"` (see the FAST section at the foot).

### It is available to every application, three ways, and none of them is registration

1. **A BUTTON ON `/authn/login`** (`krb5.spnegoLoginButton`), for whatever flow
   is already in progress — the same argument `federation.loginButtons` makes,
   and it lands harder here: whether somebody can use a ticket is a fact about
   THEIR MACHINE and not about the relying party.
2. **`spnego` alone in the named authentication policy an application entry
   names** (`appAuthnPolicy`, #1148; `appAuthnMechanism: spnego` on the entry
   until then) — that application's people never see the screen.
3. **`fedAuthnMechanism: spnego`** on an identity-provider-side federation
   relationship — a foreign partner that has never heard of Kerberos is
   satisfied by a ticket.

**The button is WITHHELD from a request that demanded two factors, and says
so**, exactly as `beginAuthentication()` refuses a configured `spnego`
mechanism under `forceMfa`. A ticket claims what its own flags claim, which is
usually one factor, and by the time the flags are readable the ticket has been
accepted — so the only honest place to refuse is before the offer.

**Every refusal draws a page with the sign-in screen linked from it** (since
#575 the first 401's and the 403's are the sign-in surface's — see *The
bodies a person reads are the sign-in surface's*, below). A bare
`401 WWW-Authenticate: Negotiate` is a dead end in every browser not configured
for this host (Chrome's `--auth-server-allowlist`, Firefox's
`network.negotiate-auth.trusted-uris`, plus a credential cache in the realm), and
somebody meeting that on the way into an application would be stuck. That is
why the door takes an `?authn=` and carries it through rather than spending it
on arrival — and why it takes **no `returnTo` of its own**: the return address
is on the pending record, so there is no open-redirect surface here at all.
(`/federation/login/{id}` does take one and has to; the browser leaves this
origin there and comes back to a different endpoint. This one never leaves.)

**The pending map for `request-mic` continuations is keyed by DOOR as well as
by remote address.** That stand-in for connection identity was only ever a
diagnostic while one door used it; with a sign-in door on the same map, a
continuation arriving at `/authn/spnego` could otherwise be matched against a
half-finished exchange begun at `/spnego/protected` (until #595) by anybody
sharing the address — a NAT, a proxy, a container network — and the accepted client on that
entry is what the session would be minted for.

**SINCE 2026-09-14 (#46 section 5) IT IS KEYED BY A NEGOTIATION ID, NOT THE
ADDRESS** — capability `spnego.pending`, provided by `spnego_exchange.js`.
Behind a load balancer every client has the balancer's address and every
browser of a kind sends the same mechanism list, so two people's negotiations
were one key and the second overwrote the first. Neither RFC 4559's header nor
RFC 4178's NegTokenResp can carry a context handle, so:

* the `request-mic` answer sets `sts_spnego_negotiation` (HttpOnly, SameSite=Lax,
  Secure over TLS, for `krb5.spnegoPendingTtlSeconds`), and a continuation that
  carries it is matched by it — and cleared;
* a continuation WITHOUT it (a client with no cookie jar — the parent's
  `krb5_spnego_http.js` job is one) is matched by its MIC: the candidates for the
  door are tried, the caller's own address first, and the MIC verifies against
  exactly one, because it is keyed by that negotiation's session key. A MIC
  that fits none deletes nothing — the address key let one bad token from
  behind the same NAT delete somebody else's negotiation;
* the key is `door|credentialDigest(id)` and the row's `id` is that digest
  (#614): the cookie value is the negotiation's bearer and the store only
  looks it up and spends it. No new require — `spnego_exchange.js` already
  had `common/crypto.js`. The
  initiator and acceptor keys stay whole: the MIC is verified with them;
* the row holds its keys and mechanism list as HEX: the store was persisted
  already, and a `Uint8Array` through JSON comes back as `{"0":…}`, so a
  negotiation that reached another process could never have verified;
* the continuation is SPENT through `cluster/cluster_claims.js` before it is
  accepted (`STS-KRB-0119` another process completed it, `STS-KRB-0120` the
  store could not be asked — both the `no-pending-continuation` outcome, so no
  caller's switch changed).

`tests/cluster_limits_challenges_retention.js` section D holds all four; the
parent's `tests/krb5_spnego_http.js` passed against this tree
(`MOCK_STS_DIR`), request-mic included.

---

## The bodies a person reads are the sign-in surface's (#575, 2026-10-12)

**The RFC 4559 exchange is not converted** (#569's rule, rcbj 2026-10-12):
the first 401 and its `WWW-Authenticate: Negotiate`, the `Authorization`
round trips, the final mutual-authentication token, the 403 when the door is
off and the 303 to `returnTo` keep their statuses, their headers and the
top-level navigation that carries them. The sign-in runtime never drives
Negotiate through `fetch()`: the browser's own Negotiate is the navigation.

**Three BODIES changed**, each now the sign-in surface's shell
(`SpnegoAuthn.sendShell()`: `ShellDocument.document()` with the sign-in
bundle `/authn/signin.js`, `/web/card.css` and the wide card) carrying the
page's state in `data-sts-state` on `<html>` — there is nothing to fetch it
from, since the verdict and the session it drew exist only on that one
response:

| Response | `kind` | What the state carries |
|---|---|---|
| the first 401 (no `Authorization`) | `challenge` | the pending sign-in (`id`, `protocol`, `application`) or null, the SPN, the realm, the hosts |
| the 403 when `krb5.spnegoAuthentication` is false | `off` | the setting and the pending sign-in (and `/spnego/protected` where the realm was served it, #585, until #595) |
| the 200 when nothing was interrupted | `signed-in` | who (the username and the principal), the session id and subject, the flags, the indicators, `amr`, `acr`, the mechanism, bare or not, the mechListMIC, the acceptor's checks |

`kerberos/web_authn_spnego.ts` draws them, as the sign-in surface's
`/authn/spnego` row (`authn/web_authn_pages.ts`, an EMBEDDED page:
`authn/web_authn.ts` reads the view off the shell and asks `/authn-api` for
nothing, follows none of its links in place — the password screen is a full
navigation that mints its arrival cookie — and draws it again from the same
state when a language is chosen). The browser translates, in #539's order
with the pending sign-in's `ui_locales` and a signed-in person's own
language; the `off` page's sentences are `refusals.spnego.*` catalog
messages since #2006, and the checks table stays English, as a diagnostic
is. **Script is required**
(rcbj on #569): the `<noscript>` says so and draws nothing else.

**The one header that changed is the Content-Security-Policy**, which a page
that runs a script cannot keep: `script-src 'self'`, `connect-src 'self'`,
`style-src 'self'`, set through `app.contentSecurityPolicy()` so
`frame-ancestors` stays. Status, `WWW-Authenticate`, `Cache-Control:
no-store`, `Content-Type`, the session cookie and `Location` are byte for
byte what they were — `tests/spnego_shell.js` snapshots each response and the
snapshot was compared against the tree before #575.

**What stays server-drawn**: a continuation 401 and a terminal refusal of a
token (the negotiation's own diagnostics, `spnego.js`'s `page()` and
`checksTable()`), the issuance policy's 403 and the 500. **Since #1327 the
last three are `common/error_page.ts`'s page**, translated: a terminal
refusal's sentence is chosen by the negotiation's OUTCOME
(`spnego.refusal.<outcome>`, then `spnego.refusal.general`), the checks
table (its headings translated through `checksTable()`'s `labels`) and the
link back to the password screen below the box, and the application, the
principal, the outcome and the acceptor's English reason among the
diagnostics. Status, `WWW-Authenticate` and `no-store` are `applyVerdict()`'s
as before; only the continuation is still `page()`'s. A client that runs
no script and wants what a body says reads `data-sts-state`: the protocol
jobs (`sts_kerberos_spnego.js`, `sts_kerberos_heimdal.js`,
`sts_kerberos_fast_otp.js`) do.

---

## The diagnostic pages `/spnego` and `/spnego/protected` (#583, 2026-10-12) — GONE (#595)

#583 made the two demonstration pages a static surface's shells
(`spnego_pages.ts`, `web_spnego_*.ts`, the `spnegoPages` catalogs, the
`/spnego/pages.js` bundle) while leaving the RFC 4559 exchange byte for byte.
**#595 removed all of it from the runtime**: the pages are the development
companion's (`companion/demo_kerberos.js`, *The demonstration left the
runtime*, at the foot), drawn on its server with no script, and
`tests/diagnostic_pages.js` now holds that the paths answer as unrouted. The
`DIAG_CSS` block of `common/web_card_css.ts` and
`common/web_embedded_surface.ts` stay, the first for the TLS pages' styles the
console still draws, the second as the runtime the older embedded surfaces may
move onto.

---

## The KDC's listeners start from `listen()`, not at require time

See the root `CLAUDE.md` for the rule; the reason it applies here is that
binding 88 needs root, and on a host run it usually fails.

---

## Kerberos is the exception to "development checks no password", and cannot not be

* **Kerberos is the exception, and cannot not be.** The password there *is* the key:
  pre-authentication and the AS-REP's enc-part are both encrypted under it, so a KDC
  accepting anything would still have to pick a key the client could not guess. So it
  does the permissive equivalent — **any username authenticates and every user account
  shares one password** (`password!`, `KRB5_USER_PASSWORD`), with a name nobody
  configured created on first sight by `findOrCreateUser()`. Three things stay
  refusals on purpose: a **service**-shaped (multi-component) name is created only
  for a host this service is willing to BE — `KRB5_SERVICE_DOMAINS`, the realm's own
  domain plus `localhost`, `sts` and `127.0.0.1` — and anything else stays
  `KDC_ERR_S_PRINCIPAL_UNKNOWN`; the names in `KRB5_UNKNOWN_USERS` stay unknown so
  `KDC_ERR_C_PRINCIPAL_UNKNOWN` is still reachable; and a wrong password is still
  `KDC_ERR_PREAUTH_FAILED`. That service exception is new (2026-08-17) and it is not
  a softening of the argument against inventing services: this process is both the
  KDC and the acceptor, `krb5_service.js` looks the presented SPN up in the same
  table, so a name created on demand is one the service can decrypt — which was the
  whole objection. It exists because a client derives `HTTP/<url host>` and every
  way of reaching this stack produced an SPN nobody had configured. **It is
  development's alone, and so is ADVERTISING the list (2026-10-12)**: in
  product mode the KDC knows only `krb5.servicePrincipal`, and
  `principals.ADVERTISED_SERVICE_HOSTS` (empty there) is what the
  `X-Krb5-Accepts-Spn-Hosts` header, `/spnego`'s `acceptsAnySpnForHosts` (until #595) and
  `/authn/spnego`'s facts table draw — they listed `localhost` while a
  browser's `HTTP/localhost` was refused `KDC_ERR_S_PRINCIPAL_UNKNOWN`. A
  product deployment reached at `localhost` sets `krb5.servicePrincipal` to
  `HTTP/localhost` — which `docker-compose.yml` now does, and the acceptor is
  keyed at random (*THE ACCEPTOR'S KEY IN A BASE INSTALLATION*, below). Service,
  computer and `krbtgt` accounts keep their own distinct passwords — the two krbtgts
  and the trust must be three different secrets or assertions about which key sealed
  what pass for the wrong reason.

## The KDC advertises PA-ENC-TIMESTAMP, and it did not until 2026-08-27

`KDC_ERR_PREAUTH_REQUIRED`'s e-data is a METHOD-DATA (RFC 4120 section 5.9.1):
the list of pre-authentication methods this KDC will accept. A client READS that
list to decide what to send next. This one sent `PA-ETYPE-INFO2` and
`PA-PW-SALT` and not `PA-ENC-TIMESTAMP`, so it named the salt a client needs
without ever naming the method it wanted — and the consequence was total:

* `kinit` from MIT Kerberos could not obtain a ticket from this KDC AT ALL. Its
  trace reads `Processing preauth types: PA-ETYPE-INFO2 (19), PA-PW-SALT (3)`,
  finds no method it can run, retries the same unauthenticated AS-REQ and gives
  up with `Generic preauthentication failure while getting initial
  credentials` — a message naming neither the padata list nor this KDC.
* Chrome and Firefox answer a `Negotiate` challenge through the same GSSAPI, so
  no browser could ever have signed in at `/spnego/protected` or
  `/authn/spnego`. The note on the sign-in page telling somebody to set
  `--auth-server-allowlist` was correct and would not have been enough.

**NOTHING HERE NOTICED FOR AS LONG AS THE FEATURE HAS EXISTED**, and the reason
is the shape of every interoperability defect a mock has: the debugger's client
and this repository's tests both send PA-ENC-TIMESTAMP whether it was offered or
not, because both were written against this KDC. Both ends shared the
assumption, so both ends agreed. It took a REAL client to find it.

The fix is one entry, empty and first, in `preAuthRequiredReply()` — the value
is a zero-length octet string because in a reply it is an offer rather than
data. `kinit`, `kvno` and `curl --negotiate` now complete against this KDC end
to end.

**IT IS GUARDED NOW, AND THE GUARD IS THE ONLY KIND THAT COULD WORK.** The
parent suite's `tests/krb5_mit_client.js` drives this KDC with MIT Kerberos —
`kinit`, `klist`, `kvno`, `kdestroy` and `curl --negotiate` — and its first
section is exactly this: `kinit alice` completing at all means the method list
was honest, and the failure message says so in those words and quotes what
`kinit` printed. **No test written against our own client can guard it**, which
is why `tests/krb5_as_exchange.js` and every Kerberos job in both repositories
passed throughout: they send PA-ENC-TIMESTAMP whether it was offered or not.
That job installs `krb5-user` in the parent's `tests/Dockerfile`, so the
containerized suite always runs it, and SKIPS with a reason on a machine without
MIT Kerberos.

## Delegation is recorded, refusals included, and the policy is published

Four of the eight mechanisms `/admin/delegation` knows are this directory's:
S4U2Self, S4U2Proxy classic, S4U2Proxy resource-based, and a forwarded
ticket-granting ticket.

**WHO MAY DO WHAT IS THE ONE DELEGATION POLICY SINCE #186 (2026-10-03).**
Kerberos policed delegation from msDS-* fields on its own principal table; it
now asks the issuance policy that decides WS-Trust and RFC 8693 too, over the
common controls on the directory's entries (`../common/CLAUDE.md` rule 3az,
`../docs/v1.3.x/delegation.md`). `krb5_delegation.ts` is the Kerberos side, and it
decides nothing: it names the parties (a service is the ONE application
entry that is it — an application listing its SPN on
`krb5ServicePrincipalName`, else the entry whose identifier is its
`SPN@REALM`; *ONE APPLICATION ENTRY IS THE WHOLE APPLICATION*, below — a
person their entry), asks
`delegation_policy.ts`, and holds the two pieces of machinery that are not
policy. rcbj's decisions on #186, each load-bearing:

* **S4U2Self is IMPERSONATION** by the service of itself (actor = R). It is
  never refused for want of a policy — a ticket to yourself is not the
  privilege — but the policy decides whether it is FORWARDABLE, which is what
  `TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION` used to: `impersonation` in the
  service's `appDelegationSemantics`, and a subject who is not protected.
* **S4U2Proxy is DELEGATION** by the front end (actor = S) to the back end
  (R). Classic is S's `appAllowedToDelegateTo`, resource-based R's
  `appAllowedToActOnBehalfOf`; the Kerberos mechanics stay in `resolveS4u()`
  (PA-PAC-OPTIONS for RBCD, forwardable evidence for classic), and the
  policy's other rules (a protected user, subject groups, semantics,
  authority) refuse with `KDC_ERR_POLICY` (`STS-KRB-0177`).
* **THE MODE IS THE MECHANISM'S, AS [MS-SFU] NAMES IT (#491, 2026-10-06).**
  [MS-SFU] 1.3 calls S4U2Self protocol transition and S4U2Proxy constrained
  delegation, and the register records them so whatever chain they belong
  to: a protocol-transition chain (S4U2Self, then S4U2Proxy hops) has ONE
  impersonation row and delegation rows after it, where the OAuth 2.0
  impersonation chain is impersonation at every hop. That is right rather
  than a mismatch — an S4U2Proxy ticket carries the chain in its PAC
  (S4U_DELEGATION_INFO), and an exchanged token with no `act` carries none —
  and the console's Kerberos rows say it under their mode
  (`web_delegation.ts`'s `kerberosModeNote()`), as `docs/v1.3.x/delegation.md` and
  the chain jobs' headers do.
* **FORWARDABLE EVIDENCE FOR BOTH ROUTES, AND THE REPLY'S FLAG (#492).**
  [MS-SFU] 3.2.5.2.1 refuses non-forwardable evidence for classic delegation
  and 3.2.5.2.3, since the CVE-2020-16996 update, for resource-based too;
  Samba (`mssfu.c`), MIT (`check_tgs_s4u2proxy()`) and Samba's
  `test_rbcd_non_forwardable` (written against Windows) agree. RBCD with
  non-forwardable evidence is `KDC_ERR_BADOPTION`, `STS-KRB-0199`; it was
  allowed until #492. [MS-SFU] 3.2.5.2.4 says nothing of the reply's flags,
  so RFC 4120 section 3.3.3 decides as in MIT and Heimdal: forwardable when
  the request asks for it and the front end's TGT is forwardable, and never
  for a protected user ([MS-SFU] 3.2.1, DelegationNotAllowed). It was added
  unconditionally until then. A protected user's evidence is never
  forwardable, so the policy's own protected-user refusal (`STS-KRB-0177`,
  `KDC_ERR_POLICY`) is no longer what a protected user meets at S4U2Proxy:
  the evidence refusal comes first.
* **A SERVICE THAT HOLDS A CONSOLE ROLE IS A PROTECTED SUBJECT (#3283)**, as a
  person in one of the roster groups is, and what cannot be read is protected
  too (`common/CLAUDE.md` 3az). `isProtected()`'s third argument is the AS
  exchange asking about the ticket of the principal's OWN sign-in: there a
  service protected by its role alone keeps the forwardable ticket it needs
  to act for users, and everywhere else (a forwarded TGT, S4U2Self, the ticket
  S4U2Proxy issues, `mintTicket()`) it is protected. **What this KDC does not
  decide**: that forwardable ticket can be referred to a trusted realm, and
  whether it is forwarded there is that realm's KDC's to say.
* **S4U_DELEGATION_INFO NAMES (#489).** Each transited service is written
  `SPN@REALM` and the S4U2proxyTarget is the bare SPN — what Samba
  (`samba_kdc_update_delegation_info_blob()`) and MIT
  (`update_delegation_info()`) write and Samba's s4u_tests expect of
  Windows (`host/<service1>@<REALM>`). [MS-PAC] 2.9 fixes no syntax. Both are
  built in `krb5_kdc.js` (`resolveS4u()`'s `transited`, `answerTgsReq()`'s
  `delegationInfo`); the PAC codec only encodes what it is given,
  and was not changed. An evidence ticket from before #489 keeps its bare
  entries, and the new one is appended after them.
  **An AI agent (#3028) is written by its OAuth client's application**
  (`agents.clientOf()`), as every other party of an exchange is, in the token
  exchange and in WS-Trust alike: a back end can look that name up, and not a
  `urn:uuid:`. An agent with no OAuth client keeps its id, having no other
  name.
* **ENTRIES ONLY.** `krb5_principals.js` keeps no delegation field on a
  principal. The fixture definitions' rules are SEEDS (`delegationSeeds()`),
  written onto the services' entries by `krb5_delegation.ts` the first time a
  realm is asked — every fixture service, rules or not, because the policy
  refuses an unregistered target — filling only what an entry lacks. The
  person `sensitive` is the directory's own demo seed (`stsNotDelegated`). A
  process with no directory has no registry and therefore no delegation: the
  parent project's in-process delegation jobs lose their rules, which rcbj
  accepted on #186 — they are changed or retired over there, and
  `../tests/kerberos_delegation.js` is the replacement here.
* **ENFORCED IN BOTH MODES**, unlike WS-Trust and RFC 8693: the fixtures make
  every refusal reachable in development, and a KDC that issued a refused
  ticket would change what goes on the wire.
* **THE EVIDENCE TICKET IS VERIFIED** (`verifyEvidence()`): its PAC's ticket
  signature — which covers the enc-part's flags — and KDC signature, with the
  krbtgt key. It is sealed in the REQUESTER's key, so the requester could set
  its forwardable flag (CVE-2020-17049) or forge one outright, and until #186
  the PAC was re-signed unchecked. No PAC, or a signature that fails, is
  `KRB_AP_ERR_MODIFIED` (`STS-KRB-0176`). Only the current krbtgt key is
  tried, so an evidence ticket issued before a krbtgt rotation is refused —
  evidence lives minutes, and the rotation is the operator's act.
* **PA-S4U-X509-USER** ([MS-SFU] 2.2.2): read and answered in
  `krb5_delegation.ts`. The checksum (usage 26, under the TGS-REQ
  Authenticator's subkey when it carries one and the TGT session key
  otherwise, [MS-SFU] 2.2.2 — #2704: MIT's `kvno -U` keys it with the subkey
  it always sends, and was refused while only the session key was tried;
  one key, chosen by the request, never whichever verifies),
  the nonce, and the user by name, by a certificate this realm issued
  (`common/tls_client_certificates.js`'s `identityOf()`, the `/tls/sign-in`
  gate), or both agreeing. The reply carries it back under the same key
  (usage 27 when asked), naming the canonical user where the request named
  an NT-ENTERPRISE one (#2705, *NT-ENTERPRISE NAMES*, below).
  NOT done: the `encrypted-pa-data` copy [MS-SFU] asks for under a
  "not-newer" (RC4/DES) session key — RC4 is development-only here — and
  KERB_S4U_OPTIONS_check_logonhours, which has no logon hours to check.
* **Unconstrained delegation** is `krb5TrustedForDelegation`, off by
  default: `ok-as-delegate` on the service's tickets. The KDC is never told
  where a forwarded TGT goes, so what it controls is the person — a
  protected person's TGT is not forwardable, and a FORWARDED request
  presenting one is refused (`STS-KRB-0042`).

Two halves, and they live where their stores do:

* **`krb5_kdc.js` records the ACTS**, through `../common/delegation.js` (rule
  3l). `resolveS4u()` can refuse TWELVE ways (the twelfth — evidence sealed
  under a key version neither current nor kept, `STS-KRB-0115` — arrived on
  2026-09-12) and every one of them goes through
  **`refuseS4u()`**, which attaches the `intent` built at the top of that
  function to the error it is already returning; `handleTgsReq()` then records at
  the ONE place it handles `s4u.error`. That is what keeps twelve refusal sites
  to one recording site — the same arrangement `recordAuthentication()` has for
  the sixteen families. **The reason on the row is the error's own `e-text`**,
  not a second sentence written for the console: that text is what the client is
  about to be sent, and two wordings of one refusal would eventually disagree
  about which attribute was missing. An ISSUED act is recorded at the bottom of
  `handleTgsReq()`, beside `stats.recordTicket()`, because that is the first line
  at which the ticket exists. The FORWARDED block records its own three (two
  refusals and the success) inline, because it never passes through
  `resolveS4u()` and its parties are different: the user is handing its OWN
  credentials over, and this KDC is never told to whom — which is what the empty
  intermediary on that row means and is the definition of unconstrained
  delegation.
* **`krb5_principals.js` publishes the KDC's view of the POLICY**, as
  `delegationPolicy()` — read off the ENTRIES since #186, the services in
  this realm (`SPN@REALM` identifiers). `../admin-core/admin_views.ts` requires
  it and the console renders the answer. It reports the pairs from both
  `appAllowedToDelegateTo` (front end) and `appAllowedToActOnBehalfOf` (back
  end) in ONE list with a field saying which entry carries the permission —
  the messages and the KDC options are identical and that is the whole
  difference — plus the entries that STOP delegation (`appNotDelegated`),
  allow protocol transition (`impersonation` in `appDelegationSemantics`),
  and carry `krb5TrustedForDelegation`, whose `ok-as-delegate` is advice to
  the client and not a control. People are on the common register
  (`delegation_policy.ts`'s `list()`), beside it on the same page.

**`warning` on a pair is for something genuinely WRONG, and it got that wrong
once.** The resource-based rows used to push "this also needs PA-PAC-OPTIONS"
into it unconditionally, so every RBCD pair reported something missing for ever
and the field could never say *nothing is*. That sentence is a property of the
MECHANISM and belongs in `requires`, where it already was. What `warning` is for
is the expensive case: a front end with `appAllowedToDelegateTo` set and NO
`impersonation` in its semantics, whose S4U2Self ticket is simply not
forwardable — so classic S4U2Proxy fails a step later complaining about the
evidence, two steps from the attribute that caused it. `HTTP/notrusted` is seeded
to produce exactly that, and the page now says so before
anybody tries it.

---

## The parent project loads these modules in-process — its business since #1280

`tests/krb5_as_exchange.js`, `tests/krb5_tgs_ap.js`, `tests/krb5_spnego_http.js`
and `tests/krb5_delegation_interop.js` over there require `krb5_kdc.js` and
`krb5_service.js` directly, through `tests/module_paths.js`'s `mockStsModule()`,
and its `tests/Dockerfile` copies the closure of what they require. Until
#1280 this section was a ledger of the COPY lines each change here owed that
file (`error_codes.js`, `cluster/cluster_claims.js`, `client_address.js`,
`pq_native.js`, `cache_registry.js`, `webauthn_attestation`,
`enrollment_profiles.js`, `krb5_delegation.ts` and what it reaches); git
history keeps it. **Nothing is owed now**: a change here need not ask what
those four jobs load, and a module may be TypeScript whatever reaches it.
The feature sections below still carry the *COPY closure* / *COPY set* notes
they were written with ("no new require reaches…", "owed…"); they are
history, and none of them is owed.

**What those jobs assert is held HERE too, in process, since 2026-11-14**:
`../tests/kerberos_as_exchange.js` (from `krb5_as_exchange.js`: salts,
flags, the session key in both copies, the client's enctype order, every AS
refusal with its number, e-text and stime, TCP and UDP on one port),
`../tests/kerberos_tgs_exchange.js` (the KDC half of `krb5_tgs_ap.js`: the
service ticket, the PAC under the right keys, PA-PAC-REQUEST, the partner
realm's referral, renewal and the TGS refusals) and
`../tests/kerberos_acceptor.js` (its AP half and `krb5_spnego_http.js`, through
`krb5_service.accept()` and `spnego_exchange.negotiate()`, which no HTTP door
reaches with their options since #595). They were written on 2026-10-22 and
recovered on 2026-11-14; the parent's copies are its own business.

---

## A logout stops a ticket-granting ticket, and it is the only thing a KDC can honestly do

`/logout` — the protocol-independent sign-out — stamps a **sign-out instant** on
the principal (`krb5_principals.js`'s `signedOutAt`, with `signOut()`,
`clearSignOut()`, `signedOutAt()` and `signedOutPrincipals()` around it), and
`handleTgsReq()` refuses a request whose ticket was authenticated before it with
**KDC_ERR_TGT_REVOKED (20)**, which nothing here could produce before.

**BE PRECISE ABOUT WHAT THAT CODE IS.** RFC 4120 LISTS it in the error table at
section 7.5.9 — *"TGT has been revoked"* — and that is all it does. The
specification defines **no mechanism that emits it**, no state a KDC keeps in
order to decide it, and no way for anything to cause it; it is effectively
reserved for implementations. **Kerberos has no logout message, no session
concept and no revocation of any kind**: there is no CRL, no status query, no
list of issued tickets anywhere (the KDC is stateless about them on purpose —
that is what lets a KDC be replicated read-only), and a service validates an
AP-REQ with its own key without contacting the KDC at all. A ticket is valid
because it decrypts and its `endtime` has not passed. **Short lifetimes ARE the
revocation model.**

So the instant is an INVENTION rather than an implementation of a specified
behaviour, and any prose here that implies otherwise is wrong — this paragraph
replaced one that did. What makes it the right invention is that it is the same
lever a real KDC has: the **TGS exchange is the one moment a KDC is back in the
loop**, which is why disabling an account in Active Directory bites within the
service-ticket lifetime rather than the TGT's. Code 20 is the closest registered
code to what is happening and its text says what is meant.

The alternatives, for anyone weighing this again: changing the USER's password
invalidates nothing (the TGT is sealed under the *krbtgt* key), changing the
*krbtgt* key invalidates every TGT in the realm at once, and disabling the
account is `KDC_ERR_CLIENT_REVOKED` (18) — which refuses the AS exchange too and
is therefore being locked out rather than signed out.

**A ticket-granting ticket is an encrypted blob in somebody's cache.** There is
no list of them in this process and there could not be one on a real KDC either.
What a KDC *does* see is the next TGS-REQ, so an instant is the whole of what is
available.

**SIX things about it are load-bearing, and most of them are ways to get it
wrong:**

* **It is checked on `authtime` and NOT on the ticket's issue time**, because a
  RENEWED ticket deliberately preserves `authtime` — the renewal block says why:
  a service reading `authtime` to decide how recently somebody proved themselves
  must not be told a renewal was a fresh proof. Checking anything else would let
  a renewal launder a signed-out ticket into a live one, which is the single most
  obvious way to break this.
* **It is in `handleTgsReq()` and NOT in `handleAsReq()`.** Signing out is not
  disabling an account. The next AS exchange must succeed — and **it does NOT
  clear the instant (#111, 2026-09-23)**. It did until then, and that was the
  hole: the moment a signed-out person ran `kinit` again, every TGT from before
  the sign-out — a renewal of one included — was accepted again, for up to its
  renew-till. The clear had two reasons and both are answered where they arise.
  **Whole seconds**: `authtime` is a KerberosTime with none, the stamp has
  milliseconds, so a ticket minted in the sign-out's own second would carry an
  `authtime` earlier than the stamp (that case was reached in testing, not
  reasoned about). The TGS compares `authtime` with the stamp rounded UP to a
  whole second (`signOutBoundary()`), and `handleAsReq()` WAITS for that
  boundary before taking `authtime` (`awaitSignOutSecond()`, at most a second,
  `STS-KRB-0155` at debug) — every ticket from before is refused and every one
  after accepted, no hole either way. (Since `authtime` arrives truncated, the
  ceiling is equivalent to comparing with the raw stamp; it is written out so
  the rule reads as what it is.) **One clock**: `signOut()` stamps
  `Date.now() + krb5.clockOffset`, the clock `now()` takes `authtime` on —
  the offset AS IN FORCE, which is 0 in a product realm (#181:
  `krb5.clockOffset` carries `spoilsOnPurpose`, and `krb5_kdc.js`'s
  `clockOffsetSeconds()`, `krb5_principals.js`'s `kdcNowMs()` and
  `krb5_fast.ts`'s `now()` all read `mode.valueInForce()`, adding no require
  — `mode` was already in the COPY closure);
  changing the offset between a sign-out and a TGS-REQ moves one side of the
  comparison, which is what the offset is for.
* **It is BOUNDED by a horizon, not kept for ever.** No ticket from before the
  sign-out can outlive `signedOutAt + max(krb5.ticketLifetimeSeconds,
  krb5.renewLifetimeSeconds) + krb5.clockSkew` — it was issued before the
  stamp, and every renewal after it is refused. `signOut()` stores that as
  `signOutHorizon` (the later of the stored one and today's), and past it the
  stamp answers as none. Nothing is swept, so no scheduler job is owed: an
  expired stamp is inert until the next sign-out overwrites it.
* **It is `revoked`'s neighbour and not `revoked`.** That flag is a disabled
  account and refuses the AS exchange too. Conflating them would mean a person
  could log out and never log back in.
* **It tests the TICKET's client, not the request's `cname`** — a TGS-REQ does
  not carry one — so a ticket obtained for somebody through S4U2Self is tested
  against the person who signed out.
* **IT DOES NOT REACH A SERVICE TICKET ALREADY IN A CACHE.** The service that
  accepts one decrypts it with its own key and never contacts the KDC. That is a
  fact about Kerberos rather than a gap here, and `/logout` says so on the row
  rather than implying a completeness it has not got.
* **EXCEPT AT THIS SERVICE'S OWN ACCEPTOR** (`krb5_service.js`,
  STS-KRB-0280), which is one service with the KDC and reads the same stamp.
  Until this, a service ticket fetched before a sign-out signed
  its person straight back in at `/authn/spnego`. The WS-Trust and RFC 8693
  Kerberos tokens go through the same `accept()`. It is asked before the replay
  cache, and what a refused person needs is a new AS exchange.
  `tests/kerberos_ticket_presented.js` holds it.
* **AND AT S4U2PROXY**, of the user its evidence ticket names (STS-KRB-0281):
  the TGS held only the REQUESTER to a sign-out, so a front end went on acting
  for somebody who had signed out.
* **These two hold a service ticket to when it was ISSUED**
  (`signedOutSinceIssue()`, `starttime`), where the TGS holds a TGT to
  `authtime`. A ticket a service got in somebody's name carries the service's
  own authtime, so that rule would refuse every one of them until the service
  signed in again. Nothing older gets through: the KDC issues and renews
  nothing from a sign-in a sign-out ended.
* **A USER-TO-USER TICKET IS NOT HELD TO A SIGN-OUT**, in the person's own
  realm or cell or in another: the ticket in `additional-tickets` lends its
  session key, and whom it names is asked for their name and account only.
* **EACH REALM OF THIS SERVICE ANSWERS FOR ITS OWN PEOPLE** (#3440). A ticket
  whose client is of another realm that is served here is asked about in that
  realm (`clientsRealm()`): the sign-out (`signedOutAt()`, `signOutHorizon()`),
  the username, whether the account is disabled and whether the realm is being
  removed (`ticketNameRefusal()`). A realm that cannot be read is
  KDC_ERR_SVC_UNAVAILABLE. Reads by key, in the one realm, with no lock; it is
  asked once, since there the client is of the ambient realm. A realm of
  another service cannot be asked; one of this service that is not served now
  is not taken for one (`unservedRefusal()`: 29, or 12 where it was removed).
  S4U2Self across the trust asks the same of the person it names
  (`namedPersonRefusal()`), and the acceptor also asks its own realm whether
  the account is disabled (`acceptedClientRefusal()`).
  `tests/kerberos_home_realm.js` holds it.

**A ticket that has not started is refused wherever one is presented** (RFC
4120 section 3.2.3, KRB_AP_ERR_TKT_NYV): `krb5_messages.js`'s
`ticketNotYetValid()` reads `starttime`, or `authtime` where there is none, and
the INVALID flag, for the acceptor, the TGS, the FAST armor, user-to-user and
the S4U2Proxy evidence. This KDC issues no postdated ticket; a partner realm's
may, and its referral ticket is a TGT here.

`logout.kerberosSignOut` turns the whole thing off, and then this KDC behaves
exactly as it did before the feature existed — the same switchability most
refusals in this service have, for the reason RFC 9700 mode's have it. **The
same in both modes** (#111's decision 3): a development client sees the same
sign-out semantics, so there is no mode predicate on the KDC. What differs is
the undo: the console's and `/admin-api`'s `restore-kerberos` (`clearSignOut()`)
is a development test control, refused in product through
`mode.opensTestControls()` (`STS-ADMIN-0804`). It does not null the stamp — a
null could not win the merge below — but writes `signOutClearedAt`, an instant
that beats every stamp not later than itself.

**#111 ADDED NO REQUIRE** to `krb5_kdc.js` or `krb5_principals.js` — the wait, the
boundary, the horizon and the merge are functions in files the KDC already
loads. (That kept the parent project's `sts/` COPY set unchanged, an
obligation until #1280; history now.) Its tests are
`tests/kerberos_signout_instant.js` (in process: the arithmetic, the merge, and
the exchanges in one second and under a clock offset, with its mutants) and
`tests/protocol/sts_kerberos_signout.js` (over TCP 88, both modes).

`signOut()` **creates nothing**: a name nobody has authenticated as has no
principal here, and stamping one into existence would put an account in the
database because somebody typed a name at a logout screen. That is the opposite
of `findOrCreateUser()`'s rule, which creates a CLIENT because an AS-REQ named
one, and `/logout` reports the absence rather than a success it did not have.

## A REQUESTED RENEW-TILL (#897)

Until #897 an AS-REQ's `rtime`, and a TGS-REQ's, were not read. `RENEWABLE`
set renew-till to `kdcTime(krb5.renewLifetimeSeconds)` — seven days, whatever
the client asked — and a service ticket copied the presented ticket's
renew-till. A client that asked for three hours renewable was given seven
days, which is why a test that renewal stops at renew-till had to forge a
ticket: no request could produce a short one.

`decideRenewTill()` in `krb5_kdc.js` is the rule for a ticket being issued.
A renewal does not call it. RFC 4120 section 3.1.3's earliest-of is, here,
the requested instant when one was sent, starttime plus
`krb5.renewLifetimeSeconds` (this service has no per-principal maximum
renewable life), and on a TGS exchange the presented ticket's own
renew-till. A ticket that is not renewable cannot buy one that is.

**The choices that are MIT krb5's `kdc_get_ticket_renewtime`, said here so
they are not rediscovered as bugs.** An explicit `RENEWABLE` with an `rtime`
at or before endtime still sets the flag and that renew-till: the renewal
then cannot extend the ticket (the existing `STS-KRB-0045` once that instant
has passed). `RENEWABLE-OK` (option 27, unread until now) sets the flag only
when the requested `till` was shortened to the endtime being issued and the
capped renew-till is strictly later than that endtime; renew-till is then
the requested endtime, still under the caps above. No `rtime` with
`RENEWABLE` is the realm maximum, which is what MIT's "infinity, then the
cap" becomes with one realm maximum. No new error code: a short or past
`rtime` is issued, not refused.

**One choice is NOT MIT's.** MIT clears an inherited `RENEWABLE` flag, so a
service ticket is renewable only when the TGS-REQ asks or qualifies for
`RENEWABLE-OK`, and only when the TGT is renewable. This KDC still inherits
the flag from a renewable TGT when the TGS-REQ does not repeat the option.
`tests/kerberos_person_keys.js` obtains a service ticket with an empty
`kdcOptions` list and then renews it; dropping the flag would make that
renewal `STS-KRB-0043`. A present `rtime` is still honoured on that
inherited ticket, and it still cannot pass the TGT's renew-till.
`RENEWABLE-OK` on a TGS exchange therefore adds nothing the inherited flag
did not already add, and it cannot make a service ticket renewable when the
TGT is not.

A renewal copies renew-till and ignores any `rtime` on the RENEW request,
longer or shorter. Anonymous tickets (`answerAnonymousAsReq()`) and
`mintTicket()` stay non-renewable. The sign-out horizon stays the setting
plus the skew, not the ticket's own renew-till.

**A PKINIT TGT's renew-till is capped at the client certificate's notAfter
too** (the review of #897, 2026-11-13; `spec.notAfter`). RFC 4556 section
3.2.3's "MUST NOT exceed" the key pair's lifetime was applied to endtime
alone, so a renewal could carry the ticket up to seven days past the
certificate. Where that cap brings renew-till to endtime or before, the
ticket is issued NOT renewable whatever was asked — the one departure from
"an explicit RENEWABLE keeps the flag", which is about an rtime the CLIENT
chose. A service ticket inherits the cap through the TGT's renew-till.
`tests/kerberos_pkinit.js` section 4b holds it.

The in-process guard is `tests/kerberos_renew_till.js`. The wire half is an
interop client (`kinit -r`); the protocol jobs that already send
`rtime` of now plus 24 hours take a 24-hour renew-till instead of seven
days, and their renewals are inside that window.


## The SPNEGO sign-in has both halves of its test, and they are in different repositories on purpose

`tests/spnego_identity.js` in this repository asserts
what a session minted from a ticket CLAIMS — which part of the principal becomes
the username, and the `amr`/`acr` read off the ticket's flags — and it is here
rather than in the parent's suite because the cases that matter cannot be
produced over HTTP: this KDC requires pre-authentication, so no client can
obtain a ticket claiming no factor at all, and nothing here ever sets
`hw-authent`. The other half needed a listener and is
`tests/kerberos_spnego_signin.js` over there, which drives the DEBUGGER's own
AS, TGS and SPNEGO pages to build a real service ticket, spends it at
`/authn/spnego`, and then completes an ordinary OIDC Authorization Code flow on
the session that comes back. It covers: that a real AP-REQ produces a real
session; that the session satisfies `/oauth2/authorize` with no screen drawn;
that the ID Token's `sub`, `amr` and `acr` are the ones read off the ticket;
that `spnego` as an application's one allowed mechanism (`appAuthnMechanism:
spnego` when this was written, the named policy `appAuthnPolicy` names since
#1148) sends an authorization request straight to this door instead of to the
password screen; that a REPLAYED AP-REQ is refused and mints nothing (the replay
cache is the one check here whose absence would be a security bug rather than a
fidelity one); and that `krb5.spnegoAuthentication` off answers 403 NAMING THE
SETTING and signs nobody in. Each of those three was mutation-tested against a
deliberately broken mock before it was committed.

**THE BROWSER DOES NOT ANSWER THE CHALLENGE THERE, AND THAT IS A DECISION RATHER
THAN A GAP.** RFC 4559 is answered from GSSAPI, which needs a credential cache
and a host allow-list that the suite cannot assume on the machine it runs on —
so the debugger is the Kerberos client instead, which shows more of the protocol
than a browser handing the work to GSSAPI ever would. What that costs is one
assignment: the `Set-Cookie` arrives at the api relay, and the test carries it
into the browser before driving the application flow. The file's header says so
rather than burying it.

**A REAL-GSSAPI JOB IS NOW POSSIBLE AND IS NOT WRITTEN.** It was impossible
until 2026-08-27 for a reason nothing had noticed: this KDC advertised no
PA-ENC-TIMESTAMP, so no MIT-derived client could get a ticket from it at all —
see *The KDC advertises PA-ENC-TIMESTAMP* above. With that
fixed, `kinit`, `kvno` and `curl --negotiate` complete against this service end
to end, and a browser with a ccache and an allow-list entry would too. Such a
job needs `krb5-user` in the parent's `tests/Dockerfile` and a per-run
`krb5.conf`, so it would SKIP wherever that tooling is absent — which is why it
is not where the only coverage of this door lives.

Still untested at this door: that a ticket for another ACCOUNT's SPN is refused
while one for a host this service answers for is not; and that exactly ONE
authentication is recorded per sign-in rather than a ticket
acceptance beside a session start.


## A KDC PER TRUST REALM, ON THE SHARED PORT 88 (2026-09-15, issue #33)

**The Kerberos realm name inside the request is the discriminator**, and that is
the whole design. Kerberos has realms of its own, every AS-REQ and TGS-REQ names
one, and until this date this service threw that away: one KDC, one principal
database, one `krb5.realm` for the process, pinned to the default trust realm.

**Where the choice is made.** `krb5_kdc.js`'s `routeOf()`, in `handleMessage()` —
the one function both sockets and `/KdcProxy` reach — picks the trust realm and
`realms.run()` answers inside it. Everything downstream then follows without
being told which realm it is in: the settings each handler reads, the database it
looks names up in, and the statistics, audit rows, delegation acts and issuance
gate it records. **Routing at each handler instead would be two places to forget,
and what is forgotten is silent — an answer from the wrong realm's database is a
ticket, not an error.**

**Two doors, two rules.** The sockets and a bare `/KdcProxy` route by NAME, which
is what a client configures (`kdc = …` per realm in `krb5.conf`). A realm's own
`/realm/<id>/KdcProxy` is PINNED to that realm and refuses another realm's name
with `KDC_ERR_WRONG_REALM` (`STS-KRB-0122`): the prefix is an address somebody
chose, so answering a different realm's request on it would make the prefix a
decoration. `krb5_service.js`'s `accept()` follows the same two rules for an
AP-REQ (step 2a), refusing with `STS-KRB-0126`.

**EVERY NAME IN A REALM'S DATABASE FOLLOWS THAT REALM'S OWN DOMAIN.** The realm
name is the context's, the domain is its lower-cased form, the fixtures and the
auto-service hosts are built from that domain, and `krb5.serviceDomains` derives
from it — so a realm called `CORP.BANK.EXAMPLE` holds `alice@CORP.BANK.EXAMPLE`
salted `CORP.BANK.EXAMPLEalice` and `HTTP/web.corp.bank.example`, with nothing
named after `example.com`. **The acceptor's SPN was the last thing that did not
follow it** (fixed the same day): `krb5.servicePrincipal` ships as
`HTTP/web.example.com`, and a realm that sets none inherited that literal — one
account in another domain entirely, and the name SPNEGO advertises for clients
to derive. `servicePrincipalFor()` derives `HTTP/web.<domain>` where the
service's value is the shipped default, and leaves a value an operator SET —
on the realm or service-wide — exactly as it stands.

**What a realm's context holds, and when it is built.** `krb5_principals.js`
keeps one CONTEXT per trust realm — the realm name, the domain, the SIDs, the
etypes, the kvno, the passwords, the service account, `SEEDS_DEMO`, and the set
of keys its settings configured. The default realm's is built at require time
from the process's values and never rebuilt; another realm's is built when its
Kerberos is turned on and rebuilt when a `BUILT_FROM` setting changes on it. **A
context is put in the map BEFORE its database is built**, because building
registers principals and `register()` asks `current()` for the defaults.

**The exported constants became getters.** `principals.REALM`, `KDC_ETYPES`,
`KVNO`, `USER_PASSWORD`, `SERVICE_DOMAINS`, `AUTO_SERVICE_PASSWORD`,
`DOMAIN_SID` and `seedsDemoPrincipals` answer for the AMBIENT realm, which
outside any realm is the default one — so every caller in six directories reads
the same property and gets the right realm's answer, and the parent project's
in-process jobs see exactly what they saw before.

**The three stores are per realm** (`realms.map()`, which grew the `reconcile`
hook `sharedMap()` had): `krb5.principals`, `krb5.replayCache` and
`spnego.pending`. The last of those fixed a bug rather than only satisfying a
rule — its key is `door|id` with the realm prefix already stripped, so a
negotiation begun under one realm's prefix could be continued under another's.

**Three refusals hold the routing together**, and they are in `realms.js` rather
than here because they are about a realm's OVERRIDES and must be made before
anything is built: Kerberos on with no `krb5.realm` of its own
(`STS-KRB-0123`), a name another realm answers to (`STS-KRB-0124`, compared
without regard to case, including the default realm's and the development
partner realm it answers as, PARTNER.COM — `krb5.trustedRealm` until #430),
and a rename or clear while it is on (`STS-KRB-0125`, because every key in that
realm's database is salted with the name).

**What is still the PROCESS's**, for a reason that has not changed: the KDC's
socket (`krb5.kdcPort`; `krb5.servicePort` was the other, until #595). This
paragraph also listed *the development-mode second realm and its trust
(`krb5.trustedRealm` and its three settings)*, and said **trust realms do not
trust each other's Kerberos** — rcbj's decision of 2026-09-15, so a realm's KDC
held no `krbtgt/<other realm>`. **#430 REVERSED IT (rcbj's decision 1 on the
ticket):** two trust realms may trust each other's Kerberos, but only through
an explicit trust record on each side — *KERBEROS TRUSTS AS RECORDS*, below.
The development second realm's own database (PARTNER.COM) is still the default
realm's fixture; its trust is a seeded record.

**What has no test yet:** a person keyed in a non-default realm signing in over
SPNEGO end to end (the acceptor's realm routing is asserted in
`tests/kerberos_realm_routing.js` only through the KDC), and two nodes of a
cluster answering for the same non-default realm.

## DELEGATION ACROSS A TRUST: THE MESSAGE FLOWS (#430 Phase 0, 2026-10-19)

**Written down before any code, as the ticket's plan asks.** Each flow is
quoted from the specification that defines it; where a specification is
silent or ambiguous the paragraph says so rather than guessing. Notation:
realm A holds the front-end service (Service 1), realm B the user or the
back end, and `krbtgt/B@A` is the ticket-granting ticket A issues for B's
ticket-granting service — sealed in the key the two share, which A holds
as its OUTGOING key for B and B holds as its INCOMING key from A.

### The trust attributes the flows read ([MS-ADTS] 6.1.6.7.9 `trustAttributes`)

| Bit | Name | What it changes here |
|---|---|---|
| 0x001 | `NON_TRANSITIVE` | Tickets from the partner are accepted only for the partner's own realm: nothing may transit it, in either direction. |
| 0x004 | `QUARANTINED_DOMAIN` | SID filtering: only SIDs of the partner's own domain survive in a PAC that crosses it (Phase 2). Also a DisableCondition for ok-as-delegate, below. |
| 0x008 | `FOREST_TRANSITIVE` | A forest trust: the partner's routed name suffixes cover realms behind it, and a path may transit it. |
| 0x010 | `CROSS_ORGANIZATION` | [MS-KILE] 3.3.5.7.5: the OTHER_ORGANIZATION SID is added to the PAC's ExtraSids, and the target account is ACL-checked (KDC_ERR_POLICY on failure). Phase 2. |
| 0x020 | `WITHIN_FOREST` | An EnableCondition for ok-as-delegate, below. |
| 0x040 | `TREAT_AS_EXTERNAL` | A forest trust treated as external for SID filtering ([MS-ADTS] 6.1.6.7.9). |
| 0x200 | `CROSS_ORGANIZATION_NO_TGT_DELEGATION` | A DisableCondition for ok-as-delegate. |
| 0x800 | `CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION` | An EnableCondition for ok-as-delegate. |

`trustDirection` ([MS-ADTS] 6.1.6.7.12) is 1 INBOUND, 2 OUTBOUND, 3 both.
The specification's sentence for INBOUND ("the trusted domain trusts the
primary domain to perform operations such as name lookups and
authentication") reads two ways; its second sentence ("If this flag is set,
then the trustAuthIncoming attribute is present on this object") does not.
Here **INBOUND means the INCOMING key is held** (`krbtgt/US@PARTNER`: this
realm accepts the partner's tickets, so the partner's people reach this
realm's services) and **OUTBOUND means the OUTGOING key is held**
(`krbtgt/PARTNER@US`: this realm refers its own people to the partner). A
record stores which keys it holds and derives the direction from them, so
the two can never disagree.

### Referrals and `transited` (RFC 4120 sections 1.2, 3.3.3.2; RFC 6806)

1. The client asks its own KDC (A) for `HTTP/host@?`. A holds no such
   service; the host's DNS suffix is routed to a partner (a trust record's
   suffixes), so A answers an ordinary TGS-REP whose ticket is
   `krbtgt/<next hop>@A`, sealed in the outgoing key. The reply's `sname`
   differing from the request is the client's only signal.
2. The client presents that ticket to the next hop's KDC, naming the next
   hop as the request's realm. That KDC opens it with its INCOMING key from
   A (looked up as `krbtgt/<itself>@A` — the ticket's own `realm` field).
3. If that KDC is not the service's realm either, it refers again
   (`krbtgt/C@B`), and so on; on every ticket it issues from a cross-realm
   TGT it adds the realm that ISSUED the presented ticket to `transited`,
   unless that realm is the client's own (section 3.3.3.2: the client's and
   the server's realms are never listed). So `A → B → C` leaves the final
   ticket with `transited` = `B`, and a direct trust leaves it empty.
4. `transited` is `DOMAIN-X500-COMPRESS` (type 1): realm names separated by
   commas, a name ending in `.` is prefixed to the name before it, a name
   starting with `/` is appended to it, an empty first or last element
   stands for the client's or the server's realm, and an empty middle
   element for every realm between two on the hierarchy. A KDC that checks
   the path against its policy sets TRANSITED-POLICY-CHECKED (section 2.7);
   one that refuses answers KDC_ERR_PATH_NOT_ACCEPTED (28).

**Uncertain:** RFC 4120 lets the KDC that checks be either the last one or
the service; this KDC checks at every ticket it issues from a cross-realm
TGT, and sets the flag where it did. Whether the elided-hierarchy form
(`,,`) is ever acceptable is policy; it is refused here, because a trust
record names partners and not a hierarchy.

### S4U2Self across realms ([MS-SFU] 3.1.5.1.1.2 and 4.2, KDC side 3.2.5.1.1–3.2.5.1.2)

Service 1 in A, the user in B, possibly with realms between them.

1. Service 1 asks its own KDC for a TGT to B's ticket-granting service,
   with NO S4U2Self data in the request; with no direct trust A answers a
   TGT to a realm closer, and Service 1 repeats until it holds
   `krbtgt/B@<previous>` (4.2 steps 1–2). How it learns the user's realm is
   its own business: local policy, or an AS-REQ answered with
   KDC_ERR_WRONG_REALM (RFC 6806).
2. Service 1 sends B a TGS-REQ presenting that TGT, `sname` its OWN name,
   with PA-FOR-USER (or PA-S4U-X509-USER) naming the user (step 3).
3. B cannot issue the ticket: it does not hold Service 1's account. It
   builds a PAC for the user and returns it in a REFERRAL TGT toward A
   (step 4). Per 3.2.5.1.1 that referral's `cname`/`crealm` are SERVICE 1's
   — the requester's — and the PAC's PAC_CLIENT_INFO names
   `user@userRealm`; the identity being transported is in the PAC, not in
   the ticket's client name. With realms between, each one repeats steps
   2–3 back toward A (step 4, last paragraph).
4. Service 1 presents that referral TGT to A, again with PA-FOR-USER, and A
   issues the service ticket to Service 1 for the user (3.2.5.1.2: `cname`
   and `crealm` from PA-FOR-USER), with a PAC combining what B wrote and what
   A adds ([MS-PAC] 4.1.2.1). FORWARDABLE follows Service 1's
   TrustedToAuthenticationForDelegation, and never for a user whose
   DelegationNotAllowed is set.

**What this service must decide that the specification does not:** step 3's
B must believe Service 1 asked on its own behalf (the presented TGT names
Service 1), and step 4's A must recognise the referral TGT as one carrying
an S4U2Self PAC rather than Service 1's own — the only marker being that
the PAC's client is not the ticket's client. Here that is checked against
the trust record that admitted the ticket (A must hold an incoming trust
from the realm that issued it, and that record must accept the user's
realm). Phase 2.

### S4U2Proxy and resource-based delegation across realms ([MS-SFU] 3.1.5.2.2, 3.2.5.2.3)

Service 1 (front end) in A, Service 2 (back end) in B, evidence a service
ticket to Service 1 for the user.

1. Service 1 sends A the S4U2Proxy TGS-REQ: `cname-in-addl-tkt`, the
   evidence as the additional ticket, PA-PAC-OPTIONS with resource-based
   delegation, `sname` Service 2.
2. A does not hold Service 2. It first verifies the evidence's PAC with its
   own krbtgt key, as within a realm, and answers with a REFERRAL TGT toward
   B whose PAC is the USER's, taken from the evidence ticket — the evidence
   turned into a cross-realm TGT for the user — and SIGNED WITH THE
   INTER-REALM KEY: server, KDC and ticket signature alike, the one key B
   holds to check them with ([MS-PAC] 2.8; which key a referral's KDC and
   ticket signatures use is not spelled out there, and this reading is
   **uncertain**). A realm in between verifies what it receives with its
   incoming key and re-signs with its outgoing one. Service 1 also needs, and gets by an
   ordinary referral, a cross-realm TGT for ITSELF. The client side
   ([MS-SFU] 3.1.5.2.2) follows the path twice, once for each.
3. Service 1 sends B the S4U2Proxy TGS-REQ presenting its own cross-realm
   TGT, with the user's referral TGT as the additional ticket and
   PA-PAC-OPTIONS again. B opens the evidence under its INCOMING key from
   A and VERIFIES ITS PAC'S SIGNATURES WITH THAT SAME KEY — the
   CVE-2020-17049 check made with the key that applies at this hop, refused
   as KRB_AP_ERR_MODIFIED (`STS-KRB-0240`, 2026-10-20: until then the seal
   under the trust key was taken as enough) — reads the user from the
   evidence's PAC (its ticket names Service 1), and checks resource-based delegation: Service 2's
   `appAllowedToActOnBehalfOf` must name the foreign actor, written
   `SPN@A`. Forwardable evidence is required for resource-based delegation
   since the CVE-2020-16996 update (3.2.5.2.3), as within a realm.
4. CLASSIC constrained delegation is defined only within a realm: the
   ServicesAllowedToSendForwardedTicketsTo list is on Service 1's account
   in A, and nothing in the cross-realm exchange carries it to B. The plan's
   decision 5 refuses it across realms unless a realm setting allows it.

**Uncertain:** the subsection numbering of [MS-SFU] 3.2.5.2 has moved
between revisions (an erratum of December 2019 also changed which route
takes precedence when both are configured: classic first). The citations
above are the current revision's; the behaviour is what is asserted.

### TGT delegation across a trust ([MS-KILE] 3.3.5.7.5)

The KDC "MUST NOT return a ticket with the ok-as-delegate flag set" unless,
for the source ticket and the trust it crosses:

* **DisableConditions** = the source ticket lacks ok-as-delegate, OR the
  trust has `CROSS_ORGANIZATION_NO_TGT_DELEGATION`, OR the trust has
  `QUARANTINED_DOMAIN`;
* **EnableConditions** = the trust has `WITHIN_FOREST`, OR
  `CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION`;
* ok-as-delegate is set only on EnableConditions and not DisableConditions.

So what the two TGT-delegation bits change is **ok-as-delegate on the
referral TGT** (and through it on the partner's service tickets), which is
what tells a client it may forward its TGT to the service — not
FORWARDABLE, which the client's own request and its account decide.
A trust with neither bit set across organizations therefore stops
unconstrained delegation by default. The same section adds, for
`CROSS_ORGANIZATION`, the OTHER_ORGANIZATION SID and an ACL check on the
target (KDC_ERR_POLICY). A protected user's TGT is never forwardable, on
either side of any trust (#186). **Uncertain:** the section speaks of "the
source ticket" without saying whether a referral issued from a referral
inherits the first hop's verdict; here each hop applies its own record to
the ticket it was given.

### Keys

**A password-derived inter-realm key** is RFC 3961 string-to-key over the
shared password with the principal's DEFAULT SALT (RFC 4120 section 4: the
realm followed by the name components, no separators) — for
`krbtgt/B@A` that is `AkrbtgtB`. Both partners compute the same key from
the same password with no other coordination, which is what lets a trust be
built with a partner's KDC that is not this one. **A generated key** is
RFC 3961 random-to-key per enctype, shown once at creation (Phase 4) and
written to the partner's record by "pair" when the partner is a trust realm
in this process.

## KERBEROS TRUSTS AS RECORDS (#430 Phase 1, 2026-10-19)

**A TRUST IS A DIRECTORY ENTRY, ONE PER PARTNER** (rcbj's decision 2 on #430),
`cn=<partner Kerberos realm>,ou=kerberosTrusts,<the realm's base>`, kept by
`krb5_trusts.ts`. The record is one JSON value (`stsKrb5TrustData`); the keys are
`stsKrb5TrustKeys`, sealed where keys persist (`keystore.seal()`, label
`kerberos-trust-keys`), withheld from every read in product (SECRET_ATTRIBUTES)
and refused over the socket in both modes (`CREDENTIAL_ATTRIBUTE_DOORS`). Six
attributes of Active Directory's trustedDomain object ([MS-ADTS] 6.1.6.7) are
written beside it as a MIRROR for `ldapsearch` — `trustPartner`, `flatName`,
`securityIdentifier`, `trustDirection`, `trustAttributes`, `trustType` — and are
never read back: the JSON is the truth, so the two cannot disagree in a way that
matters.

* **THE KEYS HELD ARE THE TRUTH, THE DIRECTION IS DERIVED.** INCOMING is
  `krbtgt/<us>@<partner>` (this realm accepts the partner's tickets), OUTGOING is
  `krbtgt/<partner>@<us>` (this realm refers to the partner); `trustDirection` is
  1, 2 or 3 from which are held. Each has a kvno and a source: a shared
  PASSWORD, kept and turned into keys by `longTermKey()` with RFC 4120's
  default salt `<issuing realm>krbtgt<other realm>`, or GENERATED (random per
  enctype, shown once by the act that made it). Changing enctypes under a
  generated key is refused rather than leaving a key missing.
* **NO INTER-REALM PRINCIPAL IS IN THE PRINCIPAL DATABASE ANY MORE.**
  `krb5_principals.js`'s `find()` answers `krbtgt/X@R` (X not R) from the
  ambient realm's record — outgoing when R is ours, incoming when X is ours —
  through `trustPrincipalFor()`, and `krb5_trusts.ts` caches the built principal
  per realm against a digest of the two stored values (`krb5.trust-keys` on
  `/admin/caches`). So nothing about a trust is a CONFIGURED principal, a
  restored row cannot override a record, and the reconcile rules of the
  database never meet one. A generated key cleared by the key cache's bound is
  put back from the record (`trustKeyMaterial`).
* **ROUTING** (`realmForService()` → `routeHost()`): the enabled record with an
  outgoing key whose routed suffix matches the host most specifically, the
  realm's own domain winning over a suffix no longer than it. The answer is
  the NEXT HOP; for a realm behind the partner, the partner's KDC routes on.
* **THE PATH** (`crossRealmPath()` in `krb5_kdc.js`, `pathProblem()` here):
  asked before a ticket is issued from a TGT another realm issued, and before
  any referral. The record for the issuing realm must be enabled with an
  incoming key; a `non-transitive` one accepts the partner's own people only
  and refers nobody onward; every realm on the path (the client's, then
  `transited`) must be in the record's namespace (the partner or under one of
  its suffixes) and none may be this realm; a record that is not of type
  `trust-realm` speaks for no realm of this service, whatever its suffixes
  cover and however the name is spelled (`outsideVoucher()`, #3440, asked of
  S4U2Proxy's evidence from across a trust too). The client's realm is the
  ticket's own, whomever its PAC names; the PAC's person stands for it only in
  S4U2Self for that person (`walkingBack`). An elided hierarchy (`,,`) is
  refused; `krb5.maxReferralHops` (realm-overridable, runtime) bounds the
  crossings. A pass sets TRANSITED-POLICY-CHECKED (cleared from what is
  inherited, so only the KDC that checked says so). `transited` is written
  DOMAIN-X500-COMPRESS: the presented one's realms plus the presented ticket's
  issuer when that is neither the client's realm nor this one. Refusals are
  KDC_ERR_PATH_NOT_ACCEPTED (28), `STS-KRB-0226`–`0228`; a ticket through a
  disabled trust is named as such (`STS-KRB-0229`).
* **THE DEVELOPMENT PARTNER IS NOT CHECKED.** The default KDC also answers as
  PARTNER.COM, a fixture of that realm's DATABASE, not a realm with a register;
  a path into it is carried in `transited` and not checked, and no flag says it
  was. Its trust is the seeded record of the default realm (outgoing, from the
  password the retired `krb5.trustPassword` shipped, quarantined, routing
  `partner.com`), written by the directory's `seed()` with
  `krb5Trusts.seedEntries()`; a deleted seed stays deleted while the container
  exists.
* **TWO TRUST REALMS** pair with `pair(otherRealmId, …)`: both records in one
  act, mirrored (this realm's outgoing is the other's incoming), from one
  password or one generated key set, nothing written unless both validate and
  the first taken back if the second write fails.
* **THE FOUR SETTINGS ARE RETIRED WITH NO SHIM** (decision 3): REPLACED_SETTINGS
  refuses a start that names `krb5.trustedRealm`, `krb5.trustPassword`,
  `krb5.trustedDomainSid` or `krb5.trustedKrbtgtPassword`, in the appconfig file
  or the environment (`STS-CORE-0105`). Their readers went with them:
  `cluster.js`'s agreement list, `admin_scope.ts`'s service-only list (a trust is
  the realm administrator's now, like its people), the three env layers, and
  `realms.js`'s name check, which asks the principal database what the default
  realm's KDC answers as.
* **THE POLICY'S VOCABULARY** (`xacml/xacml_request.js`, defined now, read by
  rules in Phase 3): `exchange:subject-realm`, `actor-realm`, `target-realm`,
  and `trust-partner`, `trust-type`, `trust-direction`, `trust-attribute`,
  `trust-path`, `trust-hops`, sent only for a question that names them, so every
  existing question is the request it was.

**THE SLOT (rule 3e).** `setDirectory()` takes three functions over
`ou=kerberosTrusts`, validated whole, filled by `ldap/ldap_server.js` beside the
key register's. It answers yes both ways round: the register is reached from the
KDC (15) and the principal database, so a require from here to the directory
would register every `/admin/ldap/*` page ahead of the KDC's own routes and drag
the directory into the parent project's COPY closure; and the directory requires
this register, so a require back is a cycle. **Without a directory** the records
are a per-realm map of the process (`realms.map()`), seeded on first read the way
`seed()` seeds a tree — which is what keeps PARTNER.COM's referral working in an
in-process job that never loads the directory. The composition root builds the
instance at 14c, right after the KDC is required, BEFORE the directory's facade
call (a facade called first would build a default instance the root could not
replace).

**WHAT WAS NOT DONE HERE IS DONE NOW.** This paragraph listed rotating a trust
key with a grace period and the console tab and `/admin-api` as later phases;
Phase 4 built them (*THE TRUSTS IN THE CONSOLE AND `/admin-api`*, below), as
Phases 2 and 3 built SID filtering, ok-as-delegate across a trust, S4U across
realms, the product honour rule and classic delegation across realms.

**WAS OWED TO THE PARENT PROJECT'S COPY CLOSURE (#430; nothing is since #1280).** `krb5_kdc.js` asks the
register on EVERY TGS-REQ (`crossRealmPath()`) and `krb5_principals.js` on
every cross-realm name and every routing miss, both through
`principals.trustRegister()`, a LAZY `require('./krb5_trusts')` inside a `try`
— so the four in-process jobs load it at their first TGS-REQ. HISTORY, kept
because #695 asked: until #1280 the commit that bumped the `sts/` pin across
#430 owed `COPY sts/kerberos/krb5_trusts.js
./sts/kerberos/`, COMPILED from its `.ts` (the #186 precedent for a lazily
reached TypeScript module; the 2026-10-13 rule that a module required AT LOAD is
`.js` in the checkout does not apply to a lazy one), and with it `COPY
sts/common/instance_slot.js ./sts/common/`, also compiled from its `.ts` (it
requires nothing). **Those two lines were the whole debt**, checked against
the parent's `tests/Dockerfile` on 2026-10-19 when #721 was merged (since
#1280, what the parent copies is its business):
`common/keystore.js`, reached lazily when a record is read, is already there
(with `secrets.js`, `pki_merge.js` and `cluster/cluster_capabilities.js`, which
it requires), and so is everything `krb5_trusts` requires at load (`helpers`,
`config`, `realms`, `mode`, `error_codes`, `crypto`, `cache_registry`,
`krb5_crypto`, `krb5_pac`). `kerberos/web_kerberos_trusts.ts` is the console's
browser bundle and is reached from none of the three. **A copy WITHOUT it loads and says so** (`STS-KRB-0225`, once) and holds
no trust — so the parent's referral assertions in `krb5_tgs_ap.js`, which walk
the PARTNER.COM trust, fail until the line is added. `common/realms.js`'s new
lazy require of `krb5_principals.js` and `xacml/xacml_request.js`'s new
vocabulary add nothing.

**TESTS.** `tests/kerberos_trusts.js` (tests/CLAUDE.md has the row); the
routing and delegation files are unchanged in what they assert, except that the
development partner is `principals.DEV_PARTNER_REALM` where it was
`TRUSTED_REALM`.

## DELEGATION ACROSS A TRUST, BUILT (#430 Phases 2 and 3, 2026-10-19)

The flows of *DELEGATION ACROSS A TRUST* above, in `krb5_kdc.js`, with the
codec untouched. Every decision is the issuance policy's; the KDC
sends it facts and turns its refusal kinds into codes.

* **S4U2SELF** (`crossRealmSelf()`): four places a KDC stands in the walk,
  told apart by this realm, the user's (PA-FOR-USER's userRealm) and the
  requester's (the presented ticket's crealm), and by whether the presented
  ticket's PAC names somebody other than its cname (`pacIdentity()`). Out
  toward the user's realm with no S4U information; the user's realm builds
  their PAC into a referral TGT whose cname stays the SERVICE ([MS-SFU]
  3.2.5.1.1), not forwardable for a protected user, its `transited` started
  empty; realms between walk it back (SID-filtered, re-signed); home issues
  the ticket and asks the policy with the trust's facts. A trust refusal
  (`trust-*`, `self-realm`) refuses the request (KDC_ERR_POLICY); any other
  leaves the ticket not forwardable, as within a realm. A request for a
  service this realm does not hold is resolved BEFORE the plain referral
  would refer the requester instead (`s4uAsked` in `answerTgsReq()`).
  **The path check follows the USER** for a ticket walking back
  (`crossRealmPath()`): the transited path is the user's realm to the
  service's.
* **S4U2PROXY** (in `resolveS4u()`): to a target a trust routes, the front
  end's KDC turns the evidence into a cross-realm TGT for the USER
  (`proxy-referral`, its PAC re-signed for the trust); the target's KDC opens
  that evidence with its incoming key (`evidenceAcross`), SID-filters its PAC,
  and checks resource-based delegation against the front end named
  `SPN@ITS-REALM` (`relationship()`'s `frontRealm`). **The evidence IS
  PAC-verified** (rcbj, 2026-10-20, reversing the first build, which took
  the seal under the trust key as enough): every referral this KDC issues
  signs its PAC — server, KDC and ticket signature — with the inter-realm
  key (`issueReferral()`), and the target's KDC verifies all three with its
  incoming key (`verifyEvidence(part, key, { realm })`) BEFORE SID filtering
  reads the PAC; a forged or altered PAC, a ticket altered after signing,
  or no PAC at all is KRB_AP_ERR_MODIFIED, `STS-KRB-0240`, recorded at
  `refuseS4u()`. The test is `kerberos_cross_realm_delegation.js`'s E.
  A plain cross-realm TGT (no S4U) is not PAC-verified on arrival: its PAC
  is SID-filtered and re-signed, and it is never evidence of anything a
  service could have rewritten, being sealed in a key no service holds. CLASSIC across realms is refused unless
  `krb5.crossRealmClassicDelegation` (off, runtime, per realm) is on in
  BOTH realms, and **each realm refuses on its own setting** (rcbj,
  2026-10-19; until then the docs said both and the target's refusal shared
  the front end's code): the front end's realm checks its own
  `appAllowedToDelegateTo` and refuses before it refers the evidence when
  its setting is off (`STS-KRB-0232`); the target's realm takes the referral
  as VOUCHED (`classicVouched`) only when ITS setting is on, and refuses
  otherwise (`STS-KRB-0242`, the e-text naming the target's realm). The
  target knows the request for a classic one across a trust from what
  [MS-SFU] already carries — the evidence arrived as a cross-realm TGT
  (`evidenceAcross`), the front end is of another realm, and PA-PAC-OPTIONS
  has no resource-based bit (3.2.5.2.2) — so no field is added to the
  referral. The policy's one `classic-across-realms` rule asks the setting
  of whichever realm is deciding; the KDC picks the code by side.
  `kerberos_cross_realm_delegation.js`'s P runs all four combinations.
  Forwardable evidence and the protected-user rules are unchanged;
  `transitedServices` names the front end with its realm.
* **TGT DELEGATION** ([MS-KILE] 3.3.5.7.5): a referral carries ok-as-delegate
  only where the trust record enables it (`tgtDelegationAllowed()`) and, past
  the first hop, the source ticket carried it; a service ticket for a user of
  another realm carries it only where the referral did, the service has
  `krb5TrustedForDelegation`, and the policy's `forwarded` question allows it
  (the trust's bits, the service's `krb5ForeignTgtDelegation`). A FORWARDED
  request across a trust asks the same question. **UNCERTAIN:** the first
  hop's "source ticket" is this realm's own TGT, which never carries the flag;
  it is read as not applicable rather than as a DisableCondition.
* **THE POLICY** (`xacml_templates.ts`, the `exchange-token` question): five
  Deny rules read only across a trust — `trust-disabled`, `trust-direction`,
  `self-realm`, `classic-across-realms`, `tgt-delegation` (codes
  `STS-KRB-0230`–`0233`) — and the generic rules learn that a foreign actor
  the target names needs no entry here, that resource-based delegation to a
  foreign target is the target realm's, that a vouched classic delegation is
  allowed where the setting is on, and that a forwarded TGT has no source.
  The oracle (`tests/tools/exchange_oracle.js`) carries the same rules.
* **A PRINCIPAL THAT ARRIVED THROUGH A TRUST HOLDS ONLY ITS GRANTS** (rcbj,
  2026-10-19, reversing the first build, where a foreign user held the
  roles every authenticated person holds): EVERYBODY and
  ALL_AUTHENTICATED_USERS mean "authenticated in THIS realm", so a user or
  service of another realm holds no built-in role, only a configured role
  whose `roleMemberUser` names it whole (`alice@PARTNER.TEST`) or whose
  `roleMemberGroup` names one of the SIDs its PAC carries once SID-filtered
  (`common/roles.js`, `crossRealm` and `sids`). It is asked that way at both
  places roles are resolved for one: the delegation policy's subject
  (`delegation_policy.ts`, the SIDs from the S4U2Self referral's or the
  evidence's filtered PAC) and the TGS role gate (`answerTgsReq()`, which
  until then asked by the bare name, so a LOCAL account of the same name
  lent its roles). **The consequence is selective authentication by
  default**: a service requiring only EVERYBODY admits nobody from another
  realm until it is narrowed to a role somebody granted — grant one to the
  partner's Domain Users (`<partner SID>-513`) and require it beside
  EVERYBODY. Two things are not asked: a TGT for the next hop (krbtgt is no
  application, the AS exchange's reason), and the development partner
  PARTNER.COM, which is not a trust of this realm's. The cross-realm tests
  admit the partners through `tests/tools/cross_realm_grants.js`.
* **THE SERVICE'S TWO WORDS**: `krb5S4uSelfRealm` (multi; values checked at
  the write against `acceptsRealm()`, `STS-REG-0362`) and
  `krb5ForeignTgtDelegation` (`inherit` | `deny`, a closed set).

**WAS OWED TO THE PARENT PROJECT'S COPY CLOSURE (until #1280)**: nothing new beyond Phase 1's
line for `kerberos/krb5_trusts.js` — `krb5_trusts.ts` now requires
`krb5_pac.js`, already in the closure, and the KDC's new requires are none.
`kerberos/krb5_delegation.ts`, already owed since #186, reaches
`principals.trustRegister()` only.

**TESTS**: `tests/kerberos_cross_realm_delegation.js` (between three trust
realms, each case and refusal, and SID filtering row by row);
`tests/exchange_policy.js` (163,840 cross-realm combinations) and
`tests/exchange_policy_exhaustive.js` (every combination of the cross-realm
dimensions). Not run: the interop jobs (MIT `kvno -U`, Heimdal `kgetcred`,
Samba's cross-realm s4u and xrealm tests).

## SID FILTERING: THE RULES (#430 Phase 2, rcbj's scope of 2026-10-19)

**The table is the specification's, row by row**, from [MS-ADTS] 6.1.6.7
(the trusted domain object's essential attributes: `securityIdentifier`,
`trustAttributes` 6.1.6.7.9, `msDS-TrustForestTrustInfo` 6.1.6.9.3,
`trustType`), the filtering it selects in [MS-PAC] 4.1.2.2, the claims
traversal of [MS-ADTS] 3.1.1.11.2.11 ([MS-CTA]), and [MS-KILE] 3.3.5.7.5 for
TACO. **A ticket whose PAC the filter changed writes ONE audit row**,
`krb5.trust.sid-filtered` (rcbj, 2026-10-19; it was an info line per
ticket): the trust, the principal and the SIDs removed or added (and PAC
buffers dropped), never a key; the KDC filters a ticket once however many
of its steps need the result (`filterArriving()`'s memo), so the row is
one per ticket. `krb5_trusts.ts`'s `sidFilter()` marks each row `R<n>` where it is
enforced, and `tests/kerberos_cross_realm_delegation.js` tests each row as
`SF-R<n>`. The TRUST BOUNDARY comes from the record's bits (`boundaryOf()`):
within-forest → WithinForest, or QuarantinedWithinForest with quarantined;
forest-transitive → CrossForest, External with treat-as-external,
PrivilegedIdentityManagement with treat-as-external and pim-trust; anything
else → External, or QuarantinedExternal with quarantined (the default).
"This realm's forest" is its own domain SID and the SIDs of the partners its
records mark within-forest.

| # | Rule | Boundaries | PAC fields | Citation | Tested |
|---|---|---|---|---|---|
| 1 | AlwaysFilter SIDs never cross: S-1-0-0, S-1-1-0, S-1-2-0, S-1-3-0..3, S-1-5, S-1-5-1..8, S-1-5-5-*, S-1-5-10..14, S-1-5-18..20, S-1-5-32[-*], S-1-5-64-*, S-1-5-R (R<1000, unlisted), S-1-6..9 | all | ExtraSids, resource groups | [MS-PAC] 4.1.2.2 | SF-R1, SF-R1-E2E |
| 2 | NeverFilter SIDs always cross: S-1-4, S-1-5-15, S-1-5-21-0-0-0-496/497, S-1-5-1000-*, S-1-5-R (R>1000), S-1-10. **UNCERTAIN:** S-1-18-* is in no row (the table predates it) and is kept; whether NeverFilter SIDs cross a quarantined boundary is not said, and they are kept | all | ExtraSids | [MS-PAC] 4.1.2.2; [MS-DTYP] 2.4.2.4 | SF-R2 |
| 3 | EDC (S-1-5-9) is filtered at CrossForest, External, QuarantinedExternal and PIM; kept within the forest | per row | ExtraSids | [MS-PAC] 4.1.2.2 (EDC) | SF-R3 |
| 4 | A malformed domain SID never crosses: S-1-5-21, S-1-5-21-x, S-1-5-21-x-y, a domain's own S-1-5-21-X-Y-Z, too many RIDs | all | ExtraSids, resource groups | [MS-PAC] 4.1.2.2 | SF-R4 |
| 5 | ForestSpecific (S-1-5-21-D-R, R<1000) is filtered at QuarantinedWithinForest, CrossForest, External and QuarantinedExternal unless D is the trusted domain (a CrossForest trust: a domain of its forest trust information). **UNCERTAIN:** "that domain" read as the trusted domain | per row | ExtraSids, resource groups | [MS-PAC] 4.1.2.2 (ForestSpecific) | SF-R5 |
| 6 | DomainSpecific 1: a SID of this realm's own domain with a constant RID (R<1000) is filtered, every boundary | all | ExtraSids, resource groups | [MS-PAC] 4.1.2.2 (DomainSpecific) | SF-R6 |
| 7 | DomainSpecific 2: a constant-RID SID whose domain is not the PAC's LogonDomainId is filtered, every boundary. **UNCERTAIN:** the table's `ForestSpecific*` marks are read as also DomainSpecific | all | ExtraSids, resource groups | [MS-PAC] 4.1.2.2 | SF-R7 |
| 8 | DomainSpecific 3: across CrossForest or External (and QuarantinedExternal), a PAC whose LogonDomainId is in this realm's forest fails — the ticket is refused (`STS-KRB-0239`) | CrossForest, External, QuarantinedExternal | LogonDomainId | [MS-PAC] 4.1.2.2 | SF-R8 |
| 9 | SIDs local to this realm's forest do not come over a cross-forest or external trust | CrossForest, External, QuarantinedExternal | ExtraSids, resource groups | [MS-PAC] 4.1.2.2 (CrossForest, External) | SF-R9 |
| 10 | QuarantinedExternal passes only the trusted domain's SIDs (all except on TDO: `securityIdentifier`) | QuarantinedExternal | ExtraSids, resource groups | [MS-PAC] 4.1.2.2; [MS-ADTS] 6.1.6.7.9 TAQD | SF-R10 |
| 11 | QuarantinedWithinForest passes only S-1-5-9 and the SIDs the TDO describes | QuarantinedWithinForest | ExtraSids, resource groups | [MS-PAC] 4.1.2.2 | SF-R11 |
| 12 | CrossForest passes only SIDs of the trusted forest's domains whose SID matching is enabled in its forest trust information (LSA_SID_DISABLED_ADMIN, _CONFLICT off); with none recorded, the partner's domain. **Needs the record field `forestTrustInfo`** | CrossForest | ExtraSids, resource groups | [MS-PAC] 4.1.2.2 (FtInfo); [MS-ADTS] 6.1.6.9.3, 6.1.6.9.3.1 | SF-R12 |
| 13 | TREAT_AS_EXTERNAL makes a cross-forest trust External for filtering (SID history from other forests crosses); evaluated only with FOREST_TRANSITIVE (refused otherwise, `STS-KRB-0217`) | CrossForest → External | all of the above | [MS-ADTS] 6.1.6.7.9 TATE | SF-R13 |
| 14 | PIM_TRUST with TREAT_AS_EXTERNAL on a forest trust: SIDs local to this forest come over; EDC is filtered. **Needs the record bit `pim-trust`** | PrivilegedIdentityManagement | ExtraSids | [MS-ADTS] 6.1.6.7.9 TAPT; [MS-PAC] 4.1.2.2 | SF-R14 |
| 15 | Account SIDs (R≥1000) of other domains are not filtered at domain and external boundaries | External | ExtraSids (SID history) | [MS-PAC] 4.1.2.2 | SF-R15 |
| 16 | Resource groups are the SIDs ResourceGroupDomainSid-RID and cross as those SIDs would; ResourceGroupDomainSid is dropped with the last one | all | ResourceGroupDomainSid, ResourceGroupIds | [MS-PAC] 2.5, 4.1.2.2 | SF-R16 |
| 17 | A user of a domain the boundary does not pass — a quarantined trust's user not of the trusted domain, a cross-forest trust's user outside the forest trust information — may not cross: the ticket is refused (`STS-KRB-0239`). **UNCERTAIN:** the specification filters SIDs and says nothing of the user's own SID, which cannot be removed without the PAC naming nobody | quarantined, CrossForest | LogonDomainId, UserId | [MS-PAC] 4.1.2.2 (inferred) | SF-R17 |
| 18 | PAC_DEVICE_INFO's SIDs are subject to the same rules; this service does not decode that buffer, so it is DROPPED on arrival rather than passed unfiltered. **UNCERTAIN, and partial** | all | PAC_DEVICE_INFO | [MS-PAC] 2.12, 4.1.2.2 | SF-R18 |
| 19 | Claims entering across a trust with no transformation policy are dropped; `claimsTransformation: allow-all` is [MS-CTA]'s issue-every-claim rule. **Partial:** the rest of [MS-CTA]'s rule language is not implemented (`STS-KRB-0238` refuses anything else). **Needs the record field `claimsTransformation`** | all | PAC_CLIENT_CLAIMS_INFO, PAC_DEVICE_CLAIMS_INFO | [MS-ADTS] 3.1.1.11.2.11; [MS-CTA] 2.1 | SF-R19 |
| 20 | The Member boundary (AlwaysFilter and the member server's own prefix) | Member | — | [MS-PAC] 4.1.2.2 | **No test: cannot apply** — this KDC is not a member server receiving a PAC; its acceptor validates its own realm's tickets |
| 21 | WithinDomain: no filtering between a domain's own controllers | WithinDomain | — | [MS-PAC] 4.1.2.2 | **No test: cannot apply** — a realm's KDC is one controller; there is no trust within a domain to cross |
| 22 | WithinForest (not quarantined): only AlwaysFilter and DomainSpecific apply | WithinForest | ExtraSids | [MS-PAC] 4.1.2.2 | SF-R22 |
| 23 | Invalid SIDs are AlwaysFilter | all | ExtraSids | [MS-PAC] 4.1.2.2 | **No test: cannot arise** — a structurally invalid SID fails NDR decoding, and the codec then refuses the whole PAC before any filtering; `sidClass()` still classes a malformed text as AlwaysFilter |
| 24 | CROSS_ORGANIZATION adds OTHER_ORGANIZATION (S-1-5-1000) to ExtraSids. **Partial:** its ACL check (ACTRL_DS_CONTROL_ACCESS on the server's account) has no account security descriptor here to check | all with cross-organization | ExtraSids | [MS-KILE] 3.3.5.7.5; [MS-ADTS] 6.1.6.7.9 TACO | SF-R24 |
| 25 | From a partner of another service, no SID of a realm served here crosses, its Kerberos on or off and whatever the record's bits: as the logon domain, a UPN_DNS_INFO or PAC_REQUESTOR SID the ticket is refused (`STS-KRB-0239`), as an extra SID or resource group it is dropped, like row 9. A logon domain that is no domain's SID is refused too | all, external records | LogonDomainId, UPN_DNS_INFO, PAC_REQUESTOR, ExtraSids, resource groups | [MS-PAC] 4.1.2.2 (inferred); #3440 | S1, S2 of `kerberos_partner_tickets.js` |
| 26 | Such a partner's S4U_DELEGATION_INFO goes on only in S4U2Proxy evidence, where this realm adds the service it verified; in any other ticket it is dropped, since this realm verified no such delegation | all, external records | S4U_DELEGATION_INFO | [MS-PAC] 2.9; #3440 | L9, L10 of the same |

**26 rows; 23 tested** (20, 21 and 23 say why not). Where filtering happens:
a service ticket from a cross-realm TGT, an onward referral, an S4U2Self
referral walking back, and a cross-realm S4U2Proxy evidence ticket
(`filterArriving()` in `krb5_kdc.js`) — never for the development partner
PARTNER.COM, which holds no record. **Product does not honour a trust with
quarantined off** while `krb5.requireSidFilteringInProduct` (on) stays on
(`mode.requiresSidFilteringOnTrusts()`, a REQUIREMENTS row): it refers nobody
and accepts nothing, and `STS-KRB-0229` says why.

**Record fields Phase 4's form owes** (each validated, with its code):
`forestTrustInfo` (`{ domains: [{ sid, dnsName, netbiosName, sidEnabled }],
topLevelNames: [{ name, enabled }] }`, cross-forest only, `STS-KRB-0237`),
`claimsTransformation` (`drop-all` | `allow-all`, `STS-KRB-0238`), and the
attribute bit `pim-trust` (with `treat-as-external` and `forest-transitive`,
`STS-KRB-0217`). Phase 4's form carries all three.

### Whom a partner's ticket names (#3440, 2026-12-25)

`arrivalProblem()` in `krb5_trusts.ts` is asked of every ticket a partner of
ANOTHER service issued, before its PAC is read: by `crossRealmPath()` for a
ticket used for its client, before the role is asked about; by `resolveS4u()`
for the person an S4U2Self referral carries (`selfCrossing()`, before anybody
is looked up or created) and for S4U2Proxy evidence. Between two realms of
this service it is not asked. Refusals are KDC_ERR_POLICY.

| What | Rule | Code |
|---|---|---|
| PAC_CLIENT_INFO | is there; ClientId is the ticket's authtime; the name is the client's ([MS-PAC] 2.7), in S4U2Self the named person's with the realm ([MS-SFU] 3.2.5.1.1) | `STS-KRB-0284` |
| UPN_DNS_INFO | its DNS domain is the client's realm; neither it nor the UPN's suffix is a realm's served here | `STS-KRB-0284` |
| S4U_DELEGATION_INFO | no service of a realm served here among those that delegated; S4U2proxyTarget may be the service asked for or one of the partner's own ([MS-SFU] 3.2.5.2.4), not another of this service's | `STS-KRB-0285` |
| No PAC | an ordinary ticket is served, as RFC 4120 has it; evidence was refused already | — |

A canonicalized logon name is no reason to refuse: its SIDs decide (rows 25
and 5 to 17 above). `mintTicket()` asks the name again of any PAC it carries.

**Two older forms are taken**, from earlier releases of Iya-STS and from MIT,
as names of the issuer's own realm only and logged through the log interval:
the bare name in S4U2Self, and a service's first component in its own ticket.

**Three differences from [MS-SFU] in what this service writes and reads**:
S4U2Self's referral back carries the bare name with the realm in
UPN_DNS_INFO; a service's own PAC names it by its first component; and
S4U2Proxy evidence across a trust names the USER as its cname, where
3.2.5.2.3 has Service 1.

**A `trust-realm` ticket is accepted on the key the partner realm holds.**
The rules above are not asked of a realm of this service, so a ticket is that
realm's where the key that opened it is one ITS record holds for referring to
this realm: its outgoing key, or `previousOutgoing`, which any write that
replaces the key leaves behind and which counts for `graceSeconds()` as that
realm has it (`partnerHolds()`). The KDC asks it only of a ticket that has
OPENED under an inter-realm key (`partnerRefusal()` in `krb5_kdc.js`, after
the decrypt, for a TGS-REQ's ticket and for S4U2Proxy evidence), so a ticket
that does not decrypt gets the answer and the code any such ticket gets
(`STS-KRB-0029`, `STS-KRB-0009`). Anything else is `STS-KRB-0286`,
KDC_ERR_PATH_NOT_ACCEPTED, with
a log line that names the record and `unpaired` or `keysDiffer` on the trusts
page. Two halves written by hand with one password are a pair. A record there
that does not open, a realm whose tree this process does not hold
(`kerberosTrustsHeld()`), or a partner realm that is no longer there, is
`STS-KRB-0272`, KDC_ERR_SVC_UNAVAILABLE. A record that is disabled there still
holds its key: that says who is referred from now on. Realm names are compared
exactly, and no two records of a realm differ only in case (`validate()`,
`STS-KRB-0215`), since the directory names an entry by it.

**An `external` record may not carry the name of a realm served here**, in any
spelling, that realm's Kerberos on or off (`STS-KRB-0214`). One written before
the realm had the name is not used (`usable()`, `STS-KRB-0229` in the log,
`partnerServed` on the trusts page). `tests/kerberos_partner_tickets.js` holds
all of this, with the partner's KDC in the test.

### What a realm passes on is what it accepted (2026-12-22)

* **Evidence is held to its own times** in `resolveS4u()`, as the TGT is:
  ended, not yet valid or INVALID is refused (`STS-KRB-0277`). Without it a
  front end acted for a user long after that user's ticket had ended.
* **A PAC with NO logon information crosses without the buffers rows 18 and
  19 drop.** MIT's KDC writes one, so it is not refused; it used to be handed
  on whole. Logon information that does not DECODE is refused
  (`STS-KRB-0239`), because its SIDs cannot be filtered.
* **The claims merged with a service's own rows, and the evidence relayed to
  a third realm, are read from the FILTERED PAC.** Both read the one that
  arrived, which put back what the trust had dropped.
* **A TGS reply names the enctype of the SESSION KEY** it is sealed with. It
  named the presented ticket's, and a client whose TGT held a key of another
  enctype could not open the reply.

`tests/kerberos_cross_realm_delegation.js` E7, E8, SF-R19b to d, SF-R1-RELAY
and RE. **There is still no replay cache at the KDC**, as MIT has none: a
replayed request buys a reply sealed to a key the replayer does not hold.
**Guesses at one principal are checked one at a time** (`oneGuess()` in
`krb5_kdc.js`, 2026-12-23), each asking the `krb5-preauth` limit after the one
before it was counted: guesses in flight together were all admitted before any
had failed. Asking the limit again before a right one is answered was tried
and does not hold it, because the right one is checked sooner than the wrong
ones are. Counting before the check would lock out a client whose clock is
wrong. The order is one process's; workers serving MS-KKDCP each keep their
own, so the budget is at most one guess over for each of them.
**A refused password is also recorded in the failure register** (ASVS 5.0.0
6.3.5; `notePasswordRefused()`, `risk/risk_failures.ts`), once per guess
checked, so risk scoring counts it and the person is mailed about a run of
them as at any password door. Only for a person of the realm's directory, and
only where the check says `passwordRefused`: PA-ENC-TIMESTAMP, an encrypted
challenge, or an OTP request's PIN that the held key does not open. Malformed
padata, clock skew, a wrong one-time code and a guess the limit refused
unchecked are not recorded. Not awaited, and the KRB-ERROR says nothing of it.
**A one-time code refused after the right PIN is told to the person**, in
product, as the sign-in screen's is (`noteSecondFactorRefused()`,
`mail.secondFactorAlertWindowS`); one that could not be checked is not.
`tests/kerberos_refused_password.js`.

## THE TRUSTS IN THE CONSOLE AND `/admin-api` (#430 Phase 4, 2026-10-20)

**The library decides, the two doors share one function each.** Protocols →
Kerberos → **Trusts** (`kerberos/web_kerberos_trusts.ts`) is drawn from `GET
/admin-api/kerberos/trusts` (`adminViews.kerberosTrustsJson()`), and its seven
controls post `/admin/kerberos/trusts`, which the console resolves to `POST
/admin-api/kerberos/trusts/{add,update,enable,disable,rotate-key,remove,pair}`
(`adminActions.kerberosTrustsAction()`). Everything a record may hold, and
every refusal, is still `krb5_trusts.ts`'s; the action layer turns a form's
`direction` and `keySource` into the two key sides, asks `confirm` of a
removal (`STS-ADMIN-0860`) and writes the audit row, by the trust's name and
never a key.

**A KEY ALREADY HELD IS CHANGED ONLY BY `rotate-key`.** `update` keeps every
held key whatever the form's key source says, takes the source only for a
side its `direction` adds, and drops a side its direction no longer names.
That keeps the one act that changes a key the one that keeps the old one for
a grace.

**ROTATION WITH GRACE: ONE PREVIOUS INCOMING VERSION** (`rotateKey()`,
`previousKey()`). The new keys are at the current kvno plus one; the incoming
version replaced is the record's `previousIncoming` (its secret sealed beside
the others), and `ticketKeyFor()` in the KDC opens a ticket naming that kvno
with it while `krb5.trustKeyGraceSeconds` (zero: the ticket lifetime plus the
clock skew, as `krb5.retainedKeyTtlS` reads it) has not passed since
`retiredAt`, and answers KRB_AP_ERR_BADKEYVER (`STS-KRB-0115`) after. Only
the INCOMING side is kept: the partner seals with it until its own side
changes, while an outgoing key is used from the next referral and an old one
is of no use to anybody here. A second rotation inside the grace ends the
first one's. `mirror` (a trust-realm partner) rotates the partner realm's
record in the same act, with the same keys the other way round and the SAME
kvno — the two records hold one principal each and must agree on its kvno.

**PAIR** (`mirror()`, distinct from `pair()`, which writes two records from
nothing) writes the partner trust realm's record for a record held here, or
changes only its keys where it has one (#3440): Pair writes new generated
keys to both records, at a kvno above both records' versions, and a
password or any other source is refused (`STS-KRB-0287`). The keys are not
in the answer: both records are written here, so nobody has to enter them.
`pair()` with `otherRealm`, and a rotation, still answer a generated key
once in `shown`. Each side's replaced incoming key
is kept as `previousIncoming` and its replaced outgoing key as
`previousOutgoing`, so a ticket under way is taken for the grace. Both writes
are validated first, this side is written first and put back if the
partner's fails. Nothing between the first read and the last write awaits,
so in one process two Pairs, or a Pair and a rotation, run one after the
other; the trust records carry no revision, so across processes a write
between another process's two can leave the keys different, which
`partnerHolds()` refuses, `health()` reports as `keysDiffer`, and Pair again
repairs. It and a
mirrored rotation write ANOTHER realm's directory, so `admin-ui/admin_scope.ts`
refuses both to a realm administrator (`STS-ADMIN-0787`, and `STS-API-0112`
for a realm token): a realm administrator manages their realm's trusts and
nothing else.

**THE HEALTH COLUMN** is `health()`: findings with a `kind` the console
translates and an English `text` for the API's reader — disabled, not
quarantined (and, in product with `krb5.requireSidFilteringInProduct`, not
used), incoming key held or missing, outgoing missing, suffixes routed or
none, and for a trust-realm partner whether it holds the matching record.

**THE APPLICATION PANEL** is `applicationAcross()`, attached to an
application's view as `page.krb5Across` when it declares `krb5`: each
`SPN@REALM` of another realm in `appAllowedToActOnBehalfOf` with the trust
path it needs and what is wrong with it, each in `appAllowedToDelegateTo`
flagged where classic delegation across realms is off here or in the other
trust realm, each `krb5S4uSelfRealm` realm, and each trust's TGT-delegation
bits against `krb5TrustedForDelegation` and `krb5ForeignTgtDelegation`. Its
`choices.krb5S4uSelfRealm` (the realms the trusts accept, plus what the entry
holds) become the field's choices on the Kerberos sub-tab.

**TESTS**: `tests/kerberos_trusts_admin.js` (in process: the acts and view,
pairing, rotation with grace across two trust realms, who may, the panel, the
tab) and `tests/protocol/sts_kerberos_trusts_api.js` (`local: true`, over
HTTP; written and registered, run by the suite). `sts_kerberos_samba.js`
reads the development trust's partner from the API.

## PRODUCT MODE, AND THE LITERALS AN AUDIT FOUND IN THIS DIRECTORY (2026-09-12)

**The DEFAULT realm's principal database is built at REQUIRE TIME in the mode the
PROCESS starts in, and that is captured once as `ctx.SEEDS_DEMO`.** Its long-term keys
are material derived at startup — the kind `common/CLAUDE.md` says must never be marked
runtime — so switching the process's mode later adds and removes no principal there.
**Another trust realm's is built when its Kerberos is TURNED ON (2026-09-15), in THAT
realm's mode**, and rebuilt when a setting it was built from changes on that realm —
`global.mode` among them, because a realm's settings are exactly what may change under a
running process. `realmsServed()` and `realmForService()` read the same captured value as
the database they belong to, so the two cannot disagree.

**What product mode (`mode.seedsDemoData()` false) does NOT create**: every entry in
`DEFINITIONS` below `krbtgt` — alice, bob and the five misconfigured users, the
computer account, the four delegation services with their literal passwords and their
`msDS-*` rules — and the whole second realm (`TRUSTED_DEFINITIONS`, and since #430
its trust RECORD, which `krb5_trusts.ts` seeds in development only). The
realm list is then one realm, so `PARTNER.COM` is `KDC_ERR_WRONG_REALM`.

**What it creates, and the one refusal each carries.** `krbtgt/<realm>` and the account
`krb5.servicePrincipal` names. The service account ONLY where its password is not the
value the settings table publishes (`publishedDefault()` reads the row's `dflt`, so the
literal is written once) — a service key from `service-account-password` is a silver
ticket; refused, the reason is carried by `serviceAccount()`, the acceptor puts it in its
refusal, and `GET /admin-api/kerberos/principals` (`acceptor`) publishes it (as
`GET /krb5/service` and `GET /krb5/principals` did until #595). **The krbtgt
refusal (`STS-KRB-0062`) is RETIRED since #169**: product reads no password for krbtgt at
all — it is registered with no password and keyed at random from the directory (THE
KRBTGT KEY, at the foot), and `krbtgtUnavailableReason()` says why a realm has none yet.

**A PRODUCT KDC AUTHENTICATED NOBODY UNTIL LATER THE SAME DAY, AND NOW IT AUTHENTICATES
THE DIRECTORY'S PEOPLE.** This paragraph read: *nothing is created on demand, no fixture
user exists, and the directory's people are not given Kerberos accounts. The product use
of this directory is the ACCEPTOR … Giving directory people principals is
`common/mode.js`'s `kerberos-keys` row.* The first two clauses still hold; the third is
the section below. The acceptor use is unchanged, with one addition: a keytab minted at
`/admin/kerberos/principals` for `krb5.servicePrincipal` keys the acceptor with a random
key instead of `krb5.servicePassword` and `krb5.serviceSalt`.

**`krb5.servicePrincipal` IS WHAT THE ACCEPTOR'S ACCOUNT IS MADE FROM, IN EVERY MODE.**
It was the fixture `['HTTP', 'web.' + DOMAIN]` whatever the setting said, while
`krb5_service.js` looked for the setting — invisible at the defaults, where the two
agree. `configuredServiceDefinition()` builds the account from the setting and, at the
defaults, REPLACES the fixture entry in place with a definition identical field for
field (same salt convention, password, `okAsDelegate`, description), so a development
database is byte-for-byte what it was. When the names differ the fixture stays beside it,
because the delegation cases name it. `ok-as-delegate` is on only where the fixtures are.

**Settings that replaced literals** (defaults unchanged): `krb5.enctypes` (validated
against the codec — an unimplemented number is FATAL at startup rather than
silently dropped), `krb5.kvno` (rotation is not modelled), `krb5.ticketLifetimeSeconds`,
`krb5.renewLifetimeSeconds`, `krb5.logonServer`, `krb5.maxRequestBytes` (the KDC's
inbound TCP cap — the old `MAX_REPLY_BYTES` name described a different limit from the one
it enforced), `krb5.udpMaxReplyBytes`, `krb5.serviceMaxTokenBytes`,
`krb5.replayCacheMaxEntries`, `krb5.spnegoPendingTtlSeconds`, `krb5.spnegoMaxPending`.

**THE PAC INVENTS NOTHING IN PRODUCT MODE WHERE [MS-PAC] PERMITS.** `passwordLastSet`
(authtime minus thirty days) becomes the zero FILETIME — there is no "never" encoding
for that field the way there is for PasswordMustChange — and `logonCount` becomes 0.
`passwordMustChange: 2020-01-01` is on the `expired` fixture, which product mode does
not create.

**`GET /krb5/principals` WITHHELD BOTH PASSWORDS (until #595 deleted it) unless the database was built with
fixtures AND the ambient realm opens test controls** — both, because a development realm
inside a product process must not publish the process's passwords. They are replaced by
a sentence rather than omitted. `notImplementedYet` said PAC, cross-realm referrals,
S4U2Self and S4U2Proxy for as long as all four had been implemented; since #173 it
named FAST in the TGS exchange, PKINIT (#179), kpasswd, user-to-user, SID filtering
and krbtgt key rotation, and `implemented` gained FAST in the AS exchange, OTP and
the indicator; since #204 FAST in the TGS exchange, hide-client-names, user-to-user
and RFC 6806's negotiation are `implemented` too.

**Two bugs wrong in every mode, fixed unconditionally.** Every listener here bound the
literal `'0.0.0.0'` rather than `global.host` (the UDP socket is `udp6` for an IPv6
address). And **the acceptor's replay cache FORGOT an Authenticator still inside its
window** when it passed its cap — `pruneReplayCache()` deleted the oldest entries on the
stated grounds that they "cannot be replayed anyway", which was true only of the entries
the loop above had already removed. An attacker holding a captured AP-REQ needed only
enough fresh valid Authenticators to push it out, and development mode gives anybody a
ticket. The cap now REFUSES the next Authenticator (`KRB_ERR_GENERIC`, naming the
setting) and prunes only by the window, whose 2 × skew bound is exactly sufficient.

**AN ON-DEMAND RID IS DERIVED FROM THE NAME (later the same day), and this paragraph
described two allocators before it.** A counter restarted at 5000 in a process whose
persisted `principals` store came back holding 5000 — two accounts, one SID. Its
replacement read one above the highest RID in the database, which fixed a restart and not
a second PROCESS: two processes creating accounts in the same instant both read the same
highest RID, and the paragraph said so and called the fix "a coordinated write". It is
`autoRidFor()` now — SHA-256 of `name@realm` into **[5000, 2^30)** (2^30 being Active
Directory's RID pool, so the SID is one a real domain could issue and nothing reading it
signed sees a negative), with a linear probe past any slot a DIFFERENT principal already
holds. Two processes creating the SAME name agree with no coordination; an existing account
is never renumbered (every caller asks only when creating, and `directoryUser()` keeps the
RID of a record it replaces); a configured RID cannot be produced. **The residual** — two
different names meeting on one slot in ~1.07 billion within one replication window, about
n²/2.1e9 for n first creations inside it — is stated in the comment above `autoRidFor()`
and judged not material enough for a `common/mode.js` row: runtime-made accounts in product
mode are directory people's first Kerberos sign-ins, and a restored or replicated
runtime-made row whose RID another principal holds is LOGGED (`STS-KRB-0114`) rather than
silent. **A collision the old allocators already made is not repaired** — renumbering would
change a SID already in somebody's ticket or ACL — and is reported by that same code the
next time the row is restored.

**A DELETED PERSON'S RID IS NEVER A NAMESAKE'S (2026-11-16, #1612's rule: a person
deleted and made again under the same name inherits nothing).** The principal record
under `name@REALM`, with its RID, outlived the delete — it has to, because it carries the
sign-out stamp that refuses the deleted person's tickets (#111) — so the next person
under the name found it and was given the same SID. Now: the delete RETIRES the record
(`retirePerson()`, from `ldap_server.js`'s `forgetPersonHoldings()`, one key; the record
and its stamps stay, its RID joins `retiredRids`); a retired record is never reused —
`directoryUser()`, `certificatePerson()` and a development-mode create make a new record
whose RID `autoRidFor()` draws past every RID the name ever had (the count of them is in
the digest, so a namesake starts elsewhere, and all of them are taken), carrying the
stamps and the retired list over; and a product record is BOUND to its entry's
`entryUUID` (the key source reads it, aliases included), so a record bound to an entry
the name no longer names is retired at its next lookup even where the delete's retirement
never reached it. **Backwards compatible**: a record from before this keeps its RID and
is bound to the entry at its first lookup (the lazy migration), so no existing SID
changes; a person deleted before the upgrade and made again before that first lookup
cannot be told apart and keeps the old binding. A configured principal (the development
fixtures) is built from settings and never retired. **The taken-set is still a walk of
the realm's principal records** — `autoRidFor()`'s, as before, once per record created,
never per ticket. `tests/kerberos_namesake_rid.js` holds it.

**NO NEW REQUIRE REACHES THE PARENT PROJECT'S COPY SET.** `krb5_kdc.js`, `krb5_service.js`
and `spnego_exchange.js` now require `common/mode.js` and `common/config.js`, both already
in that closure through `common/helpers.js`.

**A RESTORED PRINCIPAL NO LONGER OVERRIDES THE SETTINGS (later the same day), and this
paragraph called that "one thing this cannot fix from here".** It read: *a restore SETS
each stored row over the one `buildDatabase()` just registered — so a changed
`krb5.servicePassword`, `krb5.enctypes` or `krb5.kvno` does not take effect for an account
that is already in the store. That is `realms.sharedMap()`'s restore semantics and
`persistence/`'s to decide.* It was worse than that sentence: a process whose settings no
longer CREATE an account — product mode after a development run, a krbtgt refused for its
published password, a renamed SPN — had it put back with the password it was written with.

The fix is at the boundary both doors reach. `realms.sharedMap()` takes a `reconcile`
option (`common/realms.js` argues it) that its `restore` and `remove` accessors ask first —
and those two accessors are what `persistence_minted.js`'s startup restore AND its
replication applier call, so another process's write obeys the rule exactly as a restart
does. `krb5_principals.js`'s `reconcileRestored()` / `reconcileRemoved()` are the rule:

* **A CONFIGURED principal** (`CONFIGURED_KEYS`, filled by `registerConfigured()` in
  `buildDatabase()`) keeps every field its settings built and takes only `RUNTIME_FIELDS`
  from the row. **That list is the sign-out's three fields — `signedOutAt`,
  `signOutHorizon` and `signOutClearedAt` (#111) — and it is a finding**: every write
  to a configured principal after startup is `signOut()` or `clearSignOut()`; `revoked` is
  set only by the `locked` fixture's definition. **Each is MERGED as the later of the held
  and the incoming instant**, never replaced, for a configured principal and for a
  runtime-made one restored whole alike. A difference in anything else is logged as
  `STS-KRB-0111`, by field NAME and never by value. **A field that becomes runtime state
  later is a row in `RUNTIME_FIELDS` in the same commit as its first writer**, or a restart
  silently undoes that writer's work.
* **A RUNTIME-MADE principal** (`autoCreated`, or a `directoryKeys` person) is restored
  WHOLE — the store is its only source. That includes the shared development password an
  auto-created account was made with, so changing `krb5.userPassword` does not reach one
  already in a store; in practice only a dispatched development run persists these, and it
  does not persist them across a restart.
* **Any other row is NOT restored** (`STS-KRB-0112`) — it claims to be configured and these
  settings do not configure it.
* **A stored REMOVAL of a configured principal is refused** (`STS-KRB-0113`).
* **Nothing is written back.** A stale stored row is corrected by the next write of that key
  (a sign-out writes the whole record this process holds); rewriting from inside the applier
  would be two processes with different settings exchanging one row for ever.

`tests/kerberos_product_mode.js` holds the audit's claims, in child processes where the
claim is about how the process was started; mutation-tested against the replay refusal
removed, the RID probe removed, and (through `ldap_tls_product_mode.js`) the listeners'
bind address. **`tests/kerberos_principal_store.js` holds both of the fixes above**: the
rule at the accessors in process, the two real doors (`minted.restore()` and
`minted.applyChange()`, over sealed rows) in a product-mode child with a changed
`krb5.servicePassword` and `krb5.serviceSalt` and a development fixture left in the store,
and the RID asked of a second process. Sixteen mutants across it, `common/realms.js` and
`krb5_principals.js`, all caught — one (the probe counting a name's own record as taken)
only after the fixture asked about an account sitting on its own slot.


## ONE APPLICATION ENTRY IS THE WHOLE APPLICATION ACROSS PROTOCOLS (#2668, rcbj 2026-12-12)

**An application that lists an SPN on `krb5ServicePrincipalName` IS that
Kerberos service, everywhere.** Until then a Kerberos service was the entry
whose IDENTIFIER was its `SPN@REALM`: an application `webapp1` that spoke
OAuth and listed `HTTP/webapp1.example.com@EXAMPLE.COM` was a second thing
beside the service, its keys on another entry, its delegation rules read
off another entry, and the delegation map drew two boxes for one
application. Now one entry carries all of it.

**THE ONE RESOLUTION is `applications.kerberosServiceOf(principal,
localRealm)`** (`../common/applications.js`), and every reader asks it, so
the door that stores a key, the KDC that reads it, the policy and the map
cannot disagree:

1. **An entry whose identifier is `SPN@REALM` is the service**, as before:
   every existing entry, every development fixture, every cross-realm name.
   An application that also lists the SPN is then NOT the service, and
   `STS-REG-0378` says so once per process.
2. **Else the ONE application listing it** — as `SPN@REALM`, or, for this
   realm, as the bare SPN — is.
3. **Two or more listing it are nobody** (`STS-REG-0379`, once per
   process): the KDC holds no key for the SPN and the policy knows no such
   service, rather than picking one by the order the directory returned
   them.

Where it is read, and what changed there:

* **Keys** (`krb5_person_keys.ts`, `serviceHolder()`, `serviceEntryOf()`):
  create, rotate, delete and drop keep the keys on the resolved entry; a
  create makes the `SPN@REALM` entry only when nothing lists the SPN. The
  info value records `spn`, because an entry named otherwise does not say
  which principal its key is, and every answer and the principals list
  carry `application`. **A claim two entries make is refused at every key
  door (`STS-ADMIN-1103`)**; the KDC still answers by the precedence above,
  so nothing that worked stops. **One entry holds one service key**: an
  application listing two SPNs is keyed for the first created, and a create
  of the second is refused (`STS-ADMIN-1104`) — Active Directory's one
  account with many SPNs and one key is not done; list each SPN on an
  application of its own, or ask for it.
* **NO `application` PARAMETER ON THE KEY DOORS.** The SPN is the whole
  question: the application is found by the resolution the KDC uses, so a
  second, explicit name could only repeat that answer or contradict it. To
  key an application, list the SPN on it and create the SPN.
* **Concurrency.** A create's or rotation's read, check and write have no
  await between them, so two in one process are sequential and the second
  finds the first's key (`STS-ADMIN-0604`). Where the store is SHARED the
  operator's create and rotation are GUARDED writes (#2503's
  `guardedServiceWrite()` on the holding entry's two attributes), decided at
  the commit: a write another worker or node beat answers `STS-ADMIN-1105`
  and NO keytab, because a keytab whose key the store did not keep opens
  nothing. The acceptor's own create stays unguarded under its claim, and
  answers synchronously.
* **Delegation** (`krb5_delegation.ts` `serviceOf()`/`serviceIdOf()`,
  `../common/delegation_policy.ts` `kerberosApplicationOf()`): the actor,
  the target and the evidence's holder are the application's identifier;
  `appAllowedToDelegateTo` and `appAllowedToActOnBehalfOf` may name the
  other side by its identifier OR its `SPN@REALM`, and both match;
  `krb5TrustedForDelegation`, `appRequiredRole` (through
  `issuance_gate.js`'s `kerberosEntryOf()`), the PAC's application claims and
  role eligibility (`forServicePrincipal()`) read the listing entry. The
  fixture seeds skip an SPN an application lists. **`forServicePrincipal()`
  asks `kerberosServiceOf()` for every service principal (#2737)**: it used
  to answer the first exact lister, so with two listers the PAC's claims and
  the role eligibility read an application the KDC said was none of them.
* **The register, the map and the KDC's policy table** name the application
  (`krb5_kdc.js` `serviceApplicationOf()`, `../common/delegation.js`
  `kerberosApplicationOf()`, `krb5_tokens.ts` `applicationOfTransited()`,
  `krb5_principals.js` `delegationPolicy()`), and both sightings — the
  KDC's and the acceptor's — land on it. **S4U_DELEGATION_INFO is
  unchanged**: a transited service is still `SPN@REALM` on the wire.

**NO UPGRADE SCRIPT**: nothing stored changes shape. An existing
`SPN@REALM` entry keeps its key and wins over any application listing the
SPN, so a deployment that already has both sees `STS-REG-0378` and keeps
answering as it did. Making the application the service is deleting the
`SPN@REALM` ENTRY (Directory → Applications, or
`POST /admin-api/applications/forget`) once nothing needs the key it
holds, then create-service: a key is never moved between entries, because a
keytab in the field names the kvno it was cut at.

`../tests/kerberos_application_services.js` holds it in process (keys,
tickets, a chain across three applications, RBCD, the map, the refusals,
two creates at once); `../tests/protocol/sts_kerberos_chain_applications.js`
is the impersonation chain with ordinary applications as its tiers.

## STORED LONG-TERM KEYS: A PERSON'S FROM THEIR PASSWORD, A SERVICE'S AT RANDOM (2026-09-12)

Two NEW files and neither is vendored: **`krb5_person_keys.ts`** (the register — derive,
store, read for the KDC, service principals, the lists) and **`krb5_keytab.ts`** (an MIT
keytab 0x502 writer and reader; this repository had no keytab code before, reader or
writer, so there was nothing to reuse and the test carries an independent reader). The
directory's count above is sixteen files now.

**An alias is not the principal (#644).** `personKeys()` does not treat a
`stsPseudonym` as the name the keys were sealed under. `STS-KRB-0243` is
logged only when the filing name and the principal still differ after
`toLowerCase`, and the state stays `unknown`. A case-only difference of the
real principal logs nothing.

**THE PROBLEM WAS STRUCTURAL.** A person's password is a scrypt hash on their entry, and
RFC 3961 string-to-key needs the plaintext. So the keys are derived at the two moments
`common/credentials.ts` holds one — a password SET, and a password VERIFIED — and stored,
SEALED, on the person's own entry: `stsKrb5Keys` (one value: name, realm, kvno, salt, a
stamp of the password hash, and every enctype's key) and `stsKrb5KeyInfo` (the public
half). Six things about it are decisions:

* **THE ASYNC SHAPE.** `setPassword()` and `verify()` are synchronous and string-to-key is
  Web Crypto PBKDF2, so the observer QUEUES a derivation, chained per person, and returns.
  The keys lag the password by tens of milliseconds, and the KDC refuses the person in that
  window rather than keying them from anything older — which is what the STAMP makes true
  whichever door changed the password (an `ldapmodify` of `userPassword` included, which the
  observer never sees). A failed derivation is `STS-KRB-0107`, logged and audited, and never
  touches the sign-in it observed. `idle()` settles every derivation for a caller that has to
  know.
* **THE KVNO.** A first key starts at `krb5.kvno`; a new password is the stored kvno plus
  one; the SAME password adding enctypes keeps its version. A service principal starts at
  `krb5.kvno` and a Rotate adds one; so does a product realm's krbtgt (#169), and a
  development krbtgt's first rotation goes from the configured kvno to one above it.
  `krb5.kvno` therefore means two things now and the settings row says both: the fixed
  version of every account built from a password in the configuration, and the STARTING
  version of a stored key.
* **ONE SEALED VALUE, NOT ONE PER ENCTYPE.** The authentication tag covers the name and the
  stamp beside the keys, so a value copied to another entry names the wrong person and one
  kept past a password change carries the wrong stamp. While keys persist a CLEAR value is
  refused, so an `ldapmodify` cannot plant a key of its choosing.
* **THE TRUST REALM IS THE AMBIENT ONE (2026-09-15).** This read *THE TRUST REALM IS THE
  DEFAULT ONE … the directory slot `ldap_server.js` fills is pinned to the default realm, and
  a password set in another realm derives nothing. This is NOT per-realm Kerberos*. It is
  now: the slot's six hooks lost their `inDefaultRealm()` wrapper, the observer's gate is
  `principals.enabledIn()` rather than `realms.isDefault()`, and a password set in a realm
  whose Kerberos is ON derives keys onto that person's entry in that realm's own subtree,
  salted with that realm's Kerberos realm. A realm with no KDC still derives nothing, for
  the same reason as before: keys nothing reads are password-equivalent material for
  nobody.
* **NOTHING IS SHOWN.** Both key attributes are withheld from the directory dump and from an
  LDAP search (ciphertext included), from `applications.view()`, from `/admin-api` and from
  the audit log. A service key leaves this service ONCE, as the keytab the create or rotate
  hands over; nothing reads a stored key back out. A PERSON's keytab (#59, below) is
  DERIVED from a password in hand and compared with the stored key, never copied out of
  it.
* **THE PRINCIPAL IS A RECORD AND THE KEYS ARE NOT.** A person the KDC resolves from the
  directory is registered in `principals` (so a sign-out stamps it, the TGS handler finds it
  and `GET /admin-api/kerberos/principals`'s `database` lists it with
  `directoryKeys: true`) with NO PASSWORD — the shared
  development password left on the record would be a second key for every person — and the
  keys go into the non-enumerable cache, refilled from the source on every AS lookup. A
  stored SERVICE key is not registered: it is built over the configured account, if any, per
  lookup. `krbtgt/*` was never asked until #169; this realm's own krbtgt is now asked
  through the source's `krbtgtKeys()`, and `krbtgt/<another realm>` still never is.

**THE SLOTS, AND RULE 3e.** `krb5_principals.js` offers `setKeySource()` and this module
fills it; `common/credentials.ts` offers `setPasswordObserver()` and this module fills it;
this module offers `setDirectory()` and `ldap/ldap_server.js` fills it. A require from the
principal database to the register would close a cycle (the register requires it) and move
every `/ldap` route (the register reads the directory) — and, the reason that is particular to
this directory, **it would put `common/credentials.ts`, `common/keystore.js` and the
directory into the parent project's COPY set**. A require from `common/credentials.ts` would
be `common/` reaching into `kerberos/`, the layering inversion `common/CLAUDE.md` exists to
prevent.

**NO NEW REQUIRE REACHES THE PARENT PROJECT'S COPY SET.** `krb5_kdc.js`, `krb5_service.js`
and `spnego.js` gained no require; `krb5_principals.js` gained a slot and no require. The
new modules are required by `ldap/ldap_server.js` and the two `admin-core/` halves only. A
parent in-process job loads a KDC with no key source, which in development behaves exactly
as it did (and in product refuses a person with a sentence naming the missing source).

**`/admin/kerberos/principals`** is the console page and `GET /admin-api/kerberos/principals`
+ `POST /admin-api/kerberos/principals/{create-service,rotate-service,delete-service,
clear-person-keys}` its twins (rule 7) — seven actions with the two drops below and #59's
`reset-person-keytab`. `admin-ui/CLAUDE.md` argues the page.

`tests/kerberos_person_keys.js` holds it: RFC 3962 Appendix B through the derivation path,
the keytab against an independent reader, development unchanged, and — in a product-mode
child — a real AS-REQ succeeding with the right password and failing with a wrong one, the
shared development password refused, a person with no keys refused with the sign-in-once
e-text, the upgrade on a verify, a password change moving the kvno and refusing the old
password, a password written behind the observer refused as stale, a copied sealed value
refused with the stamp matching, a planted clear value refused, no key in an audit row or a
view, and a service principal created, its keytab read independently, a ticket for it issued
by the KDC and accepted by the acceptor, rotated, and deleted. Sixteen mutants, all caught
(see `tests/CLAUDE.md`).

**A CLEAR SUPERSEDES EVERY DERIVATION THAT STARTED BEFORE IT (#2606, 2026-12-10).** The
superseded checks compared only the password hash, which a clear does not change, so a
derivation queued or in flight when an administrator cleared the keys wrote a new kvno
after the clear (CI, cluster: cleared at .190, kvno 4 at .421). A clear that finds keys now
writes a TOMBSTONE info, `{ clearGeneration, clearedAt }` with no keys, one generation up;
every key write carries the generation on; the observer reads it in the password act's own
turn, and `derive()` abandons itself when the entry's generation (or keys held at the act
and gone now) says a clear came between, at its start and at the re-read before its write.
Across processes the write's #2503 guard on `stsKrb5KeyInfo` decides it. A clear that finds
nothing still writes nothing. A tombstone reads as no keys everywhere (the people list via
`personKeyInfos()`'s `hasKeys`, `personKerberosState()`, a keytab mark, a second clear).
`krb5_person_keys.ts`, above `infoIsTombstone()`, argues it; `tests/kerberos_person_keys.js`
asserts a clear queued behind the act, one landing mid-PBKDF2, one after another process's
keys, and the normal path deriving again.

**What is still not done**, recorded where it bites: a derivation superseded by a NEWER
PASSWORD abandoning itself is not asserted by any test. (This paragraph also listed the
LDAP add/modify door, which since the same day reaches the observer through
`credentials.passwordWritten()`, and old kvnos not being retained, which is the section
below.)

### THE ITERATION COUNT IS A SETTING, STORED WITH THE KEYS AND ADVERTISED (2026-12-01)

ASVS 5.0.0 11.4.2 and 11.4.4 (rcbj: "do this"). `krb5.s2kIterations` is the
PBKDF2 count a person's new keys for the RFC 8009 enctypes (19, 20) are
derived with: 600,000 in product, 0 (RFC 8009's 32,768) in development.
600,000 is OWASP's PBKDF2-HMAC-SHA256 figure, which enctype 19 uses.
Enctype 20 (PBKDF2-HMAC-SHA384) uses the same count. (A 210,000 default
existed on develop for a day and was never released; 1.2.0 ships 600,000,
so no deployment has keys at 210,000.)

* **THE RECORD CARRIES `iterations`**, per enctype, inside the sealed value
  (and in the public info). A record from before carries none and reads as
  each enctype's default, which is what it was made with. A key whose count is
  not what a new one would get is not current: the next set or verify that
  holds the password derives it again, and because the key changed the kvno
  moves up by one and the old version is retired like any other (a rehash
  re-stamps only when the counts already match).
* **ETYPE-INFO2 ADVERTISES THE STORED COUNT, NOT THE SETTING**:
  `personKeys()` answers `iterations`, `directoryUser()` puts them on the
  principal, and `etypeInfo2For()` sends s2kparams for any count that is not
  the enctype's default even under `krb5.s2kparams=omit` — a client applying
  the default would derive another key and be told its right password is
  wrong. `omit` still omits a default count, as Active Directory does.
* **THE RFC 3962 ENCTYPES KEEP 4,096**: they are kept for clients that speak
  nothing newer, and the oldest of those (Windows) apply RFC 3962's default
  whatever s2kparams says. MIT and Heimdal read s2kparams for both families
  (MIT refuses a count of 2^24 or more, `KRB5_ERR_BAD_S2K_PARAMS`, which the
  setting's maximum of 2,000,000 stays under).
* **A person's keytab (#59) is derived at the record's count**, so the
  comparison with the stored key still holds.
* **AN EXISTING KEY DOES NOT "KEEP WORKING" EVERYWHERE, AND THIS SECTION SAID
  IT DID** (the review of #2408). The re-derivation moves the kvno, and a
  retained version only opens tickets already issued under it (*PREVIOUS KEY
  VERSIONS*, below). So a person keytab exported at kvno N is refused by
  `kinit -k` after the person's next verified sign-in, and a person who signs
  in only with Kerberos is never migrated, since an AS exchange carries no
  password. **rcbj's decision (option B): keep re-deriving, and WARN the
  holder.** `personKeytab()` writes `keytab: { kvno, exportedAt }` onto the
  public info (`recordKeytabExport()`, product only, read and written with no
  await between, keys written back as they are), so the check is a lookup.
  `derive()` carries the mark into the new info, and when the derivation
  replaces the exported kvno it logs and audits `krb5.keytab.superseded`
  (`STS-KRB-0265`) once. `keytabExportState()` answers the pages: `current`,
  `will-expire` (the info's counts are not what `wantedIterations()` asks, so
  the next verify derives again) or `out-of-date` (the exported kvno is below
  the current). `personKerberosState()` carries it as `keytab`, which the
  console's user page and `/portal/kerberos` draw; a new export clears it.
  **The mark is written after a catch-up** (the review's S2): `recordKeytabExport()`
  waits for `cluster_barrier.catchUp()`, queues behind the person's
  derivations here, and `writeKeytabMark()` reads the entry and writes it
  in one turn, so a stale copy cannot carry an older key generation back.
  **Since #2503 that one turn is GUARDED** (`persistence/CLAUDE.md`, *A
  guarded directory write*): the mark on the key attributes, a derivation
  and a re-stamp on `userPassword` and the keys, so a change another worker
  or node made first is decided by the store and the write yields
  (`why: 'superseded'`). An administrator's `dropPreviousPersonKeys()` is
  guarded on the key attributes too, and answers a PROMISE once it has
  written: a drop another process overtook is refused `STS-ADMIN-0999`,
  with no audit row of its own and no CAEP signal (the management API's
  `api.change` row carries the code, as for every refusal of the action).
  A service principal's and the krbtgt's drops are guarded the same way by
  their entry's DN (`guardWrite` takes a username or a DN), on
  `krb5ServiceKeys` and `krb5ServiceKeyInfo`, and `kerberosPrincipalsAction()`
  answers a promise for any of the three.
  **Exports made on 1.1.0 left no mark** (the review's B1), only their
  `krb5.keytab.person` audit row: `krb5_keytab_backfill.js`'s job
  (`krb5.keytab-export-backfill`, cluster, realm, once) reads the realm's
  retained audit rows and marks each person whose newest password export
  holds their current kvno, then records `horizon`, the oldest retained
  row's time (cell-tier `krb5.keytabBackfill`). `mayHaveExported()` answers
  `may-expire` for a person with no mark whose keys are below the wanted
  count and either the realm is not backfilled yet or the keys were
  derived before `horizon` (an export after them could have been pruned).
  At or after the horizon every export since is in the log, so no mark
  means none was made.
* **A RAISED COUNT WAITS FOR EVERY CLUSTER NODE** (the same review).
  `wantedIterations()` answers the default count unless
  `clusterReadsIterations()` finds every live member of the cluster (a row
  not left and not lapsed, by the snapshot's database clock) reporting a
  version of at least `ITERATIONS_MIN_VERSION`, 1.2.0. A 1.1.x KDC node would
  advertise the default for a re-derived key and drop `iterations` when it
  rewrote the record. No cluster (`cluster.mode()` off) is no gate; a
  membership not read yet, or any member whose version is older, empty or
  unreadable, is the default. The cluster is a lazy dependency (`cluster`,
  `defaultDeps()`). **What it cannot do**: the snapshot is up to a heartbeat
  old, so a 1.1.x node joining inside that heartbeat is seen one derivation
  late, and a 1.1.x node that joins after keys have moved is not held off by
  anything. The release note says to upgrade every node first and never to
  add an older one. **A key is never derived DOWN** (the review's S1):
  while the gate is closed a key at or above the raised count still reads
  as current (`countIsCurrent()`), so a membership read that came back
  empty for a moment, or a worker that has not attached, costs no
  re-derivation. A lowered setting with the gate open still derives down;
  that is an operator's change.

`tests/kerberos_s2k_iterations.js` holds it (section D, the gate, over a
cluster double whose membership changes between asks).

### AN OLD-COUNT KEY IS REFUSED AFTER A GRACE, AND A TRUST KEY IS GENERATED BY DEFAULT (#2618, 2026-12-10)

rcbj's two decisions on #2618, closing what the section above left open:
a person who signs in only with Kerberos was never moved to the raised
count, and a trust key from a password cannot be raised at all.

* **THE REFUSAL** is `Krb5PersonKeys.outdatedKeyRefusal(name, etype, had)`,
  reached by the KDC through `principals.outdatedKeyRefusal(client, etype)`
  (a member of the key source, like `personSecondFactor`). It answers only
  for an RFC 8009 key (`belowCount()`: 19 or 20, the stored count below
  `wantedIterations()` and not `countIsCurrent()`, so the cluster gate above
  still holds it current), only where `mode.refusesOutdatedKerberosKeys()`
  (product) and `productKdc()`, and only once the realm's grace has passed.
  `krb5_kdc.js` asks it in `answerAsReq()` AFTER preauth and beside the
  temporary-password check (`STS-KRB-0257`), for the reply enctype, never
  for PKINIT. **KDC_ERR_KEY_EXPIRED (23), not 14 or 12**: the key exists and
  matches; it has expired by policy, which is what RFC 4120 7.5.9's "Password
  has expired — change password to reset" names, and MIT's `kinit` prints the
  e-text with it. 14 would tell the client to try another enctype, and
  there may be none. The e-text is ASCII and says to sign in on the web once.
  `errorReply()` records the audit failure, the statistics and the log line,
  so the code (`STS-KRB-0268`) is all the refusal adds.
* **THE CURE IS THE EXISTING RE-DERIVATION**: a verified sign-in or a
  password set reaches `derive()`, which derives again when
  `iterationsCurrent()` is false. Nothing new clears the refusal.
* **THE GRACE'S START** is `krb5_s2k_grace.js`: a GLOBAL minted store
  `krb5.s2kGraceStart` (one row, `start → { at }`, per realm), written by
  the cluster job `krb5.s2k-grace` (every five minutes, per realm, off
  outside a product KDC). **First writer wins**: `startOnce()` takes the
  claim `krb5.s2k-grace.start` (an atomic insert on a database store), then
  catches up with the change log, re-reads and writes in one turn, and KEEPS
  the claim for its ten minutes, so a node that has not yet pulled the row
  cannot take the claim again and write a later instant. **Only where minted
  state persists** (`persistence_minted.enabled()`): an instant that a
  restart forgets would restart the grace, and one that a restart could not
  forget but another node never saw would refuse on one node only; so a
  memory or LDIF store never starts it and never refuses. Two CELLS each
  write their own global row before the global tier converges, a few
  minutes apart; the later one wins the store's last-writer rule, which
  moves the end by minutes. `krb5.s2kIterationsGraceDays` (90, `0` = from
  the start) is read at each question, so lowering it takes effect at once.
* **WHO IS STILL BELOW**: the principals page's people rows carry
  `iterationsCurrent` (`infoBelowCount()` over the public info, no key
  opened), drawn in the *Current* column. The job counts them once a day per
  process and logs one summary line (up to five names) and its run summary;
  inside the grace a person is logged at most once per UTC day
  (`noteInGrace()`, a bounded set cleared at the day's turn). No per-request
  line (the standing no-per-event-log rule).
* **EXEMPT**: 17 and 18 (4,096 under `krb5.allowSha1Enctypes`; their clients
  ignore s2kparams), and every service, acceptor and krbtgt key (random).
* **TRUST KEYS**: `krb5_trusts.ts` takes a side or a rotation given no
  source (`true`, `{}`, `{ kvno }`) as `{ generate: true }`, in every mode
  (it was refused `STS-KRB-0222`/`0241`, so nothing relied on it). A
  `password` at `add`, `update`, `pair` or `rotateKey` is refused
  `STS-KRB-0270` unless `krb5.allowPasswordTrustKeys` (`strongerInProduct`:
  off in product). `mirror()` is not asked (it copies a key the other side
  already holds), and nothing is asked at USE: a trust holding a password
  key keeps working and keeps it through an update. The console offers
  `keySources` from `passwordKeysAllowed()`, and `trustInput()` sends a
  generate when the form names no password. The retired
  `krb5.trustPassword` and `krb5.trustedKrbtgtPassword` (#430, 2026-10-19,
  before 1.0.0) stop a start as replaced settings, so no install reaches
  this with them.

### PREVIOUS KEY VERSIONS: A PASSWORD CHANGE OR A ROTATION NO LONGER STRANDS A TICKET (2026-09-12)

Until this, a rotation or a password change threw the old key away in the write that stored
the new one, so a ticket issued an instant earlier was refused `KRB_AP_ERR_BADKEYVER` at its
very next use. A real KDC keeps the previous kvno in its database and a service keeps it in
its keytab until those tickets have expired; this is that, bounded twice.

* **WHERE THEY LIVE: INSIDE THE SAME SEALED VALUE, as `previous`, not in a companion
  attribute.** One authentication tag over the current keys and every kept version, so a
  version cannot be planted back beside a newer current key or left behind on another
  entry; one write, so there is no moment holding the new key and no previous version (or
  the reverse); and no schema change — the two key attributes are already withheld, sealed
  and on the rows a sighting preserves. `RECORD_VERSION` stays 1: `previous` is optional. The
  PUBLIC info attribute gains `retained` — kvno, enctypes, `retiredAt`, `expiresAt`, never a
  key — which is all a page lists.
* **THE BOUNDS.** `krb5.retainedKeyVersions` (default 1, 0 keeps none) and
  `krb5.retainedKeyTtlS` (default 0 = `krb5.ticketLifetimeSeconds` + `krb5.clockSkew`: no
  ticket here outlives its lifetime, a renewal needs an unexpired ticket and re-seals under
  the current key, and an acceptor tolerates the skew on its end time). A version's expiry is
  the EARLIER of the one stamped when it was retired and its retirement plus the lifetime in
  force NOW, and the count is re-applied, **at every read as well as every write** — so a
  lowered setting ends windows at the next request and a raised one resurrects nothing. What
  is past a bound is never used, never listed, and removed from storage at the next write of
  that key.
* **A KEPT VERSION ONLY OPENS A TICKET ALREADY SEALED UNDER IT.** The key source hands kept
  versions over BESIDE the current keys; `krb5_principals.js` attaches them non-enumerably as
  `retainedKeys` and never into `keys`, which is the cache pre-authentication and every
  issuance read. The one reader is `retainedKeyFor(principal, etype, kvno)`, asked by
  `krb5_kdc.js`'s `ticketKeyFor()` (the ticket in a TGS-REQ, and an S4U2Proxy evidence
  ticket) and by `krb5_service.js`'s acceptor. **So the KDC always issues under the current
  kvno and an old password never signs in.** A stored-key principal presented with a kvno
  that is neither current nor kept is refused 44 — `STS-KRB-0115` at the KDC (new, and the
  KDC never checked a kvno before), `STS-KRB-0068` at the acceptor as before. **A principal
  built from a password in the configuration is unchanged at the KDC**: its key does not
  change with its number, the KDC never refused on that number, and `ticketKeyFor()` answers
  its current key whatever kvno a ticket names.
* **`find()` READS A DIRECTORY PERSON AGAIN** before answering, because the record's key
  cache holds whatever the LAST AS lookup found — without it a TGS naming a person issued or
  decrypted under the kvno before their password change.
* **THE OUTGOING RECORD IS READ AT THE WRITE**, not before the derivation: an operator's drop
  may land in between, and retiring from the earlier read would put back what was dropped.
  The re-read and the write have no await between them.
* **A ROTATION'S KEYTAB CARRIES EVERY KEPT VERSION**, current first, as MIT's `ktadd` without
  `-k` leaves one; the reply's `keytabKvnos` and `retained` say which and until when.
* **"DROP PREVIOUS VERSIONS"** — `drop-previous-service-keys` and
  `drop-previous-person-keys`, a row button on `/admin/kerberos/principals` drawn only while a
  version is kept, and the same two operations on `/admin-api` (rule 7) — rewrites the record
  with `previous` empty and the current key untouched, audited as
  `admin.krb5.previous.dropped`. Nothing kept is `dropped: 0`; a record this process cannot
  open is refused rather than rewritten.
* **WHAT IT DOES NOT COVER.** It read *`krbtgt` has no rotation here (its key is the
  restart-only `krb5.krbtgtPassword` at a fixed kvno), so the TGT path consults kept
  versions only for the stored-key principals that have them* — **paid by #169**: the
  krbtgt is a stored key with kept versions (THE KRBTGT KEY, at the foot). What is left:
  the inter-realm trust key `krbtgt/<partner>` is not rotated, and the principal's own
  check in `retainedKeyFor()` against the clock duplicates the source's (mutant M4 below
  survives because of it, deliberately).

`tests/kerberos_person_keys.js` sections 5 holds it in the product child with real AS-REQs,
TGS-REQs and AP-REQs: a TGT and a ticket sealed under a person's key both still accepted
after a password change, the old password refused, issuance at the new kvno, the count bound
(kvno 3 refused 44 once 4 and 5 exist), the lifetime bound (a one-second override refuses,
clearing it restores), drop-now refusing 44 while the current sign-in works; and for a
service, the rotation keytab holding both kvnos with the create's own kvno-3 keys, the
acceptor and the TGS accepting kvno 3 and 4, a second rotation keeping only 4, and drop-now
refusing 4 while 5 is accepted. Sixteen mutants, fifteen caught; **M4 (the principal-side
expiry check removed) survives** because the source filters by the same clock in the same
synchronous call — a belt-and-braces guard, recorded rather than counted. Untested: the
S4U2Proxy evidence path under a kept version, and a drop racing a derivation.

### A PERSON'S KEYTAB, FROM A PASSWORD IN HAND (2026-09-22, #59)

A keytab is how a client that cannot type a password — a cron job, `kinit -k` on a
server — signs in as a person, and it is exactly as good as their password. The issue
asked for one from a person's page on the console and from the portal. **rcbj's
decision, asked before any code: a person's keytab is always DERIVED from a password
that is in hand at that moment, and a stored key is never read back out** — the rule
this directory already kept for stored keys. Exporting the stored current key was the
alternative, and it was refused. So there are two doors, and they differ in where the
password comes from:

* **`/portal/kerberos`** (`portal/portal_kerberos.ts`): the person types their CURRENT
  password, `credentials.verify()` checks it (`session-held`, and the password change's
  rate-limit budget), and the keytab is derived from it. **Nothing on the account
  changes** — same password, same kvno — and the keytab dies with the next password
  change. The password is also the re-authentication: a browser left signed in cannot
  export a password-equivalent credential.
* **"Reset password and download keytab"** on the person's `/admin/users` page, and
  `POST /admin-api/kerberos/principals/reset-person-keytab` (rule 7): an administrator
  has no password of the person's in hand, so the only one they can derive from is one
  they SET now — typed, or `random` (generated under the password policy and NEVER
  returned, so the keytab is then the only way in). **It is a password reset**: the
  kvno moves up by one, the old password stops working in every protocol, an
  outstanding reset link is spent, the person is signed out of everything and a CAEP
  credential-change is sent. **It is NOT a forced change** — `pwdReset` is cleared,
  not set — because the person changing it would kill the keytab it was set for.
  `admin-core/admin_actions.ts`'s `resetPersonKeytab()` asks the register's
  `personKeytabRefusal()` FIRST, so a refusal (no KDC, nobody, disabled) changes
  nothing; a keytab refused after the password was set says the password WAS set
  (`STS-ADMIN-0803`).

**`personKeytab()` in `krb5_person_keys.ts` is the one function both reach.** In
product it waits for the derivation the set or verify queued (`idle()`), re-derives
every stored enctype from the password with the RECORD's salt, and **compares each key
with the one the KDC holds, in constant time**, before writing the keytab. The stored
key is opened for that comparison and nothing else. It buys two things: a keytab that
would not work is never handed out (a password written behind the observer, a stale
record), and the kvno and salt are the KDC's own rather than a guess. A mismatch is
`STS-KRB-0132`; no current keys is `STS-KRB-0131`.

**ONLY THE CURRENT kvno.** `kinit -k` needs the key a new AS-REQ is checked against;
the previous versions kept after a password change exist to open tickets already
issued, and in a client keytab they would be more password-equivalent material for no
use. (A service ROTATION's keytab does carry them, for the acceptor's reason above.)

**DEVELOPMENT MODE** keys every user from `krb5.userPassword`, so a keytab from the
typed password would open nothing there. A development keytab is derived from the
password on the principal record the development KDC answers with (`lookupUser()`,
created on first sight as its AS exchange would), `source: 'development'` says so, and
both pages say so. The portal checks no password in development, as nothing does.

**Refused before anything is derived**: a realm with no KDC (`STS-KRB-0128`), nobody
or an unusable name (`0130`), a disabled account (`0134`, which the KDC would refuse
whatever key it presented), `krb5.personKeys` off in product (`0131`); in development a
name the KDC keeps unknown (`0133`). Every keytab is audited `krb5.keytab.person` with
its kvno, enctypes, source and a fingerprint of the file — never a key or the file.

`personKerberosState()` is the public half for the two pages and the user page's JSON
(`kerberos`): principal, KDC kind, the key info attribute. Nothing is opened.

**NO NEW REQUIRE REACHES THE PARENT PROJECT'S COPY SET**: the three files in it and
`krb5_principals.js` gain no require; `portal_kerberos.ts` requires the register LAZILY,
because the portal is built at 8a, long before the Kerberos modules.

`tests/kerberos_person_keytab.js` holds it in a product and a development child: each
keytab read by an independent reader and SIGNED IN WITH — its key, not the password,
pre-authenticating a real AS-REQ; wrong password, nobody, disabled and no-KDC refused;
the reset moving the kvno, the old password and the old keytab refused, no forced
change, the link spent; `random` with no password in the reply; neither/both and a
policy refusal changing nothing; nothing secret in the audit ring.
`tests/protocol/sts_kerberos_keytab.js` does it over the wire in both modes — the API,
the portal page and the console form — and signs in with every keytab through **MIT
`kinit -k -t`** against the published KDC (the tests image installs `krb5-user`).

---

## THE REPLAY CACHE ACROSS THE CLUSTER (2026-09-14, #46) — capability `kerberos.replay-cache`

`replayCache` is a persisted `realms.sharedMap()`, which REPLICATES: a captured
AP-REQ delivered to a second node inside the replication window found an empty
cache there and was accepted — and with a load balancer or DNS round-robin on
the service name, delivery to another node is the default, not the attack.

`accept()` step 7 now keeps the cache check (and the full-cache refusal) first,
sets the entry before any await, and then SPENDS the Authenticator's
(client, ctime, cusec) key through `cluster/cluster_claims.js` (scope
`krb5.authenticator`, `realm: ''` — the acceptor has no realm, like the cache).
**The claim is inside `accept()` because that is the async boundary**: it is
already asynchronous (every decryption is awaited), it is the one place any
transport accepts a ticket — the raw socket and both SPNEGO doors — and it comes
after every other check, so a bad ticket takes no slot. The claim lives
`2 × krb5.clockSkew` (the cache's own window) plus 60 s of clock disagreement.
A replay seen by another node is `KRB_AP_ERR_REPEAT` with `STS-KRB-0116`; a store
that cannot be asked is refused `KRB_ERR_GENERIC` with `STS-KRB-0117` **and the
local entry is forgotten**, because an Authenticator refused unproven was not
used and its retry is not a replay. `tests/cluster_single_use_protocols.js`
section 4 holds all three, with the empty-store control.


## A SIGN-OUT INSTANT ON ANOTHER NODE (2026-09-14, #46 section 4)

`signedOutAt` is a field of a replicated `krb5.principals` row, so a TGS-REQ
that DNS round-robin sent to a node which had not yet applied a sign-out
committed elsewhere was answered from a copy without the stamp, and the
signed-out ticket was honoured. Every HTTP request is held to the cluster
barrier; these raw TCP and UDP sockets are not the express app. So
`handleMessage()` now calls `catchUpWithCluster()` before an AS-REQ or a
TGS-REQ: in active-active mode, with `logout.kerberosSignOut` on, it awaits
`cluster_barrier.syncShared()` — the barrier's rule 1, one shared read of the
change log's head — and a barrier that gave up is logged (`STS-KRB-0118`) and
the request answered anyway. The sign-out itself is HTTP, so its answer is held
until the stamp commits; a TGS-REQ that follows it on any node sees it. MS-KKDCP
goes through the same dispatcher and is already behind the HTTP barrier; the
second shared read costs nothing.

**The race that was left is gone (#111, 2026-09-23).** It read: *an AS-REQ
CLEARS the stamp by writing the whole principal back, and one that caught up
just before a concurrent sign-out on another node committed can land its clear
after that stamp — last writer wins on the row.* The AS exchange writes nothing
to the principal any more, and `reconcileRestored()` MERGES each of the three
sign-out fields as the later of the held and the incoming instant — for a
configured principal and for a runtime-made one restored whole — so no write of
the row from an older copy, on any node, can unstamp a sign-out. The one
operation that moves a stamp backwards, the development-only
`restore-kerberos`, does it with an instant of its own that merges the same
way.

**EVERY KDC REQUEST, AND BOTH RULES, SINCE 2026-11-19 (GitHub run #569,
cluster mode).** The catch-up was gated on `logout.kerberosSignOut`, on the
claim that nothing else here reads replicated state, and the KDC's reply was
sent before what its request wrote had committed. Samba's
`fast_tests.test_fast_ad_fx_fast_armor` made an AS-REQ for a fresh name on node
A — the development KDC creates the principal on first sight, a
`krb5.principals` row — and its TGS-REQ 22 ms later reached node B, which did
not have the row: "not in the principal table; issuing a service ticket with
NO PAC", and the test's PAC assertion failed. Single-node passed. Now, in
`handleMessage()`, every AS-REQ and TGS-REQ in active-active first goes
through `cluster_barrier.catchUp()` (rule 1, LDAP's arrangement since run
#510, whatever the setting; STS-KRB-0118 is still logged beside the barrier's
STS-CLUSTER-0018 when the setting is on), and its reply is held by
`cluster_barrier.commitAnswered()` until what it wrote has committed (rule 2,
wherever `holds()`: a database store or active-active). A commit that fails
is KDC_ERR_SVC_UNAVAILABLE (29) under STS-KRB-0259, which clients retry. A
store with no database is unchanged.

The two requires are LAZY and guarded. `cluster/cluster_barrier.js` is already
in the parent project's COPY closure through `common/app.js`, and
`cluster/cluster.js` with it (the barrier requires it lazily); if that set does
not carry `cluster/` yet, it is the directory already owed above, not a new
line. Not measured on a live pair: the sign-out probe in `ldap/CLAUDE.md` ran
against LDAP only.


## A SECOND FACTOR OVER KERBEROS: FAST, OTP AND THE AUTHENTICATION INDICATOR (2026-09-22, #173)

**THE HOLE.** A product person's keys come from their own password, and
`handleAsReq()` asked the key source only whether the account was disabled — so
`kinit alice` with her password alone got a TGT, and through SPNEGO a session in
every browser protocol, for a person the sign-in screen would have asked for a
code. #101's hole at a sixth door. **The answer has two halves and rcbj asked for
both in one ticket:** refuse the password alone, and build the way in Kerberos
standardised.

**THE REFUSAL** (`handleAsReq()`, after pre-authentication): a person for whom
`principals.personSecondFactor()` answers `needed` — an authenticator app, a key
in the `mfa` role, `stsMfaRequired`, or the realm's authentication policy; the answer is
`common/credentials.ts`'s `secondFactorDemand()`, the one #101's doors ask —
who proved only the password (PA-ENC-TIMESTAMP, or FAST's encrypted challenge) is
refused `KDC_ERR_POLICY` (12), `STS-KRB-0135`, where
`mode.issuesTicketsOnPasswordAlone()` is false (product). **ONLY AFTER THE PASSWORD
VERIFIED**: a wrong one is `KDC_ERR_PREAUTH_FAILED` as for anybody, so nothing
without the password learns anything; the same person with no pre-authentication
at all is sent `KDC_ERR_PREAUTH_REQUIRED` even if their record did not require it.
A source that throws is read as `needed` (`STS-KRB-0154`).

**THE WAY IN — `krb5_fast.ts` and `krb5_fast_codec.ts`, two new files, neither
vendored.** RFC 6113 FAST in the AS exchange (armor: a TGT for this realm's TGS
with a subkey — the client HOST's, got with a keytab from
`/admin/kerberos/principals`), RFC 6560 OTP pre-authentication inside it, and the
RFC 8129 indicator `otp` over RFC 7751's AD-CAMMAC. `krb5_fast.ts`'s header argues
each section; the decisions a reader needs here:

* **THE PIN IS THE PASSWORD.** The OTP token information says collect-pin and
  separate-pin-required, MIT's `kinit` prompts "Enter OTP Token Value" and "OTP
  Token PIN", and the PIN is checked as the Kerberos key it derives (the
  principal's own salt, compared in constant time). One exchange, both factors —
  what RFC 6113's authentication sets would otherwise express, which MIT does not
  implement. An APP PASSWORD derives no Kerberos key and is refused as a wrong one.
* **THE CODE IS THE SIGN-IN SCREEN'S.** `credentials.verifyTotpAsync()`, its
  entry counter and the cluster counter `authn.totp-step`: one code cannot be
  spent at `/authn/totp` and at the KDC. The order is nonce, then the
  cheap refusals, then PIN, then code, so a wrong password never spends a
  step. **The cheap refusals (#2488)** come before the PIN's PBKDF2 (600,000
  iterations in product): a principal that holds no one-time code
  (`STS-KRB-0149`, already public: the KDC offers OTP only to one that
  does) and a value that cannot be a code (`STS-KRB-0267`: not six to ten
  digits, spaces and hyphens allowed, nor 32 to 48 modhex characters).
  Neither depends on the password, so they add no timing oracle about it.
  Guesses stay bounded by the `krb5-preauth` failure limit (#1448), per
  principal and per source. **Since #1955 P4 that door takes an
  HOTP token's code too** (its counter `authn.hotp-counter`, compare-and-set):
  `secondFactorDemand().totp` means a code of either kind, so the KDC offers
  OTP to a person holding only a token, and nothing here learned the kind.
* **RFC 6560's ASN.1 IS IMPLICIT TAGS** and RFC 6113's, 7751's and 8129's are
  explicit. The codec was written explicit first, the suite's own client agreed,
  and MIT's `kinit` refused the challenge ("ASN.1 structure is missing a required
  field") — the reason `tests/protocol/sts_kerberos_fast_otp.js` drives real
  `kinit` wherever MIT Kerberos is installed. MIT also sends `iterationCount 0`
  beside a plain OTP value; zero is not read as a hashed OTP.
* **THE COOKIE** is sealed under the realm's krbtgt key (MIT's private key usage
  513) and carries the client and the OTP nonce, so any node holding the krbtgt
  key can check a PA-OTP-REQUEST answers a challenge this KDC issued. A cookie
  rides in every armored `KDC_ERR_PREAUTH_REQUIRED` (section 5.2's MUST) and in
  no other error, because MIT's client retries whenever a cookie is present.
* **EVERY ERROR AFTER THE ARMOR OPENS IS ARMORED** (`handleAsReq()` wraps what
  `answerAsReq()` returns, keeping the coded refusal the transport records); a
  refusal OF the armor is not, having no key to seal under.
* **THE INDICATOR** goes into the AS ticket with a kdc-verifier and a
  svc-verifier; the TGS copies it from THIS realm's own TGT (never under S4U,
  never across a trust) after checking the TGT's svc-verifier under the krbtgt
  key that opened it; the acceptor reads it only from a CAMMAC whose svc-verifier
  checks under its own key (`STS-KRB-0153` otherwise, and the indicator is
  dropped).
* **THE PRF AND KRB-FX-CF2 ARE `common/crypto.js`'s** (section 9) — the codec
  has no PRF, and could not be edited when this was built (it was a copy
  until #1280) — held to RFC 3961's n-fold vectors and
  MIT's `t_prf.c` and `t_cf2.expected`.

**NO REQUIRE REACHES THE PARENT PROJECT'S COPY SET.** `krb5_fast.ts` is built by
`krb5_person_keys.ts` and handed to `krb5_principals.js` INSIDE the key source
(`setKeySource({ ..., personSecondFactor, fast })`, two optional members — not a
new slot, which rule 3e would ask to be argued), and the KDC and the acceptor
reach it through `principals.preauthProvider()`. `krb5_kdc.js`, `krb5_service.js`,
`spnego_exchange.js` and `krb5_principals.js` gained no require. **A process
without the key source — the parent's four in-process jobs — has no provider**:
PA-FX-FAST is not advertised and is ignored as unknown padata, nobody is asked
about a second factor, and every answer is what it was. What a parent job pointed
at a full stack WILL see is one more entry, PA-FX-FAST (136), in every
`KDC_ERR_PREAUTH_REQUIRED` method list.

**What `/admin/kerberos` says**: a `status` block (`kerberosPreauthStatusBlock()`,
`admin-ui/admin.ts`) — whether a password alone is refused here, FAST, the second
factor it takes, the indicator — which `GET /admin-api/kerberos` carries as
`status` (rule 7).

**A ONE-TIME CODE IS ASKED OF THIS REALM'S PERSON ONLY (2026-12-22).** A
principal of the development partner realm may share a bare name with a
person here, whose code was then asked for and spent.

**NOT BUILT**: RFC 6113 authentication sets, OTP PIN change and hashed OTP
values. (PKINIT and anonymous PKINIT armor were on this list until #179 — the
section below.) (FAST in the TGS exchange
and hide-client-names were on this list until #204 — see the section at the foot.)

**TESTS.** `tests/kerberos_fast_otp.js` (in process: the vectors, the codec's DER
by hand, `factorsFor()`, and in a product child the refusal decision for all four
kinds of person, FAST's armor and refusals, the encrypted challenge and its
replay, OTP with the portal-spent step refused, a wrong and a missing PIN, a
foreign nonce, a replayed code, and the indicator through the TGS to the
acceptor). `tests/protocol/sts_kerberos_fast_otp.js` (`local: true`, over TCP 88,
both modes: the host armor from a keytab the API hands over, the portal-enrolled
code, the refusal and PREAUTH_FAILED, FAST and OTP with its own client in
`krb5_wire.js`, the indicator read with the keytab key, the SPNEGO session's
`amr`, and MIT `kinit -k`, `kinit -T` and `kvno`).

## PKINIT: A CERTIFICATE AS THE PRE-AUTHENTICATION (#179, 2026-10-05)

**THE AUTHENTICATION POLICY'S `pkinitSmartCard` ROW (#2031, 2026-11-23).**
A SPNEGO session whose ticket carries this realm's `pkinit-smartcard`
indicator earns `amr ["hwk","sc"]` (`krb5_tokens.factorsFor()`), and
`authn.ts`'s `authnPolicyRefusal()` asks the policy's *Kerberos PKINIT with a
smart card* row for it (STS-AUTHN-0591) rather than `kerberos`. While the
policy stores no value for that row it follows `kerberosPrimary`. The AS
exchange itself is not gated by either row, as it never was by `kerberos`;
the PIV card authentication key is still refused at PKINIT by
`piv_attestation.signInRefusal()`, which now asks the policy's
`smartCardCardAuth` row (following `piv.cardAuthSignIn` while unset).

**THE HOLE #173 LEFT.** A product person who holds or owes a second factor is
refused a ticket on the password alone, and FAST with OTP is the way in for
an authenticator app. A person whose only second factor is a SECURITY KEY had
no way in: Kerberos has no WebAuthn pre-authentication. What it has is PKINIT
(RFC 4556), with RFC 8070's freshness token, RFC 8636's KDF agility, RFC 5349's
curves and RFC 8062's anonymous PKINIT. `krb5_pkinit.ts` is the KDC's half,
`krb5_pkinit_codec.ts` its wire format, and `common/crypto.js` section 16 every
cryptographic operation: CMS SignedData read, verify and write, DH/ECDH, the
two reply-key derivations. The headers of those three argue each section; the
decisions a reader needs here:

* **rcbj's two answers (2026-10-05, on #179).**
  * *Which certificates:* this realm's identity Issuing CAs (the
    `tls-client`, `acme`, `est` and `scep` authorities, read from
    `tls_client_certificates.js`'s list), with id-pkinit-KPClientAuth or
    smart-card logon. Bound by RFC 4556's first rule, the certificate
    recorded on the person's entry (`identityOf()` + `stillHeld()`), or its
    second, an id-pkinit-san naming exactly the client. An id-pkinit-san
    naming anybody else refuses whatever else matches. The portal's TLS
    client certificates are not widened.
  * *What the ticket claims:* `pkinit` always, and `pkinit-hardware` (with
    hw-authent) only for a smart-card logon certificate whose key this
    service did not generate (`keySource` on the enrolled record). Read by
    `spnego_authn.ts` as `swk` and `hwk`, NEVER `pwd`; one factor, so `acr
    "1"`. **Since #1955 P1 recorded evidence earns it too**: a certificate an
    active hardware token's attestation covers (`common/hardware_tokens.ts`,
    `evidenceFor()`) is hardware whatever its EKU, and evidence that the key
    is on a smart card adds the KDC's own indicator `pkinit-smartcard`, which
    `Krb5Tokens.factorsFor()` and `decideSignIn()` turn into `sc`. The
    inference above stands only while `hardwareTokens.hardwareClaims` is
    `inference`, the default; `evidence` drops it (what P2 switches PIV to).
* **REACHED THROUGH THE KEY SOURCE, BESIDE FAST** (`setKeySource({ ...,
  fast, pkinit })`, `principals.pkinitProvider()`), for #173's reason:
  `krb5_kdc.js`, `krb5_principals.js` and `krb5_service.js` gained no
  require, so the parent project's COPY set is what it was. A process
  without the key source (the parent's in-process jobs) does not offer
  PA-PK-AS-REQ and ignores it as unknown padata. `pki.js` and `crypto.js`
  changed, but required nothing new.
* **THE KDC CERTIFICATE** is a new realm use case, `kdc` — its own Issuing
  CA, because "may answer PKINIT as this realm's KDC" is a power over every
  client that trusts the Root (and the enrollment protocols refuse the `kdc`
  profile for the same reason). `pki.issueKdcKeyPair()` makes one per realm
  per PROCESS on first use, with id-pkinit-KPKdc, digitalSignature and an
  id-pkinit-san of krbtgt/REALM@REALM, the KRB5PrincipalName encoded by the
  codec (the X.509 encoder's `krb5` SAN kind writes a UTF8String, which no
  client reads). The private key lives in that process's memory only; a slot
  per node, pid and thread keeps one process from superseding another's.
* **THE CLIENT'S PATH** is built to the service Root through the realm's own
  Issuing CAs (`pki.describeIssuer()`), because MIT's `FILE:` identity sends
  the leaf alone. Which authority signed the leaf is read off the register
  (`revocation_status.walk()`), so a leaf from another realm, or from a
  non-identity authority, is CLIENT_NOT_TRUSTED although it chains to the
  same Root. Revocation is `localVerdictFor()` under `pki.revocationCheck`.
* **WHAT THE WIRE TAUGHT** (MIT Kerberos 1.22, driven against an in-process
  KDC): PA-PK-AS-REP's `dhInfo [0]` is EXPLICIT, as the RFC's module says. It
  was written IMPLICIT first, and MIT refused it ("ASN.1 length doesn't match
  expected value"). MIT also names the anonymous client in realm
  WELLKNOWN:ANONYMOUS in RFC 8636's partyUInfo, so that is what the KDC
  derives with. RFC 8636 section 8's vectors are reproduced only with the
  server name's type NT-PRINCIPAL, which is what MIT parses `krbtgt/SU.SE`
  as.
* **MOST SECURE BY DEFAULT**:
  * The freshness token is required (`krb5.pkinitRequireFreshness`).
  * RFC 4556's own KDF is refused (`krb5.pkinitLegacyKdf`, with a warning).
  * MODP group 2 is refused, although the RFC makes it a MUST: MIT itself
    defaults to 2048 bits.
  * SHA-1 in a CMS signature or a certificate is refused, with RFC 8636's
    error data.
  * RSA key transport (section 3.2.3.2) is not implemented at all,
    KDC_ERR_PUBLIC_KEY_ENCRYPTION_NOT_SUPPORTED: no forward secrecy.
  * DH keys are never reused.
  * **MS-PKCA's paChecksum2 is checked whenever it is sent** (#2125, ASVS
    5.0.0 11.4.3, rcbj 2026-11-24): `PAChecksum2 ::= SEQUENCE { checksum [0]
    OCTET STRING, algorithmIdentifier [1] AlgorithmIdentifier }`, MS-PKCA
    section 2.2.3, at PKAuthenticator tag [5] — the section says only that
    it "follows the freshness token", and [5] is Heimdal's number and what
    Windows sends. SHA-256/384/512 over the same KDC-REQ-BODY bytes as the
    paChecksum; an unlisted OID, or SHA-1 where `mode.allowsLegacyHashes()`
    is false, is STS-KRB-0260 (79), a mismatch STS-KRB-0261 (41). It is NOT
    skipped when unacceptable: MS-PKCA says a present one "will always be
    validated". `krb5.pkinitRequirePaChecksum2` (off: MIT sends none)
    refuses a request without one, anonymous included (STS-KRB-0262). **The
    SHA-1 paChecksum stays required and checked** — RFC 4556 makes it a
    MUST, and refusing it refuses MIT and Heimdal. There is no PKINIT CLIENT
    in the service; the in-process test's client sends paChecksum2 when
    asked (`tests/kerberos_pkinit.js`).
  * The ticket ends no later than the certificate, and renews no later
    than it either (the review of #897).
  * The AuthPack is spent once across the cluster
    (`krb5.pkinit-authpack`).
* **AD-INITIAL-VERIFIED-CAS** goes into the TGT inside AD-IF-RELEVANT, after
  the indicator's CAMMAC, and the TGS copies it ("any TGS MUST copy").
* **ANONYMOUS PKINIT IS FAST ARMOR AND NOTHING ELSE** (`krb5.anonymousPkinit`,
  `answerAnonymousAsReq()` in `krb5_kdc.js`):
  * only a TGT for this realm is issued;
  * it carries no PAC, no indicator and no AD-INITIAL-VERIFIED-CAS;
  * its session key is KRB-FX-CF2 of the KDC's PA-PKINIT-KX contribution and
    the reply key;
  * `answerTgsReq()` refuses any TGS-REQ presenting an anonymous ticket
    (KDC_ERR_POLICY, `STS-KRB-0198`);
  * `armorFromApReq()` needed no change: an anonymous TGT is a TGT for this
    realm's TGS.
* **A PERSON WITH NO KERBEROS KEYS** (never signed in with a password, or
  keys stale) is refused before pre-authentication with "sign in once"
  (`STS-KRB-0104`), which is wrong for a certificate. With PKINIT on, a
  request that brings NO password is answered for them through
  `principals.certificatePerson()`, a registered record with no keys. One
  that brings a password keeps the old refusal.
* **POST-QUANTUM**, the editor's copy of draft-ietf-kitten-pkinit-pqc.
  Pure ML-KEM-512, ML-KEM-768 and ML-KEM-1024. `id-pkinit-KEMKeyData` is
  `{ id-pkinit 7 }` (`1.3.6.1.5.2.3.7`); `kemInfo` is EXPLICIT `[2]`. The
  reply key is HKDF-SHA-512 over `PkinitKEMSuppPubInfo`, which is not
  sent. RFC 9882 signs the reply when the KDC key is ML-DSA. The default
  `ec-p256` is confidentiality only. Composite KEMs are refused. The
  PA-PK-AS-REQ hint is not sent. No shipping client sends this. The
  AuthPack needs TCP. The bytes may move if the RFC does.

**NOT BUILT**:
* RSA key transport;
* DH key reuse;
* anonymous tickets in the TGS exchange (RFC 8062 section 4.2) and an
  authenticated client asking for an anonymous ticket;
* TD-TRUSTED-CERTIFIERS hints from the client (read and ignored: the KDC has
  one chain);
* `kdcPkId`;
* RSASSA-PSS and EdDSA CMS signatures;
* certificates from any authority but this realm's.

**CODES**: `STS-KRB-0178`–`0198`, `STS-KRB-0264`, `STS-PKI-0219`.
**CONSOLE AND API**: a
PKINIT block on `/admin/kerberos`, `status.pkinit` on `GET /admin-api/kerberos`
(`Krb5Pkinit.policy()`).

**TESTS**:
* `tests/kerberos_pkinit.js` (in process):
  * RFC 8636's vectors and the codec;
  * SPNEGO's reading;
  * a development AS exchange with an EST-enrolled smart-card logon
    certificate, through the reply key and into the TGT (indicators,
    hw-authent, AD-INITIAL-VERIFIED-CAS, lifetime);
  * the refusals: no token, another's certificate, replay, 1024-bit MODP, no
    KDF, no DH, revoked;
  * an ML-KEM-768 exchange, a clientDHNonce on it (STS-KRB-0264), an
    RFC 8636 KDF offered for it, a composite KEM, and an ML-DSA-65 KDC
    key issued beside the cached EC key; an ML-DSA SignedData and
    RFC 9882 Table 1;
  * anonymous PKINIT with PA-PKINIT-KX and the TGS refusal;
  * a product child: password alone refused and the certificate admitted
    for a two-factor person, and a keyless person admitted.
* `tests/protocol/sts_kerberos_pkinit.js` (`local: true`): MIT `kinit -X` and
  `kinit -n` / `-T` against the running service. The tests image installs
  `krb5-pkinit`.

## RC4-HMAC IS DEVELOPMENT MODE'S (#182, 2026-09-23)

RFC 8429 deprecates rc4-hmac (23): its key is the unsalted NT hash and RC4 is
broken. `krb5.enctypes`'s default kept 23 in product, so every krbtgt, service
and person got an RC4 key there. **The default still carries 23**, because a
development KDC exists to exercise an RC4 client (the `rc4only` fixture, the
parent project's `krb5_as_exchange.js`); the setting row marks the ELEMENT
(`onlyWhile: 'usesBrokenAlgorithms'`, `onlyWhileValues` — 23 and the DES,
3DES and rc4-hmac-exp numbers the codec does not implement), and
`common/CLAUDE.md` says how a list is judged. In product:

* **`configuredEtypes()` reads `mode.valueInForce('krb5.enctypes')`**, so a
  product realm's database is BUILT with no 23 (STS-CORE-0106, said once).
* **The read is the guard, not the build.** A realm switched to product holds a
  database built in development — RC4 in its etype lists, RC4 keys in its
  caches — so `principals.etypePermitted(etype)` asks the SAME marker about one
  number, and every place a key is chosen, derived or used asks it:
  `supportedEtypes()` (hence negotiation, ETYPE-INFO2, the FAST cookie key and
  `/admin-api/kerberos/principals`' `database`), the `KDC_ETYPES` getter (hence a person's derived keys,
  a new service key and the keytabs), `longTermKey()` BEFORE its cache (throws,
  so a ticket or a timestamp sealed with RC4 does not open) and
  `retainedKeyFor()`. A person whose sealed record still holds an RC4 key from
  development is re-derived without it at the next verified sign-in, same
  kvno; `keyPairs()` never hands it to the KDC meanwhile.
* **Refusals, each `KDC_ERR_ETYPE_NOSUPP` (14)**: an AS-REQ or TGS-REQ that
  offers ONLY withheld enctypes (`STS-KRB-0156`, with an e-text naming product
  mode — an ordinary mismatch stays 0025/0040); a TGS-REQ whose TGT session
  key or Authenticator subkey is RC4 (`0157` — the subkey is the client's
  choice and would seal the reply); an AP-REQ at the acceptor with an RC4
  session key or initiator subkey (`0158`, in `krb5_service.js`); FAST armor
  whose subkey or ticket session key is RC4 (`0159`, in `krb5_fast.ts`, before
  KRB-FX-CF2 — the armor key takes the subkey's enctype, and `common/crypto.js`
  keeps its RC4 PRF for development).
* **Unaffected, by specification**: [MS-SFU] 2.2.1's PA-FOR-USER checksum is
  HMAC-MD5 at key usage 17 whatever the session key; it is a keyed checksum the
  protocol fixes, not an enctype.

**NO NEW REQUIRE REACHES THE PARENT PROJECT'S COPY SET.** `krb5_kdc.js`,
`krb5_service.js` and `krb5_principals.js` already required `common/mode`;
the checks call `principals.etypePermitted()` and `onlyWithheldEtypes()`.

`tests/mode_rc4_md5.js` (a product child and a development child switched to
product and back, the clients `tests/protocol/krb5_wire.js`'s over an
in-process transport) and `tests/protocol/sts_kerberos_rc4.js` (`local: true`,
over TCP 88 in both modes, and MIT `kinit` with `permitted_enctypes =
rc4-hmac`). `krb5_wire.js` gained `etypes`, `subkeyEtype` and an RC4 PRF for
them.

## THE ACCEPTOR'S KEY IN A BASE INSTALLATION: RANDOM, AND THE SPN FROM COMPOSE (2026-10-12)

**THE GAP.** A `docker compose up` gave a product-mode service whose SPNEGO
sign-in could not work: 88 was not published, the acceptor held
`HTTP/web.example.com` while a browser at `https://localhost:8081` asks for
`HTTP/localhost` (product creates no SPN on demand: `KDC_ERR_S_PRINCIPAL_UNKNOWN`,
STS-KRB-0038), and product refused the published `krb5.servicePassword`
(STS-KRB-0061), so there was no acceptor account at all. It was made to work on
8081 by hand with an override carrying an invented password; rcbj asked for
every piece in the base installation.

**THE KEY IS RANDOM, AND STORED, AS THE KRBTGT'S IS** (the section below).
`mode.generatesAcceptorKey()` (product): where the acceptor's account was refused
ONLY for its password (`passwordRefused` on `ctx.serviceAccount`, set in
`configuredServiceDefinition()`'s two password refusals and nowhere else — an SPN
that is not one is not keyed), `krb5_person_keys.ts` makes the SPN exactly what an
operator's create-service makes — the application entry `<spn>@<REALM>`, a random
key per enctype sealed on it — through the same `createService()`, marked
`info.generated: "acceptor"`, and drops the keytab: nobody asked for one, and a
Rotate on `/admin/kerberos/principals` hands one over. It is made **once for the
cluster** — at startup by `ensureAcceptorKeys()` (from `server.js`, after the
krbtgt keys and before anything forks or binds), under the claim
`krb5.acceptor-create` behind a shared store, or at once where this process is the
store's only writer — and **when the acceptor first asks**, for a trust realm that
turned Kerberos on after the start: `principals.serviceAccount()` asks the key
source's `acceptorKeyMissing()`, a member of the existing key source rather than a
new slot (rule 3e — FAST's and PKINIT's arrangement), which `krb5_principals.js`
calls only when present, so the parent's in-process jobs (which install no
source) are unchanged. No require was added to the COPY closure.

**WHY NOT A PASSWORD THE SEEDER GENERATES INTO `/run/secrets`** (the fallback the
ticket named): a password-derived key is a weaker key than random-to-key, it is a
second secret to deliver and rotate beside the KEK that already seals everything,
and a random stored key is what the KDC already does for every other service
principal and for krbtgt — one mechanism, one console row, one rotation.

**AN OPERATOR'S OWN PASSWORD WINS.** The stored key normally wins over the
configured account (`storedService()`), which would make a password set later a
dead letter. So `serviceKeys()` answers NULL for a key marked `generated:
acceptor` while `principals.acceptorAccount()` says the configured account
exists — the password-built account answers, as before any key was stored — and
the marker survives a Rotate, which is still the service's own key. A key an
operator created is not marked and still wins over a password, as it always did.
`acceptorAccount()` reads the context and not the source, so the two never call
each other round.

**THE SPN COMES FROM COMPOSE, NOT FROM `global.publicBaseUrl`.** Deriving
`HTTP/<publicBaseUrl host>` when `krb5.servicePrincipal` is at its shipped default
was the alternative. It is not the base installation's answer: neither compose
file sets `global.publicBaseUrl` (the service builds its URLs from each request's
`Host`), a request's `Host` must never name a principal the KDC then issues, and
the SPN has to exist at startup, before any request. So `docker-compose.yml` and
`docker-compose-quick.yml` pass `KRB5_SERVICE_PRINCIPAL=${KRB5_SERVICE_PRINCIPAL:-HTTP/localhost}`:
one visible value an operator changes with the host name, read by the existing
setting, with the shipped default and every trust realm's derivation untouched.
The test compose files set nothing and publish nothing.

**WHAT IS TESTED**: `tests/kerberos_acceptor_key.js` — a product child keys
`HTTP/localhost` at startup (sealed, marked, no keytab in the audit), the KDC
issues a ticket for it and the acceptor accepts a real AP-REQ, a second start
makes nothing; a product child with a password of its own makes nothing and a
generated key planted for its SPN is unread; a development child makes nothing.
Failures are STS-KRB-0210 (not made), 0211 (another node's has not arrived),
0212 (the store could not be asked).

## THE KRBTGT KEY: RANDOM IN PRODUCT, STORED, ROTATED (#169, 2026-09-23)

**THE HOLE.** Each trust realm's krbtgt key was derived at startup from
`krb5.krbtgtPassword` at the fixed `krb5.kvno`, never rotated, and kept no previous
version — so one leaked krbtgt key let whoever held it forge TGTs for the realm (a
golden ticket) for as long as the service ran with that setting. rcbj's decisions on
the issue (taken autonomously while away, from the plan's recommendations): the key is
stored on a directory entry reusing the previous-version machinery; product keys it at
random and retires the password there; the schedule is 180 days through a new
`mode.rotatesKerberosKeys()`; the invalidate form emits a Shared Signals event in this
service's own vocabulary.

**WHERE IT LIVES.** The application entry `krbtgt/<REALM>@<REALM>` under
`ou=applications` (kind `kerberos-service` — every identity maps to an entry), in the
SAME sealed `krb5ServiceKeys` / `krb5ServiceKeyInfo` pair a service principal's key
uses, `previous` inside the seal. `krb5_person_keys.ts`'s THE KRBTGT KEY is the
register: `krbtgtKeys()` (the key source member), `createKrbtgtKey()`,
`ensureKrbtgtKey()`, `rotateKrbtgt()`, `krbtgtState()`, `dropPreviousKrbtgtKeys()`.
Five decisions there:

* **RANDOM, NO KEYTAB, EVER.** RFC 3961 random-to-key per enctype the KDC offers. The
  one party that needs the key is this KDC, so no act hands one out; the service
  controls (`create-service`, `rotate-service`) still refuse `krbtgt/*`, and
  `listServices()` leaves the entry out.
* **THE FIRST KEY IS MADE ONCE PER CLUSTER.** `server.js` awaits
  `krb5_krbtgt_rotation.ensureAll()` after the bootstrap and before the request
  workers fork: behind a shared store (postgres) each realm's first key is made under
  the claim `krb5.krbtgt-create`, after catching up, and the claim is given back only
  once the write is flushed — `credentials.bootstrapOnce()`'s shape. A loser that still
  reads nothing is `STS-KRB-0162`; a store that cannot be asked `STS-KRB-0163`. Without
  a shared store `krbtgtKeys()` makes it on the KDC's first request; with one it only
  kicks `ensureKrbtgtKey()` and answers none, so a realm turned on while running is
  refused once rather than keyed twice.
* **ITS WINDOW IS A TGT'S** (`krbtgtTtlSeconds()`): the longer of the ticket and
  renew lifetimes plus the skew — the sign-out horizon's bound — unless
  `krb5.retainedKeyTtlS` names a number. Threaded as an optional `ttlS` through
  `retire()`, `withinBounds()`, `retainedInfo()`, `retainedRows()`,
  `retainedForKdc()` and `dropPrevious()`; every other caller is unchanged.
* **AN UNREADABLE RECORD IS NEVER REWRITTEN** (`STS-KRB-0161`, said once per realm per
  process): the KDC answers as though the realm had no krbtgt. Only "rotate and
  invalidate" replaces it, because it carries nothing of it forward.
* **DEVELOPMENT'S FIRST ROTATION KEEPS THE PASSWORD'S KEY** as the previous version
  (derived through `principals.longTermKey()` on the configured record), so a TGT a
  reader was opening with the published password still works after it.

**IN THE PRINCIPAL DATABASE** (`krb5_principals.js`, no new require): the key source
gained the optional member `krbtgtKeys()` (validated as #173's two are: absent, a
development krbtgt is derived from its password and a product one is absent).
`storedService()` asks it for THIS realm's `krbtgt/<REALM>` — never `krbtgt/<other
realm>` — and builds the principal over the configured record with
`directoryKeys`/`storedServiceKey`, so `ticketKeyFor()` and `retainedKeyFor()` treat it
exactly as a stored service key: a kept kvno opens, any other is 44
(`STS-KRB-0115`). A product krbtgt is REGISTERED with `directoryKeys` and no password
(`ctx.KRBTGT_FROM_PASSWORD` false, captured at build like `SEEDS_DEMO`), and `find()`
answers null for it while no key is stored, so nothing can derive one. The getter
`krbtgtFromPassword` joined the exported ones. **`krb5.krbtgtPassword` carries the
`onlyWhile` marker on `mode.derivesKrbtgtFromPassword()`**: read through
`mode.valueInForce()` in development and not read at all in product.

**FAST ACROSS A ROTATION (#173's armor and cookie).** `krb5_fast.ts`: an armor TGT
sealed under a kept kvno opens through `retainedKeyFor()`; one under a kvno neither
current nor kept is refused `KRB_AP_ERR_BADKEYVER` (44) unarmored, `STS-KRB-0164`,
rather than failing to decrypt. The cookie's EncryptedData now carries the krbtgt kvno
it was sealed under, and `openCookie()` opens it under that version; a dropped version
opens to nothing and the request is refused as answering no challenge this KDC issued —
the clean refusal, after which MIT's client starts again. **#111's sign-out is
untouched**: it is a stamp on the person's principal compared with `authtime`, whatever
key sealed the ticket.

**WHEN — `krb5_krbtgt_rotation.ts`**, a library that registers two scheduler jobs and no
route, built at 23b-iii in `common/protocol_stack.ts` (after `ldap/ldap_server`):
`krb5.krbtgt-rotate` (cluster, realm, hourly, deciding from the key's own age:
`krb5.krbtgtRotationIntervalDays`, never while the kept version's window is open, off in
development, with an interval of 0, with no KDC, and with `krb5.retainedKeyVersions` 0)
and `krb5.krbtgt-rotate-now` (manual only, every mode; `params.invalidate` keeps
nothing and announces `kerberos-tickets-invalidated` through
`ssf.kerberosTicketsInvalidated()`). `decide()` is the pure timing; `requestRotation()`
is what the console and `/admin-api` queue (`STS-ADMIN-0610` without the typed
`invalidate`, `STS-ADMIN-0611` when the scheduler refuses, `STS-KRB-0128` with no KDC);
`rotationView()` is the block `/admin/kerberos`, `/admin/kerberos/principals` and their
API twins draw. Each run's result names the kvno, the last rotation and the next due
time, which is what `/admin/scheduler` shows for it.

**AN ORDINARY ROTATION THAT KEEPS NOTHING IS ANNOUNCED TOO (#245, 2026-09-26).**
With `krb5.retainedKeyVersions` 0 the SCHEDULE is off, but a rotation by hand still
runs, and `retire()` keeps nothing, so every TGT in the realm is refused exactly as
after "rotate and invalidate". Until #245 only `done.invalidated` was announced, so
the same outcome went unannounced. `rotate()` now also announces when the result's
`previousKvno` is not among `retained` (`droppedLiveKey()`; a first key replaces
nothing). It uses the same event, with the new reason `nothing-retained`, so a
receiver can tell the act asked for from the one the setting caused.
`tests/kerberos_krbtgt_rotation.js` F7.

**NO NEW REQUIRE REACHES THE PARENT PROJECT'S COPY SET.** `krb5_kdc.js` changed one
string (`implemented` names the rotation, `notImplementedYet` the trust key), and it and
`krb5_principals.js` gained no require; the register and the rotation module are
reached only through the key source and lazily. A parent in-process job (no key source)
keeps its password-derived development krbtgt exactly as before.

**PQC.** No post-quantum Kerberos enctype is standardised; the strongest registered are
aes256-cts-hmac-sha384-192 (20) and aes256-cts-hmac-sha1-96 (18), and Grover leaves
AES-256 at about 128 bits, so the rotation needs no new enctype. PKINIT's public-key key
agreement is the quantum-exposed part and is #179. `docs/v1.3.x/kerberos.md` says so.

**TESTS.** `tests/kerberos_krbtgt_rotation.js` (three children: product first start —
creation, a TGT across a rotation, the timing, FAST armor and cookie across one, the
count and lifetime bounds, invalidate with the Shared Signals notice, the doors, no key
anywhere; a product restart on the same ldif store and KEK — the key, its kept version
and an old TGT come back; development — the password's krbtgt, a rotation by hand
keeping it, invalidate). `tests/protocol/sts_kerberos_krbtgt_rotation.js`
(`local: true`, a throwaway realm's KDC over MS-KKDCP, both modes: rotate and
invalidate queued on the scheduler, a TGT across them, the scheduler's two jobs, the
console and the API agreeing). Untested: two nodes of a cluster racing the first key
(the claim is `credentials.bootstrapOnce()`'s, and held by `tests/cluster_*` for that
one), and a node reading a krbtgt rotated on another before replication lands (the KDC
catches up with the cluster before an AS-REQ or TGS-REQ in active-active mode, as for a
sign-out).

## WHAT SAMBA'S RAW KERBEROS TESTS AND HEIMDAL'S CLIENT FOUND (#204, #205, 2026-09-26)

`tests/protocol/sts_kerberos_samba.js` runs every module of Samba's
`python/samba/tests/krb5` against a development realm's KDC, and
`tests/protocol/sts_kerberos_heimdal.js` drives Heimdal's client tools through the
`sts_kerberos_*` scenarios (tests/CLAUDE.md, *The Kerberos interoperability
harnesses*). **Every fix is in `krb5_kdc.js`, `krb5_principals.js` or
`krb5_fast.ts`; no vendored file changed and no require was added**, so the parent
project's COPY set is what it was. What they found, and where each lives:

* **THE SALT HINTS FOLLOW THE REQUEST** (`etypeInfo2For(principal, requested)`,
  `saltHints()`). ETYPE-INFO2 in `KDC_ERR_PREAUTH_REQUIRED` and PREAUTH_FAILED
  listed every enctype the principal holds, in the KDC's order, and every client
  takes the FIRST entry — so one that asked for rc4-hmac alone, or aes128 first,
  derived an aes256 key the KDC then refused against the enctype it had negotiated:
  KDC_ERR_PREAUTH_FAILED for a right password. The entries are now the request's
  own enctypes in its order. RFC 4120 section 5.2.7.5 also forbids PA-PW-SALT beside
  a newer enctype (it was in every reply) and section 3.1.3 wants PA-ETYPE-INFO with
  ETYPE-INFO2 for a client that listed none (it was never sent). "Newer" is a LIST of
  what is (`NEWER_ETYPES`), because Samba sends an unregistered number beside RC4 on
  purpose and that number was not "first specified" at any time.
* **THE AS-REP SAYS WHICH KEY SEALED IT**: one PA-ETYPE-INFO2 entry and the client
  key's kvno in the enc-part's EncryptedData (5.2.9: kvno is present under
  long-lasting keys) — outside FAST and OTP, whose reply keys are not long-term.
  rc4-hmac's reply gets no hint, as AD sends none.
* **THREE ENCTYPES, NOT ONE.** The request's etype list chooses the reply key and the
  session key; the TICKET is sealed with the service's strongest key
  (`supportedEtypes(service)[0]`) and the PAC's KDC signature made with the
  krbtgt's. One `etype` did all three, so a client listing rc4-hmac first got a TGT
  sealed under the krbtgt's RC4 key — an offline target chosen by whoever asked.
* **RFC 6806 SECTION 11** (`encPaRepData()`, `withEncPaRep()`): `enc-pa-rep` on
  every issued ticket, and PA-REQ-ENC-PA-REP's checksum over the request AS
  RECEIVED (`REQUEST_BYTES`, hung on the request by `handleMessage()` because the
  codec keeps no copy; the OUTER message under FAST) in the encrypted-pa-data, with
  an empty PA-FX-FAST. MIT's and Heimdal's clients reject a reply whose flag is set
  and checksum absent, so the two halves are one change. The TGS-REP carries it too
  ("any generated KDC reply"), where Windows does not — a documented exception.
* **FAST IN THE TGS EXCHANGE** (`Krb5Fast.openTgsRequest()`, `handleTgsReq()` over
  `answerTgsReq()`): implicit armor, KRB-FX-CF2 of the PA-TGS-REQ Authenticator's
  subkey and the TGT's session key; an explicit armor field opened as in the AS
  exchange (Windows and Heimdal accept it); the req-checksum over the PA-TGS-REQ's
  AP-REQ; the armored request's body and padata replacing the outer ones AFTER the
  PA-TGS-REQ verified against the outer body; a strengthened reply key and a
  KrbFastFinished, which section 5.4.3 makes a MUST in a TGS reply; errors after
  the armor opened armored. **The request is ROUTED by its ticket** (`fastTgsRealm()`)
  — the outer body may name anything, and Samba sends "TEST". `openAsRequest()` was
  split into `armorFromApReq()` and `openFastReq()` for it. New refusal
  `STS-KRB-0165`.
* **HIDE-CLIENT-NAMES** (`hidesClientNames()`, `outerClient()`): the anonymous
  principal in the outer reply and error, the real client in the KrbFastFinished.
  It was refused as an unknown critical option, which section 5.4.2 allows — and
  **Heimdal sets it on every FAST TGS-REQ**, so the moment the TGS exchange gained
  FAST a Heimdal client could get no service ticket at all. Heimdal's `kgetcred`
  found it; the refusal would have been invisible to every MIT-only test.
* **A TGS-REQ MUST PRESENT A TGT** (`STS-KRB-0166`, KRB_AP_ERR_NOT_US) unless it
  RENEWs or VALIDATEs the ticket it presents. The KDC opened any ticket with the key
  of the service it named and issued from it, so a service that had ever received
  somebody's ticket — and so held its session key — could buy tickets to anything
  as them.
* **AD-fx-fast-armor (71) and AD-fx-fast-used (72)** in a TGS-REQ's ticket or
  Authenticator (`authorizationTypes()` looks inside AD-IF-RELEVANT): the first is
  refused (`STS-KRB-0167`), the second without FAST is KRB_AP_ERR_MODIFIED
  (`STS-KRB-0168`), RFC 6113 sections 5.4.1.1 and 5.4.2.
* **USER-TO-USER** (`userToUserKey()`, `STS-KRB-0169`): ENC-TKT-IN-SKEY seals the
  ticket with the additional TGT's session key, no kvno, for that TGT's own client.
  It was ignored and the ticket sealed with the named principal's long-term key.
* **PAC_ATTRIBUTES_INFO AND PAC_REQUESTOR IN TGTs ONLY** (`buildPacFor()`,
  `pacForTarget()`, which trims a carried PAC through the codec's own
  `assemblePac()` before `resignPac()`).

**What stays different, each a documented exception with its reason** in the
job's `EXCEPTIONS` and on #204: MIT's halves of `compatability_tests`; AD's
sAMAccountName resolution (`krbtgt` as a single-component sname); AD's PAC
hardening (a PAC in every TGT, a PAC-less TGT refused); [MS-SFU]'s HMAC-MD5 as the
only PA-FOR-USER checksum; Windows' fixed "Microsoft" FX cookie and its
AS-only PA-REQ-ENC-PA-REP; this KDC's KDC_ERR_PREAUTH_FAILED for armor that is
not a TGT; and a non-ASCII principal name, which the codec decodes as
Latin-1 and encodes as UTF-8 — the fix is the parent's
(rcbj/id-proto-debugger#308). Heimdal has no RFC 6560 OTP client and no MS-KKDCP
transport, so those two halves of #205 are recorded rather than driven.

**The in-process half** is `tests/kerberos_samba_findings.js` (the salt hints, the
AS-REP's hint and kvno, the ticket under the krbtgt's strongest key with
`enc-pa-rep`, NOT_US, the TGT-only PAC buffers), mutation-checked against the
filter, the ticket enctype and the NOT_US refusal each removed — all caught.
`kerberos_fast_otp.js` holds hide-client-names (outer anonymous, inner the client)
and `kerberos_person_keys.js` presents its non-TGT tickets as renewals of
themselves. FAST in the TGS exchange, user-to-user and RFC 6806's checksum are held
by Samba's tests over TCP, which have no in-process client here.

**What these harnesses cannot reach**: Samba's tests that create or read their
accounts in Active Directory (SamDB, DRSUAPI, LSA, SAMR, NETLOGON), and those that
need a computer, server or managed-service account — a sAMAccountName and SPNs
sharing ONE key, which this KDC keys apart. They are thousands of tests (the etype
permutations, as_canonicalization, claims, PKINIT, RODC, authentication policies),
skipped by the driver naming what each needed; the job logs the count per reason.

## CELLS: A KERBEROS REQUEST IS ANSWERED AT HOME (#98, 2026-09-28)

In a service deployed as cells a person is homed in one cell, and everything a
KDC consults about them is there: the long-term keys sealed on their entry, the
disabled flag, the second factor, the PAC's facts, and the sign-out instant —
`signedOutAt` is a field of the `krb5.principals` row, which is CELL-tier
(`persistence/tiers.js`). So a Kerberos request is answered in its client's home
cell, and the request travels rather than the data (#98 §5, D2).

**`krb5_home.ts` does it for MS-KKDCP**, as a `POST /KdcProxy` of its own
registered just before `krb5_kdc.js` is required (require order 14c): it
unframes the KDC-PROXY-MESSAGE, finds the client, relays the whole request to
its home over the inter-cell channel, and calls `next()` for everything else —
after which the KDC's own handler runs unchanged. It sits IN FRONT of the KDC
rather than inside `krb5_kdc.js` so that placement stays a concern of cells
and the KDC knows nothing of them: a single-cell service and every in-process
loader of the KDC run exactly the code they ran before. It requires the codec
and `krb5_principals.js` and edits none of them, and none of them requires it.
(It was first placed here to keep the KDC's require closure, which the parent
project's tests image copied, from growing; that was owed until #1280 and is
history now.)

* **AS-REQ**: the body's `cname`, one component, in the realm's own Kerberos
  realm. A FAST-armored AS-REQ is routed by its OUTER body — the inner cannot be
  read before the armor key — which every client this KDC is tested against
  copies.
* **TGS-REQ: SERVED AT HOME, NOT WHEREVER IT ARRIVES.** The krbtgt key lives on
  an APPLICATION entry (`krbtgt/<REALM>`, #169), the global tier, so every cell
  CAN open a TGT, and `krb5_home.ts` does — only to read its `cname`. It is not
  answered where it arrives because the sign-out instant, the disabled account
  and the PAC's person are the home cell's: a TGT stamped signed out at home
  would be honoured by a cell that never saw the stamp. An S4U2Self request is
  routed by the user it names (PA-FOR-USER, PA-S4U-X509-USER) rather than by
  the service asking.
* **A CLIENT OR USER OF ANOTHER REALM THAT IS SERVED HERE** is routed by that
  realm's name for them (`clientIn()`, #3440), on the bare path, on a realm's
  own `/KdcProxy` and on port 88 alike.
* A ticket of a realm that is not served here, a multi-component name, a service's own ticket, or a
  message that does not decode is the KDC's to answer, where it arrived.

**AND THE RAW SOCKETS ON TCP AND UDP 88 (#588, 2026-10-12).** Until this
date they were the exception: `listen()` handed each message to the KDC's
own answer with no hook in between, so a traveller whose `krb5.conf` names
port 88 and whose packets reached a visiting cell was answered THERE — an
unknown principal in product (their keys are at home), a freshly made one in
development. #317 on the parent project asked for the seam while the KDC was
believed to be the parent's; #585 corrected that reading, and the work moved
here as #588, **which supersedes rcbj/id-proto-debugger#317** (closed
there on 2026-11-17). The seam is two exports of `krb5_kdc.js` and nothing
else in it:

* **`setMessageRouter(fn)`.** `startTcp()` and `startUdp()` call
  `answerFromSocket()`, which awaits `fn(bytes, { transport: 'tcp' | 'udp',
  peer: { address, port } })` before `answerSocketMessage()`. A Buffer — or
  `{ reply, refusal }`, the refusal in the clear because it crossed a process
  or a cell and lost its Symbol (`replyFromResult()`, the worker path's own
  function, puts it back) — is the reply, written by the socket exactly as one
  made here: the TCP length prefix, and on UDP RFC 4120 section 7.2.1's size
  limit, so an oversized RELAYED reply is `KRB_ERR_RESPONSE_TOO_BIG` and the
  client retries over TCP wherever its datagram landed (**rcbj's decision on
  #588**). Null goes on to the KDC here. A throw is logged (`STS-KRB-0206`)
  and the message answered here, as before the seam. **With no router — every
  in-process loader of this file, and single-cell mode — `answerFromSocket()`
  calls `answerSocketMessage()` and nothing else**, byte for byte what the
  sockets did. No realm is passed: the sockets have none, and `routeOf()`
  chooses it from the Kerberos realm name in the bytes, at home as here.
* **`answerMessage(bytes, transport, client)`.** What a socket would answer,
  with no socket: `answerSocketMessage()` (a request worker where there is
  one, else `handleMessage()`) inside the client's audit source. The home
  cell runs it for a relayed message, so it is answered by the same code as
  its own port 88, by the trust realm whose Kerberos name the request carries,
  and every row it causes names the client the visiting cell saw. It never
  asks the router — one hop.

**`krb5_home.ts` fills both from OUTSIDE the closure.** `install(kdc)` is
called by `common/protocol_stack.ts` just after it requires the KDC, with the
KDC — handed in, because `krb5_home` requiring the JavaScript KDC would
register its `/KdcProxy` ahead of 14c's. It registers the inter-cell
operation **`kdc-message`** (`{ message, transport, address, port }`, the
message base64; answered by `answerRelayed()` through `answerMessage()`, the
reply base64 with its refusal; no message is `STS-KRB-0208`) in every mode,
as every module's operations are, and sets the router only when
`cells.isMulti()` (`cells.id` is restart-only). `routeMessage()` makes the
SAME decision as the MS-KKDCP route — `clientOf()`, then the routing index —
so the two doors cannot disagree; what it does not route (a ticket of a realm
that is not served here, a multi-component name, a service's own ticket, a message that does
not decode, a person homed here) is answered where it arrived. A realm's hard
geofence refuses with `KDC_ERR_POLICY` (12) under the serve policy's code; a
home that cannot be reached, or answers nothing, is `KDC_ERR_SVC_UNAVAILABLE`
(29, `STS-KRB-0207`), fail-closed as a relayed MS-KKDCP request is 503 —
answering it here instead would be the exception this closed.

**A TICKET THAT IS SHOWN IN ANOTHER REQUEST IS ASKED ABOUT (#3440).** An
S4U2Proxy's evidence, a user-to-user ticket and the acceptor's AP-REQ name a
person the request is not routed by. `krb5_principals.js` asks
`refusalAtHome()` there, and at the TGS for a request that was not placed;
`install()` fills its slot (`setHomeAsker()`, in several cells only) with
`askHome()`, one call of the operation **`kerberos-client-standing`**, which
`answerStanding()` answers with the functions the home cell's own doors use.
The slot is rule 3e's: a require of `krb5_home.ts` from the principal database
would close a cycle, and a KDC with no cells has nothing to ask.

* The question is the realm that asks, the client's name and realm, the
  ticket's two instants and the PAC's RID; the answer is `yes`, or `no` with
  the KRB-ERROR's number and the error code. Only a peer cell can ask.
* The home is found by key in the routing index, read strictly
  (`homeOf(…, true)`): an index that cannot be read is 29, never "nobody knows
  them". Nothing is asked about a person resident here, about a principal this
  cell holds that is no person's, about a realm another service answers for
  (it has no home cell, and is not refused for it), or in one cell.
* One call for each ticket, within the channel's own timeout, never tried
  again here. A home that cannot be reached, one of an earlier version that
  does not know the question, one that no longer holds the person, and a
  person no cell is known to hold are each 29 (60 at the acceptor),
  `STS-KRB-0207`. **While cells are upgraded one after another that is what a
  person of a cell not upgraded yet is told at these doors**
  (`docs/v1.3.x/cells.md`).
* `/authn/spnego` asks nothing more: the acceptor has asked, and the session
  is started or refused by this cell's own directory.

**`krb5_kdc.js` gained two exports** (and exports `errorReply` and
`answerFromSocket` beside them) **and no require**: the router is
`krb5_home.ts`'s, so a loader that installs none — the parent project's
in-process Kerberos jobs among them — gets the sockets exactly as before.

Tested in process with stubbed routing and channel by `tests/cell_handlers_c.js`
— MS-KKDCP, and since #588 the real TCP and UDP listeners on an ephemeral port
with the operation's own handler behind a stubbed `call()`: relayed and framed,
homed here, a router that throws, the UDP size limit on a relayed reply, an
unreachable home, a geofence, single-cell mode and no router. Over a real
two-cell stack, `tests/protocol/sts_cells_kerberos.js` (`--modes=cells`, TCP).

---

## PAC CLIENT CLAIMS (#493, 2026-10-06)

`PAC_CLIENT_CLAIMS_INFO` ([MS-PAC] 2.11, buffer type 13), written while
`krb5.pacClaims` is on in the realm. rcbj's four decisions on #493: the claims
are the sixth claim set of `common/admin_stats.js`, `kerberos-pac`, with a
per-application override applied to SERVICE tickets; claim ids are
`ad://ext/<name>:<hex>`; roles go as claims and never as extraSids; a claims
set is never compressed. `docs/v1.3.x/kerberos.md`, *PAC claims*, is the user's half.

**THE CODEC IS THE PARENT'S, AS EVER.** The NDR encoder and decoder for
`CLAIMS_SET_METADATA` / `CLAIMS_SET` and the XPRESS Huffman decompressor are in
`krb5_pac.js`, written in the parent project (`feature/pac-claims`) and synced
here byte for byte. No new codec FILE, so `sync-to-mock-sts.sh`'s list and the
parent's `sts/` COPY closure are unchanged. `parsePac()` decodes types 13 and
15; `resignPac()` always carried them (its comment said otherwise) and now
takes `clientClaims` to replace or remove type 13.

**THE KDC SIDE IS `claimsForTicket()` IN `krb5_kdc.js`, AND IT ADDS NO
REQUIRE.** The claims come through `admin_stats.js` (`kerberosPacClaims()`,
`kerberosApplicationPacClaims()`), which this file already required, and
`admin_stats.js` reaches the application by SPN through
`applications.forServicePrincipal()` (a file it already required) and hashes
the claim id with `common/crypto.js` (already loaded by `helpers.js`). So the
four in-process jobs of the parent project owe NOTHING for #493 — and with the
setting off by default, they see no buffer at all.

The shapes, each in the comment above `claimsForTicket()`:

| Ticket | Claims |
|---|---|
| TGT (AS, or a TGS for a krbtgt) | the realm's set for the person, their realm-wide roles under it; never an application's rows |
| AS-REQ straight to a service | the realm's set, then that SPN's application rows |
| service ticket from this realm's TGT | the TGT's claims, decoded out of its PAC (NOT re-evaluated), then the SPN's application rows, winning by claim id |
| S4U2Self | the IMPERSONATED person's realm set, evaluated now (the TGT is the service's), then the rows |
| S4U2Proxy, cross-realm | the arriving buffer byte for byte; merged and replaced only when the target SPN's application has rows |

**Not re-evaluating at the TGS is the issue's rule and it differs from the
rest of this PAC**, whose groups ARE re-read from the principal table per
service ticket (the simplification named above `encodeTicketPart`). A claim
is something a relying party may cache an authorization on; a TGT's claims
staying what they were for its life is AD's behaviour, and a set change
reaches holders as CAEP `token-claims-change` instead (recordTicket() files
`claimSet: 'kerberos-pac'` and the username on a ticket that carries claims).

**Failures cost claims, never tickets**: a value that is not its type drops
that claim (`STS-KRB-0200`), a set over 64 KiB or one that will not encode
drops the buffer (`STS-KRB-0201`, `0202`), an undecodable carried buffer is
treated as none (`STS-KRB-0203`).

**`krb5.pacClaims` IS A PLAIN RUNTIME ROW, NOT `realmRuntime`**, although the
issue body asked for the latter: that marker is for a row restart-only for the
process and settable on a realm, and this one is read per ticket and is
already per realm through the realm layer, like `krb5.pkinit`. The argument
is at the row in `common/config.js`; `tests/config_realm_layer.js`'s list is
unchanged.

**THE TICKED CATALOGUE (#498, 2026-10-06)** reverses #493's "no catalogue
half" (`STS-ADMIN-0848`, retired). The set has the table of standard
attributes the other five have, from `claim_attributes.ts`'s one catalogue and
its `kerberos-pac` selection (nothing ticked by default); rcbj's rules:

* each ticked attribute PRESENT ON THE ENTRY is a claim — never the persona
  the JWT sets fall back to — with id `ad://ext/<attribute>:<hex>` derived by
  `pacClaimId()` from the canonical catalogue spelling, exactly as a row of
  that name; type STRING, every value, source type AD;
* a set ROW and the ROLES claim the KDC writes win over a ticked attribute of
  the same claim id, which then adds nothing;
* it is part of `kerberosPacClaims()` — a TGT's claims — so a service ticket
  gets it through the carry and override rules above, unchanged, and it
  counts toward `PAC_CLAIMS_MAX_BYTES`. An application holds no selection of
  its own for this set.

**THIS FILE CHANGED NOTHING FOR IT.** `admin_stats.js` reads the selection
through the attribute resolver slot's fourth member, `selectedAttributes`
(filled by `claim_attributes.ts`; the require would close rule 2's cycle),
and the entry through the third, so the parent's COPY closure owed nothing
(and since #1280 is owed nothing at all).

Tests: `tests/pac_claims.js` (in process: the rows, a TGT's claims and
signatures, carry versus re-evaluation, the override on one SPN only, a krbtgt
SPN's application ignored, S4U2Self, S4U2Proxy, a cross-realm re-sign byte for
byte; thirteen mutants, all caught; section G is #498's ticked catalogue, eleven more)
and `tests/protocol/sts_kerberos_pac_claims.js`
(over `/KdcProxy` in a throwaway realm, tickets opened with
`create-service` keytabs). The codec's own tests are in the parent's
`tests/krb5_pac_layout.js`.

---

## THE AS-REQ'S RISK, DECIDED AT THE DOOR (#499, 2026-10-06)

rcbj's decision on #499: the KDC assesses the sign-in being made and decides
on that assessment, rather than issuing every TGT and leaving the TGS to
decide on whatever standing another door left. Once an AS-REQ's
pre-authentication verified (and after the password-alone refusal),
`krb5_kdc.js` asks `principals.decideSignIn(cname, realm, { indicators,
pkinit, hardware, method })`; the principal database forwards to the key
source's `decideSignIn()` (`krb5_person_keys.ts`), which calls
`authn.assessSignIn()` — the address is the KDC's ambient audit source, the
same one its `authentication` row names — RECORDS the assessment, which is
then the person's standing for the TGS-REQs that follow, and asks the issuance
gate with no application (`KERBEROS_TICKET`), so only a Deny about risk can
refuse. A refusal is `KDC_ERR_POLICY` (12) with `STS-RISK-0017` for a step-up
(the eText says to use FAST with OTP or PKINIT) or `STS-RISK-0016`; an OTP
meets a second-factor step-up (`acr` `mfa`), a hardware PKINIT key a
security-key one (`amr` `hwk`). Development observes, as everywhere.

**NO NEW REQUIRE REACHES THE PARENT PROJECT'S COPY SET.** `krb5_kdc.js` gained
one call through `principals`, and `krb5_principals.js` one forwarder over the
key source it already holds; `authn`, the risk engine and the gate are
required LAZILY from `krb5_person_keys.ts`, which is outside the closure. A
database with no key source — the parent project's in-process jobs — refuses
nobody, so **nothing is owed to the parent project**.
`tests/risk_decisions.js` M3 holds it over an in-process AS exchange.


---

## SERVICE PRINCIPAL KEYS ON A SCHEDULE: ONLY THIS SERVICE'S OWN (#2220, 2026-11-25)

`krb5.service-key-rotate` (`krb5_krbtgt_rotation.ts`, beside the krbtgt's two
jobs, the same shape) replaces a service principal's key through
`rotateServicePrincipal()` once it is `krb5.serviceKeyRotationIntervalDays`
old — its age from `rotatedAt`, else `createdAt`, so an upgrade does not
rotate every acceptor at once — and never while a retained version is still
inside its window. **ONLY A KEY MADE FOR THIS SERVICE'S OWN ACCEPTOR
(`generated` = `acceptor`) IS ROTATED.** Every other stored service key was
handed out once, as a keytab, to a service this one cannot reach; rotating it
on a timer would leave that service unable to open any new ticket until a
keytab nobody was given was installed. Those are REPORTED as due in the run's
result, and rotating them stays the operator's act, which hands the new
keytab out. `servicesForRotation()` carries the `ownAcceptor` flag rather than
`listServices()`, whose rows are an `/admin-api` answer held to a closed
model. `tests/key_renewal.js` C holds it.

## A ROLE A SERVICE REQUIRES: ITS ENTRY BY EITHER NAME, AT THE TGS AND THE AS (#747, 2026-10-20)

**Until #747 a role required on a Kerberos service's entry was not
enforced.** Every door that makes the entry names it `SPN@REALM` —
`create-service` (`krb5_person_keys.ts`'s `normaliseSpn()`), the TGS's own
sighting (`applications.seen()` at the end of `answerTgsReq()`), the
delegation seeds — while `answerTgsReq()` asked the issuance gate about the
bare SPN, and the PEP's reads of `appRequiredRole` (`requiredRolesOf()`,
`requiresNarrowedRoles()`) have no realm fallback. Only `protocolFactsOf()`
tried both names, so the protocol declaration was read off the entry and
the role requirement never was. `tests/tools/cross_realm_grants.js` wrote
every requirement under both names to get round it.

* **The KDC names the service `SPN@<answering realm>`** and the gate
  resolves it ONCE, in `issuance_gate.js`'s `kerberosEntryOf()`, before
  `protocolFactsOf()` and the decider: the bare SPN's entry if there is
  one, then `SPN@REALM`, else the name as asked. The bare entry being read
  first is what keeps it deciding exactly as before, and it is the order
  `protocolFactsOf()` already used. The registry is the ambient trust
  realm's, so a per-realm KDC (#33) reads its own realm's entries only.
  No require was added here or in the gate (the lazy `./applications`
  require was already `protocolFactsOf()`'s), so the parent's COPY closure
  is unchanged.
* **The AS asks too, for a service ticket asked for there** (`kinit -S`),
  beside the risk decision in `answerAsReq()`: the same question, the same
  refusal (`KDC_ERR_POLICY`, `STS-KRB-0039`). Before, the AS asked nothing
  about roles, on the claim that an AS-REQ is answered with a TGT — true of
  nearly every one, and a way round any service's requirement for the
  rest. A TGT is still not asked about in either exchange.
* **S4U2Self and S4U2Proxy** follow the same resolution of the service's
  name (the service being the requester itself, or the target); the
  cross-realm paths that answer with a referral return before the gate, as
  before. WHOSE role is asked is the next item.
* **UNDER S4U THE SUBJECT IS A SETTING, `krb5.s4uRoleSubject`** (item 2,
  rcbj: "Obey the spec above all else. Short of that, add a flag that can
  check the service or the user."). **THE DEFAULT IS `user`, rcbj's choice
  (2026-10-20), and it is a BEHAVIOUR CHANGE from d6ba88e1**, which asked
  about the requesting service: a front end that held a target's role used
  to get tickets for anybody; now the person must hold it. `service` asks
  about the TGT's cname, the requesting service, as d6ba88e1 did; `user`
  asks about the cname of the ticket being issued — the PA-FOR-USER user, or
  the evidence ticket's client, classic or RBCD — once `resolveS4u()` has
  established it, in a second `gate.check()` just after the S4U referral
  return in `answerTgsReq()` (the first is skipped, `roleAskedOfUser`). A
  user of another realm is asked as the presenter across a trust is
  (`name@REALM`, `crossRealm`, the filtered SIDs, which `resolveS4u()` now
  carries out as `subjectSids`): `s4uRoleSubjectOf()`. Same refusal (12,
  `STS-KRB-0039`), and under `user` the delegation register's row for the
  act records it refused. Per realm, runtime, Global settings tab. An
  ordinary TGS request is untouched.
  **Why a setting: the specifications do not settle it.** [MS-SFU] 3.2.5.1
  and 3.2.5.2 govern only WHETHER the service may impersonate or delegate
  (TrustedToAuthenticationForDelegation, ServicesAllowedToSendForwarded
  TicketsTo; for RBCD an access check of Service 2's
  ServicesAllowedToReceiveForwardedTicketsFrom with a token built "for
  Service 1 from the PAC data in Service 1's TGT", 3.2.5.2.3); the issued
  ticket names the user (3.2.5.1.2, 3.2.5.2.4). RFC 4120 section 1.3 leaves
  authorization to the application server. The closest text, [MS-KILE]
  3.3.5.7's Authentication Policy check ("the PAC of the user and the PAC
  of the armor TGT ... against the AllowedToAuthenticateTo"), is AD's own
  mechanism, and neither document says which "user" that is under S4U. If
  a reader wants to argue a default from it, the words "the PAC of the
  user" lean toward `user`, the default rcbj chose. No require was added
  (`config` was already required); that kept the parent's COPY closure
  unchanged, which was owed until #1280 and is history now.
* `tests/kerberos_service_roles.js` holds all of it: the `SPN@REALM` entry
  refused and issued, the bare entry unchanged and preferred, another
  realm's entry not applying, the AS, and K5 — S4U2Self, classic and RBCD
  S4U2Proxy under unset (= `user`), `user` and `service`, each with the
  role held by only the service and by only the user.

## PORT 88 IS ANSWERED IN A REQUEST WORKER (2026-10-07, rcbj's decision)

**THE RACE.** The KDC answered TCP and UDP 88 in the FRONT process, from the
front's copy of the store, while everything HTTP — a sign-out, a password set,
an authenticator enrolled — is answered by a request worker. Each learns of
the other's writes through the change log. `sts_kerberos_signout` in
single-node: a sign-in's principal row written here, a global logout answered
3 s later by a worker that had not received it, so it stamped nothing
(STS-LOGOUT-0007, "ended 0 of 1") and the old TGT was honoured. The
`catchUpWithWorkers()` of 2026-09-23 covered the other direction (a KDC read
of a worker's write) by making the front process wait, which is the cost
rcbj wants off the main event loop.

**THE CUT** (`krb5_kdc.js`, the block above `answerSocketMessage()`). The
sockets, the TCP length prefix, the datagram and the write of the reply stay
in the front process; each complete message is the request pool's OPERATION
`krb5.message`, LDAP's and SPIFFE's arrangement. A worker runs the SAME
`handleMessage()` — MS-KKDCP has run it in workers since HTTP was dispatched,
so nothing it touches is new to a worker. `runOperation()` puts the message
behind the pool's read barrier, which orders it against the HTTP writes and
reads around it with both ends in workers. **No catch-up remains on the
dispatched path**: the front process waits for nothing, and
`catchUpWithWorkers()` returns at once in a worker (it used to pull the change
log a second time per MS-KKDCP request there, because `pool.size()` answers
the CONFIGURED count in a worker too). It still runs in the front process when
a message is answered there.

* **What crosses**: the bytes (a Buffer, revived by `worker_channel.ts`), the
  client's address as the socket saw it (the PROXY header's, with
  `global.proxyProtocol`), the transport and the port. The worker enters the
  same audit source the socket handlers enter, so every row the message
  causes names the client, and #499's risk assessment reads the same address.
  **No realm crosses**: the sockets pass none, and `routeOf()` chooses it from
  the Kerberos realm name in the bytes.
* **What comes back**: the reply and its REFUSAL, which `errorReply()` hangs
  under a Symbol that a structured clone drops; the front process puts it
  back, so `recordRawRefusal()` writes the transport's row as before.
* **No affinity**: a message carries its own credential.
* **Not dispatched** — no pool module (the parent project's in-process
  copies), `krb5` not in `workers.dispatch`, no worker ready — is answered in
  the front process exactly as before, `catchUpWithWorkers()` included.
* **A worker that fails mid-message is not retried here** (LDAP's rule: it
  may have written — an AuthPack or an OTP step spent, a principal
  registered, a risk assessment recorded). The client is told
  KDC_ERR_SVC_UNAVAILABLE (29), STS-KRB-0204, which MIT and Heimdal read as
  "try again / the next KDC"; a worker answering no bytes is the same error
  with STS-KRB-0205.
* **The worker table is filled only in a worker** (`registerWorkerOperation()`
  at the foot of the file, gated on `STS_REQUEST_WORKER`, idempotent) —
  `spiffe/CLAUDE.md`, *The worker table is filled only in a worker*.

**WHAT THE KDC HOLDS IN PROCESS MEMORY, CHECKED FOR THE MOVE.** Nothing it
needs to agree on across processes:

* the principal database (a persisted per-realm map) and its derived-key
  cache (`krb5.long-term-keys`, a cache, re-derived on a miss);
* FAST's cookie and PKINIT's freshness token — sealed under the krbtgt key,
  opened by any process holding it;
* the OTP step (`authn.totp-step`, a cluster counter), the encrypted
  challenge, the PKINIT AuthPack (`krb5.pkinit-authpack`) and the acceptor's
  Authenticator (`krb5.authenticator`) — cluster claims;
* **the PKINIT KDC certificate** (`pki.issueKdcKeyPair()`) — one per realm per
  process, in that process's memory only, by design (a slot per node, pid and
  thread). Each worker makes its own on its first PKINIT request; a client
  verifies it to the service Root, so which worker answered does not matter;
* `krb5_delegation.ts`'s `seeded` set — which realms' DEVELOPMENT fixture
  rules this process has written; idempotent;
* **`admin_stats`' per-process records** (`recordTicket()`,
  `recordAuthentication()`): a port-88 sign-in is now recorded in the worker
  that answered it, as an MS-KKDCP one always was. `admin_stats.users` is one
  of the three stores that do not fan in (`common/CLAUDE.md`), so a console
  page drawn by another process under-reports it; the audit log and the
  principal row are the durable record.

**THE PARENT PROJECT'S COPY CLOSURE OWES NOTHING.** `request_pool.js` was
already required lazily here (`catchUpWithWorkers()`), and `request_worker`
is required only when `STS_REQUEST_WORKER` is set, which the parent's
in-process jobs never set; both requires are guarded.

**CELLS (#98, #588).** Both sockets call `answerFromSocket()`, which asks
the message router (*Cells*, above) before `answerSocketMessage()`; a
message relayed from another cell reaches `answerSocketMessage()` through
`answerMessage()`, so it is dispatched to a worker at home exactly as one
arriving on home's own port 88.

Tests: `tests/kdc_broker_operations.js` sections 1 to 5 (the real pool with a
stub worker thread, the two fallbacks, a dying worker, the table, a whole AS
exchange through the table function with the address on the authentication
row, and no catch-up in a worker); seven mutants, all caught.

## The demonstration left the runtime (#595, 2026-10-12)

rcbj's decision 1 on #591: the click-through demonstrations move to the
development-only companion, and the runtime ships none of them. For this
family that was `/spnego`, `/spnego/protected` (#583's pages with them),
`/krb5/service` and the protected service's TCP socket on `krb5.servicePort`
— all development only since #585 — and `/krb5/principals`, deleted rather
than moved.

* **WHAT STAYS.** `krb5_service.js` is the acceptor `/authn/spnego` uses
  (through `spnego_exchange.js`), with its replay cache and every `STS-KRB`
  code `accept()` names; it lost its route, `startTcp()`, `listen()`,
  `SERVICE_PORT` and the `lastExchange` view (`acceptRaw` is now the same
  function as `accept`, kept for its in-process callers). `spnego.js` keeps
  the sign-in's `page()` and `checksTable()` and registers nothing.
  `spnego_exchange.js` keeps `supported` and `wantMic` for the in-process
  tests. `mutualOff` is one of those, and since #896
  `GET /authn/spnego?mutual=off` passes it where the test controls are open:
  the ticket is accepted, the AP-REP is withheld, and no session is started.
  Product answers 403 (STS-KRB-0258) before the ticket is accepted.
* **WHAT WENT.** `krb5.servicePort` (the row, the env files, `SETTING_HOMES`
  needed nothing), its listener row, the `tcp://` row on the Kerberos page,
  the `/krb5` and `/spnego` placements and hosted prefixes, `server.js`'s
  `krb5Service.listen()` and banner lines, the `krb5Service` socket handle in
  `protocol_stack.ts`, and the retired codes `STS-KRB-0078`–`0081` (the TCP
  socket), `0096` (the page's 500) and `0209` (the pages' module).
* **`/krb5/principals` IS `GET /admin-api/kerberos/principals`.** The rows it
  listed are `database` there (`principals.describeAll()`: name, name type,
  salt, enctypes, kvno, flags — never a password), paged by `databasePage`,
  with `fixtureAccounts` and `realmsServed` beside it, and Directory →
  Kerberos principals draws them. The two development passwords are not in
  it: they are the settings `krb5.userPassword` and
  `krb5.autoServicePassword`, which `sts_kerberos_samba.js` already read.
* **THE COMPANION'S DEMONSTRATION** (`companion/demo_kerberos.js`,
  `companion/CLAUDE.md` argues it) is a Kerberos service of its own: a
  principal `HTTP/<its host>` made by `create-service` (or `rotate-service`
  after a restart), its keytab in a file only it reads, and MIT Kerberos's
  `gss_accept_sec_context()` as the acceptor — so this KDC is exercised by an
  acceptor it did not write. It serves `/spnego`, `/spnego/protected`,
  `/krb5/service` and the TCP service on 8888, without the knobs and the
  per-check table, which were properties of this service's acceptor.

**WHAT THE PARENT PROJECT OWED, WITH ITS `sts/` PIN BUMP (history; its business since #1280).** No COPY line:
nothing was added to the closure. But it loads `krb5_kdc.js`,
`krb5_service.js` and `spnego.js` in process and drove the removed routes:

* `tests/krb5_spnego_http.js` — in process: requires `spnego.js` and asks
  `/spnego/protected`, which is gone (404). It drives
  `spnego_exchange.negotiate()` itself over an express app of its own (the
  `door` and the three options stay), or moves to `/authn/spnego`; the
  `KRB5_SERVICE_PORT` it sets is ignored.
* `tests/krb5_tgs_ap.js` — in process: `serviceModule.listen(0)` and
  `KRB5_SERVICE_PORT`. `listen()` is gone and the require succeeds, so the
  job dies at that call; it drives `accept()` / `acceptRaw()` directly (both
  remain), or the companion's TCP 8888.
* `tests/krb5_mit_client.js` — `/krb5/principals` (the reachability probe and
  the account policy) → `GET /admin-api/kerberos/principals`; its
  `curl --negotiate` against `/spnego/protected` (and the "door closed" case)
  → the companion's `/spnego/protected`, with the companion's own SPN.
* `tests/kerberos_spnego_page.js` and `tests/kerberos_tgs_ap_page.js` — the
  debugger's SPNEGO and AP panes: `/krb5/principals`, `/spnego?format=json`,
  `/spnego/protected`, `/krb5/service` and `KRB5_SERVICE_PORT` 8888 → the
  companion's `/spnego`, `/spnego/protected`, `/krb5/service` and TCP 8888.
* `tests/api_krb5_relay.js` and the debugger api's `krb5ServicePorts`
  (127.0.0.1:8888) — the relay's target is the companion's host.
* `local-run-tests.sh`'s `KRB5_SPNEGO_URL`, `tests/embedded_deployment.js`'s
  `krb5SpnegoUrlDefault`, and the debugger client's Kerberos AP pane
  (`client/public/kerberos_ap.html`, port 8888) and SPNEGO prefill
  (`client/src/spnego.js`) — the companion's `/spnego/protected` and TCP 8888.
* `tests/random_username.js` (vendored here, not `local`) parses
  `/krb5/principals`; it must read `GET /admin-api/kerberos/principals`
  (`accountPolicy`, `database`).

## NT-ENTERPRISE NAMES: A UPN IS A PERSON, AND THE REPLY NAMES THEM (#2705, 2026-12-19)

**An enterprise name (RFC 6806 section 5) is one component, `user@suffix`,
and the KDC resolves it to the person it names before anything reads it as
a username**: in the AS-REQ (`answerAsReq()`, right after the anonymous
branch), in PA-FOR-USER and PA-S4U-X509-USER (`resolveS4u()`, after the
checksum, which covers the name AS SENT), and for a cell's routing
(`krb5_home.ts`'s `personName()`). MIT's `kvno -U` parses its argument with
`KRB5_PRINCIPAL_PARSE_ENTERPRISE`, so `kvno -U bob@REALM` arrives as the
component `bob@REALM` (and `kvno -U bob` as `bob`, type 10). Until #2705,
development created an account of that name, which no policy let anyone
impersonate, so the S4U2Proxy after it failed on non-forwardable evidence.

* **ONE RESOLVER, `krb5_principals.js`'s `resolveEnterpriseName()`**, whose
  header has the order: the username itself (#3349, the next section),
  userPrincipalName (ignoring case), the implicit UPN
  (`<username>@` this Kerberos realm or the trust realm's DNS domain, a
  person there), mail, a suffix a trust routes (`routeHost()`) as a
  referral, and this realm's own suffix as the user part. A step naming two
  people REFUSES (`STS-KRB-0274`, KDC_ERR_PRINCIPAL_NOT_UNIQUE) rather than
  falling through; nobody is `STS-KRB-0273`; a directory that threw is
  `STS-KRB-0275`, and so is a UPN index that is not complete yet: not known yet
  is not "nobody". The lookups are the key source's
  `peopleNamed()`, over the directory hook `ldap/ldap_server.js` gives
  `krb5_person_keys.ts`, which asks `certificateBindingHolders()` — the answer a
  certificate's UPN and address get at sign-in. A UPN is not asked until the
  index backfill has given every entry its `upn:` key
  (`common/certificate_binding.ts`'s reason).
* **THE CANONICAL NAME IS WHAT IS ANSWERED.** The AS exchange goes on as the
  resolved person, over a COPY of the request that carries `REQUEST_BYTES`
  and `raw`, so FAST's and PKINIT's checksums are over what was sent. MIT
  accepts a changed cname for an enterprise request whether or not it set
  `canonicalize` (`verify_as_reply()`'s `canon_req`). In S4U2Self the
  ticket names the person, and the reply's PA-S4U-X509-USER is RE-ENCODED
  with the canonical cname and realm (`Krb5Delegation.withUser()`; the
  nonce, certificate and options are the request's bytes): MIT's
  `verify_s4u2self_reply()` takes that name as the user and then requires
  the ticket's client to be it. MIT's own KDC echoes the request's name and
  issues the ticket in it; this one answers the person, because its
  database holds no principal under a UPN.
* **A ROUTED SUFFIX**: an AS-REQ is answered KDC_ERR_WRONG_REALM with the
  partner in `crealm` (RFC 6806 section 4, `STS-KRB-0276`), which MIT's
  `k5_identify_realm()` follows before `kvno -U`. S4U2Self takes the partner
  as the user's realm, and `crossRealmSelf()` refers it outbound.
  **NOT DONE**: step 4 (HOME), when the referral TGT comes back carrying the
  user's PAC, still compares the PAC's name with PA-FOR-USER's. A client
  that sends the enterprise name again there, rather than the canonical
  name the partner answered, is not recognised as carrying the user.

`tests/kerberos_enterprise_names.js` covers all of it in process, twelve
concurrent requests included; `tests/protocol/sts_kerberos_delegation.js`
5h–5j drive MIT's `kvno -U person@REALM` and `kvno -U <mail>` over TCP.

## A USERNAME THAT HOLDS AN '@' (#3349, 2026-12-24)

**A username may be an address, and is keyed and answered like any other.**
Until #3349 `krb5_person_keys.ts`'s `personNameProblem()` refused the
character, so in product those people had no keys and were said not to exist.
RFC 4120 gives an `@` inside a component no meaning; what it can do is make
one text two people's name. `krb5_principals.js`'s `userNameRefusal()` is the
one place that decides it, and its header argues each case:

* **An ordinary name is the username and nothing else.** It is refused
  (`STS-KRB-0282`, KDC_ERR_PRINCIPAL_NOT_UNIQUE) only beside the person whose
  implicit UPN it is, because a service that prints a principal could not
  tell the two apart.
* **An enterprise name** asks for the username first, and is refused where
  another person has it as `userPrincipalName` too.
* **A suffix that is a trusted realm's name** is refused for both, whether or
  not anybody has the name. IGNORING CASE, and it is the one comparison of a
  realm here that does (`Krb5Trusts.partnerNamed()`), because the directory
  finds a username ignoring case. The rest stay exact.
* **A mail refuses nobody.** An address somebody can write must not end
  another person's sign-in, and it gains them neither the name nor the key.

**The first holder keeps the name.** `namesWrittenAlike()` says which other
user names are written like one as a principal here, and the directory's
`principalNamesake()` refuses a NEW name beside a person who has one of them
(STS-LDAP-0312; `ldap/CLAUDE.md` has the doors). A realm with no KDC refuses
nothing, so a pair can still exist, and the next paragraph is for it.

**Kerberos keys are kept only under a person's own username, as the directory
spells it** (#3419): `krb5_person_keys.ts`'s `keyName()`, which every
derivation and keytab goes through, and `personKeys()`, which answers for that
name.

**Kerberos tickets are only under a person's own username too** (#3419):
`krb5_principals.js`'s `ticketNameRefusal()` asks the directory whose the
client's name is (`nameStanding()`), at the TGS and a renewal, for S4U2Proxy's
evidence, for a user-to-user ticket and at the acceptor. A new place that takes
a ticket asks it as well. The ticket is held to the person's entry too
(`isHolders()`): by the RID in its PAC, or without a PAC by when it was issued.
A realm that is served here is asked in its own context, whichever realm the
ticket came to. A service, a principal of a realm that is not served here and a
name with no person's record are not asked about.

**A directory that cannot be read refuses with KDC_ERR_SVC_UNAVAILABLE (29)**,
recorded as `STS-KRB-0272`, here and in `accountRefusal()`, which asks whether
an account is disabled: a client that nothing is known about is not called
revoked or unknown.

**A principal's record merges in the store** (`mergeRecords()`, the store's
`mergeRow`, so a compare and set): the copy with the entry's present RID stays,
the sign-outs are the later of both.

**`userNameRefusal()` is asked at each request**, before the
account is read or (in development) made: `answerAsReq()`, which PKINIT comes
through too, `resolveS4u()`, `crossRealmSelf()` and `mintTicket()`. A new
place that issues for a named person asks it as well. A name without an `@`
costs nothing; one with costs a read of the trust register and at most three
indexed lookups. A lookup that fails is `STS-KRB-0275`, never "unique".

**`personNameProblem()` says only what may have KEYS.** Whether a person is
disabled and whether they need a second factor are asked for every name. A
refusal for the characters (`STS-KRB-0283`) is decided before anybody is
looked up, so it may say why; the refusal for nobody (`STS-KRB-0103`) says
"spelled exactly so", which is true of a name that differs only in case as
well. The log line for either refusal of a name with an `@` is once a minute
(`common/log_interval.ts`); each refusal still carries its code.

`tests/kerberos_address_names.js` drives all of it in both modes.

## A TICKET AS A WS-TRUST OR TOKEN-EXCHANGE TOKEN (#658, 2026-11-03)

**`krb5_tokens.ts` is the one place either protocol touches Kerberos.** It
covers the Kerberos Token Profile 1.1's six AP-REQ forms, accepting and
issuing; WS-Trust and the token endpoint read seats and speak their own
errors. It requires only `common/` modules at load and every module of this
directory lazily: `krb5_kdc.js` registers `/KdcProxy` when required, and
WS-Trust (7) and `oauth2` (9) are required before it (15).

* **ACCEPTING is `accept()`, unchanged**, with `record: false`, so only a
  ticket for the acceptor's own SPN is a token. `krb5_service.js` now returns
  the decrypted ticket's facts (`ticket`: cname, times, flags, authorization
  data, sname) on both success results. No require was added. The library
  reads the PAC's S4U_DELEGATION_INFO and the FORWARDED flag off them and
  reports the shape; the callers decide.
* **ISSUING is `krb5_kdc.js`'s `mintTicket()`**: a ticket sealed with the
  realm's keys and `buildPacFor()`, for a subject and a service the caller has
  already decided on. It runs no AS or TGS exchange and decides no policy.
  PRE-AUTHENT is not set (no AS exchange verified anything). FORWARDABLE is set
  only when asked, never for a protected person; OK-AS-DELEGATE comes from
  `krb5TrustedForDelegation`. S4U_DELEGATION_INFO is written when the caller
  names a chain. A `krbtgt/<other realm>` service is a referral: its PAC is
  signed with the trust key, as `issueReferral()` signs one. A foreign subject
  needs the PAC their own token carried (`STS-KRB-0248`). Codes
  `STS-KRB-0244`–`0248`. No require was added.
* **ACROSS A TRUST (D8)** the library is the CLIENT. It mints the subject's
  referral TGT toward the next hop, then sends real TGS-REQs through
  `handleMessage()`, so every hop's KDC applies its own trust record. Only a
  realm a trust realm of this process serves is reachable (`STS-KRB-0252`):
  no trust record carries a KDC's address, and none is dialled.
* **A FORWARDED TGT IN AN ISSUED TOKEN (D7)** is a `mintTicket()` of
  `krbtgt/<realm>` with FORWARDED, wrapped in a KRB-CRED under the
  Authenticator's subkey at key usage 14, in the 0x8003 checksum with
  GSS_C_DELEG_FLAG.
* **`factorsFor()` MOVED HERE** from `spnego_authn.ts`, which now asks it: a
  Kerberos token's `amr` / `acr` is read exactly as a SPNEGO ticket's.

**`krb5_kdc.js` and `krb5_service.js` gained code and no require**;
`krb5_tokens.ts` is reached only from WS-Trust and the token endpoint. (That
kept the parent project's COPY closure unchanged, an obligation until #1280;
history now.)

`tests/kerberos_tokens.js` holds it in process (W, D, O, X, S, R), and
`tests/protocol/sts_kerberos_tokens.js` over TCP 88. The interop jobs (MIT
`kvno`, Samba) were not extended to present a token to WS-Trust.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`KerberosProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.

## WHOSE A PKINIT CERTIFICATE IS (2026-12-22)

`krb5_pkinit.ts`'s `binding()` compares an id-pkinit-san component by
component: joined with a slash, the two components `a`, `b` and the one
component `a/b` read the same. **A lookup that FAILS refuses**
(`STS-KRB-0278`) rather than falling back on the SAN, since what it would have
answered may be another person. A SignedData with certificates and no
signature is refused `STS-KRB-0181` instead of throwing.
