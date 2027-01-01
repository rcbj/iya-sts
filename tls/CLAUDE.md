# tls/

TLS and mutual TLS. **This directory owned two HTTPS listeners of its own — 8443
(`tls.port`) and 9443 (`tls.mutualPort`) — and since 2026-09-16 it owns no socket
at all.** Both were deleted and both settings went with them. One file, and it is
still the source of the certificate and key that THREE sockets in this process
present, and the only place this service decides whose client certificate
verifies.

## WHAT THIS MODULE IS NOW (2026-09-16)

A LIBRARY with six routes on the main app. Nothing here binds anything.

* **The certificate and key.** `serverCertificate()` is generated at require
  time, certified under this service's own Root by `common/pki.js` afterwards,
  and PRESENTED BY THREE SOCKETS THIS MODULE DOES NOT OWN: the main port, bound
  as HTTPS from `listen()` in `server.js` when `global.https` is set (which
  `oauth2.rfc9700` does by default); the directory's LDAPS listener on 636; and
  the embedded debugger's listener. So one anchor covers all three and a caller
  trusts this service once per start rather than three times. The LDAPS half is
  what makes `ldap_server.js` require this module, and therefore what fixes
  their order in `common/protocol_stack.ts` (rule 6); the other two need no
  require order, because `server.js` and `debugger_server.js` already have this
  module in hand by the time they listen. The private key crosses a module boundary and no
  network one: it is held in memory, written down only as this node's sealed
  row of `tls.listenerKeys` where minted state persists (*THE LISTENER KEY IS
  KEPT PER NODE*, below), and `GET /tls/server-certificate` publishes the
  certificate alone.
* **The client truststore.** The anchors every listener in this process verifies
  a CLIENT certificate against — one array, applied to whatever registered
  through `trustClientCertificatesOn()`. It starts EMPTY, and every section
  below about it is unchanged by the deletion.
* **The sighting.** `observeConnectionsOn()`, which `server.js` installs on the
  main port — and since #201 the first thing it does with a connection whose
  chain OpenSSL verified is `holdToPathRules()`: that chain, held to
  `pki.pathRuleProblem()` (`pki.peerChainProblem()`), and reported UNVERIFIED —
  `authorized` false, `authorizationError` naming the rule, `STS-PKI-0198` logged
  — where it breaks them. x509-limbo found OpenSSL accepting such chains (a
  malformed name under a name constraint among them). It runs on
  `secureConnection`, a turn before node's HTTP server parses the first request,
  so every reader of `socket.authorized` — sign-in, RFC 8705, the XACML gate,
  SCIM, the request pool's forwarded flag — sees the answer. A demoted
  certificate still binds a token, as any unverified one does (RFC 8705 section
  3). **Since #1360 it asks the door's `holdPeer('tls-client', …)`** with the
  DEFAULT realm's rows, which out of force is the path rules alone; under
  paranoid PKI mode the hold adds the leaf's fields and the resumed verdict, and
  a throw inside it demotes rather than leaving OpenSSL's answer.
  `common/CLAUDE.md` (3dd, *Phase 1*) has the hold's shapes on each listener.
* **The JA4 reader** (`client_hello.ts`, #62 P0) — see *THE CLIENT'S JA4
  FINGERPRINT*, below.
* **Two routes**, both on the main app and visible to
  `GET /admin/sts-metadata`: `GET /tls/sign-in` and
  `GET /tls/server-certificate`. The other four went with #597 (below), and
  `connectionView()` is Monitoring → TLS connection's view.
* **`listen()` and `close()` are KEPT.** `server.js` and three tests call them,
  and a socket owner that stops owning a socket should not change the shape of
  its module on the same day. `close()` is a no-op. `listen()` binds nothing and
  reports no ports, but is still a startup step: it restores the stored trust
  anchors (`reloadStoredAnchors()`) and re-applies the secure context to every
  registered listener, which is what it did last before binding. `ports()`
  answers `{ main }`, because every caller ever
  wanted one thing from it — where do I send a client certificate.

**There is no metadata blind spot here any more, and that is worth saying
because this file used to be the example of one.** `GET /admin/sts-metadata`
walks the Express router, so it could never see 8443 or 9443, and this module's
rows there were the plain-HTTP views with the listeners described in their text.
Everything this module now answers is a route on the router the page walks.

## A CLIENT REFUSING OUR CERTIFICATE IS NOT "THE HANDSHAKE ITSELF" (2026-09-26, #225)

The main port's `tlsClientError` handler said *"this is the handshake itself
rather than a certificate being refused"* for EVERY failure. rcbj's Chrome,
which did not trust the service Root, filled the log with it. But
`ssl3_read_bytes … alert … SSL alert number 46` means this service RECEIVED
the alert: the CLIENT refused this service's certificate. The sentence sent
the diagnosis the wrong way.

`handshakeFailureOf()` now reads the alert the peer sent (node's
`ERR_SSL_*_ALERT_*` code, or OpenSSL's alert number on a read). The
certificate alerts (42–46, 48) are logged under `STS-TLS-0034`, naming the
alert and where to get the Root. Everything else keeps `STS-TLS-0021`.

**node's own TLS client never produces this:** it verifies AFTER the
handshake and drops the socket, which the server sees as "socket hang up"
(the health-check path, debug only). Browsers and OpenSSL refuse DURING the
handshake and send the alert, which is why `tests/tls_handshake_alerts.js`
drives `openssl s_client`, and against an UNRELATED CA file, because OpenSSL
will not even connect with an empty one.

## What moved, what was replaced and what was lost

`common/config.js`'s removal note and the block above `observeConnectionsOn()`
in `tls_server.js` carry the argument; this is the index.

| What 8443 / 9443 did | Where it is now |
|---|---|
| Asked every connection for a client certificate and required none | **The main port already did this** — `server.js` binds it `requestCert: true, rejectUnauthorized: false`. 8443 was a second socket with the same posture as the one every other protocol answers on, and a deployment paid for three HTTPS ports to get two behaviours. |
| Recorded the sighting on `secureConnection` | `observeConnectionsOn()`, installed by `server.js` on the main port. **This is a FIX and not a move**: the main port is where every certificate that authenticates a client, a remote PEP or a SCIM caller actually arrives, and it recorded nothing, so `/admin/tls` looked quiet while they came in. |
| Started a session for a verified certificate | **`GET /tls/sign-in`**, same `startCertificateSession()` and the same order of refusals. |
| Logged a failed handshake | `observeConnectionsOn()`'s `tlsClientError` handler, on the main port. |
| Reported the connection back — `/tls/whoami` and its HTML page | **DELETED, WITH NO SUCCESSOR HERE.** It was the two listeners' whole content, it is a debugging surface rather than a protocol, and it is being taken up in a separate project. Nothing in this repository answers it and nothing should be pointed at a replacement. |
| Refused an unverified client certificate AT THE HANDSHAKE (9443) | **NOTHING, DELIBERATELY.** Refusing at the handshake is a property of a SOCKET, and this socket carries every other protocol in the service: `rejectUnauthorized: true` on the main port would refuse every caller that presents no certificate, which is almost all of them. A certificate that does not verify is refused WHERE IT IS USED — RFC 8705 client authentication at the token endpoint, `/xacml`, `/scim/v2`, and `/tls/sign-in`. That is the same answer arriving one layer up, and what is lost with it is the one thing reaching 9443 proved: that the certificate was acceptable before any handler ran. |

Four error codes were retired with the sockets: `STS-TLS-0022`, `STS-TLS-0025`,
`STS-TLS-0031` and `STS-CORE-0032`. A code is never renumbered or reused.

## A VERIFIED CLIENT CERTIFICATE IS A SIGN-IN, AND IT IS NOW A ROUTE (2026-09-16)

`GET /tls/sign-in` on the main port. It replaces a sign-in that was a SIDE
EFFECT of reaching 8443 or 9443 at all — the deleted handler started a session
for whatever verified, and every page load did it again — and being a route is
better than what it replaced, because a sign-in that happens because somebody
loaded a diagnostic page is a sign-in nobody asked for.

* **THE CLIENT DECIDES WHETHER TO PRESENT A CERTIFICATE.** The main port asks
  every connection for one and requires none, so a browser or a `curl` that has
  one sends it and a caller that has none is simply not signed in — the route
  says so in as many words rather than refusing.
* **Everything it decides is `startCertificateSession()`'s**, unchanged from
  when the listeners called it: revocation first, then the identity gate, then
  an application's certificate refused as a sign-in (it is an RFC 8705 client
  credential), then the session in the certificate's own realm.
* **It answers JSON**, with `signedIn`, the session, whether a certificate was
  presented and verified, the thumbprint the token endpoint would bind a token
  to, and the revocation verdict. One request answers *is my certificate
  arriving, and as what*.
* **It is behind the cluster barrier**, for the reason the deleted handler was:
  it STARTS A SESSION, and in active-active mode an answer sent before the
  session committed left a sign-out on another node unable to see it.

**Client certificates are still shared by every trust realm** at the socket,
because a socket has no path to put a segment in and — unlike the directory — no
name inside it to put one in either. `realmSupport()` is the index, and both
`/admin/realms` and `GET /realms` render it. What is per realm is the SESSION:
`inCertificateRealm()` starts it in the realm of the authority that signed the
leaf.

## The truststore reaches the MAIN listener too, since 2026-09-06

The runtime truststore door (`POST /tls/trust` then; `POST
/admin-api/tls/trust/add` and `/admin/tls/trust` since #597) filled the client
truststore for 8443 and 9443. It fills it for the main HTTPS port as well since
that day, and that is one function
(`trustClientCertificatesOn()`) plus one registration in `server.js`. **Since
2026-09-16 the main port is the only listener that reads it that anybody
presents a client certificate to**, the two it was written for having been
deleted — which makes the registration the whole mechanism rather than an
extension of one.

**WHY IT DID NOT BEFORE, AND WHY THAT STOPPED BEING RIGHT.** The main port has
always been `requestCert: true, rejectUnauthorized: false` — asked for, never
required — because RFC 8705 certificate-bound tokens need a certificate to be
ASKED for there, and section 3 binds to the certificate rather than to anybody's
opinion of it. With no `ca` passed, `socket.authorized` was false for every
client certificate ever presented on that port, and reading it would have been
reading a constant. That cost nothing while token binding was the only reader.

It stopped being right when the remote XACML PEP arrived. That caller has to be
RECOGNISED — its DN resolved to a directory entry, a group and a role — and
recognition is precisely what an unverified certificate cannot support: a DN
read off a certificate that chains to nothing is a name the caller chose for
itself.

**THE POSTURE ON THAT PORT IS UNCHANGED.** A certificate that chains to nothing
still completes the handshake and still binds a token. What the truststore adds
is that a certificate which DOES chain is now known to, and
`oauth-oidc/mtls.js`'s `peerVerified()` is where the two are told apart —
carrying node's own `authorizationError` out whole, because that string is what
tells somebody which of a dozen things went wrong.

Every registered listener shares one anchor list, so a single truststore add
covers all of them and `clearAnchors()` empties all of them. A listener created
outside this module registers rather than being required, for the ordinary
reason: `server.js` requires this module, so this module cannot require it back.
**Since the deletion every listener is one created outside this module**, which
is why that function is not a convenience.


## The serial number is random, and a constant one was a browser-only bug

The self-signed certificate this module mints is regenerated at every start, its
subject never varies (`CN=localhost, O=iya-sts`; `O=sts` before #1294), and it
is the one a PERSON is asked to trust in a browser. Its serial was the constant
`'03'` until 2026-09-01 — chosen so that two of this service's certificates
could be told apart in a packet capture — and NSS files a certificate under
**(issuer, serial)**. So the second start of this service produced a different
key under a pair Firefox had already seen, and Firefox refused the port
outright:

```
SEC_ERROR_REUSED_ISSUER_AND_SERIAL
```

**That is a database conflict and not a trust warning**, which is what made it
worth writing down: there is no "accept the risk" past it, the message says
nothing about this service, and it appears only in a browser (curl and Chrome
keep no such index), only after a restart, and only once an earlier copy has
been trusted. Two of these processes running at once — a mock beside a test
stack — collide the same way with no restart at all.

The serial is now 128 bits of randomness with the caller's byte in FRONT of it,
so `03…` still says which of this service's certificates a capture is looking
at. `certificateSerial()` in `common/crypto.js` is where that is argued, and it
is the same 128-bit serial `common/crypto_impl/x509.js` has always minted for a
SPIFFE SVID. The signing key's certificate (`'02'`, `common/helpers.js`) and
the ML-DSA one (`'04'`, below) were changed with it — neither is met in a
browser, so neither showed the failure, and leaving them constant would have
left the same trap for whichever socket a browser reached next.

## The certificate can be one somebody else issued

`tls.certificateFile` and `tls.keyFile` (`STS_TLS_CERT_FILE` / `STS_TLS_KEY_FILE`)
make this service serve a certificate it was given instead of the self-signed one it
issues at startup. Both or neither: one alone is refused at startup by name, because
a certificate and a key that do not go together fail inside the handshake with a
message about neither of them. A mismatched key and an unparseable file are refused
there too, for the same reason.

**Why it exists is arithmetic about a person, not about TLS.** Self-signed and
regenerated per start means the anchor changes on every restart, and this service is
a THIRD origin beside the debugger's UI and api. Handed a leaf from the same issuing
CA as those two, one trusted root covers all three and survives restarts — which is
what `../generate-tls-cert.sh` in the parent repository now issues, with this
service's own `tls.hostnames` defaults (`localhost`, `sts`, `sts-mock`,
`sts.example.com`) in the leaf's subjectAltNames so it answers to the names its
callers already use. One supplied pair reaches every socket that presents this
certificate, since they share one.

The file may be a CHAIN — leaf first, issuers after — and all of it is sent, which is
what lets a client build a path to a root it holds. Everything that reads a
certificate back OUT of it takes the first: the fingerprint, the subject, the names,
and `GET /tls/server-certificate`.

`tls.certificateAlgorithms` is ignored while this is set, and says so: that setting
chooses among certificates this service ISSUES, and there is nothing to choose from
when it was handed one.

**`certificateProvenance()` is exported for the modules that describe this
certificate to a reader** (six asserted the answer before it existed), and it
is not decoration — it changes what the reader has to DO. A self-signed certificate has to be fetched and trusted again after every
restart; a supplied one does not, and telling somebody to re-trust a certificate that
never changed sends them looking for a problem that is not there. `server.js`,
`ldap_server.js` (twice) and the LDAP metadata page ask it rather than asserting the
answer; `spiffe_server.js` says only that the certificate is not in the Web PKI,
which is true either way and spares it a require this module's ordering rules would
have to account for.

**One thing that arrangement costs, and it is stated on the page rather than left to
be met as a handshake failure**: with the main port TLS there is no plain listener in
this process, so `GET /tls/server-certificate` — which exists to be reachable
BEFORE anything is trusted — has to be called the first time with verification
off (and so did the open `POST /tls/trust`, until #597 deleted it).

Its truststore
for CLIENT certificates is empty at startup and is filled at runtime through
`POST /admin-api/tls/trust/add` (the open `POST /tls/trust` until #597), because
the CA it verifies is generated in somebody's browser minutes before the
connection; that door is on the MAIN port, since that is normally the one
reachable before anything is trusted — **and since 2026-09-16 there is no other
port it could be on**. `global.https` —
which `oauth2.rfc9700` turns on — takes that property away by making the main port
TLS as well, so the first fetch of the certificate and the first POST of an anchor
then have to be made with verification off. Every sentence in that module which
names the port goes through `mainPortPhrase()` for exactly that reason; seven of
them used to say "the plain HTTP port" outright, which would be quietly wrong in
the one place a reader goes when a handshake is failing.

---

## A verified client certificate IS a login now, and its revocation is checked first

**THIS SECTION SAID THE OPPOSITE UNTIL 2026-09-05 AND ITS HEADING WAS "A
verified client certificate is not a login".** The old text is below, kept
rather than deleted, because it was a good argument and knowing exactly what it
protected is how to avoid losing that.

* **A request carrying a verified client certificate starts a sign-on session**
  for the certificate's common name — or its RFC 4514 subject where it has none
  — and the response carries the session cookie. It was any request on either
  listener until 2026-09-16 and is `GET /tls/sign-in` now; the session is the
  same session the password screen, the KDC and the SAML profile start, so the
  holder comes away signed in to every surface on the port, which is single sign
  on and is the same thing every other family here already gives.
* **What did NOT change is the strength of the CHAIN claim.** Verification still
  means one thing exactly: OpenSSL built a chain from what the client sent to an
  anchor in the truststore. ~~**No revocation is checked**~~ — **since
  2026-09-12 it is**, before the session starts and before the authentication is
  recorded; see the section below. `authentication.revocationChecked` used to be
  the constant `false` beside `authenticated: true`, and is now what the check
  did.
* **Why it changed.** PKI client-certificate authentication is a real, deployed
  way for a person to sign in to a web application, and this service exists to
  exercise clients of exactly that kind. Every other family here resolves the
  same tension the same way and always has — the KDC issues tickets to anybody
  with the one shared password, the sign-in screen checks nothing, LDAP refuses
  no bind — and all three start real sessions. **The permissiveness lives in what
  is ACCEPTED, not in refusing to record what was accepted.** This family was
  the one place that made the opposite choice, and what it cost was that a global
  sign-out could not end a way in that nothing on `/admin/sessions` could see.
* **The identity is the COMMON NAME and the record is the SUBJECT**, and they are
  deliberately different strings. A certificate naming `CN=alice` signs in the
  same alice the password screen, the KDC and the SAML profile do — one entry per
  person whatever they authenticated with, a rule this repository keeps in eight
  places. What goes in the DIRECTORY is the certificate's own full subject,
  because that is the identity the certificate asserts.
* **`amr` is `["swk"]`** — RFC 8176's software key — and `acr` is `"1"`. One
  factor, and a factor whose private key sits in a file: claiming `hwk` would
  say a hardware key was used and this service cannot know that. **Unless
  it can (#1955 P1)**: where an active hardware token's attestation evidence
  covers the certificate, `certificateAmrOf()` answers `["hwk"]`, and
  `["hwk","sc"]` where the evidence says the key is on a smart card. The
  sign-in screen's certificate door takes the same answer from
  `screenCertificateHolder()`. Never inferred: `common/hardware_tokens.ts`.
* **One session per browser at most.** `startCertificateSessionIn()` reads an
  existing session rather than replacing it, so a second call to
  `/tls/sign-in` from a browser that already holds one starts nothing — which
  would otherwise leave a global sign-out reporting two where the person
  experienced one. The SIGHTING has the same property by a different route:
  `recordClientCertificate()` lives on `secureConnection`, so six requests on
  one connection are one authentication.

### The argument that used to be here

* **A verified client certificate on the TLS listeners is not a login**, and no
  revocation is checked there. Verification means one thing exactly: OpenSSL built a
  chain from what the client sent to an anchor somebody added through
  `/admin-api/tls/trust`. No
  session starts, no token is issued, no endpoint will let its holder do anything an
  anonymous caller cannot, and a revoked certificate verifies here and would not
  verify anywhere that matters. All of that is stated in the report itself rather
  than left to be discovered — a mock that quietly turned a certificate into an
  identity would teach a client something false about every server it will ever meet.

  *Every sentence there about VERIFICATION still holds. The one that stopped
  holding is "no session starts", and the reason it was written — that a mock
  must not overstate what a chain check proved — is now carried by
  `revocationChecked: false` sitting beside the session in the same report.*
  **It IS recorded, which is a different claim and the two must not be merged.** When
  a handshake completes with a certificate that verified, `tls_server.js` calls
  `stats.recordAuthentication()` — the same funnel every other family uses — so the
  subject DN appears on `/admin/users` under protocol `TLS` and the directory's
  observer seeds an entry for it. Three things there are load-bearing: it happens on
  `secureConnection` and **not in the request handler**, because the credential was
  accepted at the handshake and per-request counting would report one connection's six
  requests as six authentications; it happens only when `authorized` is true, so a
  certificate that failed records nothing on the permissive listener; and the identity
  is the subject in **RFC 4514 form** (leaf first, values escaped), which is a
  different string from the display DN shown beside it and is the one the directory
  builds from.

* **`dnRfc4514()` NOW LIVES IN `common/helpers.js` and is re-exported from here.**
  It was written in this module and the export stays, because `scim_auth.js` and
  `spiffe_auth.js` require this module for it. What forced the move is a FOURTH
  producer of that string: the SPIFFE authority records the certificate behind
  every X509-SVID it mints onto the holder's directory entry, using **the same six
  `x509*` attributes this path writes**, and `spiffe_ca.js` cannot require this
  module — `admin.js` requires that one and is required first, so the require
  would move every `/tls*` route ahead of the console's and `GET /admin/sts-metadata`
  walks that router. Two spellings of one DN is two people on `/admin/users`,
  which is the sentence the export comment here has always carried; there are now
  four callers of it rather than two. `common/CLAUDE.md` has the argument,
  including the second shape of DN the function learnt for that caller.

* **The SPIFFE path ASSIGNS those six where this one APPENDS, and the difference
  is not a disagreement.** A renewed client certificate is a new serial for the
  same person and is rare, so appending is what makes both visible. An X509-SVID
  is minted afresh at half its lifetime for as long as the workload runs, so
  appending there would add six values an hour for ever. See
  `applySpiffeCertificate()` in `ldap/ldap_server.js`, which says so beside
  `certificatePlan()` for exactly this reason: the two functions look alike
  enough to be "fixed" into agreement by somebody reading only one.

## THE SERVICE ROOT IS IN THE CLIENT TRUSTSTORE, AND A GATE DECIDES WHAT IT VOUCHES FOR (2026-09-13)

A person issues themselves a TLS client certificate on `/portal/signing-key` and
presents it here. So `secureContextOptions()`'s `ca` is the truststore's anchors
**plus the service Root** (`issuedClientCertificateAnchor()`, read live, not added
twice if somebody POSTed it), behind `tls.trustIssuedClientCertificates` —
restart-only, on by default. Four things are this directory's:

* **THE HANDSHAKE COMPLETES FOR EVERY KEY PAIR THIS SERVICE ISSUED**, and
  `common/tls_client_certificates.js`'s `identityOf()` is what separates an
  identity from a verified chain. `/tls/sign-in` asks it once and hands it down:
  a leaf that is `issuedHere` and not `accepted` starts no session, is not
  recorded as an authentication, and is reported as `refusedAsIdentity`.
  **It answered 403 with `STS-TLS-0031` on 9443 until 2026-09-16** — "reaching
  it proves the certificate is acceptable" was that listener's promise, that
  listener is gone, and the code is retired: there is no socket left whose
  promise it could be. `common/CLAUDE.md` 3ag argues the four conditions.
* **AN APPLICATION'S CERTIFICATE SIGNS NOBODY IN** (2026-09-13). The gate
  accepts a leaf naming a `urn:sts:application:` — RFC 8705's implicit mapping at
  the token endpoint reads exactly that — and `startCertificateSession()` used to
  start a browser session under whatever name it carried, so an application whose
  identifier was a person's username signed in as them. It starts none and is
  not recorded on `/admin/users`, reported as `session.application`. It became
  reachable by anybody the day `/admin/applications` began issuing these.
* **THE SESSION IS STARTED IN THE CERTIFICATE'S REALM.** `inCertificateRealm()`
  wraps `startCertificateSessionIn()` and the authentication recording in
  `realms.run()` of the realm whose Issuing CA signed the leaf, and the session's
  username is the leaf's `urn:sts:person:` name (or a service account's
  `urn:sts:sa:`, #1827 — refused, STS-TLS-0063, where the entry is not one;
  `common/CLAUDE.md` 3df). A certificate from an anchor
  somebody installed signs in, since #1061, in the REQUEST's realm as the
  entry storing it (below); it was default realm and common name until then.
* **THE CONTEXT IS RE-APPLIED WHEN THE CERTIFICATE IS CERTIFIED.** A listener
  is created before the certificate authority starts, so the Root was not there
  to add; `onCertified` calls `applyAnchors()`, which re-applies it to every
  registered listener. A supplied certificate is never certified, so nothing is
  re-applied for it. `listen()` re-applies it too, as it did for the two
  sockets this module owned — to whatever has registered by then.
* **THE TRUSTSTORE PAGE DOES NOT LIST IT.** It is not an anchor anybody added and
  cannot be removed there; `GET /tls` carries it at
  `truststore.issuedClientCertificates`, and `tests/truststore_admin.js` counts
  `ca` as anchors plus one where a Root exists.

`mtls.peerVerified()` and SCIM's client-certificate scheme ask the same gate
through `checkSocket()`, which also refuses a realm mismatch — they have an
ambient realm. `/tls/sign-in` has one too, being a route like any other, and
still does not use it: the session goes in the realm of the authority that
signed the leaf, because that is the realm the certificate names.

## AND THE ISSUERS BENEATH THE ROOT ARE NAMED TOO (#2292, 2026-11-27)

**A YubiKey's piv-auth leaf, from a realm's EST Issuing CA, signed nobody in
from Firefox.** The card holds the leaf alone; node builds the
CertificateRequest's `certificate_authorities` from the subjects in `ca`,
which held the Root alone; and Firefox (NSS's
`FilterPotentialClientCertificatesByCANames`, its log: *no client
certificates available after filtering by CA*) dropped the certificate and
sent none. The listener could not have verified a leaf sent alone either.

* **`issuedClientCertificateAnchor()` is the Root plus
  `tls_client_certificates.issuerPems()`**: every built realm's Intermediate
  and its `CLIENT_ISSUER_USE_CASES` Issuing CAs (`tls-client`, `est`, `acme`,
  `scep`, `spiffe`), read per call, behind the same switch as the Root. A
  client matches the leaf's ISSUER against the names, so it needs no path.
* **IT TRUSTS NOTHING MORE.** OpenSSL ends a path only at a SELF-SIGNED
  trusted certificate unless `X509_V_FLAG_PARTIAL_CHAIN` is set, and node
  never sets it, so an Intermediate in `ca` is an issuer OpenSSL may use,
  never an anchor: a leaf still verifies only through the Root.
  `tests/client_ca_names.js` C holds an outside leaf refused.
* **A BRANCH BUILT LATER REACHES THE LISTENERS.** `common/keystore.js`'s held
  hierarchies are an `ObservedPkiMap` whose `set`/`delete` call
  `onPkiChange()` observers (`STS-KEYS-0218` for one that throws), so a
  branch built, adopted from another process or node, or dropped is seen
  whichever of the ten write sites made it. This module coalesces a turn's
  notifications (`setImmediate`, a debounce) and calls `applyAnchors()` only
  when `issuedAnchorsSignature()` differs from what `applyAnchors()` last
  applied.
* **The cost is the request's size**: about seventy bytes per name, six names
  per realm. A deployment with hundreds of realms sends a CertificateRequest
  of tens of kilobytes; no client in reach has refused one.

## A PRESENTED CERTIFICATE'S REVOCATION IS CONSULTED (2026-09-12)

`common/revocation_status.js` is the check and `common/CLAUDE.md` 3ad argues it.
What is this directory's:

* **THE SIGN-IN AND THE SIGHTING BOTH CHECK BEFORE THEY ACT.**
  `GET /tls/sign-in` awaits the verdict (`checkedSocket()`) before it calls
  `startCertificateSession()`; `observeConnectionsOn()`'s `secureConnection`
  awaits it before `recordClientCertificate()`. A certificate the policy refuses
  starts **no session** and is **not recorded** as an authentication — it gets a
  refusal audit row with `STS-PKI-0118` or `-0119` instead — and the route says
  so in its answer, which carries the whole verdict at `revocation`. **The
  route's refusal is a row of its own since 2026-11-15 (#34, #38)**: the
  handshake's row is the default realm's (a handshake has no realm) and it is
  written only where the PROCESS's policy refuses, so `STS-PKI-0119` under a
  realm's hard-fail and `STS-PKI-0189` (RFC 9608) were a log line only, and
  `STS-PKI-0118` never reached the realm the request named. `GET /tls/sign-in`
  now marks its answer with the verdict's own code, and the call log writes
  the row in the request's realm; the answer is still 200 with
  `session.refusedOnRevocation`. **It also
  answered 403 on 9443 until 2026-09-16**; that listener is gone and nothing
  here refuses a connection any more. `GET /tls` carries the policy.
* **NOT AT THE HANDSHAKE, AND THAT WAS MEASURED RATHER THAN ASSUMED.** Node's
  `crl` secure-context option turns on OpenSSL's CRL check for the leaf, which
  then REQUIRES a CRL for every issuer: a client from an authority with no list
  loaded fails with `UNABLE_TO_GET_CRL` (two CAs, a CRL for one — the other's
  client was refused). It is also static, leaf-only and fetches nothing. So the
  handshake completes and the request, the session and the recorded identity are
  what get refused.
* **THE MAIN PORT IS `common/app.js`'s ANNOTATION** — which since 2026-09-16 is
  every door there is — read by
  `oauth-oidc/mtls.js`'s `peerVerified()` — which answers `verified: false` with
  `error: 'CERT_REVOKED'` for a refused chain, so every caller that resolves a
  certificate to an identity refuses it — and by SCIM's and RFC 8705's
  client-certificate doors. With request workers the check runs in the worker,
  which sees the chain because `common/request_pool.js`'s `peerOf()` forwards
  `issuerChain` beside the leaf now.
* **LDAPS 636 IS NOT A DOOR**: it asks for no client certificate.
* **A FOREIGN CLIENT CERTIFICATE IS ASKED ABOUT BY OCSP TOO, THE SAME DAY**, and
  its delta and indirect CRLs are read — which matters here more than anywhere,
  because a certificate from somebody else's CA is what this family most often
  meets. Two consequences for this directory. **A first request can wait on two
  fetches**, the responder and then the CRL when the responder fails, each
  bounded by `pki.revocationFetchTimeoutMs`; the answers are cached, so the
  second request with the same certificate waits on neither. **And a refusal now
  also means "the issuer's own responder does not know this certificate"** under
  hard-fail — `unknownKind: 'responder-unknown'` on the link in the verdict,
  which is where to look before reading a refusal as a revocation.
* **AND SINCE THE THIRD PASS THE FIRST REQUEST CAN WAIT ON MORE THAN TWO.** A
  delegated responder's own CRL is fetched before its answer is used; a list whose
  signer nothing here holds has that signer fetched from the list's caIssuers
  address; a distribution point may be `ldaps:` (or `ldap:`, where
  `pki.revocationLdap` allows it). Each is bounded by the same timeout and cached.
  **Under hard-fail a refusal can therefore also mean** a delegated responder whose own
  status could not be established (`STS-PKI-0127` in the log), a caIssuers address
  that did not answer (`STS-PKI-0126`), or a directory that answered unusably
  (`STS-PKI-0128`) — each named in the verdict's `why`.
  **A presented chain whose issuer the client did not send is not path-built**
  from caIssuers: the handshake could not have verified without it, so the case
  does not arise here.

`tests/revocation_status.js` asserts the absent session over a real handshake in
a child process — sections 6 and 7, written against the two deleted listeners
and moved to `GET /tls/sign-in` with them; the strict listener's 403 has no
successor and is no longer asserted. Its OpenSSL child (sections 8 to
11) holds OCSP, delta and indirect CRLs against a real `openssl ocsp` responder
and `openssl ca` lists; it calls `verdictFor()` directly, because what those
sections vary is the documents rather than the socket, and that half is
untouched by the deletion.

## Post-quantum certificates

`tls.certificateAlgorithms` (`STS_TLS_CERT_ALGS`) decides what this module makes
and therefore what every socket presenting its certificate serves. It is `rsa`
alone by default. Since #2681 it takes `rsa` (of `tls.selfSignedKeyBits`),
`rsa-2048|3072|4096` (which override that size), `ec-p256|p384|p521`,
`ed25519`, `ed448` and `ml-dsa-44|65|87`, comma separated. The one table of
them is `common/crypto.js`'s `TLS_CERTIFICATE_ALGORITHMS` (family, slot, bits,
curve); `config.js`'s closed list must equal its ids in order, which
`tests/tls_certificate_algorithms.js` holds.

**ONE PER KEY TYPE (#2681, STS-TLS-0103).** OpenSSL keeps one certificate per
key type in a context (RSA, EC, Ed25519, Ed448, each ML-DSA level), and a
second of one type REPLACES the first in silence. So the `slot` column decides:
at most one RSA size and one curve. The row is restart-only, so the door that
matters is `buildServerCertificates()`, which refuses the value with a fatal
line and exits, as `checkProtocolOptions()` does;
`certificateAlgorithmsWriteRule()` holds any write door that ever reaches the
row to the same rule. A custom listener's `certificateAlgorithms` member is held to the same
rule by `common/listener_map.js`.

**Every non-ML-DSA leaf is built the same way as the ML-DSA one**:
`selfSignedServerCertificate()` makes the key on node's OpenSSL and writes the
DER; the leaf is then certified under the TLS Issuing CA like the others
(serial prefix `04` for ML-DSA, `05` for EC and EdDSA). The key-fit check
(`storedKeyProblem()`, STS-TLS-0048) compares the RSA size, the EC curve or the
key type, so a stored key of the wrong kind is replaced. A worker handed the
front's certificate presents it as its FIRST entry, whatever its key.

**A custom listener issues one leaf per algorithm** (`tls/listeners.js`'s
`certificateFor()`), each through `pki.issueTlsServerKeyPair()` in a slot of
its own (`listener:<id>:<node>` for `ec-p256`, the slot it had before
#2681, with `:<alg>` after it otherwise), renewed on its own, and handed to the
factory as parallel `key`/`cert` arrays. Its default is `['ec-p256']`, what it
always was. `presentedLeafPems()` gives OCSP stapling every issued leaf.
`status()` still reports one certificate (the earliest expiry, the first
serial); per-leaf status would need the model changed.

**Not offered**, and the docs say so: SLH-DSA (no TLS signature scheme in
OpenSSL 3.5), composite ML-DSA (no code point; STS-PKI-0273), Brainpool and
DSA (#212's policy), and RSA-PSS-only keys (they would share the RSA slot).

**More than one is the setting worth having.** node takes parallel `key`/`cert`
arrays and OpenSSL serves whichever certificate matches the signature
algorithms the CLIENT offered — so `rsa,ml-dsa-65` answers an ordinary client
with RSA and a post-quantum one with ML-DSA over the same port and the same
listener. That is what a migration looks like, and it is a property of OpenSSL
rather than of this code, which is why `tests/pq_certificates.js` asserts it
rather than describing it.

The ML-DSA certificate comes from `common/crypto.js`'s
`selfSignedMlDsaCertificate()`. **node-forge cannot build it** — it has no
ML-DSA and cannot represent the key — so the key and the signature come from
node's own OpenSSL 3.5 and the DER is written out there against RFC 9881 and
RFC 5280. It is deliberately not vendored from the debugger: this service is
the far end of that code, and two copies of one reading of a specification
agree with each other and interoperate with nothing. `common/pq_jose.js` makes
the same argument at greater length.

**IT NEEDS NODE 24, AND ASKING FOR IT ON AN OLDER ONE NO LONGER STOPS THE
SERVICE.** ML-DSA reaches node with OpenSSL 3.5, which is node 24 — the version
the Dockerfile pins (24.22.1). On node 22 `generateKeyPairSync('ml-dsa-65')`
throws `ERR_INVALID_ARG_VALUE`, and until 2026-09-01 that throw came out of the
certificate block at this module's TOP LEVEL: a `require` that throws takes the
whole process down where a route could not, so a developer on node 22 who set
`tls.certificateAlgorithms` met a mock that would not start — sixteen other
protocol families stopped by a certificate nobody was going to connect with.
`common/crypto.js` answers the question instead (`mlDsaAvailable()`, a probe
that GENERATES a cheap key rather than comparing `process.versions`, because the
version is a proxy for what the linked OpenSSL has), this module warns and skips
the algorithm, and the existing fall-back to RSA does the rest. The
post-quantum JOSE algorithms are untouched by any of it: they come from
`@noble/post-quantum` and need nothing of OpenSSL. `tests/pq_certificates.js`
asserts the refusal names the runtime and the requirement, which is the only
branch of this a node 22 can reach.

Two consequences are worth knowing before turning it on:

* **`GET /tls/server-certificate` returns every certificate**, concatenated. A
  truststore built from the first one alone fails to verify the connection it
  actually gets, and which one it gets is the caller's own doing.
* **Whether the `openssl` binary can read any of it depends on which one you
  have.** 3.5 prints an ML-DSA certificate in full; 3.0 — Ubuntu 22.04's, and
  `ubuntu:latest`'s until recently — says `Unable to load certificate`. Node
  reads it whatever the binary does, because node's OpenSSL moves with the node
  version rather than with the image.
**NOTHING HERE REPORTS THE POST-QUANTUM POSTURE OF A CONNECTION ANY MORE.**
`/tls/whoami` did, in two independent halves — the key exchange and the
certificates — because they answer different questions on different timescales
and a single boolean would be wrong for almost every connection made today; it
also had to say that node cannot NAME a hybrid ML-KEM group
(`getEphemeralKeyInfo()` knows ECDH and DH only), so an unnamed group was
reported as unnamed with both readings rather than a guess. That page went with
the listeners on 2026-09-16 and has no successor here. What survives is the
CERTIFICATE half, which is a property of this service rather than of a
connection: `GET /tls` and `/admin/crypto-metadata` list every certificate
configured, and `GET /tls/server-certificate` hands them over.

LDAPS on 636 keeps serving the FIRST certificate, which is the RSA one unless
the setting says otherwise: no LDAP client in reach speaks ML-DSA, and the
point of sharing the certificate is that one anchor covers every socket.

**AND THE ML-DSA CERTIFICATE IS A LEAF OF THE TLS ISSUING CA TOO, SINCE
2026-09-13.** It was the one key pair this module made that was still self-signed after
the RSA certificate came under the Root, so a post-quantum client that OpenSSL
handed it had to pin it while a classical client on the same port trusted the
anchor. Each ML-DSA certificate is registered with `common/pki.js` beside the
RSA one — slot `server:<algorithm>`, `digitalSignature` alone, the same
subjectAltName through `serverCertificateExtensions()` — and adopted through the
same `takeIssuedCertificate()`, so the two cannot disagree about what adopting a
certificate involves. **The KEY is still made by node's OpenSSL** in
`makeMlDsaServerCertificate()`, and what `pki.js` is handed is the SPKI that
same OpenSSL exports: the Issuing CA signs, and nothing asks the vendored
encoder to sign with an ML-DSA key. `reconcileWithHierarchy()` checks every
certificate this process had certified rather than the first, because a
rebuilt Root strands an ML-DSA leaf exactly as it strands the RSA one.
`serverCertificateChains()` is the public view of all of them, and
`tests/pq_key_certification.js` section F pins it on node 24.

## THE LISTENER CERTIFICATE IS ISSUED BY THIS SERVICE'S OWN ROOT (2026-09-11)

It was SELF-SIGNED for this module's whole life, and that shaped everything
around it: anybody who wanted to verify this service had to fetch that exact
certificate and trust it, a restart invalidated what they had trusted, and
the open `POST /tls/trust` (deleted by #597) existed partly because of it.

Now `common/pki.js` builds a Root for the service at startup and this
certificate's key is a leaf of it — under a **process** Intermediate rather than
a realm's, because the sockets that present it are shared by every realm and one
realm's Intermediate signing the certificate every realm's front door presents
would be that realm vouching for all the others.

**So ONE anchor covers the main port, LDAPS 636, the debugger listener AND every
token this service signs**, and it survives a restart wherever the keystore
does.

Four things about how it is wired are worth knowing before changing any of it:

* **IT IS A REGISTRATION AND NOT A CALL.** This module hands `pki.js` a
  `registerCertifiable()` record at require time and that module acts on it in
  `start()`. A require in the other direction would drag every `/tls` route
  into the router wherever `pki.js` is first required from — which is
  `common/service_state.ts`, above everything.
* **THE ORDERING IS WHAT MAKES IT WORK.** This module is required at 20 and its
  certificate is built at require time; `pki.start()` runs afterwards and
  BEFORE `server.js`'s `listen()` binds anything. So no client ever sees the
  self-signed one and nothing is re-keyed under a live listener.
* **THE LISTENERS HAVE TO BE TOLD.** A TLS server evaluates its secure context
  when it is CREATED, so mutating the certificate record is invisible to one
  already made. `onCertified` calls `applyAnchors()` — the rebuild path
  a truststore add already uses, and which reaches every registered listener —
  and without that line the certificate is issued, recorded, reported on every
  page and **not served**, which is the most convincing way for this to look
  finished and be wrong.
* **THE CHAIN GOES ON THE WIRE.** `secureContextOptions()` sends the leaf
  followed by the Issuing CA and the Intermediate, because a client holding
  only the Root needs them: without that, "trust this one anchor" is true and
  unusable, and the failure is `unable to get local issuer certificate`, which
  names nothing.

**A SUPPLIED CERTIFICATE IS LEFT ALONE.** `tls.certificateFile` means an
operator handed this service a certificate somebody else issued, and re-issuing
it under this mock's Root would be the opposite of what they asked for.

### AND THE ANCHOR STOPPED BEING THE CERTIFICATE, WHICH BROKE THREE CALLERS THE SAME HOUR

The section above got the SERVING side right and left the PINNING side alone,
and those are two different questions the moment a leaf acquires an issuer.
Three callers in this repository answered the second one by reading
`serverCertificate().certPem`, and all three were correct for as long as that
certificate was self-signed:

| Caller | What it is | What it did instead |
|---|---|---|
| `common/oidc_rp.ts`'s back channel | how `/admin` and `/portal` redeem an authorization code at `/oauth2/token` | **the admin console could not be signed into** — *Signing in did not complete*, with `the loopback request to /oauth2/token failed: unable to get local issuer certificate` under it |
| `ssf/ssf_http.ts`'s push | delivery to this service's own two Shared Signals receivers | every push to a loopback receiver failed |
| `tests/tools/trust.js` | the anchor every node-driven job in the protocol suite is handed as `NODE_EXTRA_CA_CERTS` | the suite could not open a connection to the service at all |

**WHY IT LOOKS LIKE A PIN AND REFUSES EVERYTHING.** OpenSSL takes a
SELF-SIGNED leaf found in a truststore as an anchor — which is the surprise
`tests/tools/trust.js` has a paragraph about, since this certificate carries
`basicConstraints CA:FALSE`. It will not do the same for a CERTIFIED one: the
path walks leaf → Issuing CA → Intermediate, finds no Root, and fails at depth
2 about a certificate the caller was never given. So the pin does not weaken,
it **refuses every connection**, which is worse than no pin because it reads as
a broken server.

**`serverCertificate()` ANSWERS BOTH QUESTIONS NOW.** `chainPem` is what the
certificate is STORED with (the Issuing CA and the Intermediate, leaf-first and
without the Root); `trustAnchorPem` is what a caller VERIFIES it against. What
a socket SENDS is neither of them since #1064 — see *Every listener presents
the Root*, below. `trustAnchorPems()` answers the Root when this
service has one and the self-signed certificate when it does not — which is
what `tls.certificateFile` and any process that never runs `pki.start()`
(`npm test`, every in-process job) leave behind. **The invariant is that the
anchor is SELF-SIGNED**, not that it is any particular certificate, and a call
site should never have to know which of the two states it is looking at.

**`GET /tls/server-certificate` PUBLISHES THE CHAIN AND THE ROOT WITH IT.**
That is a change of content and not of contract: every document in this
repository that names that path tells a reader to fetch it and TRUST it, and
that stopped being possible the hour these certificates were certified. The
leaves stay FIRST — `tests/tools/trust.js` reads the first certificate to
compute the SPKI pin the browser job uses, and a reader looking for "the server
certificate" should find it at the top. It still publishes no private key.

**`listenerTrustPem()` is the same bundle without the leaves (#1904)**, for a
document that must read alike from every node: each node of a cluster has its
own leaf. A leaf no anchor covers (self-signed, or supplied with no Root in
its file) stays in it. A remote PEP's proxy pull carries it.

**AND ONE SOCKET WAS SERVING THE CERTIFICATE THIS PROCESS THREW AWAY.** The
bullet above says no client ever sees the self-signed one, and that was true of
this module's own two listeners and of the main port and false of LDAPS 636:
`ldap/ldap_server.js` reads `serverCertificate()` at REQUIRE time, at 21, which
is before `pki.start()`. So 636 presented the self-signed certificate while
8443, 9443 and the main port presented the certified one — *one anchor covers
all four* said on that module's own page, and false on the one socket it is
about. It re-reads the record and calls `setSecureContext()` on the way into
`listen()` now, which is also how the chain gets onto that wire.

`tests/tls_trust_anchor.js` pins all of it, and pins it as a HANDSHAKE: every
version of that test which compared subjects and issuers passed on a truststore
OpenSSL would refuse, which is precisely the state this service was in.

## Every listener presents the Root (#1064, 2026-10-27)

**Every TLS listener this service owns sends four certificates: leaf, Issuing
CA, Intermediate, Root.** Until #1064 it sent three. RFC 8446 section 4.4.2
(RFC 5246 section 7.4.2 before it) allows either, and leaving the Root out was
the old reading of "it is the anchor; relying on it having been sent is the
mistake". What that reading missed is what a client SHOWS. Every Root this
service builds is `CN=iya-sts Root CA, O=iya-sts` (`CN=sts Root CA, O=sts`
before #1294), and a fresh install builds a new one. So a client never
handed the current Root completed the path from the Intermediate's issuer
NAME against whatever same-named Root it already held.
A Windows user reported it as "the Issuing CA and the Intermediate differ
between installs but the Root is the same". Six fresh installs on two machines
each had a Root of their own; the name was the only thing shared.

**Sending the Root trusts nothing** (RFC 5280 section 6.1: the anchor is the
relying party's input), so this changes what a client can display and nothing
it accepts.

* **One function builds every socket's bundle: `presentedBundlePem()`**
  (`tls_server.js`). It is used by `secureContextOptions()` (the main port and
  the debugger), `server.js` at the main port's creation, `tls/listeners.js`
  (custom and realm listeners), `ldap/ldap_server.js` (LDAPS: ldapjs passes
  `certificate` to `tls.createServer()` as `cert` unchanged, so the fork needs
  nothing), `common/cell_channel.ts` (the channel between cells, server side)
  and `spiffe/spiffe_grpc.ts` (`presentedChainPem()`, both of its contexts).
  A new listener takes its bundle from there, never from
  `[cert].concat(chainPem)`.
* **The chain in it comes from `common/pki.js` `chainThroughRoot()`**, the one
  place any reported chain is completed (`common/CLAUDE.md`). Its candidates
  are the service Root and `trustAnchorPems()`, so a supplied
  `tls.certificateFile` whose file carried its Root now SENDS that Root
  (`splitSuppliedBundle()` used to keep it out of `chainPem`, and still does).
  A file with no Root in it is sent as it is.
* **`chainPem` is unchanged.** It is what a certificate is stored with, and the
  workers' pin, `anchorSigns()` and every "an empty chain means self-signed"
  check here read it.
* **Not changed:** a CLIENT certificate this service presents when it dials
  out (the inter-cell client side, the SCIM client's mutual TLS). Those are
  not listeners.

`tests/tls_presented_root.js` holds it as a handshake: four certificates
arrive, the last one this process's Root by fingerprint, and a client trusting
that Root alone verifies.

## THE PUBLISHED ANCHOR MUST SIGN THE PUBLISHED CHAIN (2026-09-11)

`GET /tls/server-certificate` hands a client a truststore: the listener's leaf,
the chain it travels with, and the Root to verify them against. **The first two
are a SNAPSHOT and the third is read LIVE**, and on the day the listener became
a certified leaf rather than a self-signed certificate, those two halves came
apart.

`SERVER_CERTIFICATE.chainPem` is filled by `onCertified` when the listener is
certified. `trustAnchorPems()` asks `common/pki.js` for the service Root every
time it is called. Replace the Root without rebuilding the branch beneath it
and the bundle is four certificates from two hierarchies.

### It survives being looked at, which is the whole reason it cost a day

Every Root this service builds is called `<organisation> Root CA`. The broken
bundle therefore has the right subjects, the right issuers, in the right order,
and a Root whose KEY signed none of it. Nothing that compares names can see it
— not the console, not `openssl x509 -subject`, not a log line. The only check
that tells the two apart is the SIGNATURE.

**And `curl` accepts it while node does not.** `curl --cacert bundle.pem`
answered 200 throughout; every node client answered `unable to get local issuer
certificate`. So the obvious by-hand check said the service was fine while this
repository's entire protocol suite — every job is a node process — failed at
its first request, two post-quantum jobs spun until the 300s watchdog, and this
service's own OpenID Connect back channel could not redeem a code, which took
out every `/admin` and `/portal` sign-in. `openssl verify` names it properly:
`error 30 at 2 depth lookup: authority and subject key identifier mismatch`.

### The fix is in `common/pki.js` and the guard here is the net

**`certify()` rebuilds a branch that no longer chains to the Root before it
issues anything from it.** That is the repair, and it is there rather than here
because that function is the one funnel every leaf in this service goes through
and the only place that holds the branch and the Root at once. Re-issuing the
leaf alone — which is what happened — changes the leaf and leaves the chain,
so the bundle still goes out unverifiable.

`trustAnchorPems()` additionally REFUSES to publish an anchor that does not
sign the chain in hand (`anchorSigns()`), and that is a net rather than the
fix: it catches the one case the repair cannot reach, which is **a request
worker holding a `pki` state of its own while the front process owns the socket
and supplied the certificate**. That process never issued what it is serving,
so it has nothing to repair.

### It publishes NOTHING rather than the Intermediate, and that was tried

The obvious substitute for a Root that will not do is the chain's own
Intermediate: it is a CA, so it looks like a usable anchor. **OpenSSL will not
terminate a path at a trusted certificate that is not self-signed** without
`-partial_chain`, so `openssl verify` still fails and so does every client that
does not set it. An anchor only some clients can use is the same class of
mistake one layer along, so the bundle goes out as leaf + chain with no anchor
and the error says to rebuild the hierarchy.

`serverCertificate().trustAnchorPem` answers `''` in that state rather than the
leaf. The leaf is the right answer for a SELF-SIGNED listener, where it really
is its own anchor; where there is a chain, a leaf in a truststore terminates no
path — which is the bug the comment beside `trustAnchorPems()` already warned
about, reintroduced as a fallback.

`tests/pki_anchor_drift.js` pins all of it, and it is in process because no
endpoint can produce the state: `/admin-api/pki/build-root` rebuilds every
branch in the same act, which is correct.

## A WORKER IS HANDED THE CERTIFICATE, THE CHAIN **AND THE ANCHOR** (2026-09-11)

The hand-off already existed and was half done. `handedInCertificate()` took
`STS_TLS_SERVER_CERT_PEM` and `STS_TLS_SERVER_KEY_PEM` — the leaf and the key —
so every process presented the same certificate. **Nothing carried the chain or
the anchor**, so a worker had neither: it presented a leaf with no chain, and
`trustAnchorPems()` fell through to asking `common/pki.js` for the Root, which
in a worker is a Root that worker built itself.

The certificate came from the front process and the anchor came from the
worker. Two hierarchies, the same subject name, and `/admin` and `/portal`
failing their own OpenID Connect back channel with **`unable to get local
issuer certificate`** — the console's *Signing in did not complete*.

`server.js` now hands all four across, `request_pool.js` carries them,
`request_worker.ts` installs them, and `trustAnchorPems()` **prefers a handed-in
anchor over anything this process's own PKI would answer** — because a worker
does not own the socket and did not make the certificate, so its own Root is
not an answer it can honestly give. The handed anchor still goes through
`anchorSigns()`: one that does not sign the certificate it arrived with is a
hand-off gone wrong rather than a hierarchy drifting, and is reported.

### The chain is CONCATENATED, and two wrong separators got there first

The key stays out of `process.env` for the reason the older block above gives.
The chain and the anchor are PUBLIC — a chain travels in every handshake, the
anchor is published at `GET /tls/server-certificate` — so the environment costs
nothing for them.

**NUL was the first separator and it is the one byte an environment variable
cannot carry.** It is a C string: the value truncates at the first NUL, so the
worker received the Issuing CA and silently lost the Intermediate. It was
caught only because the log line counts what arrived and said `1 chain
certificate(s)` where there were two.

**Then the split regex lost a newline.** `/(?<=-----END CERTIFICATE-----\n?)/`
splits BEFORE the newline when the `\n` does not match, so the first
certificate loses its final line ending and the next gains a leading blank
line. OpenSSL rejects both — `error:04800066:PEM routines::bad end line` — and
**not one of the three workers started**, which the pool correctly reported and
then handled every request in the front process.

There was never a separator to choose: concatenated PEMs are self-delimiting,
which is how that endpoint already publishes a bundle and how every other
reader here already splits one. Each piece is re-normalised on the way out so a
bundle with no trailing newline still yields usable PEMs.

## AND THE HAND-OFF IS A SNAPSHOT, WHICH THE ROOT BEING REBUILT BROKE (2026-09-12)

Everything in the section above is about a worker being handed the right
material **at fork time**. It is right and it is not enough: `process.env` is
read once, before this module loads, and this service has a control that
replaces every certificate in it while it is running.

`POST /admin-api/pki/build-root` replaces the Root, every Intermediate and
Issuing CA under it, and the leaf this listener is serving. In ONE process that
is the end of it — `certify()` fires `onCertified()`, which mutates the record
and calls `applyAnchors()`, and the socket has the new certificate in the same
act. **With request workers it lands on a worker**, because that request is
dispatched like any other, and then two processes disagree about a certificate
neither can see the other holding.

### The worker certified a certificate it does not serve

A worker registered a certifiable at require time like every other process, so
`pki.start()` issued it a leaf from the hierarchy IT holds and `onCertified()`
overwrote the handed-in record with it. That was invisible at startup — the
service Root is shared, so the worker's own `*process` Intermediate is signed by
it and `anchorSigns()` is satisfied — and it became visible the moment a worker
rebuilt the Root: its record's chain was now from the NEW hierarchy while the
handed anchor was the OLD Root, so `trustAnchorPems()` reported the hand-off as
broken (which it was not) and fell back to this process's own Root. **That Root
signs nothing the front process is serving**, so every OpenID Connect back
channel that worker ran failed with `unable to get local issuer certificate` —
reaching a reader as `/admin/callback` and `/portal/callback` answering 400.

**A worker certifies nothing now.** `handedInCertificate()` marks the record
`handedIn`, and `certifyServerCertificateUnderPki()` returns on it — the same
shape as the older refusal above it for `tls.certificateFile`, and for a
stronger reason: an operator's supplied certificate must not be re-issued
because they asked for it, and a worker's must not be because **a worker owns no
socket**. It serves what it was handed and pins what came with it.

### And the front process had to learn that its own certificate had gone stale

The other half, and it is the one that leaves a service publishing nothing
usable. The front process ADOPTS the rebuilt hierarchy — that part already
worked, a CA is a row and `request_pool.js`'s `receivePublishedPki()` has
carried it since the pool existed — and went on serving a leaf whose Root
nothing in the service holds any more. `trustAnchorPems()` then refuses to
publish an anchor, correctly, and `GET /tls/server-certificate` answers a bundle
of leaf + chain that **terminates nowhere**: `UNABLE_TO_GET_ISSUER_CERT_LOCALLY`
for every client that fetches it from then on.

`reconcileWithHierarchy()` is the repair and it is deliberately thin. It asks
`anchorSigns()` whether what this listener presents still chains to
`pki.serviceRoot()`, and where it does not it calls `pki.certifyRegistered()` —
the same call `pki.start()` makes, and `certify()` rebuilds a branch that no
longer chains before it issues from it, so one call repairs the branch and the
leaf together. **The check is the SIGNATURE and not a name or a serial**: the
two Roots this has to tell apart have identical subjects, which is why every
version of this written as a name comparison passes on exactly the broken case.

It is called on every hierarchy any process publishes and does nothing at all in
the ordinary case, which is what makes calling it there affordable.

### Then the workers are told, over IPC, with no private key in it

`serverCertificateBundle()` is what goes out — leaf, chain, anchor — and
`adoptServerCertificate()` is what a worker does with it. **No key travels**,
and that is not caution: a worker PINS and REPORTS this certificate and never
presents it, because the socket is the front process's, so the key it was handed
at fork is still the only one it needs and still the only copy in that process.

`common/request_pool.js`'s `reconcileTheListener()` is the caller and its header
argues the shape against the LDAP connection list, which is the other thing in
this service that is a socket rather than a row. The two are deliberately
different: the directory needed a mirror pushed OUT and an instruction sent
BACK, because the decision to end a connection is a worker's; here the decision
is the front process's alone — it owns the certificate — so nothing comes back
and what goes out is the result.

**`tests/worker_server_certificate.js` pins both halves**, seven mutants, all
caught. Section A runs in a CHILD PROCESS, because the environment has to be set
before this module loads and a module loaded once cannot be asked twice — the
same reason `tests/tls_trust_anchor.js`'s first section forks.

### What it cost the suite, which is the other half of the same day

The protocol half pinned the service's certificate ONCE, at run start, which was
right for as long as this certificate could only change when the process did.
`tests/protocol/sts_admin_api_operations.js` drives every declared operation of
the management API, `build-root` among them, so **every job after it lost its
anchor**: twenty-nine failures per mode in `memory` and `postgres`, each naming
a certificate and none naming a cause, on a service that was answering
perfectly throughout. `tests/tools/run-report.js` re-reads it before every
protocol job now; `tests/CLAUDE.md` carries that half.

## "STILL CHAINS TO THE ROOT" WAS NOT CURRENT, AND THE FRONT PROCESS BUILT A BRANCH BESIDE A WORKER (2026-09-13)

`tests/protocol/sts_pki_distribution_points.js` failed in `dispatch` mode only:
*`…/pki/crl/process/intermediate.crl` is named by certificates of two different
authorities — CN=sts Intermediate CA (Process), O=sts and CN=sts Intermediate CA
(Process), O=sts* (the names before #1294). Read off the kept stack, not
guessed: the handshake and `GET /tls/server-certificate` chained to a process
Intermediate built at 14:53:56 **by the front process**, while
`/pki/ca/process/intermediate.cer` (served by the front process) and every
worker's `/admin-api/pki` held one built at 14:53:57 **by worker 33**. Same
subject, same Root, different keys.

The log gave the sequence, a `build-root` from `sts_admin_api_operations` on
worker 33:

1. **the Root was published first**; the front process adopted it, its listener
   no longer chained, and `certifyRegistered()` → `certify()` found the process
   branch stale and **rebuilt it here** (A) and issued the listener from it —
   while worker 33 was rebuilding the same branch in the same act
   (`rebuildEveryScope()`);
2. **worker 33's branch arrived** (B) and was adopted — and the listener, under
   A, *still chained to the Root*, so `reconcileWithHierarchy()` answered
   "already chains" and issued nothing;
3. a later rebuild of that branch on the worker went the same way.

**Two defects, and each fix is one of the two halves of this section's rule
that the front process owns the certificate and nothing else.**

* **CURRENT MEANS THE CHAIN IS THE ONE THIS PROCESS HOLDS**, not merely one the
  Root signs. `strandedListenerCertificates()` compares the Issuing CA and the
  Intermediate the listener travels with against the process branch in the
  register, certificate for certificate. That alone also covers a `build-scope`
  or `reissue-use-case` of `*process` on a worker, which moves no Root and was
  never reconciled at all.
* **THE FRONT PROCESS WAITS FOR A BRANCH; IT DOES NOT BUILD ONE.** A branch is
  built once, in one process — `common/CLAUDE.md`'s rule for a realm's branch,
  which the process branch had escaped. A publish-triggered reconcile passes
  `buildBranch: false`; `certify()` honours `repairBranch: false` by refusing
  (`deferred`) rather than rebuilding, so a Root adopted mid-pass cannot slip a
  build in either. `listenerAwaitsBranch()` names the state, and
  `request_pool.js` arms a **fallback repair after 30s** for a branch that never
  arrives (a worker whose rebuild failed logs `STS-PKI-0104` and moves on).
* **AND ONE RECONCILE AT A TIME.** A worker publishes a row once per save, and
  overlapping passes could finish out of order and put an older leaf back on
  the socket. `reconcileTheListener()` coalesces calls during a pass into one
  more pass, a repair if any caller asked for one.

`tests/listener_branch_adoption.js` pins all of it in a child process, eight
mutants, all caught. **What it cannot show** is the cross-process timing on a
real pool; the dispatch-mode run of the distribution-points job is that half.

**A NOTE FROM THE SAME LOG**: dozens of *"the `pki:<realm>` realm's signing keys
were changed by another process. THEY ARE NOT ADOPTED HERE"* lines per realm
build were `persistence.js`'s `applyKeysChange()` reading a certificate
authority row (`sts_keys` under `pki:`) as signing keys — one per `saveRow()`
per other process. Not a fault; the pool's PKI channel carries those rows. It
logs them at debug under their own name now. **Superseded 2026-09-14 (#46):**
where the store arbitrates, `applyKeysChange()` adopts a `pki:` row another
process wrote (`keystore.applyStoredChange()`), and a row from another NODE —
which no IPC channel carries — reaches the socket through the store hook
`hierarchyAdopted` → `request_pool.js`'s **`hierarchyArrived()`**, which runs the
same `reconcileTheListener()` in the front process, and only for the service or
process row once the process branch has a TLS Issuing CA (reconciling on a Root
that arrived a moment ahead of its branch logged `STS-PKI-0046` and
`STS-TLS-0026` about a leaf re-issued correctly one row later). Each node still
presents a leaf over its OWN listener key; what the cluster agrees is the
hierarchy it chains to. The `tls:server` certificate slot therefore holds one
node's record at a time. A CONCURRENT displacement is kept in the issued
register by the merge (`common/pki_merge.js`), and since #185 (2026-09-23) a
sequential one is too (`certify()` keeps the serial it displaces), so the
responder knows every node's listener. What a node presents again after a
restart is therefore read from its OWN row of `tls.listenerKeys`, never off
the slot (*THE LISTENER KEY IS KEPT PER NODE*, below).

## AND `build-root` ANSWERS ONLY ONCE THE FRONT PROCESS'S LISTENER CHAINS TO IT (#3102, 2026-12-20)

**Everything above re-issues the listener EVENTUALLY, and the answer did not
wait for it.** Full Tests run 50660909304, `mode (mariadb)`:
`sts_console_after_root`'s second `build-root` answered 200 at 18:31:18.4 on
worker 4, the front process logged *the process branch under it has not
arrived yet* several hundred times, and re-issued the listener at
18:31:27.5. For those nine seconds `/pki/ca/service/root.cer` on the
revocation listener published the new Root and the main port presented a
chain under the old one, and the job, which fetched the anchor the moment
the answer came, failed `UNABLE_TO_GET_ISSUER_CERT_LOCALLY`.

**Why it was late**: where the store merges a certificate authority's row,
the worker's broadcast is only a nudge to read the row
(`keystore.adoptPki()`), and the worker sends it when it HOLDS the row,
before the row commits. The front's read found the old branch, and the new
one waited for the front's change-log pull, which under that run's load took
nine seconds. The docs promise more than that: *Every branch is re-issued
under the new Root in the same act* (`docs/v1.3.x/pki.md`), so this was a
defect and not a contract the job had to wait out.

**The fix is the settings catch-up's shape (`request_pool.js`,
`SETTINGS_HEADER`) for a different row.** The act that replaces the Root
AND rebuilds the process branch under it in the same act —
`admin-ui/pki_admin.ts`'s `rebuildEveryScope()`, which both build-root and
the HSM re-key of the Root run — calls `pki.listenerRootReplaced()` once
the process branch is rebuilt. That tells the keystore's observer
(`keystore.onListenerRootSaved()`), which `request_worker.ts`'s
`installListenerRootMarker()` installs: it flags the answer of THAT request,
found through its own async context (`currentResponse`, the revoking
marker's arrangement), and that answer's `writeHead()` carries
`x-sts-pool-listener-root`, the SHA-256 fingerprint of the Root the worker
holds then. The front holds it (`holdForListener()`): it reads both rows
from the store, runs one listener pass, and asks
`listenerChainsTo(fingerprint)` — the Root held here IS that one, and
`strandedListenerCertificates()` is empty — looking again every
`LISTENER_HOLD_RETRY_MS` until `LISTENER_HOLD_MS` (20 s, under the 30 s
branch fallback) runs out, when it forwards the answer anyway under
`STS-WORKER-0060`. It never builds a branch: the pass is the
`buildBranch: false` one. `tests/front_listener_hold.js` holds both halves.
The header is one of `common/request_headers.ts`'s internal names.

**Three things the first version got wrong (the review of #3103).**
* **It held answers that had nothing to do with it.** The mark was a
  process-wide count of saves of the service and process rows, so a token
  or a SCIM write merely in flight beside a build-root, or an answer during
  which `adoptPki()` re-asserted a stale copy, waited with it. Now only the
  saving request is marked, and only when the Root `/pki/ca/service/root.cer`
  would serve has changed: a branch, a re-assert or a CRL number marks
  nothing, and a job's save has no answer to mark.
* **Every held answer ran its own loop.** Answers held for one Root now
  share ONE wait (`sharedListenerWait()`), as `catchUpOnSettings()` shares
  one catch-up; one that joins late shares its deadline.
* **The budget was read only between looks.** A store read that stalled
  (`applyStoredChange()`'s own-write rounds, an untimed `loadKey()`) held a
  look, and the answer, without limit, and `STS-WORKER-0060` was never
  logged. Each step of a look is now bounded by the time left
  (`withinMs()`, a timeout cleared when the step settles).

**And two more the second review found.**
* **A Root moved without its branch was marked.** The mark fired on any
  save that changed the Root, so `import-ca` with a Root (which leaves every
  branch under the old one and asks for a Rebuild) and `ensureRoot()`
  building a missing Root inside a sign-in each waited the whole budget for
  a chain nobody was building, and logged a false `STS-WORKER-0060`. Now
  only the act that rebuilt the branch says so: `rebuildEveryScope()`, which
  only `build-root` and the HSM Root re-key call, through
  `pki.listenerRootReplaced()`.
* **A rollback stamped the failed act's answer.** `restorePki()` of the
  service row now CLEARS the mark (`observer(false)`), and an error answer
  is never marked, so a failed build-root is answered at once.

**And the third review took one of those fixes back and found one more.**
* **THERE IS NO EARLY EXIT FOR "THE ROOT IS HERE AND ITS BRANCH IS NOT".**
  The second round added one (three seconds of this process holding the
  new Root while the stored process branch did not hang from it). That is
  exactly the state `listenerAwaitsBranch()` describes as a Root published
  ahead of its branch, the window this hold exists to wait out: a
  `*process` read that lagged, answered pending or threw sent the answer
  after three seconds, at debug, with the port still on the old chain,
  which is #3102 again. Now that only an act that rebuilt the branch is
  marked, a branch is always coming, so the guard had no case left. A wait
  that does not converge runs the whole `LISTENER_HOLD_MS` and logs
  `STS-WORKER-0060`, which is the truth.
* **An answer held for a Root replaced AGAIN waited the whole budget** (two
  build-roots, or a build-root and an HSM re-key, answered by two workers),
  and logged a false `STS-WORKER-0060`. **Where the keystore reads the
  store** (product, or `keys.source` `persisted`) the wait now ends as
  SUPERSEDED, at debug, when the Root this process holds after a look is neither the one
  asked for nor the one held when the wait began (recorded per wait, since
  the wait is shared by fingerprint) AND the listener chains to it
  (`tls.heldRootFingerprint()`, `tls.listenerChainsTo()`). So a superseded
  answer never goes out while the port is on a stale chain. ~~One limit: if
  this process already held the later Root when the wait began, it cannot
  tell it from the old one, and the wait runs out as before.~~ **Closed by
  the fourth review**: that is exactly two build-roots back to back on two
  workers, so the worker now names the Root its act REPLACED
  (`x-sts-pool-listener-root: NEW;REPLACED`, from `pki_admin.ts` through
  `pki.listenerRootReplaced()`), and the wait excludes that one instead
  (the Root held when it began only when the worker named none). **The
  replaced Root is read inside `buildRootNow()`** (`built.replaced`), under
  the per-process queue and the cluster claim with the row read again (the
  review of #3139): read by the act before it was queued, a second act
  behind a first named a Root two steps back, as did a worker's copy
  behind the store, and the front ended its wait as superseded before the
  port moved. **And superseded is judged only against the store's CURRENT
  Root, as READ** (the re-reviews of #3139): a look must have read both
  rows — `keystore.applyStoredChange()` answers `read: true` only when it
  loaded the row, `read: false` where the keystore does not merge PKI rows
  (`mergesPkiRows()`: development, unless `keys.source` is `persisted`) —
  with no error and no write of ours pending, and the Root held must be
  the one the service row gave in that look. Excluding the two named
  Roots let a copy two Roots behind pass as later (`R2;R1` named, R0
  held), and the answer went out with the port on R0. **Where nothing is
  read, nothing supersedes, and that brings the first complaint back
  there**: without a persisted store (development, unless `keys.source`
  is `persisted`) two Root replacements back to back on two workers hold
  the first answer the whole `LISTENER_HOLD_MS`, 20 s, and log
  `STS-WORKER-0060`, even though the port already presents the later
  Root's chain. That is the trade-off chosen (the merger, 2026-12-22): a
  slow answer and a log line where nothing was read, rather than an answer
  sent while the port is on a stale chain. An ordered marker (a generation in the service
  row, or the Root's notBefore and serial) was the other way, and was
  refused: where the row is not merged each worker's copy is its own, so
  two workers number their Roots from different copies and a later Root
  can carry the lower number, the same false "later" again; and two
  builds in one second leave notBefore tied with a random serial. In the
  same mode `buildRootNow()`'s `replaced` is the worker's copy, which is
  harmless now that it is asked only where a read is real.
  `tests/front_listener_hold.js` C16 and C16b (the real non-persisted
  path) and P0–P2 (a persisted keystore over a merging store in memory,
  its first read failing in P2).

**And the fourth review found the window of the hold itself unguarded.**
While an answer is held (for the settings catch-up or the listener), its
stream had no `error` listener, and node emits an IncomingMessage's
failure only to a listener: a worker connection cut in that window left a
destroyed stream that the hold then piped, which never ends, so the client
waited for nothing and the request never finished. And the request was
not yet `answered`, so its ticket ended as abandoned though the worker had
run the act. `request_pool.js`'s `receive()` now marks a held answer
`answered` on arrival (never resent, never a 502: a client told the
build-root failed would build a third Root), listens for its failure, and
on release forwards nothing once the request is finished, the client gone
or the headers sent; a failed answer is ended as a truncation
(`STS-WORKER-0029`). `tests/front_listener_hold.js` C16-C19.

**What it does not cover is another NODE.** Each node re-issues its own
listener when the two rows reach it through the change log, and no answer of
this node passes through another node's front, so a client behind a balancer
can still meet a node that has not caught up. Closing that would need every
node to acknowledge a hierarchy before the answer, which nothing here does.

## THE SOCKETS THIS MODULE DOES NOT HOLD ARE TOLD TOO (2026-09-21)

**`build-root` re-keyed the main port and the debugger and left two sockets
behind.** `applyAnchors()` reaches only the listeners registered through
`trustClientCertificatesOn()`. LDAPS 636 (`ldap/ldap_server.js`) and every
realm's SPIRE Server API (`spiffe/spiffe_server.ts`) set their context ONCE,
when they bound, so after a Root replacement both presented a chain under a
Root nothing held, and `tests/protocol/sts_ldaps.js` and `sts_spiffe_grpc.js`
failed with `unable to get local issuer certificate` in every mode, until a
restart. This module's own log line said "one anchor covers LDAPS 636" the
whole time.

**`onServerCertificateChange(fn)` is an observer, not a rule-3e slot**: both
owners already require this module in the ordinary direction and load after
it. `takeIssuedCertificate()` notifies it after `applyAnchors()`, in whichever
process adopts the re-issued certificate — which is the process holding the
sockets in all three arrangements (one process; the front process reconciling
after a worker's `build-root`; a cluster node adopting another's hierarchy).
LDAPS calls `setSecureContext()` with the current certificate and chain;
SPIFFE re-mints its server SVID and hands it to grpc-js's
`updateSecureContextOptions()`, whose watcher calls `setSecureContext()` on the
bound http2 server. Both apply to the NEXT handshake. An observer that throws
is `STS-TLS-0033`; a realm whose SPIFFE socket could not be re-keyed is
`STS-SPIFFE-0114`. **A new socket that presents this certificate owes a
registration here**, or it has the same bug.

**A REPLACED LISTENER CERTIFICATE IS ANNOUNCED (#245, 2026-09-26).**
`takeIssuedCertificate()` sends `tls-certificate-changed` through
`ssf/service_signals.ts` when a certificate this service had ALREADY issued to
the listener is replaced by a different one (a rebuilt process branch or Root,
a reissued TLS Issuing CA). It goes to EVERY realm's streams, because one port
serves them all. The library is required lazily inside
`announceCertificateChange()`: this module loads at 20 and Shared Signals at
23b. The first certificate a process takes over its self-signed bootstrap is
NOT announced at that moment, because nobody could have pinned the bootstrap.
It is compared with what the SERVICE last announced once the port is bound
(#264, next section). A worker never announces, because it adopts and never
certifies. In a cluster each node re-issues its own listener, so each
announces its own fingerprints.

## ONE SESSION-TICKET KEY FOR AN ACTIVE-ACTIVE CLUSTER (2026-09-27)

The cluster mode's tlsfuzzer run (#212) found that TLS resumption behind the
balancer failed about half the time. OpenSSL seals a session ticket under a
random key of each TLS context's own, so a ticket node A issued could not be
opened by node B. `session_tickets.ts` is the fix, and its header is the
argument. The short version:

* **A key in the store, not in any node.** It is 48 random bytes (what node's
  `setTicketKeys()` takes), in the persisted, service-wide
  `tls.sessionTicketKey` store, sealed under the KEK and replicated by the
  change log.
* **Rotation deletes the old key.** The cluster job `tls.ticket-key-rotate`
  replaces the key every `tls.sessionTicketRotationS` (3600 s), and the old
  key is not kept. That bounds how long a captured ticket can yield a resumed
  session's secrets, at the cost of one full handshake per client after each
  rotation.
* **Applied at every connection.** `track(server, label)` hangs a
  `connection` listener that calls `setTicketKeys()` before the handshake.
  Every connection, not only on change, because `setSecureContext()` (a
  re-issued certificate, a truststore change) puts a random key back
  without telling anybody. **Only `ldap_server.js` (LDAPS' `.server`) calls
  it.**
* **Not on a listener that asks for a client certificate** — the main port
  and the debugger's. A resumed session hands the server the leaf alone, and
  `common/revocation_status.js` walks it with the chain THIS PROCESS
  remembered from the full handshake (`tests/tls_resumed_chain.js`). The
  first version shared the key on all three, and the cluster mode's XACML
  jobs went red: the remote PEP's session resumed on the node that had never
  seen its chain, and product mode's hard-fail refused a certificate that had
  verified. With a key per node the other node cannot open the ticket, so the
  client makes a full handshake and presents its chain. tlsfuzzer's main-port
  resumption probes fail across nodes as they did before, a cluster-only
  exception (`perNodeTicketKey`). A new TLS listener that asks for no client
  certificate owes a `track()` call.
* **Nothing is shared outside active-active.** One node answering (one
  process, request workers where only the front process holds a socket, or
  active-passive) keeps OpenSSL's own keys, which never reach a store. That
  is the stronger arrangement, so the job is off there and `current()`
  answers null. A listener that held the shared key when sharing turned off
  is given a fresh random key once.
* **The listener KEY is still per node.** A client that does a full
  handshake on one node and checks the other node's signature against the
  first node's key fails. That is tlsfuzzer's different-SNI probe and the
  TLS 1.2-ticket-as-PSK probe, both recorded as cluster-only exceptions
  (`perNodeKey`, `clustered: true`) in `tests/protocol/tlsfuzzer_kit.js`.
* **Codes.** `STS-TLS-0036` is a key that could not be applied;
  `STS-TLS-0037` is a stored key that is not 48 bytes.

`tests/session_tickets.js` holds it over real handshakes, with a control for
each claim.

## A RESTART IS ANNOUNCED TOO: WHAT THE SERVICE LAST ANNOUNCED IS KEPT (2026-09-26, #264)

Until #264, a restart was never announced. The listener KEY was made at every
start (`makeServerCertificate()`), so even a product restart with the Root
kept presented a new leaf. A receiver that pinned the old one learned nothing.
**Since 2026-10-08 the key and, while it is current, the certificate are kept
per node where minted state persists** (next section), so a plain restart of
one node presents the leaf it presented before and announces nothing; what
this section announces is a start that presents something else.

**The record.** `tls.listenerAnnounced` is a `realms.sharedMap()`
(`scope: 'shared'`, `retain: 'keep'`). It is keyed by algorithm unit (`rsa`,
`ml-dsa-65`, …), the `unit` the event names, and holds
`{ fingerprint256, at }`. `takeIssuedCertificate()` writes it on every
re-issue. `listen()` writes it at start. `server.js` calls `listen()` from
the main port's listening callback, so the socket is bound by then.

**At start.** `listen()` compares every owned, ISSUED certificate
(`listenerCertificatesOwned()`, `selfSigned === false`) with the record, and
sends ONE `tls-certificate-changed` for the units that differ, with the new
reason `restarted`. That reason is for this type only (`ssf_events.js`'s
`spec.reasons`). `from` is the recorded fingerprint.
- A unit with no record is recorded and not announced: nothing was announced
  for it to differ from.
- A first issued certificate taken AFTER `listen()` (a hierarchy that
  arrived late) is compared at once, in `takeIssuedCertificate()`.
- Neither path throws into a start.

**FOR THE SERVICE, NOT PER NODE (rcbj's rule that no node is ever exposed).**
- A receiver reaches the service's address, whichever node answers there.
- A node cannot remember itself. Its membership id is a fresh UUID at every
  start (`cluster/CLAUDE.md`), and `cluster.nodeName` is stable only where
  the platform keeps host names.
- So the record is shared through the store and any node compares against
  it, which is #162's arrangement for the process CA.
- It also catches a node that JOINS with a leaf nobody was told of.
- **The cost, stated in `docs/`**: in a cluster a node's start is announced
  whenever another node announced after it, because each node has a listener
  key of its own. `from` is the certificate the SERVICE last announced, which
  another live node may still present. Receivers behind a balancer should pin
  the Root.

**It persists only where minted state does**: product mode on postgres, a
cluster, or a dispatched pool with a real KEK (`persistence_minted.js`'s
`enabled()`).
- In `memory` mode, on an `ldif` store and in a single-process development
  service, the record dies with the process, so a restart is not announced.
- Development builds a new Root at every start, so nothing could have been
  pinned across a restart there anyway.
- An EPHEMERAL KEK run (a development pool) clears every row it finds, so a
  restart is not announced there either.

**Never recorded, never announced**: a self-signed bootstrap, a supplied
certificate (`tls.certificateFile`) and a request worker's handed-in copy.

**Tests:**
- `tests/listener_certificate_restart.js` runs five starts over one stub
  store, in product mode with a file KEK and persisted keys (next section
  says what each proves). A start under another node name presents a new
  leaf under the same Root and is announced once, from `listen()`. With no
  store, nothing is announced.
- `tests/service_key_signals.js` E2–E7 covers the rest in one process.
- No HTTP job can restart the service it talks to, so none covers this.

**THE EVENT FIRES BEFORE THE REALM BRANCHES ARE REBUILT, AND ITS FIRST RUN
FOUND TWO OLDER DEFECTS THAT ORDER EXPOSED.** `build-root`'s
`rebuildEveryScope()` rebuilds the process branch first — which re-issues this
listener certificate and fires the observers — and each realm's branch after.
So the SPIFFE re-key minted an SVID while the default realm's branch still hung
from the old Root: `issueUnder()` repaired it, and (1) `spiffe_ca.ts` returned
the chain of the authority it had read BEFORE that repair, so the socket
presented a leaf with the wrong issuer beside it (`unable to verify the first
certificate`); (2) the repair queued behind the deliberate rebuild and built
the branch AGAIN, leaving two Intermediates of one name and one CRL address
(`sts_pki_distribution_points`). Both fixed at the source, 2026-09-21: the
chain comes from what `issueUnder()` returns, and `common/pki.js`'s
`repairBranch()` re-asks "is it stale?" inside the build queue. **An observer
that ISSUES must not assume the realm branches are current when it runs.**

## THE LISTENER KEY IS KEPT PER NODE (2026-10-08)

**rcbj: "#162 was supposed to generate a key pair if one didn't already exist
in the database. Not recreate it on every restart with a persisted volume."**
The Root and the process branch were kept; the listener's own key was made at
require time (`makeServerCertificate()`, `makeMlDsaServerCertificate()`) and
certified afresh at every start, so every restart of a product container
presented a new key pair and a new certificate. #162's decision 2 still binds:
**each node keeps its OWN listener key**, no listener private key is shared
between nodes, the process CA is one shared authority, and no node address is
published anywhere. The header *THE LISTENER KEY IS KEPT PER NODE* in
`tls_server.js` is the argument; the short version:

* **Where.** `tls.listenerKeys`, a `realms.sharedMap()` (`scope: 'shared'`,
  `retain: 'keep'` by default), so it persists exactly where
  `tls.listenerAnnounced` does: product mode on postgres, a cluster, a
  dispatched pool with a real KEK (`persistence_minted.js`'s `enabled()`).
  Every row is sealed under the KEK like every minted row. Not a table of its
  own, for `common/CLAUDE.md`'s *where does this service keep a private key*
  reason. Elsewhere (development, `memory`, `ldif`) the map dies with the
  process and the key is made per start, as before; an ephemeral-KEK pool
  clears the rows it finds. It is a CELL-tier store (`persistence/tiers.js`).
* **Keyed `unit@node`** — `rsa@node-a`, `ml-dsa-65@node-a`, #264's units —
  the node being `cluster.nodeName`, else the host name (`cluster.js`'s
  `nodeName()`). **Two nodes given ONE name would share a key**: the cluster
  stacks name theirs (`node-a`/`node-b`), AWS, GCP and Azure set
  `STS_CLUSTER_NODE_NAME` per node, and the compose stack's single node is
  `hostname: sts`. A RENAMED node makes a key of its own; the old row stays,
  unread.
* **Each node holds only its own row.** The store is replicated, so the
  map's `reconcile.restore` admits a row only when it names this node, at a
  start's restore and at replication alike. Another node's row is opened by
  the persistence layer and dropped; it is never held in this node's memory.
* **When.** Settled the first time `common/pki.js` asks the registration for
  the public key (`settleListenerKey()`), inside `pki.start()` — after the
  minted rows are restored, before anything binds. The record keeps the key
  its self-signed bootstrap is over until `takeIssuedCertificate()` takes a
  certificate over the settled key and swaps both in one step, so a socket
  never holds a key without its certificate. With `pki.autoBuild` off nothing
  is certified, so nothing is settled or stored, and the self-signed
  certificate is per start as it always was.
* **A stored key that no longer fits** — another algorithm, an RSA modulus
  other than `tls.selfSignedKeyBits`, a row that will not parse — is replaced
  by the key made at this start, `STS-TLS-0048`.
* **THE CERTIFICATE IS KEPT TOO.** The row also holds the certificate this
  node last took over that key, its chain and what it was issued for (the
  name, key usage and extensions — `listenerIssuance()`). At the next start
  the registration offers it (`heldCertificate`), and `pki.js`'s
  `heldCertificateCurrent()` presents it again when it is over the same key,
  its chain is the process branch held NOW (the Issuing CA and the
  Intermediate, certificate for certificate, and the branch chains to the
  Root), more than a third of its validity remains, and the register still
  records its serial unrevoked. Otherwise a new one is issued over the same
  key. It is read from the node's row and not the `tls:server` slot because
  that slot holds one node's record at a time (#162).
* **So a plain restart presents the same leaf**, and #264's comparison finds
  nothing to announce. `takeIssuedCertificate()` returns early for the
  certificate it already presents, so a second `certifyRegistered()` in one
  life re-keys no socket and tells no observer.
* **What still changes the leaf, over the SAME key**: `build-root`, a rebuilt
  process branch or a reissued TLS Issuing CA (the chain is no longer the
  one held, and the observers — LDAPS, SPIFFE, the debugger, the request
  workers' bundle — are told exactly as before); a changed `tls.hostnames` or
  `tls.ips`; a revoked or nearly expired leaf. **What changes the KEY**: a
  wiped volume (or KEK), a renamed node, a changed key size or algorithm, and
  every start where minted state does not persist.
* **Everything that holds the key agrees.** The swap happens in the front
  process before `server.js` hands `serverCertificate()` to the request pool,
  so workers are handed the kept key at fork; a later re-issue is over the same
  key, so the bundle that carries no key (`reconcileTheListener()`) is still
  right. LDAPS, SPIFFE and the debugger listener bind after `pki.start()` and
  read the record; `onServerCertificateChange` is unchanged. A worker
  (handed in) and a supplied certificate settle nothing.

`tests/listener_certificate_restart.js` holds it: a second start over the same
store presents the same key and certificate and announces nothing; another
node name gets a key of its own (and is announced as a restart, from the
service's last announcement); a changed `tls.selfSignedKeyBits` makes a new
key; a start with no store makes a key per start.

## THE LISTENER CERTIFICATE IS RENEWED WHILE THE PROCESS RUNS (#2220, 2026-11-25)

`pki.start()` and the console's Renew re-issued the listener certificate over
the same key once less than a third of its validity was left, and nothing
else did, so a node that ran past that point without a restart presented a
certificate nobody renewed. **`tls.server-certificate-renew` is a PER-PROCESS
job** (`tls_server.js`, *THE LISTENER CERTIFICATE IS RENEWED WHILE THE PROCESS
RUNS*), for this file's rule that a socket is one process's: every node's
front process holds a leaf over its own listener key, so a cluster job would
renew one node. It is registered in every process and off in a request
worker. Its run goes through `request_pool.js`'s `reconcileTheListener({ renew:
true })`, the one listener pass at a time, so a renewal never races a
hierarchy reconcile on the socket, and the renewed bundle reaches the workers
by the IPC path a rebuilt hierarchy already takes. The renewal is
`pki.certifyRegistered({ repairBranch: false, renewWithinMs })` — the call a
start makes, with `tls.serverCertificateRenewLeadDays` as a lead on top of the
third (`pki.heldCertificateCurrent()`'s `renewWithinMs`) — and never builds a
branch. `tls.serverCertificateRenewal` off is the way back.
`tests/key_renewal.js` B holds it.

## WHAT THE SOCKET PRESENTS, ASKED FROM ANY PROCESS (2026-09-26, #248)

The SAML identity provider's metadata publishes the certificate its back
channel presents (`saml/listener_keys.ts`), which needs every LEAF the main
port presents — with `tls.certificateAlgorithms` naming two, OpenSSL picks
per client — as the SOCKET presents them. `presentedCertificatePems()` is
that answer: in a process that owns the socket, every entry of
`SERVER_CERTIFICATES`; in a handed-in process, the first leaf it was handed
and **the other leaves handed with it**. Until #248 only the first travelled:
a worker's other entries were certificates the worker made for itself and
nothing presents, so a worker would have published an ML-DSA leaf nobody
serves. The others now travel beside the chain — `STS_TLS_SERVER_EXTRA_CERTS_PEM`
at the fork (concatenated, public, the chain's argument) and
`extraCertPems` in every re-issue's `serverCertificateBundle()` — and a
worker adopts them with the rest. Public material only; no key moves that
did not already. **In a cluster each node's leaves ride on its membership
row** (`cluster/CLAUDE.md`), because no node can ask another's socket.

## THE TRUSTSTORE IS A TEST CONTROL ONLY IN DEVELOPMENT MODE (2026-09-12)

*History: both routes were deleted by #597 — see* MONITORING → TLS
CONNECTION, AND NO OPEN DOOR *at the end of this file.*

`POST /tls/trust` and `POST /tls/trust/clear` answered anybody who could reach the port,
and since 2026-09-06 an anchor decides whose client certificate becomes an IDENTITY — a
directory entry, a group, a role, and for a remote XACML PEP the documents this service
enforces its own access with. **In product mode both answer 403**, naming
`tls.trustAnchorsFile`: a PEM file read at require time, before any listener is created
from `secureContextOptions()` (which is why it pushes into `anchors` directly — `addAnchors()`
re-applies the context to listeners that do not exist yet). A file that cannot be read, or
holds no certificate, is FATAL.

**The mode is asked in the DEFAULT realm** (`truststoreOpenToAnybody()`): the anchors are
one array for every listener in the process, so a realm left in development inside a
product process must not be a way to add one.

**REFUSED RATHER THAN GATED, AND THAT IS A STRUCTURAL CHOICE.** The natural gate is
`/admin-api`'s access token with `admin:write`, and that verification is middleware inside
`mgmt-api/admin_api.ts`, exported as nothing — a copy here would be a second answer to who
may administer this service. **That argument still holds for these two routes and they are
unchanged**; what it no longer implies is that product mode has no runtime door. It read
*"there is no management-API truststore operation either … the runtime door still to
build"*, and the next section is that door.

## THE GATED DOORS: `/admin/tls/trust` AND `/admin-api/tls/trust` (2026-09-12)

The runtime door the section above was missing, built the way that section said it had to
be: behind the gates that already exist rather than a copy of one here. The console page
lists every anchor — subject, issuer, serial, validity, SHA-256 fingerprint and **source**
(`file` for one read from `tls.trustAnchorsFile`, `runtime` otherwise), paged — with an add
form and a Remove button per row; `GET /admin-api/tls/trust` and `POST
/admin-api/tls/trust/{add,remove}` are its twins (rule 7). Both answer in both modes.

**THIS MODULE OWNS WHAT A CERTIFICATE IS AND NOTHING ELSE.** `truststore` — `list`, `add`,
`remove` — is the whole interface: `describePem()` now also reads the issuer, serial,
validity and `ca` off OpenSSL (it reads the ML-DSA anchors forge cannot), each anchor
carries `source` and `addedAt`, and `removeAnchor()` takes ONE fingerprint in either the
colon or the plain-hex spelling. The vocabulary, the audit row (`admin.truststore.change`)
and the sentences are `admin-core/admin_actions.ts`'s `truststoreAction()`; the reply is
`admin-core/admin_views.ts`'s `truststoreJson()`.

Four things about it are decisions:

* **`add` IS STRICT AND `POST /tls/trust` WAS NOT** (until #597 deleted it). Through
  the gated doors a bundle with
  one block OpenSSL cannot read is refused WHOLE, checked before anything is pushed — an
  unparseable `ca` entry makes the next `setSecureContext()` throw on every listener, which
  `applyAnchors()` logs while the listeners keep their old context and the page says
  otherwise. The test control kept accepting what it was given while it existed.
* **THERE IS NO BULK CLEAR ON EITHER GATED DOOR.** `clearAnchors()` stayed behind
  `POST /tls/trust/clear` only, and is reached by the in-process tests alone since
  #597. A clear's reach is every client certificate every other
  caller relies on, and `tests/CLAUDE.md` records one unguarded clear costing a remote PEP
  its identity for the rest of a run. Removing a `file` anchor IS allowed, and both the
  page and the reply say it comes back at the next start.
* **NOTHING IS PERSISTED**, which is the rule this array already follows (the note above
  `anchors`). The durable door is still `tls.trustAnchorsFile`. *Superseded later
  the same day — see* A RUNTIME ANCHOR SURVIVES A RESTART *below.*
* **THE SLOT IS FILLED BY `common/protocol_stack.ts`, NOT BY THIS MODULE, AND THAT IS
  FORCED.** This module is really first loaded from INSIDE `admin-ui/admin.ts`'s require —
  `admin.js` → `admin-core/admin_views.ts` → `spiffe/spiffe_auth.ts` → here — so a
  `require('../admin-ui/admin')` at its top level would be a cycle and would find no
  `setTruststore` on that module's half-built exports. The stack fills it on the line after
  it requires this module, where both are whole. **That load order is itself worth
  knowing**: the documented position of this module is 20, and its routes are in fact
  registered during 18.

**BOTH DOORS ARE PINNED TO THE FRONT PROCESS** with request workers
(`common/request_pool.js`'s `NEVER_DISPATCHED`, beside `/tls`). The array is the
configuration of listeners only that process holds, so a worker changing its own copy
changes nothing a handshake reads — the socket argument the listener certificate made on
the same day, read a third time. **It took the simpler of the two shapes: a PIN.**
**Sharing it as a row would not have fixed that** — `tls/tls_server.js` records that it
WAS briefly a shared store, and even agreed on everywhere the list matters only where it
can be applied — so the request goes to that process, which is not SPIFFE's hour-long
pin: SPIFFE's authority was state that happened to be private, and this is configuration
of a socket. `tests/truststore_admin.js` pins the primitives, the slot,
the layer, the pin and the product refusal, the last three in a child process, and asserts
the add and the remove as a REAL HANDSHAKE on a registered listener; `sts_admin_api_operations`
and `sts_admin_console` drive both doors over HTTP with a CA they mint and remove.

## THE ADMISSION RULE, UNDER PARANOID PKI MODE (#1360, 2026-11-06)

Before #1360 this store took anything OpenSSL could parse, so a self-signed LEAF
became an anchor for itself. With `anchor-admission` applying (the mode ASKED IN
THE DEFAULT REALM, as `truststoreOpenToAnybody()` asks it, because these anchors are
every listener's), `addAnchors()`'s strict path and the file's loader hold each
block to `pki.anchorProblemSync()`. **The rule is the signer truststore's, and the
synchronous door exists for this store**: `truststoreAction()` answers in the same
tick, and the file is read at require. An intermediate is allowed too, since
OpenSSL builds through one, and it may chain to the service Root.

**A STORED ANCHOR THE RULE NOW REFUSES IS KEPT AND REPORTED** (`STS-TLS-0056`, the
row's `unadmittable`), because taking a working deployment's anchor away silently
is worse than an operator reading a red row. **A BLOCK OF THE FILE IT REFUSES IS
LEFT OUT, NOT FATAL** (`STS-TLS-0057`): an expired CA in the file must not stop the
service, and an anchor left out trusts less rather than more. `common/CLAUDE.md`
(3dd) argues the mode.

**TWO ANCHORS WITH ONE SUBJECT (#1242).** OpenSSL looks an issuer up by subject
name, compared canonically, and narrows by the authority key identifier only
when the certificate being verified carries one; it does not try the next
same-name anchor when the signature fails. Which one it finds first is NOT
promised (it follows the order of `ca`, which a restart rebuilds from the
file, the directory and the Root in an order the store need not keep), so
nothing here says "earlier" or "later". Two anchors share a subject when their
canonical names are equal and their subject key identifiers do not tell them
apart (either has none, or both the same); the add keeps both and warns with
both fingerprints, the log line carries `STS-TLS-0064` (the warning does not:
it names the caller's subject, so it is not fixed help text), and EACH row's
`shadowedBy` names the other (the lowest fingerprint, when several share it).
The candidates are every anchor a listener verifies against: the rows, each
listener's own `trustAnchorsFile` and the service Root. The names and key ids
are read by `common/crypto.js`'s `certificateLookupNames()`, whose name
reading (`certificateNameRdns()`) `pki.js`'s `rdnsOfName()` asks too; this
file parses no ASN.1.

**THE HANDSHAKE PROMOTES ONLY A SELF-SIGNED ANCHOR, AND RE-ASKS WHAT OPENSSL
MAY NOT HAVE REPORTED** (`recogniseInstalledAnchor()`). A refused client certificate is taken as
verified only when it IS an anchor of that listener by fingerprint, is
self-signed (names equal, signature verified under its own key), another
anchor of that listener has its subject with a different fingerprint, OpenSSL's
error is `DEPTH_ZERO_SELF_SIGNED_CERT`, `CERT_SIGNATURE_FAILURE` or
`SELF_SIGNED_CERT_IN_CHAIN`, and `crypto.js`'s `presentedAnchorProblem()` finds
nothing: node reports ONE error of the chain, so the sslclient purpose
(extendedKeyUsage naming `clientAuth` when present, keyUsage holding
digitalSignature or keyAgreement when present), the validity and unhandled
critical extensions are asked again. **`UNABLE_TO_VERIFY_LEAF_SIGNATURE` was in
that list until the review of #1994 and must not come back**: it is what an
Intermediate installed alone, or an outside authority's end entity installed
alone, gets, and promoting it made any such anchor an identity for whoever held
its key — certificate sign-in, `/xacml/pep/*`, RFC 8705. "Self-signed" is not
node's `checkIssued(self)`, which refuses a self-signed end entity whose
keyUsage lacks keyCertSign; `certificateSelfSigned()` says why.

**`peerChainOf()` makes a leaf its own issuer only when it is a self-signed
anchor.** Any other anchor presented as a leaf walks like any leaf, so the path
rules, `holdPeer`, revocation and the curve check see its real issuer. A
certificate a shadowed anchor issued stays refused while both are installed;
two anchors whose subject key identifiers differ are a rollover: no warning,
and both verify. `tests/tls_same_subject_anchors.js` holds all of it.

## THE PROTOCOL POLICY, AND THE BIND ADDRESS

**`protocolOptions()` is where `tls.minVersion`, `tls.ciphers` — and since #212
`tls.groups`, `tls.signatureAlgorithms` and the renegotiation refusal — are stated for every TLS
socket this process owns** — it rides in `secureContextOptions()`, so every truststore
change re-applies it to every registered listener (the main port among them),
`server.js` passes it when creating the main port, and
`ldap_server.js` asks for it for LDAPS. **The cipher list is BCP 195 by default since #140
(2026-09-22, rcbj's decision)** — the TLS 1.3 suites first, then RFC 9325 section 4.2's four
ECDHE AES-GCM suites for TLS 1.2 — with `honorCipherOrder`, so the server's order wins and
TLS 1.3 is what a modern client gets. It is the FAPI 2.0 Security Profile's section 5.2.2,
made every listener's default rather than a FAPI switch, because a cipher suite belongs to
the socket and a profile to a realm; `tests/protocol/sts_fapi2.js` proves the handshakes (TLS
1.3 preferred, a TLS 1.2 GCM suite accepted, a CBC suite refused). The floor is still node's
TLSv1.2, which FAPI 2.0 allows. **A cipher list that builds no context is
FATAL at require time**: found later it would be a TypeError from `createServer()`, or a
listener silently keeping its old context after a `setSecureContext()` throws.
**This module created two of those sockets until 2026-09-16 and creates none
now**, which changes nothing about where the policy is stated and everything
about who applies it: `server.js` and `ldap_server.js` do, and a caller that
forgets to ask gets node's defaults rather than this service's.

The bind address is the caller's — `global.host` through `helpers.listenHost()` — for the
same reason. The self-signed fallback certificate's three literals are
`tls.selfSignedKeyBits`, `tls.selfSignedValidityYears` and `tls.selfSignedOrganization`,
defaults unchanged; the CN is still the first of `tls.hostnames`.

`tests/ldap_tls_product_mode.js` asserts the 403, the anchors file (and its fatal
refusal) and the fatal cipher list. **Its real-handshake assertion that
`tls.minVersion=TLSv1.3` refuses a TLS 1.2 client was made against 8443 until
2026-09-16**, and is made against LDAPS 636 now — a socket another module
builds from the same `protocolOptions()`. Mutation-tested against the product
refusal removed.

## EVERY SETTING PER LISTENER, AND TLS 1.3 BY DEFAULT (#429, 2026-10-02)

rcbj asked for two things. First: "all of the settings available on each tab
(besides Listeners) on the Server Configuration->Listeners page to be per
listener". He chose every TLS listener, each with its own certificate and
truststore, each inheriting the service-wide value unless set. Second: "TLS
v1.3 to be the default for all TLS listeners". `tls.disableTls12` now defaults
to on.

* **The rows are generated.** In `common/config.js`, `PER_LISTENER_SETTINGS` and
  `TLS_LISTENERS` produce `listener<Id>.<name>`.
  - Each row has the service row's type, plus a way to say inherit: `inherit`
    in an enum (a bool becomes inherit/on/off), or an empty string.
  - Each is per process, and restart-only exactly where its service row is.
  - Keys have two segments because the appconfig files nest one level.
  - A realm's own listener has the same set as `listener.<name>`.
* **One resolver: `policyFor(kind, realm)`.**
  - `ownValue()` answers a listener's own value, or undefined to inherit.
  - `pick()` falls back to the service-wide row.
  - The policy carries everything `protocolOptions()` and
    `secureContextOptions()` need: floor, TLS 1.2 list, groups, signature
    algorithms, suites, post-quantum only, client authentication, and the
    truststore's own file and service-Root switch.
  - `spiffe` was split into `spiffeServer` and `spiffeBroker`.
* **The truststore is per listener.** `secureContextOptions(policy)` builds `ca`
  from the shared runtime anchors, then the listener's OWN anchors file (which
  replaces the service's file anchors for it), then the service Root where its
  switch says so.
* **Startup checks every listener.**
  - The service-wide checks come first, so an inherited bad value is named by
    its service-wide setting.
  - Then each listener's own policy must build a context, including its TLS
    1.2 list while TLS 1.2 is off; a broken list would otherwise wait for
    whoever turns TLS 1.2 on.
  - Each listener's own anchors file must read (`STS-TLS-0045`).
* **Certificates are NOT per listener, and will not be.** rcbj stopped
  #429's phase 2 (a certificate per listener) on 2026-10-02, before any of it
  was written, and DROPPED it the same day: "We are not doing that." The
  main port, LDAPS and the debugger share one certificate, as they always
  have, and the certificate rows (hostnames, IPs, algorithms, files) stay
  service-wide.
* **A REALM'S LISTENERS SHARE ONE CERTIFICATE (rcbj, 2026-10-02: "Each
  listener in a realm should use the same certificate").**
  - The default realm's main port, LDAPS and debugger present the one service
    certificate.
  - A custom listener (#472; a realm's own, #99, among them) presents its
    own: the operator's `certificateFile`, or one its owning realm's CA
    issues — the default realm's for a service listener.
  - The only listeners that present something else are those whose protocol
    requires it: SPIFFE's gRPC listeners present an X509-SVID of the realm's
    trust domain, and the cell channel presents a cell certificate.
  - A change that would give one realm two different listener certificates is
    against this rule.
  - **A NEW SERVER CERTIFICATE IS MADE ONLY WHEN A LISTENER IS DEFINED**
    (rcbj, 2026-10-02, for a realm's own port; widened by rcbj's D5 on #472,
    2026-10-07: "Files, else realm CA"). A custom listener (`tls/listeners.js`)
    with no `certificateFile` gets a `realm-tls` leaf from its owning realm's
    CA — the default realm's for one in `listeners.custom` — one slot per
    listener per node. No other setting or listener mints a server
    certificate. The service certificate is made once, at startup, and only
    re-issued over its own key when the Root is rebuilt. SPIFFE's SVIDs and
    the cell channel's leaf are their protocols' credentials, not server
    certificates in this sense.
* **Tests that need TLS 1.2 turn it on:**
  - `sts_tlsfuzzer.js` turns it on service-wide for its run (it is `exclusive`);
  - `tlsfuzzer_debugger.js` and `ldaps_no_certificate_request.js` set it in
    their environment;
  - `tls_protocol_policy.js` builds its listener with it;
  - `sts_fapi2.js` asserts whatever `/admin-api/listeners` says.

### Per-listener session cache and connection pooling (#429, 2026-10-02)

rcbj: "expose the size and timeout of the TLS Session Cache as a parameter
on each TLS listener tab as editable fields. Also, expose HTTP Connection
Pooling settings on each HTTP/HTTPS listener tab."

* **The session cache is two settings, both runtime.**
  - `tls.sessionTimeoutS` (300 since 2026-10-07, rcbj; 60 until then) is
    how long a session resumes, by ticket or
    by ID. It replaced `tls.mainSessionTimeoutS`, which was the main port's
    alone; `policyFor()` carries it and `protocolOptions()` hands it to
    OpenSSL as `sessionTimeout`, so a change reaches the next handshake
    through the secure context `reapplyPolicy()` rebuilds.
  - `tls.sessionCacheSize` (2048 since 2026-10-07, rcbj: "so there would
    actually be TLS connection pooling"; 0 until then) is how many TLS 1.2
    session IDs a listener
    keeps. **Node has no server-side session cache of its own**: it resumes
    by ticket, and by ID only through the `newSession`/`resumeSession`
    events. `attachSessionCache()` installs those on every listener that
    registers with `trustClientCertificatesOn()`, and on the cell channel,
    as a Map bounded by the size and the timeout READ AT EACH EVENT, so a
    change needs no re-application. 0 keeps nothing, which is what the
    service did before.
  - **Not on the SPIFFE listeners**, which have only the timeout: grpc-js
    offers no session-ID events.
  - **The session cache and the server name (RFC 6066 section 3,
    2026-10-07).** A session ID is resumed only under the server name it
    was made under; a different name, none, or a malformed one gets the full
    handshake the RFC asks for. Neither OpenSSL (on a TLS 1.2 hit it parses
    no name and only notes a mismatch) nor node's `resumeSession` event (it
    passes the ID alone) does it, so tlsfuzzer's
    `test-invalid-server-name-extension-resumption.py` failed on the
    debugger's listener the day the size went to 2048. Node 24's
    `onclienthello` carries the session id and the ticket flag only —
    `hello.servername` is absent, and `getServername()` is still false
    while `resumeSession` runs — so `installSessionNameSniffer()` reads
    the name from the raw ClientHello before the TLS engine (the
    pause-and-unshift `client_hello.ts` uses). `installClientHelloHook()`
    still wraps `TLSSocket.prototype._init` once and, for the servers
    `attachSessionCache()` registered, wraps each socket's `onclienthello`
    and `onnewsession` (`watchClientHello()`), preferring
    `hello.servername` when a node passes it. The cache keeps the name
    with the session and compares it byte for byte. It FAILS CLOSED: a
    name it cannot see refuses the resumption, and a node with no
    `_init` is logged as STS-TLS-0046 and resumes nothing by ID.
    `tests/listener_tls_policy.js` L5c holds it.
  - **A TLS 1.2 TICKET is held to the same rule after the handshake
    (#507, 2026-10-26).** Node resumes a ticket inside OpenSSL with no
    event, OpenSSL resumes one offered under another name, and nothing
    node exposes carries the name a ticket was made under: `servername`
    is false after a TLS 1.2 hit and the session's DER holds no name,
    with or without an SNI callback answering a context (shown by hand
    against a bare node server, 2026-10-26). What a resumed TLS 1.2
    session keeps is the MASTER SECRET of the session it resumes, so
    `attachSessionCache()` records, at the end of every full TLS 1.2
    handshake, the hello's name under a SHA-256 of that secret (read
    from `getSession()`'s SSL_SESSION), and on every resumed TLS 1.2
    connection looks it up and CLOSES the connection when the name
    differs (`STS-TLS-0052`) or this node has no record
    (`STS-TLS-0053`). Closed rather than resumed afresh: by
    `secureConnection` the handshake is over, and the connection is
    closed before node's HTTP server or anything else reads it
    (`prependListener`, `refuseNonNistCurveCertificatesOn()`'s
    arrangement). The record is per listener and per process, bounded by
    4096 entries and the listener's `sessionTimeoutS` (a ticket lives no
    longer), and a replicated shared store `tls.ticketNames`
    (`tls.presentedChains`'s shape, a CELL-tier store) carries it to the
    other nodes for a ticket sealed under the cluster's shared key.
    A mismatch closes at once; a resumed session this node has NO record
    of is held through one read barrier (`persistence.syncNow()`) and
    judged again (2026-10-27): behind a balancer the row is still
    replicating, and the cluster mode's tlsfuzzer showed that closing at
    once closed every quick reconnect through `sts-lb`. The four options the
    ticket listed, and why this one: turning TLS 1.2 tickets off
    (`SSL_OP_NO_TICKET`) also makes TLS 1.3 tickets STATEFUL, so every
    TLS 1.3 resumption would go through the per-process cache and die
    with it across nodes; node exposes no ticket callback to carry the
    name in; and no hook permits a full-handshake fallback after OpenSSL
    has accepted the ticket. **TLS 1.3 is left alone on purpose**: RFC
    8446 section 4.2.11 removes the server's check ("the server does not
    need to" compare) and section 4.6.1 binds the CLIENT to the same SNI,
    and OpenSSL resumes a TLS 1.3 PSK under another name (same probe).
    **Not on the SPIFFE listeners**, for the session cache's reason: grpc-js
    owns those servers and `attachSessionCache()` never sees them; they
    are TLS 1.3 only in practice. `tests/listener_tls_policy.js` L5d and
    L5e hold both.
* **Connection pooling is four settings, all runtime, on the HTTP
  listeners only** (main, the debugger, the plain-HTTP revocation listener,
  and a realm's own): `http.keepAliveTimeoutS` (60; it replaced
  `global.httpKeepAliveTimeoutS`), `http.headersTimeoutS` (0 = keep-alive
  plus one second, and never at or below the keep-alive),
  `http.maxRequestsPerSocket` and `http.maxConnections` (0 = no limit, and
  `Infinity` on the server: node refuses every connection at 0). They are
  properties of node's server object, read at each connection or request,
  so `registerHttpListener()` sets them and `reapplyPolicy()` sets them
  again when what `httpPolicyFor()` answers has changed. **And
  `http.maxHeaderBytes`** (#3235; 65536, node's own is 16384): a DPoP
  request signed with ML-DSA-87 is 18 KB of headers, and this service
  answered it 431. It is node's `maxHeaderSize`, which bounds HTTP/1.1, and
  `maxHeaderListSize` in the HTTP/2 SETTINGS, which bounds a stream once the
  client has acknowledged them (node announces no bound by itself). **A
  `--max-http-header-size` in NODE_OPTIONS decides until somebody sets the
  row** (`config.sourceOf()`, so setting it to its own default counts): it was the
  documented way until the row existed, and an upgrade may not overrule it. **The two hops
  behind a listener take 1 MiB** (`WORKER_REQUEST_MAX_HEADER_BYTES`: a
  request worker's server and the inter-cell one), because the listener has
  already decided and each adds headers of its own. The plain-HTTP main port
  (`global.https` off) is registered since then as well; until #3235 none of
  these settings reached it.
* **The per-listener integer rows inherit with `-1`**, beside phase 1's
  `inherit` and `''`. The rows are `listener<Id>.<name>` and a realm's
  `listener.<name>`, generated from `PER_LISTENER_SETTINGS` like the rest,
  and the Listeners page draws each listener's on its tab.
* **The two replaced settings are refused at start** (`REPLACED_SETTINGS`),
  naming their successors; `STS_TLS_MAIN_SESSION_TIMEOUT_S` is the one with
  an environment variable, and `deploy/aws/` passes
  `STS_TLS_SESSION_TIMEOUT_S` instead.

## AND WHAT THIS SERVICE OFFERS WHEN IT DIALS (#2406, 2026-12-01)

The outbound side mirrors this section's names: an outbound TLS profile
carries `minVersion`, `disableTls12`, `ciphers`, `tls13CipherSuites`,
`pqcOnly`, `groups` and `signatureAlgorithms`, each held to the listener row
of the same name, and the built-in `forward-secret` profile takes the
DEFAULTS of `tls.ciphers` and `tls.signatureAlgorithms`, never their values.
**A change to one of those rows' defaults therefore changes what every
product process offers outbound too** — that is intended (one BCP 195 list),
and the outbound guard's A6 holds the TLS 1.2 list to four ECDHE AES-GCM
suites. A listener-only parameter in a profile is refused (`STS-TLS-0083`).
The profiles, the rules and the gate are `common/CLAUDE.md`'s
*`outbound_tls_profiles.ts`*; the tab is Listeners → Outbound TLS.

## THE LISTENERS' POLICY (#423, 2026-10-02)

rcbj asked for:
- a "Disable TLS v1.2" flag on every TLS listener, including a realm's own;
- the TLS 1.3 cipher suites chosen one by one, with the post-quantum safe ones
  among them;
- a post-quantum-only toggle;
- per listener, a toggle that stops it asking for a client certificate and one
  that requires one.

The settings are drawn, all on Server configuration → Listeners
(`admin-ui/listeners_admin.ts`), along with the TLS group that moved there
from this page and, since #472, the Custom listeners group. `docs/v1.3.x/tls.md` has
the table.

* **A POLICY PER LISTENER, FROM ONE FUNCTION.** `policyFor(kind, realmId)`
  answers `{ disableTls12, pqcOnly, tls13Suites, clientAuth }`:
  - the kinds are `main`, `ldaps`, `debugger`, `custom`, `spiffe` and `cell`
    (`custom` was `realm` until #472, and takes a listener id where that
    took a realm id);
  - `protocolOptions(policy)` turns a policy into node's options;
  - `clientAuthOptions(mode)` turns it into `requestCert` / `rejectUnauthorized`;
  - with no argument, `protocolOptions()` is the process's policy, which is
    what every caller that predates #423 still passes.

  A custom listener reads its definition's `tls` block and `clientAuth`
  (`common/listener_map.js`) and inherits the process's unless set. `spiffe`
  and `cell` get no client authentication: their protocols fix it.
* **RUNTIME, AND RE-APPLIED IN PLACE.** The floor, the suites and the groups are
  baked into a secure context, and node reads `server.requestCert` /
  `server.rejectUnauthorized` at each connection. So:
  - `config.onOverridesChanged()` and `realms.onChange()` call `reapplyPolicy()`;
  - it compares each registered listener's policy with the one it last applied
    and re-keys only those that moved;
  - registered listeners (`trustClientCertificatesOn(server, label,
    certificateOf, { kind, realm })`) are re-keyed through `applyAnchors()`,
    which now carries each one's policy and sets the two server properties;
  - SPIFFE's gRPC credentials and the cell channel register an applier
    (`registerPolicyApplier()`).

  No listener is rebound, so no connection is dropped. **LDAPS is registered
  now**, which it never was: it may ask for a certificate, and a required one
  needs the truststore.
* **`tls.ciphers` IS THE TLS 1.2 LIST ALONE.** A `TLS_` name there stops the
  service (`STS-TLS-0042`), and a write of one is refused (`STS-TLS-0043`).
  `protocolOptions()` always puts the TLS 1.3 suites first and never passes an
  empty set, because a node cipher string with no `TLS_` name turns TLS 1.3 off.
* **POST-QUANTUM SAFE MEANS THE KEY EXCHANGE TOO.** A TLS 1.3 suite is only the
  record protection. The 256-bit suites survive Grover's algorithm with 128
  bits; the 128-bit ones do not. A recorded session is protected from a later
  quantum adversary only by an ML-KEM group. So `pqcOnly` means:
  - the 256-bit suites;
  - the ML-KEM groups of `tls.groups`, or SecP384r1MLKEM1024 where it lists none (#3753);
  - TLS 1.3 only.

  It does not restrict the signature algorithms. The rules between these
  settings are `config.addWriteRule()` rules owned here (`policyWriteRule()`).
  A realm listener's is in `realms.js`'s `listenerOverrideProblem()`.
* **TESTS.** `tests/listener_tls_policy.js` drives real `openssl s_client`
  handshakes against listeners built as `server.js` builds them, and against the
  real LDAPS socket. The settings are changed through `config.setOverride()` and
  `realms.setOverride()`.

## WHAT tlsfuzzer FOUND (2026-09-26, #212)

tlsfuzzer runs against all three listeners that present this module's
certificate: the main port and LDAPS from `tests/protocol/sts_tlsfuzzer.js`,
and the debugger's from `tests/tlsfuzzer_debugger.js`. Both run the plan in
`tests/protocol/tlsfuzzer_kit.js`, which records every exception with its
reason; `tests/CLAUDE.md` (*THE TLS FUZZER*) says how it runs. It found four
things in this module's policy, all fixed here.

* **A CLIENT CERTIFICATE ON A CURVE OUTSIDE THE NIST SET IS REFUSED.**
  Certificates whose EC key is on a curve other than P-256/P-384/P-521 (and
  the other NIST-named curves `ACCEPTED_CLIENT_CURVES` lists) are refused
  before any certificate object is built (a third-party runtime defect found
  by #212; details are held privately by the maintainer). The rule covers
  every certificate in the chain, not only the leaf, because the revocation
  check (`fromSocket()`) and the path rules walk that chain on the two
  listeners that ask for a certificate. There are two defences:
  1. **`tls.signatureAlgorithms` omits brainpool from the offered signature
     schemes by policy**, so such a LEAF fails inside OpenSSL.
  2. **`refuseNonNistCurveCertificatesOn()` guards the whole chain.** It is
     prepended to `secureConnection` on every listener registered through
     `trustClientCertificatesOn()`, and reads the chain ONCE, as
     `X509Certificate` objects. Every later reader is served from that one
     reading, so they all see the same chain whatever order they ask in
     (`tests/revocation_status.js` reads the whole chain through it).
     What happens next depends on the chain:
     * a certificate on a curve outside the set anywhere in it: the
       connection is closed and `getPeerCertificate` answers `{}`,
       `STS-TLS-0035`;
     * otherwise `getPeerCertificate` is REPLACED on the socket with the
       objects node would have built. They are linked the way node links
       them: the chain sent, then issuers from the listener's anchors, and a
       self-issued top pointing at itself.

  The SPIFFE gRPC listeners belong to grpc-js, so they get the first
  defence, `SpiffeGrpc.POLICY_SIGALGS`: the same policy list, stated for
  TLS 1.3. Nothing in `spiffe/` walks the chain.
  `tests/tls_protocol_policy.js` C holds the guard in a child process: the
  leaf, the issuer, and a chain read whole.
* **A CLIENT CHAIN SIGNED OVER A 224-BIT HASH (#3070, 2026-12-19, ASVS
  5.0.0 11.4.3).** OpenSSL checks a client chain's signatures at its default
  security level, 1, which allows SHA-224's 112 bits; level 2 does too, and
  level 3 would refuse RSA-2048 and change every listener's own handshake.
  `sigalgs` narrows what the handshake signs, not what OpenSSL accepts inside
  a chain. So the curve guard's handler calls `demoteWeakHashChain()` on the
  chain it has just read: in product (`mode.usesBrokenAlgorithms()` false),
  a certificate of it but a self-issued top signed over SHA-224 or SHA3-224
  (`crypto.certificate224BitSignature()`, read from the DER by hand) makes the
  connection UNVERIFIED — `authorized` false, `ERR_STS_WEAK_SIGNATURE:`,
  `STS-TLS-0104`, an audit row — and leaves it open, as `holdToPathRules()`
  does. It runs first among the hold's readers, so the paranoid door
  (`holdPeer()`) sees an unverified connection and asks nothing. That door
  was not used because it runs on LDAPS and the debugger only under paranoid
  PKI mode, and `pathRuleProblem()` also judges outbound and signer chains.
  **A resumption hands over the leaf alone**, so the demotion is written as
  `revocationStatus.rememberGuardVerdict(leaf, false)` and a resumed session
  of it is demoted as `STS-TLS-0058`, on any node (#3082, next bullet).
  `spiffe/spiffe_auth.ts` asks the leaf itself (`STS-SPIFFE-0160`) and
  `common/forwarded_client_certificate.ts` the forwarded chain, because
  neither passes this guard. `tests/tls_weak_hash_client_chain.js` holds all
  of it.
  **ONE SETTING ADMITS SUCH A CHAIN IN PRODUCT (#3081, rcbj 2026-12-20)**:
  `tls.acceptSha224ClientCertificates`, off by default in every mode, for a
  partner whose CA cannot re-issue yet. It is read in ONE place,
  `crypto.admit224BitClientSignature()`, which all three doors ask before
  they refuse a link, so it cannot open one door and leave another shut. A
  link it admits is logged as weak (`STS-TLS-0105`) once per certificate
  and process, keyed by the certificate's SHA-256 in a bounded per-process
  set (`WEAK_HASH_ADMITTED_ENTRIES`): once, so a partner's every connection
  is not a line, and never silently. Development never asks it.
* **A RESUMED SESSION IS VERIFIED ONLY BY ITS OWN TICKET (#3082, rcbj
  2026-12-20; #3105, rcbj's design of 2026-12-21: "record only the tickets
  of handshakes that verified").** Both guards above, the hash guard and
  #212's curve guard, and #201's path rules (`holdToPathRules()`, the
  sighting above) ask the whole chain at a full handshake and cannot at a
  resumption, which shows the leaf alone with its issuer completed from the
  listener's anchors; and the main port and LDAPS share the cluster's
  ticket key, so the next connection may resume on another node. Node
  offers no way to refuse a ticket (it is resumed inside OpenSSL with no
  event) or to carry data of the server's own in one (no
  `SSL_SESSION_set1_ticket_appdata()`), and a refused handshake's tickets
  cannot be withheld without closing it (they are built in the flight the
  verdict is reached in). So the TICKETS are what is recorded:
  - **a full handshake notes each kind's verdict on its socket**
    (`recordVerdict()`: `guards` by `holdChainGuardVerdict()` and the
    curve guard's handler, `hash` by `demoteWeakHashChain()`, `paths` by
    `pathVerdictOfResumption()`, under paranoid PKI mode too), and its
    tickets are recorded in `tls.verifiedTickets`
    (`common/revocation_status.js`, which argues the store and its
    concurrency) with the kinds asked, only when every one held **and the
    socket is still `authorized` when the row is written** (the re-review
    of #3106: a handshake the path-rule hold demoted for a status check
    that threw under paranoid PKI mode had noted `paths: true` for what the
    rules alone said, and its tickets verified once the mode was off; every
    demotion in that hold now notes `paths: false` too). A refusal
    writes NOTHING, so it cannot be lost, overwritten, out-voted or
    evicted, and a later good handshake of the same leaf has tickets of its
    own and revives nothing. The demotions made after a full handshake's
    tickets are out — paranoid PKI mode's revocation verdict on LDAPS and
    the debugger's listener (`holdConnectionsOn()`) — are not a kind: a
    resumption meets that check again while the mode is on, and no
    connection is asked it once it is off;
  - **what a ticket is** (the investigation on #3105, node 24.22.1 /
    OpenSSL 3.5.9; proofs in its comment): in TLS 1.3, the session id
    OpenSSL generates for each NewSessionTicket, which node's `newSession`
    reports as the ticket is built (`recordIssuedTicket()`; the socket from
    `watchClientHello()`'s `issuingSocket`, since the event carries none)
    and `getSession()` returns on its resumption; in TLS 1.2, the master
    secret, the same across a resumption (`recordTls12Ticket()`, on the
    turn after every `secureConnection` listener, since a TLS 1.2 ticket
    session has no id and raises no event). `ticketOf()` and
    `ticketOfIssued()` hand on a DIGEST of either, prefixed with the
    version; the row key is a digest of that and the listener. No ticket id
    or session secret is held anywhere;
  - **why a row is written once and lives one session lifetime**: node's
    ticket-key callback never asks OpenSSL to renew a ticket
    (`crypto_context.cc`, `TicketCompatibilityCallback()` answers 1), so a
    resumption is issued no NewSessionTicket (the kit's `WHY` table below
    says the same) and every ticket a client holds dates from a full
    handshake. `until` is the listener's own session lifetime and a minute
    (`listenerLifetimeMs()`: a custom listener's `sessionTimeoutS` is in
    its own record, up to 86400 s). `tests/tls_resumed_path_rules.js` X
    pins the fact;
  - **a resumption is judged by its ticket, for the kinds its listener
    asks NOW** (`judgeResumedTicket()`): verified when the row holds each,
    demoted (`STS-TLS-0058`) when the row lacks one or there is none. LDAPS
    and the debugger ask the path rules only under paranoid PKI mode, so a
    session made there before the mode was on is demoted once it is on,
    and one made under it verifies once it is off. **The hash guard is
    `hash`, a kind of its own (the review of #3137)**: it refuses a 224-bit
    link only in product with `tls.acceptSha224ClientCertificates` off
    (`hashGuardAskedNow()`), so every verified chain is read for one in
    every mode, none notes `hash: true`, and a link development or the
    setting admits notes nothing. Sharing `guards` with the curve guard,
    a session made in development (or under the setting) from a SHA-224
    Intermediate's chain resumed verified after a switch to product (or
    after the setting went off), where a full handshake is refused.
    Paranoid mode's `held` and the leaf's own fields are asked beside the
    row, never in its place;
  - **a row on its way is a barrier away, not a timeout**: on a listener
    sealing tickets under the key the nodes share
    (`resumptionMayComeFromAnotherNode()`, `session_tickets.sharesKey()` of
    `socket.server`), a TLS 1.3 ticket of a verified handshake is released
    to the client only once its row is committed (`releaseTicket()`: node
    sends nothing on the connection while a `newSession` callback is
    outstanding, and one `done()` releases the flight's every ticket, so a
    socket's tickets are released together after one `flushMinted()`,
    bounded by `TICKET_RELEASE_WAIT_MS`, `STS-TLS-0109` past it — and,
    since the review of #3106, so are every other socket's that issued
    tickets in the same turn: one flush, one timer, one budget for the
    group, the wait itself being rcbj's decision (c)). A node
    that resumes one and finds no row marks the socket
    (`revocation_status.markVerdictPending()`) and `awaitResumedChain()`
    makes ONE read barrier before any request is read (`common/app.js` on
    the main port and the custom listeners, `holdConnectionsOn()` on LDAPS
    and the debugger's, which does that much even out of force); a TLS 1.2
    ticket leaves a moment before its row, so it gets #507's
    `TICKET_NAME_BARRIERS`. Still missing, it is demoted. **The barriers
    and their pauses are bounded together by `tls.resumedChainWaitMs`**
    (the re-review of #3106, which reverses "no longer applies to it";
    rcbj accepted the reversal, rcbj, 2026-12-22):
    each was awaited to its end, and with a slow or failing store four
    pulls of up to SYNC_DEADLINE_MS held one resumed request about 19 s,
    LDAPS paused all that time. Each is raced against the time left; run
    out, the row is missing and the session is demoted (decision (d)); `0`
    makes no barrier. TLS 1.2 keeps its extra barriers, because its row
    trails its ticket. A refused chain's TLS 1.2 resumption still pays
    them, up to the bound: a negative row would end that early, but the
    design records NOTHING for a refusal, so that is rcbj's to decide.
    The setting still bounds #406's chain wait and #1360's hold.
    Elsewhere the session was made
    here, so a missing row was never written or was lost;
  - **a lost row only demotes**: forgotten for room
    (`VERIFIED_TICKET_ENTRIES`, sized as rate × life and evicted by EXPIRY,
    rows from other nodes held under it too, and bounded work with a hard
    cap through a store outage: `revocation_status.js`, *Sizing*), not
    replicated, or not recordable (`STS-TLS-0108`), its sessions resume
    unverified until the client's
    next full handshake. Before this design a single node let OpenSSL's
    verdict stand on a missing record, because a leaf-keyed record could
    not tell a lost `ok` from a lost refusal; a ticket's row can only ever
    have said `ok`;
  - **settled on every exit**: `awaitResumedChain()` demotes a socket still
    pending when its wait or its settlement throws (`demoteUnsettled()`),
    and so does the middleware's failure handler.
  **What it replaced** (#3105's first designs, never released): a record
  keyed by (listener, leaf), merged so a refusal won and extended by every
  resumption it demoted, with a refusal fail-closed everywhere once one
  could not be recorded (`STS-TLS-0106`, `STS-TLS-0107`, both retired). Its
  premise, that OpenSSL issues a resumption a fresh ticket the refusal must
  outlive, was false under node; and keyed by the leaf, a refusal demoted
  the sessions of a good handshake of the same certificate.
  **The wait runs above every reader of `socket.authorized` in
  `common/app.js`**: the RFC 9440 adopter, the edge's empty view, the cell
  placement (whose relay forwards `authorized` through
  `request_pool.peerOf()`) and the pool; below the realm middleware and the
  edge refusal, which read no certificate. **There, a proxy's own socket
  waits only for a pending verdict**: for a peer in `global.edgeProxies`,
  or a peer in `tls.trustedProxyAddresses` presenting a pinned certificate
  (`fromPinnedProxy()`, the adopter's own test; an ordinary client from
  inside the range keeps #406's chain wait), `resumedChainMiddleware()`
  settles a marked socket for its verdict alone (`verdictOnly`) and lets an
  unmarked one straight on. `peerOf()`, `recordClientCertificate()` and the
  adopter's `fromTrustedProxy()` treat a socket still marked pending as
  unverified, by the one predicate `revocationStatus.resumedVerdictPending()`.
  **A throw can only demote**: the record is read after the hold's try, and
  a record that cannot be read demotes.
  `tests/tls_resumed_chain_guards.js` and `tests/tls_resumed_path_rules.js`
  hold it, the latter's Q the store itself.
* **`tls.groups`**: the key-exchange groups, as OpenSSL tuples. The three
  post-quantum hybrids come first, then X25519 and P-256, then X448, P-384
  and P-521. Node's `auto` offered one hybrid of the three, plus ffdhe2048
  and ffdhe3072. Across tuples OpenSSL sends a HelloRetryRequest for an
  earlier tuple the client supports, so a hybrid-capable client that guessed
  X25519 is moved to the hybrid.
* **`tls.signatureAlgorithms`**: OpenSSL's list without DSA and SHA-224,
  and with brainpool omitted by policy. Every TLS 1.2 CertificateRequest used to advertise
  `dsa_sha224`–`dsa_sha512` and both SHA-224 schemes, and so a `dss_sign`
  certificate type. The CertificateRequest is what this service asks a
  client certificate to be signed with.
* **No TLS 1.2 renegotiation** (`SSL_OP_NO_RENEGOTIATION`, unconditional).
  The main port accepted a client-initiated secure renegotiation; node only
  counts them (three per ten minutes). Nothing here renegotiates, since a
  certificate is asked for in the first handshake.

`protocolOptions()` states all four, and `secureContextOptions()` spreads it
whole. Before this it copied `minVersion` and `ciphers` by name, so a new
option would have been lost at a listener's first truststore change. The
debugger's listener is created from it as well.

**What was recorded rather than fixed** is the kit's `WHY` table. Each entry
is Node/OpenSSL behaviour this service cannot configure, and each is also on
#212:
* alert choices that differ from tlsfuzzer's expectations;
* SNI parsing with no `SNICallback`;
* a session-ID cache per listener and per PROCESS (#429), so a session ID
  offered to another node is not resumed (tickets work);
* no NewSessionTicket after a PSK resumption;
* no `psk_ke`;
* a lazy KeyUpdate answer;
* OpenSSL checking `legacy_record_version`;
* the hybrid and compressed-point leniency;
* no ALPN on LDAPS;
* an empty body of an extension the script still calls unassigned
  (`emptyAssignedExtension`,
  `test-tls13-large-number-of-extensions.py`): the first chunk is ids 2
  through 4119, which includes extensions IANA has assigned and OpenSSL
  implements, so RFC 8446 section 4.2 requires decode_error. Later chunks
  are ids nobody has assigned and are ignored.
* a random body of that same stale range (`randomAssignedExtension`, the
  probe whose ids run from 2 through 1047, which still includes
  `compress_certificate`). The same decode_error, on every listener. The
  script draws 20 probes, so the failure shows up on whichever listener
  drew the probe, and a listener that did not draw it reports the
  exception as not seen.

One TOOL entry sits beside them, `h2Preface` (2026-10-19): since #703 a TLS
1.2 resumption that offers only `h2` after a full handshake on `http/1.1`
selects `h2` — RFC 7301 section 3.1, ALPN is a property of the connection
and is negotiated afresh on a resumption — and the HTTP/2 session then sends
its SETTINGS frame first (RFC 9113 section 3.4), which
`test-alpn-negotiation.py`'s "resumption with alpn change" reads as an
unexpected message while it waits for its close_notify answer. It is a race
(single-node lost it, memory won it on the same build), so the exception is
often not seen. RFC 8446 section 4.2.11 does not apply: it binds only TLS 1.3
early data to the original ALPN.

## A CONNECTION THAT FAILS AT THE TLS LAYER KEEPS ITS ALERT (2026-11-13)

**The memory-mode run on 9300a96d1 failed `sts_tlsfuzzer` on one probe of
`test-tls13-record-layer-limits.py`** ("too big ciphertext … fuzzed tag",
*Unexpected closure from peer* where a record_overflow or bad_record_mac
alert was expected), about one in seventy under load. LDAPS had the same
failure in run 21 and the same cause (`ldap/CLAUDE.md`, the fork's
`errorCloseDelay`): node closed the socket within a tick of the TLS failure,
with the record the alert was about still arriving, so the kernel answered
with a TCP reset and a reset that reached the peer first discarded the alert
OpenSSL had already written.

`tls/alert_close.ts` holds such a connection for two seconds before closing
it, on the main port, every custom listener (`server.js`) and the debugger's
listener. What it rests on, because none of it is a node option:

* **A server-side TLSSocket closes by calling `destroy()` on the raw socket
  under it** (`TLSWrap.close()`), and that one call is what closes the
  descriptor. A raw socket marked as failed has its own `destroy()` replaced
  for that connection only; the TLS engine goes on reading the TCP stream and
  discarding it while the socket is held, so the receive buffer stays empty
  (measured: Recv-Q 0 with the peer still sending).
* **The FIN goes at once; only the descriptor is held.** A reset comes only
  from closing with unread data, so the sending side is ended immediately
  (the FIN follows the alert) and the close waits. The first version held
  both, and tlsfuzzer's ExpectClose — which after an ExpectNoMessage waits
  well under a second — failed 23 probes of
  `test-truncating-of-client-hello.py` on the debugger's listener and ran
  two more scripts into their watchdog.
* **There are two ways a failure arrives.** Before node counts the handshake
  done (a bad record behind the client's Finished, as tlsfuzzer sends it, or
  a handshake failure), node destroys the TLSSocket itself and closes its
  handle a microtask after `tlsClientError`, which is where it is marked.
  After it, the TLSSocket's `error` reaches HTTP/1.1's `clientError` or the
  HTTP/2 session, both of which destroy in the same call, so it is marked
  from an `error` listener prepended at `secureConnection`.
* **`TLSSocket._parent`** (the raw socket) is not public API; without it the
  connection closes at once as before, logged once (`STS-TLS-0062`).
* **An alert the PEER sent is not held** — nothing is owed back.
* **Bounded**: 256 held per listener; beyond that a failure closes at once
  (`STS-TLS-0061`, the first and then a count at most once a minute). One
  one-shot timer per failed connection, cleared on close, which is the
  per-connection timeout the scheduler rule exempts.

`common/parser_refusal.ts` no longer answers a TLS failure: it wrote a
plaintext 400 into a connection whose TLS engine had just sent its fatal
alert and logged it as a refused request (`STS-HTTP-0026`). It closes it, and
the close is held. `tests/tls_alert_close.js` holds all of it, with the
control.

## THE PROXY PROTOCOL COMES OFF BEFORE THE HANDSHAKE (2026-09-14, #46)

`server.js` installs `common/proxy_protocol.ts` on the main port when
`global.proxyProtocol` is `v2`; this module's `listen()` installed it on
`permissiveServer` and `strictServer` until both were deleted on 2026-09-16, and
installs nothing now. It shadows the server's `connection` emit, so the TLS
engine `tls.Server` attaches is handed a socket whose header is gone — mutual
TLS is unaffected, the client certificate verifies exactly as before
(`tests/proxy_protocol.js` 3i, with the header coalesced into the ClientHello's
segment and in a segment of its own). `secureConnection` and `tlsClientError` —
which `observeConnectionsOn()` is what now listens for — read the header's
address from the TLS socket with no change here, because the module shadows the
TCP handle's `getpeername` that a TLSWrap proxies to. **What the header said was
also published, at `https.proxyProtocol` on `/tls/whoami`, and that went with
the listeners**: what the header carried, the balancer's own address (`via`)
included, is no longer published by anything in this directory. This is what
makes an AWS Network Load Balancer with TLS passthrough a
supported front for the main port — the balancer never terminates.

## THE CLIENT'S JA4 FINGERPRINT IS READ OFF THE MAIN PORT (2026-09-22, #62 P0)

`client_hello.ts` — the first TypeScript file in this directory, and a library
(rule 3). Risk scoring needs to know what TLS stack a sign-in came from,
because a `User-Agent` is a string anybody can type and a ClientHello is what
their library actually sends. JA4 (FoxIO, the TLS client part only,
BSD-3-Clause) is the published reduction of a ClientHello to a comparable
string; the rest of JA4+ is under a non-commercial licence and is not computed.
**It is written here rather than taken from `read-tls-client-hello`**, which is
Apache-2.0, because #62's plan takes MIT dependencies where it can; the
specification's own worked example is the test (`tests/tls_client_hello.js`).

* **HOW IT READS WITHOUT DISTURBING THE HANDSHAKE.** `install(server)` shadows
  the server's `connection` emit, reads the raw socket until one whole
  ClientHello has arrived (fragmented or not), UNSHIFTS every byte back and
  only then emits the event for real — the PROXY protocol's technique, one
  layer in. It refuses nothing: a connection that is not TLS, a hello over
  64 KiB, or one not finished within ten seconds is handed over as it stands
  with no fingerprint.
* **IT IS INSTALLED BEFORE THE PROXY PROTOCOL**, in `server.js`, so that
  wrapper is the outer one and this reads a socket whose header is gone.
  **And it RESUMES that socket (2026-09-23)**: the PROXY protocol hands it
  on paused, as a tls.Server needs, and a `data` listener alone never makes an
  explicitly paused socket flow — so for a week every connection through the
  `cluster` mode's balancer waited out the ten-second wait above before its
  handshake began, and the mode ran at ten seconds a request (6000 s spent by
  job ~298). `tests/proxy_protocol.js` 3j-ii installs both in this order.
* **THE ANSWER IS HELD BY CONNECTION**, peer address and port, until
  `secureConnection` hands over the TLS socket, and is put on that socket
  then. Node's private `_parent` link from the TLS socket to the raw one
  would have been shorter, and is not an interface.
* **A REQUEST WORKER IS TOLD**, in `x-sts-tls-client-hello`, which
  `request_pool.js` strips from what a client sent before writing its own —
  the client certificate's arrangement — and `request_worker.ts` puts on the
  REQUEST rather than the kept-alive socket. `adoptForwarded()` checks the
  shape anyway.
* **`authn/` is the reader**: every authentication event records the JA4 of
  the connection it came over (`authn/CLAUDE.md`).

## A RUNTIME ANCHOR SURVIVES A RESTART (2026-09-12)

The gated doors above said *nothing is persisted*, and the durable door was
`tls.trustAnchorsFile` alone. A product deployment that added its remote PEP's
CA through `/admin/tls/trust` lost it at the next restart, and every PEP then
failed to authenticate with nothing on any page saying why.

**THE STORE IS THE DIRECTORY**: `ou=trustAnchors` in the DEFAULT realm, one
`stsTrustAnchor` entry per anchor (RDN `cn=<SHA-256 fingerprint, upper hex>`,
the PEM, the fingerprint, who added it), seeded as a structural container and
owned by `ldap/ldap_server.js`. It was chosen over the keystore's row family
(product-only, never adopted across processes) and over an appconfig override
(a PEM bundle is not a setting and would be drawn as a text box): the directory
is the one thing persisted in every store mode and replicated between processes,
so an anchor added in one front process survives a restart and reaches another
with no mechanism of its own.

Four rules:

* **WRITTEN AS IT IS ADDED, REMOVED AS IT IS REMOVED** — `addAnchors()`,
  `removeAnchor()` and `clearAnchors()` go through the store; an anchor from
  `tls.trustAnchorsFile` is never written, because the file brings it back.
* **RESTORED BEFORE ANYTHING BINDS** — `listen()` calls `reloadStoredAnchors()`,
  which is after `persistence.start()` restored the directory.
* **ANOTHER PROCESS'S CHANGE IS RE-APPLIED** — the directory's replication
  appliers call `reloadStoredAnchors()` for any key under the container. It adds
  what the store has and the array lacks, removes a STORED anchor the store no
  longer has, leaves an anchor the store refused (a full directory) and every
  `file` anchor alone, and writes nothing — so it cannot echo a change back.
  A store that cannot be read changes nothing: that is not evidence of a removal.
* **A SLOT, FILLED BY THE DIRECTORY** — `setTrustAnchorStore({list, write,
  remove})`, validated whole. `ldap_server.js` already requires this module for
  its LDAPS certificate, so the fill is a call in the ordinary direction; a
  require from here would register every `/ldap` route ahead of the console's.
  With nothing installed (`npm test`, the parent project's in-process Kerberos
  jobs) the truststore behaves exactly as before.

Every anchor row carries `persisted`, and the list carries `stored`. In
`memory` persistence mode an anchor is still written to the directory and the
directory itself is not kept — `stored: true` means *written down*, and
`/admin/persistence` says whether anything written down survives.

**WHAT IT DOES NOT CLOSE**: anybody the directory lets write
`ou=trustAnchors` over LDAP can add an anchor. That is the directory's
authorization gap, which covers `ou=federations`, `ou=policies` and every other
container equally, and is recorded in `common/mode.js`.

`tests/truststore_persistence.js` pins the reload rules against a store it
controls and a real restart against an `ldif` store, in child processes. It
found a pre-existing defect in `persistence/persistence.js` on its first run —
see that directory's `CLAUDE.md`.

## THE CERTIFICATE SIGN-IN IS BEHIND THE CLUSTER BARRIER (2026-09-14, #46 section 4)

A verified client certificate STARTS A SESSION, and until 2026-09-16 that
happened in `makeHandler()`'s handler on 8443 and 9443, which is not the express
app `common/app.js` installs the cluster barrier on. In active-active mode a
certificate sign-in on node A was therefore answered before its session
committed, and a global sign-out answered by node B a moment later listed the
sessions B had and missed it — the issue's "certificate sign-ins on 9443". That
handler ran through `cluster_barrier.middleware()` before the revocation check,
and **`GET /tls/sign-in` still calls it explicitly** although it is an ordinary
route on the barriered app: one call is cheap, the middleware calls straight
through outside active-active, and the requirement belongs to the act rather
than to the socket it used to arrive on. Catch up with what other nodes
committed, and hold the answer until this request's writes commit. Not measured
on a live pair.

## CELLS: `GET /tls/sign-in` STARTS THE SESSION IN THE HOLDER'S HOME CELL (#98, 2026-09-28)

`placeCertificateSignIn()`, before the revocation check, the identity gate and
the session: a VERIFIED certificate's holder — the `urn:sts:person:` name this
service's authority wrote, else the common name, else the subject, the same
reading `startCertificateSessionIn()` makes — homed in another cell is relayed
there whole, in the realm the certificate names. **The certificate goes with
it**: the inter-cell channel forwards the client's certificate and its chain the
way the front process hands one to a request worker (`request_pool.peerOf()`),
and the home cell shims the socket so `getPeerCertificate()` answers with the
client's and `authorized` with this handshake's verdict. At home the door runs
whole: `revocation_status.fromSocket()` reads the forwarded `issuerChain` exactly
as in a worker, the identity gate and the issuance policy decide, and
`authn.startSession()` pins the browser there.

**Answered here instead**: an unverified or absent certificate (nothing starts
a session), an application's certificate (it signs nobody in), and a browser
that already holds a session in this cell — the one-session-per-browser rule
beats the move. The placement table honours a pinned browser's cell before the
handler runs (`common/cell_placement.ts`, row `/tls/sign-in`, `browser: true`).
One side effect to know: the home cell's `fromSocket()` sees a shim whose
prototype is the inter-cell socket, so it REMEMBERS the forwarded chain against
the leaf as it does for a real handshake — harmless, and keyed by the leaf.

## The main port's connections and sessions are pooled (#406, 2026-10-02)

**The main port shares the cluster's session-ticket key** (`tls.mainPortSharedTickets`,
on by default), keeps an idle HTTP/1.1 connection `http.keepAliveTimeoutS`
(60, against node's own 5) and lets a TLS session resume for
`tls.sessionTimeoutS` (300; 60 until 2026-10-07). Both were the main port's own settings
(`global.httpKeepAliveTimeoutS`, `tls.mainSessionTimeoutS`) until #429 made
them service-wide defaults every listener inherits — see *Per-listener
session cache and connection pooling*, below. What forced it: the main port asks every full
handshake for a client certificate, and a browser holding one under a CA it
names asks its user whether to send it on every FULL handshake. Behind a
balancer, with a key per node and five-second connections, that was nearly
every click on the console and the portal (test-idp, 2026-10-01). A resumed
session carries no CertificateRequest.

**The key was per node for one reason, and that reason was moved rather than
ignored.** A resumed session hands the server the leaf alone, and
`common/revocation_status.js` walked it with the chain only the process that
saw the full handshake remembered; product mode's hard-fail refuses a leaf
whose issuer it cannot find. The remembered chains are a replicated shared
store now (`tls.presentedChains`), and `common/app.js` mounts a bounded wait
above the request pool for a session that resumed before its chain's row
arrived (`tls.resumedChainWaitMs`, `STS-TLS-0038` when it runs out).

**HTTP/2 is offered since #407 (2026-10-19)**, beside HTTP/1.1 and chosen
per connection by ALPN, on every TLS HTTP listener: the main port, the
debugger's and each custom listener is `http2.createSecureServer()` with
`allowHTTP1`, a `tls.Server` like `https.Server`, so every option and
registration above — the truststore, client authentication, the ticket key,
the connection observer, JA4 and the PROXY protocol — applies to it
unchanged. **Whether `h2` is OFFERED is a setting, on by default** (rcbj,
2026-10-19: "enabled by default on all listeners. But, the user can disable
it if necessary"): `http.http2`, with a per-listener row from
`PER_LISTENER_SETTINGS` and a custom listener's `tls.http2`. It is applied
with the pooling values (`httpPolicyFor()`, `applyHttpPolicy()`) by setting
the server's `ALPNProtocols`, which node reads at each new connection — so
it is runtime, needs no rebind, and an open connection keeps its protocol.
Off, the server still parses HTTP/1.1 only, because nothing offers `h2`; a
client that offers ONLY `h2` is refused in the handshake with
`no_application_protocol` (RFC 7301 section 3.2), which is the point of
turning it off for one. Plain express cannot run on it (4.22 and 5.3 both
throw on the first HTTP/2 request: express sets an `http.IncomingMessage`
prototype and `Http2ServerRequest` keeps its state behind its own), so
`common/app.js` and the debugger ADAPT their two apps with
`common/http2_express.ts`, which picks the prototype by protocol; an HTTP/1.1
request gets express's own. **Not `http2-express`**, which #703 used first:
it replaced `lazyrouter` on the shared `express.application`, so every
express app in the process, and named itself in `X-Powered-By`;
`common/CLAUDE.md` (`http2_express.ts`) has the adapter. Nine things follow:

* **A socket is a connection, not a request.** On an HTTP/2 request
  `req.socket` is node's proxy to the session's socket, shared with every
  other stream. `getPeerCertificate()` through it is right (the certificate
  is the connection's); ENDING it is not, which is why
  `common/lingering_close.js`'s `arm()` does nothing for an HTTP/2 request —
  the stream closes with RST_STREAM(NO_ERROR) on its own (RFC 9113 8.1).
* **Connection-specific headers are forbidden** (RFC 9113 8.2.2):
  `Connection`, `Keep-Alive`, `Transfer-Encoding`. Node drops one with a
  warning. `request_pool.js` already strips them from a worker's answer.
* **A body's length may be the framing's alone** (RFC 9113 8.1.1), and
  body-parser reads a request with neither `content-length` nor
  `transfer-encoding` as having no body — a token request over HTTP/2
  without a length answered `grant_type ''`. `common/http2_framing.ts` marks
  such a request `transfer-encoding: chunked` on the main port's `request`
  event, ahead of the application, because nothing may sit above the realm
  middleware.
* **An HTTP/2 request's `req.headers` carries the pseudo-headers**
  (`:method`, `:path`, `:scheme`, `:authority`), and node's HTTP/1.1 client
  throws ERR_INVALID_HTTP_TOKEN on a name with a colon. Both forwarders drop
  them: `request_pool.js` (keeping `:authority` as `host`) and the
  debugger's API proxy. A new forwarder owes the same.
* **The pooling values bound HTTP/1.1 only**, in node: `keepAliveTimeout`,
  `headersTimeout` and `maxRequestsPerSocket` are read by its HTTP/1.1
  parser, and node announces 2^32-1 concurrent streams. So
  `applyHttpPolicy()` also sets the server's SETTINGS
  (`http.http2MaxConcurrentStreams`, 100 by default, per listener), and
  `followHttp2Sessions()` holds every session to the keep-alive timeout as an
  idle timeout (a graceful `close()`: GOAWAY, open streams finish) and to
  `maxRequestsPerSocket` as a stream count (a GOAWAY after the last). A
  change reaches open sessions too: new SETTINGS and a new timer. Without it
  one connection inside `maxConnections` could carry unbounded work for ever.
* **`:authority` is the host** (RFC 9113 section 8.3.1): the adapter's
  `init` writes `host` from it, and a request whose `host` names another
  entity is refused 400, `STS-HTTP-0024` — there, in `request_pool.proxy()`
  and in the debugger's API proxy, each asking `hostProblem()` itself
  because the process behind it believes the `host` it is sent.

* **CONNECT is answered 501 on every HTTP listener (#1304)**, by
  `common/connect_refusal.ts` on the server's `connect` event: node never
  hands a CONNECT to the application (its target is an authority, not a
  path), and on its own answered a 405 with no `Allow` over HTTP/2 and
  dropped the connection over HTTP/1.1. `STS-HTTP-0025`; `common/CLAUDE.md`
  has the module.
* **A custom listener's `tls.http2` takes `true`, `false`, `on` or `off`**
  (the strings or the JSON booleans), and decides that listener's offer
  whatever `http.http2` says; `httpPolicyFor()` reads all four.
* **The stream cap is on the Listeners page**, beside *HTTP/2 offered*, in
  each TLS listener's tab (#1304): `http2MaxConcurrentStreams` from the view's
  `http`, which is `httpPolicyFor()` itself.

`tests/main_port_http2.js` holds all of it.

## Custom listeners (#472, 2026-10-07; a realm's own, #99, among them) — rule 3cg

`tls/listeners.js` binds an HTTPS listener for every definition
`common/listener_map.js` reads — the service's `listeners.custom` and each
realm's `listeners.realm`, which is what #99's realm listener became (rcbj's
D1) — in the front process, on every node, built by `server.js`'s
`customListener()` with the main port's wiring and the listener's own
certificate (the operator's files, or a `realm-tls` leaf from the owning
realm's CA, one slot per listener per node so one node's issuance never
supersedes another's). It is reconciled on every settings and realm change;
only what a socket or its certificate is made of rebinds (the owner, port,
names and certificate files), and a change of `tls` or `clientAuth` is applied
in place by `reapplyPolicy()`. Bind failures are recorded, never fatal.

Two things it needed from this directory: `trustClientCertificatesOn()` takes
the listener's own certificate (`certificateOf`), because `applyAnchors()`
used to push the MAIN port's certificate to every registered listener on each
truststore change; and `forgetListener()`, for a listener closed at runtime.

**Every socket is marked** — `stsListener` with the listener's id, and a
realm's own with `stsRealmListener` as well. `common/app.js`'s `enterRealm`
refuses any other realm's path on a realm's listener (STS-TLS-0041), and its
`enterListener()` refuses the path of an application not mapped to the
listener (STS-TLS-0047); `common/request_pool.js` carries the id to a worker
in a header it strips from the client first. Which application is where, and
where URLs are built, is `common/CLAUDE.md`'s (*Hosted applications and the
listeners they are on*); `docs/v1.3.x/listeners.md` is the operator's half.

## MONITORING → TLS CONNECTION, AND NO OPEN DOOR (#597, 2026-10-12)

**#591 takes every demonstration out of the runtime; #597 is this family's
share, and it deleted four routes and a static surface.** `GET /tls`,
`GET /tls/forwarded` and their script `/tls/pages.js` (#583's diagnostic
surface: `tls_pages.ts`, `web_tls_pages.ts`, `web_tls_surface.ts`,
`web_tls_views.ts`, the `tlsPages` catalogs and their bundle), and the two
open truststore acts `POST /tls/trust` and `POST /tls/trust/clear` (the only
routes that carried #585's process-wide demonstration mark, which #599
removed). `STS-TLS-0023` (a bad `?format=`) and
`STS-TLS-0049`..`0051` (#583's binding of a browser's act) are retired.

**THE TWO PAGES ARE ONE CONSOLE PAGE NOW, AND IT ANSWERS IN PRODUCT** (rcbj's
decision 3 on #591): Monitoring → TLS connection, `/admin/tls-connection`,
Admin Read, drawn by `web_tls_connection.ts` from `GET
/admin-api/tls-connection`, whose answer is `connectionView(req)` here:

* `connection` — HTTPS or not, the TLS version and cipher, the socket's peer
  address and the client address `common/client_address.js` believes;
* `clientCertificate` — whether the connection presented one, whether it
  VERIFIED against the truststore (or OpenSSL's `authorizationError`), the
  certificate as `describeCertificate()` describes a sighting, its RFC 8705
  thumbprint, the identity gate's answer (`issuedIdentityOf()`), and the
  revocation verdict `GET /tls/sign-in` would act on (`checkedSocket()`). It
  starts no session and records no sighting. **`verified` IS NOT TRUE FOR A
  CERTIFICATE REFUSED ON REVOCATION (#37, 2026-11-15)**: it was the
  handshake's `socket.authorized` alone, which on the main port carries no
  revocation by design, so a revoked certificate every door refuses read
  `verified: true`. It is the handshake's verdict and not `refused` now; the
  handshake's own answer is `handshakeVerified`, and `revocationStatus` is
  the verdict in brief — `status`, `refused`, `checked`, `policy` and the
  `source` that decided (`revocationStatusOf()`). Both members were added;
  none was removed;
* `forwarded` — `/tls/forwarded`'s object, extended: `global.trustProxy`,
  `global.trustedProxies`, whether the peer is a trusted proxy and whether the
  headers were `believed` (`client_address.js`'s own answer, not a second
  reading of the settings), the effective base URL, every forwarding header
  and every client-certificate header with this request's value — and read by
  nothing, in either mode (`FORWARDING_HEADERS`, `SENSITIVE_HEADERS`).

**THE REQUEST DESCRIBED IS THE API CALL, NOT THE PAGE LOAD**, and that was
#583's constraint for the old pages (a view fetched afterwards is another
request). For a console page it is acceptable and the page says so: the
console is a static application, so its view is always a second request; a
client certificate belongs to the connection (and keep-alive usually makes it
the same one), and a proxy writes the same headers on every request it
relays. Both paths are in `common/request_pool.js`'s `NEVER_DISPATCHED`
beside `/tls`, because a worker sees the unix socket from its front process.
**Not under `/admin/tls`**, whose prefix `admin-ui/admin_scope.ts` refuses a
realm's own administrator: what one's own connection carried is not the
process's to withhold. The operation reaches this module LAZILY: it is
required at 20, after the management API.

**THE TRUSTSTORE HAS TWO DOORS, BOTH GATED, IN EVERY MODE**: `/admin/tls/trust`
and `POST /admin-api/tls/trust/{add,remove}` (below). `tests/tools/pep-credential.js`
lost its fallback to the open door — a launcher without a token gets no PEP
credential, and says so — and `clearAnchors()` stays exported for the
in-process tests only. The sections below that describe `POST /tls/trust` and
its development-mode test control are history.

`tests/tls_connection_page.js` drives the operation over a real TLS listener
in a child (no certificate, an untrusted one, a trusted one, the proxy
settings both ways, the page drawn and escaped, the pin);
`tests/protocol/sts_tls_connection.js` (local) asks a running service, in every
mode; `tests/diagnostic_pages.js` holds the old paths unrouted.

## Several accounts in one browser (#561, 2026-10-19)

With `authn.multipleAccounts` on in the certificate's realm, `GET
/tls/sign-in`'s "already signed in on this browser" check
(`startCertificateSessionIn()`) no longer asks `sessionOf()`: for a browser
holding two accounts and naming neither it answers nobody, and for one
holding one it answers that one — somebody else, perhaps — so the
certificate's holder would have been told they were "already" signed in as
whoever the cookie named. The question is asked of the CERTIFICATE'S account
instead (`certificateAccountHeld()`, by login name as `startSession()`
matches a re-authentication): the session is always started, and
`startSession()` RE-AUTHENTICATES that account's session where the browser's
set holds it live and ADDS one beside the others where it does not. Still one
session per person per browser, however many fetches; the answer says which
(`account: 'reauthenticated' | 'added'`, absent with the setting off). The
cell placement's `held` (`placeCertificateSignIn()`) asks the same question.
Off, the function is what it was. The design is `authn/CLAUDE.md`, *Several
signed-in accounts in one browser*.

## THE SIGN-IN SCREEN ASKS THE SAME QUESTIONS (#1051, 2026-10-27)

rcbj's decision on #520: every browser protocol reaches `authn/`'s sign-in
screen, so the certificate on the connection is offered THERE, once —
"Continue as <name> with your certificate" — rather than by each protocol.
The screen is `authn/`'s (`authn/CLAUDE.md`, *The certificate on the
connection*); what it asks of the certificate is this module's, in the same
functions `GET /tls/sign-in` runs:

* **`certificateRefusal()`** — nothing verified, refused on revocation, a
  certificate of this service's that is not an identity, an application's
  certificate, in that order — and **`certificatePeer()`** — the certificate
  read off the socket (none on a resumed session) and the name it signs in:
  the gate's name and nothing else since #1061 (it fell back to the common
  name, then the subject, until then). Both
  were moved out of `startCertificateSession()` and
  `startCertificateSessionIn()` unchanged; `GET /tls/sign-in` answers exactly
  what it did.
* **`screenCertificateOffer(req)`** is the view's: synchronous, no revocation
  asked, nothing logged above debug — a person's name or null.
  **`screenCertificateHolder(req)`** is the act's: `checkedSocket()`'s
  verdict, then those two functions, answering the holder (with
  `recordVerification()`, the #127 identity verification `GET /tls/sign-in`
  records once its session starts) or a refusal with its STS-AUTHN-0463..0466
  code and a sentence for the screen — a `refusals.authn.certificate*`
  catalog sentence (#2006), English to every text reader, which the screen
  draws in its own language (the PIV card-auth refusal is still text).
* **TWO DIFFERENCES, BOTH FORCED.** The realm is the PENDING SIGN-IN'S, not
  the certificate's — the protocol that sent the person decided it — so
  `tls_client_certificates.checkSocket()` refuses a certificate from another
  realm's authority (STS-AUTHN-0465), as every main-port door with an ambient
  realm does; and there is no "already signed in on this browser" answer,
  since a person at the screen is not signed in for this request.
* **`authn.ts` reaches this module only where it is already loaded**
  (`certificateDoor()` reads `require.cache`): this is a JavaScript route
  module, #20, and a require from #8 would drag its `/tls*` views forward and
  close a cycle, since it requires `authn`. No slot was added: nothing here
  needs filling at load, and every process that serves the screen has the
  composition root's copy long before a request arrives.

## A CERTIFICATE FROM AN OUTSIDE AUTHORITY IS THE ENTRY STORING IT (#1061, 2026-10-27)

The rule and its one mapping are `common/CLAUDE.md` 3ag. What is this
module's:

* **EVERY SIGN-IN ASKS WITH `{ stored: true }`.** `issuedIdentityOf(socket,
  options)` passes it through; `GET /tls/sign-in` (`answerCertificateSignIn()`
  and the cell placement `placeCertificateSignIn()`), `certificateRefusal()`'s
  default, `screenCertificateOffer()` and `screenCertificateHolder()` all ask
  it. `certificateRefusal()` gained a fifth refusal, FIRST after revocation:
  an outside certificate stored on no entry or several, reported as
  `session.refusedAsStored` (`NOT_STORED` / `STORED_TWICE`) and marked
  `STS-TLS-0054` / `0055` on the 200; the screen's are `STS-AUTHN-0468` /
  `0469`, and it reports revocation first when both apply. An application's
  refusal now holds for a STORED application's certificate too
  (`gated.accepted && kind === 'application'`, no `issuedHere`).
* **`certificatePeer()` READS NO NAME OFF THE CERTIFICATE.** It answers only
  the gate's `username`; with no accepted identity it refuses, naming the CN in
  the sentence and nothing else. An outside issuer could write anybody's CN.
* **THE HANDSHAKE RECORDS THE MAPPED PERSON.** `recordClientCertificate()`
  passes `presented` as `gated.username`, and the RFC 4514 subject stays in
  the note and in `detail.application` (an application's
  `oauthTlsClientAuthSubjectDn`). Filing the subject made `identityOf()` keep
  that DN whole, so Directory → Users → Authentication attempts for the
  username listed nothing while the info line said the certificate
  authenticated. An outside certificate is recorded only when
  `issuedIdentityOf(socket, { stored: true })` names exactly one person, and
  then under that username with no certificate object — passing the subject
  still seeded `cn=<CN>,ou=users` through `certificatePlan()`. The lookup is
  the ambient realm, the default realm at a handshake, which has no request;
  a certificate stored only in another realm stays the door's. Nothing
  stored, stored twice, or stored on an application is still not recorded
  here. The connection page (`/admin/tls-connection`) still calls
  `issuedIdentityOf()` WITHOUT `stored`: it describes what arrived, and
  reports an outside certificate as `issuedHere: false` as before.
* **AN OUTSIDE PIV OR CAC CARD (#1955 P2, D8)** reaches `storedIdentityOf()`
  as any outside certificate does, and is answered by its card UUID when no
  entry stores it (`common/CLAUDE.md` 3ag argues the mapping): this module
  changes nothing for it, and its refusals are the same `NOT_STORED` /
  `STORED_TWICE` with the same codes. **A `piv-card-auth` certificate is
  refused at both sign-in doors** (`cardAuthRefusalOf()`, `STS-PIV-0013`) by
  `startCertificateSessionIn()` and `screenCertificateHolder()` unless
  `piv.cardAuthSignIn`: its key needs no PIN.
* **WHAT HAS NO IN-PROCESS TEST**: a stored outside certificate over a real
  HTTP request to `/tls/sign-in` is held only by the protocol jobs that
  present one (`sts_tls_connection`, `sts_main_port_pooling`,
  `sts_global_logout`), which need a stack; they were not run in #1061's
  session.

## A CERTIFICATE SIGN-IN ON A LISTENER OF ITS OWN, AND A PROXY'S CERTIFICATE (#2012, 2026-11-23)

`common/CLAUDE.md` 3dh has the profiles, the bindings and the revocation
requirement; what is this directory's:

* **THE HANDOFF, `tls/certificate_handoff.ts` (rcbj: an option, OFF by
  default, `certSignIn.handoff`).** The screen's certificate offer (#1051)
  reads the certificate on the SCREEN's connection, so the listener the screen
  is on must ask every connection for one, and a browser holding a smart card
  then prompts whoever came to type a password. The handoff moves the ask to
  one request: the view's `certificate.handoff` links to
  `/authn/certificate/continue?h=<id>`, the new `certificate-sign-in` hosted
  application (`common/hosted_applications.js`, prefix `/authn/certificate`,
  longer than `/authn` and so found first), which an administrator maps to a
  custom listener whose `clientAuth` asks for a certificate. With
  `tls.mainPortDisableOptionalClientCertificate` on, the main port then asks
  nobody.
* **WHAT IT ASKS IS `screenCertificateHolder()`**, the screen's own door, in
  the pending sign-in's realm (the link carries the realm prefix): revocation
  and the realm's requirement, the identity gate, every profile, the
  card-authentication refusal. Its answer is written on the handoff row, with
  `verificationFacts` (the #127 facts the screen's `recordVerification()`
  needs, which a closure cannot carry across processes), and the browser goes
  back to `/authn/login?authn=<id>` — a Location `step_address.hide()` moves
  into the fragment in product, as every redirect to the screen is.
* **BOUND TO THE BROWSER ON BOTH LEGS.** The handoff row names the pending
  sign-in AND the `sts_session` the view was drawn for. `continue` refuses
  another session (403, STS-TLS-0075), so a link sent to somebody else cannot
  attach their certificate to the sender's sign-in; the act takes the answer
  only for its own pending sign-in and session, once (`resultFor(…, true)`).
  The cookie must reach the listener, which is why the application is
  `session: true`: `listener_map.js`'s D3 rule then refuses a mapping onto a
  host the cookie does not reach. The rows are `tls.certificateHandoffs`, a
  `realms.map()` kept and expiring like `authn.pending` (five minutes), cell
  tier with it.
* **A DIRECT NAME DOES NOT WIDEN THE COOKIE (#1342).** `global.mtlsBaseUrl`
  is another host. The session cookie stays host-only: nothing here sets
  `authn.cookieDomain`, and a `__Host-` cookie cannot carry a `Domain`.
  The browser certificate control is offered only when `certSignIn.handoff`
  is also on. The base alone publishes the aliases (`oauth-oidc/CLAUDE.md`,
  3an) and does not show the control. The switch's default stays false.
* **CROSS-HOST, TWO FLOWS, THE SAME STORE.** The store stays
  `tls.certificateHandoffs`. No new timer. Cell placement gains artifact
  rows for continue, accept and holder (query `h`, `browser` false). The
  `POST /tls/sign-in` handler row is unchanged.
* **FLOW A.** The pending view carries `handoffAction` and a proof
  (`Cache-Control: no-store`). `POST /authn/certificate/continue?h=` takes
  the proof in the body and no cookie. The claim is taken before any
  await. The 303's fragment is `certcont` and `h` (product also `authn=`).
  Never fragment keys `c` or `t`. A proof that does not match is HTTP 400
  `STS-TLS-0093` and the row is not consumed. A continue from an address in
  `global.edgeProxies` is HTTP 403 `STS-TLS-0094`. A lost handoff stays
  `STS-TLS-0074`. Accept uses `resultFor` (the cookie's `sid` and the
  pending id).
* **FLOW B.** `navigationToken` is never on `GET /tls/sign-in`. It is on
  `GET /authn-api/pending` with no id only when the base is set and
  `certSignIn.handoff` is on. It is an HMAC, not cell-stamped. A
  same-origin fetch of `GET /tls/sign-in` stays `STS-TLS-0059`. A client
  that omits `Sec-Fetch-*` is answered `mtls_sign_in` and no token when
  the base is set. A document navigation with no certificate, while the
  base is set, answers 303 to the pinned `/authn/login` with an empty
  query and an empty fragment. A document navigation with a verified
  certificate starts the session on the direct host and answers 303 with
  fragment `certxfer` and `h`. `POST /tls/sign-in` takes the navigation
  token. A dead token is HTTP 400 `STS-TLS-0095` (the code is not in the
  body). An edge peer is 403 `STS-TLS-0094`.
* **THE TRANSFER IS THE ARRIVAL BROWSER'S (#2478).** Without a binding,
  a `certxfer` link minted on the attacker's own certificate and sent to a
  victim signed the victim in as the attacker: a login CSRF. So the
  navigation token is minted only for a request carrying a session cookie
  (`authn.certificateNavigation(req)`), and carries `a`, a keyed digest
  (`keystore.keyedDigest('mtls-arrival', sid)`) of that session's id — not
  the id. `POST /tls/sign-in` hands the digest to `beginDirectTransfer()`,
  which stores it on the row as `arrival`; a navigation with no digest
  mints no transfer, is logged as `STS-TLS-0098` and goes back to the
  screen. Holder and accept compare the digest of the CALLER's session to
  the row's in constant time and refuse a mismatch, or a row with none
  (a row a build before #2478 minted), with 403 `STS-TLS-0098`, before any
  claim, so a refusal burns nothing. A failure after the certificate was
  placed is a 500 `STS-TLS-0101` and releases the token's claim, rather
  than a promise with no rejection handler.
* **HOLDER AND ACCEPT.** `POST /authn/certificate/holder?h=` returns
  `{ name }` and does not consume the row. `POST /authn/certificate/accept?h=`
  completes it. An Origin other than the pinned public issuer, or a CSRF
  token that is not the arrival session's, is HTTP 403 `STS-TLS-0097`.
  Flow B's `certxfer` row names the direct-name session in `sid`. Accept
  refuses when that `sid` is the arrival session; otherwise it replaces
  `sts_session` with a new handle for that session and calls
  `setAffinityOnAnswer` on the same response. It does not call
  `startSession()` on the arrival row. The script strips `certcont`,
  `certxfer` and `h` with `replaceState` before `pageQuery`. Nothing is
  redeemed on arrival. `certxfer` wins over `navigationToken`. The claim
  is synchronous (`claimIssued`) and re-checked after every await
  (`stillClaimed`): of N parallel accepts of one row exactly one wins and
  the rest are `STS-TLS-0074` — `tests/mtls_direct_name.js` holds it,
  forty barrier-started rounds of eight.
* **AN EDGE PEER PRESENTS NO CERTIFICATE.** A request whose peer is in
  `global.edgeProxies` gets an empty client-certificate view:
  `req.socket.getPeerCertificate` answers empty. `common/app.js` installs
  it after the RFC 9440 adopter and before the request pool, so the
  snapshot a worker is handed is already empty. `global.trustedProxies`
  alone does not. An edge is not an RFC 9440 adopter. A pin that would
  have matched is logged once as `STS-TLS-0096`. No `Client-Cert` header
  is trusted through CloudFront. A bound token presented at the public
  name is still `STS-OAUTH-0091`.
* **RFC 9440, `common/forwarded_client_certificate.ts`.** From a proxy named by
  its certificate AND its address, the request's `req.socket` is a view of the
  real one answering the forwarded certificate, so every door here —
  `/tls/sign-in`, the screen, RFC 8705, SCIM, XACML — reads it without a line
  changed, and none can read the PROXY's certificate as a person's. An
  address in `global.edgeProxies` is never that proxy (#1342). Installed
  in `common/app.js` above the request pool, so `request_pool.js`'s `peerOf()`
  hands a worker the forwarded leaf and its built chain.
* **THE REVOCATION REQUIREMENT** is in `certificateRefusal()`, after the
  revoked refusal and before the identity gate, as `refusedOnRevocation` with
  `revocationRequired` — `GET /tls/sign-in` marks STS-TLS-0071, the screen
  answers its STS-AUTHN-0464.
* **WHAT HAS NO TEST**: the handoff with a real browser (its certificate
  chooser and PIN prompt; rcbj tests those with a physical card), and a
  request through a real TLS-terminating proxy. The handoff over two real
  listeners is `tests/protocol/sts_cert_handoff.js` (#2081): a realm's own
  listener on 8099 asking for a certificate, `certificate-sign-in` mapped to
  it, the screen's link, the 303 back, the act on the main port, and the
  refusals.

## A SMART CARD OR NOT (#2031, 2026-11-23)

`smartCardOf(cert, gated, amr)` answers `{ smartCard, cardAuth }` from
evidence only (`common/CLAUDE.md` 3bd, *The smart-card rows*). Both sign-in
doors ask it: `startCertificateSessionIn()` puts it on the session's
credential, `screenCertificateHolder()` on its answer (and the handoff row
carries it), so the authentication policy's `smartCard` or `certificate` row
is asked for the kind the certificate is. `cardAuthRefusalOf()` is unchanged;
the rule it asks now reads the policy's `smartCardCardAuth` row.
  `tests/certificate_binding.js` holds both in process over stubs; no protocol
  job binds a second listener for it yet.

## LDAPS PRESENTS EVERY CERTIFICATE, AND EVERY LISTENER COUNTS ITS KEY EXCHANGE (#2220, 2026-11-25)

* **636 serves what the main port serves.** The ldapjs fork's constructor
  refuses anything but a string or a Buffer for `certificate`, so LDAPS is
  built with the first certificate and its context replaced at once with
  `clientTruststoreOptions()`'s parallel `key`/`cert` arrays — through
  `trustClientCertificatesOn()`'s callback (which until #2220 answered the
  first certificate alone, so `applyAnchors()` put RSA back on every
  truststore change) and `rekeyLdaps()`. No change to the fork.
* **`tls/key_exchange.ts` counts the group each handshake negotiated**,
  per listener (`main`, `ldaps`, `debugger`, `custom:<id>`), installed beside
  `alert_close.ts` on each. The server side has no `getEphemeralKeyInfo()`
  (null on a server socket), so the group is read from `getSession()`:
  OpenSSL's SSL_SESSION DER carries `kex_group` under [19], the IANA code
  point the ServerHello named. An encoding that is OpenSSL's, read
  defensively: anything else is `unknown`, never a failure. The counts are
  the front process's, so `GET /admin-api/tls/key-exchange` is in
  `request_pool.js`'s NEVER_DISPATCHED, and under `/admin/tls` for
  `admin_scope.ts` (a realm's token is refused it). `/admin/crypto-metadata`
  composes it; `connectionView()` adds `connection.keyExchange`.
  `tests/tls_pq_listeners.js` holds both halves.

## OCSP STAPLING ON EVERY LISTENER (#2254, 2026-11-25)

**Every listener this process holds answers `status_request` with a staple**
— the main port and every custom listener (`server.js`), LDAPS
(`ldap/ldap_server.js`) and the debugger (`debugger/debugger_server.ts`),
each through `tls/ocsp_stapling.ts`'s `install()` beside `key_exchange.ts`'s.
**A new listener owes that line**, as it owes `onServerCertificateChange()`.
`tls.ocspStapling` decides (`auto` is `mode.staplesOcsp()`: product). The
module's header argues it in full; what is easy to get wrong:

* **The staple is the responder's own answer.** `pki_revocation.stapleFor()`
  builds an OCSP request for the leaves and answers it with `answerOcsp()`,
  the function `/pki/ocsp/{scope}/{ca}` uses — same signer through
  `common/crypto.js`, same register and catch-up, same `nextUpdate`. No
  second reading of "is this revoked" exists to drift.
* **node names the context's LAST certificate**, not the one OpenSSL then
  selects for the client (seen with `rsa,ml-dsa-65`, node 22 and 24), so a
  staple carries one SingleResponse per leaf `presentedCertificatePems()`
  lists under the same issuer. A staple for the event's certificate alone
  would be the wrong answer to every client handed the other leaf.
* **Per process, keyed by (certificate, issuer) fingerprints.** A renewed
  certificate (#2220's job, a custom listener's `renewDue()`) is a new key and
  is made at its first handshake; `onServerCertificateChange()` drops the lot;
  a revocation in this process re-makes at once. Bounded at 64, LRU at the
  insert.
* **`tls.ocsp-staple-refresh` is per process** (this file's rule: the socket
  is one process's), every quarter of `pki.crlLifetimeMinutes`, 30 s – 15
  min, and RE-MAKES every staple each run rather than only near its
  `nextUpdate`: it is one signature per distinct leaf set, and it is what
  carries a revocation made in a worker or on another node to the staple.
* **Never an error to node's callback** — node fails the handshake on one.
  A making slower than three seconds (one `setTimeout`, not a chain) lets the
  handshake go unstapled; a failure keeps a still-current staple, is logged
  when it starts (`STS-TLS-0079`) and when it ends, and is retried by a
  handshake at most once a minute. A staple saying `revoked` is logged once
  (`STS-TLS-0080`).
* **An outside authority's certificate is not stapled, by choice**: no AIA
  fetch on the front process's listener path, and a supplied certificate is
  left alone (*A SUPPLIED CERTIFICATE IS LEFT ALONE*, above). No TLS Feature
  (must-staple) extension is issued either.

`tests/tls_ocsp_stapling.js` holds it as handshakes verified by
`openssl ocsp`: each listener kind, TLS 1.2 and 1.3, the ML-DSA leaf's
answer, revoked after a refresh, the setting off, the job, and a responder
that throws or never answers. **tlsfuzzer's `test-ocsp-stapling` follows the
setting (#2265)**: `sts_tlsfuzzer` works out from `tls.ocspStapling`,
`global.mode`, `tls.certificateFile` and whether the certificate is
self-signed (no issuer, so never stapled) whether the main port and LDAPS
staple (`tests/protocol/tlsfuzzer_kit.js` `staplesOcsp()`, held to
`OcspStapling.enabled()` by `tests/tlsfuzzer_plan.js`), and passes
`--no-status` only where they do not — so a change to what `auto` means
owes the same change there.

## properties.ts: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`TlsProperties` (`properties.ts`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.
