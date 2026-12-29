---
title: TLS and mutual TLS
---

# TLS and mutual TLS

iya-sts serves its **main port over TLS**
([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446), TLS 1.3, and TLS 1.2 once
`tls.disableTls12` is turned off) with a
certificate issued by its own certificate authority, and **asks every connection
for a client certificate while requiring none**. Presenting one is the client's
decision: `GET /tls/sign-in` signs the holder of a verified certificate in, and
[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) binds tokens to it. The same
certificate is presented by LDAPS on 636 and by the embedded debugger's
listener, so one trust anchor covers every socket. The socket and its truststore
are **shared by every trust realm**; the session a certificate starts goes in
the realm of the authority that signed it.

## Features

### HTTPS on the main port

`global.https` makes the main port (`global.port`, 8081) HTTPS. Its built-in
default follows `oauth2.rfc9700` / `oauth2.oauth21`, and every appconfig file
this repository ships turns it on — so the port is HTTPS unless
`STS_HTTPS=false`. It is one listener in one scheme, never both.

The main port presents the same certificate as LDAPS 636 and the embedded
debugger's listener, so trusting this service is one decision for every socket
rather than three, and a caller who has trusted it for the other sockets does
not meet an unencrypted one on the port every protocol family answers on.

It costs one unverified call, necessarily. With HTTPS on there is no plain
listener left except `/pki/` on `pki.httpPort`, and in development the key does
not exist until the process starts, so nothing can hold an anchor for it in
advance. The first fetch of the certificate is made with verification off, and
everything after it is verified:

```bash
curl -k https://localhost:8081/tls/server-certificate > /tmp/sts.pem
curl --cacert /tmp/sts.pem https://localhost:8081/healthcheck    # verified from here on
export NODE_EXTRA_CA_CERTS=/tmp/sts.pem                          # for a node client
```

`GET /tls/server-certificate` exists so that a caller can put the certificate in
its own truststore rather than switching verification off, which is the habit
this workflow exists to break. It is on the main port because that is the port
reachable before anything is trusted.

`STS_HTTPS=false` restores the plain port, and it is a supported configuration
rather than an escape hatch: a client that cannot be taught to trust a
per-start certificate is exactly the thing this service exists to exercise.

`tls.minVersion` (TLS 1.2 by default), `tls.ciphers`, `tls.groups` and
`tls.signatureAlgorithms` apply to the main
port, LDAPS and the debugger's listener alike, and each binds `global.host`. A
cipher list that matches nothing stops the service at startup, naming the
setting.

### The listeners: TLS 1.2, the TLS 1.3 suites, post-quantum only, client certificates

**Server configuration → Listeners** (`/admin/listeners`,
`GET /admin-api/listeners`, #423) lists every socket this service answers on and
what each one is held to. Its settings are **runtime**: a change reaches every
listener at its next handshake, with no restart and no rebind.

| Setting | Default | What it does |
|---|---|---|
| `tls.disableTls12` | **on** (since #429) | Every TLS listener negotiates TLS 1.3 only, whatever `tls.minVersion` says. Off lets a client negotiate TLS 1.2 (see the warning below). |
| `tls.tls13CipherSuites` | `TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256` | The TLS 1.3 suites, ticked and numbered on the page; the server's order wins. Any of RFC 8446's five, CCM included. At least one is required. |
| `tls.pqcOnly` | off | TLS 1.3 only, the 256-bit suites only, and the ML-KEM groups only (see below). |
| `tls.mainPortDisableOptionalClientCertificate` / `tls.mainPortRequireClientCertificate` | off / off | The main port: send no CertificateRequest / require a certificate that chains to the client truststore. |
| `ldap.ldapsDisableOptionalClientCertificate` / `ldap.ldapsRequireClientCertificate` | **on** / off | LDAPS: the same pair. LDAPS asks for nothing by default, as it always did. |
| `debugger.disableOptionalClientCertificate` / `debugger.requireClientCertificate` | off / off | The protocol debugger's listener. |

"Require" wins over "do not ask". A required certificate is verified against the
client truststore (Protocols → Client-certificate truststore, and the
certificates this service issues), so a handshake without one is refused.

> **Warning.** Requiring a client certificate on the main port refuses every
> browser without one, discovery, the JWKS and every public document, and a
> load balancer's or container's HTTPS health check. Turning off "ask" on the
> main port stops RFC 8705 certificate-bound tokens and client authentication,
> `GET /tls/sign-in`, EST with a certificate and the remote XACML PEP there.

**What "post-quantum safe" means for a TLS 1.3 suite.** A suite names only the
record protection, the AEAD and its hash. Grover's algorithm halves a symmetric
key, so `TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256` (256-bit
keys) keep 128 bits against a quantum adversary and are marked post-quantum safe;
the AES-128 suites keep 64 and are not. CNSA 2.0 allows AES-256 alone. What stops
a session recorded today being decrypted later is the key EXCHANGE, so
`tls.pqcOnly` also keeps only the ML-KEM groups of `tls.groups` (X25519MLKEM768,
SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024) and turns TLS 1.2 off,
which has no ML-KEM group. It does not restrict the signature algorithms: a
handshake cannot be forged after the fact. A choice that leaves nothing
post-quantum is refused (`STS-TLS-0043`), and one reaching the service from the
environment stops it (`STS-TLS-0042`).

> **Warning.** `TLS_AES_128_CCM_8_SHA256` has an 8-byte tag and RFC 8446 says it
> is not for general use; choose it only for a client that offers nothing else.

**The SPIFFE gRPC listeners and the channel between cells** take the TLS 1.2,
suite and post-quantum settings too, and have no client-certificate toggles:
their protocols decide. The SPIRE Server API must reach an agent with no SVID
yet, and the Broker API and the cell channel always require a certificate. The
cell channel is TLS 1.3 always.

**EVERY SETTING IS PER LISTENER (#429).** Each TLS listener has its own row for
every setting above and its TLS settings below, named `listener<Id>.<setting>`.
For example, `listenerLdaps.disableTls12` or `listenerMain.tls13CipherSuites`.

- **Listeners:** `Main`, `Ldaps`, `Debugger`, `SpiffeServer`, `SpiffeBroker`,
  `Cell`.
- **Inheritance:** each row inherits the service-wide value until it is set.
  `inherit` in a list of choices, or an empty box, means inherit.
- **Truststore:** a listener's own `trustAnchorsFile` replaces the service's
  file anchors for that listener alone. The runtime anchors from
  `/admin/tls/trust` are shared by every listener.
- **Where they are edited:** Server configuration → Listeners has a tab per
  listener. Each tab shows what is in force there first, then its own rows.
  The *Service-wide defaults* tab holds what every listener inherits.
- **What some listeners lack:** the cell channel is TLS 1.3 always, so it has
  no TLS 1.2 rows. The SPIFFE listeners and the cell channel verify clients
  against their protocol's trust bundle, so they have no truststore rows.

> **Warning.** Turning TLS 1.2 on, service-wide or for one listener, lets a
> client negotiate it. FAPI 2.0 and BCP 195 still allow TLS 1.2 with the AES-GCM
> suites, but TLS 1.2 has no post-quantum key exchange.

**A custom listener** (#472 — the service's, or a realm's own) carries the
same settings in its definition's `tls` block, by their short names
(`disableTls12`, `pqcOnly`, `tls13CipherSuites`, ...), and its client
authentication as `clientAuth` (`none`, `optional`, `required`): see
[Listeners and hosted applications](listeners.md). Each has a tab of its own on
the Listeners page with the policy in force.

**The TLS 1.2 cipher list is BCP 195 by default** (`tls.ciphers`, the TLS 1.2
list alone since #423). TLS 1.3's suites come
first, and TLS 1.2 is limited to the four ECDHE AES-GCM suites RFC 9325
section 4.2 recommends. The server's order wins, so a client that speaks TLS
1.3 gets it. This is what the FAPI 2.0 Security Profile requires of a server
(section 5.2.2), and it is the default for every listener, not only in a
FAPI realm: a cipher suite belongs to the socket, not to a realm.
`tls.minVersion=TLSv1.3` requires TLS 1.3 alone.

**The key exchange is post-quantum first** (`tls.groups`, #212). The three
hybrid groups OpenSSL 3.5 implements — X25519MLKEM768, SecP256r1MLKEM768 and
SecP384r1MLKEM1024 — form the first tuple, X25519 and P-256 the second, X448,
P-384 and P-521 the third. A client that supports a hybrid but sent only an
X25519 key share is asked, with a HelloRetryRequest, for the hybrid one. The
finite-field groups are not offered. TLS 1.2 never negotiates a hybrid (they
are TLS 1.3 groups), and uses the curves in the same order.

**The signature algorithms leave out DSA and SHA-224** (`tls.signatureAlgorithms`,
#212). OpenSSL's default list advertised both in every TLS 1.2
CertificateRequest, and with them a `dss_sign` certificate type — an
invitation to answer the main port's certificate request with a DSA
certificate, an algorithm FIPS 186-5 no longer approves for signing.

**A client certificate on a curve outside the NIST set is refused** (#212).
Certificates whose EC key is on a curve other than P-256/P-384/P-521 (and the
other NIST-named curves) are refused before any certificate object is built (a
third-party runtime defect found by #212; details are held privately by the
maintainer). The rule covers the whole certificate CHAIN, not only the leaf:
every listener that asks for a certificate — the main port and the debugger's
— closes such a connection (`STS-TLS-0035`), whatever
`tls.signatureAlgorithms` says. Separately, brainpool is omitted from the
offered signature schemes by policy.

> **Warning.** Emptying `tls.groups` or `tls.signatureAlgorithms` restores
> node's and OpenSSL's defaults, with the finite-field groups, one hybrid
> group of three, and DSA and SHA-224 back in the lists above.

> **Warning.** An empty `tls.ciphers` means node's own list, and any other
> value replaces BCP 195's. Either can allow CBC-mode and non-forward-secret
> suites that BCP 195 recommends against, and a FAPI 2.0 deployment then no
> longer meets section 5.2.2. Widen it only to test an old client.

### Client certificates signed over SHA-224

**In product mode, a client certificate chain signed over SHA-224 or SHA3-224
authenticates nobody** (#3070, ASVS 5.0.0 11.4.3). A 224-bit hash gives 112
bits of collision resistance, and a signature needs a hash of at least 256
bits. Leaving SHA-224 out of `tls.signatureAlgorithms` only changes what the
handshake itself signs. OpenSSL still checks the certificates in a client's
chain at its default security level, which allows 112 bits, so a chain
signed sha224WithRSAEncryption or ecdsa-with-SHA224 verified at the
handshake. Raising the security level would also refuse RSA-2048 keys and
change every listener's own handshake, so this service checks the chain
after the handshake instead:

* **What is checked**: the leaf, and every certificate above it except the
  anchor at the top, whose own signature nothing relies on. The algorithms
  are RSA PKCS#1 v1.5, RSASSA-PSS (by the hash in its parameters), ECDSA and
  DSA, over SHA-224 or SHA3-224.
* **Where**: the main port, every custom listener, LDAPS and the debugger
  listener.
* **What happens**: the connection stays open and the certificate is
  treated as unverified. `/tls/sign-in`, RFC 8705 `tls_client_auth`, the
  XACML and AuthZEN gates, SCIM and LDAPS SASL EXTERNAL all see a
  certificate that did not verify. The service logs and audits
  `STS-TLS-0104`, naming the certificate and its depth in the chain. As with any
  unverified certificate, it can still bind a token under RFC 8705, which
  binds to the certificate and not to a certificate authority.
* **A resumed session**: on resumption the client sends no certificate
  chain, so the demotion of the full handshake is recorded and a session
  that resumes it is unverified too (`STS-TLS-0058`), on every node. See
  [A resumed session on another node](#a-resumed-session-on-another-node).
* **SPIFFE**: the SPIRE Server API and the Broker API refuse an X509-SVID
  signed over either hash (`STS-SPIFFE-0160`).
* **A forwarded certificate**: an RFC 9440 certificate forwarded by a
  [trusted proxy](#reverse-proxies-and-load-balancers) is refused for the
  same reason, and the reason is named in the log line.

Re-issue the certificate, or the intermediate CA certificate, with SHA-256
or better. Development mode accepts these chains, as it did before.

**One setting admits them in product: `tls.acceptSha224ClientCertificates`,
off by default in every mode** (#3081). It is for a partner whose
certificate authority cannot re-issue yet. Leave it off, and turn it off
again once the partner has re-issued. While it is on:

* every place listed above accepts these chains: the listeners, the SPIRE
  Server API and the Broker API, and a forwarded certificate;
* each certificate accepted this way is still logged as weak
  (`STS-TLS-0105`), once per certificate and process, with its SHA-256
  fingerprint, so the log shows which partner still depends on it;
* turning it off applies to the next full handshake. A session resumed from
  a handshake made while it was on keeps that verdict until it expires,
  unless the leaf itself is signed over a 224-bit hash, which is checked
  again on every connection.

### A resumed session on another node

A resumed TLS session carries the client's certificate but not the chain
above it. A chain checked after the handshake can therefore be checked only
on the full handshake: the SHA-224 check above, and the check that every key
in the chain is on a NIST curve. In an active-active cluster the main port
and LDAPS share one session-ticket key, so a client can resume on any node.

The same is true of the path rules: on the main port and the custom
listeners, every chain OpenSSL verifies is also held to RFC 5280's path
rules, which OpenSSL does not fully enforce, and a chain that breaks one is
unverified (#201).

So this service records the session TICKETS of full handshakes whose chain
passed every check the listener asked, and nothing for a handshake that did
not (#3082, #3105). The record replicates to every node. A resumed session
is verified only when the ticket it resumes is recorded for its listener,
with every check that listener asks now, in every mode:

* **The full handshake was refused**: none of its tickets was recorded, so
  every session resumed from it is unverified (`STS-TLS-0058`), on every
  node. A later full handshake of the same certificate that passes does not
  change that: its own tickets are recorded, not the refused one's.
* **The full handshake passed**: its sessions are verified wherever they
  resume, for as long as the ticket can be presented, which is the
  listener's session lifetime from the full handshake. This service never
  issues a new ticket on a resumption, so no session outlives the full
  handshake it came from by more than that.
* **The record has not reached this node yet, on a listener that shares an
  active-active cluster's session-ticket key** (the main port unless
  `tls.mainPortSharedTickets` is off, and LDAPS): a TLS 1.3 ticket of a
  verified handshake is sent only once its record is committed, so the
  node makes one read of the store before any request on the connection is
  answered or relayed to another cell; a TLS 1.2 session, whose ticket
  leaves a moment before its record, gets a few. All of them together are
  bounded by `tls.resumedChainWaitMs` (2000 ms by default), so a slow or
  failing store cannot hold the connection longer; `0` makes no read at
  all, and only a record already on the node verifies. A session whose
  record is still missing then is unverified.
* **The record is lost** (the store dropped it to make room, or a node lost
  its copy): the session is unverified (`STS-TLS-0058`) until the client's
  next full handshake. A lost record can only demote a good session; it
  can never make a refused one verified.

The record holds digests only: of the ticket's session ID in TLS 1.3, and
of the session's master secret in TLS 1.2, under a digest of the listener.
No ticket and no session secret is stored. A listener asks only the checks
it asks now: LDAPS and the debugger listener ask the path rules only under
paranoid PKI mode, so a session made there before the mode was turned on is
unverified once it is on, and one made under the mode resumes verified once
it is off if its handshake passed.

Paranoid PKI mode already waited for its own verdict on every resumed
session, and it still does.

### The server certificate

* **Issued under this service's Root CA**, through a process Intermediate and a
  TLS Issuing CA rather than any one realm's, because the sockets that present
  it are shared by every realm. The chain (leaf, Issuing CA, Intermediate) goes
  on the wire, so a client that holds only the Root can build a path.
* **One anchor covers the main port, LDAPS 636, the debugger listener and every
  token this service signs.** In development mode the hierarchy is rebuilt at
  every start; where the keystore persists, it survives a restart.
  It is not a file in the image or the repository, because a certificate
  committed to a repository is a private key committed to a repository.
* **`GET /tls/server-certificate`** publishes the leaf (first), the chain and
  the Root — everything a client needs to build a truststore, and never a
  private key. It is served `Cache-Control: no-store`, since a cached copy
  outlives the key it describes. A truststore holding only the leaf builds no
  path, and fails with `unable to get local issuer certificate` about a Root it
  was never given. If the Root is rebuilt (`build-root` on `/admin/pki`), every
  socket is re-keyed onto the new hierarchy for the next handshake.
* **LDAPS presents the same certificate and key**, not a second pair, so one
  fetch is one anchor for `https://` *and* `ldaps://`; two key pairs would make
  an `ldapsearch` fail against a truststore built for the HTTPS port with the
  same `unable to get local issuer certificate`, which names nothing. The
  private key is held in memory by the process and nothing writes it to a
  response.
* **Names and addresses**: `tls.hostnames` (`localhost`, `sts`, `sts-mock`,
  `sts.example.com`) and `tls.ips` (`127.0.0.1`) go into the subjectAltName;
  the CN is the first host name.
* **A certificate somebody else issued**: set `tls.certificateFile` and
  `tls.keyFile` together (one alone is refused at startup). The file may be a
  chain, leaf first, and all of it is sent. A supplied certificate is never
  re-issued under this service's Root.
* **A random 128-bit serial**, so a browser that trusted a previous start's
  certificate does not meet `SEC_ERROR_REUSED_ISSUER_AND_SERIAL`.
* **The key is kept across restarts, per node, where minted state is.** In
  product mode on postgres, and in a cluster, each node makes its listener key
  once and keeps it in the database, encrypted under the key-encryption key
  like every other stored secret, under its node name (`cluster.nodeName`, or
  the host name; `STS_CLUSTER_NODE_NAME`). A node never holds another node's
  key. A restart presents the same key and, while it is still current, the
  same certificate. The certificate is re-issued over the same key when the
  Root or the TLS Issuing CA is rebuilt, when `tls.hostnames` or `tls.ips`
  change, and when less than a third of its validity is left. A new key is
  made when the database volume is wiped, when the node is renamed, when
  `tls.selfSignedKeyBits` or `tls.certificateAlgorithms` changes the key, and
  at every start in development, `memory` or `ldif` mode. **Give every node a
  name of its own**: two nodes with one name would share a listener key.
* **A changed certificate is announced over Shared Signals.** A receiver
  subscribed to `tls-certificate-changed` is told once the port is bound
  (`reason: restarted`) when a start presents a certificate other than the
  one last announced, and whenever the certificate is re-issued while the
  service runs. The last certificate announced is kept in the store, so this
  works only where minted state survives a restart (product mode on
  postgres, a cluster). In a cluster a node's start is announced whenever
  another node announced after it, because each node has its own listener
  key. **Pin the Root, not the leaf.** [Shared Signals](shared-signals.md)
  has the event.

### OCSP stapling

A client that asks for the certificate status (RFC 6066 `status_request`,
which every browser sends) gets a **stapled OCSP response** on the main port,
LDAPS 636, the debugger listener and every custom listener, in TLS 1.2 and
TLS 1.3, while `tls.ocspStapling` is in force: **`auto` staples in product
mode and not in development**; `on` and `off` force it in either mode.

* **The response is this service's own responder's answer**, the one
  `/pki/ocsp/{scope}/{ca}` gives for the certificate: signed by the issuing
  CA (in software or in a hardware security module, as every other signature
  here), with the same status, `thisUpdate` and `nextUpdate`
  (`pki.crlLifetimeMinutes`). It is made in the process that holds the
  socket; nothing is fetched over the network.
* **Every leaf the port presents is in it.** With `tls.certificateAlgorithms`
  naming RSA and ML-DSA, the staple carries an answer for each, and a client
  reads the one about the certificate it was given.
* **It is refreshed before its `nextUpdate`** by the per-process job
  `tls.ocsp-staple-refresh`, every quarter of `pki.crlLifetimeMinutes`
  (between 30 seconds and 15 minutes), and re-made at once when the listener
  certificate is renewed or replaced, or when this process revokes it. A
  revocation made on another node or in a request worker reaches the staple
  at the job's next run, so a client is told within that interval.
* **A certificate from an outside authority is not stapled**:
  `tls.certificateFile`, or a custom listener's own `certificateFile`. A
  client asks the responder that certificate names, as it always did; staple
  it at the TLS terminator in front, where such a certificate usually lives.
* **A staple never fails a handshake.** When none can be made — the setting
  off, a responder or signer failing (`STS-TLS-0079`, logged once when it
  starts), a first handshake that would wait more than three seconds — the
  handshake goes on without one. A staple that says the certificate is
  revoked is logged once (`STS-TLS-0080`).
* **The certificates carry no TLS Feature (must-staple) extension**, so no
  client is told to refuse a handshake without a staple.

```bash
openssl s_client -connect localhost:8081 -status </dev/null 2>/dev/null \
  | sed -n '/OCSP response:/,/^---/p'
```

prints `OCSP Response Status: successful` and `Cert Status: good` when
stapling is on.

### When a browser refuses the certificate

A browser trusts this service's certificate only once the service's **Root
CA** is in its trust store. Until then it refuses the certificate during the
handshake, and the service logs one line per refused connection:

```
[STS-TLS-0034] tls: the client at 172.29.0.1 REFUSED this service's certificate on the main port (8081) (it sent the TLS alert certificate_unknown, 46). …
```

(`unknown_ca`, 48, from OpenSSL and curl; `certificate_unknown`, 46, from
Chrome.) Because browsers open several connections at once, expect a few of
these per page load. To trust the Root:

```bash
curl -k https://localhost:8081/tls/server-certificate > sts-chain.pem   # leaf, chain, Root — the Root is LAST
# Chrome and Chromium on Linux read the NSS database:
certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "iya-sts Root" -i sts-root.pem
```

Save the last certificate in `sts-chain.pem` as `sts-root.pem` first. Or
import it under `chrome://settings/certificates` → Authorities. Reach the
service by a name the certificate carries (`tls.hostnames`, `tls.ips`); a
laptop's host name or LAN address fails as a name mismatch instead. In
development mode the Root is rebuilt at every start, so re-import after a
restart; in product mode it survives restarts, but not `down -v` or a
`build-root`.

`STS-TLS-0021` is every OTHER failed handshake: a version or cipher
mismatch, or a client not speaking TLS.

### Post-quantum server certificates

`tls.certificateAlgorithms` names the certificates the main port presents. It
is `rsa` by default. Since #2681 it takes these values, in any combination
that holds at most one RSA size and at most one ECDSA curve:

| Value | Key |
|---|---|
| `rsa` | RSA, of `tls.selfSignedKeyBits` |
| `rsa-2048`, `rsa-3072`, `rsa-4096` | RSA of that size (overrides `tls.selfSignedKeyBits`) |
| `ec-p256`, `ec-p384`, `ec-p521` | ECDSA on that curve |
| `ed25519`, `ed448` | EdDSA |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | ML-DSA ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)) |

**More than one is the useful setting.** OpenSSL holds one certificate per
key type (RSA, EC, Ed25519, Ed448, and each ML-DSA level) and serves the one
that matches the signature algorithms the client offered. With
`ec-p384,ml-dsa-87`, a client offering only `ecdsa_secp384r1_sha384` gets the
P-384 certificate and one offering only `mldsa87` gets the ML-DSA-87 one, over
the same port. That is how a migration runs. Every certificate is a leaf of
the TLS Issuing CA.

* **Two of one key type stop the service**: `rsa,rsa-4096` or
  `ec-p256,ec-p384` would have OpenSSL keep the second and drop the first
  without a word, so the service logs `STS-TLS-0103` at startup and does not
  start. The setting is read at startup only, so the environment or the
  appconfig file is where it is set.
* A client that offers no algorithm any configured certificate can sign with
  gets a handshake failure. Keep an RSA or ECDSA certificate in the list while
  clients that cannot use ML-DSA or EdDSA remain.
* ML-DSA needs node 24 (OpenSSL 3.5), which the image uses; on an older runtime
  the algorithm is skipped with a warning.
* `GET /tls/server-certificate` returns **every** certificate; a truststore
  built from the first alone may not verify the connection a client actually
  gets. LDAPS on 636, the embedded debugger, OCSP stapling and
  `/admin/crypto-metadata` see every certificate too.
* A custom listener chooses its own with the `certificateAlgorithms` member of
  its definition ([Listeners](listeners.md)).

**Not offered, and why:**

* **SLH-DSA**: OpenSSL 3.5 has no TLS signature scheme for it, so no client
  could select the certificate.
* **Composite ML-DSA**: no TLS signature scheme is registered for it, and the
  TLS listeners cannot load a composite key (`STS-PKI-0273`).
* **Brainpool curves and DSA**: outside the NIST curves and signature
  schemes the listeners offer by policy (#212).
* **RSA-PSS-only keys** (`id-RSASSA-PSS`): an `rsa` key already signs with
  RSA-PSS in TLS 1.3, and a PSS-only key would take the same RSA slot.

### Which key exchange clients negotiated

`tls.groups` puts the ML-KEM hybrids first, so a client that offers one gets
one. To see how many do, every completed handshake on the main port, LDAPS,
the protocol debugger and each custom listener is counted by the key
exchange group it negotiated (#2220):

* **Cryptography** (`/admin/crypto-metadata`), tab **Post-quantum**, section
  **TLS key exchange, as negotiated**, draws the counts per listener and
  group, and how many were post-quantum (an ML-KEM group, alone or in a
  hybrid such as `X25519MLKEM768`).
* `GET /admin-api/tls/key-exchange` answers the same: `connections`,
  `postQuantum`, `classical`, `unknown`, and per listener (`main`, `ldaps`,
  `debugger`, `custom:<id>`) each group's IANA code point and count. Admin
  Read; a realm administrator's token is refused it, because the counts are
  the process's.
* **Monitoring → TLS connection** (`GET /admin-api/tls-connection`) shows, in
  `connection.keyExchange`, the group of the connection the request came on.

The group is read from the session OpenSSL keeps for the connection (the
`kex_group` field of its SSL_SESSION encoding), which is the group the
server put in its ServerHello: observed, not inferred from what the client
offered. Node's `getEphemeralKeyInfo()` answers on a client socket only. A
TLS 1.2 connection with RSA key transport exchanged no ephemeral key and is
counted as `none`. The counts are the node's front process's, since it
started; they are not kept across a restart, and at most 32 groups are
counted per listener (the rest as `other`).

### Client certificates on the main port

The port is bound asking for a certificate and accepting a connection without
one (`requestCert: true, rejectUnauthorized: false`), so presenting one is the
client's decision and mutual TLS happens where every other protocol already
arrives. What a certificate is worth is decided where it is used:

| Where | What it takes |
|---|---|
| `GET /tls/sign-in` and the sign-in screen | a certificate that verified starts a sign-on session (below) |
| the token endpoint | RFC 8705: `tls_client_auth` and `self_signed_tls_client_auth` authenticate a client, and a token is bound to whatever certificate the connection carried |
| `/xacml/*` and `POST /xacml/pip` | a verified certificate whose entry holds `REMOTE_PEPS` or `XACML_USER` |
| `/scim/v2` | RFC 7644 section 2's client-certificate scheme |
| Shared Signals, WS-Trust, LDAPS (SASL EXTERNAL) | a verified certificate as the receiver's application, the requester, or the bound person |

Every door except the token endpoint (and GNAP's key proof, which reads a
certificate as a key) maps a certificate to **one directory entry** the same
way: a certificate this service issued names its person or application in a
`urn:sts:person:` / `urn:sts:application:` subjectAltName (`urn:sts:sa:` for a
service account, which is a person), and a certificate
from an outside certificate authority is the entry it is **stored on** — see
[A certificate from an outside certificate authority](#a-certificate-from-an-outside-certificate-authority).
The token endpoint keeps the client's registered RFC 8705 metadata
(`tls_client_auth_subject_dn` and the SAN members).

Presenting a certificate anywhere else signs nobody in, and does nothing at all
at a route that reads no certificate.

**Monitoring → TLS connection** (`/admin/tls-connection`, Admin Read, in both
modes) shows what this service saw of a request: the TLS version and cipher,
the client certificate the connection presented — whether it verified against
the truststore and OpenSSL's reason if not, what the identity gate makes of
it, its revocation verdict — and every forwarding header with what was
believed of it. Its data is `GET /admin-api/tls-connection`, which describes
the request that called it. **The request the console page describes is its
own call to that operation**, made after the page loaded, not the page load
itself: the console is a static application, so the view is a second request
on whatever connection the browser chose (usually the same one, and for these
facts the same answer — a client certificate belongs to the connection, and a
proxy writes the same headers on every request it relays). It starts no
session and changes nothing. It replaced the development pages `GET /tls` and
`GET /tls/forwarded` (#597).

What happens to a certificate that is presented:

* **The handshake always completes.** A certificate that verifies against the
  truststore is *known*; one that chains to nothing still completes the
  handshake and can still bind a token under RFC 8705 section 3.
* **It is refused where it is used**: RFC 8705 client authentication at the
  token endpoint, `/xacml`, `/scim/v2`, `/tls/sign-in` and a GNAP key proved by
  mutual TLS under `gnap.mtlsTrust=pki` ([GNAP](gnap.md#mutual-tls-trust)) each
  decide for themselves, carrying OpenSSL's own reason (`authorizationError`)
  out whole.
* **A verified certificate this service issued is recorded as an
  authentication** when the connection is established — once per connection,
  not per request — under protocol `TLS` on `/admin/users` (see *Recording a
  verified certificate* below). One from an outside authority is not: a
  handshake has no realm to look its entry up in, so it is recorded by the
  door that signs its holder in.
* A certificate is **never** read from a vendor's forwarded header
  (`X-Client-Cert` and its relatives) in any mode. The one header read is
  RFC 9440's `Client-Cert`, and only from a TLS-terminating proxy named by
  both `tls.trustedProxyCertificates` and `tls.trustedProxyAddresses`
  ([Reverse proxies and load balancers](#reverse-proxies-and-load-balancers)).
  Otherwise, behind a balancer, TLS has to be passed through.
* **A handshake that fails is logged**, with OpenSSL's own reason
  (`tlsClientError`), and recorded as a refusal on the audit log. Such a
  handshake never reaches a handler, so without that it is invisible from both
  ends: the caller sees a closed socket and the server says nothing. On this
  port a client certificate is never required, so what lands there is a broken
  handshake rather than a refused credential.

### Recording a verified certificate

`/admin/users` answers "who has this service seen, in an interaction that
succeeded", and a mutual-TLS client whose certificate verified is exactly that.
So when a handshake completes with a certificate this service issued that
verified, its subject is filed through the same authentication record every
other family uses, under protocol `TLS`, on the entry of the person it names.
It is a **record** of what happened, not a credential: nothing consults the
record to decide anything (`/tls/sign-in` is what signs somebody in). **No
entry is created from a certificate** — not for one this service issued,
whose person already has one, and never for one from an outside authority.

* It is recorded **at the handshake**, not per request. The handshake is where
  the credential was accepted, so a connection carrying six requests is one
  authentication, and a client that opens six connections presented its
  certificate six times.
* It is recorded **only when the certificate verified**; nothing is written for
  a certificate that failed or was never sent.
* The identity is the subject in **RFC 4514 form** — leaf first, no spaces after
  the commas, values escaped. That is a *different string* from the display DN
  shown beside it and from the one `openssl x509 -subject` prints.

**No entry is seeded from a certificate any more** (#1061). Until then a
certificate from an outside authority made an entry named by its `CN`
(`cn=alice,ou=users,…`) and was filed under it; that name was chosen by
whoever ran the authority, so it is no longer read at all. Entries made that
way are left as they are, and sign nobody in unless the certificate is stored
on them.

### A certificate from an outside certificate authority

A certificate that chains to an anchor in the truststore below — not to this
service's own Root — is an identity **only while it is stored, byte for byte,
in `userCertificate` (RFC 4523) on exactly one entry of the realm** the request
is in. Every door that reads a certificate as a person or an application asks
the same question: `GET /tls/sign-in`, the sign-in screen's **Continue with
your certificate**, SCIM's client-certificate scheme, the XACML gates and the
remote PEP endpoints, Shared Signals, WS-Trust and LDAP SASL EXTERNAL.

* It is **never** matched by its common name or subject, and **no entry is
  created** for it.
* Stored on **no** entry, or on **more than one**, it signs nobody in. Each
  door refuses it with a code of its own: `STS-TLS-0054`/`0055` at
  `/tls/sign-in`, `STS-AUTHN-0468`/`0469` on the sign-in screen,
  `STS-SCIM-0084`/`0085`, `STS-XACML-0177`–`0180`, `STS-SSF-0151`/`0152`,
  `STS-WSTRUST-0038`/`0039` and `STS-LDAP-0192`/`0193`
  ([Error codes](error-codes.md)).
* It must still **verify** against the truststore and pass the **revocation**
  check below; storing it does not replace either.
* A **renewed** certificate is a different certificate: store the new one (the
  old one can stay on the entry until it expires, then be removed).
* The match is by the SHA-256 of the certificate's DER, looked up in an index,
  so it costs the same with a million people as with ten.

This is the rule for a certificate **no certificate sign-in profile covers**,
and for an outside PIV or CAC card the `piv.externalIssuers` card-UUID mapping
([Hardware tokens](hardware-tokens.md#outside-piv-and-cac-cards)) answers
beside it. A realm that sets `certSignIn.profiles` decides for the CAs those
profiles name: what a covered certificate must carry, and which bindings
(issuer and serial, the key, the card UUID, and only where an administrator
opts in, a name) say whose it is. A covered certificate is answered by its
profile alone. See
[Smart-card and certificate sign-in](configure-tls.md#smart-card-and-certificate-sign-in).

**Storing one.** Store the leaf (only the leaf — its issuing authority goes in
the truststore) on the person's or the application's entry:

* the console: **Users →** the person **→ Stored certificates**, paste the
  PEM, **Store**; **Remove** beside a stored one takes it off;
* the management API: `POST /admin-api/users/add-certificate`
  `{"user":"alice","certificate":"-----BEGIN CERTIFICATE-----…"}`,
  `POST /admin-api/users/remove-certificate` `{"user":"alice","sha256":"…"}`,
  and `GET /admin-api/users/certificates?user=alice` to list them;
* for an application: the console's **Applications →** the application **→
  Credentials → Stored certificates**, and
  `POST /admin-api/applications/add-certificate`
  `{"application":"my-ssf-receiver","certificate":"-----BEGIN CERTIFICATE-----…"}`,
  `POST /admin-api/applications/remove-certificate`
  `{"application":"my-ssf-receiver","sha256":"…"}`, with the list under
  `credentials.stored` of `GET /admin-api/applications?application=…`;
* LDAP: a modify adding `userCertificate;binary` to the entry, under product
  mode's write authorization ([LDAP](ldap.md)).

The console and the API refuse a certificate that is not one X.509 certificate
(`STS-ADMIN-0897`), a person with no entry (`STS-ADMIN-0898`), an application
the registry does not hold (`STS-ADMIN-0906`), a certificate already stored on
another entry (`STS-ADMIN-0899`), removing one the entry does not store
(`STS-ADMIN-0900`), and a certificate whose RSA key is under
`keys.peerRsaMinBits` or `saml.xmlSignatureMinRsaBits` (`STS-ADMIN-1102`;
both are 3072 in product mode), the floors it would meet at a sign-in or on
a signed WS-Trust request. `keys.storedCertificateRsaFloor` (on) turns that
last refusal off for a realm; a certificate already stored is never
re-judged. A certificate stored on an application's entry is how a
Shared Signals receiver or a SCIM client is authenticated by an outside
certificate. SCIM does not write it: its
`x509Certificates` member is not published ([SCIM](scim.md)).

**Upgrading a deployment.** Before upgrading a deployment that signs people
in with certificates from an outside authority — the remote XACML PEP is one —
store each of those certificates on its entry. Until it is stored, the
certificate is refused at every door; nothing migrates them, because which
entry a certificate belongs to is the decision the old common-name match made
on the operator's behalf.

**The holder is reminded before a stored certificate expires** (#2247), and
told to ask their administrator, since this service did not issue it. See
[Mail](mail.md#the-uses).

### The client truststore

The anchors client certificates are verified against. Since 1.2.0 it is the
[truststore](truststores.md) `client-certificates`, which the `tls-client`
use case trusts by default; assigning `tls-client` other truststores changes
what every listener asks for, beside a listener's own `trustAnchorsFile`. It **starts empty** and
is filled from three places:

| Source | When | Survives a restart? |
|---|---|---|
| `tls.trustAnchorsFile` | read at startup; the product-mode way to fill it | yes — the file brings it back |
| `/admin/tls/trust`, `POST /admin-api/tls/trust/{add,remove}` | at runtime, in both modes, gated by the console / an admin token | yes — written to the directory (`ou=trustAnchors` in the default realm) and restored before any listener binds |
| this service's own Root CA | always, while `tls.trustIssuedClientCertificates` is on | — |

The gated doors are strict: a bundle with one block that cannot be read is
refused whole. There is **no bulk clear** on them — removing is one row at a
time — and removing an anchor from the file lasts only until the next start.
The console page needs Admin Write to change anything, and the API needs an
`admin:write` token (`admin:read` to list). An anchor added in one process
reaches the others through the directory; with request workers, both doors are
answered by the front process, which is the one that holds the listener.

Under [paranoid PKI mode](pki.md#paranoid-pki-mode), on by default in product
mode, the gated doors and the file also hold each block to the admission rule of
the [signer truststore](signer-truststore.md#adding-a-certificate): a self-signed
CA is an anchor, another CA must chain to something held, and a leaf is refused.
An anchor already stored that the rule now refuses is kept, flagged on the page and
logged once (`STS-TLS-0056`). A block of the file it refuses is left out
(`STS-TLS-0057`). This truststore is for TLS handshakes; for everything else see
the [signer truststore](signer-truststore.md).

Under paranoid PKI mode a server this service dials may not present a self-signed
certificate until it is [accepted by name](signer-truststore.md#accepting-one-certificate-by-name),
or configured as that dialer's own CA. A private CA is reached by naming it in the
dialer's CA file as before: if its certificates name no revocation source, there is
no check to perform.

Under paranoid PKI mode a client certificate is also held to more than OpenSSL's
answer on the main port, custom listeners, LDAPS and the debugger: the leaf is not a CA, its keyUsage and extendedKeyUsage
fit client authentication, revocation is consulted before the connection is read, a
failure inside the check refuses, and a resumed session keeps what its full handshake
concluded. A certificate that fails is treated as unverified rather than breaking the
handshake. See the `tls-client` row of the [use cases](pki-use-cases.md). A registered
`self_signed_tls_client_auth` certificate is held to its validity and keyUsage too,
while equality stays the method (`tls-client-self-signed`). The channel between cells
asks the same of the leaf under a row of its own, `cell-peer`, and consults this
service's own register for revocation.

**A TLS handshake has no realm in it, so a realm's own rows mostly do not decide
it.** The path that names a realm arrives after the handshake is over, so which
realm's setting applies depends on the listener:

| Where a client certificate arrives | Whose settings decide |
|---|---|
| The main port, a custom listener, LDAPS, the debugger listener | The **default realm's** `pki.paranoid` and `pki.paranoidTlsClient`, whichever realm the request later names |
| The channel between cells | `pki.paranoid` and `pki.paranoidCellPeer`, read outside any realm |
| A use case decided on a request, such as `tls-client-self-signed` | The realm of that request |

So setting `pki.paranoid` or `pki.paranoidTlsClient` in another realm changes nothing
at these handshakes, in either direction: it neither turns the hold on for that realm
nor weakens it. To change them, change the default realm's rows.

SPIFFE's gRPC sockets belong to one realm each, told apart by address. There, the
realm's own `pki.paranoid` and `pki.paranoidTlsClient` decide one thing: whether the
SPIRE Server API may bind in plain text when it could not be given a TLS identity.
They add no check to each connection there: those sockets verify a caller's SVID
themselves, as [SPIFFE](spiffe.md) describes.

**Why it starts empty.** The certificate authority whose clients it verifies is
often generated in somebody's *browser* minutes before the connection, and
exists nowhere else, so no configuration file could hold it and no image could
bake it in. `POST /admin-api/tls/trust/add` takes one or more PEM certificates
and applies them to the listener; existing connections keep the truststore
they were made under, and the next handshake is judged against the new one.
The open `POST /tls/trust` and `POST /tls/trust/clear` that did this without a
credential in development were deleted (#597).
"Empty" is meant literally: node's bundled public root store is **not** used,
since a public root has no business verifying a client certificate from a
private CA, so the starting state is "nothing verifies". With HTTPS on, the
first call to `/admin-api` is made with verification off, as the first fetch of
the server certificate is.

**The service Root in the truststore** lets a person present the TLS client
certificate they issued themselves on `/portal/signing-key`. Every key pair this
service issues chains to the same Root, so the chain alone is not an identity:
only a leaf from a TLS client Issuing CA with `clientAuth` signs anybody in.

### Signing in with a certificate: `GET /tls/sign-in`

In product mode a browser must reach this address as a page: typed by the
person, or by a link on this same origin. A link from another site, a frame or
an image gets 403. A program such as `curl` sends no `Sec-Fetch-*` headers and is
not affected.

A request with a verified certificate starts a sign-on session — the same
session the password screen, the KDC and the SAML profiles start, so the holder
is signed in to every surface on the port. In order:

1. **revocation** is consulted (below); a refused certificate starts no session
   and is not recorded as an authentication;
2. **the identity gate**: a certificate this service issued must come from one
   of the realm's identity Issuing CAs — the TLS client CA, or the ACME, EST
   and SCEP CAs a smart-card or PIV certificate is enrolled from; anything
   else issued here is reported as `refusedAsIdentity`;
3. **an application's certificate signs nobody in** — it is an RFC 8705 client
   credential, reported as `session.application`;
4. **the session starts in the certificate's realm**: for a certificate this
   service issued, the realm whose Issuing CA signed it and the person it names;
   for one from an anchor somebody installed, the realm of the request
   (`/realm/<id>/tls/sign-in`, else the default realm) and the person whose
   entry stores it — refused, with `session.refusedAsStored`, when no entry or
   several do (above);
5. **in product mode, a person who owes a second factor is not signed in here**
   (`STS-TLS-0060`), because this address cannot ask for one. The answer says
   to sign in on the sign-in screen and choose the certificate there, which
   asks for the second factor. A program presenting a certificate elsewhere
   (WS-Trust, token exchange, RFC 8705, LDAP SASL EXTERNAL, PKINIT) is not
   affected.

The answer is **JSON**: `signedIn`, the session, whether a certificate was
presented and verified, the `x5t#S256` thumbprint the token endpoint would bind
a token to, and the revocation verdict. A caller that presents no certificate is
simply not signed in, and the answer says so. The session carries
`amr ["swk"]` (a software key) and `acr "1"`, or `amr ["hwk"]` when a hardware
token's attestation covers the certificate, and `["hwk", "sc"]` when that
evidence says the key is on a smart card, such as an attested PIV certificate
([Hardware tokens](hardware-tokens.md#what-a-sign-in-claims)). Whether a smart
card may sign in here at all is the authentication policy's *Smart card
(PIV/CAC) certificate* row ([Smart cards](authentication.md#smart-cards-2031)).
A browser that already holds a session keeps it and starts no second one.

**With the key on a card.** Any TLS client that can use a PKCS#11 key works;
`curl` through OpenSSL's PKCS#11 engine and OpenSC is the one this service is
tested with (`alice-9a-chain.pem` is the issued slot 9a certificate and its
chain; the card's PIN can be given as `pin-value=` in the URI):

```bash
curl --engine pkcs11 --key-type ENG --key 'pkcs11:id=%01;type=private' \
     --cert alice-9a-chain.pem --cacert sts.pem \
     -H 'Accept: application/json' https://sts.example.org/tls/sign-in
```

A card reported lost has its certificates revoked (`keyCompromise`), so the
same command is answered `signedIn: false` with the revocation reason.

**Why a client needs this answer.** A client knows what it sent. What it cannot
see is which chain the server built out of it, which anchor it verified against,
or whether the certificate was accepted at all. Under **TLS 1.3** it has not
even been told: the client sends its Certificate and Finished *last*, so its
handshake is complete before the server has said anything, and the verdict
arrives afterwards — as a post-handshake alert, or as a bare hang-up, which is
what node's own TLS server does. `GET /tls/sign-in` answers the one question of
that family this service answers: *did my certificate arrive, and as what.*

### Revocation is consulted

A presented certificate is checked for revocation under `pki.revocationCheck`
before it is used — at `/tls/sign-in`, when the connection is recorded, and by
every door that turns a certificate into an identity. A certificate this service
issued is looked up in its own register; one from another authority is checked
with the OCSP responder and the CRLs it names, so **a first request can wait on
those fetches** (each bounded by `pki.revocationFetchTimeoutMs`, then cached).

It is not done at the handshake: OpenSSL's CRL check would demand a list for
every issuer and fetches nothing. So the handshake completes, and the session,
the recorded identity and the request are what get refused. See [PKI](pki.md).

### Reverse proxies and load balancers

* **L7 (TLS-terminating) proxy**: `global.trustProxy` believes
  `X-Forwarded-Proto` and `X-Forwarded-Host`, and `global.trustedProxies`
  narrows that to the proxy's own addresses. In product mode, with
  `global.trustedProxies` empty, no caller's `X-Forwarded-*` headers are
  believed: the client's address is the connection's, and the scheme and host
  are the request's own. Set it to your proxy's addresses. Monitoring → TLS connection
  shows what a request carried and what was believed. A client certificate
  crosses such a proxy only as RFC 9440's `Client-Cert` and `Client-Cert-Chain`
  headers, and only from a proxy named by both `tls.trustedProxyCertificates`
  and `tls.trustedProxyAddresses`; the certificate is verified here against the
  client truststore. From any other sender the headers are removed. See
  [A TLS-terminating proxy in front of certificate sign-in](configure-tls.md#a-tls-terminating-proxy-in-front-of-certificate-sign-in).
* **L4 load balancer with TLS passthrough** — the supported front for client
  certificates: `global.proxyProtocol=v2` reads a HAProxy PROXY protocol v2
  header before TLS on every TCP listener (the main port, LDAP 389 and LDAPS
  636, the KDC's TCP 88, the debugger and the revocation listener), so the
  client's address is known and mutual TLS still terminates on the node. A
  connection from outside `global.trustedProxies` is closed, except one from
  this host. [Behind an L4 load balancer](configuration.md#behind-an-l4-load-balancer--the-proxy-protocol)
  has the AWS NLB recipe.

### Encrypted Client Hello

The service's listeners do not offer Encrypted Client Hello (ECH),
so the server name a client asks for crosses the network in clear. ECH is
decrypted inside the TLS stack before the handshake goes on, and Node.js
offers no option or callback for it, nor does the OpenSSL it bundles. To use
ECH, terminate TLS in front of the service:

* **Put an edge or reverse proxy that offers ECH in front** — a CDN with ECH
  (Cloudflare, for example) or a proxy built with ECH support — and run it as
  the L7 proxy above. The proxy holds the ECH keys and publishes their public
  half.
* **Publish the ECH configuration in DNS**, in an HTTPS (SVCB) record for the
  service's name with an `ech` parameter. A client learns the key there; the
  domain owner publishes it, whichever proxy you choose.
* **Client certificates then cross the proxy as RFC 9440 headers.** Mutual TLS
  ends at the proxy, so a client certificate reaches the service only as
  `Client-Cert`, from a proxy named in `tls.trustedProxyCertificates` and
  `tls.trustedProxyAddresses` (above). An L4 load balancer that passes TLS
  through cannot offer ECH, because the handshake ends on the node.
* **Other listeners are unaffected.** LDAPS 636, the KDC's TCP and UDP 88 and
  the debugger listener keep their own TLS, without ECH.

### What is not built yet, and why

The record of each item below, with why it is missing and whether it is coming, is [What is not built yet](spec-compliance-roadmap.md#tls).

* **Refusing an unverified client certificate at the handshake.** Refusing
  there is a property of a socket, and the main port carries every protocol:
  `rejectUnauthorized: true` would refuse every caller that presents no
  certificate, which is almost all of them. A certificate that does not verify
  is refused at the doors that use it — the same answer, one layer up. What is
  lost is the proof that a certificate was acceptable before any handler ran,
  and with it the chance to exercise a client's own mutual-authentication
  verdicts against a server that insists: `required`, and
  `required-and-rejected` (the case an operator hits most). Only
  `not-required`, the main port's posture, is reachable here.
* **A connection report for anybody.** What the server made of a request's
  connection (what TLS negotiated, the client certificate as presented) is
  reported only to an administrator, by Monitoring → TLS connection and
  `GET /admin-api/tls-connection` (above).
* **Separate TLS ports.** There is no `tls.port` or `tls.mutualPort`; a
  deployment that sets `STS_TLS_PORT` or `STS_MTLS_PORT` gets an "unknown
  setting" warning at startup rather than a silent no-op.
* **Client certificates on LDAPS by default.** Port 636 asks for none until
  `ldap.ldapsDisableOptionalClientCertificate` is turned off (see *The
  listeners* above). Once it asks, a person's certificate binds an LDAP
  connection with SASL EXTERNAL — one this service issued, or one from an
  outside certificate authority that a certificate sign-in profile binds to
  that person, that is stored on their entry, or whose card UUID they hold
  ([LDAP](ldap.md#binding-with-a-client-certificate)).

## Development and product mode

| | Development | Product |
|---|---|---|
| Revocation (`pki.revocationCheck=auto`) | **soft-fail**: revoked is refused, an undeterminable status is accepted and reported | **hard-fail**: an undeterminable status is refused too |
| OCSP stapling (`tls.ocspStapling=auto`) | off | **on**: every listener staples its certificate's status |
| Which realm's mode decides the truststore | the **default** realm's, because the anchors are one list for the whole process | the same |
| A client certificate chain signed over SHA-224 or SHA3-224 | verifies, as OpenSSL decides | **unverified** (`STS-TLS-0104`), unless `tls.acceptSha224ClientCertificates` is on; see [Client certificates signed over SHA-224](#client-certificates-signed-over-sha-224) |

Everything else — the certificate, the sign-in order, the identity gate, the
refusal of an application's certificate — is the same in both modes. See
[What is not checked](what-is-not-checked.md).

## Configuration

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `global.https` | `STS_HTTPS` | on when `oauth2.rfc9700` or `oauth2.oauth21` is (every shipped appconfig sets it on) | no | Serve the main port over HTTPS with the shared certificate, asking for a client certificate and requiring none. |
| `tls.hostnames` | `STS_TLS_HOSTNAMES` | `localhost,sts,sts-mock,sts.example.com` | no | The subjectAltName DNS entries of the shared certificate. |
| `tls.ips` | `STS_TLS_IPS` | `127.0.0.1` | no | The subjectAltName IP entries. |
| `tls.certificateAlgorithms` | `STS_TLS_CERT_ALGS` | `rsa` | no | Which server certificates to present: any of `rsa`, `rsa-2048`, `rsa-3072`, `rsa-4096`, `ec-p256`, `ec-p384`, `ec-p521`, `ed25519`, `ed448`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, with at most one RSA size and one ECDSA curve (`STS-TLS-0103`). |
| `tls.certificateFile` | `STS_TLS_CERT_FILE` | *(empty)* | no | Serve a certificate (or chain) somebody else issued; set with `tls.keyFile`. |
| `tls.keyFile` | `STS_TLS_KEY_FILE` | *(empty)* | no | The unencrypted PKCS#8 or PKCS#1 key for `tls.certificateFile`. |
| `tls.minVersion` | `STS_TLS_MIN_VERSION` | `TLSv1.2` | no | The lowest TLS version the main port and LDAPS negotiate. |
| `tls.ciphers` | `STS_TLS_CIPHERS` | BCP 195: `ECDHE-{ECDSA,RSA}-AES{128,256}-GCM-SHA{256,384}` | no | The TLS 1.2 cipher list for those sockets, in the server's order; empty means node's own TLS 1.2 list (see the warning above). A TLS 1.3 name is refused (`tls.tls13CipherSuites`). One matching nothing stops startup. |
| `tls.disableTls12`, `tls.tls13CipherSuites`, `tls.pqcOnly` and the client-certificate pairs | see *The listeners* above | | **yes** | Server configuration → Listeners. |
| `tls.groups` | `STS_TLS_GROUPS` | `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 / X25519:P-256 / X448:P-384:P-521` | no | The key-exchange groups, post-quantum hybrids first (see below); empty means node's `auto`. |
| `tls.signatureAlgorithms` | `STS_TLS_SIGALGS` | OpenSSL's list without DSA and SHA-224, brainpool omitted by policy | no | The signature schemes signed with, accepted, and asked for in a CertificateRequest; empty means OpenSSL's. |
| `tls.trustAnchorsFile` | `STS_TLS_TRUST_ANCHORS_FILE` | *(empty)* | no | A PEM file of CA certificates client certificates are verified against, loaded at startup; unreadable or empty is fatal. |
| `tls.trustIssuedClientCertificates` | `STS_TLS_TRUST_ISSUED_CLIENT_CERTIFICATES` | `true` | no | Add this service's Root to the client truststore, so a certificate a person issued on the portal signs them in. |
| `certSignIn.profiles` | `STS_CERT_SIGN_IN_PROFILES` | *(empty)* | yes | The realm's certificate sign-in profiles, a JSON array: which outside CAs they cover, what a covered certificate must carry, and which bindings name its account ([Smart-card and certificate sign-in](configure-tls.md#smart-card-and-certificate-sign-in)). Empty covers nothing. |
| `certSignIn.requireRevocation` | `STS_CERT_SIGN_IN_REQUIRE_REVOCATION` | `auto` | yes | `on` refuses a certificate sign-in whose revocation status is unknown or was not consulted, in every mode; `auto` does so in product mode only. |
| `certSignIn.handoff` | `STS_CERT_SIGN_IN_HANDOFF` | `false` | yes | Offer **Sign in with a smart card or certificate** on the sign-in screen, on the listener the `certificate-sign-in` application is mapped to. |
| `tls.trustedProxyCertificates` | `STS_TLS_TRUSTED_PROXY_CERTIFICATES` | *(empty)* | yes | The SHA-256 fingerprints of the client certificates of TLS-terminating proxies whose RFC 9440 `Client-Cert` headers are read, in hex; `spki:<hex>` pins the SHA-256 of the certificate's SubjectPublicKeyInfo instead, which survives a renewal under the same key. |
| `tls.trustedProxyAddresses` | `STS_TLS_TRUSTED_PROXY_ADDRESSES` | *(empty)* | yes | The addresses or CIDR ranges those proxies connect from; both settings are required. |
| `tls.ocspStapling` | `STS_TLS_OCSP_STAPLING` | `auto` | yes, per process | Staple this service's own OCSP response for the listener certificate on every listener: `auto` in product mode only, `on` and `off` in either mode. See [OCSP stapling](#ocsp-stapling). |
| `tls.selfSignedKeyBits` | `STS_TLS_SELF_SIGNED_KEY_BITS` | `2048` (`3072` in product) | no | The RSA key size of the listener certificate made at startup. |
| `tls.selfSignedValidityYears` | `STS_TLS_SELF_SIGNED_YEARS` | `2` | no | How long that certificate is valid. |
| `tls.selfSignedOrganization` | `STS_TLS_SELF_SIGNED_ORGANIZATION` | `iya-sts` | no | The O= of its subject. |
| `tls.sessionTicketRotationS` | `STS_TLS_SESSION_TICKET_ROTATION_S` | `3600` | yes | In an active-active cluster, how often the session-ticket key every node's LDAPS listener and main port share is replaced (the old key is deleted); `0` shares nothing. Outside active-active nothing is shared. |
| `tls.mainPortSharedTickets` | `STS_TLS_MAIN_PORT_SHARED_TICKETS` | `true` | no | The main port seals its session tickets under the cluster's shared key, so a session resumes on any node. `false` keeps a key per node. |
| `tls.sessionTimeoutS` | `STS_TLS_SESSION_TIMEOUT_S` | `300` | yes | How long a TLS session may be resumed, on every TLS listener that does not set its own (`listener<Id>.sessionTimeoutS`; `-1` inherits). It was `tls.mainSessionTimeoutS`, the main port's alone, until #429. |
| `tls.sessionCacheSize` | `STS_TLS_SESSION_CACHE_SIZE` | `2048` | yes | How many TLS 1.2 session IDs a listener keeps for resumption; `0` keeps none and resumes by ticket only. Per listener as `listener<Id>.sessionCacheSize`. Not on the SPIFFE listeners: grpc-js offers no session-ID cache. A TLS 1.2 session, by ID or by ticket, is resumed only under the server name it was made under (RFC 6066 section 3): a session ID offered under another name gets a full handshake, and a ticket offered under another name is accepted by OpenSSL and the connection then closed, so the client's next connection is a full handshake. A TLS 1.3 ticket is the client's to use under one name (RFC 8446 section 4.6.1). |
| `tls.resumedChainWaitMs` | `STS_TLS_RESUMED_CHAIN_WAIT_MS` | `2000` | yes | How long a request on a session resumed from another node waits for that session's client-certificate chain to replicate; `0` never waits. |
| `http.keepAliveTimeoutS` | `STS_HTTP_KEEP_ALIVE_TIMEOUT_S` | `60` | yes | How long an HTTP listener keeps an idle connection for the next request — an HTTP/1.1 one between requests, an HTTP/2 one with no frame passing, which is closed with a GOAWAY; pipelined requests are answered in order. It was `global.httpKeepAliveTimeoutS`, the main port's alone, until #429. |
| `http.headersTimeoutS` | `STS_HTTP_HEADERS_TIMEOUT_S` | `0` | yes | How long a request's headers may take to arrive; `0` is the keep-alive timeout plus one second, and a value at or below the keep-alive is raised to that. |
| `http.maxRequestsPerSocket` | `STS_HTTP_MAX_REQUESTS_PER_SOCKET` | `0` | yes | How many requests one connection may carry before it is closed; `0` is no limit. An HTTP/2 connection is sent a GOAWAY after its last. |
| `http.maxConnections` | `STS_HTTP_MAX_CONNECTIONS` | `0` | yes | How many connections an HTTP listener holds at once; `0` is no limit. |
| `http.maxHeaderBytes` | `STS_HTTP_MAX_HEADER_BYTES` | `65536` | yes | How many bytes the headers of one request may take together; past it an HTTP/1.1 request is answered `431`, and an HTTP/2 request has its stream refused. |
| `http.http2MaxConcurrentStreams` | `STS_HTTP_HTTP2_MAX_CONCURRENT_STREAMS` | `100` | yes | How many streams (requests) one HTTP/2 connection may have open at once; a stream past it is refused (`REFUSED_STREAM`). Node's own is unbounded. Per listener as `listener<Id>.http2MaxConcurrentStreams` and a custom listener's `tls.http2MaxConcurrentStreams`. |
| `global.trustProxy` | `STS_TRUST_PROXY` | `false` | yes | Believe `X-Forwarded-Proto` and `X-Forwarded-Host` from a TLS-terminating proxy. |
| `global.trustedProxies` | `STS_TRUSTED_PROXIES` | *(empty)* | yes | The addresses or CIDRs forwarded headers — and PROXY protocol headers — are believed from. Empty believes forwarded headers from any caller in development and from none in product. |
| `security.hstsIncludeSubDomains` | `STS_SECURITY_HSTS_INCLUDE_SUBDOMAINS` | `false` (`true` in product) | yes | Adds `includeSubDomains` to `Strict-Transport-Security`, which only product mode sends. |
| `security.hstsPreload` | `STS_SECURITY_HSTS_PRELOAD` | `false` | yes | Adds `preload` to `Strict-Transport-Security`, only while `includeSubDomains` is sent too. See [Preloading](#preloading). |
| `global.proxyProtocol` | `STS_PROXY_PROTOCOL` | `off` | no | `v2` expects a PROXY protocol v2 header on every TCP listener, read before TLS. |
| `global.proxyProtocolTimeoutMs` | `STS_PROXY_PROTOCOL_TIMEOUT_MS` | `30000` | yes | How long a trusted proxy may take to send a complete header. |
| `pki.revocationCheck` | `STS_PKI_REVOCATION_CHECK` | `auto` | yes | Whether a presented certificate is checked for revocation: `off`, `soft-fail`, `hard-fail`, or `auto` (hard in product, soft in development). |
| `pki.revocationRequireDistributionPoint` | `STS_PKI_REVOCATION_REQUIRE_DISTRIBUTION_POINT` | `auto` | yes | Under hard-fail, whether a CA-issued foreign certificate that names no CRL and no OCSP responder is refused: `auto` in product mode, `on` in both; **`off` accepts certificates nobody can ever revoke**. |
| `pki.revocationFetchTimeoutMs` | `STS_PKI_REVOCATION_FETCH_TIMEOUT_MS` | `3000` | yes | How long a fetch of a foreign CRL may take; a request waits on it the first time. |

The remaining `pki.revocation*` settings tune OCSP, CRL caching and LDAP
distribution points; they are on `/admin/pki` and in
[*Every setting*](configuration.md#every-setting). This table is a copy of rows in `common/config.js`; the live source is
`/admin/listeners` and `GET /admin-api/config`.

See [Configuration](configuration.md) for how a value is resolved and where it
is changed: on Server configuration → Listeners (`/admin/listeners`, or
`/admin/config` for `global.*`), through
`POST /admin-api/config/set`, or in an appconfig file.

## Product mode and the main port

Product mode serves its main port over TLS only: with `global.https` off the
process does not start. The plain-HTTP revocation and SCEP listener stays,
because RFC 5280, RFC 5019 and RFC 8894 expect it there.

Set `tls.certificateFile` to a publicly trusted chain before people use a
product deployment. A certificate this service minted does not stop it starting,
so a new install still works, but it does not meet ASVS 5.0.0 requirement 12.2.2
and `/admin/mode` says so.

## Strict-Transport-Security

In product mode, every response that arrives over TLS carries
`Strict-Transport-Security: max-age=31536000; includeSubDomains`. It applies to
the whole host name, every port included, and to every subdomain of it. Turn off
`security.hstsIncludeSubDomains` if a subdomain must still answer over plain
HTTP; the header then carries `max-age` alone. A browser that has seen the
header refuses an untrusted certificate with no way to click through, so give
the service a certificate browsers trust before people use it in product mode. The plain-HTTP revocation
and SCEP listener never sends the header. Development mode does not send it.

### Preloading

Browsers ship with a list of host names they use only over HTTPS, before
they have seen any header from them: the HSTS preload list, run at
[hstspreload.org](https://hstspreload.org/). Turn on `security.hstsPreload`
and the header becomes
`Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.
It is off by default in both modes.

**Preloading is a commitment for the whole registrable domain, not for this
service.** The list holds the domain you submit, which must be the
registrable domain (`example.com`, not `sts.example.com`), and a browser
applies it to that domain and every subdomain of it, whoever runs them. Each
of them must answer over HTTPS with a certificate browsers trust, from the
day the entry ships in a browser release, or nobody can reach it: there is
no click-through and no way for a person to make an exception. Leaving the
list takes months, because each browser removes the entry only in a later
release and an installed browser keeps the old list until it is updated.

The list accepts a domain whose own header, served on the registrable
domain itself over HTTPS, carries a `max-age` of at least a year,
`includeSubDomains` and `preload`, and whose plain-HTTP address redirects to
HTTPS on the same host. This service's `max-age` is always a year. It sends
`preload` only while `security.hstsIncludeSubDomains` is on: with that off
the header carries no `preload`, `/admin/mode` shows it on the HSTS row
("NOT MET HERE: `hsts-preload`"), and the log says so once with
`STS-CORE-0181`. The setting is not refused when it is written, because
`security.hstsIncludeSubDomains` takes its default from the realm's mode and
either setting can come from an environment variable or an appconfig file;
the two are checked together as each response is built.

To submit:

1. Make sure every subdomain of the registrable domain answers over HTTPS,
   and that the registrable domain itself serves the header above. When the
   service is not on the registrable domain, the server that is has to send
   the same header; this service's setting covers only its own host name.
2. Turn on `security.hstsPreload` (product mode, `security.hstsIncludeSubDomains`
   on) and check a response:
   `curl -sI https://sts.example.com/ | grep -i strict-transport-security`.
3. Enter the registrable domain at [hstspreload.org](https://hstspreload.org/),
   check the result, and submit it. Inclusion follows in later browser
   releases.

To withdraw, use the removal form at
[hstspreload.org/removal](https://hstspreload.org/removal/) first, and keep
the header (without `preload`) until the removal has reached the browsers
people use. Turning `security.hstsPreload` off on its own does not remove
the domain; the list stays until the removal is processed.

## Design decisions

* **Ask for a certificate, require none.** RFC 8705 needs a certificate asked
  for on the port where tokens are issued, and every other protocol answers on
  that same port; requiring one would refuse almost every caller.
* **A certificate is refused where it is used, not at the handshake.** A
  handshake refusal is a property of the whole socket; each door that turns a
  certificate into an identity refuses it instead, with the reason.
* **A verified certificate is a sign-in, but only when asked.** It was once a
  side effect of reaching a listener; a sign-in that happens because somebody
  loaded a page is one nobody asked for, so it is a route of its own.
* **One certificate, one anchor, every socket.** The main port, LDAPS and the
  debugger share one certificate under one Root, so a caller trusts this
  service once rather than three times.
* **The certificate is under a process Intermediate, not a realm's.** One
  realm's authority signing the front door every realm uses would be that realm
  vouching for all the others.
* **Revocation is checked before a session starts, not at the handshake.**
  OpenSSL's handshake CRL check demands a list for every issuer and fetches
  nothing; checking after the handshake lets foreign certificates be checked
  by OCSP and fetched CRLs.
* **The chain alone is not an identity.** Every key pair this service issues
  chains to its Root; only a TLS client certificate, and never an
  application's, signs a person in.
* **The test-control truststore is closed in product mode.** An anchor anybody
  can add is a client certificate anybody can make verify, and anchors decide
  who a remote PEP or a SCIM caller is; product fills it from a file or through
  the gated doors.
* **No bulk clear on the gated doors.** A clear reaches every client
  certificate every other caller relies on.
* **No certificate is ever read from a header.** A forwarded certificate is one
  anybody can forge, so client certificates require TLS passthrough.
* **One LDAPS session-ticket key for the whole cluster, and none outside
  one.** Behind a balancer that picks a node per connection, a ticket sealed
  under one node's own key cannot be opened on the other, so resumption
  worked about half the time. In active-active mode the nodes' LDAPS
  listeners share one key, kept
  sealed in the store and replaced every `tls.sessionTicketRotationS` by the
  `tls.ticket-key-rotate` job; the old key is deleted, which bounds how long a
  resumed session's secrets can be recovered from a captured ticket. Anywhere
  else each listener keeps OpenSSL's own keys, which never leave the process.
  Each node still presents its own listener key, so a client that checks a
  second node's handshake against the first node's key fails; resumption
  does not care. **The main port shares the key too since #406
  (2026-10-02)** (`tls.mainPortSharedTickets`). It asks for a client
  certificate, and a resumed session carries only the leaf, so the chain the
  full handshake verified is replicated to every node (`tls.presentedChains`)
  and a request on a session resumed elsewhere waits up to
  `tls.resumedChainWaitMs` for it before its revocation check. The debugger's
  listener still keeps a key per node.
* **The main port keeps connections and sessions for 60 seconds (#406).**
  A browser holding a client certificate under one of the CAs the main port
  names is asked by Firefox whether to send it on every FULL handshake; a
  resumed session carries no CertificateRequest. With node's five-second
  keep-alive and a ticket key per node, a person clicking through the
  console or the portal behind a balancer was asked on nearly every click.
  `http.keepAliveTimeoutS` keeps an idle HTTP/1.1 connection 60
  seconds (pipelined requests are answered in order), `tls.sessionTimeoutS`
  lets a session resume for 300 seconds, and the shared key lets it resume on
  any node. Keep a load balancer's idle timeout above the keep-alive (an AWS
  NLB's is 350 seconds).
* **Every HTTPS listener speaks HTTP/2 as well as HTTP/1.1 (#407)** — the
  main port, the protocol debugger's and each custom listener. ALPN chooses
  per connection: a client that offers `h2` gets HTTP/2, and one TLS
  connection carries every request a browser makes in parallel; a client
  that offers only `http/1.1` is answered exactly as before. A client
  certificate is asked for and bound the same way over either. **It is on
  by default and can be turned off**: `http.http2` for every listener
  (Server configuration → HTTP connections), `listenerMain.http2` or
  `listenerDebugger.http2` for one, and `tls.http2` in a custom listener's
  definition. A change reaches the next connection at once; an open one
  keeps the protocol it chose. An HTTP/2 connection is held to the same
  bounds as an HTTP/1.1 one: it closes when idle for the keep-alive timeout,
  is sent a GOAWAY after `http.maxRequestsPerSocket` requests, and may have
  at most `http.http2MaxConcurrentStreams` (100) open at once. A request
  whose `:authority` and `Host` name different hosts is refused 400 (RFC
  9113 section 8.3.1). Off, a client that offers only `h2` is
  refused in the handshake (`no_application_protocol`). A load balancer that terminates TLS speaks
  to a listener in whatever protocol it is configured to; one that passes
  TCP through (an NLB) leaves the choice to the client.
* **The serial is random.** A constant serial made Firefox refuse the port after
  a restart with an error no "accept the risk" could get past.

## In the running service

* **Protocols → TLS / mutual TLS** (`/admin/tls`): the certificate the main
  port and LDAPS present and what the service does with a client certificate.
  The `tls.*` settings are on Server configuration → Listeners
  (`/admin/listeners`). Whether the port is HTTPS at all is `global.https` on
  `/admin/config`.
* **Protocols → Client-certificate truststore** (`/admin/tls/trust`): every
  anchor with subject, issuer, serial, validity, SHA-256 fingerprint and source
  (`file` or `runtime`), an add form, and a Remove per row, in either mode. The
  service Root added by `tls.trustIssuedClientCertificates` is not listed there.
* **Monitoring → TLS connection** (`/admin/tls-connection`): what this
  service saw of the console's own request — its connection, its client
  certificate and its forwarding headers.
* **Live descriptions**: `GET /tls/server-certificate`, `GET /tls/sign-in`.
* **Related pages**: `/admin/crypto-metadata` lists every certificate
  configured; `/admin/pki` issues and revokes; `/admin/users` shows TLS
  authentications.
* **Management API**: `GET /admin-api/tls`, `GET /admin-api/tls/trust`,
  `POST /admin-api/tls/trust/{add,remove}` and `GET /admin-api/tls-connection` — see `/admin-api/openapi.json`.
* Failures are recorded under `STS-TLS-NNNN`, `STS-PKI-NNNN` and
  `STS-PROXY-NNNN` codes — see [Error codes](error-codes.md).


## Post-quantum support

**Yes.** Every listener offers the hybrid ML-KEM groups `X25519MLKEM768`,
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024` first, by default (`tls.groups`;
`tls.pqcOnly` refuses a classical handshake). A listener can present an
ML-DSA certificate beside its RSA one (`tls.certificateAlgorithms`) and sign
the handshake with ML-DSA. Composite TLS certificates are not possible until
OpenSSL can use a composite key on a chain.

**Every algorithm, by name:** [TLS](supported-algorithms.md#tls), [X.509](supported-algorithms.md#x509-certificates) on [Supported algorithms](supported-algorithms.md). **What a running realm signs with and accepts:** `GET /crypto/metadata` (no sign-in), or **Cryptography → Algorithms, by surface** at `/admin/crypto-metadata`. **Every use case:** [Post-quantum cryptography support](post-quantum.md).

## Related

* [OAuth security profiles](oauth-security.md) — RFC 8705 client
  authentication and certificate-bound tokens
* [PKI](pki.md) — the certificate authority and revocation
* [Sessions](sessions.md) — the session a certificate starts
* [Authentication](authentication.md) — the other ways to sign in
* [SCIM](scim.md), [XACML](xacml.md) and [Remote PEP](remote-pep.md) — doors
  that authenticate by client certificate
* [LDAP](ldap.md) — LDAPS on 636 presents the same certificate
* [Trust realms](trust-realms.md) — what a shared socket means for realms
* [AWS cluster](aws-cluster.md) — the load-balanced deployment
* [Configuration](configuration.md) — `global.https`
