---
title: PKI
nav_order: 7
---

# A certificate authority, at `/admin/pki`

Protocols → PKI builds a **Root CA, an Intermediate CA and an Issuing CA** for
the trust realm it is reached in, and issues **signing key pairs** from the
bottom of it to applications.

It exists because of [JWT assertions](jwt-assertions.md): an application can
authenticate, or present an authorization grant, with a signed JWT instead of a
shared secret — and **a signing key nobody vouched for is a key an operator has
to move by hand**.

It is the only surface here that issues an X.509 certificate to something that
is not this service. TLS issues its own listener certificate and SPIFFE issues
SVIDs for workloads it also authenticates — **both from Issuing CAs on this
page** — and this hands both halves of a key pair to an
application.

## One Root for the service, and what hangs from it

**Every key pair this service generates is a leaf of one certificate
authority**, built at startup, and the tree is on this page.

```
Root CA                             one, for the whole service
├── Intermediate — process          for what belongs to no realm
│    └── Issuing: TLS               → the main port, LDAPS 636, the debugger
├── Intermediate — realm (default)
│    ├── Issuing: JOSE signing      → RS256, ES256/384/512/256K, EdDSA ×2
│    ├── Issuing: XML signing       → SAML 2.0/1.1, WS-Fed, WS-Trust
│    ├── Issuing: App assertions    → RFC 7523 client key pairs
│    └── Issuing: SPIFFE            → every X509-SVID minted in this realm
└── Intermediate — realm `acme`
     └── …the same four
```

So an operator installs **one anchor** and it covers the main port, LDAPS, the
embedded debugger's listener, every token, assertion and signed document this
service issues — and every X509-SVID it mints — in every realm.

### The page shows the realm you are in

That is the whole service. What `/admin/pki` puts in front of you is the
**Root**, the **process** branch and **your realm's** Intermediate with its
Issuing CAs. Another realm's branch is not on it and cannot be edited from it —
**switch realms** to reach that one, which is how every other setting on the
console already works. `GET /admin-api/pki` answers exactly the same in
whichever realm it is reached in, because the page and that reply are one
function.

The Root is on every realm's page because every realm hangs from it, and the
process branch is because the TLS certificate is served on sockets every realm
answers on — it belongs to no realm, so it is edited from any of them.

### The Root is shared and the Intermediate is not

A CA shared across realms might look like *one authority vouching for several
identity services*. That argument is about the ANCHOR, and the anchor is not
where the realm boundary is. **The Intermediate is**: each realm has one of its own, and a path
must pass through it.

That matters more than it looks. With one Root, "does this certificate chain to
our Root" is true of *every certificate this service has ever issued, in any
realm* — so with a shared Root, that test is not a boundary. A certificate issued in one realm still does not verify in another,
and the refusal says which Intermediate it failed to pass through rather than
blaming an anchor check that can no longer fail.

### An Issuing CA per use case

Six of them, and the split is what makes an operator able to narrow one
surface without touching the rest:

| Use case | Scope | What it certifies |
|---|---|---|
| **JOSE signing** | realm | The RSA key behind RS256, the four ECDSA curves and both Edwards curves — what a client verifies against `/oauth2/jwks`. |
| **XML signing** | realm | SAML 2.0 and 1.1 assertions and responses, WS-Federation, WS-Trust, per-service-provider metadata. |
| **Application assertions** | realm | The signing key pairs issued for RFC 7521 / 7523 — to applications, and to PEOPLE as well (`target=person`, written onto the person's own entry as `stsAssertion*`; see [JWT assertions](jwt-assertions.md)). This is the Issuing CA this page had before the others existed. |
| **TLS listeners** | **process** | The certificate served on the main port, LDAPS 636 and the embedded debugger's listener. |
| **SPIFFE authority** | realm | **Every X509-SVID minted in this realm**. The one Issuing CA here with `pathLen: 1` rather than `0`, because `NewDownstreamX509CA` asks it for a CA and not a leaf; the realm Intermediate above it is widened to `2` to match. See [SPIFFE below](#spiffe-takes-its-authority-from-here-now). |
| **Message signing** | realm | The certificates a person or an application signs a WS-Trust request with (#521): `digitalSignature` only, no extended key usage, the holder's `urn:sts:person:` or `urn:sts:application:` name. Issued by an administrator; see [below](#a-message-signing-certificate-for-a-ws-trust-requester). |
| **Policy export signing** | realm | The certificate a policy export from Directory → Policies is signed under (#1713): a fresh key per export, `digitalSignature` only, with this whole chain in the export's `x5c`. Another realm that imports the export trusts this Issuing CA, not the Root it shares with every realm. See [Export and import](policies.md#export-and-import). |
| **Remote PEP listeners** | realm | The HTTPS listener certificate of a remote XACML PEP **registered in this realm** — `serverAuth`, naming the PEP and the hosts its clients dial, issued from `/admin/xacml/peps` or `POST /admin-api/xacml/issue-pep-certificate`. The private key is handed over once and not kept. Realm-scoped because a PEP enforces one realm's policy. See [Remote PEP](remote-pep.md#an-https-listener-certified-by-the-realm-it-registered-to). |

### PIV smart-card certificates

The four PIV slot profiles — `piv-auth` (9a), `piv-sign` (9c),
`piv-key-management` (9d) and `piv-card-auth` (9e) — are issued by the
realm's ACME, EST and SCEP Issuing CAs, and by the PIV enrolment form on the
portal and the console, which issues over the EST Issuing CA. No realm issues
them until an operator adds them to the family's `allowedProfiles`. A
request that carries a YubiKey PIV key attestation which verifies is issued
with that attestation as hardware evidence, and the card is recorded in the
realm's hardware token register under its serial. The profiles, the
attestation checks and their refusals, key escrow for slot 9d, and the
clients a card is used with are in
[Hardware tokens](hardware-tokens.md#piv-key-attestation). The settings are
on **Protocols → PIV** (`/admin/piv`).

### OpenSSH user certificates

Each realm also has an OpenSSH user CA. It is separate from the X.509
hierarchy above: its public key is
`GET /pki/ssh-user-ca/{scope}`, and its OpenSSH KRL is
`GET /pki/ssh-user-krl/{scope}`. Use `default` for the default realm or the
realm's id for another realm. Both endpoints are public and `no-store`, and
**both are served over HTTPS on the main port only**. The plain-HTTP
revocation listener (`pki.httpPort`) refuses them (`STS-SSHCA-0001`): the CA
key is the trust anchor itself and the KRL is unsigned, so over plain HTTP
anybody on the path could replace either. Fetch them with TLS and check the
service's certificate.

Configure SSH servers to trust the returned public key with
`TrustedUserCAKeys`, and to read the KRL with `RevokedKeys`. The KRL must be
refreshed by the operator's deployment; the service cannot make an SSH
server consult it. Certificate revocation and lost-token reports rebuild
the KRL, and a scheduler refreshes it periodically. The service keeps a
copy of the last KRL it built in its store; a copy that cannot be written
does not stop the KRL being answered. The list is built again from the
recorded revocations and served, and the failure is logged under
`STS-PKI-0299`.

Tested with OpenSSH 9.2 (`sshd`, `ssh`, `ssh-agent`, `ssh-keygen`) and a
YubiKey-style PIV card through OpenSC 0.23's PKCS#11 module. sshd reads the
`RevokedKeys` file again at every sign-in, so replacing the file is the
whole refresh, and a revoked certificate is still accepted until the file
is replaced. To use a certificate whose key is on a smart card, give ssh
the card's public key as well as the certificate, for example
`ssh -I opensc-pkcs11.so -i card.pub -o CertificateFile=card-cert.pub`.
Without `-i`, ssh offers the certificate but cannot find the key on the
card that signs for it.

#### The signature algorithms

`pki.sshUserCaAlgorithms` (`STS_PKI_SSH_USER_CA_ALGORITHMS`) is which
algorithms the user CA may sign with, in preference order. It is per realm
and takes effect while the service is running. On **Protocols → SSH user
certificates** (`/admin/ssh-user-ca`), where every `pki.ssh*` setting is
drawn since #2049 (they kept their keys), each name is a checkbox and an order number. **Select all**
ticks every name, or only `ssh-mldsa-65` while `pki.sshUserCaPqcOnly` is
on. At least one name must stay ticked; a save of an empty list is refused
(`STS-ADMIN-0840`). The same value can be set with
`POST /admin-api/config/set`. The rows are in
[The SSH user CA](#the-ssh-user-ca) below and in
[Configuration](configuration.md).

The default, in this order, is `ssh-mldsa-65`,
`ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`,
`rsa-sha2-256`, `rsa-sha2-512`. `ssh-ed25519` and `ecdsa-sha2-nistp256` stay selectable. A name outside that list is dropped.
`ssh-rsa` (SHA-1) is absent from the list.

The line published for `TrustedUserCAKeys` is the first classical name in
the list. With the default above, that line is `ecdsa-sha2-nistp384`. A
list that names only `ssh-mldsa-65` still publishes `ssh-ed25519`.
OpenSSH defines no post-quantum signature. `ssh-mldsa-65` is this service's
own wire name for a raw ML-DSA-65 public key and signature, in the shape
`ssh-ed25519` uses. It is a second authority and is left off that line. The
ML-DSA authority is created only when this runtime can generate the key.
When it cannot, new certificates stay classical and the failure is recorded
(`STS-PKI-0290`), unless `pki.sshUserCaPqcOnly` is on.

**Stock OpenSSH cannot verify an ML-DSA certificate yet.** No released
`sshd` knows `ssh-mldsa-65`, so a certificate signed by the ML-DSA
authority is accepted only by an SSH server built to verify it. The
ML-DSA authority's public key is published beside the classical one:

```
GET /pki/ssh-user-ca/{scope}?algorithm=ssh-mldsa-65
```

It answers one `ssh-mldsa-65` line, `no-store`, or 404 (`STS-PKI-0298`)
when the realm has no ML-DSA authority. Any other `algorithm` value is
refused with 400. Do not add that line to a stock OpenSSH
`TrustedUserCAKeys` file; keep the classical line there.

`pki.sshUserCaPqcOnly` (`STS_PKI_SSH_USER_CA_PQC_ONLY`, off by default)
signs a new certificate with the ML-DSA authority and nothing else. Turn
it on only when every SSH server that must accept these certificates can
verify ML-DSA. When the realm has no ML-DSA authority (this runtime cannot
generate ML-DSA, or `ssh-mldsa-65` is not in `pki.sshUserCaAlgorithms`),
the request is refused with HTTP 503 (`STS-PKI-0297`). No classical
certificate is issued in its place. Certificates already issued keep
verifying.

`pki.sshUserCaPqcAlongsideClassical`
(`STS_PKI_SSH_USER_CA_PQC_ALONGSIDE_CLASSICAL`, off by default) issues the
classical certificate and an ML-DSA certificate beside it, as two
certificates. The two switches cannot both be on (`STS-PKI-0296`).

The Account API issues a short-lived certificate for a caller's own UID,
after a separate access-policy decision for every principal. Issuance
requires recent authentication and is governed by `pki.personSelfService`
and the existing PKI self-service rate limits (`pki.personSelfServicePerIdentity`
and `pki.personSelfServicePerAddress`). Those limits are counted per realm:
issuances in one realm never use up another realm's budget, and the same
username in two realms counts as two people. The request and response
schemas are in `GET /admin-api/account-api`.

- **A group is not a principal by default.** A group common name may be
  asked for only when `pki.sshGroupPrincipals` names that group and the
  person is a member, and the access-control policy still decides it. The
  policy is told whether each principal is the person's uid or a group
  (`urn:sts:xacml:ssh-principal-kind`, `uid` or `group`). A group whose name
  is a person's uid in the realm, or a system account such as `root`, is
  never a principal (`STS-SSHCA-0002`), because a server that maps
  principals to accounts would sign the member in as that account.
- **Lifetimes.** A key with no verified hardware evidence gets at most
  `pki.sshSoftwareLifetimeSeconds` (300 by default); a key with verified
  evidence gets at most `pki.sshHardwareLifetimeSeconds` (3600 by default,
  also the most).
- **How many.** A person may hold at most `pki.personSshCertificateMax` (20
  by default) unexpired SSH user certificates, whether they issued them or
  an administrator did. A revoked certificate counts until it expires, and
  an issuance that also makes an ML-DSA certificate counts two. Past it the
  issuance is refused with HTTP 429 (`STS-SSHCA-0012`) until one expires.
  A request that names no person to issue the certificate to is refused
  with HTTP 400 (`STS-SSHCA-0013`): there is nobody to count it against.
- **Security keys (`sk-ssh-ed25519@openssh.com`,
  `sk-ecdsa-sha2-nistp256@openssh.com`).** Generate the key with a
  challenge and keep the attestation:
  `ssh-keygen -t ed25519-sk -O challenge=challenge.bin
  -O write-attestation=attestation.bin`. Send both files, base64, as
  `attestation` and `attestationChallenge`. The service checks the
  attestation's signature over the authenticator data and SHA-256 of the
  challenge, then hands it to the WebAuthn attestation verifier, so the
  realm's `webauthn.attestationTrustAnchors` and the FIDO Metadata Service
  decide whether it is trusted, as for a passkey. A trusted attestation earns
  the longer lifetime. An attestation sent without its challenge is refused
  (`STS-SSHCA-0003`). An `sk-` key sent with no attestation, or with one that
  verifies and is not trusted, is issued the shorter lifetime. A hardware
  token is recorded only when the trusted attestation names a device serial.
- **Extensions.** Every certificate carries the extensions
  `pki.sshUserCertificateExtensions` lists, by default `ssh-keygen`'s own
  set (`permit-X11-forwarding`, `permit-agent-forwarding`,
  `permit-port-forwarding`, `permit-pty`, `permit-user-rc`). Without
  `permit-pty` a server opens no terminal for the certificate.
- **The ML-DSA certificate.** With `pki.sshUserCaPqcAlongsideClassical` on,
  the answer carries `pqcCertificate` and `pqcSerialHex` beside the classical
  `certificate`. Both are revoked the same way.
- **On the portal.** **Tokens and keys → SSH user certificates**
  (`/portal/tokens-and-keys#tk-ssh`) lists your certificates, issues one
  for a public key line you paste (the principals default to your uid; the
  lifetime is optional) and revokes one, over the three operations below.
  The certificate is shown once, on the tab that issued it.
- **Listing and revoking.** `GET /account-api/ssh/certificates` lists the
  caller's certificates that have not expired. An administrator sees a
  person's on **Directory → Hardware tokens → SSH certificates** (search for
  the person on the Tokens tab), on the **SSH user certificates** sub-tab of
  the person's Credentials, or with
  `GET /admin-api/hardware-tokens/ssh-certificates?username=...`, and
  revokes one there or with `POST /admin-api/hardware-tokens/revoke-ssh` and
  `{ "username": "...", "serial": "..." }`. A revoked certificate is on the
  KRL until it expires.
- **An administrator issuing one.** The **Issue a certificate** form on that
  SSH certificates tab, or on the person's SSH sub-tab with the person
  fixed, is `POST /admin-api/hardware-tokens/issue-ssh` with
  `{ "username": "...", "publicKey": "...", "principals": [...],
  "lifetimeS": 300 }` (`principals` may be the console's text separated by
  commas; none is the person's uid). It is the person's own issuance run
  for them: the same principals, each the access policy's decision about
  the person, the same lifetimes and security-key attestation, and the
  certificate written onto their entry before it is answered. The audit
  row (`ssh-user-ca.issue`) names the administrator and the person; it is
  not rate-limited the way the portal is, and `pki.personSelfService` does
  not turn it off. The certificate is shown once. Nobody of that name is
  404 (`STS-SSHCA-0004`), a refused principal 403.
- **On the person's directory entry.** Every live certificate is also on
  its holder's entry, in `stsSshUserCertificate` (one JSON value each: the
  serial, the certificate in OpenSSH text form, the key, the principals,
  when it expires and which authority signed it), so an LDAP read of the
  person returns it, and the person's console page lists it, read-only,
  beside **Stored certificates** on the Key pairs sub-tab of Credentials
  (`GET /admin-api/users/certificates`, `sshCertificates`).
  It is written when the certificate is issued and taken off when it is
  revoked, when its key is reported lost and when it expires. **The entry
  is the master**; the CA's register beside it is the index the KRL, a
  lost key's certificates and revocation are answered from. So:
  - **Removing a certificate from the entry revokes it**, whichever door
    removes it (the console, `/admin-api`, an `ldapmodify`, the person's
    entry deleted). It goes on the KRL, and the audit log names who removed
    it.
  - **A revocation is permanent, and only the CA issues.** A revoked or
    expired certificate written back onto an entry, one issued to somebody
    else, one whose serial this realm never issued, or a value changed from
    what was issued, is taken off the entry again and audited
    (`STS-SSHCA-0009`).
  - The `ssh-user-ca.entries` scheduler job (every five minutes) writes a
    certificate onto an entry where that write failed at issuance, and
    takes expired ones off.

  Certificates issued before 1.2.0 are copied onto their holders' entries
  by the same job's first run; their `certificate` is empty, because their
  text was never kept.

A browserless SSH client can use the RFC 8628 device flow: its public OAuth
client must declare `ssh:certificate` (or `account:manage`) and the
device-code grant, then request the realm's `/account-api` as its RFC 8707
`resource`. **`ssh:certificate` is accepted by the three SSH certificate
operations only**, so a token with it can list, issue and revoke the
person's SSH certificates and nothing else of their account. Declare it as a
delegated permission grant of `urn:sts:account-api:ssh:certificate` on
`sts-account-api`, as `account:manage` is declared. The person reviews that
resource on the portal before approving; the resulting token is usable only
for the Account API.

**A realm branch built before a use case existed gets that Issuing CA added**,
under the Intermediate it already has, the next time the branch is asked for —
on a restart in product mode, or the first time something issues from it.
Nothing already issued is replaced or revoked to do it — rebuilding an
incomplete branch whole would, on a restart, supersede every certificate in the
realm to add one authority.

**The RSA signing key is certified twice**, by the JOSE CA and by the XML CA. It
signs JWTs and it signs XML documents, and those are two use cases: a relying
party that trusts this service for SAML has not thereby said anything about its
OAuth tokens, and two certificates over one key is how that stays sayable.

**TLS hangs off a `process` Intermediate** rather than a realm's, because the
sockets it certifies are shared by every realm. One realm's Intermediate
signing the certificate every realm's front door presents would be that realm
vouching for all the others.

### Nothing about key generation changed

The same RSA key, the same six curve keys, the same twelve post-quantum keys
made lazily on first use, the same algorithms, in the same order, at the same
moment. `pki.autoBuild` is on by default and builds the tree before the
listener binds; what it adds happens afterwards and only ever adds a
certificate.

**The `kid` does not move.** It names the KEY and is derived from the
self-signed certificate the key was born with, which never changes for that
key's life — so a client sees byte for byte the `kid` it saw before any of this
existed, and reissuing an authority underneath a key does not disturb it.

Turn `pki.autoBuild` off and this service behaves exactly as it did before:
nothing is built until Build is pressed, and every key carries the self-signed
certificate it was born with.

### The post-quantum keys are leaves of it too

A realm's twelve post-quantum signing keys — ML-DSA
at three sizes, SLH-DSA at two and the seven composite ML-DSA + traditional
algorithms — are issued from that realm's own **JOSE signing** Issuing CA as
they are made, one certificate per algorithm, and each is refused in any other
realm by the same Intermediate boundary every leaf here is held to.

What the old sentence was protecting is still true. The keys are generated,
held and signed with by `common/pq_jose.js` — this service's own reading of
those constructions, deliberately independent of the vendored implementation
the certificate encoder uses. **Only the public key crosses**: it is read out of
the AKP JWK `/oauth2/jwks` already publishes and written into a
SubjectPublicKeyInfo, with the one layout difference between the two readings —
an ECDSA half's `0x04` prefix, which JOSE drops and X.509 keeps — written out
rather than guessed. And the crossing is a check rather than a leap: the test
suite verifies a signature from `pq_jose.js` under the vendored X.509 reading
against the key in each certificate.

Nothing a client sees changed. The JWKS still publishes AKP JWKs with the same
`kid`s; what is new is on this page, in the `certifiedBy` member of each key's
row in `/admin/keys`' JSON, and in the certificate chain the management API's
key export returns beside the JWK.

**An ML-DSA listener certificate** (`tls.certificateAlgorithms`) is a leaf of the
**TLS listeners** Issuing CA beside the RSA one, so one anchor covers whichever
certificate the handshake picks.

What stays outside is outside by its nature: the SPIFFE JWT authority, which
has no certificate to issue, and the OpenID4VCI request-encryption key, which
only decrypts and is trusted because a wallet read it from the issuer's own
metadata.

### Hybrid authorities: a second, post-quantum key and signature (off by default)

**Off by default.** `pki.alternativeKeyAlgorithm` is `none`, so every
authority is classical and every use case and every signature has its own
key pair, as before #68. A hybrid certificate is larger and less familiar than
many products accept: Cisco libest, for one, refuses any enroll response over
4 KB, and every hybrid leaf is larger. Turn it on for a realm whose relying
parties can take it.

Set to a post-quantum algorithm (ML-DSA-87 is the recommended value), a
certificate authority holds an **alternative key** beside its classical one.
That covers the Root, every Intermediate and every Issuing CA built after the
setting changes. It is carried in
the three non-critical extensions of ITU-T X.509 (2019) clause 9.8:
`subjectAltPublicKeyInfo`, `altSignatureAlgorithm` and `altSignatureValue`.
Every certificate an authority issues is then **signed twice**. The classical
signature goes in the ordinary fields. The alternative signature is made with
the authority's ML-DSA key over the certificate *minus* its classical signature
algorithm and the alternative signature itself, a structure clause 9.8 calls
the preTBSCertificate.

The two signatures serve two kinds of validator:

* **A validator that has never heard of the extensions** (OpenSSL, a browser,
  every OAuth library) sees an ordinary RSA or EC chain and accepts it. The
  extensions are non-critical, so nothing breaks.
* **A hybrid-aware validator** checks both signatures. This service is one.
  On a path in its own hierarchy, a certificate issued by an authority that
  holds an alternative key **must** carry an alternative signature that
  verifies. A missing one is refused as `STS-PKI-0202`, and a wrong or
  uncheckable one as `STS-PKI-0201`. The rule exists to stop a downgrade:
  "RSA + ML-DSA" that a relying party accepts as "RSA **or** ML-DSA" is
  post-quantum protection nobody is required to use.
* **A foreign chain** (a trust anchor you configured) may legitimately issue a
  classical leaf under a hybrid CA, so there only a *wrong* alternative
  signature is refused.

The choice is made per build. The three build forms on this page, and
`altKeyAlg` on `POST /admin-api/pki/build`, `build-root` and `build-scope`,
take an alternative key algorithm. It can be any pure ML-DSA or SLH-DSA
signature algorithm, or `none`. A hierarchy keeps what it was built with. The
page shows each tier's alternative key under its classical algorithm, with the
algorithm its own alternative signature was made with.

> **Warning.** `none`, the default, builds a **classical-only** authority. A
> quantum-capable attacker who recovers its RSA or EC key can mint
> certificates this service accepts.

**What it costs is size.** An ML-DSA-87 public key is 2,592 bytes and a
signature 4,627, so each CA certificate grows by about 7 KB and each leaf by
about 4.6 KB. A TLS handshake on the main port carries the leaf, the Issuing
CA and the Intermediate, about 19 KB more than before. A JWS whose header
carries the whole chain in `x5c` grows by the same amount, base64-encoded,
which can exceed an HTTP server's header limit when the token is sent as a
bearer. `x5u`, the default, does not carry the chain.

A process branch is held to one more limit. That handshake also carries the
Root, and a stock TLS client accepts a certificate list of 102400 bytes. A
build whose signatures do not fit is refused (`STS-PKI-0270`), and the branch
and the listener's certificate are left as they were. That is SLH-DSA-256f,
whether it is the alternative key or the branch's own signing key: its
signature is 49856 bytes, and the leaf and the TLS Issuing CA each carry one.
ML-DSA-87, alone or in a composite, fits, and so does SLH-DSA-128f. A realm
branch is not the listener's chain and is not refused for this reason.

**No certificate authority here can have a composite ML-DSA key.** The TLS
library this service's listeners use cannot read one, so a chain holding a
composite-keyed authority cannot be loaded. The Root and the process branch
are on the main port's and LDAPS's chain. A realm branch's Intermediate is on
the chain of the realm's SPIFFE listeners, its remote PEPs' listeners and its
custom listeners. A build that names a composite key is refused and nothing
is stored (`STS-PKI-0272` for the Root and the process branch, `STS-PKI-0274`
for a realm). When only `pki.keyAlgorithm` names one, the build uses the
classical default instead and logs `STS-PKI-0273` or `STS-PKI-0275`. Pure
ML-DSA and SLH-DSA authorities, and a hybrid branch with an alternative
ML-DSA key, are the post-quantum choices. The console's build forms do not
offer a composite key. The menus that issue a key pair to an application or
a person, and the Certificate Workbench, still offer one and mark it *not
usable by TLS clients*: such a key signs what this service verifies itself,
such as a client assertion, and no TLS peer can be shown it.
`GET /admin-api/pki` marks each key algorithm with `tlsUsable`.

**CRLs and OCSP responses are signed classically only, on purpose.** No
published profile defines an alternative signature on either, so no client
could check one, and a second signature nothing verifies would add size and
no protection.

### Signer groups: a key pair per use, in a chosen set of algorithms

A realm normally signs with **one key per algorithm**: an RSA key, six curve
keys and twelve post-quantum keys, shared by every kind of JWT. Setting
`keys.signerModel` to `hybrid-groups` changes that for the realm. Each of five
**signer groups** gets keys of its own:

| Group | What it signs |
|---|---|
| `tokens` | access tokens, ID Tokens, refresh tokens, signed UserInfo, JWT introspection responses, signed discovery metadata |
| `credentials` | OpenID4VCI credentials and status lists, signed issuer metadata, OpenID4VP request objects |
| `events` | Security Event Tokens (CAEP, RISC) |
| `wstrust-gnap` | WS-Trust JWTs, GNAP access tokens |
| `xml` | SAML, WS-Federation and WS-Trust XML signatures |

Each group has seven key pairs and four certificates:

* an **RSA-3072** key, certified together with an **ML-DSA-65** key
* a **P-256** key, certified together with an **ML-DSA-44** key
* a **P-384** key, certified together with an **ML-DSA-87** key
* an **SLH-DSA-SHA2-128s** key, certified alone

"Certified together" means one hybrid certificate: the classical key in the
ordinary field and the ML-DSA key in `subjectAltPublicKeyInfo` (see above).
Every key is still a key pair of its own; what the two share is the
certificate.

A JWT signed for a group's use takes the group's key for its algorithm. RS256
and PS256 use the RSA key, ES256 the P-256 key, and ML-DSA-65 the ML-DSA-65
key. **An algorithm outside the set** (ES512, ES256K, EdDSA, a composite)
still signs with the per-algorithm key. The keys are made in the background
when the service starts, or on the first signature after a realm is switched.
Until they exist, signatures use the per-algorithm keys.

**XML** signs with the `xml` group. `saml.signatureAlgorithm` picks the key:

* the RSA values use the RSA-3072 key
* `ecdsa-sha256` and `ecdsa-sha384` use the P-256 and P-384 keys
* `ml-dsa-44/65/87` and `slh-dsa-sha2-128s` use the post-quantum keys, under
  the W3C xmldsig-more draft identifiers

KeyInfo must carry a certificate whose key IS the signing key, so each of the
XML group's ML-DSA keys also gets a plain certificate of its own, besides
being the alternative key in its partner's hybrid certificate. The SAML
metadata lists every XML signing certificate under `use="signing"`, with the
configured one first. The encryption KeyDescriptor stays RSA, because an
ECDSA or ML-DSA key cannot receive an encrypted assertion.

**In the JWKS**, a group's classical key carries its hybrid certificate in
`x5c`. Its ML-DSA partner is published **without** `x5c`, because RFC 7517
requires the first certificate to hold the JWK's own key, and this
certificate's primary key is the classical one. A token signed with that
ML-DSA key likewise carries no `x5c` header. The SLH-DSA key has a
certificate of its own and carries it.

### SPIFFE takes its authority from here now

Two objections to a SPIFFE authority under this service's Root — that a trust
domain whose root is also this service's conflates two unrelated trust
decisions, and that an Issuing CA here carries `pathLen: 0` while a SPIFFE
authority signs SVIDs — are both answered rather than waived:

* **The trust decision is not conflated.** The SPIFFE authority is a *sibling*
  of the TLS one, not the same certificate — its own Issuing CA, its own key.
  The only thing they share is the anchor you install. Narrowing trust to
  SPIFFE alone is still sayable: pin that Issuing CA instead of the Root.
* **The `pathLen` was moved rather than argued around.** The SPIFFE Issuing CA
  carries `pathLen: 1` and the realm Intermediate above it `2`, both derived
  from one table so they cannot come apart.

**The shortest description is that this service's PKI is SPIRE's
[UpstreamAuthority](https://spiffe.io/docs/latest/deploying/spire_server/).**
The SPIFFE bundle publishes the **Root** — which is what SPIRE publishes with
an upstream plugin configured — and an X509-SVID carries its Issuing CA and the
realm's Intermediate in its own chain:

```
bundle                  Root CA
X509-SVID chain         [ leaf, SPIFFE Issuing CA, Intermediate — realm ]
```

Three things follow:

* **A rotation no longer changes the bundle.** Re-issuing the SPIFFE Issuing CA
  leaves the anchor alone, so an SVID minted a minute ago keeps verifying and
  nobody re-fetches anything. That was not true of the self-signed arrangement,
  where every rotation changed the bundle.
* **Every realm's bundle is the same document.** The authority is per realm and
  the anchor is not, which is what keeps a per-realm authority coherent with
  SPIFFE's four shared sockets — those answer in the default realm, and what a
  realm's own Issuing CA adds is a line in the chain saying who issued the SVID.
* **A realm with no certificate authority still works.** It falls back to the
  self-signed authority this service always had, and `/admin/cert-issuance#cert-spiffe-overview` and `GET
  /spiffe` both say which one is in use. `pki.autoBuild: false` reaches that
  state deliberately.

`spiffe.x509KeyType` still decides the key in each **SVID**; the **authority's**
key is the branch's, chosen when you build the hierarchy — and out of the box it
is EC P-256, which is what SPIRE issues.

### Editing it

Four acts, and they are deliberately named apart because their consequences are
not alike:

| | What it does |
|---|---|
| **Rebuild this branch** | A new Intermediate and a new Issuing CA for every use case under it, then everything re-certified. The Root is untouched. |
| **Reissue this CA** | A NEW KEY for one Issuing CA, and everything under it re-certified. The other use cases are untouched. |
| **Renew certificates** | The same authorities and the same keys, fresh certificates with fresh serials. **Nothing stops verifying.** |
| **Replace the Root** | Every branch is re-issued under the new Root in the same act. **Anything trusting the old Root stops trusting this service.** |

**A revoked certificate stays revoked through all four.** What is re-issued
is what is still good: a certificate that is revoked — for any reason, a
`certificateHold` included — or expired is left exactly as it was, with its
serial and its revocation entry, and is never given a new serial. Its holder
issues a new one if they still need one. Before 2026-11-16 a renewal, a
reissue or an import re-issued every certificate in the register, so a
person's revoked TLS client certificate came back valid under a new serial.

What answers for a revoked certificate afterwards:

| After | The revoked certificate |
|---|---|
| **Renew certificates** | The authority and its key are unchanged, so its CRL lists the serial and its OCSP responder answers `revoked`. |
| **Reissue this CA**, **Import a CA** | The replaced Issuing CA is on its Intermediate's list as `superseded`, so the certificate chains to a revoked authority and every validator that checks refuses it. The serial stays on the use case's list, which the new authority's CRL carries; the old authority's own responder is gone, and OCSP about it answers `unauthorized`. |
| **Rebuild this branch** | The old Intermediate is on the Root's list, so the whole old branch is revoked where the Root is trusted. |
| **Replace the Root** | Nothing of the old tree signs anything any more, so no list about it can be verified: a client that hard-fails on revocation refuses every old certificate, and one that soft-fails accepts every one, a revoked one included. **Remove the old Root from every trust store** once the new one is installed. |

The realm's own signing keys are the exception: a key the realm still signs
with is certified again whenever the branch is rebuilt or the key set
changes, whatever happened to its earlier certificate. To stop trusting a
signing key, rotate it (`signing.rotate-now`), which retires the key and
revokes its certificates. Revoking the live certificate on its Issuing CA's
list does that rotation too: the published next key signs at once, if it is
clean, and a fresh next key is published. A next key is clean when its own
certificate is not revoked. When the next key's certificate is revoked too
(for example, you revoked both for `keyCompromise`), both keys are replaced:
the realm signs with a new key, a new next key is published, neither old key
stays in any published key set, and both serials stay on the CRL. Revoking
only the next key's certificate replaces the next key and leaves the current
key signing. The rotation names the revoked key, so if the same revoke is
handled twice, even on two nodes at once, the realm still ends with one new
current key and one new next key. The revoked key is never given a new
certificate: it keeps the revoked one until it leaves.
What happens to the tokens it already signed depends on the reason you give:

| Reason | What happens |
|---|---|
| `keyCompromise` | The key leaves the JWKS and the metadata at once. Every refresh token and access token it signed is refused, including at introspection and UserInfo. Every session holding one of those tokens is ended, as a sign-out ends it: an audit row, a CAEP `session-revoked` and the relying parties' back-channel logout. Each person affected gets a RISC `sessions-revoked`, so receivers make them sign in again and fetch new tokens. A key already retired and still in its grace is withdrawn the same way. |
| Any other reason | The key stays published so the tokens of active sessions keep working. They are replaced as clients refresh or sign in again, with tokens from the new key. It stays published for its normal grace, but never longer than `signing.revokedKeyGraceLimitHours` (24 hours by default). After that limit the hourly `signing.retire` job withdraws the key, revokes the tokens it signed and ends the sessions still holding them, so those people sign in again. |

The 24-hour default is longer than an access token or ID Token lives by
default (an hour), so every client still in use has moved to the new key well
before the limit. Only sessions that sat idle for a whole day are ended.
Withdrawing the key, revoking its tokens and ending the sessions are writes to
the shared store, so every node acts on them. If a session cannot be ended or
a signal cannot be sent, the failure is logged with `STS-KEYS-0299` and the
revocation still stands. If the key itself cannot be withdrawn at once, the
failure is logged with `STS-KEYS-0300`, and the next `signing.retire` run
withdraws it.

**Verifiable credentials are out of scope.** A key that signs only verifiable
credentials keeps its grace whatever the reason, and nothing is withdrawn or
ended. A credential-signing certificate revoked here moves its credential
family to a new key, whatever the reason. A `certificateHold`
rotates for good: releasing the hold does not make the old key current
again.

### A CA certificate is renewed before it expires

The daily `pki.ca-renew` job renews the Root, then each Intermediate, then each
Issuing CA, once it is inside its lead: `pki.rootRenewalLeadDays` (1095) for
the Root and `pki.caRenewalLeadDays` (365) for the others, at most half the
CA's lifetime. A renewal is **Renew** for the authority itself: the same key,
the same subject, a fresh certificate signed by its parent, so

* everything the CA signed keeps verifying, against the old certificate and
  the renewed one alike;
* a pin on the CA's key (its SubjectPublicKeyInfo) holds;
* the replaced certificate is not revoked, and its parent's OCSP responder
  goes on answering `good` for its serial until it expires, which is what
  paranoid PKI mode asks.

**A renewed Root is published beside the one it replaced**, at
`/pki/ca/service/root-previous.cer`, until that one expires, and
`/pki/ca/service/root.cer` is the renewed one. Give relying parties the
renewed Root before the old one expires. A CA cannot outlive its parent, so a
CA whose parent expires first waits for the parent's renewal. An imported CA
is never renewed. A new key for a CA is still **Replace the Root**, **Reissue
this CA** or **Rebuild this branch**, and each of those needs a second
administrator when `admin.dualControl` is on. `pki.caRenewal` off turns the
job off.

### The CA keys in a hardware security module

When a hardware security module is configured, a **new** CA key is made in it:
the Root, every Intermediate and every Issuing CA. These keys also sign the
CRLs and the OCSP answers; there is no separate revocation signer. The HSM
setup is the one [Keys in a hardware security module](hsm.md) describes:
`keys.signingKeyToken` names the token, and the `keys.pkcs11*` settings give
the module, the PIN and the sessions.

| `pki.caKeysInHsm` | A new CA key is made |
|---|---|
| `auto` (default) | In the HSM when `keys.signingKeyToken` names a token this process opened and the keystore persists (product mode). In software otherwise |
| `on` | In the HSM. Without one, no CA is built (`STS-PKI-0313`) |
| `off` | In software |

With no HSM configured nothing changes. In the HSM a CA key is sensitive,
cannot be extracted, and may only sign (`CKA_SIGN`, no `CKA_DECRYPT` or
`CKA_DERIVE`). Every certificate, CRL and OCSP answer it signs is signed with
`C_SignAsync`, off the event loop, in the front process and in every request
worker. A CA signs a handful of times an hour, so the HSM's latency costs
nothing here. RSA, ECDSA (P-256, P-384, P-521) and Ed25519 CA keys are made in
the HSM when the module can make them. A post-quantum or composite CA key, a
hybrid authority's alternative key, and a kind the module cannot make stay in
software, and the log records `STS-PKI-0314`.

**A CA key that already exists is not moved when the setting changes.** Moving
one is a deliberate act. On `/admin/pki`, the **Hierarchy** tab's *Where the CA
keys live* table lists every CA, whether its key is in the HSM or in software,
and what `pki.caKeysInHsm` resolves to here. **Re-key into the HSM** gives a CA
a new key made in the HSM, by its ordinary re-key:

| CA | What the re-key does |
|---|---|
| An Issuing CA | **Reissue this CA**: a new key and certificate, the old CA superseded at its Intermediate, its certificates re-minted |
| An Intermediate | **Rebuild this branch**: a new Intermediate and every Issuing CA under it |
| The Root | **Replace the Root**: a new Root and every branch under it. Relying parties must be given the new Root |

```bash
# Re-key this realm's jose Issuing CA into the HSM.
curl -X POST https://sts.example.com/admin-api/pki/rekey-ca-into-hsm \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"tier": "issuing", "useCase": "jose"}'
```

The old key is not copied into the HSM. What it signed still verifies against
the old CA certificate. The act is refused, with nothing replaced, when a new
key would be made in software (`STS-PKI-0315`), or when the CA is not built,
was imported, is already in the HSM, or has a key the HSM cannot hold
(`STS-PKI-0316`). Re-keying the Root is a service administrator's act, and the
re-key needs a second administrator when `admin.dualControl` is on.
`GET /admin-api/pki` reports the same in `tree.caKeys`. Importing an existing
software key into the HSM is not offered.

**In a cluster every node must see the same token**: a network-attached HSM,
or one whose objects every node's module reads. The stored key is a reference
to the token and the key's `CKA_ID`, and each node signs through its own
sessions. A node whose token lacks the key cannot sign with that CA
(`STS-KEYS-0203`). Every node also needs the token to sign CRLs and OCSP
answers, since the CA key signs them.

**Superseded key objects are destroyed after a grace period.** A re-key, a
reissued Issuing CA, a rebuilt branch, a replaced Root and a deleted realm
each leave the old CA key pair in the token, and a token with a small object
limit (a YubiHSM 2 holds about 256 objects) can fill. The daily
`pki.hsm-key-destroy` job destroys such a pair once no CA holds it,
`pki.hsmKeyDestroyGraceDays` (30) have passed, and the last certificate over
the key has expired; each destruction is audited. The PKI page lists the keys
waiting, with the day each may go. Each pair carries the label
`sts-ca-<scope>-<tier>[-<use case>]`, and the private and public halves share
one `CKA_ID`. See
[Removing old key objects](hsm.md#removing-old-key-objects).

### Your own CAs and your own keys

**Import a CA** — paste a certificate and its private key, as the Root or as one
use case's Issuing CA, and the tree chains to your own corporate authority
instead. Three checks happen before anything is stored: both halves present, the
key actually belongs to the certificate, and the certificate is a CA at all. A
rebuild leaves an imported authority alone.

**Use your own key pair** — per slot, which is a use case and an algorithm
(`jose` / `ES256:P-256`). With no certificate this service issues one from its
own authority, so your key chains here exactly as a generated one would; with a
certificate, the pair is used as you supplied it. Whether the realm then SIGNS
with it is `pki.pinnedSigners` — see [A pinned key pair as the realm's
signer](#a-pinned-key-pair-as-the-realms-signer-off-by-default).

## A branch is built whole, or not at all

A trust chain is only worth anything **whole**. An Issuing CA with no
Intermediate above it is a two-tier chain wearing a three-tier name, and a
half-built hierarchy is exactly the state in which somebody issues a certificate
that verifies here and nowhere else. A failure at any tier stores nothing.

That rule is about a **branch** — an Intermediate and every
Issuing CA under it — rather than about three tiers: a branch with two of its
three Issuing CAs is the state in which one use case silently has no authority
and its keys come out uncertified.

| Tier | `pathLen` | Default life | What it is for |
|---|---|---|---|
| **Root CA** | unconstrained | 20 years | The trust anchor. Self-signed, and the only certificate a relying party has to be given out of band — everything below it travels in the chain. |
| **Intermediate CA** | 1 | 10 years | So the Root's key can be used once and left alone: a compromise here is repaired by reissuing this tier, and a compromise of the Root is not repaired at all. |
| **Issuing CA** | **0** | 5 years | The only tier that signs anything handed out. `pathLen: 0` means it signs LEAVES and no further CA — so "an application certificate cannot mint another" is a property of the encoding rather than of this service's manners. |

A tier's lifetime is a number of years above zero. One past the last date a
certificate can carry is refused before any key is generated, and nothing is
stored (`STS-PKI-0268`).

**Building again REPLACES.** Everything issued from the old hierarchy chains to
nothing the moment it does, and the page says so before the button is pressed —
this service keeps no copy of what it issued, so none of it can be listed.

**AND THAT INCLUDES THE CERTIFICATE THIS SERVICE IS SERVING ON ITS OWN HTTPS
PORT.** The main listener's certificate is a leaf of this hierarchy like every
other key here, so rebuilding the Root re-issues it under the new one: anything
holding the anchor from before — a truststore you built with `curl -k
https://host:8081/tls/server-certificate`, a browser you told to trust it, a
client with `NODE_EXTRA_CA_CERTS` — **stops trusting this service on the next
connection**, with `unable to get local issuer certificate` and nothing in the
message about what changed. Fetch it again.

The listener does not have to be restarted for this and never is: the new
certificate is applied to the live socket, and connections already open keep the
one they were made under.

## A realm's own branch

A realm is a logical identity service with its own signing key, its own sessions
and its own applications — and its own **Intermediate CA**, which is what a
realm has of its own now that the Root is the service's. Reaching
`/realm/acme/admin/pki` shows that realm's branch.

A certificate issued in `acme` does not verify at the default realm's token
endpoint. **The check is the Intermediate and not the anchor** — see *The Root
is shared and the Intermediate is not* above for why that distinction is the
whole of the change.

## What issuing writes, and what it forgets

The key pair goes onto that application's **own directory entry**. Seven
attributes:

| Attribute | What it holds |
|---|---|
| `oauthAssertionPrivateKey` | The private key, PEM, sealed at rest when `keys.retainApplicationAssertionPrivateKey` is on. Off, the default since 1.3.0, the entry stores an empty private key and the issue answer carries it once |
| `oauthAssertionCertificate` | The leaf, PEM |
| `oauthAssertionCertificateChain` | The Issuing CA and the Intermediate, in that order |
| `oauthAssertionJwks` | The public half as a JWKS, each key carrying `x5c` and `x5t#S256` |
| `oauthAssertionKid` | The `kid`, derived from the key material (RFC 7638) |
| `oauthAssertionExpiresAt` | When the certificate expires |
| `oauthAssertionKeySource` | `issued` — or, for a certificate uploaded in its place, where that came from (see [below](#an-applications-credentials-on-its-own-page)) |

**By default the private key is not stored.** The issue answer carries it
once and the entry stores an empty private key, so one holder has it.
`keys.retainApplicationAssertionPrivateKey` restores the sealed copy on the
entry, and the answer then does not repeat it. This service's own console,
portal and debugger keys are always stored. `common/pki.js` keeps no second
copy of its own.

**When that copy is stored, it is sealed there.** AES-256-GCM under the
key-encryption key, through
`common/keystore.js` — the same mechanism and the same key that seal this
service's own signing keys and the three CA key pairs this leaf was issued from
— wherever that key outlives the process, which is product mode. So an
`ldapsearch` on TCP 389 where every bind succeeds, an LDIF file, a database row
and a backup of either hold `$aesgcm$…` and not a usable signing key. The
surfaces that come through `common/applications.js` — `/admin/applications` and
`GET /admin-api/applications`, both behind a credential — are handed the PEM,
because **the seal protects the store rather than the console an operator
collects an issued credential from**. `/admin/ldap/applications` is the
deliberate exception and shows the ciphertext: that page is headed *the registry
as the directory sees it*.

In **development mode** it is written in the clear. The key-encryption key there
is ephemeral — it exists so the request-worker pool can share minted rows — and
sealing an entry that survives a restart under a key that does not would leave
the certificate readable and the private half permanent garbage. That is the
same rule an authenticator's shared secret follows, and in that mode the
decision `oauthClientSecret` and the development Kerberos password settings make still applies:
a debugger whose credentials are unusable without reading the source is worse
than one that says what they are.

**`oauthJwks` is never overwritten.** A client that registered its own keys and
is later issued a pair by an operator has two ways to sign, both of which
somebody deliberately arranged, and writing over the first would silently end it
the moment somebody pressed a button about the second.

**The leaf is a signing certificate and deliberately not a TLS one** —
`digitalSignature` and `nonRepudiation`, and **no extended key usage**. What it
signs is a JWT, not a TLS handshake. Giving it `clientAuth` would make it usable
for RFC 8705 section 2 as well, which is a DIFFERENT credential with a different
registration attribute, and one certificate quietly doing both is how a
deployment ends up unable to revoke either. The application's identifier is a
URI subjectAltName besides the CN, because a CN is a display name and a SAN is
the machine-readable one.

**The lifetime is clamped, not refused.** A certificate that would outlive the
Issuing CA is shortened to the CA's own expiry: the ordinary cause is a five-year
Issuing CA in its fifth year, and an operator who asked for a year should get
eleven months rather than an error about arithmetic.

## An application's credentials, on its own page

`/admin/applications?application=<id>` has a **Credentials**
section: the application's client secret, and for each assertion profile — RFC
7523 (JWT) and RFC 7522 (SAML) — the key pair this service manages for it, beside
the keys the application registered itself (`oauthJwks`,
`oauthSamlAssertionSigningCertificate`). For each managed key pair it shows the
certificate, who issued it, the chain above it, the key handle, whether this
service holds the private key, and **where the key pair came from**:

| `oauthAssertionKeySource` / `oauthSamlAssertionKeySource` | Meaning |
|---|---|
| `issued` | Generated here and signed by this realm's Issuing CA. The private key is on the entry. |
| `uploaded-realm-ca` | A certificate this realm's own CA issued, uploaded in place of a generated pair. The application holds the private key. |
| `uploaded-external-ca` | A certificate from another CA, uploaded with its full chain. The application holds the private key. |

### Replacing a key pair

Both ways **replace** the key pair for that one profile; the other profile's is
untouched.

* **Issue from this realm's CA.** The same act as the Issue control above,
  drawn on the application's page so the application does not have to be typed
  into a box. It needs this realm to have a CA.
* **Upload a certificate** the application already holds. **No private key is
  taken**: an upload carrying one is refused, nothing is stored, and the refusal
  tells you to treat that key as exposed. The private key attribute on the
  entry is cleared, so a previously issued key stops signing for the application.

What an upload must include depends on who issued the certificate:

* **This realm's own CA** — the leaf alone is enough; this service holds every
  tier above it. It is checked exactly as a presented `x5c` is: it must pass
  through this realm's own Intermediate, and nothing on it may be revoked.
* **Any other CA** — the leaf **and its full trust chain**: every intermediate
  and the **self-signed root**, pasted in either box and in any order. Every
  link is verified: signatures, issuer names, validity windows; every issuer
  must be a CA whose key usage permits certificate signing and whose path
  length constraint the chain respects; the leaf must not be a CA and must
  permit `digitalSignature`. Its revocation is checked the way a registered
  certificate is checked when it is used. The root does **not** have to be
  trusted by anything here — you are registering a key, and the chain is the
  evidence for it — but it has to be there. For an external CA the stored chain
  keeps the root, because revocation checking needs every issuer.

Refused by name: an incomplete chain, a certificate that is not on the path, a
self-signed leaf (register that on `oauthJwks` or
`oauthSamlAssertionSigningCertificate` instead), and a certificate from
**another realm** of this service, even with its whole chain — every realm
shares one Root, so such a chain is consistent and is still not this realm's.

The key must be one the profile's verifier can use: RSA of at least 2048 bits,
or ECDSA on P-256, P-384 or P-521, for both profiles; for RFC 7523 also
secp256k1 (ES256K) or Ed25519 (EdDSA); and for RFC 7522 — whose XML Signature
verifier takes every family — also Ed25519, Ed448, DSA, ML-DSA
or SLH-DSA.

As with an issued key pair, **a key pair is not a trust decision**: to present
an authorization grant the application's issuer must still be declared on
`oauthAssertionIssuer` or `oauthSamlAssertionIssuer`.

### The client secret

The section shows `oauthClientSecret` behind a fold, and **Regenerate the client
secret** mints a new one — `oauth2.registeredSecretBytes` random bytes,
base64url, as a registration mints one — and replaces the old one at once.
Wherever the token endpoint checks a secret (RFC 9700 mode, product mode) the old
one stops working on the next request. The new value is shown on the page and in
the API reply; the audit log names the attribute and never the value.
`sts-api-client`'s secret is refused while `adminApi.clientSecret` pins it,
because every token for `/admin-api` is minted with that setting.

```bash
H="Authorization: Bearer $ADMIN_TOKEN"

# Replace webapp1's JWT key pair with its own certificate from another CA.
curl -sk -X POST https://localhost:8081/admin-api/pki/upload-certificate \
  -H "$H" -H 'Content-Type: application/json' \
  -d "$(jq -n --rawfile c leaf.pem --rawfile ch chain.pem \
        '{identifier:"webapp1", purpose:"jwt", certificate:$c, chain:$ch}')"

# What the entry now holds, per profile — no secret and no private key in it.
curl -sk "https://localhost:8081/admin-api/applications?application=webapp1" \
  -H "$H" | jq .credentials

# A new client secret, returned once.
curl -sk -X POST https://localhost:8081/admin-api/applications/regenerate-secret \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"application":"webapp1"}' | jq -r .clientSecret
```

## A person's credentials, on their own page

`/admin/users?user=<name>` has a **Credentials** section too:
the person's own assertion key pairs per profile — RFC 7523 (JWT, on
`stsAssertion*`) and RFC 7522 (SAML 2.0, on `stsSamlAssertion*`). **A person may
hold several of each** (#1290), up to `pki.personSigningKeyMax` (5) unexpired
ones per profile, revoked ones included (a revoked key pair stays on the entry
until it expires; one replaced in the act that issued its successor, a remote
PEP's `revokePrevious` rotation, does not count), and the two bearer grants
accept any valid one.

It lists every key pair with its state (valid, expired, revoked, superseded)
and shows what the application's section shows — the certificate, its issuer,
the chain, the key handle (`kid` for JWT, the certificate thumbprint for SAML),
where the key pair came from (`issued`, `uploaded-realm-ca`,
`uploaded-external-ca`), its label, and the issuer the person asserts as — with one difference: **it says whether this service holds
the private key and never shows it.** A person's private key is shown once, on
the page the Issue button opens, and nothing opens it again.

The controls need Admin Write. The first two ADD a key pair — the ones held go
on working — and are replaced by a note at the cap:

* **Issue from this realm's CA** — generates a key pair for that profile,
  signs it with the realm's Issuing CA, seals the private key on the entry and
  shows it once, with a link back to the person.
* **Upload a certificate** the person already holds, under exactly the chain
  rules above — this realm's alone, or another CA's with its full chain to a
  self-signed root. No private key is taken. **A certificate this realm issued must have been issued to this
  person**: an application's leaf, or another person's, is refused, because a
  person's key pair is that one person's credential and registering somebody
  else's would let its holder assert as them. (For the same reason a person's
  leaf is refused for an application.) A self-signed certificate is refused —
  a person has no by-value registration.
* **Revoke**, on each valid row, with a reason (`cessationOfOperation` or
  `keyCompromise`) — the certificate goes on its authority's CRL and the OCSP
  responder answers `revoked` (an external authority's certificate is marked
  revoked here only), the private half is dropped, and this service refuses
  what the key signs. The person's other key pairs are untouched; revoking the
  last valid one of a profile clears that profile's declared issuer. This
  replaced *Take this key pair off*, which put nothing on any list (#1290).

**Whichever way the key pair got there, a person's assertion may only be about
themselves**: the JWT grant refuses a `sub`, and the SAML grant a `<Subject>`,
naming anybody else.

```bash
H="Authorization: Bearer $ADMIN_TOKEN"

# An RFC 7522 key pair for alice. The reply carries the private key, once.
curl -sk -X POST https://localhost:8081/admin-api/pki/issue \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"identifier":"alice","target":"person","purpose":"saml"}' > saml.json

# Or add a certificate alice already holds from another CA.
curl -sk -X POST https://localhost:8081/admin-api/pki/upload-certificate \
  -H "$H" -H 'Content-Type: application/json' \
  -d "$(jq -n --rawfile c leaf.pem --rawfile ch chain.pem \
        '{identifier:"alice", target:"person", purpose:"saml",
          certificate:$c, chain:$ch}')"

# What her entry holds, per profile — no private key in it.
curl -sk "https://localhost:8081/admin-api/users?user=alice" \
  -H "$H" | jq .credentials

# Revoke one SAML key pair by its thumbprint, leaving every other key pair.
curl -sk -X POST https://localhost:8081/admin-api/pki/revoke \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"identifier":"alice","target":"person","purpose":"saml",
       "handle":"<thumbprint>","reason":"cessationOfOperation"}'
```

`/portal/signing-key`, where a person issues themselves key pairs, offers both
profiles the TLS card's way: a card each, listing every key pair with a
*Revoke* on each valid row, a *Generate* that adds one under an optional name
(a note in its place at the cap), and the one-time block describing the grant
the new key is for.

## A TLS client certificate from the portal

A third card on `/portal/signing-key` issues a **TLS client certificate** to the
signed-in person, from the realm's own **TLS Client Issuing CA**:

* it carries `clientAuth`, `CN=<username>`, a `urn:sts:person:<username>`
  subjectAltName (`urn:sts:sa:<username>` for a
  [service account](service-accounts.md)) and, where the directory holds one, your email address;
* you choose the key (RSA 2048 by default, RSA 3072, ECDSA P-256 or P-384;
  RSA 3072 is the default, and RSA 2048 is not offered, where the realm's
  `keys.peerRsaMinBits` is 3072, as in product);
  there is no file password;
* the new certificate's row in the card's list then offers two downloads,
  **once**, scrolled into view: the private key as an unencrypted PKCS#8
  `-key.pem`, and a `-chain.pem` holding the certificate and the two CAs above
  it — the same two files the RFC 7523 and RFC 7522 cards offer in their
  *Certificate* row. Nothing keeps the private key. There is no `.p12`, so a
  browser cannot import the result; an administrator's issue still answers
  one.

**This service trusts its own Root for client certificates**
(`tls.trustIssuedClientCertificates`, on by default), and **the main port asks
every connection for a client certificate and requires none** — so
presenting the certificate at `https://<host>:8081/tls/sign-in` signs you in,
**in the realm whose portal issued it**.

Presenting a certificate is the client's own decision rather than the port's demand: the browser sends it because you
chose it, and `GET /tls/sign-in` answers what arrived, whether it verified, its
thumbprint, the revocation verdict and whether a session was started.

Trusting the Root does not make every certificate this service issues a way in.
A verified chain through the Root is an identity only for a leaf from a TLS client
(or ACME, EST or SCEP enrollment) Issuing CA, with `clientAuth` and one
`urn:sts:person:`, `urn:sts:sa:` or `urn:sts:application:` name; an application's assertion key
pair or an SVID completes the handshake and is refused as an identity — the
sign-in says so and starts nothing.

You may hold up to `pki.personTlsClientCertificateMax` (5) unexpired certificates,
one per device. A revoked certificate counts until it expires, so revoking one
does not make room for another; somebody who already held more keeps them and
is refused only the next one. An issue that names the certificates it
replaces (`replaces`) revokes them in the same act, and they stop counting
at once. If one of those revocations cannot be made at that moment, it
is kept as owed and made within minutes by the `pki.tls-owed-revocations`
job (`STS-PKI-0325`), so a replaced certificate never stays valid beside its
successor. The first issuance in a realm whose certificate register is
large may be refused with HTTP 503 (`STS-PKI-0324`) while the count of what
each holder holds is filled; try again a minute later. Each has a **Revoke**
button; revocation is real — the CRL, the OCSP responder, and every door
that reads a certificate refuse it.

```bash
curl --cert alice-laptop-tls-client-chain.pem \
     --key alice-laptop-tls-client-key.pem \
     https://localhost:8081/tls/sign-in
```

**You are reminded before one expires** (#2247): 30, 7 and 1 days before by
default, by mail, naming this page. See [Mail](mail.md#the-uses) (`mail.expiryReminders`).

## A TLS client certificate an administrator issues a person

The same Issuing CA issues one from the person's `/admin/users` page,
Credentials, Key pairs, **TLS client certificates**, or from
`POST /admin-api/users/issue-tls-client-certificate`. This is the certificate
a remote PEP presents to this service.

* The subject is the directory entry's name: common name and UID, then the
  entry's own naming attributes, then the organisation and country. The
  subjectAltName is still `urn:sts:person:<username>`, or
  `urn:sts:sa:<username>` for a service account.
* The key, a label and a file password typed twice are chosen there. The
  page that comes back offers a `.p12`, an encrypted key and the chain,
  once. Nothing keeps the private key, and the leaf is not written to
  `userCertificate`.
* `mfa.tls` of `GET /admin-api/users` is the list, including the subject the
  next certificate would carry (`subjectDn`) and the entry it was modelled
  on (`entryDn`).
* The portal card above is unchanged: a person issuing their own still gets
  `CN=<username>` and no file password.

A certificate from an outside authority is still pasted into **Stored
certificates** on that same Key pairs sub-tab. Revoke is
`POST /admin-api/users/revoke-tls-client-certificate`.

## A message-signing certificate for a WS-Trust requester

A **message-signing certificate** is what a person or an application signs a
[WS-Trust](ws-trust.md) request with: a WS-Security 1.1 signature over the SOAP
Body and the Timestamp, with the certificate in a `BinarySecurityToken`. It
comes from the realm's own **Message Signing Issuing CA** and is one thing
only:

* it carries `digitalSignature` and no extended key usage, `CN=<holder>` and a
  `urn:sts:person:<username>` (`urn:sts:sa:<username>` for a service
  account) or `urn:sts:application:<identifier>` subjectAltName — the name a signed request is mapped back to, with nothing
  else registered;
* **an administrator issues it** — to a person from their `/admin/users` page
  (Credentials, Key pairs, **Message-signing certificates**), to an
  application from the **Credentials** section of its `/admin/applications`
  page (drawn for a WS-Trust relying party, and for any application already
  holding one) — never the person on the user portal;
* the key (RSA 2048 by default, RSA 3072, ECDSA P-256 or P-384, or ML-DSA-44,
  -65 or -87; RSA 3072 is the default, and RSA 2048 is not offered, under a
  3072-bit RSA floor, as in product), a label and a
  **file password** typed twice are chosen there, and the page that comes back
  offers a `.p12`, an encrypted `-key.pem` and a `-chain.pem`, **once**.
  Nothing keeps the private key; lost, it is revoked and another issued.

**It is not a TLS client certificate, and a TLS client certificate is not
one.** Every authority here chains to the one Root, so what a certificate may
do is said by WHICH authority issued it: a message-signing certificate signs
nobody in over TLS, and a TLS client certificate from this service signs no
request.

A holder may hold up to `pki.messageSigningCertificateMax` (5) unexpired ones,
revoked ones included —
several for a rotation in progress, or one per signing host; past it the issue
is refused (`STS-PKI-0220`) rather than revoking one still in use. Each has a
**Revoke**; revocation is published on the Issuing CA's CRL and OCSP responder,
and a request signed with a revoked certificate is refused.

```bash
H="Authorization: Bearer $ADMIN_TOKEN"

# To a person. `files` holds the PKCS#12 (base64), the key and the chain:
# this reply is the only copy of the private key.
curl -sk -X POST https://localhost:8081/admin-api/users/issue-signing-certificate \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"user":"alice","password":"correct horse battery","keyAlg":"ec-p256",
       "label":"signer 1"}'

# To an application.
curl -sk -X POST \
  https://localhost:8081/admin-api/applications/issue-signing-certificate \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"application":"my-wstrust-client","password":"correct horse battery"}'

# Revoke one, by its serial (from the reply above, `mfa.signing` of
# GET /admin-api/users?user=alice, or `credentials.signing` of
# GET /admin-api/applications?application=my-wstrust-client).
curl -sk -X POST https://localhost:8081/admin-api/users/revoke-signing-certificate \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"user":"alice","serialHex":"1a2b3c","reason":"keyCompromise"}'
```

A serial the holder does not hold — another holder's, or one of their TLS
client certificates — matches nothing (`STS-PKI-0221`). The other refusals:
the file password (`STS-ADMIN-0902`), an application the registry does not
hold (`STS-ADMIN-0904`), a person with no entry (`STS-ADMIN-0905`, and none is
created), and anything else about the issue (`STS-ADMIN-0901`) or the revoke
(`STS-ADMIN-0903`).


## Revocation is published, and consulted

| | |
|---|---|
| **A CRL per authority** | RFC 5280 section 5, DER, at `GET /pki/crl/{scope}/{ca}` — and as `certificateRevocationList;binary` under `ou=crl` in the embedded directory, which is what the `ldap://` address inside every certificate resolves to, readable anonymously by a base search in every mode. Built and signed ON DEMAND, so `thisUpdate` is always now and every signing gets a new CRL number; the directory copy is republished whenever the branch changes and at half of `pki.crlLifetimeMinutes`, so it is never past its `nextUpdate`. |
| **An OCSP responder per authority** | RFC 6960, both transports of appendix A.1, at `GET|POST /pki/ocsp/{scope}/{ca}`. Signed with the CA ITSELF rather than a delegated responder certificate, so a client verifies with the anchor it already has; the responder ID is by key hash and every time is whole seconds (RFC 5019). The nonce is echoed, and one of 0 or more than 32 octets is `malformedRequest` (RFC 8954). A request about no certificate this authority issued is `unauthorized`. An authoritative answer carries RFC 5019 section 6.2's cache headers. A GET of the address with nothing appended is a 400 naming both transports. |
| **Stapled on this service's own listeners** | The same responder's answer is stapled by the main port, LDAPS, the debugger and every custom listener for the certificate each presents (#2254, `tls.ocspStapling`, on in product): made in the process holding the socket, with no network fetch, and refreshed by the per-process `tls.ocsp-staple-refresh` job before its `nextUpdate`. Revoke a listener certificate here and its staple says `revoked` from that job's next run (at once in the process that revoked it). A certificate from an outside authority is not stapled, and the certificates this service issues carry no TLS Feature (must-staple) extension. See [OCSP stapling](tls.md#ocsp-stapling). |
| **The issuing certificate** | `GET /pki/ca/{scope}/{ca}.cer`, which is the `caIssuers` address in every certificate that authority signed. |
| **An index** | `GET /pki/revocation` — every authority with its addresses, so a person pointing a client at this does not have to read them out of a certificate first. |
| **The addresses inside a certificate** | `http://` for the CRL, the OCSP responder and the issuer's certificate, and `ldap://` for the CRL — **never `https://` or `ldaps://`**, which RFC 5280 section 8 says a CA SHOULD NOT write into an extension: a client that checks revocation before it trusts a connection cannot fetch the answer over that connection. The `http://` addresses name **`pki.httpPort` (8082)**, a plain listener that answers `/pki/`, [SCEP](scep.md) under `/enroll/scep` and `/healthcheck`, and nothing else; RFC 5019 section 5 requires an OCSP responder to answer plain HTTP. The main port answers the same paths. |
| **Behind a port mapping** | The addresses are built from inside the process, so a container must be TOLD where it is reachable: `pki.distributionPort` / `PKI_DISTRIBUTION_PORT` and `pki.distributionLdapPort` / `PKI_DISTRIBUTION_LDAP_PORT` for the published ports, or `pki.distributionBaseUrl` and `pki.distributionLdapHost` for a different name. `docker-compose.yml` publishes 8082 on `STS_PKI_HOST_PORT` and passes it through. A change reaches certificates issued afterwards, never one that exists. |
| **Per authority and NOT per realm** | A CRL is signed by an ISSUER and lists serials that issuer minted, so a list per realm would be a document with no valid issuer and nothing could sign it. |
| **A pane on `/admin/pki`** | Pick an authority, see what it has issued, revoke with any of the nine RFC 5280 reasons, release a `certificateHold`. Each authority's list of issued certificates, and its list of revoked serials with no certificate left, is **paged** — five rows a page at most — each on a parameter of its own (`ca-<scope>-<ca>-issuedPage`, `…-orphansPage`), and **each has a search box** (`…-issuedq`, `…-orphansq`) matching part of a serial, a subject, a name or a reason before the list is paged. A Revoke or Release brings you back to the page and search you were on. `GET /admin-api/pki` answers the same pages, with `issuedPaging`, `orphansPaging`, `issuedSearch`, `orphansSearch` and the totals on each authority. |
| **Rotation revokes automatically** | Reissuing a use case's Issuing CA puts every leaf it had signed on its own list and the replaced CA on the Intermediate's, as `superseded`; importing one puts the replaced CA on the Intermediate's list the same way. A leaf already revoked keeps its first entry and is never re-issued (see [Editing it](#editing-it)). |
| **The holders are told** | Revoking an Issuing CA or an Intermediate, and building, rebuilding, reissuing, renewing, importing or removing an authority, sends a CAEP `credential-change` to every person who holds a live certificate beneath it. That is `update` when this service re-issued the certificate, and `revoke` when it now chains to nothing (#244). A compromise reason adds RISC `credential-compromise`, and a certificate enrolled over ACME, EST or SCEP is never re-issued. See [CAEP events](caep-events.md#credential-change). |

**The Root has one list.** A revocation or a release with `ca` = `root` is a
service administrator's act and is made on the Root's own list, whichever
realm it is asked for in or names. Earlier releases could keep one elsewhere.
The first start after the upgrade puts those kept for the default realm or the
process branch on the Root's list, with their own date and reason, writes an
audit row for each and logs `STS-PKI-0339`. Those kept for another realm it only
names, as `STS-PKI-0338`: revoke each certificate again if it should be revoked.

**AND IT CONSULTS THEM.** A certificate PRESENTED to this service is checked
under `pki.revocationCheck`:

| Where a certificate is presented | What is checked |
|---|---|
| **`GET /tls/sign-in`** (a verified client certificate) | the whole chain. A refused one starts no session and is not recorded as an authentication, and the answer says *refused on revocation*. |
| **The main port** — the remote XACML PEP and XACML user chains, SCIM's client-certificate scheme, RFC 8705 `tls_client_auth` / `self_signed_tls_client_auth` | the whole chain, computed once per request before any route; each of those doors refuses a certificate the policy refuses |
| **An RFC 7523 assertion's `x5c`** | the register only — the path is this realm's own by construction |
| **The SPIRE Server API** (an X509-SVID) | the register only, whatever the policy — a federated SVID has no revocation mechanism but its bundle |
| **LDAPS 636** | nothing — it asks for no client certificate |

**A certificate REGISTERED rather than presented is checked too, when it is
USED** — the same sources and the same policy, refused as `STS-PKI-0129`:

| Where a registered certificate verifies something | What is checked |
|---|---|
| **An RFC 7523 grant or `private_key_jwt` client authentication** | the `x5c` of the key in `jwks` / `oauthAssertionJwks` / a person's valid `stsAssertionKeyPair` records that verified the assertion. A key with **no** `x5c` is a bare key: nothing to look up, and the result says `bare` rather than good |
| **An RFC 7522 grant or client authentication** | the registered or issued certificate that verified the assertion |
| **A federated sign-in** (SAML 2.0, SAML 1.1, WS-Federation, OpenID Connect, OAuth 2.0 with a JWT access token) | `fedSigningCertificate`, or the `x5c` of the partner key that verified the token — before the session starts |
| **The OID4VP response endpoint** | the certificate in `oid4vp.trustedIssuerCertificates` that verified the credential, as a check row |

A registered certificate usually arrives with nothing above it, so its issuer is
**fetched from its own caIssuers address**, hop by hop, each certificate
believed only because its key verifies the one below. One naming no such address
is refused where `pki.revocationRequireDistributionPoint` says — `auto`, in
product mode; one naming an address that did not answer is refused under
hard-fail.

**Where the answer comes from depends on who signed the certificate.** One of
this service's own authorities is answered from the REGISTER — the list this
page revokes into — with no network in it, for every certificate on the chain,
**including the tiers the client did not send**: revoke an Issuing CA and every
leaf under it is refused. Anybody else's is answered by the **OCSP responder**
its Authority Information Access names and by the **CRL** its
`cRLDistributionPoints` names — in the order `pki.revocationOcsp` chooses, each
the other's fallback — fetched over **http, https or `ldaps:`** (plain `ldap:`
only with `pki.revocationLdap=ldaps-and-ldap`; never `file:`; OCSP over http(s)
only), with a timeout, a size cap, no redirects or referrals, and a cache that
honours the document's own validity. An `ldaps:` directory's certificate must
chain to node's CA store or `pki.revocationLdapCaFile`; the URL is read per RFC
4516 with a host, base scope and no critical extension, and only a list's or a CA
certificate's attribute is read. A distribution point named **relative to its CRL
issuer** is looked up in the directory `pki.revocationLdapDirectory` names, when
every RDN of the whole name is single-valued. **A URL is dialled only for a chain that VERIFIED
against this service's truststore** — an unverified certificate can name
anything.

**An address this service will not dial is not the same as no address
(#174).** A plain `ldap:` list under the default `pki.revocationLdap=ldaps`,
any LDAP address with it `off`, a relative name without
`pki.revocationLdapDirectory` (or with a multi-valued RDN), a scheme that is
never dialled, an OCSP responder that is not http(s), any responder with
`pki.revocationOcsp=off`, and an http(s) address whose public IP or domain
name is not in
`security.outboundAllowedHosts`, are **not dialled**. Development defaults
that list to `*`, which names any host name and does not name a public IP
address. Product defaults it to empty, which blocks every public IP and
every domain name. A private address stays diallable. When
an address this policy will not dial is all a certificate names, the issuer
published a list that this service's own policy
kept it from reading. Its status could not be established: hard-fail refuses it
as `STS-PKI-0188`, with the reason naming the setting that would dial it, and
soft-fail accepts it and reports it. The verdict lists every such address
(`notDialled`), and the policy report on this page lists them apart from what
names none.

**In product mode an address is also vetted like every other outbound request.**
The host of a CRL distribution point, an OCSP responder or an LDAP directory
is resolved once. A private, loopback, link-local or reserved address is
dialled, and the connection goes to the address that was checked so a name
cannot answer differently the second time, when
`security.outboundAllowedHosts` admits it; one it does not admit is not
dialled (`STS-PKI-0326`). A cloud metadata address is not dialled. A public IP
address or a domain name is dialled only when `security.outboundAllowedHosts`
names it, and that list applies to `ldap:` and `ldaps:` addresses too: `*`
allows any host name and does not name a public IP, and an empty list blocks
every public IP and domain name. A certificate authority that publishes
its revocation on an internal host keeps working when that host is named in
`pki.revocationInternalHosts`: a listed host is dialled although it is
private. In product it is still refused when it is, or resolves to, a cloud
metadata address, and the connection is pinned to the address checked. An
entry there is an exact host name or a domain beginning with a dot; a domain
of one label (`.internal`) is refused (`STS-PKI-0327`). The check counts
labels and does not consult the public suffix list, so a public suffix of
two labels (`.co.uk`) is accepted: name your own domain or your hosts, never
a suffix. A public IP listed there is dialled and not pinned. One named only
in `security.outboundAllowedHosts` is dialled and pinned in product, and one
named in neither is refused. Development mode dials an address the outbound
list allows, unpinned, whatever `pki.revocationInternalHosts` says. These fetches also share
the outbound connection caps (`federation.outboundMaxSockets`,
`federation.outboundMaxTotalSockets`).

**A certificate that names NOTHING — no CRL, no OCSP responder — can never be
revoked (#174).** `pki.revocationRequireDistributionPoint` decides it: `auto`
(the default) is `mode.refusesUnrevocableCertificates()`, which refuses one
issued by a CA this service does not hold in **product** mode
(`STS-PKI-0190`) and accepts it in development; `on` refuses it in both. **`off`
accepts certificates nobody can ever revoke** — a stolen key under such an
authority is good until it expires — and is there for a private CA you know
publishes nothing; giving that CA a distribution point is better. A self-signed
certificate is untouched (the walk stops at it as an anchor). A certificate
carrying **RFC 9608 `noRevAvail`** is not checked in either mode — section 4
skips the check, its issuer having declared that no revocation information
exists — and one carrying it beside `cA` TRUE, `cRLDistributionPoints`,
`freshestCRL` or an OCSP responder is **invalid** (section 3) and refused under
every policy but `off` (`STS-PKI-0189`).

**Whose signature is believed:**

| Document | Signed by |
|---|---|
| An OCSP response | the certificate's issuer, or a **delegated responder** whose certificate is in the response, was issued by that issuer, carries `id-kp-OCSPSigning`, is inside its validity period — and **is not itself revoked**: its own status comes from the CRL its certificate names (never from OCSP), unless it carries `id-pkix-ocsp-nocheck`. A revoked responder's answers are unusable; one whose status could not be established is not believed under hard-fail |
| A CRL | the certificate's issuer — or, for an **indirect** CRL, the `cRLIssuer` the certificate's distribution point names, whose certificate must carry `cRLSign` and chain to an authority the presented chain passes through. It is found in that chain, among this service's own authorities, in `pki.revocationCrlIssuersFile`, or at the **caIssuers address the CRL's own Authority Information Access names** — which also verifies a list the issuer signed with a rollover key |
| A delta CRL | the same signer as its base |

**What else is checked:**

| | |
|---|---|
| OCSP freshness | `thisUpdate` not in the future and `nextUpdate` not past, within `pki.revocationClockSkewS`; a response with no `nextUpdate` is fresh for `pki.revocationOcspMaxAgeS` |
| OCSP nonce | always sent; a response echoing a **different** one is a replay and refused; one echoing **none** is believed (RFC 5019 responders cannot echo one) unless `pki.revocationOcspRequireNonce` is on. A **stapled** response was not asked for by this service, so a nonce in it is compared with nothing: it is treated as one that echoes none, and reported as `not-ours` |
| A responder's `unknown` | is **unknown** — refused under hard-fail, and not turned into good by a CRL that does not list the certificate. A CRL that lists it still wins |
| A delta CRL | fetched from the `freshestCRL` on the certificate or its base; merged only when it is from the same issuer and scope, its `BaseCRLNumber` is no newer than the base's `cRLNumber` and its own number is greater. `removeFromCRL` takes an entry off. A delta that cannot be applied leaves a base's **permanent** revocation standing and makes everything else unknown |
| An indirect CRL | must declare `indirectCRL`; each entry belongs to the `certificateIssuer` before it, so a serial is matched only under the right issuer |
| The issuing distribution point | its name must match the point the certificate named; `onlyContainsUserCerts` / `onlyContainsCACerts` / `onlyContainsAttributeCerts` decide whether the list is about this certificate at all; `onlySomeReasons` and the point's own `reasons` narrow what it covers, and a certificate is good only once its lists cover **every** reason between them |

| `pki.revocationCheck` | Refuses |
|---|---|
| `off` | nothing |
| `soft-fail` | a certificate that is revoked |
| `hard-fail` | that, and one whose status could not be fetched, did not verify, was stale, or that its issuer's responder does not know — and one whose only list or responder is at an address this service is configured not to dial (`STS-PKI-0188`). A certificate naming **no** CRL and **no** responder is refused where `pki.revocationRequireDistributionPoint` says: `auto` refuses it in product mode (`STS-PKI-0190`) |
| `auto` (default) | `hard-fail` in product mode, `soft-fail` in development |

**What remains are limits, and `common/mode.js` carries them**: a bare registered
key names no list, so only taking it off stops it verifying; plain `ldap:` is
dialled only when allowed, and a relative distribution point needs
`pki.revocationLdapDirectory` and single-valued RDNs — refused under hard-fail
when nothing else answers; a certificate naming nothing is accepted in
development; LDAPS 636 asks for no client certificate. The verdict for a
certificate you present is in `GET /tls/sign-in`'s answer and on Monitoring →
TLS connection; the policy is on `/admin/crypto-metadata`.

**AND THERE IS A THIRD ACT WITH THE SAME WORD IN IT.** The console has a
control labelled *Take the key pair off*, and it is **not** revocation:

* it clears the seven attributes, so **this service** will no longer accept an
  assertion signed with that key, because the key is no longer registered
  against that application;
* the certificate is still valid, still chains to this realm's Root, and would
  still verify anywhere that trusts that Root.

The reply says exactly that, in those words. It is the same distinction the
sign-out page draws about an assertion already issued: nothing consults this
service when one is presented, and nothing can be made to.

### A deleted holder's certificates

When a person or an application is deleted — the console, `POST
/admin-api/users/delete`, SCIM's `DELETE`, an LDAP delete, or an
application's delete — every certificate it holds that is still valid is
revoked with the reason `cessationOfOperation`: TLS client and
message-signing certificates, a person's RFC 7523 and RFC 7522 key pairs,
and certificates enrolled over ACME, EST or SCEP. An expired certificate is
left alone, and one already revoked keeps its first reason and date.

The serials stay on the issuing authority's CRL and its OCSP responder goes
on answering for them, but they are no longer recorded under the holder's
name, so a person or application created later under the same name is
listed none of them and cannot use them. A person moved to another cell is
not deleted, and keeps their certificates.

## How a certificate path is checked

Every certificate path this service checks — a WebAuthn attestation, a SPIFFE
node attestor's certificate, the certificate behind a key that signed an RFC
7523 or 7522 assertion, a presented `x5c`, an uploaded chain, an X509-SVID at
the SPIRE Server API, an OpenID4VCI key attestation, a client certificate on the
main port and the server certificate of an outbound request — is held to ONE set
of RFC 5280 rules (since #201):

* the path is BUILT by trying every issuer whose name matches and whose key
  verifies, backtracking past one that breaks a rule or has expired, within 12
  certificates and 256 signature checks;
* every certificate above the leaf is a CA, may sign certificates, and has a
  pathLenConstraint the non-self-issued certificates below it respect;
* NAME CONSTRAINTS are evaluated — DNS names, e-mail addresses, URIs, IP
  addresses and directory names — including a leaf's host-like common name when
  it has no subjectAltName, and a wildcard is refused where it reaches into an
  excluded subtree. A constraint whose own base is malformed (a dNSName with a
  leading period or a wildcard, an rfc822Name that is not a mailbox, host or
  domain, an iPAddress whose mask is not contiguous) refuses the path as
  `malformed`, because what it limits cannot be known. An empty DNS, e-mail or
  URI constraint is well formed and means every name of that form;
* CERTIFICATE POLICIES are processed as RFC 5280 section 6.1 defines them —
  policy mappings, requireExplicitPolicy, inhibitPolicyMapping and
  inhibitAnyPolicy — and a path whose certificates require an explicit policy
  none of them leaves is refused;
* a critical extension nothing here implements, an extension twice, a
  certificate signed with MD5 or SHA-1 (SHA-1 is allowed on this service's own
  hierarchy in a development realm only), an EC key not on a named curve, and a
  malformed name or constraint are refused;
* a client certificate OpenSSL verified on the main port that breaks these rules
  is treated as unverified, and every outbound TLS connection this service
  makes — federation, GNAP, SSF, XACML, SMTP, CRL and OCSP over https, LDAPS,
  the database, a cloud provider's or secret store's SDK — fails when the
  server's chain breaks them, and matches the host against the certificate's
  subjectAltName only (RFC 9525), never its common name.

What is deliberately NOT checked — the CA/Browser Forum's Web PKI rules, the
rules RFC 5280 places on what a CA issues that a relying party is not asked to
check (key identifiers, serial number length), extended key usage as a path
rule, and certificate policies — is listed with the reason in the test that
holds all of this to [C2SP x509-limbo](https://github.com/C2SP/x509-limbo),
`tests/x509_limbo.js`, and to [NIST PKITS](https://csrc.nist.gov/projects/pki-testing),
`tests/nist_pkits.js`. An https CRL distribution point or OCSP responder is
verified too, against node's store and `pki.revocationHttpsCaFile`.

## Certificate validation: what is checked, and where

Every certificate this service relies on is validated for one
[use case](pki-use-cases.md), through one door. While
[paranoid PKI mode](#paranoid-pki-mode) applies to that use case, these are the
checks. A check its specification exempts is listed on that use case's row and
nowhere else.

| Check | What it asks | Code when it refuses |
|---|---|---|
| **A path to an anchor** | Links to an anchor the use case may reach: the [signer truststore](signer-truststore.md), the [client-certificate truststore](tls.md#the-client-truststore), this service's own Root, a family's own setting, or the root registered with the certificate. The rules of [How a certificate path is checked](#how-a-certificate-path-is-checked) apply | the use case's own, `STS-PKI-0240` to `0262` |
| **Validity** | Inside `notBefore` and `notAfter` at the moment of use | `STS-KEYS-0168`, `STS-KEYS-0169` |
| **Revocation** | Revoked, or unknown under hard-fail, by this service's own register, or the OCSP responder and CRL the certificate names. The issuer comes from the path, so an address in the certificate does not decide who answers. `pki.revocationCheck` is the policy, and `off` under paranoid is a check nobody made, so it refuses | `STS-PKI-0118`, `STS-PKI-0119` and narrower |
| **basicConstraints** | A CA is not used as an end entity, and an end entity not as a CA | `STS-KEYS-0170` |
| **keyUsage** | The bit the use case needs, where the extension is present. Absent permits everything (RFC 5280 section 4.2.1.3) | `STS-KEYS-0171` |
| **extendedKeyUsage** | Where present, it names what the use case asks. Absent is refused only where the specification requires it | `STS-KEYS-0172` |
| **Name constraints** | Every name in the certificate against every constraint above it | `STS-PKI-0194` |
| **Signature and key** | No MD2, MD5 or SHA-1 signature; RSA of 2048 bits or more with no ROCA fingerprint; a curve this service relies on | `STS-KEYS-0173`, `STS-KEYS-0174` |
| **Critical extensions** | None that nothing here reads | `STS-KEYS-0175` |
| **A name**, where the caller expects one | The subjectAltName (never the common name, RFC 9525), or the subject DN | the use case's own |

**A pinned certificate is still a certificate.** One registered on an application
entry, a relationship, a setting or a JWK is held to validity, its use case's
fields, and revocation, and, when it is not self-signed, a path. A self-signed one
is accepted only where the use case's specification defines the method that way,
such as RFC 8705's `self_signed_tls_client_auth`, and only as the one registered.
Validity is exempt nowhere except the Sigstore client specification's rule that a
certificate is evaluated at its own `notBefore`.

## Paranoid PKI mode

`pki.paranoid` is the master, and each [use case](pki-use-cases.md) has a row of
its own beneath it.

| `pki.paranoid` | In product mode | In development mode |
|---|---|---|
| `auto`, the default | **on** | **off** |
| `on` | on | on |
| `off` | off | off |

While the master is in force, each `pki.paranoid<UseCase>` row, on by default,
decides its own use case. **A row off, or every row while the master is not in
force, restores exactly the behaviour that use case had before this mode existed,
and nothing else changes.** There is no third state, and development mode with
`auto` is that earlier behaviour, whole. Which truststores a use case trusts
does not depend on this mode: a use case consults the truststores it is
assigned in every mode ([Truststores](truststores.md#in-every-mode)), and the
mode decides only what is checked on the path.

**No application can exempt a certificate, with one exception.** An application
declared for WS-Trust may waive the `keyUsage` check, and only that check, on the
certificate its responses are encrypted to (`wstrustRecipientIgnoresKeyUsage`, over
the realm's `wstrust.recipientIgnoresKeyUsage`; both off by default). This lets an
answer be encrypted to the request's signing certificate, whose `keyUsage` permits
`digitalSignature` only. Validity, the path and revocation are still checked. See
[WS-Trust](ws-trust.md#xml-encryption).

**No source named, no check to perform.** Under this mode a certificate that names no
CRL distribution point and no OCSP responder has no revocation check, under
soft-fail or hard-fail. Where a source is named, in the certificate or a CA above
it, it is enforced: revoked is refused, and under hard-fail so is a source that
cannot be reached. A CA's source says only whether that CA is revoked; nothing is
looked up for a leaf that names nothing itself, even under a CA that names a source.
A certificate this service issued is always asked of its own register, whatever it
names. `pki.revocationRequireDistributionPoint` set to `on` is an operator asking for
more, and still refuses a certificate naming nothing.

**An administrator's act names a certificate.** Registering a certificate on the entry it is used for makes it that entry's trust anchor, so it needs no chain to anything. That covers an application's signing and encryption certificates, a partner's on a federation relationship, and one stored on exactly one person's entry for WS-Security. A JWK's `x5c` needs no chain either, since the same key with none needs none. In every case the certificate's validity, usage and revocation still count, and a certificate that arrives without an administrator's act is never named this way. [SAML 2.0 Web Browser SSO](saml2-sso.md) says what that means for metadata.

The rows are per realm and change at runtime, through
[`/admin/pki/trust`](signer-truststore.md), `POST /admin-api/pki/trust/set-row`
(`{"setting": "pki.paranoidSamlSigner", "value": false}`, the master or any
row) or `POST /admin-api/config/set`. **The
exception is a client certificate at a TLS handshake**, which has no realm in it: on
the main port, custom listeners, LDAPS and the debugger, the default realm's rows
decide, and another realm's page shows a row that has no effect there. See
[TLS](tls.md). There
is no switch for one application, relationship or key: a partner that cannot meet a
check is a reason to switch that row off for the realm and see it red on the page.

Nothing refuses a row switched off in product. It is logged once per process with
`STS-PKI-0239` and drawn red on the page, because you may have a reason and that is
where the reason is visible.

**Every row is wired.** The mode was rolled out in six phases, and since the
last of them every row governs its use case. The last column of the
[use cases](pki-use-cases.md) says which phase that was.

### What the page shows

Protocols → PKI trust has four tabs:

* **Paranoid PKI**: the master, and for each use case whether it is on, what it
  covers, what it adds, what its specification exempts, and how many this process
  has assessed and refused.
* **Signer truststore**: [this realm's anchors and intermediates](signer-truststore.md).
* **Pinned certificates**: every certificate the realm relies on because somebody
  registered it, with where it is pinned, what it chains to, and a status of
  `valid`, `expiring`, `expired`, `not-yet-valid`, `revoked`, `chain-missing`,
  `self-signed`, `thumbprint-only` (only a thumbprint is held) or `unreadable`.
  It reads the certificates on applications and federation relationships, the
  `x5c` of their JWK sets, the settings that hold certificates or trust anchors,
  the realm's federated SPIFFE bundles, GNAP clients' keys and the
  TLS-terminating proxies trusted to forward a client certificate
  (`tls.trustedProxyCertificates`, listed as `thumbprint-only`; a key pin,
  `spki:<hex>`, is listed with `(key)` after its place and its fingerprint
  reads `spki:` and the key's digest, which is not a certificate's). The default
  realm's tab also lists the cloud providers' certificates the image ships and
  the client-certificate truststore, which are the same for every realm. The daily `pki.pins.audit` job writes it, and
  **Recheck now** (`POST /admin-api/pki/trust/recheck`) does so on demand. The job logs what changed (`STS-PKI-0263`,
  `STS-PKI-0264`) and mails the realm's Admin Write holders on a change, never per
  run. `pki.pinnedCertificateWarningDays` is the horizon of `expiring`.
* **Client-certificate truststore**: a link to the page that one has.

## A signed token names its certificate chain

Every JWT this service signs with a certified key can carry the chain of that
key in its header, so a relying party holding only the token can reach the CRL
distribution points, OCSP responders and caIssuers addresses without first
finding the JWKS. RFC 7515 gives two header parameters for it, and each kind of
token has a setting of its own choosing between them:

| Value | The header carries |
|---|---|
| `x5u` *(default, except for credentials)* | `https://<host>/pki/chain/<realm or default>/<sha256>.pem` — the chain in PEM, leaf first, the service Root last. About a hundred bytes. |
| `x5c` | The same chain inline, base64 DER. Four certificates, several kilobytes on every token. |
| `both` | Both. |
| `none` | Neither — the header is exactly what it was before this existed. |

| Setting | Page | Governs |
|---|---|---|
| `oauth2.accessTokenCertificateHeader` | OAuth 2.0 / OIDC | access tokens, every grant |
| `oauth2.idTokenCertificateHeader` | OAuth 2.0 / OIDC | ID Tokens, in any algorithm |
| `oauth2.refreshTokenCertificateHeader` | OAuth 2.0 / OIDC | the signed JWT inside a refresh token |
| `oauth2.userinfoCertificateHeader` | OAuth 2.0 / OIDC | signed UserInfo responses |
| `oauth2.introspectionCertificateHeader` | OAuth 2.0 / OIDC | RFC 9701 JWT introspection responses |
| `oauth2.signedMetadataCertificateHeader` | OAuth 2.0 / OIDC | `signed_metadata` of both discovery documents |
| `oid4vci.credentialCertificateHeader` | OID4VCI | dc+sd-jwt and jwt_vc_json credentials, and their status lists. **`x5c` by default**, unlike the others: HAIP 1.0 requires it |
| `oid4vci.signedMetadataCertificateHeader` | OID4VCI | the credential issuer's `signed_metadata` |
| `oid4vp.requestObjectCertificateHeader` | OID4VP | the Verifier's Request Object |
| `ssf.setCertificateHeader` | SSF | Security Event Tokens, CAEP and RISC included |
| `wstrust.jwtCertificateHeader` | WS-Trust | a JWT issued in an RSTR |
| `gnap.accessTokenCertificateHeader` | GNAP | jwt-signed and jwt-encrypted access tokens |

Every one may be set per trust realm. Four things get neither header whatever
is configured:

* **an HMAC signature** — the key is a client's secret and has no certificate;
* **a key not yet certified** — keys are certified shortly after they are made,
  and not at all with `pki.autoBuild` off;
* **a JWE** — every JWE here is encrypted either to somebody else's key or to
  the refresh-token keys, which have no certificate; a nested refresh token
  carries the header on the JWS inside it;
* **the DIF Domain Linkage Credential**, whose specification allows only `alg`
  and `kid` in its header, and the SPIFFE JWT-SVID, whose authority has no
  certificate.

The chain address is named by the leaf's SHA-256, so it names one certificate
for ever, never a chain over a different key. A certificate the realm no longer
publishes for its key — because the key was certified again over a re-issued
Issuing CA, or because the key was rotated — is still served at that address,
with the chain it was issued with, until it expires, so a token signed before
can still be followed to its CRL and OCSP responder (which says whether it was
revoked). The newest eight certificates displaced from one slot are kept this
way; an older one, or an expired one, answers 404. RFC 7515 requires the `x5u` fetch to use TLS; with
`global.https` off the address is `http://` and a strict verifier will not follow
it.

### Every chain this service reports ends with the Root

The Root is sent, last, after the certificate and the CAs between it and the
Root, wherever this service hands out one of its own certificates:

| Where | What carries the chain |
|---|---|
| Every TLS handshake | the listener's certificate list ([Configure TLS → What the handshake sends](configure-tls.md#what-the-handshake-sends)) |
| A JWT's header | `x5c`, and the document `x5u` names |
| Every published JWK | `x5c`: the realm JWKS (current, next and retired keys), pinned and grouped signers, an issued key pair's `oauthAssertionJwks`, and the crypto metadata document |
| Every XML signature | `ds:KeyInfo` → `ds:X509Data`: SAML 2.0 and SAML 1.1 assertions and messages, WS-Federation and WS-Trust tokens, a federation relationship's requests and logout messages |
| Every metadata document | each `md:KeyDescriptor`, signing and encryption: SAML 2.0, WS-Federation, a federation relationship's own metadata |

The signer's own certificate is always **first**. Many verifiers take the
first `X509Certificate` in `X509Data` as the signer's; XML Signature 1.1
section 4.5.4 allows several certificates there, in any order. In an XML
`X509Data` that same certificate is repeated after the Root, because a
reader that keeps a single certificate per `X509Data` keeps the last one
(pysaml2 does). A JOSE `x5c` and a TLS handshake still end at the Root.

Sending the Root does not make anybody trust it: a relying party trusts only
the Roots it already holds (RFC 5280 section 6.1). It is there so that a
reader can see *which* Root the chain ends at. Every install's Root has the
same name, `CN=iya-sts Root CA, O=iya-sts` (`CN=sts Root CA, O=sts` for a
hierarchy built before #1294), so the name alone does not tell two installs
apart. The thumbprint does.

**Four signed objects leave the Root out of `x5c`.** HAIP 1.0 forbids it in
three (sections 5, 6.1 and 6.1.1): an OpenID4VCI credential, a Token Status
List token, and a signed OpenID4VP Request Object. The OpenID4VCI trusted list
follows the same rule, because its reader takes the list only from a signer
whose chain ends under a list-operator CA it already holds. Their `x5c` ends at
the Intermediate. The `x5u` chain document still ends with the Root.

### The `kid` can be the key's thumbprint instead

The `x5c` and `x5u` headers name the **certificate**. The `kid` beside them
names the **key**, and by default it is this service's own name for it
(`sts-1a2b3c4d5e6f`), which a verifier can only look up in the JWKS.
`keys.kidFormat` on */admin/config* (*Key material*) can make it the key's
RFC 9278 JWK Thumbprint URI instead, which anybody holding the public key can
compute:

```
urn:ietf:params:oauth:jwk-thumbprint:sha-256:NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs
```

| Value | A signed token's `kid` |
|---|---|
| `internal` *(default)* | `sts-…` — every token exactly as before |
| `jwk-thumbprint-uri` | the SHA-256 JWK Thumbprint URI of the signing key |

It applies to every JWT the realm signs with one of its keys: all twelve kinds in
the table above, plus software statements and the other tokens signed the same
way. The post-quantum keys are covered too (RFC 9964 defines their thumbprint).
It does not apply to:

* **an HMAC signature**, which carries no `kid` at all;
* **the SPIFFE JWT-SVID**, whose authority is a separate key published in
  the SPIFFE bundle;
* **the DIF Domain Linkage Credential**, whose `kid` names a DID verification method (`did:…#sts-…`), and
  the DID document's verification methods themselves.

**While it is on, `/oauth2/jwks` lists every signing key twice**: once under its
`sts-…` name, in the same place as before (the RSA key is still first), and once
more under its thumbprint URI, after the other signing keys and before the
request-object encryption keys. A token signed before the setting was turned on
still finds its key. Turning it off again removes the second entries, so a token
signed while it was on names a key the JWKS no longer lists until that token
expires. This service's own checks of its own tokens accept either name whatever
the setting says. It can be set per realm.

## Signing key generations, and the crypto metadata document

Every signer of a realm is a UNIT — a use case and an algorithm: `jose:RS256`
(tokens), `xml:RS256` (SAML, WS-Federation and WS-Trust, a key of its own), one per elliptic curve and one per post-quantum algorithm.
A unit holds a **current** key, a **next** key and any **retired** keys.
The next key is minted when the set is made, in every mode:

* a **next** key is published — in `/oauth2/jwks`, in the SAML 2.0, SAML 1.1
  and WS-Federation metadata, in the DID document and in `/crypto/metadata` —
  before it signs anything, so a relying party that refreshes its copy of
  your keys already holds it on the day it starts being used;
* when a unit is rotated, its next key becomes current and the old one is
  **retired**: still published and still accepted for what it signed, until
  `signing.retiredKeyGraceDays` or the longest lifetime of anything it could
  have signed, whichever is later;
* after that the retired key is dropped, its certificate superseded.

A unit whose signer is a pinned key is not given a generated next key, and
one minted before the pin is dropped (by the pin, and again by
`signing.rotate`).

Each generation has a certificate of its own from the unit's Issuing CA.

`GET /crypto/metadata` (per realm: `/realm/<id>/crypto/metadata`) lists every
generation of every unit with its kid, JWK, certificate chain, validity,
SHA-256 fingerprint and revocation addresses; the algorithms per use case; and
the rotation policy. It needs no credential, is never cached, and comes as:

| Path | Form |
|---|---|
| `/crypto/metadata` | by `Accept`: JSON, XML (`application/xml`) or signed JSON (`application/jwt`) |
| `/crypto/metadata.json` | JSON |
| `/crypto/metadata.xml` | XML, namespace `urn:iya:sts:crypto-metadata:1` |
| `/crypto/metadata.jwt` | the JSON signed as a JWS by the realm's current JOSE key |
| `/crypto/metadata.signed.xml` | the XML with an enveloped XML Signature by the realm's current XML key |
| `/crypto/metadata.xsd` | the XML Schema |

OpenID Connect discovery links to it as `crypto_metadata_uri`, and the SAML
2.0 metadata in an `md:Extensions` element (`cm:CryptoMetadataLocation`). No
specification defines this document.

In development mode keys are made anew at every start and the hourly job
does not rotate them. Each unit is still made with a next key, so a
rotation by hand, or a revocation of the live certificate, has one to
promote. In product mode two scheduler jobs, per realm, do the scheduled
work (`/admin/scheduler`):

* **`signing.rotate`**, hourly: a unit with no next key is given one, and a
  unit whose next key has been published for a whole
  `signing.rotationIntervalDays` is promoted. The refresh-token encryption
  keys rotate on the same interval; the set they replace goes on opening the
  refresh tokens sealed under it until the longest of them expires.
* **`signing.retire`**, hourly: drops each retired key past its grace and
  puts its certificate on its Issuing CA's CRL as `superseded`.

The key verifiable credentials are signed with
(`oid4vci.credentialSigningAlgorithm`) keeps its retired keys verifying until
the longest credential lifetime has passed, and rotates on
`signing.credentialRotationIntervalDays` — when no token is signed with the
same key. RS256, the default, is the token signer's key, so it rotates on the
token interval; choose an algorithm of its own (for example ES256K) to give
credentials a longer-lived key.

**Rotating by hand**, in either mode: the Rotation section of `/admin/keys`
(Rotate selected, Rotate all), or

```bash
curl -X POST https://sts.example/admin-api/keys/rotate \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"units": ["jose:RS256"]}'        # [] or omitted: every unit
```

which answers `202` with a `runId` to follow at
`/admin-api/scheduler?run=<runId>`.

**Revoking the live signing certificate rotates**, on `/admin/pki` or
`POST /admin-api/pki/revoke-certificate`. Revoking the certificate of a
unit's current key queues the same job for that unit: the published next
key signs as soon as the run finishes, the revoked certificate stays in
the JWKS and the metadata until the tokens it signed have expired, and a
new next key is published. Revoking the next key's certificate replaces
that next key and does not change the current signer. A next key whose
certificate is revoked is never promoted. Revoking a live certificate that
is already on the list queues the rotation again. A pinned certificate
is not rotated; unpin it on `/admin/pki`. This is not the emergency form:
sessions stay, and the reason on the CRL is the one you chose.

**An emergency**, for keys presumed
compromised, is `POST /admin-api/keys/emergency` with
`{"confirm": "compromised"}` (or the Emergency form): every key is replaced
with a new one — not the published next key — with no grace, the old
certificates are revoked for `keyCompromise`, the refresh-token keys are
replaced, and every session of the realm is ended. Everything signed before
it stops verifying at once.

After each rotation a Shared Signals event of this service's own,
`urn:iya:sts:secevent:event-type:signing-key-rotated`, goes to every stream
that asked for it. The settings are the Signing keys group on `/admin/keys`.
The listener certificate, the SPIFFE authorities and the OpenID Federation
entity keys have events of their own (#245); see
[Shared Signals](shared-signals.md).

**With `pki.pinnedSigners` off — the default — a key pair cannot be pinned
into a slot that certifies a signing key** (`STS-PKI-0206`). The realm does not
sign with a pinned key then, so such a pin would change no signature. What it
did, before #245 refused it, was replace the current key's published
certificate, so the key's `x5c` disappeared from the JWKS and its certificate
from the SAML metadata. A slot that no signing key uses can still be pinned.
With the setting on, a pin into a `jose` or `xml` slot is a signer: see the
next section.

## A pinned key pair as the realm's signer (off by default)

> **Warning: you take over that key's lifecycle.** A pinned signing key is
> never rotated by `signing.rotate`, and nothing replaces it when its
> certificate expires: relying parties that check the `x5c` or the metadata
> certificate refuse what it signs from that moment. The console and the log
> warn ahead of the end (`pki.pinnedSignerExpiryWarningDays`); pin a renewed
> key pair before then, or unpin. Leave `pki.pinnedSigners` off unless you
> need the realm to sign with a key you hold elsewhere — a new installation
> works with no step because it is off.

`pki.pinnedSigners` (per realm, **off by default**) turns a pin into a `jose`
or `xml` slot on `/admin/pki` (or `POST /admin-api/pki/pin-key`) into the key
that realm SIGNS with for that algorithm, in place of the key it generated:

| Use case | Slots | What the pinned key signs |
|---|---|---|
| `jose` | `RS256` (every RS\* and PS\*), `ES256:P-256`, `ES384:P-384`, `ES512:P-521`, `ES256K:secp256k1`, `EdDSA:Ed25519`, `EdDSA:Ed448`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-87-ES384`, `ML-DSA-65-ES384` | ID tokens, access tokens, logout tokens, SETs — every JWS the realm signs with that algorithm |
| `xml` | `RS256` | SAML 2.0 and 1.1, WS-Federation and WS-Trust signatures, and the signing certificate in their metadata — **and DECRYPTION**: the same key is the SAML 2.0 metadata's `use="encryption"` key, and it opens what partners encrypt to it (an `EncryptedID` in a LogoutRequest, an encrypted RFC 7522 assertion) |

`tls` and `assertions` are not signer slots and behave as they always have.

* **The key must be the slot's** (`STS-PKI-0207`): an RSA key of at least 2048
  bits for `RS256`, the slot's curve for ES\* and EdDSA, and the slot's own
  parameter set for ML-DSA and SLH-DSA (a PKCS#8 file carrying the seed). A
  hybrid slot takes the hybrid's own RFC 10073 PKCS#8 (the ML-DSA seed and the
  P-384 key). A signer-group slot, any other composite algorithm, and an `xml`
  slot other than `RS256` are refused (`STS-PKI-0208`).
* **Your certificate, or ours.** Without one, the key is certified under the
  realm's Issuing CA for the use case and renewed with it. With one, it must
  hold the key and be valid now (`STS-PKI-0210`), and the optional chain —
  its issuer first — must link (`STS-PKI-0209`); the JWKS `x5c` is then YOUR
  chain, which need not reach this service's Root, and a renewal never
  replaces it.
* **Published ahead of use.** The key is in the JWKS (a `kid` of its own,
  `sts-pinned-…`, spelt as `keys.kidFormat` says), the SAML and WS-Federation
  metadata and `/crypto/metadata` from the moment it is pinned, and signs
  after `pki.pinnedSignerLeadMinutes` (a day by default) — #42's rule for a
  next key. A `signing-key-rotated` event (reason `requested`) is sent at the
  pin and at the unpin.
* **An `xml` pin is one key for signing AND encryption**, one certificate,
  as most identity providers publish. It must suit RSA-OAEP key transport:
  an operator's certificate whose keyUsage lacks `keyEncipherment` is
  refused (`STS-PKI-0217`); one this service issues carries it. During the
  lead the metadata's `use="encryption"` KeyDescriptor offers the pinned
  certificate beside the generated one, and the pinned key already decrypts;
  once it signs it is the only one offered, and the generated key goes on
  decrypting until the pin has been in use for the unit's grace, so
  anything encrypted to the old certificate in flight still opens. After an
  unpin the generated key is offered again and the pinned key decrypts
  through its grace.
* **The generated key is not thrown away.** It stays published and verifying
  the whole time, so everything it signed before the pin goes on verifying,
  and **Unpin** makes it the signer again at once. The unpinned key goes on
  verifying what it signed through the same grace a retired generated key has,
  and `signing.retire` drops it afterwards (superseding the certificate where
  this service issued it). Unpinning a slot with nothing pinned is
  `STS-PKI-0211`.
* **Custody.** The private key is kept in the realm's PKI row, which is sealed
  under the key-encryption key wherever that outlives the process (product
  mode), and every node of a cluster reads it from the shared store. No
  console page or API answer carries it.
* **The setting cannot be turned off while a pinned key is live or pending**
  (`STS-PKI-0215`, on every door: `/admin/config`, a realm's settings,
  `POST /admin-api/config/set`, `realms/set`, `realms/unset`, a reset): that
  would change the signer with no `signing-key-rotated`. Unpin first, then
  turn it off. A start cannot be refused, so if the environment, the
  appconfig file or a stored override brings it in off over pinned keys, the
  realm signs with its generated keys and the log says so (`STS-PKI-0216`).

```bash
# Sign this realm's RS256 tokens with an RSA key you hold (pki.pinnedSigners on).
curl -sk -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  https://localhost:8081/admin-api/pki/pin-key \
  -d "$(jq -n --rawfile k key.pem '{useCase:"jose", slot:"RS256", privateKeyPem:$k}')"

# Go back to the generated key.
curl -sk -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  https://localhost:8081/admin-api/pki/unpin-key -d '{"useCase":"jose","slot":"RS256"}'
```

## Where the CA private keys live

They inherit the mode, and both surfaces that report it say which is in force
rather than describing the mode they wish they were in.

| Mode | What happens |
|---|---|
| **development** (the default) | Held in memory only. The hierarchy lives exactly as long as the process — which is the rule the signing key already follows, and for its reason: a development service is disposable and its credentials are meant to die with it. |
| **product** | Written to `sts_keys`, sealed AES-256-GCM under the same key-encryption key as the signing keys, in the same row family. |

A store of the PKI module's own would have been a **second answer to "where does
this service keep a private key"**, and the second answer is the one nobody
remembers to rotate. It is shared across the request-worker pool over the same
channel the signing keys use, so a hierarchy built on one worker is the one every
other worker issues from.

## One encoder, which began as the debugger's

`common/crypto_impl/x509.js` began as a byte-identical copy of the module
behind the [OAuth2/OIDC Debugger](https://idptools.com)'s *PKI / X.509*
workflow page, and is this service's own now. It is also
what `spiffe/spiffe_ca.ts` issues X509-SVIDs with, so every certificate this
service issues is built by **one** encoder. The three tiers are that module's
own `root-ca`, `intermediate-ca` and `issuing-ca` **profiles** rather than a
second table.

The key and signature algorithm lists offered on the page are read from the
modules that generate and perform them, which is the rule
`/admin/crypto-metadata` is built on: a dropdown that offered an algorithm the
encoder cannot produce would be a third entry that is a 500.

| | |
|---|---|
| Key algorithms, for the **hierarchy** | `rsa-2048`, `rsa-3072`, `rsa-4096`, `ec-p256`, `ec-p384`, `ec-p521`, `ed25519`, and the post-quantum ones that sign — ML-DSA and SLH-DSA (composite ML-DSA is refused for an authority) |
| Key algorithms, on the **[Certificate Workbench](#the-certificate-workbench)** | those seven plus thirty-four post-quantum ones — ML-DSA, SLH-DSA, composite ML-DSA and ML-KEM — narrowed by the cryptographic approach |
| Signature algorithms | RSASSA-PKCS1-v1_5 and RSASSA-PSS with SHA-256/384/512, ECDSA with SHA-256/384/512, Ed25519 — **and the two SHA-1 ones, marked weak**, because *does my stack refuse a SHA-1 certificate?* is a question a debugger should be able to ask. Nothing defaults to them. Plus the post-quantum ones, where the key is one. |

**Choose a post-quantum hierarchy knowingly.** What the Issuing CA signs is a
client assertion somebody else's OAuth library has to verify, and an ML-DSA
signature is one almost nothing can read yet; the default is `ec-p384`, and a
[hybrid authority](#hybrid-authorities-a-second-post-quantum-key-and-signature-off-by-default)
adds post-quantum protection without that cost. The build form lists every key
algorithm, ML-KEM included, but an ML-KEM key cannot sign, so a hierarchy built
with one is refused (`STS-PKI-0004`), and so is a process branch whose
signatures would not fit the listener's handshake (see
[hybrid authorities](#hybrid-authorities-a-second-post-quantum-key-and-signature-off-by-default)). A leaf issued with a
pure ML-DSA or SLH-DSA key is published as an AKP JWK (RFC 9964). Issuing a
signing key pair with a composite ML-DSA key is refused (`STS-PKI-0269`) and
nothing is recorded; publishing one as an AKP JWK is tracked in
[#2685](https://github.com/rcbj/iya-sts/issues/2685).
The Certificate Workbench is where a certificate nothing can read is the point.

**Leave the signature algorithm empty unless you mean it.** Empty means "the
right one for the key algorithm", which is what almost every deployment wants:
an EC key's digest is decided by its CURVE, so a fixed value can hand a P-521
key SHA-256 — legal, verifying, and nobody's intention. A pair whose families
disagree is refused with the list of what that key *can* sign with beside it.

## Keys are made on the server, not in your browser

Generating a key pair and issuing a certificate are things this service does,
never your browser — it holds the CA private keys, and a browser must never —
so every button on this page is a request to `/admin-api` and the result is the
page drawn again from its answer. The debugger's PKI page works the other way
because its whole point is that the key never leaves the browser; this page's
whole point is the opposite.


## Which key pairs are post-quantum

A key pair that uses a post-quantum algorithm carries a small lattice icon, here
and on **Server configuration → Key pairs**:

| Icon | Meaning |
|---|---|
| **PQC** | A post-quantum key: ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). |
| **PQC+** | A composite key: one key with a post-quantum ML-DSA half and a classical half, both of which must verify. |
| **PQC KEM** | A post-quantum key-establishment key, ML-KEM (FIPS 203). It signs nothing. |
| **PQC alt** (dashed) | A classical key whose certificate also carries an alternative post-quantum key (X.509 clause 9.8). The key itself is not post-quantum. |

Hover an icon for the exact algorithm. A key with no icon is classical (RSA,
ECDSA or EdDSA). What decides it is the key's own algorithm, not the signature
on its certificate: every post-quantum key this service holds is certified by an
RSA authority and is marked, and an RSA key certified by an ML-DSA authority
would not be. The same answer is the `pqc` member of each row of
`GET /admin-api/keys`, and of the application and person key-pair rows of
`GET /admin-api/pki`.

### A composite key in a CMS signature (RFC 10082)

A **PQC+** key of ML-DSA-87-ES384 (`mldsa87-ecdsa-p384-sha512`) or
ML-DSA-65-ES384 (`mldsa65-ecdsa-p384-sha512`) can sign a CMS SignedData
under RFC 10082 ([#2636](https://github.com/rcbj/iya-sts/issues/2636)). The
signature algorithm is the key's own OID (`1.3.6.1.5.5.7.6.49` or
`1.3.6.1.5.5.7.6.46`) with no parameters, the digest algorithm is SHA-512 with
none, and the signed attributes are the content type, the message digest and
a CMSAlgorithmProtection (RFC 6211) naming both algorithms. Both halves must
verify; a SignedData with another digest, parameters on either algorithm, or
a CMSAlgorithmProtection naming anything else is refused. ML-DSA-65-ES256
(`1.3.6.1.5.5.7.6.45`) is verified too, which is how the RFC's own example
is checked.

Two places use it, and both only while `keys.postQuantumSigning` is on:

| Where | Signs | Verifies | Turned on by |
|---|---|---|---|
| Kerberos PKINIT | the KDC's reply | a client's AuthPack | `krb5.pkinitKdcKeyAlgorithm` set to a composite id (off by default) for signing; verifying needs nothing more |
| Passkey attestation evidence | — | an RFC 3161 timestamp token from the configured TSA | `webauthn.attestationEvidenceTsaUrl` and its anchors |

SCEP and EST do not use it: a SCEP reply is encrypted to the requester's
RSA key and signed with this service's RSA key, and EST answers no signed
CMS. A composite key is still refused for a certificate authority, so the
certificates above a composite signer are classical.

## Looking inside a certificate

Every certificate on this page — the Root, each Intermediate and Issuing CA,
everything they certified, the workbench store — and every certificate on
**Server configuration → Cryptography** has a **View details** link. It opens a
dialog over the page, in the same tab, with an **×** at the top and a **Close**
button at the bottom, both of which return you to where you were.

The dialog shows:

* **A summary** — subject, issuer, validity and days left, key, signature
  algorithm, whether it is a CA, its SHA-256 fingerprint, and every place this
  service holds it (the Root is the Root and a SPIFFE trust anchor).
* **The trust chain**, built from the certificates this service holds by
  matching each issuer's name *and* verifying its signature — so a certificate
  whose issuer was replaced shows the broken link instead of a stored chain that
  no longer verifies. Each link says whether its signature verifies, whether its
  issuer may sign certificates (`keyCertSign`), and whether it is in date; the
  path is marked **Trusted** only when it ends at this service's Root CA (or a
  SPIFFE trust anchor this service publishes). Every certificate in the chain
  can be expanded to its own full fields.
* **Every X.509 field**, in RFC 5280's order: version, serial number (hex and
  decimal), the signature algorithm inside the signed part, issuer and subject
  attribute by attribute with their OIDs, both validity bounds with their ASN.1
  time type, the public key's algorithm, parameters, size and bytes, both unique
  identifiers, **every X.509 v3 extension decoded** with its OID and criticality,
  the outer signature algorithm and value, both fingerprints, and the PEM.

Opening a dialog adds `?certificate=<SHA-256>` to
the address, so a dialog can be bookmarked or sent to someone, and **Back**
closes it. Only certificates this service holds in the trust realm you are in
can be opened — a certificate from another realm opens under that realm's
prefix. The same answer is `GET /admin-api/certificates?certificate=<SHA-256>`,
and `GET /admin-api/certificates` lists every certificate with its fingerprint.

## The Certificate Workbench

**Everything above is the hierarchy this service maintains for itself. This is
the other half of the page: the debugger's *PKI / X.509* workflow, on the
server.** Build a certificate authority of any shape and issue the leaf
certificates any of them can sign — TLS server, TLS client for mutual
authentication, code signing, S/MIME, OCSP responder, time stamping, smartcard
logon and Kerberos PKINIT — with every field and every extension exposed.

It is modelled on [that page](https://idptools.com) field for field, over the
same encoder, with the same field names. What differs is where the computation
happens, and that difference decides the shape of everything in it.

| On the debugger's page | Here |
|---|---|
| the profile rewrites the extension boxes as you pick it | **Apply the profile** is a submit, and the form comes back rewritten |
| the cryptographic approach filters the algorithm menus live | the same, in the console's own script, from what the page was drawn with |
| the Copy buttons | a textarea, which selects |
| **Download** builds a Blob in the browser | **Download** asks `/admin-api` for the files, which this service builds, and your browser saves them |
| the key is generated in your browser and never leaves it | the key is generated **here**, because this process holds the CA private keys and a browser must never |

**The form is the state and there is no draft anywhere.** Every field is
re-posted by every button, which is what lets *Apply the profile* rewrite
twenty-two extension boxes with nothing kept between requests — and what lets
*Use this key pair* in the store below load a key without discarding the subject
you have been typing.

### The three columns

**Issue a Certificate** — the profile (fourteen of them), the authority that
signs it, the cryptographic approach, the signature algorithm, a random 128-bit
serial you can edit, and the validity as either a number of years or two
instants. A serial is **refilled after every issue**: one that stayed put would
be re-used by the next certificate the same authority signs, and two
certificates from one issuer sharing a serial are indistinguishable to anything
that revokes, caches or pins by (issuer, serial).

**A realm signs with its own branch**: its Intermediate, its Issuing CA, and any
authority it issued under them or made self-signed. The service Root, and an
authority directly under it, are offered in the default realm. The Root is
imported there too, or from any realm by a service administrator.

**Key Pair** — the algorithm, a PEM/JWK toggle, *Generate a key pair* on its
own, the pair itself, the PKCS#10 request, the alternative key a hybrid
certificate carries, and the export.

**Subject Distinguished Name** — CN, O, OU, L, ST, C, emailAddress, DC, UID and
the DN attribute called serialNumber, then any further `NAME=value` or
`OID=value` lines. It is written **in the order shown**: a Name is an ordered
RDNSequence, and a reordered DN is a different name that chains to nothing.

### The five cryptographic approaches

Not variations on one idea — three different answers to *what do I do about a
validator that has never heard of ML-DSA*, plus the two that do not ask.

| Approach | What the certificate carries |
|---|---|
| **Classical** | RSA, ECDSA, Ed25519 — what a certificate has carried since RFC 5280. |
| **Pure post-quantum** | One key and one signature, both post-quantum: ML-DSA (RFC 9881), SLH-DSA (RFC 9909) and, as a subject key only, ML-KEM (RFC 9935). Anything older than OpenSSL 3.5 refuses the certificate outright, which is the trade. |
| **Composite** | One OID naming an ML-DSA key **and** a traditional key, two signatures inside one `signatureValue` (RFC 10073; all eighteen of its algorithms, the two brainpool ones included). A verifier checks both halves or understands neither. |
| **Hybrid** | A second key and signature in three **non-critical** extensions — `subjectAltPublicKeyInfo` (2.5.29.72), `altSignatureAlgorithm` (2.5.29.73), `altSignatureValue` (2.5.29.74), ITU-T X.509 (2019) clause 9.8 — so a validator that has never heard of them sees an ordinary certificate and accepts it. That is the entire point. |
| **Any** | Every key algorithm this build has, listed together. The Signature Algorithm menu still lists only what the signing key can make (below). |

**The approach narrows both algorithm menus, and issuing holds it.** The Key
Algorithm menu offers only the keys the approach allows, and the Signature
Algorithm menu only the signatures it allows that the signing key can make:
the subject's own key for a self-signed profile, otherwise the issuer's. Both
are redrawn as you change the approach, the key, the issuer or the profile.
A key the approach does not offer is replaced with its first quick one that
signs (ML-DSA under Pure, a composite under Composite), and a signature no
longer offered goes back to *the right one for the signing key*. Issuing
refuses a key or a signature outside the approach (`STS-PKI-0334`,
`STS-PKI-0335`), so a Pure certificate is never signed with RSA or ECDSA.

**A Pure or Composite certificate needs an issuer of the same kind.** An
issuer whose key cannot sign under the approach is marked *cannot sign under
this approach* in Signed By, and the Signature Algorithm menu says why it is
empty. Issue a self-signed root under the approach first, or pick an issuer
built under it. Hybrid signs classically: its post-quantum half is the
alternative signature in the extensions above.

**Why the Signature Algorithm menu can be shorter than the approach.** That
menu is the signature the ISSUER makes, so it lists only what the signing
key can produce. An RSA or ECDSA key cannot make an ML-DSA, SLH-DSA or
composite signature, so even under *Any* an RSA or ECDSA issuer offers only
classical signatures. When the approach allows a post-quantum signature
that the signing key cannot make, a line under the menu says so. It names
the issuer and its key type, and tells you what to change. To get a
post-quantum signature, choose an issuer in Signed By that holds a
post-quantum key (ML-DSA, SLH-DSA or composite ML-DSA), or use a
self-signed profile with a post-quantum Key Algorithm. Under *Classical
only* and *Hybrid* the line never appears, because neither allows a
post-quantum signature.

**SLH-DSA key generation takes seconds.** It and every SLH-DSA signature run
on libuv's thread pool, so the service keeps answering while one is made, but
the button still waits for it. Generate one pair and issue several certificates
from it with *reuse the key pair below*.

### The twenty-two extensions

Every extension RFC 5280 defines, plus the ones in common use that it does not,
plus **anything at all by OID**:

`basicConstraints` · `keyUsage` (all nine bits) · `extendedKeyUsage` (sixteen
purposes and any further OIDs) · `subjectKeyIdentifier` ·
`authorityKeyIdentifier` · `subjectAltName` · `issuerAltName` ·
`cRLDistributionPoints` · `freshestCRL` · `authorityInfoAccess` ·
`subjectInfoAccess` · `certificatePolicies` · `policyMappings` ·
`policyConstraints` · `nameConstraints` · `inhibitAnyPolicy` ·
`privateKeyUsagePeriod` · TLS Feature (RFC 7633) · `id-pkix-ocsp-nocheck` ·
Netscape certificate type · Netscape comment · any other extension

**The `critical` flag is separately settable on most of them**, which is the
point: a validator must reject a certificate carrying a critical extension it
does not understand, so making the wrong one critical is a good way to find out
what your stack actually implements. Four are fixed critical because RFC 5280
says MUST or SHOULD and a box that could clear it would produce a certificate
nothing profiles.

Six of the boxes take one item per line, and each has a grammar:

| Box | A line is |
|---|---|
| subjectAltName, issuerAltName | `dns:` `ip:` `email:` `uri:` `upn:` `krb5:` `rid:` `dirname:` or `othername:<oid>:<base64 DER>` |
| authorityInfoAccess, subjectInfoAccess | `ocsp:<url>`, `caissuers:<url>`, `timestamping:<url>`, `carepository:<url>`, or `<oid>:<url>` |
| certificatePolicies | `<oid>` optionally followed by `\|cps=<uri>` and `\|notice=<text>` |
| policyMappings | `<issuer oid>=<subject oid>` |
| nameConstraints | `permit <name>` or `exclude <name>`. **An IP constraint takes a PREFIX** (`10.0.0.0/8`): a name constraint's `iPAddress` is the address followed by its mask, which is the one place a general name is not simply an address |
| any other extension | `<oid>\|<critical or ->\|<base64 DER of the extension value>` |

**A line one of them cannot read is refused and the message names it.** Nothing
is dropped: a certificate quietly missing a name somebody typed is the worst
outcome available here, because it verifies.

### The certification request nothing here consumes

Tick *generate a CSR* and the PKCS#10 this key pair and subject would have sent
to an external authority is built beside the certificate — from the **same**
inputs, because a request assembled from a second reading of the form would
differ in ways nobody could see.

**Three extensions travel and the rest do not.** A CSR carries what the
requester *asks for*, and `subjectKeyIdentifier` and `authorityKeyIdentifier`
are the issuer's to compute — a requester asserting them is asking a CA to
certify its own arithmetic. So key usage, extended key usage, basic constraints
and `subjectAltName` go in, and nothing else.

### Keys & Certificates

Everything the workbench issues is kept **in the same place as the hierarchy** — this
realm's keystore row, sealed under the same key-encryption key — so there is one
answer to *where does this service keep a private key*. It inherits the mode:
product keeps it, development loses it with the process.

**A private key this service keeps does not come back when a certificate is
issued**: the private key box is empty afterwards, and the answer's `object` says
`hasPrivateKey`. *Use this key pair* puts it back in the box, and export writes it
out. A key you told the service not to keep stays in the box, which is the only
copy there is.

Select a row to export it or to load its key pair back into the form.
*Use this key pair* ticks **reuse the key pair below** itself, because a pair
loaded into the boxes and then silently replaced by a fresh one at the next
issue is the most confusing thing this workbench could do.

**Building the hierarchy does not empty this store, and clearing this store does
not remove the hierarchy.** They are two things in one row, and one button
meaning both would be the worst kind of surprise on a page that holds key
material.

**Clearing *keep the private key in this service*** is the one control that
means something different from the debugger's. There it keeps the key out of the
browser's `localStorage`; here it keeps it out of the keystore row. The
certificate and the public key are stored either way, so the object can be
inspected and used as a trust anchor — and it can never sign again or be
exported.

### Export

PEM, DER, a JWK set or a password-protected PKCS#12, of the selected object or
of whatever is in the key boxes. It is the same export `/admin/keys` uses, so a
`.p12` from here imports identically into keytool, OpenSSL, Windows and macOS.

It needs **Admin Write**, like every other door here that hands over a private
key: reading this console needs Admin Read, and taking a key out of it needs the
other role. A DER export is two files and the private one is sent — this service
will not take a zip dependency to send two, and the public half comes out of the
private one with one `openssl` command.

## Driving it without a browser

Every control has an operation, through the same functions the console calls.

```bash
H="Authorization: Bearer $ADMIN_TOKEN"

# What this realm holds. No private key is ever in the reply.
curl -sk https://localhost:8081/admin-api/pki -H "$H"

curl -sk -X POST https://localhost:8081/admin-api/pki/build -H "$H" \
  -H 'Content-Type: application/json' \
  -d '{"keyAlg":"ec-p384","organisation":"Acme","country":"US",
       "cn_root":"Acme Root","years_root":30}'

curl -sk -X POST https://localhost:8081/admin-api/pki/issue -H "$H" \
  -H 'Content-Type: application/json' \
  -d '{"identifier":"webapp1","days":90}'

curl -sk -X POST https://localhost:8081/admin-api/pki/revoke -H "$H" \
  -H 'Content-Type: application/json' -d '{"identifier":"webapp1"}'

curl -sk -X POST https://localhost:8081/admin-api/pki/clear -H "$H" \
  -H 'Content-Type: application/json' -d '{}'
```

### Not waiting for a slow build

A build makes about fifty signatures. With most key algorithms that is a second
or two. With the slow SLH-DSA parameter sets it is a minute or more, which is
longer than many clients, proxies and load balancers wait. `build`,
`build-scope` and `recertify` therefore take `"async": true`:

```bash
curl -sk -X POST https://localhost:8081/admin-api/pki/build -H "$H" \
  -H 'Content-Type: application/json' \
  -d '{"keyAlg":"slh-dsa-shake-256s","async":true}'
# 201 {"ok":true,"accepted":true,"runId":"m-…","run":"/admin-api/pki/run?run=m-…", …}

curl -sk "https://localhost:8081/admin-api/pki/run?run=m-…" -H "$H"
# {"ok":true,"action":"build","state":"running", …}
# {"ok":true,"action":"build","state":"done","answer":{"ok":true,"chain":{…}}, …}
```

* `state` is `queued`, `running`, `done` or `failed`. Once the act is over,
  `answer` is what the same request without `async` would have answered: a
  refusal is `failed`, with its `errors`.
* The act is a run of the scheduler's job `pki.hierarchy-now`, so it starts at
  the scheduler's next tick (`scheduler.tickS`), and a trust realm runs one at a
  time, in the order they were asked. A second build asked while one runs waits
  for it. With five already waiting, another is refused with 503 and
  `Retry-After`; the same act asked twice while it waits is one run, recorded
  under whoever asked first, and the second answer says `alreadyQueued`.
* A build asked **without** `async` while others wait does not wait for them:
  it runs at once, and the waiting builds then replace what it made.
* **Accept a 200 as well.** Where that job is switched off
  (`scheduler.enabled`, `scheduler.disabledJobs`), the act runs in the request
  and answers as it does without `async`.
* A request that could not succeed, such as a signature algorithm the key cannot
  produce, is refused with 400 and nothing is queued.
* If the node running it stops, another takes the run over after the job's time
  limit, fifteen minutes. A build that had already been kept is not made twice.
* With two-person approval on, `build-scope` is held first. Approving it answers
  200 when the run is **queued**, not when it has run: the approval's
  `outcome.run`, and `result.runId` in the answer, name the run to follow, and
  the run's `requestedVia` names the approval.
* A finished run is kept as long as any other (`scheduler.runHistoryCount`,
  `scheduler.runHistoryHours`), and `GET /admin-api/pki` always has the
  hierarchy as it is. The whole `answer` is kept for an hour, on the ten latest
  runs of a trust realm; after that `answer` says only that the act was done.

The console's Build, Rebuild and Renew buttons do this, and show how the run
stands under the form. Leaving the page does not stop it.

**The workbench has eight of its own, and every one of them takes and returns the
whole form.** That is not an API shaped by a page: `apply-profile` rewrites
twenty-two of its hundred and fifteen fields, and a caller reconstructing that
itself would be a second implementation of what a profile *means*. So the reply
carries `draft` — the form as it should now be — and you post back what came
back. `GET /admin-api/pki` publishes the whole field list as
`workbench.fields`, so the vocabulary is read from the service rather than from
a copy of it here.

```bash
# Fill the form in from a profile. Nothing is issued.
curl -sk -X POST https://localhost:8081/admin-api/pki/apply-profile -H "$H" \
  -H 'Content-Type: application/json' \
  -d '{"pki_profile":"tls-server","pki_pq_mode":"classical"}' > draft.json

# Issue from it: any profile, any issuer in this realm, every extension.
curl -sk -X POST https://localhost:8081/admin-api/pki/issue-certificate \
  -H "$H" -H 'Content-Type: application/json' \
  -d '{"pki_profile":"tls-server","pki_issuer":"tier:issuing",
       "pki_key_alg":"ec-p256","pki_dn_cn":"www.example.test",
       "pki_ext_san":"1","pki_san":"dns:www.example.test\nip:10.0.0.1",
       "pki_ext_ku":"1","pki_ku_digitalSignature":"1",
       "pki_ext_eku":"1","pki_eku_serverAuth":"1","pki_save_keys":"1"}'

# Write one out. `files[].base64` is the bytes; the console's own Download
# button answers with the file itself, because a browser asked for a file.
curl -sk -X POST https://localhost:8081/admin-api/pki/export -H "$H" \
  -H 'Content-Type: application/json' \
  -d '{"objectId":"leaf-…","pki_ks_format":"pkcs12",
       "pki_ks_password":"changeit","pki_ks_include_chain":"1"}'
```

The other four are `generate-keys` and `generate-alt-keys` (a pair into the form
without issuing), `use-key` (a stored pair back into it) and `remove-object` /
`clear-store`. **`clear-store` does not touch the hierarchy and `clear` does not
touch the store**, which is the same rule the two buttons follow.

## Configuration

The `pki.*` settings, in five groups. Three are restart-only (`pki.autoBuild`,
`pki.httpPort` and `pki.signerTrustAnchorsFile`); the rest take effect at runtime.

### The hierarchy

They are **defaults for a form** rather than policy: what a hierarchy was built
with is stored on the hierarchy, so a change here reaches the next build and
never a certificate that exists.

**A hierarchy already persisted keeps the subject it was built with.** The
default organisation became `iya-sts` (it was `sts`) in #1294; that changes
what a NEW hierarchy, and a leaf issued under a tier with no organisation of
its own, carries. To change an existing one, set `pki.organisation` and
rebuild the hierarchy.

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `pki.autoBuild` | `PKI_AUTO_BUILD` | `true` | no (restart) | Build the hierarchy at startup and certify every key this service generates under it. **Restart-only**: a key can only be issued by an authority that exists when the key is made, and the keys are made at startup. Off leaves every generated key uncertified. |
| `pki.keyAlgorithm` | `STS_PKI_KEY_ALGORITHM` | `ec-p384` | yes | The key algorithm a build uses when the form names none. EC P-384 (CNSA 1.0) since 1.2.0; it was RSA 2048 (3072 in product), because the leaf signs a client assertion somebody else's OAuth library has to verify, and every such library reads ES384 too. |
| `pki.signatureAlgorithm` | `STS_PKI_SIGNATURE_ALGORITHM` | *(empty)* | yes | Empty means "the right one for the key algorithm" — see [above](#one-encoder-which-began-as-the-debuggers). `sha1-rsa` and `sha1-ecdsa` are development mode only: product uses the key's default instead and refuses setting either, or a build naming one (#181). |
| `pki.alternativeKeyAlgorithm` | `STS_PKI_ALTERNATIVE_KEY_ALGORITHM` | `none` | yes | The post-quantum key every authority built holds beside its classical one, and signs everything it issues with a second time (ITU-T X.509 clause 9.8) — see [Hybrid authorities](#hybrid-authorities-a-second-post-quantum-key-and-signature-off-by-default). One of `ml-dsa-87` (the recommended value when it is turned on), `ml-dsa-65`, `ml-dsa-44`, `slh-dsa-sha2-256s`, `slh-dsa-sha2-192s`, `slh-dsa-sha2-128s` or `none`. `none`, the default, builds classical-only authorities, because many relying parties refuse a hybrid certificate's size. **Warning:** SLH-DSA costs seconds per certificate issued. |
| `pki.organisation` | `STS_PKI_ORGANISATION` | `iya-sts` | yes | The `O=` every tier and leaf carries, and what the tiers are named after when no common name is given. |
| `pki.leafLifetimeDays` | `STS_PKI_LEAF_LIFETIME_DAYS` | `365` | yes | How long an issued signing certificate is good for, clamped to the Issuing CA's expiry. |
| `pki.rootLifetimeYears` | `STS_PKI_ROOT_LIFETIME_YEARS` | `0` | yes | A new Root CA's lifetime when the build names none; `0` is the profile's twenty years. |
| `pki.intermediateLifetimeYears` | `STS_PKI_INTERMEDIATE_LIFETIME_YEARS` | `0` | yes | A new Intermediate CA's lifetime; `0` is the profile's ten years, clamped to the Root's expiry. |
| `pki.issuingLifetimeYears` | `STS_PKI_ISSUING_LIFETIME_YEARS` | `0` | yes | Each new Issuing CA's lifetime; `0` is the profile's five years, clamped to its Intermediate's expiry. |
| `pki.maxStoredObjects` | `STS_PKI_MAX_STORED_OBJECTS` | `200` | yes | How many objects the Certificate Workbench may keep in one realm; a full store refuses the next one rather than discarding the oldest. |
| `pki.pinnedSigners` | `STS_PKI_PINNED_SIGNERS` | `false` | yes | **Off by default.** On, a key pinned into a `jose` or `xml` slot is the key this realm signs with for that algorithm. **Warning:** you take over its lifecycle — it is never rotated and ends with its certificate. It cannot be turned off while a pinned key is live or pending (`STS-PKI-0215`): unpin first. See [above](#a-pinned-key-pair-as-the-realms-signer-off-by-default). |
| `pki.pinnedSignerLeadMinutes` | `STS_PKI_PINNED_SIGNER_LEAD_MINUTES` | `1440` | yes | How long a pinned signing key is published before it signs. `0` signs at once, which a relying party holding a cached JWKS refuses until it fetches again. |
| `pki.pinnedSignerExpiryWarningDays` | `STS_PKI_PINNED_SIGNER_EXPIRY_WARNING_DAYS` | `30` | yes | How far ahead of a pinned key's certificate expiry `/admin/pki` and the log (`STS-PKI-0212`, `STS-PKI-0213` once expired) warn. |

### Publishing revocation

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `pki.crlLifetimeMinutes` | `PKI_CRL_LIFETIME_MINUTES` | `60` | yes | The gap between `thisUpdate` and `nextUpdate` on every CRL, and the `nextUpdate` of every OCSP answer — short on purpose, so a revocation is seen while testing. |
| `pki.httpPort` | `PKI_HTTP_PORT` | `8082` | no (restart) | The plain-HTTP listener every certificate names for its CRL, OCSP responder and issuer's certificate. `/pki/`, SCEP under `/enroll/scep` and `/healthcheck` only; `0` binds nothing and the addresses then name the main port. |
| `pki.distributionBaseUrl` | `PKI_DISTRIBUTION_BASE_URL` | *(empty)* | yes | The whole base of the http addresses written into certificates, when the service is reached by a name or port it cannot derive. |
| `pki.distributionPort` | `PKI_DISTRIBUTION_PORT` | `0` | yes | The published port of those addresses; `0` means the listener's own. |
| `pki.distributionLdapHost` | `PKI_DISTRIBUTION_LDAP_HOST` | *(empty)* | yes | The host of the `ldap://` CRL address; empty means the first of `tls.hostnames`. |
| `pki.distributionLdapPort` | `PKI_DISTRIBUTION_LDAP_PORT` | `0` | yes | The published port of the `ldap://` address; `0` means `ldap.port`. |
| `pki.publishCrlToDirectory` | `PKI_PUBLISH_CRL_TO_DIRECTORY` | `true` | yes | Write each authority's CRL into the embedded directory under `ou=crl`, so the `ldap://` address resolves; off, the address is still written and fetches nothing. |

A change to an address reaches certificates issued afterwards and never one
that exists.

### Consulting revocation

How a certificate **presented** to this service, or registered and then used,
is checked — see
[Revocation is published, and consulted](#revocation-is-published-and-consulted).

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `pki.revocationCheck` | `STS_PKI_REVOCATION_CHECK` | `auto` | yes | `off`, `soft-fail` (refuse only a revoked certificate) or `hard-fail` (also refuse one whose status could not be established); `auto` is hard-fail in product mode and soft-fail in development. |
| `pki.revocationRequireDistributionPoint` | `STS_PKI_REVOCATION_REQUIRE_DISTRIBUTION_POINT` | `auto` | yes | Under hard-fail, whether a CA-issued foreign certificate that names no CRL and no OCSP responder (and no RFC 9608 `noRevAvail`) is refused. `auto` refuses it in product mode; `on` in both; **`off` accepts certificates nobody can ever revoke**. |
| `pki.revocationFetchTimeoutMs` | `STS_PKI_REVOCATION_FETCH_TIMEOUT_MS` | `3000` | yes | How long a fetch of a foreign CRL may take. |
| `pki.revocationMaxCrlBytes` | `STS_PKI_REVOCATION_MAX_CRL_BYTES` | `1048576` | yes | A distribution point answering more than this is treated as unreachable rather than read into memory. |
| `pki.revocationCrlCacheEntries` | `STS_PKI_REVOCATION_CRL_CACHE_ENTRIES` | `256` | yes | How many verified foreign CRLs, and remembered failures, are cached; the oldest goes first. |
| `pki.revocationCrlMaxAgeS` | `STS_PKI_REVOCATION_CRL_MAX_AGE_S` | `3600` | yes | A cached CRL is used until its own `nextUpdate` or this long after it was fetched, whichever is first. |
| `pki.revocationFailureRetryS` | `STS_PKI_REVOCATION_FAILURE_RETRY_S` | `60` | yes | How long an unreachable or unusable CRL is remembered, so a dead server costs one timeout per window; `0` retries every request. |
| `pki.revocationOcsp` | `STS_PKI_REVOCATION_OCSP` | `first` | yes | Whether a foreign certificate's OCSP responder is asked before the CRL (`first`), only when the CRL gave no answer (`after-crl`), or never (`off`). |
| `pki.revocationOcspMaxAgeS` | `STS_PKI_REVOCATION_OCSP_MAX_AGE_S` | `3600` | yes | How long an OCSP response with no `nextUpdate` is fresh, and the most any response is cached. |
| `pki.revocationOcspRequireNonce` | `STS_PKI_REVOCATION_OCSP_REQUIRE_NONCE` | `false` | yes | Refuse an OCSP response that echoes no nonce; off by default because pre-produced responses cannot carry one. |
| `pki.revocationClockSkewS` | `STS_PKI_REVOCATION_CLOCK_SKEW_S` | `300` | yes | How far a CRL's or OCSP response's `nextUpdate` may be past, or an OCSP `thisUpdate` in the future, before it is refused. |
| `pki.revocationCrlIssuersFile` | `STS_PKI_REVOCATION_CRL_ISSUERS_FILE` | *(empty)* | yes | A PEM file of indirect CRL issuers a distribution point may name in `cRLIssuer`; read again when it changes. |
| `pki.revocationLdap` | `STS_PKI_REVOCATION_LDAP` | `ldaps` | yes | Whether `ldaps:` (verified), also plain `ldap:` (`ldaps-and-ldap`), or no directory address (`off`) is dialled for a CRL or issuer. An address not dialled is not "no address": under hard-fail a certificate whose only list is there is refused (`STS-PKI-0188`). |
| `pki.revocationInternalHosts` | `STS_PKI_REVOCATION_INTERNAL_HOSTS` | *(empty)* | yes | Hosts whose CRL, OCSP or LDAP revocation addresses are dialled and pinned. A private address is dialled and pinned when `security.outboundAllowedHosts` admits it, when only a listed host is dialled (STS-PKI-0326), and a listed host is still refused when it is, or resolves to, a cloud metadata address. A public IP listed here is dialled and pinned. One named only in `security.outboundAllowedHosts` is dialled and pinned in product, and one named in neither is refused. |
| `pki.revocationLdapCaFile` | `STS_PKI_REVOCATION_LDAP_CA_FILE` | *(empty)* | yes | A PEM file of CA certificates an `ldaps` directory's certificate may chain to, beside node's own CA store. |
| `pki.revocationHttpsCaFile` | `STS_PKI_REVOCATION_HTTPS_CA_FILE` | *(empty)* | yes | A PEM file of CA certificates an https CRL distribution point's or OCSP responder's certificate may chain to, beside node's own CA store (#201). |
| `pki.revocationLdapDirectory` | `STS_PKI_REVOCATION_LDAP_DIRECTORY` | *(empty)* | yes | The directory (scheme, host, port) a distribution point named relative to its CRL issuer is looked up in; without it such a name is not dialled. |

### Paranoid PKI mode

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `pki.paranoid` | `STS_PKI_PARANOID` | `auto` | yes | [Paranoid PKI mode](#paranoid-pki-mode): `auto` is on in product and off in development; `on` and `off` force it. |
| `pki.paranoid<UseCase>` | `STS_PKI_PARANOID_<USE_CASE>` | `true` | yes | One per [use case](pki-use-cases.md). Off, that use case behaves as it did before this mode existed. |
| `pki.paranoidPolicySigner` | `STS_PKI_PARANOID_POLICY_SIGNER` | `true` | yes | The one row a site forces: while it is on, a policy export's signer chain gets the full checks in every mode, including development. Off, `pki.paranoid` decides, as for every other row. |
| `pki.policyExportAlgorithm` | `STS_PKI_POLICY_EXPORT_ALGORITHM` | `ES384` | yes | The JWS algorithm a [policy export](policies.md#export-and-import) is signed with: RS256, PS256, ES256, ES384, ES512, EdDSA, ML-DSA-44, ML-DSA-65, ML-DSA-87, or one of the seven JOSE composites (ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384, ML-DSA-44-Ed25519, ML-DSA-65-Ed25519 and ML-DSA-87-Ed448), certified under RFC 10073. |
| `pki.signerTrustAnchorsFile` | `STS_PKI_SIGNER_TRUST_ANCHORS_FILE` | *(empty)* | restart | A PEM bundle read into the default realm's [signer truststore](signer-truststore.md) at start; fatal when named and unusable. |
| `pki.pinnedCertificateWarningDays` | `STS_PKI_PINNED_CERTIFICATE_WARNING_DAYS` | `30` | yes | How far ahead of `notAfter` a pinned certificate is marked `expiring`. |

### Self-service and limits

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `pki.personSelfService` | `STS_PKI_PERSON_SELF_SERVICE` | `true` | yes | Whether `/portal/signing-key` offers a person an RFC 7523 or RFC 7522 key pair of their own; off takes away no key already held. |
| `pki.personSelfServicePerIdentity` | `STS_PKI_PERSON_SELF_SERVICE_PER_IDENTITY` | `5` | yes | How often one person may press Generate on `/portal/signing-key` in a `security.rateLimitWindowS` window. |
| `pki.personSelfServicePerAddress` | `STS_PKI_PERSON_SELF_SERVICE_PER_ADDRESS` | `5` | yes | The same limit counted per client address, for everybody behind one NAT or proxy. |
| `pki.personTlsClientCertificateMax` | `STS_PKI_PERSON_TLS_CLIENT_CERTIFICATE_MAX` | `5` | yes | Unexpired TLS client certificates one person may hold from the portal, revoked ones included; past it the portal refuses (`STS-PKI-0170`). |
| `pki.personSigningKeyMax` | `STS_PKI_PERSON_SIGNING_KEY_MAX` | `5` | yes | Unexpired RFC 7523 / RFC 7522 signing key pairs one person may hold, per profile, revoked ones included, except one revoked in the same act that issues its replacement (a remote PEP's `revokePrevious` rotation); past it every door refuses (`STS-PKI-0223`). |
| `pki.applicationTlsClientCertificateMax` | `STS_PKI_APPLICATION_TLS_CLIENT_CERTIFICATE_MAX` | `5` | yes | Unexpired TLS client certificates an administrator may issue one application, revoked ones included; past it the issue is refused (`STS-PKI-0180`). |
| `pki.messageSigningCertificateMax` | `STS_PKI_MESSAGE_SIGNING_CERTIFICATE_MAX` | `5` | yes | Unexpired message-signing certificates (what a WS-Trust requester signs its request with) an administrator may issue one person or one application, revoked ones included; past it the issue is refused (`STS-PKI-0220`). |
| `pki.enrollmentMaxCertificatesPerEntry` | `STS_PKI_ENROLLMENT_MAX_CERTIFICATES_PER_ENTRY` | `20` | yes | Certificates issued over [ACME](acme.md), [EST](est.md) or [SCEP](scep.md) one entry may carry at once; past it a request is refused (`STS-ENROLL-0040`) rather than an older certificate being forgotten. |

### The SSH user CA

The algorithms [OpenSSH user certificates](#openssh-user-certificates) are
signed with, and what a certificate may say. They are per realm and take
effect while the service is running, on **Protocols → SSH user certificates**
(`/admin/ssh-user-ca`), the *SSH user certificates* group. Until #2049 they
were in the *PKI* group on **Protocols → PKI**; their keys, variables and
defaults did not change.

| Setting | Environment variable | Default | Runtime? | What it does |
|---|---|---|---|---|
| `pki.sshUserCaOffered` | `STS_PKI_SSH_USER_CA_OFFERED` | `true` | yes | Whether the user portal offers the SSH tab of Tokens and keys, so a person may ask this realm's SSH user CA for a certificate. On by default. A certificate already issued stays valid until it expires. |
| `pki.sshUserCaAlgorithms` | `STS_PKI_SSH_USER_CA_ALGORITHMS` | `ssh-mldsa-65,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-256,rsa-sha2-512` | yes | Which algorithms the SSH user CA may sign with, in preference order. Each name is a checkbox and an order number. The published `TrustedUserCAKeys` line is the first classical name, or `ssh-ed25519` when the list names only `ssh-mldsa-65`. `ssh-mldsa-65` is a second authority and is left off that line. `ssh-rsa` (SHA-1) is absent. |
| `pki.sshUserCaPqcOnly` | `STS_PKI_SSH_USER_CA_PQC_ONLY` | `false` | yes | A new certificate is signed by the ML-DSA authority only. Stock OpenSSH cannot verify it yet. Without an ML-DSA authority the request is refused (`STS-PKI-0297`). The default published line stays classical; the ML-DSA key is at `?algorithm=ssh-mldsa-65`. Cannot be on while `pki.sshUserCaPqcAlongsideClassical` is on (`STS-PKI-0296`). |
| `pki.sshUserCaPqcAlongsideClassical` | `STS_PKI_SSH_USER_CA_PQC_ALONGSIDE_CLASSICAL` | `false` | yes | A new certificate is issued twice when the ML-DSA authority exists: the classical certificate and an ML-DSA certificate beside it. Cannot be on while `pki.sshUserCaPqcOnly` is on (`STS-PKI-0296`). |
| `pki.sshSoftwareLifetimeSeconds` | `STS_PKI_SSH_SOFTWARE_LIFETIME_SECONDS` | `300` | yes | The longest lifetime, in seconds, an SSH user certificate may be issued with for a key no verified hardware evidence covers: a plain key, or an sk- security key sent without a trusted attestation. The request may ask for less. Five minutes by default. |
| `pki.sshHardwareLifetimeSeconds` | `STS_PKI_SSH_HARDWARE_LIFETIME_SECONDS` | `3600` | yes | The longest lifetime, in seconds, an SSH user certificate may be issued with for a key verified hardware evidence covers: an sk- security key whose attestation verified and is trusted, or a key an attested PIV certificate certifies. The request may ask for less. One hour by default, which is also the most. |
| `pki.personSshCertificateMax` | `STS_PKI_PERSON_SSH_CERTIFICATE_MAX` | `20` | yes | How many unexpired SSH user certificates one person may hold, revoked ones included; an issuance that also makes an ML-DSA certificate counts two. Past it the issuance is refused (`STS-SSHCA-0012`, HTTP 429). |
| `pki.sshUserCertificateExtensions` | `STS_PKI_SSH_USER_CERTIFICATE_EXTENSIONS` | `permit-X11-forwarding,permit-agent-forwarding,permit-port-forwarding,permit-pty,permit-user-rc` | yes | The OpenSSH certificate extensions (PROTOCOL.certkeys) a new SSH user certificate carries, comma-separated. The default is ssh-keygen's own set; a certificate with none lets its holder sign in without a terminal, forwarding or rc file. no-touch-required may be added too. A name OpenSSH does not define is dropped. |
| `pki.sshGroupPrincipals` | `STS_PKI_SSH_GROUP_PRINCIPALS` | *(empty)* | yes | The directory groups whose common names a member may ask for as an SSH certificate principal, comma-separated, each still decided by the access-control policy (resource ssh-user-ca, action issue-ssh-principal). Empty, the default, is none: a certificate names only the person's uid, since a group grants nothing by being a group. A group whose name is a person's uid, or a system account such as root, is refused whatever this says. |

Settings this page discusses that are not `pki.*`: the twelve
`*CertificateHeader` settings ([above](#a-signed-token-names-its-certificate-chain)),
`keys.kidFormat` ([above](#the-kid-can-be-the-keys-thumbprint-instead)) and the
`signing.*` rotation settings
([above](#signing-key-generations-and-the-crypto-metadata-document)). See
[Configuration](configuration.md) for how a value resolves and where it is
changed — `/admin/pki`, or `POST /admin-api/config/set`.

## Design decisions

* **One Root for the service; the realm boundary is the Intermediate.** An
  operator installs one anchor, and a path must still pass through the realm's
  own Intermediate — see [above](#the-root-is-shared-and-the-intermediate-is-not).
* **An Issuing CA per use case.** So one surface can be narrowed or rotated
  without touching the rest, and a relying party that trusts SAML has said
  nothing about OAuth — see [above](#an-issuing-ca-per-use-case).
* **Nothing about key generation changed, and the `kid` does not move.** The
  hierarchy only ever adds a certificate over keys made exactly as before — see
  [above](#nothing-about-key-generation-changed).
* **A branch is built whole, or not at all, and building again replaces.** A
  half-built hierarchy is the state in which a certificate verifies here and
  nowhere else — see [above](#a-branch-is-built-whole-or-not-at-all).
* **The issued leaf is a signing certificate, not a TLS one.** One certificate
  quietly doing both is how a deployment ends up unable to revoke either — see
  [above](#what-issuing-writes-and-what-it-forgets).
* **By default an application's assertion private key is handed once and
  not stored.** `keys.retainApplicationAssertionPrivateKey` keeps the sealed
  copy on the entry. This service keeps no second copy of its own. See
  [above](#what-issuing-writes-and-what-it-forgets).
* **The RFC 7523 and RFC 7522 key pairs are two.** Neither signs for the other
  profile, and taking one off leaves the other working — see
  [SAML assertions](saml-assertions.md#two-key-pairs-one-application).
* **A lifetime is clamped, not refused.** A certificate that would outlive its
  Issuing CA is shortened to the CA's expiry.
* **Revocation addresses are `http://` and `ldap://`, never `https://` or
  `ldaps://`.** A client that checks revocation before trusting a connection
  cannot fetch the answer over that connection, so the plain listener on
  `pki.httpPort` exists — see
  [above](#revocation-is-published-and-consulted).
* **A CRL is per authority, not per realm.** A list is signed by an issuer and
  lists what that issuer minted, so a per-realm list would have no valid
  issuer.
* **Presented and registered certificates are checked for revocation, hard-fail
  in product mode.** `pki.revocationCheck`'s `auto` is soft-fail in
  development and hard-fail in product, because hard-fail is what stops an
  attacker who can block the fetch turning revoked into accepted.
* **The CA private keys follow the mode.** In memory in development, sealed in
  the persistence store in product, in the same place as the signing keys — see
  [above](#where-the-ca-private-keys-live).
* **One encoder.** Every certificate this service issues is built by one
  implementation, which began as the debugger's — see
  [above](#one-encoder-which-began-as-the-debuggers).
* **Keys are made on the server.** Generating keys and issuing certificates are
  things the process holding the CA keys should do, not a browser — see
  [above](#keys-are-made-on-the-server-not-in-your-browser).
* **A limit refuses rather than forgets.** A full object store, a person's or
  an application's certificate cap, and the per-entry enrollment cap each
  refuse the next request instead of discarding something somebody may still
  be using.


## Post-quantum support

**Yes.** The certificate authority can be built with ML-DSA (FIPS 204, RFC
9881) or SLH-DSA (FIPS 205, RFC 9909) keys, or as a hybrid authority whose
certificates carry a second, post-quantum signature (X.509 clause 9.8). It
issues leaves for ML-DSA, SLH-DSA, ML-KEM and the eighteen composite ML-DSA
key types of RFC 10073. A pure post-quantum authority signs its CRLs and OCSP
responses post-quantum; a hybrid one signs them classically. The SSH user
certificate authority signs ML-DSA-65 first (`ssh-mldsa-65`, this service's
own wire name, which stock OpenSSH cannot verify). Policy exports sign with
ML-DSA or any of the seven JOSE composites, and a pinned signer slot may hold
one of them too. A leaf for one of those seven composite key types is
published as an AKP JWK under its JOSE name, since its RFC 10073 octets are
the JOSE composite's; a composite JOSE has no name for (RSA, brainpool,
P-521) is issued with no JWK and refused `STS-PKI-0269` where one is asked
for ([#2685](https://github.com/rcbj/iya-sts/issues/2685)). The defaults
are classical (EC P-384).

**Every algorithm, by name:** [X.509](supported-algorithms.md#x509-certificates), [CMS](supported-algorithms.md#cms), [JOSE](supported-algorithms.md#jose-jws) on [Supported algorithms](supported-algorithms.md). **What a running realm signs with and accepts:** `GET /crypto/metadata` (no sign-in), or **Cryptography → Algorithms, by surface** at `/admin/crypto-metadata`. **Every use case:** [Post-quantum cryptography support](post-quantum.md).

## Related

* [JWT assertions](jwt-assertions.md) and [SAML assertions](saml-assertions.md)
  — what the issued key pairs are for
* [ACME](acme.md), [EST](est.md) and [SCEP](scep.md) — certificate enrollment
  from the realm's Issuing CAs
* [TLS and mutual TLS](tls.md) — the listener certificate and client
  certificates
* [SPIFFE](spiffe.md) — X509-SVIDs from the realm's SPIFFE authority
* [Remote PEP](remote-pep.md)
* [Trust realms](trust-realms.md)
* [Encryption at rest](encryption-at-rest.md)
* [What is not checked](what-is-not-checked.md)
* [Configuration](configuration.md) and [error codes](error-codes.md)
