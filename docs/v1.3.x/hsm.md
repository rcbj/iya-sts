---
title: Keys in a hardware security module
nav_order: 15
---

# Keys in a hardware security module

iya-sts can keep two kinds of key inside a hardware security module (HSM)
through PKCS#11:

* **The key-encryption key** (`keys.kekProvider=pkcs11`). It wraps every data
  encryption key, so every sealed value at rest depends on it. The key is an
  AES-256 object in the HSM. It cannot be extracted, and every wrap and unwrap
  happens inside the HSM.
* **A realm's signing keys** (`keys.signingKeyStore=pkcs11`, off by
  default). The RSA key that signs JWTs, the XML signing key, and the
  elliptic-curve keys are generated in the HSM and cannot be extracted, and
  so are the ML-DSA and SLH-DSA keys where the module offers them. Every
  signature is a PKCS#11 call, made without blocking the event loop.

**The certificate authority's keys go in the same token by default.** Once
`keys.signingKeyToken` names a token and the keystore persists, every new
Root, Intermediate and Issuing CA key is made in it (`pki.caKeysInHsm`,
`auto`). See [The CA keys in a hardware security
module](pki.md#the-ca-keys-in-a-hardware-security-module).

Two modules have been tested: **SoftHSM2** and a fake module in the test
suite. The **YubiHSM 2** settings below come from Yubico's PKCS#11 module, but
**no run against a real YubiHSM 2 has been made yet**.

## What you need

1. **The `pkcs11js` package.** It is a native addon and is not a dependency
   of the service. Build the image with it:

   ```bash
   docker build --build-arg STS_CLOUD_SDKS=pkcs11js -t my-iya-sts .
   ```

   The build installs a compiler for this step only. If the package is
   missing, the service names the package to install and does not start
   (`STS-KEYS-0045`).

2. **The HSM's PKCS#11 module**, added in an image derived from the one
   above:

   ```dockerfile
   FROM my-iya-sts
   USER root
   # SoftHSM2:
   RUN apt-get update && apt-get -y install --no-install-recommends softhsm2 \
    && rm -rf /var/lib/apt/lists/*
   # or the YubiHSM 2: copy yubihsm_pkcs11.so and libyubihsm from Yubico's
   # yubihsm2-sdk for Debian 12, and its yubihsm_pkcs11.conf
   USER sts
   ```

3. **A PIN**, delivered like any other secret and never as a setting's value:
   `keys.pkcs11PinProvider` (`file`, `vault`, `aws`, `gcp` or `azure`) and
   `keys.pkcs11PinRef`. If different tokens have different PINs, store a JSON
   object of PINs keyed by token label, such as `{"sts": "1234", "old": "5678"}`.

## The key-encryption key in the HSM

| Setting | Value |
|---|---|
| `keys.kekProvider` | `pkcs11` |
| `keys.kekRef` | a PKCS#11 URI (RFC 7512) naming the token and the key: `pkcs11:token=sts;object=sts-kek`, or `id=%01%02` for a key id |
| `keys.pkcs11Module` | the module's path |
| `keys.pkcs11PinProvider`, `keys.pkcs11PinRef` | where the PIN is |
| `keys.pkcs11Mechanism` | `auto` (the default) |
| `keys.pkcs11GenerateKey` | `false` (the default): create the key with the HSM's own tool |

**How a data key is wrapped.** With `auto`, the service uses the first
mechanism in this list that the module offers:

| Mechanism | Used by | Binding to the realm and kind of data |
|---|---|---|
| `CKM_AES_GCM` with `C_Encrypt` | SoftHSM2 and most network HSMs | the data key's binding is GCM's additional data, checked by the HSM |
| `CKM_AES_KEY_WRAP_PAD` (RFC 5649) with `C_WrapKey` | modules that offer key wrap but not GCM | a SHA-256 digest of the binding is wrapped with the key, and checked by the service |
| `CKM_YUBICO_AES_CCM_WRAP` with `C_Encrypt` | the YubiHSM 2, whose module offers neither of the others | as for key wrap |

The stored form names its mechanism (`$dekkms$1$pkcs11$<key>$g1.…`, `k1.`,
`y1.`), so a change to `keys.pkcs11Mechanism` affects only new data keys. Data
keys that are already wrapped still unwrap.

**The key must be AES-256 and not extractable.** The service refuses a key
whose `CKA_EXTRACTABLE` is true or that the module does not report
`CKA_EXTRACTABLE` for at all, a key whose `CKA_SENSITIVE` is false, a key of
another size, a missing key, and two objects with one name
(`STS-KEYS-0203`). If you turn on `keys.pkcs11GenerateKey`, the service
makes the key on the first start. Only the front process makes it, never a
request worker. In a cluster, make the key with the HSM's tool instead: two
nodes starting at the same moment would make two keys.

**The other two positions.** `keys.previousKekProvider` and
`keys.cellKekProvider` can also be `pkcs11`. Each position has its own URI in
its location setting (`keys.previousKekRef`, `keys.cellKekRef`). A URI's
`module-path` query attribute names another module for that position only.
To move from one HSM to another, name the new key in `keys.kekRef` and the old
one in `keys.previousKekRef`, then start: every data key is re-wrapped under
the new key. A PKCS#11 key has no versions, so `rotate-kek` is refused for it.
Make a new key and move to it in this way.

## A realm's signing keys in the HSM

| Setting | Value |
|---|---|
| `keys.signingKeyStore` | `pkcs11`, set for the realm (or globally) |
| `keys.signingKeyToken` | the token's URI, such as `pkcs11:token=signing`. Opened in every process at start |
| `keys.pkcs11Module`, `keys.pkcs11PinProvider`, `keys.pkcs11PinRef` | as above |

The setting applies to a key set that is made or rotated after the change. When
the realm's keys are next made, the HSM generates these keys. They are
sensitive and cannot be extracted:

* the RS256 key and the XML signing key (RSA, `pki.keyAlgorithm`'s size);
* the ES256, ES384, ES512 and ES256K keys (P-256, P-384, P-521, secp256k1),
  and the Ed25519 EdDSA key, **if the module can make them**.

A curve key the module cannot make (Ed448 on SoftHSM2 and on the YubiHSM 2)
is made in software. The log records `STS-KEYS-0207` for it.

**The realm's published post-quantum keys are made in the HSM when the
module offers them (#2220).** For each of ML-DSA-44, -65 and -87, PKCS#11
3.2's `CKM_ML_DSA_KEY_PAIR_GEN` and `CKM_ML_DSA`; for SLH-DSA-SHA2-128s and
SLH-DSA-SHAKE-128s, `CKM_SLH_DSA_KEY_PAIR_GEN` and `CKM_SLH_DSA`. A key is
made in the module only when it lists both the generation mechanism and the
signing one (with `CKF_SIGN`, from `C_GetMechanismList` and
`C_GetMechanismInfo`); otherwise that key is made in software, and a
generation the module refuses for want of the mechanism is logged with
`STS-KEYS-0207`. A module without them (SoftHSM 2.6, the YubiHSM 2) leaves
all five in software, as before. A rotation makes the next key the same way.

**Composite keys in the HSM (#2637, off by default).** With
`keys.pkcs11CompositeKeys` on (`STS_KEYS_PKCS11_COMPOSITE_KEYS`, settable per
realm), a realm's ML-DSA-87-ES384 and ML-DSA-65-ES384 keys, and a composite CA
key of those two algorithms, are held as two token keys: an ML-DSA key and an
EC P-384 key. No PKCS#11 mechanism signs a composite, so iya-sts signs each
half in the token and assembles the signature itself, as
draft-ietf-jose-pq-composite-sigs and RFC 10073 define it. Neither private half
leaves the token. The published key (the JWK's AKP `pub`, and a CA
certificate's SubjectPublicKeyInfo) is the ML-DSA public key followed by the
P-384 point. The other five composites stay in software.

The ML-DSA half must sign with the composite's label as its context string
(PKCS#11 3.2's `CK_SIGN_ADDITIONAL_CONTEXT`). The token must offer
`CKM_ML_DSA_KEY_PAIR_GEN`, `CKM_ML_DSA`, P-384 generation and `CKM_ECDSA`, and
the PKCS#11 binding must be able to pass the context. **The binding the image
ships (pkcs11js 2.1.7) cannot, and SoftHSM2 2.6 has no ML-DSA**, so today the
composites are made in software with `STS-KEYS-0291` in the log. iya-sts never
signs the ML-DSA half without its context.

The stored reference names both halves: the algorithm by name, the two
`CKA_ID`s and a fingerprint of the composite public key. A rotation replaces
the whole reference, so a reader sees both old halves or both new ones, never
one of each. A key with a half missing is refused with `STS-KEYS-0292`, and one
whose halves are not a pair (another key's half, another parameter set) with
`STS-KEYS-0293`. If the second half cannot be made, the first is destroyed
(`STS-KEYS-0294`). The console's **Encryption** page
(`/admin/encryption`) and `GET /admin-api/encryption`'s `signingKeys` member
list, for each realm, which keys are in the HSM and which are in software,
key by key.

What does not change: the JWKS, the metadata and the certificates publish the
HSM keys' public halves, and a rotation's next key is also made in the HSM. The
sealed key set in the store holds a reference for each private key (its token
and its `CKA_ID`), never the key. Every process and node opens the token and
signs through its own sessions.

**Limits.**

* The keystore must persist, as it does in product mode. Otherwise every start
  would leave a new set of keys in the token, so the service refuses with
  `STS-KEYS-0206`.
* The realm's signer-group, pinned and credential-signer keys stay in
  software.

**The same keys decrypt.** In iya-sts a realm's RSA signing keys are also its
decryption keys, and its P-256, P-384 and P-521 keys answer ECDH-ES. A partner
that encrypts to the realm's SAML or WS-Trust certificate or to its JWKS uses
these keys. So the HSM makes the RSA keys with `CKA_DECRYPT` and the NIST-curve
keys with `CKA_DERIVE`. They still cannot be extracted. Every decryption with
them is done in the HSM:

| What arrives | The HSM operation |
|---|---|
| A SAML `EncryptedID`, `EncryptedAssertion` in an RFC 7522 grant, or a WS-Trust encrypted request (`rsa-oaep-mgf1p`, `rsa-oaep`) | `CKM_RSA_PKCS_OAEP` with the document's digest, without blocking the event loop |
| A JWE assertion with `RSA-OAEP` or `RSA-OAEP-256` | `CKM_RSA_PKCS_OAEP`, without blocking the event loop |
| A JWE with `ECDH-ES` or `ECDH-ES+A*KW` to an EC key | `CKM_ECDH1_DERIVE`, without blocking the event loop; the Concat KDF runs in the service |

* **RSA PKCS#1 v1.5 (`rsa-1_5`) is never decrypted with a key in the HSM.**
  The service is safe with it only through OpenSSL's implicit rejection, which
  a module does not have. Product mode refuses it anyway.
* **SoftHSM2 2.6 decrypts RSA-OAEP over SHA-1 only.** In product mode
  (`crypto.allowLegacyHashes` off), SoftHSM2 cannot open `rsa-oaep` over
  SHA-256 or `RSA-OAEP-256`, and the service refuses with `STS-KEYS-0207`. The
  YubiHSM 2's module offers OAEP over SHA-1, SHA-256, SHA-384 and SHA-512.
* **Keys made by an earlier build of this feature** carry only `CKA_SIGN`.
  The service does not try to add `CKA_DECRYPT` to an existing object: most
  modules do not allow it. A decryption with such a key is refused with
  `STS-KEYS-0208`, and the message says to rotate:
  `POST /admin-api/keys/rotate` or the `signing.rotate-now` job makes new keys
  that can decrypt. Until then, documents encrypted to that key do not open.

**The event loop is never held.** Every operation with a realm's key in the
HSM is an asynchronous PKCS#11 call (`C_SignAsync`, `C_DecryptAsync`,
`C_DeriveKeyAsync`), and the service waits for it without blocking the event
loop, in the front process and in every request worker. That covers every
place a realm key is used:

* **Signatures:** access, refresh and ID tokens, signed UserInfo responses,
  logout tokens, request objects, introspection and JARM responses, signed
  metadata (OAuth, OpenID, SAML, WS-Federation, the cryptographic metadata
  document), software statements, FAPI client assertions, Security Event
  Tokens, GNAP access tokens, OpenID4VP request objects, SAML 2.0 and SAML
  1.1 assertions and responses, SAML logout messages and their
  HTTP-Redirect signatures, WS-Trust tokens (SAML and JWT), WS-Federation
  sign-in responses, AuthnRequests sent to a federation partner, and the
  self-signed certificate made over each RSA key when a key set is created
  or rotated.
* **Decryptions:** SAML `EncryptedID` and `EncryptedAssertion`, a WS-Trust
  encrypted request, and a JWE to the realm's RSA or EC keys.

For an XML signature, the service canonicalizes the `SignedInfo` itself,
signs it in the HSM asynchronously, and writes the `SignatureValue` into the
document. A key in software is signed exactly as before.

`keys.pkcs11SynchronousSign` is the opt-in to **blocking** calls, and it is
off by default. Off, no blocking call is made: a module that offers no
asynchronous call for an operation is refused with `STS-KEYS-0209` rather
than waited for. On, such a module calls `C_Sign`, `C_Decrypt` or
`C_DeriveKey`, and the event loop waits for the token while it does.
SoftHSM2 and Yubico's module both offer the asynchronous calls through
`pkcs11js`.

The calls `pkcs11js` has no asynchronous form for are not made on the event
loop either. Opening and logging in a session, finding a key's handle after
an outage, reading a new key's public half, the `C_SignInit` /
`C_DecryptInit` / `C_EncryptInit` that starts each operation, the session
object of an `aes-key-wrap-pad` wrap, and initialising the module again
after a lost device are made by a **control thread**: one small thread per
loaded module, in each process and request worker that uses it, started at
its first call and idle otherwise. PKCS#11 sessions belong to the process,
so the session that thread opens is the one the asynchronous call then runs
on. If that thread fails, the calls waiting on it are refused with
`STS-KEYS-0211` and the next call starts a new one.

What still runs on the event loop is the start (the first session, the slot
and the mechanism list are read before the service listens) and the
blocking calls `keys.pkcs11SynchronousSign` opts in to. A realm's keys are
found on the token off the event loop before they are used: every stored key
when a process or request worker starts, and a realm's keys before the first
request that reads them. A key adopted after that (a rotation made on another
node) is found in place, once, the first time it is used. A blocking call uses
an idle session or one extra session the token keeps for blocking calls, so
a token never has more than `keys.pkcs11Sessions` + 1 sessions open.

**Latency.** These figures are from SoftHSM2 on a laptop with two cores:

| Operation | Time each |
|---|---|
| RS256 (RSA 2048) signature, synchronous (setting on) | about 0.7–0.95 ms (0.47 ms in software) |
| RS256 signature, 200 at a time without blocking the event loop | about 0.32 ms each |
| ES256 signature, synchronous (setting on) | about 0.05–0.07 ms |
| ES256, 200 at a time without blocking the event loop | about 0.05 ms each |
| SAML assertion signature (RSA), synchronous (setting on) | about 1.2 ms |
| SAML assertion signature (RSA), 50 at a time without blocking | about 0.52 ms each |
| XML RSA-OAEP decryption, synchronous (setting on) | about 0.2 ms |
| XML RSA-OAEP decryption, 50 at a time without blocking | about 0.25 ms each |

While those ran off the event loop, its longest gap was 17 ms: the
canonicalization and the bookkeeping of 200 operations started together, not
the token.

A YubiHSM 2 is much slower: Yubico's published figures are tens of
milliseconds for ECDSA P-256 and hundreds for RSA-2048. Off the event loop
that is latency for the one request, not a stall for every request, but it
still holds a thread of libuv's pool (below). A realm that signs a high
volume of tokens with a YubiHSM 2 should sign them with an EC key
(`keys.signingAlgorithms`).

## Sessions, workers and outages

* Each process and request worker opens its own sessions, at most
  `keys.pkcs11Sessions` (4) for each token, plus one for blocking calls if
  one is made. Sessions are opened when an operation needs one, not at start.
  One session runs one operation at a time. A YubiHSM 2 has 16 sessions in
  total across every process on every node, so keep sessions × processes ×
  nodes below 16.
* **libuv's thread pool.** An asynchronous PKCS#11 call runs on libuv's
  thread pool, which a process shares between its front thread, its request
  workers, password hashing (scrypt) and post-quantum signing. A call holds
  a pool thread for as long as the token takes, so a process can have
  `keys.pkcs11Sessions` × (1 + `workers.requestCount` +
  `workers.surfaceCount`) of them running at once. When that reaches
  `UV_THREADPOOL_SIZE` (node's default is 4; the compose stack sets 32), the
  service logs `STS-KEYS-0210` at start with the size to set: a slow token
  could otherwise hold every pool thread while sign-ins wait to hash a
  password. The event loop is not blocked either way.
* If `yubihsm-connector` restarts, or the device goes away, every session is
  lost. The next operation opens a new session, logs in again and tries once
  more. No timer is involved. An operation that still fails is refused with
  `STS-KEYS-0201`, and the service keeps running. If a data key cannot be
  unwrapped at start, the start stops.
* When the module itself must be initialised again (a device error, or the
  module saying it is not initialised), it is done once for every token on
  that module, after the operations using its sessions finish. Operations
  that arrive meanwhile wait for it. A blocking call that meets this is
  refused with `STS-KEYS-0212`, and the module is initialised again without
  blocking.
* A module is shared by every thread of a process (the front and each
  request worker), and finalizing it ends every thread's sessions. So
  reconnecting is one at a time for the whole process: when several threads
  meet the same outage at once, one initialises the module again and the
  others wait for it and then use the module it reconnected, so none of them
  loses its retry. A thread that has held that turn for more than 30 seconds
  (one that stopped while reconnecting) is taken over, logged as
  `STS-KEYS-0213`. A blocking call waits at most 2 seconds for another
  thread's reconnect and is then refused with `STS-KEYS-0212`.
* The other codes: `STS-KEYS-0202` (the module or token cannot be used),
  `STS-KEYS-0203` (the key), `STS-KEYS-0204` (no mechanism), `STS-KEYS-0205`
  (the URI or PIN), `STS-KEYS-0206` (a key in the HSM was asked to do
  something it cannot do, or cannot be reached), `STS-KEYS-0207` (the module
  cannot make a key of that kind, or cannot decrypt with that digest),
  `STS-KEYS-0208` (a key made before the HSM keys could decrypt),
  `STS-KEYS-0209` (a blocking call, by a module with no asynchronous call,
  while `keys.pkcs11SynchronousSign` is off), `STS-KEYS-0210` (libuv's
  thread pool is smaller than the PKCS#11 calls that can run at once),
  `STS-KEYS-0211` (the control thread failed), `STS-KEYS-0212` (a blocking
  call while the module is initialised again). See
  [Error codes](error-codes.md).

## SoftHSM2

```bash
softhsm2-util --init-token --free --label sts --so-pin 5678 --pin 1234
pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --login --pin 1234 \
  --keygen --key-type AES:32 --label sts-kek --id 01 \
  --sensitive --extractable=false   # pkcs11-tool 0.23+; or keys.pkcs11GenerateKey
```

Set `keys.pkcs11Module=/usr/lib/softhsm/libsofthsm2.so`,
`keys.kekRef=pkcs11:token=sts;object=sts-kek`, and a PIN file holding `1234`.
SoftHSM2 keeps its tokens in the directory that `SOFTHSM2_CONF` names, which
must be a volume that outlives the container.

## Removing old key objects

A token with a small object limit fills over time: a YubiHSM 2 holds about 256
objects. When it is full, no new key can be made and the build or rotation
fails. A re-keyed CA, a reissued Issuing CA, a rebuilt branch, a replaced
Root and a deleted realm each leave the old CA key pair in the token, and a
rotated realm signing key leaves its pair too.

### Superseded CA keys are destroyed for you

The daily `pki.hsm-key-destroy` job destroys a **certificate authority** key
in the token once nothing needs it (#2354):

* **no CA holds it any more.** The job asks every CA this service holds, at
  every run and again just before it destroys anything. A key a CA holds is
  never destroyed (`STS-PKI-0332`). A re-key that is waiting for a second
  administrator's approval has not replaced anything yet, so the key it would
  replace is still held;
* **the grace period has passed** since the job first found the key held by
  no CA: `pki.hsmKeyDestroyGraceDays`, 30 days by default;
* **the last certificate over the key has expired.** Nothing a CA signs
  outlives the CA's own certificate, so this is when no certificate the key
  signed is still inside its validity, and no CRL or OCSP answer can still be
  asked of it.

It destroys both halves of the pair, and both pairs of a composite key, and
records each destruction in the audit log (`pki.ca.hsm-key-destroy`). A key it
could not destroy is kept and tried again at the next run (`STS-PKI-0331`).
Destruction cannot be undone. Set `pki.hsmKeyDestroyGraceDays` to `0` to keep
every superseded key in the token, as before.

The PKI page (*Superseded CA keys still in the HSM*) and `GET /admin-api/pki`
(`tree.caKeys.pendingDestruction`) list the keys waiting to be destroyed, each
with its object label, when it was superseded, when its certificate expires
and the day it may be destroyed.

The job knows only the CA keys this service made, from the build that made
them or from its first run while a CA held them. It never touches a realm's
signing keys, an imported CA's key, or an object it did not make. A CA key
superseded before you upgraded to a version with this job is not known to it;
remove that one yourself.

### Removing a key yourself

Remove a pair only when nothing it signed is still in use, such as an
unexpired certificate or CRL. A CA key's label is
`sts-ca-<scope>-<tier>[-<use case>]`, and a realm signing key's is
`sts-<realm>-<what>`. Both halves of a pair share one `CKA_ID`. A composite
key is two pairs, labelled `-ml` and `-ec`; remove both. `GET
/admin-api/pki` (`tree.caKeys`) lists the CAs whose keys are in use.

```bash
# List the key objects with their labels and ids.
pkcs11-tool --module "$MODULE" --token-label signing --login -O
# Delete one pair: its private and its public half, by id.
pkcs11-tool --module "$MODULE" --token-label signing --login \
  --delete-object --type privkey --id <hex id>
pkcs11-tool --module "$MODULE" --token-label signing --login \
  --delete-object --type pubkey --id <hex id>
```

On a YubiHSM 2, `yubihsm-shell`'s `list objects` and `delete` do the same.

## YubiHSM 2

1. Run **`yubihsm-connector`** where it can reach the device, and point the
   module at it in `yubihsm_pkcs11.conf` (`connector = http://127.0.0.1:12345`).
   Set `YUBIHSM_PKCS11_CONF` to that file's path in the service's environment.
2. Create an authentication key for the service with only the capabilities it
   needs: `wrap-data` and `unwrap-data` for the key-encryption key, plus
   `sign-pkcs`, `sign-pss`, `sign-ecdsa`, `sign-eddsa`, `decrypt-oaep`,
   `derive-ecdh` and `generate-asymmetric-key` for signing keys.
3. Create the key-encryption key as a **wrap key** with `yubihsm-shell`, for
   example
   `generate wrapkey 0 0 sts-kek 1 wrap-data,unwrap-data none aes256-ccm-wrap`.
   The service wraps with `CKM_YUBICO_AES_CCM_WRAP`.
4. The **PIN** is the authentication key's id as four hex digits, followed by
   its password: `0001password` for key 1. Deliver it through
   `keys.pkcs11PinProvider`.
5. `keys.pkcs11Module=/usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so`
   (the path of Yubico's Debian package), and
   `keys.kekRef=pkcs11:token=YubiHSM;object=sts-kek`. The YubiHSM's token label
   is `YubiHSM` unless your configuration changes it. Add `serial=` to the URI
   if more than one device is connected.

### The YubiHSM Auth applet on a YubiKey

A YubiKey's **YubiHSM Auth** applet stores the credentials for opening a
session to a YubiHSM 2. Operators use it with `yubihsm-shell` and
`yubihsm-auth` to administer the HSM without keeping the authentication
key's password on their computer.

**iya-sts does not use it and does not verify it.** It is a credential between
an operator's tools and the HSM. It is not something a person presents to an
identity service, and no protocol that iya-sts speaks carries it. The service
reaches the HSM with its own authentication key, whose PIN is delivered as a
secret. Use the applet for your administrators' sessions: creating the
service's authentication key and its keys, and rotating them.
