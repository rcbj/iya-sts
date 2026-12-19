# common/crypto_impl/

**`algorithm_registry.js` (#1368, phase 1) is the one exception to "an engine"
here**: it signs nothing. It is every signature algorithm once, with its
spelling on every surface, and `JWS_ALGS`, `COSE_SIGNATURE_ALGS`,
`XML_SIGNATURE_METHODS`, the PKI ids in `config.js` and the rest are views of
it, each keeping its name, shape, members and order. **Add an algorithm there,
in both `ROWS` and `RECORDED`**; `tests/algorithm_registry.js` fails on one
without the other, and pins each view's bytes against the tree before the
registry existed. `ROWS` is preference order, what a console draws; `RECORDED`
is what each surface does today, which is what an empty setting means. They are
different on purpose, because post-quantum signing is on by default and
preference order would otherwise move every default signature to ML-DSA. The
file's header argues the rest, including why each COSE consumer keeps its own
set. `pq_jose.js`, `x509.js` and `xmldsig.js` keep their own tables because they
run on them; the same test holds them equal.

**EVERY FILE IN THIS DIRECTORY IS THIS SERVICE'S OWN SINCE #1280
(2026-11-02).** They began as byte-identical copies of the parent project's
(`../id-proto-debugger`) and stopped being copies in three steps:
`pqc.js`, `pqc_x509.js` and `xmldsig.js` on #363 (rcbj: "this is its own
project that has different requirements"), `bbs2023.js` with its identity
context on #663, and the other five (`x509.js`, `key_material.js`,
`jose_jwe.js`, `crypto_bytes.js`, `symmetric_crypto.js`) on #1280, when rcbj
ended vendoring them altogether. They are edited here, carry this
repository's SPDX lines, follow its rules (`tests/error_codes.js` and
`tests/no_periodic_timers.js` scan them), and are NOT re-synced from the
parent in either direction. The one exception is the two W3C contexts in
`contexts/`, which are W3C's documents and stay byte for byte (`REUSE.toml`
names their licence).

**What the copies were for is still true of the code**, and is the reason to
be careful here rather than a rule against editing: most of these files are
the far end of an exchange with the debugger, and a change that the
debugger's own code does not share shows up as a signature that does not
verify rather than as a diff. The parent's byte-compare and cross-suite tests
(`tests/krb5_codec_sync.js`, `tests/bbs2023_cryptosuite.js`) are the parent's
business now; nothing here is owed to them.

**`bbs2023.js` and `contexts/iya_identity_v1.json` (#663)**: a credential
this service mints may not carry another project's name, and the parent's
copy signed against `https://idptools.com/contexts/identity/v1`. The identity
context is now `https://iyasec.io/contexts/identity/v1`, its own terms
(`IdentityCredential`, `isOver18`, `isOver21`) under
`https://iyasec.io/contexts/identity#`. A credential issued before #663
named the old context and is refused by both loaders here; there is no
back-compatibility row for it.

`pqc.js` and `pqc_x509.js` rest on `common/pq_native.js` (ML-DSA, SLH-DSA
and ML-KEM on node's OpenSSL) rather than on `@noble/post-quantum`;
`common/CLAUDE.md` argues it.

| File | What it is |
|---|---|
| `x509.js` | Certificate building and parsing. `node-forge`, which `helpers.js` and `tls/tls_server.js` use, **cannot sign with an EC key at all**, and SPIFFE issues P-256. Since 2026-09-10 it also carries PKCS#10 and the post-quantum encodings — see the re-sync below. |
| `pqc.js`, `pqc_x509.js` | The post-quantum algorithms and their ASN.1, which `key_material.js` and `x509.js` rest on, on node's OpenSSL through `common/pq_native.js`. **They are NOT what signs a JWS here** — that is `common/pq_jose.js`, deliberately independent, and the section at the foot of this file argues the difference. |
| `symmetric_crypto.js` | The AES paths `jose_jwe.js` rests on. |
| `key_material.js` | Key generation and JWK/PEM conversion. What `x509.js` rests on. |
| `jose_jwe.js` | JWE, for the same reason. |
| `pkcs11.js` | **This service's own (#1955 P8).** The PKCS#11 engine: a token's session pool, the three wrapping mechanisms and their versioned stored forms, key-pair generation, `C_SignAsync`, and RSA-OAEP / ECDH asked asynchronously through `C_DecryptAsync` / `C_DeriveKeyAsync`. A blocking `C_Sign`, `C_Decrypt` or `C_DeriveKey` (asked synchronously, or by a module with no asynchronous call) runs only while `keys.pkcs11SynchronousSign` is on; otherwise `STS-KEYS-0209` before the Init call. Since the P8 follow-up (2026-11-23, rcbj: "I do not want this activity to block the main event loop") every service door reaches the asynchronous calls (`crypto.js`'s `…OffLoop()` twins), so off is never a refusal there. The calls pkcs11js has no asynchronous form for (sessions, logins, searches, attribute reads, every `C_*Init`, the `k1` wrap's object, re-initialisation) are made by the module's control thread, `pkcs11_thread.js`; a re-initialisation is made once per module for every token on it, after its operations drain, and once per PROCESS for every thread that met the outage at the same moment (a lock and a generation in a SharedArrayBuffer every Worker inherits through `setEnvironmentData()`; the threads that waited adopt the result), and announced to the process's other threads on a BroadcastChannel so they drop their idle sessions early. `keyPairAsync()` finds a key off the loop for `crypto.resolveHsmKeysAsync()`. Takes the binding (`pkcs11js` or a test's fake) from its caller and requires none; reached only through `crypto.js` section 19 (`common/CLAUDE.md`, *Keys in a hardware security module*). |
| `pkcs11_thread.js` | **This service's own (#1955 P8 follow-up).** A PKCS#11 module's control thread, started by `pkcs11.js`'s `Pkcs11Control`: it loads the binding again from the file its caller loaded it from and answers `{ id, op, args }` with `pkcs11.js`'s own `CONTROL_OPS`, so the two cannot disagree. Every failure is an answer, never an exception out of the thread. |
| `crypto_bytes.js` | The byte-level helpers those three rest on. |
| `door_kek.js` | **THE KEY-ENCRYPTION KEY'S DOOR (#2647 P4, 2026-12-11).** Every call a remote key service or a PKCS#11 token makes for `common/secrets.js`: it LOADS `@aws-sdk/client-kms`, `@google-cloud/kms`, `@azure/keyvault-keys`, node-vault and `pkcs11js` (lazily, through the test loader `secrets.setSdkLoader()` forwards, as `secrets.js` did), builds the KMS and Key Vault clients, and makes every Transit request, every KMS and Key Vault command (wrap, unwrap, the key's description, its rotation and rotation facts) and the token's key search, mechanism choice, wrap, unwrap, key facts and close. `crypto.js` names its functions (`kek…`, `closePkcs11Token`) in its exports and is the only file that requires it. **`secrets.js` keeps what is not cryptography**: the providers, the configuration, the credentials (`@azure/identity`), the timeouts and retries (handed in built, or as `gcpLimits()`), the KV reads and the login on the node-vault client the door built — one client, because a re-login's token must serve the KV store and Transit alike — the answer checks with their codes, the stored form, the token cache and the PIN, and so the `setPkcs11KeyResolver()` slot. It holds what the door answers as handles and calls no method of them. Requires bunyan and nothing else. |
| `door_kerberos.js` | **This service's own (#2647 P2, 2026-12-11).** The door through which `crypto.js` reaches the Kerberos engine, `../../kerberos/krb5_crypto.js` (and under it `krb5_primitives.js`), which nothing else in the service requires since. Shaped by OPERATION — `krb5Encrypt`, `krb5Decrypt`, `krb5Checksum`, `krb5VerifyChecksum`, `krb5StringToKey`, `krb5RandomKey`, `krb5RandomBytes`, each taking the etype number — plus a frozen, method-less description of an etype (`krb5Etype`), its name, whether it is performed, and the tables. **It never hands out the engine's etype object**, whose methods perform the cryptography. Each operation is a plain function returning the engine's own promise, so an unknown etype still throws synchronously where `etypeById()` did. Requires bunyan and the engine; the engine requires bunyan and `kerberos/krb5_bytes.js`, so `crypto.js` stays a leaf. `kerberos/CLAUDE.md` has the call sites' side. |
| `bbs2023.js` | The BBS primitives (Sign, Verify, ProofGen, ProofVerify) behind `bbs-2023`, the BLS12-381 G2 Multikey, and, read only, the pre-1.1 private format. The W3C cryptosuite itself is `oid4vc/vc_bbs.ts` since #1878. |
| `xmldsig.js` | **XML Signature and XML Encryption, and since 2026-08-27 the signer behind every signed document this service emits.** It is not a library somebody found — it is the OTHER END of most of these exchanges: the debugger signs, verifies, encrypts and decrypts with this exact file on its WS-Trust, SAML and Digital Signature pages. Both ends of a SAML exchange now canonicalize with the same code, which matters because a disagreement about c14n is invisible until it is a signature that verifies on one side and not the other. |
| `openpgp_engine.js` | **openpgp.js, wrapped (#1955 P6, rcbj's D3)**: read ONE public key (never a secret one), describe it, verify a cleartext signature by a signing-capable key of it (exactly one signature, the signer and creation time taken from the one that verified), encrypt to it; `describeKey()` lists every key of it that would sign or be encrypted to, so the policy judges them all. `openpgp_pqc.js` (RFC 9980) believes a binding, a revocation (0x20, 0x28, 0x30), key flags or an expiry only from a signature the primary key verifiably made, and `encryptTo()` encrypts only to the subkey `readPublicKey()` chose, never to the first one of an encryption algorithm. Every call gets the engine's own openpgp.js config, so nothing changes or depends on the library's globals — a promise this row made and no call kept until 2026-12-02: `config()` is one frozen object, the library's defaults written out with `minRSABits` 3072 (`crypto.js`'s `OPENPGP_MIN_RSA_BITS`), SHA-1 refused in a message signature, no compression, no version line, and it is passed to every `readKeys()`, `verify()`, `encrypt()`, `generateSessionKey()`, `encryptSessionKey()`, `readMessage()`, `readCleartextMessage()`, `armor()` and key method; `describeKey()` alone reads with no RSA floor, so the realm's rule judges every RSA key (`tests/openpgp_engine_config.js`). `openpgp_pqc.js`'s `verifyCleartext()` reads the stored key again at the instant it is asked (revoked, expired, its flags, created by then), as the classical path asks openpgp.js for a key valid then, and a malformed composite key or signature is one that does not verify, never `unavailable`, which is kept for a runtime with no ML-DSA or SLH-DSA (`tests/openpgp_pqc.js` 11, 12). The library is loaded at the first call. The policy — the algorithm allow list, the challenge, freshness, S/MIME — is `common/crypto.js` section 19, the only file that requires this one (`tests/crypto_centralised.js` refuses `openpgp` anywhere else). |
| `door_pki.js` | **THE PKI'S DOOR, AND RULE 4's (#2647 P3, 2026-12-11).** `crypto.js` requires it (one line, after `pkcs11.js`) and exports everything in it, so `common/pki.js`, `pki_revocation.js` and `pki_authoring.ts` require no engine: `x509…()` are `x509.js`'s functions, `keyMaterial…()` `key_material.js`'s, `pqcX509…()` and `pqc…()` the post-quantum encodings', and `X509_*`, `KEY_MATERIAL_KEY_ALGS`, `PQC_X509_COMPOSITE_ALGS` and `PQC_SIGNATURE_ALGS` their tables (the same objects). Each forwarder calls the same engine function with the same arguments and returns what it returns, unawaited. The rest are the methods of a cryptographic object a feature module may no longer call itself: a KeyObject's `export()` (`exportSpkiPem()`, `exportSpkiDer()`, `exportJwk()`, `exportPkcs8Pem()`, `exportPem()`, `exportSecretKey()`), `X509Certificate.checkPrivateKey()` (`certificateHoldsPrivateKey()`), and pkijs's CRL, OCSP and PKCS#10 `sign()`/`verify()` (`pkijs…()`). Requires the four engines, bunyan and `config`. `tests/crypto_object_methods.js` holds the callers to it. |
| `crypto_inventory.js` | **THE CRYPTOGRAPHIC INVENTORY (ASVS 5.0.0 11.1.3, 2026-11-30)**, a table like `algorithm_registry.js` and the second exception to "an engine": every purpose (`ENTRIES`), every function that calls node's crypto, Web Crypto or one of `kerberos/krb5_primitives.js`'s hand-written MD4, MD5, HMAC-MD5 and RC4 with its call counts (`SITES`, `file#function`), every engine required from outside the engine layer (`ENGINE_USES`), every package a service file loads classified by what it does with cryptography (`LIBRARIES`), and every file outside `crypto.js` and this directory that holds any, with where it stands against #453's rule (`OUTSIDE`). Nothing in the service requires it. `tests/crypto_algorithm_inventory.js` holds it to `tests/tools/crypto_discovery.js`'s parse of every service source file IN BOTH DIRECTIONS, counts included, so **a new call of node's crypto anywhere — this directory and `crypto.js` included — owes a row here, and a removed one owes the row's removal**. `node common/crypto_impl/crypto_inventory.js --docs` regenerates `docs/v1.2.x/crypto-inventory.md` between its markers; the test fails when the page differs. |
| `biscuit/` | **THIS SERVICE'S OWN BISCUIT V3 ENGINE, IN C (#2413, ASVS 5.0.0 11.2.1).** The GNAP `biscuit` token format's wire format, signature chain, Datalog text parser and printer, authorizer (facts, rules to a fixpoint, origins and scopes, checks, policies, queries, every expression operator, closures, run limits: a time budget read on every expression operation and once more before anything answers, and an operation budget, `max_ops`, that does not depend on the clock) and `.matches()` (a Pike VM, linear time), written from the specification, built by `build-native.sh` as the N-API addon `biscuit.node` in an image build only — hardened (full RELRO, BIND_NOW so every OpenSSL symbol resolves when it loads, stripped, only the N-API entry point exported), and an image build without it FAILS; the product image carries the addon and none of this directory's sources, `fuzz/` or `test/` (the `Dockerfile` removes them and checks). Its signatures are OpenSSL's (EVP Ed25519, ECDSA P-256 with SHA-256) and it links no libcrypto: the symbols resolve against the node binary, the same OpenSSL `crypto.js` uses. `bsc.h` states the three rules every file keeps (one capped arena per call, bounds-checked reads, a depth limit on every recursion); `test/` and `fuzz/` are the tests' own (`tests/biscuit_native_*.js`). Reached only through `crypto.js` (`biscuitMint()`, `biscuitAuthorize()`, `biscuitAttenuate()`, whose contracts did not change when the format switched over in #2413's phase 3; the secret key reaches the addon as raw bytes and is cleansed on both sides), which `tests/crypto_centralised.js` holds; `@biscuit-auth/biscuit-wasm` is a test-only oracle (`tests/tools/biscuit_oracle.js`, the tests' npm package) and is not in the service image. A missing addon refuses every biscuit (`STS-GNAP-0321`) and nothing else. |
| `door_keys.js` | **This service's own (#2647 P1, 2026-12-11; rcbj: "Everything passes through the crypto module.").** Not an engine of its own: the door through which `common/crypto.js` hands feature modules what they used to take from the engines themselves — certificate key pairs, key algorithms and keystore exports (`key_material.js`), distinguished names, profiles, EKU OIDs and the inspector's reading (`x509.js`), the post-quantum registry (`pqc_x509.js`), post-quantum JOSE keys and tables (`pq_jose.js`), Kerberos's etype tables (`kerberos/krb5_crypto.js`, P2's engine, read here for its tables), RDF canonicalization (`jsonld`, required at the first call: #348) and a pkijs `SignedData.verify()`. Each function is the same engine call with the same arguments; an engine's promise is handed back unawaited. Required by `crypto.js` beside `pkcs11.js` and exported in the `#2647 P1` block at the top of its `module.exports`. The later phases' doors (`door_kerberos`, `door_pki`, `door_kek`, or their names) sit beside it. `tests/crypto_centralised.js` claims 5 to 8 keep feature modules from reaching past it. |
| `contexts/` | The three JSON-LD contexts `bbs2023.js` reads: the two W3C ones (W3C's, byte for byte) and `iya_identity_v1.json`, this issuer's own since #663. |

**`contexts/` is inside this directory because `bbs2023.js` resolves
`path.join(__dirname, 'contexts')`.** That is the whole reason it moved here in
the 2026-08-23 reorganisation rather than staying at the package root: the
alternative, then, was editing what was still a vendored file.

Nothing in here requires anything of this service outside this directory but
two leaves — `pqc.js` requires `../pq_native`, and `key_material.js`
`../error_codes` (#1280) — which is what made the copies possible, and is
still worth keeping: `x509.js` requires `./jose_jwe`, `./key_material` and
`./pqc_x509`; `jose_jwe.js` requires `./crypto_bytes` and `./symmetric_crypto`;
`key_material.js` requires `./jose_jwe`, `./pqc` and `./pqc_x509`; `pqc_x509.js`
requires `./pqc` and `./crypto_bytes`; `bbs2023.js` requires nothing local at
all, and `xmldsig.js` requires nothing local either — only `bunyan` and
`node-forge`. The reorganisation did not have to touch a single line in this
directory.

**THAT LIST IS WHAT A RE-SYNC HAD TO WALK (until #1280), and the 2026-09-10
one found two files missing from it**: the parent's current `jose_jwe.js` requires
`./symmetric_crypto` and its `key_material.js` requires `./pqc`, neither of
which was here. A copy whose own requires are not satisfied fails at LOAD with
`Cannot find module`, which names a file nobody chose — so copy the file, then
walk what it requires, and repeat until nothing is missing.

The PKI modules are read from `door_pki.js` (for `common/pki.js`,
`pki_revocation.js` and `pki_authoring.ts`, since #2647 P3) and, until
#2647 P1 moves them, `spiffe/spiffe_ca.ts` and the other files
`crypto_inventory.js`'s `ENGINE_USES` lists; `bbs2023.js` from
`common/helpers.js` and the three `oid4vc/` modules that sign; `xmldsig.js` from
`common/crypto.js` and from nothing else.

---

## `algorithm_docs.js`: the registry as a page (#2684)

**`algorithm_docs.js` writes `docs/v1.2.x/supported-algorithms.md` from
`algorithm_registry.js`** (`--docs`), and `tests/supported_algorithms_page.js`
fails when the page and the registry differ. A row added, renamed or given a
new spelling there owes a regeneration in the same commit. The page claims
only what a row claims, that the service has a name for the algorithm on a
surface. Whether a realm signs with it or accepts it is the live
`/crypto/metadata`'s answer. `docs/CLAUDE.md` says why a copy is kept at all.

## `xmldsig.js` NEEDS TWO GLOBALS AND WILL NOT SAY SO

It is the parent project's BROWSER code, where `DOMParser` and `XMLSerializer`
are ambient. Node has neither. `common/crypto.js` installs `@xmldom/xmldom` as
both **before it requires this file**, which is what `api/server.js` does over
there for the same file — so it is the established way to run it server-side
rather than something invented here.

**The ordering is load-bearing and the failure is misleading.** Nothing is
captured at require time, so a `require` that happened first would load
perfectly and then fail on the first signature with `DOMParser is not defined`,
which names neither the file nor the real problem. Require this module only
through `common/crypto.js`.

`genId()` in there also uses `window.crypto` and would throw in node. Nothing
here calls it — `helpers.js` has its own — and it is exported, so do not start.

`kerberos/krb5_spnego.js` and the rest of the Kerberos codec are not here —
they sit beside the KDC they belong to, for the reason `kerberos/CLAUDE.md`
gives, and became this service's own on #1280 too.

---

## The JSON-LD contexts are load-bearing

`bbs2023.js` reads the three files in `contexts/` **at require time, at module
scope**. A missing one is not a degraded feature — the service does not start. They
ship with the service rather than being fetched because Data Integrity signs canonicalized
statements, so a one-byte difference in a context fails every signature later and
looks like a crypto bug.

`bbs2023.js` reads `./contexts` only, since #663. Where the parent puts a
copy of it is the parent's concern: this file is not vendored to it.

---

## THE 2026-09-10 RE-SYNC, AND `pqc.js` — WHICH THIS FILE USED TO SAY WAS NOT HERE

*History, kept because the reasoning still applies to the code: there are no
re-syncs since #1280.*

**Six files were re-copied from the parent on 2026-09-10 and two of them are
new**, for `/admin/pki`'s Certificate Workbench: it needs the
PKCS#10 request and the post-quantum certificate encodings, and the copies here
were a snapshot from before either existed.

| File | What changed |
|---|---|
| `x509.js` | re-copied. It gained `certificationRequest()` (PKCS#10), the X.509 (2019) clause 9.8 alternative-signature machinery, and the post-quantum algorithm identifiers |
| `key_material.js` | re-copied. `KEY_ALGS` is now seven classical entries plus thirty-four generated from `pqc_x509.js`'s registry |
| `jose_jwe.js`, `crypto_bytes.js` | re-copied, because the two above rest on them |
| `symmetric_crypto.js` | **new** — `jose_jwe.js` requires it |
| `pqc.js`, `pqc_x509.js` | **new** — the post-quantum algorithms and their ASN.1 |

**THE DRIFT WAS REAL AND IT IS WHAT THIS DIRECTORY EXISTED TO PREVENT.** Every
one of the four existing copies had fallen behind: 963 differing lines in
`x509.js`, 690 in `jose_jwe.js`, 211 in `key_material.js`, six in
`crypto_bytes.js`. "Byte-identical" was the rule and had stopped being the
state, in the one direction nobody notices — the parent grew and these did not,
so nothing here broke and this service quietly had an older encoder than the
project it is the far end of.

### `pqc.js` IS HERE AND `common/pq_jose.js` IS STILL THIS SERVICE'S OWN

That file's header spends a page on why the debugger's post-quantum JOSE was
NOT vendored: this service exists to be the far end of that code, and the value
of the arrangement is INDEPENDENCE — the mock signs, the debugger reads, and a
misunderstanding they share is one neither can see.

**That argument is about JOSE and it is untouched.** Nothing about signing a JWS
changed: `common/pq_jose.js` is still this service's own reading of the AKP JWK,
the composite message, the key and signature layouts, and the traditional half
of every composite still runs on node's OpenSSL rather than on the curve library
the debugger uses. **`common/worker_pool.js`'s job table still runs that file and
not this one.**

What arrived is a CERTIFICATE ENCODER, and the independence argument does not
reach it for a reason worth stating rather than assuming: **there was no second
implementation of post-quantum X.509 here to lose.** Vendoring `pqc.js` added a
capability; it did not collapse two readings into one. The two are used for
different things by different modules and must stay that way —

* **`common/pq_jose.js`** — JWS. `crypto.js` routes an `alg` to it, the worker
  pool runs it. **The debugger's own reading of the same constructions is what
  it is checked against, and that check is the point of it.**
* **`common/crypto_impl/pqc.js` and `pqc_x509.js`** — the ASN.1 inside a
  certificate, reached only through `key_material.js` and `x509.js`.

**DO NOT WIRE THEM TOGETHER.** Generating a key on the worker pool (which runs
`pq_jose.js`) and handing it to the certificate encoder (which expects
`pqc_x509.js`'s byte layout) is precisely the class of defect the independence
exists to expose, introduced to save a console button a few seconds.
`common/pki_authoring.js`'s header says the same thing from the other end, and
says what it costs instead: an SLH-DSA key generation takes seconds. **Since
#1464 those seconds are on libuv's thread pool**, not this thread:
`pqc_x509.js`'s `generateKeyPair()` and `sign()` call the SAME primitive's
`keygenAsync()` and `signAsync()` (`pq_native.js`), so the independence above is
untouched and only the waiting moved.

**WHAT *DID* CROSS ON 2026-09-13 IS A PUBLIC KEY, AND THE RULE ABOVE STANDS.**
A realm's eleven post-quantum signing keys became leaves of `common/pki.js`'s
hierarchy, which needs their public keys in a certificate. So the AKP JWK
`pq_jose.js` already publishes is written into a SubjectPublicKeyInfo through
`pqc_x509.js` — and that is not the wiring forbidden above, for a reason worth
stating rather than assuming: nothing GENERATED by one reading is handed to the
other to USE. No private key of those eleven reaches `pqc_x509.js`, it
signs with none of them, and the certificate is signed by the Issuing
CA's own key. **The one place the two byte layouts differ** — an ECDSA
composite half's `0x04` — is written out in `pki.js`'s
`pqSubjectPublicKeyPem()` rather than left for either side to assume, and
`tests/pq_key_certification.js` holds the two readings against each other: a
`pq_jose.js` signature must verify under `pqc_x509.js` against the key in the
certificate. That is the independence doing its job at the seam, where before
there was no seam for a disagreement to show at.

### What it cost to install

**`@noble/hashes`, pinned EXACTLY at `1.4.0`; `@noble/curves` is no longer a
dependency of the service (#3042, 2026-12-19).** No service file requires
`@noble/curves` since the composite signatures' classical halves are verified
by OpenSSL (below); `tests/package.json` still pins it at `1.4.0`, because the
tests are now where the second reading lives (`tests/composite_openssl_paths.js`,
`tests/composite_legacy_keys.js`, `tests/secret_ops_openssl.js`). The pins
match the parent's, which are exact for a reason that applies here too: a
second opinion that floats to a different version of the curve library than
the opinion it is being compared with is not a second opinion.
`@noble/hashes` stays for `crypto.js`'s TurboSHAKE, which OpenSSL 3.5 lacks.

**1.4.0 cannot write or read a P-521 ECDSA signature in DER (#445).** Its
codec puts the SEQUENCE length in one byte, and a P-521 Ecdsa-Sig-Value is
always longer than 127 bytes, so the byte it writes is not a length. The
release that fixes the codec is 1.6.0. It is not taken: later 1.x releases
change `sign()`'s nonce, 2.x is ESM-only and drops those subpaths, and the
parent project and the protocol copies in `tests/protocol/` still pin 1.4.0.
`pqc_x509.js` reads the Ecdsa-Sig-Value itself. P-256 and P-384 encodings
are unchanged.

**A COMPOSITE'S CLASSICAL HALF IS MADE, DERIVED AND SIGNED BY NODE'S
OPENSSL (ASVS 5.0.0 11.2.4, 2026-11-30).** The ECDSA (P-256/384/521) and
EdDSA (Ed25519, Ed448) halves were generated, turned into a public key and
signed with `@noble/curves`, whose BigInt arithmetic on the secret scalar
is not constant time; the RSA half was already Web Crypto. `pqc_x509.js`
now builds a KeyObject from the composite's own private half
(`tradPrivateKey()`: SEC 1 for an ECPrivateKey without its publicKey,
RFC 8410 PKCS#8 for an EdDSA key) and asks OpenSSL, on libuv's thread
pool, for the key pair (`generateTradKey()`), the public key
(`tradPublicBytes()`) and the signature (`signTrad()`: ECDSA over the
section's hash as a DER Ecdsa-Sig-Value, `dsaEncoding: 'der'`, so P-521's
long form is OpenSSL's; EdDSA pure). The stored forms are unchanged, so a
key made before signs as it did. **Verifying moved to OpenSSL too on
2026-12-19 (#3042, ASVS 5.0.0 11.2.1)**, after the same strict DER reading
(`verifyEcdsaOnNode()` on every curve, `verifyEddsaOnNode()`), and so did
the composite pre-hash (`HASHES`). The second reading is `@noble/curves` in
the tests: `tests/composite_openssl_paths.js` signs with each and verifies
with the other on fresh keys for every composite.

`@noble/post-quantum` was already a dependency (`common/pq_jose.js`) and its own
nested `@noble/hashes` is unaffected.

**X-WING'S X25519 AND ITS SHA3-256 COMBINER ARE NODE'S OPENSSL (ASVS 5.0.0
11.2.4, 2026-11-30).** `pqc.js` wraps the scalar the draft derives as an RFC
8410 PKCS#8 key and calls `diffieHellman()`, so the multiplication is C, not
noble's BigInt arithmetic; the bytes are unchanged, and
`tests/jwe_pq_kem.js` holds it to the concrete hybrid KEM draft's
MLKEM768-X25519 vectors (X-Wing's) and to `crypto.js`'s HPKE X-Wing both
ways. **The rest followed the same day**: the SHAKE256 expansion of the
seed is node's too, the ML-KEM half takes its seed, and the composite
signatures' and composite KEMs' classical halves (key generation, public
keys, ECDSA/EdDSA signing, ECDH and X25519/X448 agreement) and the KEM
combiner are OpenSSL's (`pqc.js`, *SECRETS ON OPENSSL*). The stored forms
are the bytes they were; an ECDSA half is written with the low `s` (not
because noble asks for it: 1.4.0 sets `lowS: false` for P-256 and P-384,
so it neither wrote nor refused a high one), and it is no longer
deterministic (OpenSSL's random k where noble used RFC 6979).
**The verifying and the pre-hash followed on 2026-12-19 (#3042)**: every
composite signature path, JOSE, COSE, X.509 and OpenPGP, is OpenSSL end to
end (the RSA half is node's Web Crypto, which is OpenSSL too), and
`pqc.js` holds the curve orders for the low `s` itself. One verdict can
differ from the old one, deliberately: an EdDSA signature or key in a
non-canonical encoding, which @noble/curves' default (ZIP-215) accepted and
OpenSSL (RFC 8032) refuses; no RFC 8032 signer writes one.
`crypto_inventory.js`'s `IN_JAVASCRIPT` lists every operation still
computed in JavaScript and why. `openpgp_pqc.js`'s
ephemeral X25519/X448 is OpenSSL's too (`ephemeralShare()`).
`tests/secret_ops_openssl.js`.

**MAIL TO A CLASSICAL X448 KEY (RFC 9580 algorithm 26) IS OPENSSL'S TOO
(rcbj, 2026-11-30).** openpgp.js 6.3.2 makes that ephemeral key with its
bundled `@noble/curves` x448 (its X25519 and NIST ECDH are Web Crypto), so
`openpgp_engine.js`'s `encryptTo()` asks the library which key it would
encrypt to and, for an X448 one, writes the PKESK itself
(`x448Pkesk()`, the key agreement and wrap `openpgp_pqc.js`'s
`x448SessionKey()`) while the library still chooses the session key and
cipher suite (`generateSessionKey()`). v3 PKESK beside SEIPD v1, v6 beside
SEIPD v2, as the library pairs them; the message is read back before it is
armored, and `tests/secret_ops_openssl.js` H decrypts it with openpgp.js.

**AND A v2 SEIPD UNDER OCB IS NODE'S (same day).** openpgp.js's `OCB()`
runs on the table-driven AES of its bundled noble-ciphers (`cbc()` with
`T01`/`T23` tables), keyed with the message key; its GCM and EAX, and a
v1 SEIPD's CFB, are node's already (a probe counting `createCipheriv` and
`subtle` calls showed it). So `encryptTo()` asks `generateSessionKey()`
first, and when the suite is OCB writes the data packet itself
(`ocbSeipd()`: the library's literal data packet, sealed by
`openpgp_pqc.js`'s `encryptSeipd()` at the session key's AES size and the
library's `aeadChunkSizeByte`) beside the library's own
`encryptSessionKey()` PKESK, or `x448Pkesk()`'s. Every other suite is the
library's message as it was. `tests/secret_ops_openssl.js` I.

## `xmldsig.js` READS AND SIGNS HMAC SINCE #658 (2026-11-03)

Four HMAC SignatureMethods (`xmldsig#hmac-sha1`, `xmldsig-more#hmac-sha256`,
`-sha384`, `-sha512`) are in `SIG_METHODS`, family `hmac`, keyKind `secret`,
for a WS-Security signature keyed by a Kerberos token's session key (the
Kerberos Token Profile 1.1 section 3.2). The engine verifies none itself:
`verifyXml()` hands the octets to the caller's `opts.verifier`, which
`common/crypto.js`'s `verifyWsSecurityHmac()` supplies. `signWsSecurity()`
takes the post-quantum path's `opts.signer` / `opts.keyInfoXml` for one. An
X.509 path that meets an HMAC method refuses it at
`verifyXmlSignatureValue()`'s key-type check, because no public key is
`secret`. The rows also appear on `/admin/crypto-metadata`'s XML table.

## XML on node's OpenSSL (#1615, 2026-11-24)

**ASVS 5.0.0 11.2.1 asks for an industry-validated implementation, and
`xmldsig.js` signed every RSA XML Signature, digested every Reference, ran
AES for XML Encryption and computed HKDF in forge's JavaScript**, as
`crypto.js`'s `encryptElement()` ran every SAML assertion's AES. Verification
and key transport had moved already (#65, 2026-10-03). Now every primitive is
node's: `rsaSign()` (PKCS#1 v1.5, and PSS with MGF1 over the same hash and a
digest-length salt), `nodeMd()` (a digest in forge's shape — `create()`,
`algorithm`, `digestLength`, `update(s[, 'utf8'])`, `digest().getBytes()` —
so the binary-string plumbing is unchanged), `contentEncrypt()` /
`contentDecrypt()`, node's HMAC under HKDF, and `selfSignedCertFor()` signing
its TBSCertificate with OpenSSL (`crypto.js`'s `signCertificateNatively()`
arrangement). **forge is left for what is not cryptography**: PEM and
certificate parsing, base64, UTF-8 and binary strings.

* **No octet changed, and `tests/xmldsig_native.js` holds it**: every RSA
  method `signEnveloped()` and the general engine sign, over a non-ASCII
  document, is forge's signature byte for byte (PKCS#1 v1.5 is
  deterministic) or, for PSS, verified by forge; every digest method is
  forge's digest; every content cipher node seals forge opens. **Nothing was
  lost (rcbj, 2026-11-24)**, and two methods were GAINED: the registry's
  `rsa-sha224` and `rsa-ripemd160` rows were in the general engine's table
  and could not be signed, forge having neither hash.
* **CBC is unpadded as forge did, by the last octet** (refused when 0, more
  than a block or more than there is), never by node's PKCS#7 check: XML
  Encryption section 5.2 lets a sender pad with arbitrary octets (ISO 10126,
  xmlsec's and Santuario's), and node's own unpadding refuses them.
* **UTF-8 is still forge's** where it decodes a plaintext: it throws on a
  malformed sequence, where node's would substitute U+FFFD and hand a
  different document on.
* **Post-quantum was never forge's** and is unchanged: ML-DSA, SLH-DSA and
  HSS/LMS go to the caller's `opts.signer` with the UTF-8 of SignedInfo.
* **Not in this change**: `symmetric_crypto.js` (the AES under `jose_jwe.js`)
  still runs forge's ciphers; it is JOSE, not XML.

## Post-quantum in the token and in OpenPGP (#2220, 2026-11-25)

* **`pkcs11.js` makes and signs SLH-DSA** (PKCS#11 3.2's `CKM_SLH_DSA`
  0x2e, `CKM_SLH_DSA_KEY_PAIR_GEN` 0x2d, `CKK_SLH_DSA` 0x4b, the parameter
  set on the key) beside ML-DSA, for SLH-DSA-SHA2-128s and -SHAKE-128s.
  The numbers are written out: pkcs11js 2.1.7 carries the 3.0 headers.
  `canGenerate()` of a post-quantum key now asks for the generation AND the
  signing mechanism, because the realm's published set is made in the token
  where it offers both (`helpers.js`'s `pqPairFor()`), and a key the token
  could make and not sign with would publish a key that signs nothing.
  `postQuantumOffer()` says which of the five it offers. SoftHSM2 2.6 offers
  neither family, so `tests/pkcs11_pq_published_set.js` plays the token.
* **`openpgp_pqc.js` reads SLH-DSA** (RFC 9980 section 7, ids 32–34):
  standalone signatures over the dataDigest, v6 keys only, over any digest
  of at least 256 bits (section 6.2.1; SHA-1 and SHA2-224 refused). The first
  cut bound each set to one SHA3 digest, which would have refused a valid
  SHA2-256 signature. `verifyComposite()` hands a standalone algorithm to
  `verifyStandalone()`, which answers the same shape (`eddsa` true, the
  SLH-DSA verdict in `mldsa`), so every caller — the self-signatures, a
  detached signature, a cleartext challenge — is unchanged.

## Composite ML-DSA: JOSE draft -07, RFC 10073, and the keys made before (#2545, 2026-12-08)

**THREE IMPLEMENTATIONS OF THE JOSE COMPOSITES, AND THEY MOVED TOGETHER.**
`../pq_jose.js` (the service's own reading, which signs every token),
`pqc.js` here (the PKI, the panes) and `../../tests/protocol/pqc.js` (the
suite's client) each moved from draft-ietf-jose-pq-composite-sigs-03 to -07
independently, and each verifies the other two's signatures in both
directions. -07 changed no Label, pre-hash or M'; it changed how an ECDSA
half is WRITTEN, to RFC 10073's form: `0x04 || x || y`, an ECPrivateKey with
its NamedCurve and no publicKey, a DER `Ecdsa-Sig-Value`. So a -07 JOSE
composite signature IS the X.509 one of the same key, and
`tests/pq_key_certification.js` no longer rewrites a signature before
checking it under `pqc_x509.js`: a rewrite needed there would now be the
defect.

**EACH KEY SIGNS IN ITS OWN FORM.** A key made since #2545 is -07. A key
made before is recognised by its private half's length (the bare scalar)
and goes on signing -03's raw `r || s`, because its `pub` and its `kid` were
published when it was made and a relying party must not see the signature
form change under the same key; it leaves when it rotates. Verification
takes either form of public key and either form of signature: DER first
(minimal only — it must re-encode to the same bytes), then, for a value
exactly the raw length, `r || s`. `ML-DSA-65-ES384` arrived with -07;
`ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448`, which -07 dropped, stay as -03
defined them, and `pqc.js`'s SPECS cites them to an `-03` entry.

**ALL EIGHTEEN X.509 COMPOSITES ARE IN `pqc_x509.js`.** The two brainpool
ones (OIDs .47 and .50) were recorded as missing, "in no library in this
dependency tree", which stopped being true when the classical half moved to
node's OpenSSL (#2321): OpenSSL has both RFC 5639 curves. They SIGN and
VERIFY on node (`verifyEcdsaOnNode()`), as every curve does since #3042;
@noble/curves has no brainpool, so they lack the second, independent
reading the NIST curves get in the tests; node also writes no JWK for a brainpool key, which is why the scalar
and the point are read out of SEC 1 and the SPKI instead.

**WHAT IS STILL NOT OFFERED, AND WHY.** XML Signature has no composite
ML-DSA identifier in any RFC or draft, and HashML-DSA MUST NOT be used in
X.509 (RFC 9881 section 8.3), so neither is invented here. **COSE's -54 to
-58 are REQUESTED by draft-ietf-jose-pq-composite-sigs-07, not assigned**,
and since #2686 all five are admitted at those numbers, PROVISIONALLY:
written once, in `algorithm_registry.js`'s `PROVISIONAL_COSE`, with a stored
passkey keeping the algorithm's NAME so a renumbering costs no enrolment.
Adding a number there widens the COSE surfaces and nothing else
(`hybridNames()` is an explicit list for that reason, so X.509, CMS, EST,
PKINIT and the HSM stay as they were). The two -03 composites
(ML-DSA-65-Ed25519, ML-DSA-87-Ed448) have no COSE number in any draft and
stay JOSE only.

**THE PARENT DEBUGGER STILL READS -03.** Its `client/src/pqc.js` is not this
repository's to change: until it moves to -07, a token a realm signs with a
NEW ECDSA composite key does not verify in the debugger, while every token
signed with an EdDSA composite, and with a key kept from before, still does.

## properties.js: the fixed bounds (2026-12-13)

The numeric bounds this directory spells in source live on
`CryptoImplProperties` (`properties.js`), a leaf class that requires
nothing. A module that published a name keeps it, assigned from
that class. It is not a setting and not an error code. The file
header is the argument. `0`, `1`, `-1` and a numeric radix stay
at the use. A name that means two different numbers in this
directory stays in the module that holds it, and a literal a
source scan quotes verbatim stays in that file.
