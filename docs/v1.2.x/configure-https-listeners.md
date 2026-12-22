---
title: "Configuring the HTTPS listeners: TLS versions, certificates, key exchange and post-quantum"
---

# Configuring the HTTPS listeners

iya-sts answers HTTPS on its **main port** (`global.port`, 8081) and on any
**custom listener** you define. This page covers every TLS parameter of those
listeners: which TLS versions they negotiate, which certificates they present,
which key-exchange groups and signature algorithms they accept, and which
cipher suites they use. It also explains how to make a listener post-quantum.
Each section ends with an `openssl s_client` command that shows the setting
taking effect.

[TLS and mutual TLS](tls.md) explains the behaviour and the design decisions.
[Configuring TLS and mutual TLS](configure-tls.md) covers client certificates
and certificate sign-in. [Listeners and hosted applications](listeners.md)
covers defining a custom listener and choosing which applications it answers.
The [video](https-listeners-video.md) shows each of the connections below.

* TOC
{:toc}

## Where the settings are

| Where | What |
|---|---|
| Server configuration → **Listeners** (`/admin/listeners`) | A tab for each TLS listener (*Main port*, *LDAPS*, *Protocol debugger*, each custom listener) showing the policy in force there, and a *Service-wide defaults* tab with the values every listener inherits. Every list here is a picker with a note on each entry, never a text box. |
| `GET /admin-api/listeners` | The same view: each listener's `policy` (floor, TLS 1.3 suites, TLS 1.2 ciphers, groups, signature algorithms, `pqcOnly`, client authentication). |
| `POST /admin-api/config/set` | A service-wide row (`tls.*`), or one listener's own row (`listenerMain.<setting>`, `listenerLdaps.<setting>`, `listenerDebugger.<setting>`). |
| `POST /admin-api/listeners/set-listeners` | The custom listeners, each with its own `certificateAlgorithms` and its own `tls` block. |
| The environment (`STS_TLS_*`) or an appconfig file | Any of these at startup. |

**Runtime or restart.** The TLS 1.2 switch, the TLS 1.3 suites, `pqcOnly`,
client authentication and the session settings apply at the next handshake,
with no restart. The certificate settings, `tls.minVersion`, `tls.ciphers`,
`tls.groups` and `tls.signatureAlgorithms` apply at the next start on the main
port, LDAPS and the debugger's listener. **A custom listener's `tls` block is
always runtime**, including its groups and signature algorithms, so a custom
listener is the place to try a post-quantum policy without a restart.

## Trust the service before you test it

Every check below verifies the server against the iya-sts Root and nothing else.
The certificate endpoint is the one call that cannot be verified, because
it is where the Root comes from:

```bash
curl -sk https://sts.example.com:8081/tls/server-certificate -o bundle.pem
awk '/BEGIN/{c=""} {c=c $0 "\n"} /END/{r=c} END{printf "%s", r}' bundle.pem > root.pem
openssl x509 -in root.pem -noout -subject -fingerprint -sha256
```

Compare the fingerprint with the one on Key management → **PKI**
(`/admin/pki`) before you trust it. Then:

```bash
probe() { openssl s_client -CAfile root.pem -verify_return_error -brief "$@" </dev/null 2>&1 | grep -v '^Requested'; }
probe -connect sts.example.com:8081
```

`-verify_return_error` makes a failed verification stop the handshake rather
than print a warning. **Use OpenSSL 3.5 or later.** Earlier versions have
no ML-KEM or ML-DSA: 3.0 cannot even print an ML-DSA certificate.
`docker run --rm -it --network host alpine:3.22 sh -c 'apk add openssl curl; sh'`
is a quick way to get one.

## TLS versions

| Setting | Default | |
|---|---|---|
| `tls.disableTls12` | **on** | TLS 1.3 only. Off lets a client negotiate TLS 1.2, which has no post-quantum key exchange. Runtime, per listener (`listener<Id>.disableTls12`, a custom listener's `tls.disableTls12`). |
| `tls.minVersion` | `TLSv1.2` | The floor while TLS 1.2 is on. `TLSv1.3` is the same as turning TLS 1.2 off. Restart. |

```bash
probe -connect sts.example.com:8081 -tls1_2     # refused while tls.disableTls12 is on
```

## Cipher suites

| Setting | Default | |
|---|---|---|
| `tls.tls13CipherSuites` | `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256` | The TLS 1.3 suites, in the server's order. Any of RFC 8446's five. Runtime, per listener. |
| `tls.ciphers` | BCP 195's four ECDHE AES-GCM suites | The TLS 1.2 list only, used only while TLS 1.2 is on. Restart. |

A TLS 1.3 suite names only the record protection. Grover's algorithm halves
a symmetric key, so **`TLS_AES_256_GCM_SHA384` and
`TLS_CHACHA20_POLY1305_SHA256` are post-quantum safe** (128 bits left) and
the AES-128 suites are not (64 bits). CNSA 2.0 allows AES-256 alone. The
picker marks each suite.

```bash
probe -connect sts.example.com:8081 -ciphersuites TLS_AES_128_GCM_SHA256
```

## Key exchange: classical, hybrid and ML-KEM

`tls.groups` is the list of key-exchange groups, in OpenSSL's syntax. A `:`
separates groups and a `/` separates tuples. The default is:

```
X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024 / X25519:P-256 / X448:P-384:P-521
```

| Group | Kind | |
|---|---|---|
| `X25519MLKEM768` | **hybrid** | ML-KEM-768 with X25519, what browsers and OpenSSL 3.5 offer first |
| `SecP256r1MLKEM768` | **hybrid** | ML-KEM-768 with P-256 |
| `SecP384r1MLKEM1024` | **hybrid** | ML-KEM-1024 with P-384, the CNSA 2.0 level |
| `MLKEM512`, `MLKEM768`, `MLKEM1024` | **pure ML-KEM** | no classical half; offered by the picker, not in the default, because few clients send them |
| `X25519`, `X448`, `P-256`, `P-384`, `P-521` | classical | not post-quantum |
| `ffdhe2048` … `ffdhe8192` | classical, finite-field | slow; not in the default |

* **A hybrid is post-quantum.** A hybrid stays secure as long as either half
  is unbroken, so a session recorded today cannot be decrypted later by a
  quantum adversary. That *record now, decrypt later* threat is what a
  post-quantum key exchange is for.
* **Tuples order the preference.** A client that supports a group in an
  earlier tuple than the key share it sent is asked for that group with a
  HelloRetryRequest. So a client that guessed X25519 but supports
  X25519MLKEM768 is moved to the hybrid.
* **Pure ML-KEM** is for a closed deployment where every client has it. Put
  it on a custom listener, where the change is runtime, rather than on the
  main port, where browsers arrive.
* TLS 1.2 never negotiates any of the ML-KEM groups: they are TLS 1.3 groups.

```bash
probe -connect sts.example.com:8081                              # OpenSSL 3.5's default: X25519MLKEM768
probe -connect sts.example.com:8081 -groups SecP384r1MLKEM1024   # the CNSA 2.0 hybrid
probe -connect sts.example.com:8081 -groups P-384                # classical
probe -connect sts.example.com:9443 -groups MLKEM1024            # pure ML-KEM, where the listener lists it
```

The answer says `Negotiated TLS1.3 group: …` for an ML-KEM group and
`Peer Temp Key: ECDH, secp384r1` for a classical curve.

**What clients actually negotiated** is counted per listener and group on
Cryptography → **Post-quantum**, *TLS key exchange, as negotiated*, and on
`GET /admin-api/tls/key-exchange`. The count is the group the server put in
its ServerHello, not what the client offered.

## Server certificates

`tls.certificateAlgorithms` lists the certificates the main port, LDAPS and
the debugger's listener present. Each is issued by this service's TLS Issuing
CA under its Root, over a key each node keeps.

| Value | Key | Signature scheme it is chosen for |
|---|---|---|
| `rsa` (the default), `rsa-2048`, `rsa-3072`, `rsa-4096` | RSA. `rsa` takes its size from `tls.selfSignedKeyBits` (2048, or 3072 in product mode) | `rsa_pss_rsae_*`, and `rsa_pkcs1_*` under TLS 1.2 |
| `ec-p256`, `ec-p384`, `ec-p521` | ECDSA on a NIST curve; `ec-p384` is CNSA 1.0's | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512` |
| `ed25519`, `ed448` | EdDSA | `ed25519`, `ed448` |
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)); `ml-dsa-87` is CNSA 2.0's | `mldsa44`, `mldsa65`, `mldsa87` |

Set it with `STS_TLS_CERT_ALGS=ec-p384,ml-dsa-87` or on Listeners → *Service-wide
defaults*. It is restart-only: the certificates are issued when the listeners
are bound. A list naming two RSA sizes or two ECDSA curves stops the service
(`STS-TLS-0103`).

**More than one is the useful setting.** OpenSSL serves the certificate that
matches the signature algorithms the client offers, so `ec-p384,ml-dsa-87`
gives a client that offers no ML-DSA (OpenSSL 3.0, for one) the ECDSA
P-384 certificate, and a post-quantum client the ML-DSA-87 one, on the same
port. That is how a migration runs. OpenSSL 3.5 lists ML-DSA first among its
default signature algorithms, so its `s_client` with no options gets ML-DSA-87. OpenSSL
holds one certificate per key type, which is why a list may name only one RSA
size and one ECDSA curve.

```bash
probe -connect sts.example.com:8081 -sigalgs ecdsa_secp384r1_sha384   # the ECDSA P-384 certificate
probe -connect sts.example.com:8081 -sigalgs mldsa87                  # the ML-DSA-87 certificate
```

`Signature type:` in the answer names the certificate's algorithm. To see its key:

```bash
openssl s_client -connect sts.example.com:8081 -CAfile root.pem -sigalgs mldsa87 </dev/null 2>/dev/null \
  | openssl x509 -noout -text | grep 'Public Key Algorithm'
```

**Not offered, and why:**

* **SLH-DSA**: OpenSSL 3.5 has no TLS signature scheme for it.
* **Composite ML-DSA** (for example ML-DSA-87 with ECDSA P-384): OpenSSL
  cannot load a composite key on a TLS listener. On TLS, a hybrid is done
  with two certificates instead, a classical one and an ML-DSA one.
* **Brainpool and DSA**: left out by policy (#212).

**A certificate somebody else issued** (`tls.certificateFile` and
`tls.keyFile`) replaces all of the above: [TLS and mutual TLS](tls.md#the-server-certificate).

## Signature algorithms

`tls.signatureAlgorithms` lists the schemes the listeners sign with and accept
from a client certificate. A CertificateRequest also advertises it. The
default is ML-DSA first (`mldsa65`, `mldsa87`, `mldsa44`), then ECDSA on the
NIST curves, Ed25519 and Ed448, RSA-PSS, and RSA PKCS #1 v1.5 with SHA-256 or
longer. DSA and SHA-224 are left out, and brainpool is omitted by policy.

A certificate is served only if a scheme for it is in this list. Taking
`mldsa87` out stops the ML-DSA-87 certificate from being chosen even when
`tls.certificateAlgorithms` names it.

## Post-quantum only

`tls.pqcOnly` (per listener: `listener<Id>.pqcOnly`, a custom listener's
`tls.pqcOnly`) turns a listener into a post-quantum one at the next handshake:

* TLS 1.3 only;
* the 256-bit suites only;
* the ML-KEM groups of its `groups` list only: hybrids and pure ML-KEM. If
  the list has none, the three hybrids are used.

It does not restrict the certificate, because a handshake signature cannot be
forged after the fact. Pair it with an ML-DSA certificate for a listener on
which nothing is classical. A combination that leaves nothing post-quantum is
refused (`STS-TLS-0043`).

```bash
probe -connect sts.example.com:9443 -groups P-384                              # refused
probe -connect sts.example.com:9443 -ciphersuites TLS_AES_128_GCM_SHA256       # refused
probe -connect sts.example.com:9443 -groups MLKEM1024 -sigalgs mldsa87         # accepted
```

## A custom listener

A custom listener carries all of this in its definition: its own certificates
and a `tls` block of short names that inherit the service-wide value when left
out. Here it is with ECDSA P-384 and ML-DSA-87 certificates, pure ML-KEM-1024
first, and post-quantum only:

```json
{
  "id": "partners",
  "port": 9443,
  "publicBaseUrl": "https://partners.example.com:9443",
  "hostnames": ["partners.example.com"],
  "certificateAlgorithms": ["ec-p384", "ml-dsa-87"],
  "clientAuth": "optional",
  "tls": {
    "groups": "MLKEM1024:SecP384r1MLKEM1024:P-384",
    "pqcOnly": "on"
  }
}
```

```bash
curl -s -X POST "$STS/admin-api/listeners/set-listeners" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"value": [ ...the definition above... ]}'
```

* `certificateAlgorithms` takes the values of `tls.certificateAlgorithms`.
  The listener's realm CA issues each certificate, under the same Root, so
  one `root.pem` verifies every listener. Left out, the listener gets one
  ECDSA P-256 certificate. With `certificateFile` and `privateKeyFile` it
  presents that file and issues nothing.
* The `tls` block's members are `minVersion`, `disableTls12`, `ciphers`,
  `tls13CipherSuites`, `pqcOnly`, `groups`, `signatureAlgorithms`,
  `trustAnchorsFile`, `trustIssuedClientCertificates`, the session and
  connection limits, and `http2`. A change to them applies at the next
  handshake. A change to the port, the names or the certificates rebinds the
  listener.
* On the console, the listener's form is on Listeners → **Custom listeners**
  (*TLS settings of its own*), and its own tab shows the policy in force.

## A recipe for each posture

| Posture | Certificates | Groups | Other |
|---|---|---|---|
| Classical, CNSA 1.0 | `ec-p384` | `P-384` | `tls13CipherSuites=TLS_AES_256_GCM_SHA384` |
| Migration (the default posture, with ECDSA) | `ec-p384,ml-dsa-87` | the default | |
| Post-quantum key exchange, classical authentication | `ec-p384` | `SecP384r1MLKEM1024:X25519MLKEM768` | `pqcOnly=on` |
| Fully post-quantum, CNSA 2.0 | `ml-dsa-87` | `MLKEM1024:SecP384r1MLKEM1024` | `pqcOnly=on`, `signatureAlgorithms=mldsa87` |

## Related

* [TLS and mutual TLS](tls.md): every setting's behaviour, the certificate's life, OCSP stapling, sessions
* [Listeners and hosted applications](listeners.md): custom listeners and the application mapping
* [Configuring TLS and mutual TLS](configure-tls.md): client certificates and certificate sign-in
* [Video: post-quantum TLS on the HTTPS listeners](https-listeners-video.md)
