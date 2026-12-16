---
title: "Video: post-quantum TLS on the HTTPS listeners"
---

# Video: post-quantum TLS on the HTTPS listeners

A narrated video of [Configuring the HTTPS listeners](configure-https-listeners.md).
iya-sts runs in **product mode** and presents two server certificates on its main
port, **ECDSA P-384** and **ML-DSA-87**, both issued by its own Root. The client is
the `openssl s_client` of OpenSSL 3.5, configured to trust that Root and nothing else.

What the video shows:

* the TLS settings on Server configuration → Listeners: certificate algorithms,
  key-exchange groups, signature algorithms and the TLS 1.3 cipher suites;
* a **classical** client (ECDHE on P-384, ECDSA P-384), a **hybrid** one
  (X25519MLKEM768 and SecP384r1MLKEM1024), and a **post-quantum** one (ML-DSA-87
  over an ML-KEM hybrid), each verified against the Root;
* **pure ML-KEM-1024** refused on the main port, whose groups leave it out;
* a **custom listener**, `partners` on 9443, with its own certificates and its own
  groups, where pure ML-KEM-1024 is accepted;
* **`pqcOnly`** turned on for `partners` from the console, refusing the classical
  client and AES-128 at the next handshake, with no restart.

* TOC
{:toc}

## The video

* **Video:** [https-listeners-tls.mp4](videos/https-listeners-tls.mp4) (6 min 33 s)

  <video controls preload="metadata" width="100%" src="videos/https-listeners-tls.mp4"></video>

## Tools used

The tools this video was made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | OpenSSL 3.5 `s_client`, in an Alpine Linux container; its real output is drawn as the terminal |
| Browser control and screen capture | Headless Google Chrome, driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No screen recorder application or video editor was used.

The licences of the recording tools are on [how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

## The setup

**The service.** A product-mode instance with its main port on 8443 and two
server certificates:

```bash
docker run -p 8443:8081 -p 9443:9443 \
  -e STS_MODE=product \
  -e STS_TLS_CERT_ALGS=ec-p384,ml-dsa-87 \
  -e STS_PUBLIC_BASE_URL=https://localhost:8443 ... iyasec/iya-sts
```

`tls.certificateAlgorithms` and every value it takes are in
[Configuring the HTTPS listeners](configure-https-listeners.md#server-certificates).

**The custom listener.** Defined with `POST /admin-api/listeners/set-listeners`:

```json
[{ "id": "partners", "port": 9443,
   "publicBaseUrl": "https://localhost:9443", "hostnames": ["localhost"],
   "certificateAlgorithms": ["ec-p384", "ml-dsa-87"],
   "clientAuth": "optional",
   "tls": { "groups": "MLKEM1024:SecP384r1MLKEM1024:P-384" } }]
```

Its two certificates are issued by the default realm's certificate authority and
chain to the same Root as the main port's.

**The client.** OpenSSL 3.5 (`alpine:3.22`, `apk add openssl`): OpenSSL 3.0
has no ML-KEM or ML-DSA. It trusts only the Root, the last certificate of
`GET /tls/server-certificate`:

```bash
curl -sk https://localhost:8443/tls/server-certificate \
  | awk '/BEGIN/{n++} {b[n]=b[n] $0 "\n"} END{printf "%s", b[n]}' > root.pem
probe() { openssl s_client -CAfile root.pem -verify_return_error -brief "$@" </dev/null; }
```

`-verify_return_error` makes a certificate that does not chain to `root.pem` a
failed handshake rather than a warning.

## What each client negotiated

| Client | Port | Group | Certificate | Result |
|---|---|---|---|---|
| `-groups P-384 -sigalgs ecdsa_secp384r1_sha384` | 8443 | P-384 | ECDSA P-384 | verified |
| no options | 8443 | X25519MLKEM768 | ML-DSA-87 (OpenSSL 3.5 offers ML-DSA first) | verified |
| `-groups SecP384r1MLKEM1024 -sigalgs ecdsa_secp384r1_sha384` | 8443 | SecP384r1MLKEM1024 | ECDSA P-384 | verified |
| `-groups SecP384r1MLKEM1024 -sigalgs mldsa87` | 8443 | SecP384r1MLKEM1024 | ML-DSA-87 | verified |
| `-groups MLKEM1024` | 8443 | — | — | refused, alert 40 (not in `tls.groups`) |
| `-tls1_2` | 8443 | — | — | refused, alert 70 (`tls.disableTls12`) |
| `-groups MLKEM1024 -sigalgs mldsa87` | 9443 | MLKEM1024 | ML-DSA-87 | verified |
| `-groups X25519` | 9443 | — | — | refused (not in the listener's groups) |

## The shots

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | TLS on the HTTPS listeners: classical, hybrid and post-quantum | This is iya STS, in product mode. This video walks through the TLS settings of its HTTPS listeners, the main port and a custom listener, and connects to each with OpenSSL 3.5: classically with ECDSA P-384, with hybrid post-quantum key exchange, and with ML-DSA and ML-KEM alone. |
| 2 | iya-sts admin console | Server configuration → Listeners: a tab per TLS listener | Every TLS listener has a tab on Server configuration, Listeners, and shows the policy in force there. Each setting is inherited from the service-wide defaults unless the listener sets its own. |
| 3 | iya-sts admin console | tls.certificateAlgorithms: ECDSA P-384 and ML-DSA-87, on one port | The server certificates come first. iya STS issues them under its own root, in any algorithm OpenSSL can serve: RSA, ECDSA on P-256, P-384 or P-521, Ed25519 and Ed448, and ML-DSA 44, 65 and 87. This instance presents two: ECDSA P-384 and ML-DSA-87. OpenSSL picks the one that matches the signature algorithms each client offers. |
| 4 | iya-sts admin console | tls.groups: the hybrid ML-KEM groups first; pure ML-KEM is listed but not in the default | The key exchange groups. The three hybrids, each pairing ML-KEM with a classical curve, come first, then the classical curves. The pure ML-KEM groups, 512, 768 and 1024, are offered here but are not in the default list, because few clients send them yet. |
| 5 | iya-sts admin console | tls.signatureAlgorithms: ML-DSA first; no DSA, SHA-224 or brainpool | The signature algorithms the listeners sign with and accept from a client certificate. ML-DSA comes first, then ECDSA, EdDSA and RSA. DSA, SHA-224 and brainpool are left out by policy. |
| 6 | iya-sts admin console | TLS 1.3 suites: the 256-bit ones are post-quantum safe; TLS 1.2 is off | The TLS 1.3 cipher suites, each with a note. Grover's algorithm halves a symmetric key, so the two 256-bit suites are marked post-quantum safe and the 128-bit ones are not. TLS 1.2 is off by default, and post-quantum only is off for now. |
| 7 | Terminal: `openssl` 3.5 (Alpine) | The client trusts the iya-sts Root, and nothing else<br>`openssl version`<br>`curl -sk https://localhost:8443/tls/server-certificate -o bundle.pem`<br>`grep -c 'BEGIN CERTIFICATE' bundle.pem`<br>`awk '/BEGIN/{c=""} {c=c $0 "\n"} /END/{r=c} END{printf "%s", r}' bundle.pem > root.pem`<br>`openssl x509 -in root.pem -noout -subject -fingerprint -sha256` | The client is OpenSSL 3.5. It fetches the service's certificates once, keeps only the self-signed root, and from then on trusts that root and nothing else. Every connection below is verified against it, and a failed check stops the connection. |
| 8 | Terminal: `openssl` 3.5 (Alpine) | Classical: ECDHE on P-384, an ECDSA P-384 certificate, AES-256<br>`probe -connect localhost:8443 -groups P-384 -sigalgs ecdsa_secp384r1_sha384`<br>`openssl s_client -connect localhost:8443 -CAfile root.pem -groups P-384 -sigalgs ecdsa_secp384r1_sha384 </dev/null 2>/dev/null \\| openssl x509 -noout -subject -issuer -text \\| grep -E 'Public Key Algorithm\\|NIST CURVE'` | First, a classical client. It offers only the P-384 curve and only ECDSA with P-384 signatures. TLS 1.3 with AES-256, an elliptic curve key exchange on P-384, and the ECDSA P-384 certificate, verified against the root. This is the CNSA 1.0 classical suite. It is not protected against a quantum adversary recording the session today. |
| 9 | Terminal: `openssl` 3.5 (Alpine) | Hybrid key exchange: X25519MLKEM768 by default, SecP384r1MLKEM1024 with ECDSA<br>`probe -connect localhost:8443`<br>`probe -connect localhost:8443 -groups SecP384r1MLKEM1024 -sigalgs ecdsa_secp384r1_sha384` | Now the same client with no options at all. OpenSSL 3.5 offers the X25519 ML-KEM-768 hybrid first, and ML-DSA first among its signature algorithms, so the server answers with the ML-DSA-87 certificate. Out of the box, this handshake is post-quantum end to end. Next, a client that offers only ECDSA, with the P-384 hybrid at ML-KEM-1024, the CNSA 2.0 level. It gets the classical ECDSA certificate over a post-quantum key exchange. That is acceptable, because a signature cannot be forged after the handshake is over. |
| 10 | Terminal: `openssl` 3.5 (Alpine) | Post-quantum: an ML-DSA-87 certificate over a hybrid ML-KEM key exchange<br>`probe -connect localhost:8443 -groups SecP384r1MLKEM1024 -sigalgs mldsa87`<br>`openssl s_client -connect localhost:8443 -CAfile root.pem -groups SecP384r1MLKEM1024 -sigalgs mldsa87 </dev/null 2>/dev/null \\| openssl x509 -noout -subject -issuer -text \\| grep -E 'Public Key Algorithm'` | A client that asks for ML-DSA-87 by name, over the P-384 hybrid, gets the ML-DSA-87 certificate on the same port, issued by the same root as the ECDSA one. Its public key algorithm is ML-DSA-87. Key exchange and authentication are both post-quantum. |
| 11 | Terminal: `openssl` 3.5 (Alpine) | Pure ML-KEM-1024 is refused on the main port: not in its tls.groups<br>`probe -connect localhost:8443 -groups MLKEM1024 -sigalgs mldsa87`<br>`probe -connect localhost:8443 -tls1_2` | A client that offers only pure ML-KEM-1024, with no classical half, is refused here with a handshake failure, because the main port's group list leaves the pure groups out. So is TLS 1.2, which has no post-quantum key exchange at all. |
| 12 | iya-sts admin console | Cryptography → Post-quantum: every handshake counted by the group it negotiated | On Cryptography, Post-quantum, every completed handshake is counted by the group the server actually chose, per listener. The connections just made are here: classical P-384, and the two hybrids. |
| 13 | iya-sts admin console | A custom listener, partners, on 9443: its own certificates and its own TLS policy | Now a custom listener, called partners, on port 9443. Its definition carries its own certificate algorithms, ECDSA P-384 and ML-DSA-87, issued by the realm's certificate authority, and its own TLS block. Its group list puts pure ML-KEM-1024 first, then the P-384 hybrid, then P-384. A change to that block applies at the next handshake, with no restart. |
| 14 | Terminal: `openssl` 3.5 (Alpine) | partners: classical, hybrid, and pure ML-KEM-1024 with ML-DSA-87<br>`probe -connect localhost:9443 -groups P-384 -sigalgs ecdsa_secp384r1_sha384`<br>`probe -connect localhost:9443 -groups SecP384r1MLKEM1024`<br>`probe -connect localhost:9443 -groups MLKEM1024 -sigalgs mldsa87` | The same three kinds of client on 9443. Classical P-384 with the ECDSA certificate. The P-384 hybrid. And now pure ML-KEM-1024 with the ML-DSA-87 certificate, which the main port refused: on this listener, nothing in the handshake is classical. |
| 15 | iya-sts admin console | partners: tls.pqcOnly turned on: TLS 1.3, 256-bit suites, ML-KEM groups only | On the console, partners gets post-quantum only. That keeps TLS 1.3, the 256-bit suites, and only the ML-KEM groups of its list. Saved, it applies at the next handshake. |
| 16 | Terminal: `openssl` 3.5 (Alpine) | Post-quantum only: the classical client and AES-128 are refused<br>`probe -connect localhost:9443 -groups P-384 -sigalgs ecdsa_secp384r1_sha384`<br>`probe -connect localhost:9443 -ciphersuites TLS_AES_128_GCM_SHA256`<br>`probe -connect localhost:9443 -groups MLKEM1024 -sigalgs mldsa87` | The classical client is refused now. So is a client that offers only AES-128. The pure ML-KEM client with ML-DSA-87 still connects. No restart, and no connection dropped. |
| 17 | Closing card | Certificates, groups, signatures and suites: per listener, post-quantum when you choose | Certificates, key exchange groups, signature algorithms and cipher suites, set for the whole service or per listener. Classical, hybrid or fully post-quantum, and checked with a stock OpenSSL that trusts only the service's root. |

## How it was made

The console was driven in Chrome over the DevTools protocol and recorded from
its screencast; Chrome trusted the instance by the SPKI pins of its two leaves
and the Root. Each terminal command was run for real in the OpenSSL 3.5
container, and its output is what the video shows. The narration is Kokoro's
`af_heart` voice; the frames were composed with Pillow and encoded with ffmpeg
(H.264 and AAC).

## Related

* [Configuring the HTTPS listeners](configure-https-listeners.md)
* [TLS and mutual TLS](tls.md)
* [Listeners and hosted applications](listeners.md)
* [Post-quantum migration](post-quantum-migration.md)
