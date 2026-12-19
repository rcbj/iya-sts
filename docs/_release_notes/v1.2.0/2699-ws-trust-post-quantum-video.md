---
title: "WS-Trust, post-quantum on every leg, in one video"
kind: added
issue: 2699
pr: 2701
---

A new page, [WS-Trust, post-quantum on every leg, in one
video](ws-trust-post-quantum-video.md), runs a WS-Trust 1.4 `Issue` with
idptools.com against iya-sts in product mode with every leg post-quantum:
the request signed with ML-DSA-65 and encrypted with ML-KEM-768, the
response and its SAML assertion signed with ML-DSA-65 and encrypted with
ML-KEM-768 to the requester's own certificate, and the TLS key exchange
X25519MLKEM768. It also lists every credential a WS-Trust request can carry.
