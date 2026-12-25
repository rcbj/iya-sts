---
title: "One answer for a certificate's revocation status"
kind: security
issue: 3368
backport: "1.2.x, 1.1.x"
---
What was read about a pinned certificate is kept for the trust realm and the
revocation settings it was read under, and while it is being read the answer
says so. A certificate or a request whose check cannot be made has an unknown
status, which `pki.revocationCheck` decides as it decides every other unknown.
A stapled OCSP response that carries a nonce is treated as one that echoes
none, reported as `not-ours`: `pki.revocationOcspRequireNonce` decides whether
it is used.
