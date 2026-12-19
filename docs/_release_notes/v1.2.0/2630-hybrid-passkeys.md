---
title: "Hybrid post-quantum passkeys (ML-DSA-87-ES384, ML-DSA-65-ES384)"
kind: added
issue: 2630
pr: 2631
---
A passkey may now be a hybrid of ML-DSA and ECDSA P-384, as the WebAuthn
working group is discussing
([w3c/webauthn#2521](https://github.com/w3c/webauthn/issues/2521)):
`ML-DSA-87-ES384` and `ML-DSA-65-ES384`. A signature verifies only when
both halves do. They appear on the `webauthn.algorithms` picker on
**Protocols → WebAuthn**, unticked, and nothing requests them unless an
administrator ticks them. They follow
draft-ietf-jose-pq-composite-sigs-07, with the COSE identifiers it asks for
(-57 and -56), which IANA has not yet assigned. A hybrid passkey counts as
post-quantum for `webauthn.pqcOnly`, the post-quantum lane,
`postQuantumRequired` and the passkey report. See
[Hybrid (composite) passkeys](passkeys.md#hybrid-composite-passkeys).
