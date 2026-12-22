---
title: "WebAuthn requests ES384 by default again"
kind: behaviour-change
issue: 2438
pr: 2439
---

The default `webauthn.algorithms` is seven algorithms again, in this order:
`ML-DSA-87`, `ML-DSA-65`, `ML-DSA-44`, `ES384`, `EdDSA`, `ES256`, `RS256`.
`ES384` is back where #1150 put it, after the three
ML-DSA parameter sets; #1166 had taken it out because certain browsers on
Windows are incompatible with it. Where those browsers are in use, untick
`ES384` on **Protocols → WebAuthn**. A realm that saved its own list keeps
it, so only a realm on the default changes. Every other signature algorithm
list this service has already included `ES384` by default.
