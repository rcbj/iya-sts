---
title: "The portal offers post-quantum RFC 7523 keys only while post-quantum signing is on"
kind: fixed
issue: 2737
pr: 2739
---

With `keys.postQuantumSigning` off, the portal's RFC 7523 signing-key card
still offered, and issued, ML-DSA, SLH-DSA and composite keys, whose every
assertion was then refused. The card now offers only the classical
algorithms while the setting is off.
