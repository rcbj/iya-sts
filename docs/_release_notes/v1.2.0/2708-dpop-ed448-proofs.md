---
title: "A DPoP proof signed with an Ed448 key is accepted"
kind: fixed
issue: 2708
pr: 2947
---

A DPoP proof whose key is an Ed448 key under `EdDSA` was refused, although
`EdDSA` is advertised and the same key is accepted for a client assertion.
It is accepted now. RFC 8037 lets the key's curve choose between Ed25519
and Ed448.
