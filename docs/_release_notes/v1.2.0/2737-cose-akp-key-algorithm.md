---
title: "A COSE signature verifies only under an AKP key for its algorithm"
kind: fixed
issue: 2737
pr: 2739
---

An AKP JSON Web Key names the one algorithm it is for (RFC 9964 section 3).
JOSE verification held a key to it, and COSE verification did not: a
`vc+cose` envelope checked against a supplied key ignored the key's `alg`.
A key naming another algorithm now does not verify. A key with no `alg`, as
a stored passkey's is, is checked as before.
