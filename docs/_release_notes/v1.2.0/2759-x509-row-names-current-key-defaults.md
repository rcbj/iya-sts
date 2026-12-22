---
title: "The Cryptography page's X.509 row names the current key defaults"
kind: fixed
issue: 2759
pr: 2763
---

The X.509 row of *Standards* on the console's Cryptography page said a
new certificate authority's key was RSA 2048 by default and that the
signing key was RSA 2048. The `pki.keyAlgorithm` default is EC P-384,
and the RSA signing keys are 2048 bits in development mode and 3072 in
product. The row says so now, in every language.
