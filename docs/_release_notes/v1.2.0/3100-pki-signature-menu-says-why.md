---
title: "The Certificate Workbench says why the Signature Algorithm menu is shorter than the approach"
kind: changed
issue: 3100
pr: 3101
---

On Protocols → PKI, the Signature Algorithm menu lists only the signatures
the signing key can make: the issuer's key, or the certificate's own key
for a self-signed profile. So under the approach *Any — show every
algorithm*, an RSA or ECDSA issuer still offers no ML-DSA, SLH-DSA or
composite signature. That is correct, but the page did not say so. The
approach's note promised every algorithm, and only a tooltip mentioned the
signing key.

A line under the menu now explains it whenever the approach allows a
post-quantum signature that the signing key cannot make. It names the
issuer and its key type, and says what to choose instead: an issuer in
Signed By that holds a post-quantum key, or a self-signed profile with a
post-quantum Key Algorithm. It changes as you change the approach, the key,
the issuer or the profile. The *Any* approach's note now says that the
Signature Algorithm menu still depends on the Signed By key. The algorithms
offered have not changed. See
[PKI](pki.md#the-five-cryptographic-approaches).

**Upgrading.** Nothing to run.
