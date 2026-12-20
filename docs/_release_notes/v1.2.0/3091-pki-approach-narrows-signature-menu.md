---
title: "The Certificate Workbench's approach narrows the Signature Algorithm menu, and issuing holds it"
kind: fixed
issue: 3091
---

On Protocols → PKI, choosing the cryptographic approach *Pure post-quantum*
left the Signature Algorithm menu offering RSA and ECDSA, and the Key
Algorithm field kept the classical default the narrowed menu no longer
offered. Issuing read nothing of the approach, so a certificate the page
called Pure post-quantum could be issued with an RSA key, or signed by an
RSA or ECDSA authority.

The approach now narrows both menus, in the model and in the browser, as the
approach, key algorithm, issuer or profile changes. A key the approach does
not offer moves to its first quick one that signs, and a signature no longer
offered goes back to the default. Signed By marks an issuer that cannot sign
under the approach. Issuing refuses a key (`STS-PKI-0334`) or a signature
(`STS-PKI-0335`) the approach does not allow, and names the choices it
does allow. The workbench view on `/admin-api` carries `everyKeyAlgorithm`,
`everySignatureAlgorithm`, `signaturesByKey` and each issuer's
`signsUnderApproach`.

**Upgrading.** Nothing to run. A draft that combines an approach with a key
or issuer outside it, which used to issue, is now refused with a sentence
saying what to choose. The *Any* approach, the default, is unchanged. See
[PKI](pki.md#the-five-cryptographic-approaches).
