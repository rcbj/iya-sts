---
title: "One answer for a certificate's revocation status"
kind: security
issue: 3368
backport: "1.2.x, 1.1.x"
---
What was last read about a pinned certificate is kept for the trust realm and
the revocation policy it was read under, and is no longer given to another
realm or after the policy changed. While it is being read, the answer says so,
and no longer that the certificate was revoked. A certificate that cannot be
read, and a request whose revocation check failed, have an unknown status, so
`pki.revocationPolicy` `hard-fail` refuses them. A stapled OCSP answer that
carries a nonce is accepted unless `pki.revocationOcspRequireNonce` is on, and
a chain's alternative signatures are checked on every certificate of the chain.
