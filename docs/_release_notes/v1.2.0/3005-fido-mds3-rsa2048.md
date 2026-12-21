---
title: "FIDO's authenticator metadata loads in product mode"
kind: fixed
issue: 3005
---

FIDO signs its MDS3 metadata BLOB with an RSA-2048 key, and product mode
held that signature to the 3072-bit floor it asks of a partner's key, so the
real BLOB was refused. A new setting, `risk.mdsAcceptRsa2048`, on by default,
holds the BLOB's signature and its signing certificate's key to the
2048-bit floor of RFC 7518 instead. Turning
it off restores the stricter floor. A key under 2048 bits is still refused,
and the chain is verified as before.
