---
title: "A post-quantum DID linkage verifies: no iat in the Domain Linkage Credential"
kind: fixed
issue: 2535
pr: 2536
---
A realm signing its credentials with ML-DSA (or EdDSA or ES256K) published a
Domain Linkage Credential at `/.well-known/did-configuration.json` whose JWT
carried `iat`, which the DIF Well Known DID Configuration specification does
not permit, so a wallet reported the DID and the site as not linked. It now
carries only `iss`, `sub`, `nbf`, `exp` and `vc`, as the RS256 and ES256 ones
always did.
