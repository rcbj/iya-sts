---
title: "The VC API verifies an enveloped presentation that answers a challenge"
kind: fixed
issue: 9999
backport: "1.2.x"
---
A presentation `/vc-api` secured in a VC-JOSE-COSE envelope with
`options.challenge` never verified at `/vc-api/presentations/verify`: the
envelope's `nonce` was read as a term of the presentation, which JSON-LD's
safe mode refuses.
