---
title: "An access token signed before its ES384 key rotated is accepted again"
kind: fixed
issue: 3025
pr: 3033
---

When a realm's elliptic-curve JOSE signing key rotated (by a scheduled or
requested rotation of `jose:ES384:P-384` and the other curve units, or by
revoking that key's live certificate), the old key stayed in the JWKS through
its grace, but this service refused every token the old key had signed with
`invalid_token`. Access tokens are ES384 by default, so a rotation of that
unit signed out every caller holding one. A retired curve key now verifies
this service's own tokens through its grace, as a retired RSA key always did.
