---
title: "An OpenID4VP answer is taken once, and a deferred credential is its holder's"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
Two answers to one presentation request that arrive together can no longer
both be accepted, and an accepted verification is not replaced by a later
answer or taken after the request has expired. A deferred credential is
collected once, and only with an access token of the person and client it was
requested for. A proof of possession must carry a numeric `iat` and no private
key.
