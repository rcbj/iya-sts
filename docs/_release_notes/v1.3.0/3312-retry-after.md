---
title: "A token endpoint that cannot answer now says when to ask again"
kind: changed
issue: 3312
pr: 3408
---

A 503 `temporarily_unavailable` from the token endpoint or the revocation
endpoint now carries a `Retry-After` header, in seconds. It is sent where a
person's home cell does not answer, where the token register cannot be read,
and where an external AuthZEN PDP does not answer a token exchange. Send the
same request again after that time. A refresh token refused this way is still
good.
