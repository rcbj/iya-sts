---
title: "A JWT that names a key is a WS-Trust credential only with proof of the key"
kind: security
issue: 3301
pr: PRNUM
backport: "1.2.x, 1.1.x"
---

In product mode, a JWT given in `wsse:Security` as the requester's credential
is read together with its `cnf` claim. One bound to a client certificate
(`x5t#S256`) is accepted on a connection made with that certificate. One
bound to any other key, a DPoP key among them, is refused, because a WS-Trust
request has no place for the proof (`STS-WSTRUST-0088`). **A client that signs
in to `/sts` with a DPoP-bound token has to use a token that is not bound, or
one bound to its client certificate.** A JWT inside `OnBehalfOf` or `ActAs` is
read as it was.
