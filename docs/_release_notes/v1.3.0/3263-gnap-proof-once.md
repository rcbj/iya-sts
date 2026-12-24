---
title: "A GNAP key proof is accepted once, and locations match whole path segments"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A GNAP request signed with `jws` or `jwsd` is accepted once, however its
signature is written. A location in an access right belongs to a resource server
only when it is the registered URI or continues it at a path segment, a query or
a fragment. An application held to the `pki` mutual TLS trust model is held to it
when it presents a token as well. Unknown algorithm, hash and subject identifier
names that match built-in names are refused.
