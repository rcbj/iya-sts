---
title: "SCIM and Shared Signals take a browser's credentials only from their own pages"
kind: security
issue: 3643
pr: 3644
backport: "1.2.x, 1.1.x"
---
A SCIM write that carries the sign-on session's cookie, a TLS client
certificate, or HTTP Basic or Digest is authenticated by it when it comes from a
page of this service or from a program that is not a browser
(`STS-SCIM-0098`). A Shared Signals write is held to the same rule for a client
certificate and HTTP Basic (`STS-SSF-0179`). A page on an origin listed in
`appCorsOrigin` may send Basic or Digest. In product mode a HOBA key is
registered from this service's own pages or by a program (`STS-SCIM-0099`),
with a recent sign-in (`STS-SCIM-0100`).

**Before you upgrade**, add to `appCorsOrigin` the origin of any web page
elsewhere that writes with Basic or Digest.
