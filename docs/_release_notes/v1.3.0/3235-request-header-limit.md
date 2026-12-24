---
title: "Requests that carry ML-DSA-87 tokens are accepted, and the header limit is a setting"
kind: fixed
issue: 3235
pr: 3244
backport: "1.2.x"
---

An access token and a DPoP proof both signed with ML-DSA-87 are about 18 KB of
request headers. Over HTTP/1.1 this service stopped at 16 KB and answered
`431`, so a client could not use tokens the service had issued to it. The limit
is now 64 KB, which is what HTTP/2 requests were already allowed.

`http.maxHeaderBytes` sets it for every listener, from 8192 to 65536, and
`listenerMain.maxHeaderBytes`, `listenerDebugger.maxHeaderBytes` and
`listenerRevocation.maxHeaderBytes` for one of them. A custom listener takes
`maxHeaderBytes` in its `tls` settings. Nothing needs changing on upgrade, and
`NODE_OPTIONS=--max-http-header-size` is no longer needed.

This service may also send up to 64 KB of headers to a federation partner,
where it stopped at 16 KB.

When the main port is plain HTTP behind a proxy, the `http.*` connection
settings now apply to it. They did not before, so its idle connections stay
open 60 seconds by default and no longer 5.

A proxy or load balancer in front has a limit of its own, often 8 KB.
