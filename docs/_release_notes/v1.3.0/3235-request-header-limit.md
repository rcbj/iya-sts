---
title: "Requests that carry ML-DSA-87 tokens are accepted, and the header limit is a setting"
kind: fixed
issue: 3235
pr: 3244
backport: "1.2.x"
---

An access token and a DPoP proof both signed with ML-DSA-87 are about 18 KB of
request headers, and with SLH-DSA-SHA2-128s about 22 KB. Over HTTP/1.1 this
service stopped at 16 KB and answered `431`, so a client could not use tokens
the service had issued to it. The limit is now 64 KB.

`http.maxHeaderBytes` sets it for every listener, from 8192 to 65536, and
`listenerMain.maxHeaderBytes`, `listenerDebugger.maxHeaderBytes` and
`listenerRevocation.maxHeaderBytes` for one of them. A custom listener takes
`maxHeaderBytes` in its `tls` settings.

**What to check when you upgrade**

* **`NODE_OPTIONS=--max-http-header-size`** still decides while
  `http.maxHeaderBytes` is at its default. You can remove it.
* **HTTP/2** is held to the same limit. It had none of its own, so a request
  with more than 64 KB of headers may be refused where it was accepted.
* **A main port on plain HTTP** (`global.https` off, behind a proxy that ends
  TLS) now follows the connection settings, which never reached it before:
  `http.keepAliveTimeoutS` (60 seconds, where idle connections closed after
  5), `http.headersTimeoutS`, `http.maxRequestsPerSocket`,
  `http.maxConnections` and `http.maxHeaderBytes`, and each one's
  `listenerMain.*` row. A value you set earlier starts to apply.
* **Requests this service sends** may carry 64 KB of headers, where they
  stopped at 16 KB.

A proxy or load balancer in front has a limit of its own, often 8 KB.
