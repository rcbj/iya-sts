---
title: "A request_uri fetch and the RFC 9728 import share the outbound limits"
kind: security
issue: 2321
pr: 2368
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
Two outbound calls kept only an inactivity timeout and Node.js's global
agent, so a host answering a byte at a time held them open for as long as
it liked: the fetch of a client's registered `request_uri` (RFC 9101) and
the import of a protected resource's metadata (RFC 9728) on Applications →
New. Both now share the limits every other outbound call has (ASVS 5.0.0
13.2.6): the connection caps, the connect timeout and an overall deadline.
`oauth2.requestUriTimeoutMs` (5000) is now the deadline for the whole
`request_uri` fetch, including the wait for a connection, the handshake and
the answer, where it bounded only a silence. The import's deadline is
`federation.outboundDeadlineMs`. The refusals and their codes are
unchanged. See [Dependencies](dependencies.md).

**Upgrading.** Nothing to run. A `request_uri` host that took longer than
`oauth2.requestUriTimeoutMs` in all, while sending something within each
interval, is now refused; raise the setting if a client needs longer.
