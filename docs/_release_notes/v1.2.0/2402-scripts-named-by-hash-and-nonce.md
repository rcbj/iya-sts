---
title: "Every page names its scripts by hash and nonce"
kind: security
issue: 2402
pr: 2411
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

Every page that runs a script now names that script in its
Content-Security-Policy by the script's SHA-384 hash and a nonce fresh for
each response, instead of allowing any script from the service's own origin
(`'self'`). Each `<script>` tag carries the matching `integrity` and `nonce`
attributes. This covers the console, the user portal, the reports
application, the front door, the sign-in and sign-out screens, the consent
screen, the GNAP interaction pages, the federation pages, the protocol
description pages, the four automatic form-post pages and the
fragment-encoded federation response page. `frame-ancestors` and `base-uri`
are kept as before. Nothing needs configuring; a browser that does not check
hash sources on external scripts still loads them by the nonce.

**A page and its scripts must now come from the same build.** During a
rolling upgrade, or with cells on different images, a load balancer that
does not keep a browser on one node can serve a page from one build and its
script from another, and the browser refuses the script. A proxy or CDN that
rewrites JavaScript breaks every scripted page the same way. Use session
affinity or drain old nodes during an upgrade, and turn script rewriting off
for this service; see
[Browser requirements](browser-requirements.md#deployments-that-can-break-a-page-through-the-script-hashes).
