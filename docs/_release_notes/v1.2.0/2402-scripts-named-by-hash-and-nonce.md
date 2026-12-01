---
title: "every page names its scripts by hash and nonce"
kind: security
issue: 2402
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
