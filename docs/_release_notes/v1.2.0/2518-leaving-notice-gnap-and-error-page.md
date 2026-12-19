---
title: "GNAP's finish and the authorization error page ask before leaving too"
kind: security
issue: 2518
pr: 2551
backport: "none — the feature is new in 1.2.0"
---
In product mode, GNAP's finish redirect to the client now stops on the
"you are leaving" page as other protocol redirects do, and the
authorization error page no longer refreshes to the client on its own while
that page would ask. A path such as `/\host` is treated as another site.
`docker-compose.yml` and `docker-compose-quick.yml` now pass
`STS_SECURITY_PROTOCOL_LEAVING_NOTICE` to the container. See
[Security in product mode](product-security.md#browser-pages).
