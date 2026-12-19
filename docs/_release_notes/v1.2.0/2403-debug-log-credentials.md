---
title: "The debug request log writes no credential found in a URL"
kind: security
issue: 2403
pr: 2409
backport: "1.1.x"
---
At `debug` level in product mode, the request log now replaces the value of
every URL parameter that carries a credential (`code`, `access_token`,
`id_token`, `SAMLResponse` and the rest) with `(redacted)`, in a request's
path and query and in the query and fragment of a `Location`,
`Content-Location` or `Referer` header. The rest of the URL is kept.
Development mode writes them as before. See
[Logging inventory](logging-inventory.md#log-level).
