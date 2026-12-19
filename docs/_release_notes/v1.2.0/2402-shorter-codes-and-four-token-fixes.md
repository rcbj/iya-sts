---
title: "Authorization codes live 60 seconds in product mode, and four token and cookie fixes"
kind: security
issue: 2402
pr: 2407
backport: "1.1.x"
---
* **Authorization codes expire after 60 seconds in product mode** (ASVS
  5.0.0 10.4.3). `oauth2.authorizationCodeTtlS` still defaults to 300
  seconds in development, and a value you set is kept in either mode. The
  description of `oauth2.redeemedCodeCacheSize` now says how to size it for
  the code lifetime.
* **UserInfo refuses a token whose person was deleted** in product mode,
  with `invalid_token`, as `/account-api`, `/report-api` and `/admin-api`
  already did. It no longer answers such a token with the claims of a new
  person given the same username. The groups endpoint refuses it too.
* **A remembered browser is recognised in product mode.** Its cookie is now
  named like every other cookie of this service, so the prefix product mode
  adds no longer hides it. Browsers holding the cookie keep working.
* **`/docs`, `/policy` and `/tos` no longer describe a test service in
  product mode.** Development keeps its text.
* **The shared JWT verifier needs the caller's list of algorithms.** It no
  longer falls back to the algorithm the token names (RFC 8725 section 3.1).
  Every caller in the service already names one.
