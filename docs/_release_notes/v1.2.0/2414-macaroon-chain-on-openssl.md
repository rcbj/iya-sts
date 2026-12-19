---
title: "GNAP macaroons are computed by node's OpenSSL"
kind: security
issue: 2414
pr: 2416
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
The HMAC-SHA256 chain of a GNAP `macaroon` access token is now computed by
node's OpenSSL, not by the `macaroon` npm package's JavaScript
implementation (ASVS 5.0.0 11.2.1). The algorithm is libmacaroons' and is
unchanged, so a macaroon issued before the upgrade still verifies, and one
issued after verifies with any libmacaroons implementation. The package, and
the `sjcl`, `tweetnacl` and `tweetnacl-util` it brought, are no longer in the
service image. Third-party caveats are still refused. See
[GNAP](gnap.md#access-token-formats).

**Upgrading.** Nothing to run. A resource server keeps the `gnapMacaroonKey`
it holds.
