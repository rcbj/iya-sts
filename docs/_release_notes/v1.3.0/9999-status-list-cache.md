---
title: "A fetched status list answers for its own issuer"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
The Verifier keeps a foreign issuer's status list per realm, issuer key and
status purpose. It was kept by address alone.
