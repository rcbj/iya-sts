---
title: "A Kerberos enterprise name waits for an index that is not complete yet"
kind: fixed
issue: 3441
---
While the index of `userPrincipalName` values is being completed after an
upgrade, a Kerberos enterprise name that is not a username is answered as
unavailable (`STS-KRB-0275`), so the client asks again.
