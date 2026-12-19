---
title: "A service administrator's protected console writes work in a trust realm"
kind: fixed
issue: 2491
pr: 2565
---
Earlier 1.2.0 development builds refused every write the console protects
with a transaction identifier (regenerating a client secret, granting a
role, deleting an entry and the rest) when a service administrator, signed
in through the default realm, made it in a trust realm: the identifier was
refused with "That operation cannot be started." The sign-on session of the
administrator's token is now looked up in the realm that issued the token,
as the management API's own gate already did.
