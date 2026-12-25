---
title: "An audit row's actor carries the realm of an administrator of another one"
kind: changed
issue: 3390
---
In a realm's audit log, the actor of an administrator who is a person of
another realm now carries that realm, as in `alice (realm default)`. The
console's actor search, the links to a person's page and the passkey ceremony
report go by it. A search for `alice` finds these rows as before. Rows written
earlier keep the actor they have.
