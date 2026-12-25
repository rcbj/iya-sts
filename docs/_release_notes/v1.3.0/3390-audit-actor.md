---
title: "An audit row's actor carries the realm of an administrator of another one"
kind: changed
issue: 3390
---
The form of the `actor` value changes for such rows: in a realm's audit log,
the actor of an administrator who is a person of another realm is their name
and that realm, as in `alice (realm default)`, where it was the name alone. A
system that reads the audit log and compares `actor` as a whole has to allow
for it; `actorRealm` in the row's detail still gives the realm by itself. The
console's actor search, the links to a person's page and the passkey ceremony
report go by the new value. A search for `alice` finds these rows as before.
Every other row, and rows written earlier, keep the actor they have.
