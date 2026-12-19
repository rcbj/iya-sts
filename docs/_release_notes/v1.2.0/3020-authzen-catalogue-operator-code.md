---
title: "An AuthZEN catalogue row that names an error code is refused"
kind: fixed
issue: 3020
pr: 3029
---

A row of a realm's AuthZEN attribute catalogue whose description, or any
other member, contains an operator error code (`STS-…-NNNN`) is now refused
when it is written, with STS-AUTHZEN-0172. The row is returned on every page
and answer that lists the catalogue, and an error code is recorded rather
than sent. The refusal does not quote the value. This applies to the AuthZEN
tab's `set-attribute` act and to a direct `authzenAttribute` write on the
`sts-authzen-api` application. A row already stored is still read.
