---
title: "A grouped or negated SCIM filter answers what it asks"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
A SCIM filter with a group in it (`a and b and (c or d)`), or a negated one
(`not (a or b)`), could match more people than it named. Each now answers as
RFC 7644 reads it, or is refused with `invalidFilter`. The outbound SCIM client
no longer takes a remote service's empty answer for a person already
deactivated: it is a failure, retried and reported.
