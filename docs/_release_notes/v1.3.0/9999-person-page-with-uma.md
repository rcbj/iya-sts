---
title: "A person who holds a UMA permission can be looked up again"
kind: fixed
issue: 9999
backport: "1.2.x"
---
`GET /admin-api/users?user=` and the console's page of a person answered an
error while the person held a live UMA permission, or had a request waiting for
their approval. The answer's model described those permissions wrongly.
