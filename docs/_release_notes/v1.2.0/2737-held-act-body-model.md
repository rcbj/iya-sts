---
title: "Pending approvals list a held act whose body omits an optional choice"
kind: fixed
issue: 2737
pr: 2739
---

With `admin.dualControl` on, an act the Management API accepted without a
member its handler would have refused (a role grant naming no role, or the
empty one) was held, and then its answer and every
`GET /admin-api/approvals` failed with a server error until the held request
expired. The held body is now held to what the API checks when it takes the
request.
