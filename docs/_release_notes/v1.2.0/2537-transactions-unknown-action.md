---
title: "An unknown action under /admin-api/transactions is a 400 that names the four"
kind: fixed
issue: 2537
pr: 2538
---

`POST /admin-api/transactions/{action}` with an action other than `status`,
`revoke`, `probe` or `probe-navigation` was answered 404 by the router. It
is now 400, `STS-TXN-0028` in the audit log, and the answer names the four
actions, as every other action resource of the management API does. The
four operations, their scopes and their documents are unchanged. See
[Transaction replay protection](transactions.md#the-admin-console).
