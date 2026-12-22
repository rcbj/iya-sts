---
title: "Conditional access names its actions the way every other management resource does"
kind: fixed
issue: 3023
pr: 3027
---

`POST /admin-api/conditional-access/{action}` refused an unknown action with
"The action is not one of …". It now answers the sentence every other
`/admin-api` action resource uses, `Unknown action "x". The seven are: save,
remove, import, export, simulate, history, clear.`, which is what the
management API's own parity check reads. The test of the API's scopes also
names conditional access's `export`, `simulate` and `history` beside the
transaction status as the POSTs that only read and so need `admin:read`.
