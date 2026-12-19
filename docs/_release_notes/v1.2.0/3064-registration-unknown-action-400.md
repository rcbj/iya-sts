---
title: "An unknown registration action is refused 400, naming the actions"
kind: fixed
issue: 3064
pr: 3063
---

`POST /admin-api/registration/<action>` and
`POST /admin-api/registration/links/<action>` answered Express's 404 to an
action they do not have. They now refuse it 400 with the sentence every
other management API family writes, naming the actions there are (approve
and reject; revoke), as `STS-SREG-0049`. The operations, their paths and
their bodies are unchanged.
