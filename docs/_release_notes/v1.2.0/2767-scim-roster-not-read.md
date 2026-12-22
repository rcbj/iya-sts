---
title: "SCIM waits when it cannot tell who is an administrator"
kind: fixed
issue: 2767
pr: 2770
---
Where the outbound SCIM client cannot read whether a person is an
administrator, or whether a group confers one of this service's roles, it now
sends nothing and retries the delivery (`STS-SCIMC-0038`). Until now the person
was deprovisioned and the group deleted.
