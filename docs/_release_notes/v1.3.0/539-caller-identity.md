---
title: "Who a caller is in a realm is answered in one place"
kind: security
issue: 539
backport: "1.2.x, 1.1.x"
---
Who an administrator is while working in another realm, and whose an access
request is, are each answered in one place now, and by the directory entry. An
administrator's own settings, such as the console's language, are kept on their
own entry. A realm's audit log says in `actorRealm`, in a row's detail, when an
administrator is of another realm. The same answer is used for AI agents, and
an agent's exported audit trail names an administrator by the entry of their own
realm. An access request recorded without an entry is compared by name. An
access request is refused, to be made again, while the directory cannot be read
(`STS-AUTHZEN-0200`). Nothing needs to be configured.
