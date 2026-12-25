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
administrator is of another realm. An access request made before the upgrade
goes by the name, as before. Nothing needs to be configured.
