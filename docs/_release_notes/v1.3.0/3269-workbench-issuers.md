---
title: "The Certificate Workbench offers a realm the authorities of its own branch"
kind: security
issue: 3269
pr: 3306
backport: "1.2.x, 1.1.x"
---

The Certificate Workbench offers a realm its own Intermediate and Issuing CA,
and the authorities issued under them or made self-signed there. The service
Root, and an authority directly under it, are offered in the default realm.
Importing a service Root is a service administrator's act, and two-person
approval of it is the default realm's.

Nothing already issued or stored changes. A certificate chain shown or exported
in a realm still ends at the Root.
