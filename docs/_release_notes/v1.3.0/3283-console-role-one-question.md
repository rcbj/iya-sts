---
title: "Whoever holds a console role is treated as an administrator, however they hold it"
kind: security
issue: 3283
backport: "1.2.x, 1.1.x"
---

Admin Read, Admin Write and Security Administrator can be held by a person, by
a service account and by an application. Every rule for administrators now asks
one question about all of them.

After upgrading:

* Somebody who is a Security Administrator only falls under the rules for
  administrators too. One who has no second factor yet is led to set one up at
  the next sign-in.
* Changing the credentials of an application that is a Security Administrator
  needs that role. A script that rotates or reads the secret of
  `sts-api-client` needs a token with `admin:security`.
* Look for `STS-XACML-0362` in the log. It names a role entry whose
  `roleConferredBy` value has no effect and should be taken off.
