---
title: "Product mode refuses to issue when a fact the decision rests on cannot be read"
kind: security
issue: 3301
pr: 3302
backport: "1.2.x, 1.1.x"
---

The risk of a sign-in, its registered device, the protocols an application is
declared for, the application a Kerberos service belongs to, a person's
registration status and whether the realm is being removed are facts an
issuance rests on. In product mode, nothing is issued when one of them cannot
be read (`STS-XACML-0363`). A passkey profile that cannot be read requires a
device-bound session (`STS-XACML-0364`), and a required dynamic role is still
asked for when its switch cannot be read (`STS-XACML-0365`). A dynamic role
chosen earlier is not carried into a token while that switch cannot be read,
in either mode. Development mode otherwise goes on, as it does for any other
policy fault. Each of these is logged at most once a minute, with a count.
