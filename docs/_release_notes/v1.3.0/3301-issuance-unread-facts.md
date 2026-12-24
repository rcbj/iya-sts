---
title: "Product mode refuses to issue when a fact the decision rests on cannot be read"
kind: security
issue: 3301
pr: PRNUM
backport: "1.2.x, 1.1.x"
---

The risk of a sign-in, its registered device, the protocols an application is
declared for and a person's registration status are facts the issuance policy
decides on. In product mode, nothing is issued when one of them cannot be read
(`STS-XACML-0363`). A passkey profile that cannot be read requires a
device-bound session (`STS-XACML-0364`), and a required dynamic role is still
asked for when its switch cannot be read (`STS-XACML-0365`). Development mode
goes on, as it does for any other policy fault.
