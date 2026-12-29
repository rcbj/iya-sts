---
title: "A client certificate stops working with its holder's account"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
The XACML endpoints, the remote enforcement point endpoints, AuthZEN and SCIM
accepted the client certificate of a person whose account was disabled. They
refuse it now, and SCIM refuses the person's Digest and HOBA credentials too. A
certificate this service issued now names whoever holds it today: after a
rename it stays its holder's, and an application's certificate is never taken
for a person of the same name.
