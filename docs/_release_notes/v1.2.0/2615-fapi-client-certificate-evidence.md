---
title: "Evidence for a replaced FAPI client certificate"
kind: changed
issue: 2615
pr: 2616
---

A FAPI 1.0 Advanced relationship's TLS client certificate now records where
it was issued (the realm, the relationship, the caller and the issuing CA),
and every write of it and every change in the certificate a relationship
presents is logged with its serial, `x5t#S256`, subject, issuer and
`notBefore`. A write of the certificate by anything other than its one
writer is logged as `STS-LDAP-0305`, and presenting a certificate issued for
another relationship or realm as `STS-FED-0258`. Neither changes what is
presented. They are there to find what replaced a relationship's
certificate in the OpenID Foundation's `fapi1adv-mtls-cl` client plan.
