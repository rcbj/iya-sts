---
title: "PKI: each authority's issued and revoked lists can be searched and paged again"
kind: fixed
issue: 3025
pr: 3033
---

On Protocols → PKI, the search box and the page links of each authority's
issued list and revoked-serials list did nothing: the console dropped their
parameters (`ca-<scope segment>-<ca>-issuedq`, `…-issuedPage`, `…-orphansq`,
`…-orphansPage`), and `GET /admin-api/pki` refused them as undeclared
(`STS-API-0142`), although its description named them. The operation now
declares them as one parameter, `revocationLists`, an object exploded into
the query whose members are matched by pattern, and the console asks for
them, so a certificate past the first five of an authority's list can be
found and revoked from the console again.
