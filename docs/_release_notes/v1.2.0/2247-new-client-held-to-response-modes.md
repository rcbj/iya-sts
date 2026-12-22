---
title: "A new client is held to the response modes its response types need"
kind: behaviour-change
issue: 2247
pr: 2340
---

A client registered through RFC 7591 or OpenID Federation, one of this
service's own seeded clients, and an application created on the console or
through `POST /admin-api/applications/create` with response types now gets an
`oauthResponseMode` list derived from them: the default mode of each response
type (`query` for `code` and `none`, `fragment` for the rest), `form_post`, and
the JARM form of each, `jwt` included. A `code` client is no longer answered in
a fragment, nor an implicit or hybrid client in a query string
(`unauthorized_client`, `STS-OAUTH-1016`). A derived list follows a later
change of the response types; a list an administrator wrote is kept. Clients
stored before this release keep their empty list and are not restricted; the
console marks them "not restricted" so an administrator can tighten them
(ASVS 5.0.0 10.4.12).
