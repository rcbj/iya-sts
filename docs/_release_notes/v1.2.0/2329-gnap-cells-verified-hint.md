---
title: "GNAP's cell routing reads only a verified assertion"
kind: security
issue: 2329
---

In a service deployed as several [cells](cells.md), a [GNAP](gnap.md) grant
request whose `user` member carries an ID Token or a SAML assertion is sent
to the cell where that person is homed. The cell routing hint now reads only
a verified assertion, through the same reader the grant itself uses, so an
assertion that does not verify gives no hint and the request is served where
it arrives. The grant's own checks of the assertion, including whether the
presenting client is its audience, are unchanged. A single-cell deployment is
not affected.
