---
title: "A person is told when something waits for them"
kind: added
issue: 3322
---

Nobody has to keep the user portal open and reload it. When an agent's request
waits for an approval, everybody who is asked gets an email with a link to the
page, and the portal they have open shows a banner, or adds the request to the
list they are looking at. The same goes for notices about agents, requests to
sponsor one, and requests over CIBA, GNAP and UMA. An ordinary CIBA request is
also mailed in a realm that turns on `oauth2.cibaMailPerson`, which is off by
default.

The portal is told by a Shared Signals event of this service's own,
`attention`, on the portal's stream only. `GET /account-api/announcements`
answers it as `attention`.
