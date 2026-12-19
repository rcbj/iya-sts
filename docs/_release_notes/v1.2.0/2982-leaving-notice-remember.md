---
title: "A leaving notice can remember Continue for a site, for the session"
kind: added
issue: 2982
pr: 2985
---
The notice shown before a link or a protocol redirect leaves this service
has a box, not ticked: *Don't ask again for* the site *during this
session*. Continue with it ticked, and later links and redirects to that
site (its scheme, host and port) open without the notice until the session
ends or the person signs out. The choice is kept for the person signed in,
so somebody else in the same browser is asked again, and Cancel is never
kept. On a partner's form page the choice is a second button, so the
partner receives exactly the fields it always did. The setting is
`security.leavingNoticeRemember`, on by default. See
[Security in product mode](product-security.md#browser-pages).
