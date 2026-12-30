---
title: "The console's footer says what a restart keeps"
kind: fixed
issue: 3600
---

The line at the foot of every admin console page now says what this service
keeps across a restart: the directory and the settings alone, those and the
signing keys, or the sessions, the tokens and the other issued records as well.
`GET /admin-api/console` answers the same two facts, as
`persistence.keepsSigningKeys` and `persistence.keepsIssued`.
