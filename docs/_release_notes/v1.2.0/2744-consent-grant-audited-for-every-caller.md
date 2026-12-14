---
title: "every recorded consent writes its consent.grant audit row"
kind: fixed
issue: 2744
---

Writing a person's consent onto their entry now always writes one
`consent.grant` audit row, naming who did it, the protocol and the scopes.
Until now only the consent screen wrote that row. A GNAP approval
remembered as consent (`gnap.rememberApprovals`) was written onto the entry
with no row of its own. A consent that could not be written down is still
recorded, as a `warning`. The consent screen's row is unchanged: one row per
answer, as before.
