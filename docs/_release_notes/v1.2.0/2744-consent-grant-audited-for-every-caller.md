---
title: "Every recorded consent writes its consent.grant audit row"
kind: fixed
issue: 2744
pr: 2747
---

Writing a person's consent onto their entry now always writes one
`consent.grant` audit row, naming who did it, the protocol and the scopes.
Until now only the consent screen wrote that row. A GNAP approval
remembered as consent (`gnap.rememberApprovals`) was written onto the entry
with no row of its own. A consent that could not be written down is still
recorded, and the row says so: a `success` when the person has no entry to
write it on, an `error` (`STS-REG-0029`) when there is no directory. The
consent screen still writes one row per answer, including for an answer that
is only about `authorization_details` and stores no scope.
