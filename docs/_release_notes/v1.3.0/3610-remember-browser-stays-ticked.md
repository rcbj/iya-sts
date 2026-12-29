---
title: "Remember this browser stays ticked once chosen"
kind: added
issue: 3610
pr: 3617
---
After a sign-in with **Remember this browser** ticked, later sign-in screens in
the same browser session draw it ticked. Signing in with it unticked stops
that. What the box does has not changed. The choice is kept in a session
cookie, `sts_remember`, one per trust realm, which names nobody.
