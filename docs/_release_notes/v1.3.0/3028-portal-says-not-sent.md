---
title: "The user portal says when an act was not sent because of a new sign-in"
kind: fixed
issue: 3028
---

Some acts in the user portal need a newer or a stronger sign-in: approving a
sign-in request (CIBA) or a GNAP grant, and changing how a person signs in. The portal went to the sign-in and came back without a word,
so the act looked done when it still waited. The page now says once that
nothing was sent and names the button that was pressed. The person presses it
again. Nothing is sent without them.

Approving an agent's request asks for the sign-in in a window of its own, so
the page stays and one press is enough. Only a browser that opens no window
leaves the page, and says the same when it is back.
