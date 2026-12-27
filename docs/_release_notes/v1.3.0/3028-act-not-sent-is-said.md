---
title: "The pages say that an act a sign-in interrupted was not sent"
kind: fixed
issue: 3028
---

When a sign-in interrupts something a person pressed, the act is not sent
afterwards. The user portal, the console and the reports application now say
so when the page is back, also when the page had no choice to put back, and
name the button. Saving a report definition also sets the groups it is shared
with. Where only that second part was interrupted or refused, the page says
that the definition was saved and its sharing was not.

Approving an agent's request in the portal asks for the sign-in in a window of
its own, so the page stays and one press is enough. Only a browser that opens
no window leaves the page, and says the same when it is back.
