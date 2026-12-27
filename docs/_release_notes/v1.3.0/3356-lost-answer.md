---
title: "A page whose answer never arrives says so"
kind: fixed
issue: 3356
backport: "1.2.x"
---

A page of the console, the user portal, the reports application or the sign-in
waited for ever when an answer it needed was cut off or never ended. A read
whose connection went away is now asked for once more. A read that nothing
arrives for in a minute ends, and the page names what did not arrive and
offers to try again. A request that changes something is never sent a second
time by itself.

Once the sign-in is done, the console says that it is loading, and no longer
that you are signing in.
