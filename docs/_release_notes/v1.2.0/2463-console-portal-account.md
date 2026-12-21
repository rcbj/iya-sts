---
title: "The console's portal link keeps the signed-in account"
kind: fixed
issue: 2463
pr: 2464
---

The account menu's link to the user portal now names the person that
console is showing (`login_hint`). The portal uses that name for its
authorization request and then drops it from the address, so a tab that
still remembers a different portal account follows the console's sign-on
session.

A bookmark of `/portal` that holds a stale account, with no such hint, is
unchanged. That name is still sent, and a name with no live session is
still the sign-in screen.
