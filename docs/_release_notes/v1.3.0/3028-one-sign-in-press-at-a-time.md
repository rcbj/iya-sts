---
title: "Pressing Sign in twice no longer refuses the second step"
kind: fixed
issue: 3028
---

The step after a password, such as a passkey or an authenticator code, is
drawn in place. Until it was drawn, the password form was still on the page
and still sent. A second press there was sent for a sign-in already spent, so
the page could show a refusal over the step that had just begun. The page now
sends one act at a time: a press made while the last one is still being
answered does nothing.
