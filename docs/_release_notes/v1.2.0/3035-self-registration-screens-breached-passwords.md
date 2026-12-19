---
title: "Self-registration refuses a password known from a data breach"
kind: security
issue: 3035
backport: "none — self-registration (#1395) is new in 1.2.0"
---

* In product mode, native self-registration now checks the chosen password
  against Pwned Passwords before setting it, as every other way of setting a
  password does. A password that has appeared in a data breach is refused
  with the same message, and no account is created. Until now it was set and
  only caught at the person's first sign-in.
