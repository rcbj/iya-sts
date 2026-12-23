---
title: "A selective-disclosure signature covers the text it is about"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
A claim holding text such as `_:alpha` in an `ecdsa-sd-2023` or `bbs-2023`
credential was signed without that text, so a holder could change it. A member
that names nothing under its context is now refused rather than left out. An
`ecdsa-sd-2023` credential also follows the realm's Data Integrity algorithm
settings.

A credential signed earlier with such text in it no longer verifies and has to
be issued again.
