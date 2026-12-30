---
title: "A token with a client's own subject is exchanged for the person it is about"
kind: security
issue: 3568
backport: "1.2.x, 1.1.x"
---

A client registered for pairwise or ephemeral subjects is told a subject of
its own for each person. When a token with such a subject is exchanged, and
whenever the result is renewed, the decision is made on the person it is
about: their account, roles, consent and delegation settings. The new token
keeps the subject the client was told, and neither it nor a refusal says who
the person is. Withdrawing consent, or revoking all of a person's tokens,
covers these tokens too.

**Upgrading.** In product, tokens a pairwise client was issued before the
upgrade are limited. An ID Token can be exchanged only while the session it
came from lasts. A refresh token that came from an exchange is not renewed.
In both cases the client needs a new sign-in.
