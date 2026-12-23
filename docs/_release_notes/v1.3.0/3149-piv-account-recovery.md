---
title: "Account recovery is held to a PIV card as it is to a passkey"
kind: security
issue: 3149
pr: 3154
backport: "1.2.x"
---

The passkey policy's `recoveryAssurance` limits what an account recovery
reaches for a person who holds a passkey. A person whose strong sign-in was a
PIV card was not covered: a password reset link, a recovery code or an emailed
code brought them back with nothing asking for a card. They are covered now.
In product mode, the next sign-in reaches no application until the person
registers a passkey, or signs in with a card that did not come from the
recovery itself.

A card sign-in followed by a second factor also forgot the card, so the
certificate a re-issued card replaced was not revoked when the new one was
first used. It is now.
