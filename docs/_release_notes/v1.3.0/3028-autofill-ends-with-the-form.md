---
title: "Submitting the sign-in form ends the passkey autofill"
kind: fixed
issue: 3028
---

The username field's passkey autofill stayed active while a submitted
password was being checked. A passkey chosen in that moment was sent for a
sign-in that the password had already used, and it was refused. Submitting
the form now ends the autofill. If the password is refused, the screen offers
the autofill again.
