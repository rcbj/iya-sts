---
title: "Docs: a recovery code can sign in a person who has no password"
kind: documentation
issue: 3150
pr: 3151
---

The passkeys page said that a recovery code never signs in a person whose
passkey is their only credential. It does, for a person who has no password,
within what the passkey policy's `recoveryAssurance` allows.
