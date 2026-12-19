---
title: "Whether a management API caller is a program is decided in the realm that issued its token"
kind: security
issue: 2767
pr: 2768
backport: "none — the service-account lookup came with #2247, in 1.2.0"
---

The management API asks a person for a recent sign-in before a sensitive act
(`account.recentAuthMinutes`) and never asks a program. Whether a caller was
a service account was looked up in the realm being administered. An
administrator of the service calling `/realm/{id}/admin-api` was therefore
taken for a program when that realm had a service account of the same name,
and was not asked to sign in again. A service account of the default realm
was not found there, and was refused with `insufficient_user_authentication`.

The question is now asked in the realm that issued the token. The same rule
decides the write budget a caller is counted against and what a transaction
identifier is bound to. Recovering an escrowed key
(`POST /admin-api/hardware-tokens/recover-key`) no longer asks a service
account to sign in again.
