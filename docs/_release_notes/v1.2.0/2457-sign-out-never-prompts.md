---
title: "A sign-out never asks the person to sign in again"
kind: behaviour-change
issue: 2457
pr: 2458
---

Ending another session no longer asks for a fresh sign-in. A global
sign-out, an empty selection and a request that names one other session
all proceed on the session already held, in every mode, however old that
sign-in is. The sign-out page draws no sign-in prompt, and neither door
answers with one.

ASVS 5.0.0 7.5.2 asks that ending another session follow a fresh
authentication. That clause is not met on purpose: nothing may stand
between a person and leaving.

Viewing the live sessions is unchanged, and ending any or all of them is
unchanged. When several accounts are signed in on one browser, the page
still asks which account to sign out. Changing how somebody signs in, on
the portal or in the console, still needs a sign-in within
`account.recentAuthMinutes`.

See [Signing out](signing-out.md#post-logout) and
[How one ends](sessions.md#how-one-ends).
