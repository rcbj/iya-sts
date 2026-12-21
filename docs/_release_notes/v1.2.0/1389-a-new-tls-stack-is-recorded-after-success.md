---
title: "A new TLS stack is recorded after a successful sign-in"
kind: behaviour-change
issue: 1389
pr: 2749
---

A browser update changes the TLS client fingerprint (JA4). That used to
count as soon as the sign-in was scored, before any decision. At MEDIUM the
issuance policy asked for a security key. A person who holds none was
refused, and the next attempt from the same browser was no longer new,
because the refused attempt had already taught the history the stack.

The fingerprint is now recorded only after the sign-in succeeds. A refusal
leaves it unseen, so a retry is still `new-tls-stack`. The assessment still
scores and logs the change. A rise that is that signal alone, with the
score without it still below MEDIUM, is not stepped up. A companion signal
still asks for a security key, and HIGH is unchanged. The risk
page's assessment row carries `tlsOnly` when that is so.

The sign-in screen says the credential was accepted and the sign-in was
refused by policy, without naming the level or a signal. A program — the
password grant, WS-Trust, the KDC — is still told only that authentication
failed.

**Upgrading.** Nothing to run. A realm that keeps its own `role-issuance`
document, and that document lists `new-tls-stack` without excluding
`urn:sts:xacml:risk-tls-only`, keeps the old step-up until the document is
rebuilt from the template. See
[Risk scoring](risk-scoring.md#how-a-score-decides).
