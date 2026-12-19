---
title: "Breached-password screening checks a bundled list when Pwned Passwords cannot be reached"
kind: security
issue: 3040
pr: 3051
backport: "none — a new setting and a bundled data file are a feature, not a 1.1.x patch"
---

Breached-password screening (`risk.breachCheck`, product mode) asked only
the Pwned Passwords range API. When the API did not answer — an air-gapped
or egress-blocked deployment, or an outage — the password was set
unscreened, so nothing was checked at all.

A list of the ten thousand most common passwords is now bundled with the
service and checked on every password set, whether or not the API answers,
in lower case. A password on it is refused with the breach refusal
(`STS-AUTHN-0222`), and the API is not asked about it. The list is SecLists'
`Passwords/Common-Credentials/10k-most-common.txt`, under the MIT licence;
`LICENSE.md` carries its notice.

A new setting, `risk.breachCheckFailClosed`, off by default in every mode,
refuses a password the API could not be asked about, with a request to try
again (`STS-AUTHN-0646`), instead of setting it unscreened
(`STS-AUTHN-0224`). Turn it on only if no password may be set unscreened:
while the API is unreachable nobody can set a password.

**Upgrading.** Nothing to run. A product service with `risk.breachCheck` on
now refuses a password on the bundled list even when the API is unreachable.
See [Breached passwords](risk-scoring.md#breached-passwords).
