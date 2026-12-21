---
title: "The management API's request schemas state what its handlers refuse"
kind: fixed
issue: 1394
pr: 2697
---

The OpenAPI documents described request bodies more loosely than the service
reads them, so a body that conformed to a schema could still be refused with
400. The schemas now state those rules:

* Every string query parameter, in every document, carries the
  control-character pattern that every query value is already held to
  (`STS-HTTP-0011`).
* Every management request integer carries the ±9007199254740991 bound that
  was already enforced.
* About 150 members of about 100 operations now state their rules: a name
  that may not be blank, the syntax of an identifier or a claim name, a
  length, a numeric range, a list that may not be empty, a closed set, and a
  policy setting's yes-or-no text (`true`, `on`, `1`, `false`, `off`, `0`).
* Rules that depend on the mode, a setting, stored data, or more than one
  member — "exactly one of `add`, `remove` or `cancelPending`", "product mode
  requires `evidence`" — are stated in the operation's or member's
  description.

The service accepts and refuses exactly what it did before. A rule the
handler states in its own words stays the handler's: the schema marks it with
`x-handler-refuses`, the request validator leaves it alone, and the refusal
names the thing to fix, as before. Several published examples that the
handler refused are corrected. Among them, the factor-clearing operations'
examples now carry `evidence`, which product mode requires.

**Upgrading.** Nothing to run. A client generated from the documents may now
check these rules before it sends a request.
