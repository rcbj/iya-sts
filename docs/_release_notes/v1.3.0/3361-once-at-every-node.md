---
title: "An account choice, a consent answer, an ACME key and SPIFFE evidence count once on every node"
kind: security
issue: 3361
pr: 3362
backport: "1.2.x, 1.1.x"
---

Four things that count once on a single node now count once across every
node that shares a PostgreSQL or MariaDB store:

* the account a person chose when several are signed in in one browser, for
  the one request it was chosen for;
* the answer a person gave on the consent screen, for the one authorization
  request it was given for;
* an ACME account key: one key is the key of one account in a realm, whether
  the account is opened with it or changes to it;
* the attestation of a SPIFFE agent with evidence that is not re-attestable.

A single node holds the last two to the same rule when requests arrive
together. When the store cannot be asked, the choice and the consent answer
do not count and the person is asked again, the ACME request is answered 500
(`STS-ACME-0099`) and the attestation UNAVAILABLE (`STS-SPIFFE-0075`); each
may be tried again.

**Upgrading.** Nothing to run.
