---
title: "The specification list names the Ena and MITRE token-chaining profiles the act chain is built to"
kind: changed
issue: 3097
pr: 3099
---

The `act` chain a token exchange writes begins with the original client
(#443) and carries an `iss` in every entry (#471). Those rules come from two
token-chaining profiles of RFC 8693: section 2.4.1 of the Ena OAuth 2.0
Token Exchange Profile for Chaining Identity and Authorization (a draft), and
MITRE's PR 21-1421 and PR 21-1422. Until now, neither appeared in the list of
specifications this service implements.

Both are now listed, each with a coverage note. Ena is partial: its section
2, chaining within one domain, is followed, and its section 3, chaining
across domains with a JWT authorization grant, is not. MITRE is partial: its
`act` claim rules are followed. See [Specifications](specifications.md) and
[Delegation](delegation.md#act-who-acted).

**Upgrading.** Nothing to run, and no token changes.
