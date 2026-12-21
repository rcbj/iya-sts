---
title: "A CA's name constraint with a malformed base refuses the certificate path"
kind: security
issue: 2744
pr: 2747
backport: "1.1.x"
---

A certificate path is now refused when a CA in it carries a name constraint
whose own base is malformed. That covers a dNSName with a leading period or
a wildcard (`.example.com`, `*.example.com`), an rfc822Name that is not a
mailbox, host or domain, a URI constraint that is not a host or domain, and
an iPAddress whose mask is not contiguous. RFC 5280 section 4.2.1.10 gives
no meaning to such a constraint, so no name below it can be judged inside or
outside it. Until now an excluded subtree with a malformed base excluded
nothing, so a leaf under it passed whatever its names. The refusal is
`malformed` (`STS-PKI-0196`) and names the base. It applies wherever a path
is validated: TLS client certificates, signer and partner certificates, and
every other path check. In the x509-limbo corpus the check refuses only
the five cases built with a malformed base, all of which expect a refusal.

**Upgrading.** Nothing to run. A partner whose CA carries such a constraint
is refused from this release on; the refusal says which base, and the CA
has to be reissued with a well-formed one.
