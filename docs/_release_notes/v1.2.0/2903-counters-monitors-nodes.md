---
title: Counters and monitor lists kept correctly when several nodes write them
kind: fixed
issue: 2903
pr: 2929
---

On a cluster, several counters and console lists were read, changed and
written back whole by whichever node handled a request, so two nodes
writing at once could lose a count or bring back something another node
had cleared. They now merge:

- **Learned passkey clients** keep every person's failure, and a client
  cleared by a successful registration or by an administrator is no longer
  learned again from another node's older copy.
- **OpenID Provider Command** account states and client metadata keep the
  later recorded answer.
- **The Metadata Query refusals** on the SAML 2.0 page and **the names a
  federation partner sent that were not mapped** keep every entry.
- **The Android attestation recheck** no longer skips a key registered
  just before a recheck on another node.
- **Failed emailed codes and links** are counted across nodes, so the
  failure limit is reached on time.
- **Unknown opaque access tokens** presented to introspection, revocation
  or the Management API count against one limit shared by every node.
