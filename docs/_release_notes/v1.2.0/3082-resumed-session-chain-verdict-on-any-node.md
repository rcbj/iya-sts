---
title: "A TLS session resumed on another node gets its full handshake's chain-check verdict"
kind: security
issue: 3082
pr: 3087
backport: "1.1.x"
---

A resumed TLS session carries the client's certificate but not the chain
above it. Two checks therefore run only on a full handshake: product mode's
check for a signature over SHA-224 or SHA3-224 (#3070), and the check that
every key in the chain is on a NIST curve (#212).

The result of a refused full handshake was recorded, and the record
replicates between nodes. But outside paranoid PKI mode, a session resumed
on another node before the record reached it authenticated with the refused
chain. In an active-active cluster this could happen on the main port and
on LDAPS, where nodes share one session-ticket key.

Now every full handshake records its verdict, whether the chain was accepted
or refused:

* A resumed session whose full handshake was refused is unverified
  (`STS-TLS-0058`), in every mode. This also covers a curve refused on an
  intermediate certificate on a single node, which nothing covered before.
* In product mode, a resumed session whose record has not reached the node
  waits for it before any request is answered, for at most
  `tls.resumedChainWaitMs`. It is verified only if the record says the chain
  was accepted. If the record says refused, or nothing arrives in time, the
  session is unverified until the client's next full handshake.
* Paranoid PKI mode is unchanged.
* Development mode does not wait.

**Upgrading.** Nothing to run. In a product cluster, a client whose session
resumes on another node before the record replicates may wait up to
`tls.resumedChainWaitMs` (2000 ms by default) on its first request. A
session resumed just after the upgrade, from a full handshake made before
it, has no record. After that wait it is unverified until the client's next
full handshake. See
[A resumed session on another node](tls.md#a-resumed-session-on-another-node).
