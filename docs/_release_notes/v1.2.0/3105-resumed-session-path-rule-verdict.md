---
title: "A TLS session resumed on any node gets its full handshake's path-rule verdict"
kind: security
issue: 3105
pr: 3106
backport: "1.1.x"
---

On the main port and the custom listeners, every client certificate chain
that OpenSSL verifies is also held to this service's path rules (#201). A
chain that breaks one of them is unverified. A resumed TLS session carries
the client's certificate but not the chain above it, so the rules could not
be asked of it again.

Outside paranoid PKI mode, a session resumed from a handshake that broke a
path rule therefore authenticated with that chain. This happened on the same
node and on any other node that shares the session-ticket key. It happened
in every mode.

Now every full handshake records the path rules' verdict, and the record
replicates to every node, as #3082 did for the SHA-224 and curve checks:

* A resumed session whose full handshake broke a path rule is unverified
  (`STS-TLS-0058`).
* In an active-active cluster, on a listener that shares the cluster's
  session-ticket key (the main port, unless `tls.mainPortSharedTickets` is
  off), a resumed session whose record has not reached the node waits for
  it before any request is answered or relayed to another cell, for at
  most `tls.resumedChainWaitMs`. It is verified
  only if the record says the chain met the rules. This applies in
  development mode as well as product, because the rules demote in both.
* On a single node, in an active-passive pair, and on a listener that does
  not share the ticket key (a custom listener), a session always resumes on
  the node that made it, so the path-rule verdict is not waited for. If
  its record has been dropped from the store, OpenSSL's verdict stands, as
  before.
* A resumed session whose verdict is still being settled is no longer
  relayed to another cell as verified, recorded as an authentication, or
  trusted as a TLS-terminating proxy forwarding a client certificate.
* A session made while paranoid PKI mode was on, and resumed after it was
  turned off, keeps the verdict paranoid mode gave its full handshake.
* Paranoid PKI mode is unchanged.

**Upgrading.** Nothing to run. In an active-active cluster, a client whose
session resumes on another node before the record replicates may wait up to
`tls.resumedChainWaitMs` (2000 ms by default) on its first request. A
session resumed just after the upgrade, from a full handshake made before
it, has no record. After that wait it is unverified until the client's next
full handshake. See
[A resumed session on another node](tls.md#a-resumed-session-on-another-node).
