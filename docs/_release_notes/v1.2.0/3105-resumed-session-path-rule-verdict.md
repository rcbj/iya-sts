---
title: "A resumed TLS session is held to its full handshake's refusal on every node, and the refusal is never lost"
kind: security
issue: 3105
pr: 3106
backport: "1.1.x"
---

On the main port and the custom listeners, every client certificate chain
that OpenSSL verifies is also held to this service's path rules (#201). A
chain that breaks one of them is unverified. A resumed TLS session carries
the client's certificate but not the chain above it, so the rules could not
be asked of it again. Outside paranoid PKI mode, a session resumed from a
handshake that broke a path rule therefore authenticated with that chain,
on the same node and on any other that shares the session-ticket key, in
every mode.

#3082 recorded the SHA-224 and curve checks' verdicts for resumed sessions.
That record was kept in a bounded cache, where a refusal could be pushed out
by newer certificates or replaced by a later write.

Now every full handshake records what the SHA-224 and curve checks and the
path rules said, per listener and client certificate, in a store that
replicates to every node and merges so that a refusal always wins:

* A recorded refusal is never overwritten: not by a later handshake that
  passed, not by another node's copy, and not to make room. It stays until
  every session made from that handshake has expired.
* A resumed session whose full handshake was refused is unverified
  (`STS-TLS-0058`), in every mode.
* On a listener that shares an active-active cluster's session-ticket key
  (the main port unless `tls.mainPortSharedTickets` is off, and LDAPS), a
  resumed session whose record has not reached the node waits for it
  before any request is answered or relayed to another cell, for at most
  `tls.resumedChainWaitMs`, and is verified only if the record says the
  chain passed. This now applies in development mode too.
* On a single node, in an active-passive pair, and on a listener with
  tickets of its own, a session resumes on the node that made it and finds
  its record there, so nothing waits. A good session in product no longer
  waits and is then refused because its record was pushed out of the
  cache.
* A resumed session whose verdict is still being settled is not relayed to
  another cell as verified, not recorded as an authentication, and not
  trusted as a TLS-terminating proxy forwarding a client certificate.
* A session made while paranoid PKI mode was on, and resumed after it was
  turned off, is held to its own handshake's path-rule verdict.
* A refusal is extended by every resumed session it makes unverified,
  under paranoid PKI mode too. A listener applies only the checks it asks
  now: on LDAPS and the debugger listener, a path-rule refusal recorded
  under paranoid PKI mode no longer applies once the mode is off.
* A refusal ends early only when a later full handshake on the same
  listener verifies the same certificate through a chain that passes
  every check.

**Upgrading.** Nothing to run. A session resumed on a shared-key listener
just after the upgrade, from a full handshake made before it, has no record:
after `tls.resumedChainWaitMs` it is unverified until the client's next full
handshake. See
[A resumed session on another node](tls.md#a-resumed-session-on-another-node).
