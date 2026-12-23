---
title: "A resumed TLS session is verified only when its ticket came from a full handshake that passed every check"
kind: security
issue: 3105
pr: 3106
backport: "1.2.x, 1.1.x"
---

On the main port and the custom listeners, every client certificate chain
that OpenSSL verifies is also held to this service's path rules (#201), and
on every listener to the SHA-224 and curve checks (#3070, #212). A chain
that fails one of them is unverified. A resumed TLS session carries the
client's certificate but not the chain above it, so none of these checks
could be asked of it again. Outside paranoid PKI mode, a session resumed
from a handshake that broke a path rule therefore authenticated with that
chain, on the same node and on any other that shares the session-ticket
key, in every mode.

1.2.0 (#3082) recorded the SHA-224 and curve checks' verdicts per
certificate, in a bounded cache where a refusal could be pushed out by
newer certificates or replaced by a later write, and in product mode made
a session resumed on another node wait for that verdict on a clock.

Now this service records the session TICKETS of full handshakes whose
chain passed every check the listener asked, and nothing for a handshake
that did not:

* A resumed session is verified only when the ticket it resumes is
  recorded for its listener, with every check that listener asks now. A
  session resumed from a refused handshake is unverified (`STS-TLS-0058`)
  on every node, in every mode, and stays so even after a later full
  handshake of the same certificate passes: that handshake's own tickets
  are recorded, not the refused one's.
* "Every check that listener asks now" includes the SHA-224 check, which
  product mode asks and development mode does not, and which
  `tls.acceptSha224ClientCertificates` waives. A session made in
  development mode, or while that setting is on, from a chain with a link
  signed over SHA-224 or SHA3-224 is unverified once it is resumed in
  product mode with the setting off.
* The record holds digests only: of the ticket's session ID in TLS 1.3 and
  of the session's master secret in TLS 1.2, under a digest of the
  listener. No ticket or session secret is stored. A row lives exactly as
  long as its ticket can be presented: the listener's session lifetime
  from the full handshake.
* On a listener that shares an active-active cluster's session-ticket key
  (the main port unless `tls.mainPortSharedTickets` is off, and LDAPS), a
  TLS 1.3 ticket of a verified handshake is sent only once its record is
  committed. A node it is presented to that has not seen the record yet
  makes one read of the store before the first request is answered or
  relayed; a TLS 1.2 session gets a few such reads. They are bounded
  together by `tls.resumedChainWaitMs`, so a slow store holds a
  connection no longer than that.
* A record that is lost can only make a good session resume unverified
  until the client's next full handshake. It can never make a refused one
  verified.
* A full handshake that was demoted for any reason, including a status
  check that could not be made under paranoid PKI mode, records none of
  its tickets.
* The record holds 262,144 tickets per process, about 360
  client-certificate full handshakes a second across a cluster at the
  default session lifetime. When it is full, the ticket that expires
  soonest is forgotten first, whichever node recorded it. While the
  persistence store is down it stops growing at that bound, and new
  tickets go unrecorded (`STS-TLS-0108`, logged once) until there is room
  again.
* `tls.resumedChainWaitMs` bounds the reads made for a ticket's record,
  as it bounds the wait for a resumed session's certificate chain (#406)
  and paranoid PKI mode's own verdict (#1360). At `0` no read is made, and
  a session resumed on another node before its record arrived is
  unverified.
* A resumed session whose verdict is still being settled is not relayed to
  another cell as verified, not recorded as an authentication, and not
  trusted as a TLS-terminating proxy forwarding a client certificate.

**Upgrading.** Nothing to run. A session resumed just after the upgrade,
from a full handshake made before it, has no recorded ticket and is
unverified until the client's next full handshake. See
[A resumed session on another node](tls.md#a-resumed-session-on-another-node).
