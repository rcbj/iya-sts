---
title: "Units of work: six corrections"
kind: fixed
issue: 1590
pr: 2782
---

* A change that had been answered as stored could still be waiting in memory
  if another operation, not yet finished, had changed the same record. It is
  stored now without that operation's value.
* A notification, a mail or a security event raised by an operation that had
  already been rolled back is no longer sent.
* What an operation leaves to run at its end runs in the trust realm the
  operation was in.
* A refresh that failed after its token had been rotated left the client with
  no working refresh token. The presented token can be used again.
* An operation rolled back because of another is recorded once in the audit
  log, not twice.
* Rolling back a creation in the directory no longer removes a different
  entry that another node has made at the same place since.
