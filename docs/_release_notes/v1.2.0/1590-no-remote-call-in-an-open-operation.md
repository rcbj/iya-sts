---
title: "Nothing is changed at another party while the operation that asked for it is still open"
kind: behaviour-change
issue: 1590
pr: 2910
---

A call that changes something at another party is now made only with the
operation's own writes committed, and with no transaction of this service
waiting for the answer.

* **A GNAP push finish** and **an AuthZEN access request's callback** are sent
  after the decision has committed, and never for one that was rolled back.
  The page a person sees after a GNAP decision no longer says whether the
  client was told, because it is drawn first. A push that failed is in the
  audit log.
* **Registering this service at a federation partner** (`fedRegister`), and
  **creating, changing or deleting a Shared Signals stream at a partner**,
  first record what is about to be done. If the result cannot be recorded, or
  the process stops, the change is undone at the partner: the new client is
  deleted with RFC 7592, the new stream is deleted, a changed stream is put
  back, and a deletion is finished. The scheduler job
  `persistence.remote-compensate` does this for a process that stopped. A
  change that cannot be undone is written to the audit log as
  `persistence.remote-compensation`, naming what is left at the partner.
* Two administrators who register one relationship at the same time now make
  one client at the partner, not two.
* The `description` of a stream created at a partner ends with a reference
  this service uses to find it again.
