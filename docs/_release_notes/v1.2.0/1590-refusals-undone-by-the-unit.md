---
title: "An operation refused after it wrote is rolled back whole"
kind: changed
issue: 1590
pr: 2933
---

Five operations can refuse after they have already written something:

- a SCIM create whose resource turns out invalid;
- a self-registration that does not finish;
- a person created as a service account who cannot be flagged as one;
- an LDIF application import whose client secrets cannot be stored;
- a product realm whose administrator cannot be given a password.

Each of these is now rolled back by its unit of work. Everything the operation wrote is undone together, not only the one entry it used to delete by hand. No account signal is sent about a person who never existed, and the audit log records the rollback as `persistence.unit-rolled-back` with the reason.

The answers and error codes are unchanged. In memory mode, and with `persistence.atomicUnits` off, each operation still undoes its own step as before.

The persistence page now describes what one unit of work guarantees and where that guarantee stops.
