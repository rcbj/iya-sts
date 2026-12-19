---
title: "The values held for putting a refused request back are freed and bounded"
kind: fixed
issue: 2483
pr: 2495
---

The values kept so that a refused request could be put back (#2454) were
never freed when minted state is not written to the database — development
mode on PostgreSQL or MariaDB, or a store with no key-encryption key — nor
for realm and settings writes, counters, and every directory entry written.
A long-running process grew without bound and held copies of session,
token and directory values. They are now freed when their save commits, and
when the write is discarded unwritten.

They are also bounded. A request that would pass the bound is taken off the
put-back path: a value it wrote that cannot be stored still refuses it, but
nothing it wrote is put back (`STS-STORE-0187`). A refused request's key that
another save has already sent is left as that save stores it, so memory and
the database agree (`STS-STORE-0188`). The persistence status reports both
under `minted.scope`, with how many values are held.

A directory entry put back after a refused request now updates the group
memberships and listings derived from it at once.
