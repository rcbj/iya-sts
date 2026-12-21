---
title: "Removing a realm no longer fails other realms' writes"
kind: fixed
issue: 2597
pr: 2610
---

A change to a directory entry of a realm that was being removed could fail
the whole store write it was part of. Every request in that write, in every
realm, was then answered `503 temporarily_unavailable` (`STS-STORE-0066`).
The realm's data key goes with the realm, so the entry could no longer be
read (`STS-STORE-0072`). That change is now left out of the write with a
warning (`STS-STORE-0191`), because the removal deletes the realm's entries
anyway. Every other change in the write is saved. A change to a realm that
still exists, including one removed and created again under the same name,
is never left out.
