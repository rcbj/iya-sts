---
title: "A rolled-back change to a person or device never reaches the database"
kind: fixed
issue: 1590
pr: 2773
---

On PostgreSQL, a change to a person or a device was written to the database
while the operation making it was still running, and stayed there if that
operation then failed and was rolled back. It is now held back until the
operation's answer is handed over, as other entries are.

Two related faults are fixed. The claim that stops two nodes from creating
the same name at once is now given up together with the new entry, not
before it. A change that depends on an entry being unchanged, such as a
password hash upgrade or a new DID key pair for an application, is again
refused when another node changed the entry first. Such an operation has
its changes written before it finishes, so that the database can decide;
if it then fails, they are written back over.
