---
title: "One person's failed request no longer fails another person's"
kind: fixed
issue: 1590
pr: 2797
---

Requests of different people still depended on each other where they wrote a
record in common: an application's sign-in count, a SCIM client's own
session, the list of recent artifacts and delegations, the realm's list of
issued certificates. While one request was being answered the others waited
for it, and if it failed with a server error they were undone and answered
503. One certificate enrollment that failed could refuse every enrollment
being made in the same trust realm.

These records are now written outside the operation, or in it only while
the operation is creating or changing the record itself. The list of issued
certificates and of revocations is kept when an operation is undone, as
before.
