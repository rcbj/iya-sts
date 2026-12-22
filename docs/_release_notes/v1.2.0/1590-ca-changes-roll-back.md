---
title: "A failed operation's certificate authority change and new realm are undone"
kind: behaviour-change
issue: 1590
pr: 2753
---

When an operation that changed a certificate authority fails and is rolled
back, the authority goes back to what it was before. A certificate it issued
loses its slot, but its serial stays in the issued register, so OCSP still
answers about it. A revocation it made stays, as does the CRL number it
reached. A rebuild that had already superseded the Intermediate it replaced
keeps the new branch, because that supersession may already be on a
published CRL. A hierarchy built because a sign-in or an enrollment needed
it is never rolled back. A request that issued under an authority another
failed operation had changed is rolled back with it and answered `503` with
`Retry-After`.

A realm created by an operation that then fails is removed again, with
everything its creation seeded.

A realm's signing keys are not rolled back: other requests sign with a new
key the moment it is held, and a rotation is a single step that never stops
half way.
