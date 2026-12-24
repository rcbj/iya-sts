---
title: "A risk that rises ends a session through conditional access"
kind: fixed
issue: 3263
backport: "1.2.x"
---
A conditional access policy on a person's risk was never asked with that risk
when the risk changed while they were signed in, so no such policy ended a
session. It is asked with it now, and a policy that denies ends the person's
sessions at once (`STS-CA-0010`). Policies on risk were applied at a sign-in
and when something was issued to a signed-in person, as before.

A refused import of the FIDO metadata or of Android's attestation status list
that names a version already recorded no longer writes over that version's
record.
