---
title: "WS-Trust logs a refused message signature once, and only when the request is refused"
kind: fixed
issue: 2594
pr: 2598
---

A WS-Trust request signed with a WS-Security message signature is read more
than once: the endpoint prepares the revocation and replay answers first, and
when the request carries ciphertext the signature is read over the message as
it arrived and over a decrypted copy. Each reading logged its own refusal. As
a result, an accepted request that the client signed before encrypting its
Body logged `STS-WSTRUST-0045` ("altered after it was signed") twice, for the
reading over the ciphertext. A single refused request logged the same line up
to five times.

Now the refusal is logged once, with its code, and only when the request is
refused. When the reading over the ciphertext fails its digests but the
signature verifies over the decrypted copy, and the request is then refused
for something else (a replay, a revoked certificate, an expired Timestamp),
the answer and the log name that reason instead of `STS-WSTRUST-0045`. No
check changed, and what is accepted is unchanged.
