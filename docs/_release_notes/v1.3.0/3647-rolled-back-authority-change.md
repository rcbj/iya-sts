---
title: "A rolled-back certificate authority change leaves nothing behind"
kind: fixed
issue: 3647
---

A Certificate Workbench object, or any other change to a certificate authority,
is now removed again when the operation that made it is rolled back, also where
it was this process's first change after reading the authority from the store or
receiving it from another process.

When the store refuses to record how many encryptions a data key has made, the
log now says so once under `STS-KEYS-0246`, then in summaries, and says when
the store takes them again. It logged `STS-KEYS-0056` for each refused write.
