---
title: "A SPIFFE call that fails half way leaves nothing it changed"
kind: fixed
issue: 1590
pr: 2911
---

Each call to the SPIRE Server API, and each single-answer call to the
Workload and Broker APIs, is now stored whole or not at all. Until now a
batch of registration entries that met an internal error kept the entries
before it, and a node attestation that failed after its join token was spent
left an agent record and a token that could not be used again. The token is
now given back. An entry that is refused still affects only itself.

The answer is sent once the change is stored. A change that cannot be stored
just now is rolled back and answered `UNAVAILABLE`, so a client's retry
meets nothing of it: the same join token attests, and a retried batch makes
each entry once.
