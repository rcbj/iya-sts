---
title: "Replacing the Root answers once the main port presents the new chain"
kind: fixed
issue: 3102
pr: 3103
---
`POST /admin-api/pki/build-root` (and **Replace the Root** on
**Protocols → PKI**) could answer before the main port presented a
certificate under the new Root. For several seconds after the answer, the
revocation listener published the new Root while the main port still sent
a chain under the old one, so a client that fetched the new anchor straight
away could not verify the service. The answer now waits until this
container's listener presents a chain under the Root it built, for up to 20
seconds. Another node of a cluster re-issues its own listener when the new
hierarchy reaches it, as before.
