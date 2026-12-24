---
title: "A resource owner is told by mail that a UMA request waits for them"
kind: fixed
issue: 3263
backport: "1.2.x, 1.1.x"
---
The message to a resource owner whose approval a User-Managed Access request
waits for was never sent: the call failed and was only logged
(`STS-MAIL-0180`). It is sent now, where the realm has a mail transport and the
owner has an address. The request itself was always listed in the portal.
