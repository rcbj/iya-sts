---
title: "The remote PEP acts only on a nudge its PDP signed"
kind: security
issue: 2397
pr: 2398
backport: "1.1.x"
---

The service's nudge to a remote PEP's `POST /notify` is now signed: the body
carries a short-lived JWS (`jws`) signed with the realm's signing key,
addressed to the PEP's registered name and naming the realm's PDP. The PEP
verifies it against the realm's key set from its own PDP and refuses any
other nudge with 401, pulling nothing; before, anybody who could reach the
PEP's HTTPS listener could make it pull, and a console Sync's `full` made the
service send every document again. A PEP upgraded before its service refuses
the older service's unsigned nudges and converges by polling, at most one
poll interval later; an older PEP behind an upgraded service reads the nudge
as it did. See [The nudge is signed](remote-pep.md#the-nudge-is-signed).
