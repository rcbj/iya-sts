---
title: "A failed operation is rolled back as a whole"
kind: behaviour-change
issue: 1590
pr: 2640
---

Each HTTP request, LDAP operation and KDC exchange is now one unit of work,
in every persistence mode. When it fails — an exception, a 5xx answer, an
LDAP `operationsError`, `busy`, `unavailable` or `other`, or a KDC
`KRB_ERR_GENERIC` — everything it changed in memory is put back, and the
store is brought back to match at the next flush. A refusal the operation
chose (a 4xx, or an LDAP refusal such as `noSuchObject`) keeps what it wrote,
as before. The audit log, the call metrics, the record of an accepted
credential (the console's users and sign-in counts) and a federation
relationship's last error are never rolled back. A WS-Trust SOAP fault
answered `500` for a refused request is a refusal, and keeps what it wrote.

An operation that changed something another, still running operation had
changed waits for that one before it is answered. If that one fails, the
second is put back too and answered `503 Service Unavailable` with
`Retry-After` (LDAP `unavailable`, `KDC_ERR_SVC_UNAVAILABLE`), and the log
says why (`STS-STORE-0194`, `STS-STORE-0195`, `STS-STORE-0196`). A retry
starts from the state before both. Two operations that wait on each other
cannot both finish; the one that began later is put back and answered the
same way, so the one that arrived first can complete.

A client should expect this at the token endpoint: when one authorization
code (or other one-time value) is presented twice at the same moment, the
second presentation is answered `invalid_grant` as before, or `503
temporarily_unavailable` with `Retry-After` if it arrived while the first
was still in flight. A retry gets `invalid_grant` once the first redemption
has succeeded; either way a code is redeemed at most once.

Two new settings: `persistence.atomicUnits` (on; off restores the earlier
behaviour, for one release) and `persistence.unitDependencyWaitMs` (5000).
In memory mode a directory change is not yet put back, because that mode
keeps no copy of the entry before the write; use a store for that.

A SCIM create or update that fails inside this service is now answered
`500` (`STS-SCIM-0020`) and rolled back; it was answered `404` "Resource
undefined not found", which kept whatever the failed request had written.
A SCIM create taken back after it failed no longer sends the person an
"account removed" notice or tells the account's observers.

A message an operation queues is first attempted once that operation has
committed; a message queued by an operation that was rolled back is not
sent.
