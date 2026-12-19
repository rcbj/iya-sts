---
title: "A failed transaction no longer records the operation's error code a second time"
kind: fixed
issue: 2520
pr: 2521
---

When an operation redeemed an `Iya-Transaction-ID` and failed, the audit log
wrote two rows under the operation's error code: the operation's own row,
and `transaction.failed` for the identifier. A count by error code saw each
failure twice. `transaction.failed` was also recorded as outcome `error`
even when the operation only refused (4xx).

`transaction.failed` now carries no error code. The operation's code is in
`detail.operationErrorCode` and its status in `detail.status`. The outcome
is `refused` for a 4xx and `error` otherwise. See
[Transaction replay protection](transactions.md#the-sweeps-and-the-audit-log).
