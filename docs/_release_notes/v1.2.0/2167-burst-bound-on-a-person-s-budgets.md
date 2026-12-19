---
title: "A person's write and report budgets are also bounded in a few seconds"
kind: behaviour-change
issue: 2167
pr: 2325
---
The per-person budgets of the account API, the management API and the
Reports API were counted in one fixed window of ten minutes, so a whole
budget could be spent in one burst. In product mode a person is now also
held to human timing (ASVS 5.0.0 2.4.2), counted the same way, by the
access token's subject, in a short window beside the long one:

| Setting | Product default | Counted in |
|---|---|---|
| `account.burstWritesPerSubject` | 20 | `account.burstWindowS` (10 s) |
| `adminApi.burstWritesPerSubject` | 40 | `adminApi.burstWindowS` (10 s) |
| `report.burstActsPerSubject` | 10 | `report.burstWindowS` (10 s) |

Past one, the act is refused exactly as the window budget refuses it (429,
`Retry-After` with the seconds left of the short window, and the same error
code), and reading goes on. Both windows count every act, a refused one
included, so acts retried through a burst refusal also spend the ten-minute
budget. A burst window set longer than its ten-minute window is counted as
that window. Each applies only while its window budget is on,
so development mode, and any deployment that set the window budget to 0, is
unchanged. **A program's writes through `/admin-api` (a `client_credentials`
token or a service account) are never held to the burst bound**, and remain
unlimited by default (`adminApi.programWritesPerSubject` 0). See
[Configuration](configuration.md).
