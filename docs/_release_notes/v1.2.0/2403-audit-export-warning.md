---
title: "A product realm that sends its audit log nowhere is reported"
kind: added
issue: 2403
pr: 2409
---
In product mode a realm whose audit export is off, or has no enabled
destination, is now reported as not meeting *A copy of the audit log is sent
outside the service* on the mode page and in `GET /admin-api/mode`, with a
warning on Monitoring → Audit export and `withoutDestination: true` in
`GET /admin-api/audit-export`, beside the existing log line
(`STS-AUDIT-0017`). Nothing is refused, and the service starts as before. See
[Audit export](audit-export.md#when-there-is-no-destination).
