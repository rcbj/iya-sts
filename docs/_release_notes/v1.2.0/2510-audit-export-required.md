---
title: "product mode does not start without an audit export destination"
kind: behaviour-change
issue: 2510
---
In product mode a realm whose audit export is off, or that has no enabled
destination, does not start (`STS-AUDIT-0025`). Set
`AUDIT_EXPORT_ALLOW_NONE=true` for the first start, add and enable a
destination, set it back to `false`, and restart. With that waiver the
existing warning stays. Development mode starts either way. See
[Audit export](audit-export.md#when-there-is-no-destination).
