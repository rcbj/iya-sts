---
title: "product mode does not start without an audit export destination"
kind: behaviour-change
issue: 2510
---
In product mode the service does not start while any product realm has
audit export off or no enabled destination (`STS-AUDIT-0025`). That
includes an upgraded 1.1.x install with no destination, a product realm in
a development service, and a product install on an `ldif` or `memory`
store, which does not keep a destination across a restart. Set
`AUDIT_EXPORT_ALLOW_NONE=true` for the first start, add and enable a
destination, unset it, and restart. With that waiver the existing warning
stays. Realms in development mode start either way. See
[Audit export](audit-export.md#when-there-is-no-destination).
