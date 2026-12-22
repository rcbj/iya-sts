---
title: "Product mode can require an audit export destination"
kind: behaviour-change
issue: 2510
pr: 2514
---
With `auditExport.localDatabase` off, the service in product mode does
not start while any product realm has audit export off or no enabled
destination (`STS-AUDIT-0025`). That setting is on by default (#2572), so
a default install starts as it did in 1.1.x. With it off, the check
includes an upgraded 1.1.x install with no destination, a product realm in
a development service, and a product install on an `ldif` or `memory`
store, which does not keep a destination across a restart. Set
`AUDIT_EXPORT_ALLOW_NONE=true` for the first start, add and enable a
destination, unset it, and restart. With that waiver the existing warning
stays. Realms in development mode start either way. See
[Requiring a destination outside the service](audit-export.md#requiring-a-destination-outside-the-service).
