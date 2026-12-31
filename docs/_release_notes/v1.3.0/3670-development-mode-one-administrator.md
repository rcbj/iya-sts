---
title: "Two-person approval holds nothing in development mode"
kind: behaviour-change
issue: 3670
---
With `admin.dualControl` on, a realm in development mode no longer holds a
high-risk act for a second administrator: the act runs when its one
administrator asks, and the audit log records that nobody else approved it and
why (`STS-ADMIN-1161`). LDAP and SCIM make the administrator-role changes they
refuse in product, recorded the same way. Product mode holds every such act as
before, except when nobody else could decide it, as in a fresh configuration
whose default realm has one administrator (`STS-ADMIN-0976`). While the
control is on, taking a realm out of product mode is itself held for a second
administrator, and the held act tells its approver so; creating a realm
outside product mode, with two-person approval off or with its lifetime
changed, is refused while the default realm is in product mode
(`STS-ADMIN-1164`): create it without that and set it afterwards. A
value a setting does not take is refused at once rather than held. **Mode**
(`/admin/mode`) shows the control as on but not in force in a development
realm. See [Two-person approval](admin-console.md#two-person-approval).
