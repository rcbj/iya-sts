---
title: "SCIM never replicates administrators or role groups"
kind: security
issue: 2733
pr: 2735
backport: "1.1.x"
---
**The outbound SCIM client never pushes an administrator, whatever its scope
says.** A person who holds a console role in the realm (Admin Read, Admin
Write, Security Administrator) or is its bootstrap administrator is never
sent. Neither is a group that confers one of this service's own roles: the
console's three, the groups of `roles.remotePepGroup`, `roles.xacmlUserGroup`,
`roles.authzenPepGroup` and `roles.pivKeyRecoveryGroup`, and the SSF and
report roles' groups. A pushed group leaves its administrators out. Each is
listed under **Kept out** on the client's page, audited once
(`scim-client.kept-out`, `STS-SCIMC-0037`), and a person who becomes an
administrator after being pushed is deprovisioned. Until now a client with
`groupMode: all` pushed a realm's administrators and its `admin-write` group,
and a target realm made them its own console administrators.

**`/scim/v2` refuses every write of an administrator by default, from every
caller.** A create, `PUT`, `PATCH` or `DELETE` of one of those groups, a
`POST` or rename naming one, and a change or delete of an administrator's
User answer `403` (`STS-SCIM-0091`), in a Bulk too. Reads are unchanged. The
new realm setting `scim.protectAdministrators` (on) turns it off. See
[SCIM](scim.md#administrators-are-not-written-over-scim).
