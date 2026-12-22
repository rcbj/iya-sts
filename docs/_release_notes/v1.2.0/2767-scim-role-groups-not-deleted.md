---
title: "SCIM never deletes a role group at a service provider"
kind: fixed
issue: 2767
pr: 2770
---
The outbound SCIM client **no longer deletes a group that confers one of this
service's own roles** at a service provider. A group pushed before those groups
were kept out may be the provider's own, adopted by its name, and it was
deleted there with its other members. The client now takes out only the
members it linked itself and forgets the group. A provider with no `PATCH`, or
one that answers `403` or `404`, is sent nothing more. See
[SCIM](scim.md#who-is-pushed-and-which-groups).

**Upgrading does not remove administrators an earlier release made at a
service provider.** Check its administrators by hand.
