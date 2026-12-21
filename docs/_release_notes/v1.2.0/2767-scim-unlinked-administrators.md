---
title: "SCIM deprovisions an administrator it had not linked"
kind: fixed
issue: 2767
pr: 2770
---
A reconciliation that finds an administrator of the realm at the service
provider, by their `externalId`, now deprovisions them. Where the client held no
link to them, it counted them as deprovisioned and sent nothing. A role group
it never linked is left alone and not counted.
