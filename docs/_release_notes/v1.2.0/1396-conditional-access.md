---
title: Conditional access
kind: added
issue: 1396
pr: 2752
---

A realm can require more than a role before it issues a session or a
token. Conditional access is a second decision, over the XACML PDP,
after the role policy has answered. It is off until
`conditionalAccess.enabled` is turned on. That switch is a setting of
the XACML group, drawn on `/admin/xacml`. There is no
conditional-access page.

On means the policies are enforced in development and in product.
There is no separate observe switch. A policy of its own can be
report-only or audit-only when a decision should be recorded and not
applied. Off, an issuance the role policy allowed is unchanged.

The facts a policy reads are the ones the service already holds,
gathered where every door asks before it issues: the address of the
request, the person's directory groups and roles, the risk and device
decisions, how and how long ago the person signed in, federation and
delegation. A fact a door does not hold fails closed.

A matching deny refuses the issuance. A step-up asks for another
factor at the doors that can carry a person through one (the
WS-Federation sign-in link and federation as a service provider), and
refuses elsewhere. A restriction can cap a token's lifetime (the
access, refresh and ID tokens), the scopes it carries, and how old a
session may be. A shared signal records its type for a policy to read
and does not end any session. A risk change asks again, and ends a
person's sessions only on an explicit deny on facts it actually holds.
Simulation explains a hypothetical context and changes nothing.

The documents are kept per realm. `GET /admin-api/conditional-access`
lists them, and `POST /admin-api/conditional-access/save`, `remove`,
`import`, `export`, `simulate`, `history` and `clear` are the acts
(`export`, `simulate` and `history` need only `admin:read`).
`conditionalAccess.maxPolicies` bounds a realm's policies and
`conditionalAccess.signalTtlMinutes` how long a signal counts. A
refusal's sentences do not carry an error code. See
[Conditional access](conditional-access.md).
