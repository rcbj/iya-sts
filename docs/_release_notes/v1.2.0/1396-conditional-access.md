---
title: Conditional access
kind: added
issue: 1396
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

A matching deny refuses the issuance. A step-up asks for another
factor when the issuance is a browser sign-in, and refuses it when it
is not. A restriction can cap a token's lifetime, the scopes it
carries, and how old a session may be. A shared signal or a risk
change can end the sessions of a person a policy now refuses.
Simulation explains a hypothetical context and changes nothing.

The documents are kept per realm. `GET /admin-api/conditional-access`
lists them, and `POST /admin-api/conditional-access/save`, `remove`,
`import`, `export`, `simulate` and `history` are the acts. A refusal's
sentences do not carry an error code.
