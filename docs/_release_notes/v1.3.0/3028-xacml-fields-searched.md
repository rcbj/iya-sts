---
title: "The XACML page finds what a field names"
kind: added
issue: 3028
---

On **Protocols → XACML**, a field that names a person, a group, an
application, a role, an agent, a delegation, an agent host or a device now has
the console's search: type a part of the name, and choose from the results.
That is so for the parameters of a policy template, for a value in the policy
editor, for the entry and the application of a remote PEP, for the caller and
the applications on the **AuthZEN** tab, and for the subject and the resource
of **Try a decision**. A name or an id that is chosen has what it is called
beside it. What this realm does not have can still be typed, since a policy
may name something outside it.

In the policy editor, a value is searched for as what the attribute beside it
holds: a role for `urn:sts:xacml:role`, a group for `memberOf`. A form on
these tabs that is refused keeps what was entered.
