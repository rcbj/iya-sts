---
title: "The role-based policy template compares with the realm's roles"
kind: changed
issue: 3028
---

On **Protocols → XACML**, the form of the **Role-based (RBAC)** template now
asks what a role is compared with: **Roles held in this realm**, which is
chosen for a new policy, or **Another attribute**, such as `employeeType`. The
search for roles is there for the first alone, so that a role that is chosen
is one the policy finds. A list that is left empty in the form names no role;
before, it took the template's example values. Existing policies, and
`create-from-template` on the management API, are as they were.
