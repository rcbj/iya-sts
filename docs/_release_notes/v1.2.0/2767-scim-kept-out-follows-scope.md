---
title: "The SCIM Kept out list follows the scope"
kind: fixed
issue: 2767
pr: 2770
---
After a SCIM client's scope or `groupMode` is narrowed, its next reconciliation
takes off the **Kept out** list the administrators and role groups it would no
longer push. They stayed listed until now.
