---
title: "An embedded PEP's decision records are accepted in product mode"
kind: fixed
issue: 2762
pr: 2764
---

In product mode, `POST /admin-api/pep-audit` refused every embedded PEP
with 401 `insufficient_user_authentication`, so a PEP's decisions never
reached the audit log. The recent sign-in check, `account.recentAuthMinutes`,
asked the PEP's service account when it last signed in. A service account is
a program, and a program is no longer asked.
