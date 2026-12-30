---
title: "Reporting a hardware token lost for somebody asks how it was verified"
kind: security
issue: 3643
pr: 3644
backport: "1.2.x"
---
In product mode an administrator who reports a person's hardware token lost or
stolen says how the report was verified, in 8 characters or more, and the
statement is kept on the audit row. `POST /admin-api/hardware-tokens/lost`
takes it as `evidence`, and answers 400 without it (`STS-HWTOKEN-0035`).
**Before you upgrade**, add `evidence` to any program that calls it. A person
reporting their own token on the portal is not asked.
