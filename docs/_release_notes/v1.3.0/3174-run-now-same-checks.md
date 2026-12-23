---
title: "The scheduler's Run now uses the same checks as a job's own operation"
kind: security
issue: 3174
pr: 3184
backport: "1.2.x, 1.1.x"
---
**Run now** on **Monitoring → Scheduler**, and `POST /admin-api/scheduler/run`,
use the same checks as the operation a job belongs to:

* **Confirmation.** An emergency run of `signing.rotate-now` or
  `oidfed.key-rotate-now` takes `"confirm": "compromised"` in `params`, and an
  invalidating run of `krb5.krbtgt-rotate-now` takes `"confirm": "invalidate"`.
  **A script that runs one of these through the scheduler has to add it.**
* **Params.** A job accepts only the `params` it documents for this operation,
  and refuses others by name.
* **Two-person approval** (`admin.dualControl`) covers Run now of the jobs its
  key operations queue, and revoking the certificate of a signing key in use.
* **A recent sign-in** (`account.recentAuthMinutes`) is asked of a person who
  runs a job by hand. A program's token is not asked.

In the Management API OpenAPI document, `operationId` of a held act is now an
`x-extensible-enum`: a later release may add values to the list.

The last two apply from 1.2.0; 1.1.x has neither setting.
