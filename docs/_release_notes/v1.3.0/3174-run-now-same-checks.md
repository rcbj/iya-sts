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
  key operations queue (each waits as that operation), and revoking the
  certificate of a signing key in use.
* **A recent sign-in** (`account.recentAuthMinutes`) is asked of a person who
  runs a job by hand. A program's token is not asked.
* **Certificates on the Root's list.** `revoke-certificate` with `ca` = `root`
  is a service administrator's act. A realm's own administrator, or a token of
  that realm, is refused with 403.
* **Who decides.** An act about one realm asked for by a service administrator
  may be decided by the service's administrators or by that realm's. A realm's
  administrators are counted from the realm's own roster, and the service's
  count beside them.
* **A service administrator's act on a realm** waits when two-person approval
  is on in the default realm or in that realm, whichever address it is asked
  at. A realm that turned it off did so for its own administrators only.
* **Settings of the whole service.** At a realm's address, one request that
  changes both that realm's two-person approval and a setting with one value
  for every realm (`realms.*`, `workers.*` and the like) is refused with 400
  while the realm's approval is on. **Send the two separately.**

The last six apply from 1.2.0.
