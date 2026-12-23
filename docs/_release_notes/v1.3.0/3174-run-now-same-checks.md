---
title: "The scheduler's Run now asks for what the job's own operation asks for"
kind: security
issue: 3174
pr: 3184
backport: "1.2.x, 1.1.x"
---
**Run now** on **Monitoring → Scheduler**, and `POST /admin-api/scheduler/run`,
started a key rotation without the checks its own operation makes. They now
make the same ones:

* **Two-person approval.** With `admin.dualControl` on, a run of
  `signing.rotate-now` or `keys.kek-rotate-now` waits for a second
  administrator, as the key operations do. Installations without the setting
  are not affected. It arrived in 1.2.0, so 1.1.x is not affected by this part.
* **A recent sign-in.** Running any job by hand asks a person to have signed in
  within `account.recentAuthMinutes` (15 in product mode). A program's token is
  not asked. This part also starts with 1.2.0.
* **The typed confirmation.** An emergency run of `signing.rotate-now` or
  `oidfed.key-rotate-now` needs `"confirm": "compromised"` in `params`, and an invalidating run of
  `krb5.krbtgt-rotate-now` needs `"confirm": "invalidate"`. **A script that
  starts one of these through the scheduler has to add it.** This part is in every
  release.

Each needed an administrator with write access in the first place.
