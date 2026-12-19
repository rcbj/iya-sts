---
title: "Four management API findings from the request-schema fuzz run"
kind: fixed
issue: 2698
pr: 2702
---

- `POST /admin-api/spiffe/federation-remove` answered 500 to a `trustDomain`
  that is not a trust domain name, such as one holding a NUL or unpaired
  surrogates. It now answers that no bundle is held for it, as it does for any
  name it holds nothing under.
- `POST /admin-api/risk/upload` refused the `cell` query parameter that every
  management API operation takes. It is accepted now.
- The nine scoped operations under `/admin-api/pki/` now say that `scope`
  accepts only the calling realm's own id, `*service` or `*process`. Another
  realm's branch is changed through that realm's own API.
- The fuzz run's error-code check no longer reports the fixed help text of
  `GET /admin-api/mode` or the verdict the role eligibility test draws for an
  administrator. Neither is a code leaking out of a failure.
