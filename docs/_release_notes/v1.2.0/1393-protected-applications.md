---
title: "A realm's own applications cannot be removed"
kind: security
issue: 1393
pr: 2748
backport: "none — guards an administrator against their own mistake; a 1.1.0 start seeds the entries again"
---

Forgetting one of this service's own applications took the surface it names
offline. `sts-admin-console` is the client the console signs in as, so
forgetting it locked `/admin` until a restart seeded the entry again. The
same was true of the portal, the reports application, the APIs those
surfaces call, and every other application the start seeds.

Forgetting one through the console or
`POST /admin-api/applications/forget`, deleting or renaming its directory
entry, or deleting or replacing its `appIdentifier`, is now refused. The
refusal is recorded as STS-REG-0380. The entry stays. Redirect URIs, the
secret, scopes and the other attributes can still be changed, and
withdrawing its dynamic registration leaves the entry.
`applications.seedInternal` turns seeding off and does not make the names
deletable. `sts-debugger-api` is not one of these: a start still removes a
seeded copy of that retired name.

See [Applications](applications.md#the-applications-that-are-this-service).
