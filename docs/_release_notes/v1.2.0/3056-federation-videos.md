---
title: "Federation between two trust realms, in five videos"
kind: added
issue: 3056
---

A new page, [Federation between two trust realms, in five
videos](federation-videos.md), has one narrated video for each protocol
iya-sts federates in: OpenID Connect, SAML 2.0, SAML 1.1, WS-Federation
and OAuth 2.0. Acme Corp is the identity provider and HR Cloud the service
provider, two trust realms of one instance in product mode. HR Cloud runs
the companion's Payroll application. Each video shows on camera:
- both realms being created;
- the claims Acme releases, including a custom `employee_id`;
- the relationship and its claims mapping at HR Cloud;
- registering HR Cloud at Acme, with the token encrypted wherever the
  protocol allows it;
- consent;
- Alice's sign-in to Payroll;
- what arrived on each side, and the console's federation map of the
  actors.
