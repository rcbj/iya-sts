---
title: "The ASVS requirements a default product install leaves to the operator, documented"
kind: added
issue: 3043
pr: 3044
---

[Security in product mode](product-security.md) now says, in the section each
belongs to, which ASVS 5.0.0 requirements a default product install leaves to
the operator, why, and the setting or deployment step that meets each: a
publicly trusted certificate on the main port (12.2.2), separate host names
for the console, the portal, the reports application and the sign-in screens
(3.5.4), malware scanning of uploads (5.4.3), body signatures on `/admin-api`
and SCIM requests (4.1.5) and a new factor for each highly sensitive act
(7.5.3). *Before people use a product deployment* points at the certificate
and host-name steps.
