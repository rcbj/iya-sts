---
title: "A link that leaves this service asks first"
kind: security
issue: 2321
pr: 2327
backport: "none — the feature is new in 1.2.0"
---
On the portal, the front page, the reports application and the console, a
link to a site outside this service now opens a dialog showing the whole
address, with Continue and Cancel (ASVS 5.0.0 3.7.3). This service's own
addresses do not ask. The new setting
`security.leavingNoticeTrustsOutboundHosts` (off) lets the hosts in
`security.outboundAllowedHosts` open without the notice. Redirects a
protocol requires are unchanged. See
[Security in product mode](product-security.md#browser-pages).
