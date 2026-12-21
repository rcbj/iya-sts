---
title: "A claim-source link started before its switch went off is no longer finished"
kind: fixed
issue: 2486
pr: 2490
---

With `oauth2.claimsAggregation` off, the user portal already refused to
start a link to a Claims Provider. The provider's callback,
`/portal/claim-sources/callback`, still finished a link started before the
switch went off. It now refuses too, and sends the person back to the page
saying the link could not be made. Unlinking is unchanged.

The descriptions of `oid4vci.enabled`, `oauth2.claimsAggregation` and
`delegation.enabled` now say exactly what each switch does: it hides a user
portal page and refuses that page's own requests, and the protocol's
endpoints, and anything a person already holds, are unchanged. Hiding a
portal page is presentation, not access control; see
[Hiding a portal page](user-facing-pages.md#hiding-a-portal-page).
