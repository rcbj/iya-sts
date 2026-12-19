---
title: "A realm's sign-in pages follow a dark colour scheme"
kind: added
issue: 1324
pr: 2423
---

A realm's sign-in pages, the front door and the user portal follow the
browser's dark colour scheme. Four settings name the dark palette —
`branding.darkAccentColor`, `branding.darkPageColor`,
`branding.darkCardColor` and `branding.darkTextColor` — and they are judged
on their own, against the dark card, under the same WCAG 2.2 AA contrast
rule (4.5:1) as the light palette (`STS-AUTHN-0544`). A light colour is
never held to a dark card.

A realm that sets nothing still darkens. The defaults are the light
palette's dark counterparts, and they travel in the stylesheets those pages
already link. Changing a light colour does not paint it into the dark
scheme.

The console's Sign-in appearance page saves both palettes together and can
preview either scheme. `GET /admin-api/branding` reports the dark palette as
`dark`; `colours` stays the light one. See
[Sign-in appearance](sign-in-appearance.md#dark-mode).
