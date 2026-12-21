---
title: "A realm can hide the product"
kind: added
issue: 3010
---

A new per-realm setting, `branding.hideProduct`, keeps a realm's pages from
saying which identity provider this is. Every page is drawn without its
footer — no Documentation, Contact or About links, no social media icons, no
copyright line and no version — and the front page at `/` answers a blank
white page with `200`; its script, stylesheet, view and logo are then not
there. Turn it on on the console's *Sign-in appearance* page or through
`POST /admin-api/branding/save`. It is off by default in every mode, so
nothing changes until it is set.
