---
title: "The user portal and the sign-in screens have a smartphone layout"
kind: added
issue: 2466
pr: 2469
---

On a screen 640 CSS pixels wide or narrower — chosen by the width, never by
the browser's name — the [user portal](user-facing-pages.md#the-user-portal)
folds its column of pages behind a **Menu** button that stays at the top of
the screen, so a page's content is the first thing a phone shows. The sign-in
screens and the other card pages (consent, the identity-provider chooser,
signing out) take the screen's whole width from its top, with finger-sized
buttons. Nothing is removed: every page, section and control is still
there, and a table wider than the screen scrolls sideways inside its card.

A wider screen is drawn exactly as in 1.1. Nothing to configure, and nothing
to do when upgrading.
