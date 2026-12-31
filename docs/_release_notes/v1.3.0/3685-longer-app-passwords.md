---
title: "App passwords are longer"
kind: security
issue: 3685
backport: "none — a changed format"
---
A new app password is thirty characters in six groups of five, 130 bits of it secret. One
made before is still accepted for as long as it is kept.

**Before you upgrade:** in a rolling upgrade, a node still running the earlier version does
not accept a password made by an upgraded one. Make new app passwords once every node is
upgraded.
