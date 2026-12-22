---
title: "Discovery lists a stored claim language whichever worker answers"
kind: fixed
issue: 2596
pr: 2599
---

With request workers, or several nodes, discovery's
`claims_locales_supported` could leave out a language just stored for a
person, such as `fr` saved through `/admin-api/users/set-localized-claims`.
Each process keeps its own list of the stored tags. A process learned of a
new tag only when it made the write itself, so one that had answered
discovery before the write kept its old list until it restarted. Every
process now marks its list out of date when it applies another process's
change to a person who holds, or held, language-tagged claims.

See [Claims languages](oauth-oidc.md#claims-languages).
