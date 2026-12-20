---
title: "A release of an LTS line says LTS in its GitHub release title"
kind: changed
issue: 2992
pr: 3080
---
The GitHub release of a long-term support line now carries **LTS** at the
end of its title, so the first 1.2.0 release is titled
`v1.2.0 (1.2.0.<build>) LTS`. The title is read from the line's
`lts: true` in the documentation's list of versions, the same mark the
version switcher draws. A release of a standard line is titled as before.
