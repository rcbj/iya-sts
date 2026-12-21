---
title: "The support policy is published, and 1.2.x is the first LTS line"
kind: added
issue: 2992
pr: 2994
---
The [support policy](support-policy.md) says which release lines receive
fixes, of what kind and until when. A line is Active, Security only or at
its End of life. A long-term support (LTS) line is designated once a year
and supported for two years from its first release: 12 months Active, then
12 months Security only. A standard line is Active until the next minor
release ships, then Security only for three months. At most three lines
receive fixes at once.

1.2.x is the first LTS line, from its first release, 1.2.0, and the
documentation's version switcher labels it LTS. 1.1.x is a standard line:
Active until 1.2.0 ships, then Security only for three months.
[Branches and releases](branching.md) now follows the policy: a fix that is
not a security fix is ported to every Active line that has the fault, not
only when asked for.
