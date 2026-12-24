---
title: "A report over an AuthZEN search runs only for a person"
kind: security
issue: 3203
pr: 3206
backport: "1.2.x, 1.1.x"
---

A report on `authzenSubjects`, `authzenResources` or `authzenActions` runs with
the permissions of the person who owns it. A report that an application owns is
now refused on those three sources, whether it is queued or scheduled: the job
fails as `forbidden`. An application asks the AuthZEN search endpoints itself.
Every other source is unchanged.

After upgrading, look for a report on one of these sources that an application
owns, and have the person whose permissions it needs save it as their own.
