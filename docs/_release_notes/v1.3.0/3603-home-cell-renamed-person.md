---
title: "A person's home cell is asked at every exchange, and about a person renamed there"
kind: security
issue: 3603
backport: "1.2.x, 1.1.x"
---

In a deployment of several cells, a cell that holds a session of a person homed
elsewhere asks home before every exchange, OpenID Connect Native SSO included,
as it does before a refresh. Home is asked about the person, not a name: a
person renamed at home is renamed in the cells that hold a session of theirs,
and the sessions and tokens home ends are ended there under either name.

Update every cell. A cell on an earlier version takes a rename at the person's
next sign-in.
