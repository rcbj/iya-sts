---
title: "GNAP's cell routing reads only a verified assertion"
kind: security
issue: 2329
pr: 2401
backport: "none — routing only, in cells: the serving cell verifies the assertion"
---

In a service deployed as several [cells](cells.md), a [GNAP](gnap.md) grant
request whose `user` member names a person is sent to the cell where that
person is homed. The cell routing hint now reads only a verified assertion,
and only the first one, through the same reader the grant itself uses: an
assertion that does not verify no longer picks the cell, and the request is
served where it arrives. Subject identifiers (`sub_ids`) are still read as
hints, as RFC 9635 section 2.4 describes them. Routing is not an
authorization, and the cell that serves the request authenticates and decides
as before, including whether the presenting client is the assertion's
audience. A single-cell deployment is not affected.
