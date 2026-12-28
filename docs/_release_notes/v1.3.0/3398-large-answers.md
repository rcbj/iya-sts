---
title: "Pages of the console ask for less"
kind: fixed
issue: 3398
pr: 3439
backport: "1.2.x, 1.1.x"
---
Three pages of the console no longer wait for answers of a megabyte or more:
**Configuration**, **Service metadata** and **Delegation — one person**. Over
HTTP/2, Chrome sometimes does not hand a page the end of so large an answer,
and the page then stayed empty.

Each page asks its operation for what it draws, with a new parameter. Without
the parameter an operation answers as before.

* `GET /admin-api/config?rows=index` answers each setting in `groups` as its
  `key`, `editable` and `overridden`.
* `GET /admin-api/sts-metadata?rows=shown` leaves out `endpoints`, whose paths
  `rows` lists too.
* `GET /admin-api/delegation/user?rows=shown` answers in `users` the 20 people
  that match the search. The table on the page follows the search and its
  Previous and Next links; it used to list everybody.
