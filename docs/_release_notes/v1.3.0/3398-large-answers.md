---
title: "The console's configuration page asks for less"
kind: fixed
issue: 3398
---
The console's **Configuration** page no longer waits for an answer of two
megabytes. Over HTTP/2, Chrome sometimes does not hand a page the end of so
large an answer, and the page then stayed empty.
`GET /admin-api/config?rows=index` answers each setting in `groups` as its
`key`, `editable` and `overridden` alone, and the page asks for that. Without
the parameter the operation answers every setting described, as before.
