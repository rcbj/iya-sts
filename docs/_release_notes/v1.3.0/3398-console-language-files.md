---
title: "The console changes its language on a busy machine too"
kind: fixed
issue: 3398
pr: 3417
---

Choosing another language in the console fetched every sentence of the console
in one uncompressed answer. When that answer was not read to its end, the page
stayed in the language it had and said nothing. The console now takes the
sentences from the same compressed files as when it is opened.
`POST /admin-api/console/language` takes `catalogs=files` for that; without it
the answer is as before.
