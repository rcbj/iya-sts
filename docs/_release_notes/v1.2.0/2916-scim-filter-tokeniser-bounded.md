---
title: "A crafted SCIM filter can no longer hold a request in the filter parser"
kind: security
issue: 2916
pr: 2917
backport: "1.1.x"
---
**A crafted SCIM filter, path or id could make the SCIM library's filter
tokeniser backtrack for seconds per request.** Every text the library
parses as a filter is now bounded before it does: `filter`, `attributes`
and `excludedAttributes` on the query string or in a SearchRequest body,
the resource id in the path, a PATCH path, the values of a PATCH `remove`,
and any of these inside a Bulk request. Each may hold at most eight escape
characters, backslashes and line feeds together (`STS-SCIM-0092`), and,
but for a `remove`'s whole list of values, at most 4096 characters
(`STS-SCIM-0004`, until now applied to the query string only). Either is
`400 invalidFilter`. Ordinary filters are unaffected. No setting, no
upgrade step. 1.1.x has the same fix.
