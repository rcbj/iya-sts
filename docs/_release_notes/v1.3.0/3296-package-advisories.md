---
title: "Four packages are raised past their advisories: sanitize-html, domutils, mysql2, axios"
kind: security
issue: 3296
pr: 3297
backport: "1.2.x, 1.1.x"
---
`sanitize-html` is 2.18.2 and its `domutils` 4.1.2, the optional MariaDB and MySQL
driver `mysql2` is 3.25.0, and `axios`, which an optional cloud SDK uses, is
1.23.0. Each earlier version has a published advisory. The one of `mysql2`
concerns servers that run with the `NO_BACKSLASH_ESCAPES` SQL mode.
**Upgrade if an attribute source or the store of this service is on such a
server.** Nothing needs to be configured.
