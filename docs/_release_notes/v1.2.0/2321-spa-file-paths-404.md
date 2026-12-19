---
title: "A file that is not there is a 404 under the console, portal and reports"
kind: security
issue: 2321
pr: 2346
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

The admin console, the user portal and the reports application answer
their one page for any route under them, so that an address such as
`/portal/devices` loads. A path that names a file one of them does not
serve, such as `/portal/x.js`, now gets a 404 instead of that page. Serving
the page under a file's name is what a web cache deception attack relies on.
The applications' own files, and every route they draw, answer as before.
