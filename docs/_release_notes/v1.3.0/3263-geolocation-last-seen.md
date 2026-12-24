---
title: "The sign-in map's API holds back when, as well as how many"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
`GET /admin-api/geolocation` gives no number for a place where fewer people than
`risk.geoMinimumCount` signed in, and still said when the last of them did. The
console's page never showed that time. The answer now leaves it at 0.
