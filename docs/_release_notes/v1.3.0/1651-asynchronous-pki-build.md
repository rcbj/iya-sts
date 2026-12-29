---
title: "A certificate authority build can answer at once"
kind: added
issue: 1651
pr: 3170
---
`POST /admin-api/pki/build`, `build-scope` and `recertify` take `"async": true`
and answer 201 with a run id; `GET /admin-api/pki/run` answers how the run
stands and, once it is over, what the act answered. With the slow SLH-DSA
parameter sets a build takes a minute or more, longer than many clients and
proxies wait. The 201 is given only when `async` is asked for: a request
without it is answered as before. The console's Build, Rebuild and Renew
buttons use it and show the progress. See
[Public key infrastructure](pki.md#not-waiting-for-a-slow-build).
