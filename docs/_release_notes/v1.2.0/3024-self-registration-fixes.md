---
title: "Self-registration: two corrections"
kind: fixed
issue: 3024
pr: 3039
---

* On a database store, the first registration a request worker finished
  could be refused with "The directory is being indexed" long after the
  directory had been indexed. The worker now checks whether indexing has
  finished before it decides.
* `GET /authn-api/register/discovery` and `GET /authn-api/register/status`
  now refuse a query parameter or a header they do not declare with a 400,
  as every other `/authn-api` operation does.
