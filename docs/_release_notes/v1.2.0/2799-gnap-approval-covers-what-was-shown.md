---
title: A GNAP approval covers only what the resource owner was shown
kind: security
issue: 2799
pr: 2801
backport: "1.1.x"
---

When a client changes a GNAP request while its resource owner is being asked
about it, the owner's answer now counts only for the request they were shown.
An approval of a request that has changed is refused, and the page asks again.
A change that is refused alters nothing, and one that is accepted ends the open
question at every node.

A token bound to a key is not an approval of a bearer token for the same
rights. The owner is asked again, both approval pages say when a token is a
bearer token, and a resource server can no longer derive a bearer token from a
key-bound one.

What you may notice:

* **An approval posted straight to the API must send back `shown`**, from the
  view that was answered: `POST /gnap-api/approve/{id}`, and `gnap-approve` at
  `/account-api/ciba`. One without it is refused.
* **`GET /account-api/ciba` has a new member**, `bearer`, on each right of a
  waiting GNAP request. An approval page that was open during the upgrade is
  refused once and works after a reload.
* **A bearer token approved before the upgrade is asked for once more** the
  next time a client modifies its grant or asks again. A client that offers no
  way to interact is refused that once.

There is no database change.
