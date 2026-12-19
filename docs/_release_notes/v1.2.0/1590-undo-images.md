---
title: "A request that fails no longer signs people out or leaves half a change"
kind: fixed
issue: 1590
pr: 2791
---

When a request failed with a server error and was undone:

- a sign-on session it had read from the database and changed could be
  deleted, which signed the person out; the same could happen to other
  records this process had not loaded;
- a session it had raised to a stronger sign-in kept the stronger level, and
  a changed setting of an authorization server, the signing algorithm
  included, stayed in force.

Each is now as it was before the request. A wrong emailed code still counts
against the limit, whatever becomes of the request that sent it.
