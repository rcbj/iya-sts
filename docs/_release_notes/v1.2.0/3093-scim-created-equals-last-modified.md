---
title: "A new SCIM User or Group has meta.lastModified equal to meta.created"
kind: fixed
issue: 3093
pr: 3096
---

A User or Group created over SCIM could be answered with a `meta.lastModified`
one second after its `meta.created`. RFC 7643 section 3.1 says the two are
the same until the resource is first modified. A create read the clock more
than once: the entry was written and then the resource merged over it, and
each write stamped its own time. The two differed whenever they fell either
side of a second boundary. A create now gives the entry one instant for its
`createTimestamp` and its `modifyTimestamp`, and that holds for an entry made
through the console, `/admin-api`, a sign-in or any of the directory's other
writers. A change after the create still moves `meta.lastModified`.
