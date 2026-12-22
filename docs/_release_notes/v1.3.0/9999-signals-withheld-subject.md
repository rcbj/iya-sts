---
title: "Shared Signals never fall back to a person's public identifier"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
An event for a client registered for pairwise or ephemeral subjects is not sent
when that client's subject cannot be worked out. Before, it was sent with the
person's public identifier. To receive events, a pairwise client with no
redirect URI needs a `sector_identifier_uri`. An event is also withheld when the
application that owns a stream cannot be looked up. `Authorization: Basic` with
no credential is refused.
