---
title: "OpenID Federation metadata names and chain sizes"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
An entity type or parameter whose name is a member of every JavaScript object,
such as `constructor`, is now read as data; before, a metadata policy using one
could change the service's own objects. Resolving a Trust Chain has a limit on
its steps, chains, statements and keys, and the Trust Marks of one entity share
one resolution's budget.
