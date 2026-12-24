---
title: "The console's role search offers only people a role can be granted to, and a console that cannot start says why"
kind: fixed
issue: 3271
---

On **Admin roles**, the search for a person listed every name that had
signed in, also a client that got a token with its own credentials. Granting
one of those a role was refused, because nobody of that name exists. The
search now lists the people in the directory, and marks who has signed in. In
development mode a first sign-in creates the person's entry, so somebody new is
still offered after signing in once. A name that signed in and has no entry, as
with `ldap.autocreateUsers` off, is no longer listed: create the person first.

A console whose first requests failed stayed on "Signing in…" without a word.
It now says what the service answered, or that it did not answer.
