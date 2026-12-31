---
title: A true-or-false attribute of an application is checked over LDAP
kind: behaviour-change
issue: 3619
pr: 3649
---
**An LDAP add or modify that gives an application's true-or-false attribute a
value that is neither is now refused** with `constraintViolation` (19), and is
recorded under `STS-REG-0394`. Until now the value was stored and usually read
as if the attribute were not set, so `oauthSealOriginClients: yes` left the list
it names readable. The console and `/admin-api` checked only some of these
attributes; they now check every one, with the same answer.

`TRUE` and `FALSE` are taken in any case. An attribute that overrides a setting
still takes `yes`, `no`, `on`, `off`, `1` and `0`. A modify that adds a second
value beside the one held is refused too, and so is an empty value beside
another: use a `replace` with one value, or with none to clear it.
An add that names one of these attributes twice, each with a value, is refused,
and so is a value written under an attribute option such as `;binary`.

**A script that writes these attributes over LDAP may need changing** if it
writes another word, a space beside the value, or an `add` over a held value.
Entries already stored are left as they are, and one that holds a wrong value can
still be changed. See
[Applications](../v1.3.x/applications.md#the-directory-is-the-source-of-truth).
