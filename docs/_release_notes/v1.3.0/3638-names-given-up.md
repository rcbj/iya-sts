---
title: "An application's names end what was issued under them when an edit gives them up"
kind: security
issue: 3638
backport: "1.2.x, 1.1.x"
---
What this realm issued under one of an application's names now ends when the
application gives that name up, just as it ends when the application is deleted. This
covers its client IDs, its identifier, its SAML entity ID, its WS-Trust AppliesTo
values and its WS-Federation realms. It applies to every write of an application
entry: the console and `/admin-api`'s edits, an RFC 7592 registration update, a
metadata or OpenID Federation refresh, the outbound SCIM client, and an LDAP
add, modify, rename or delete. A rename out of `ou=applications` counts as a deletion. An
entry with no `appIdentifier` is read by its `cn`, as the registry files it.
If another application takes the name later, it is refused an assertion or a token issued
under that name before (`STS-OAUTH-1060`), and what is issued to it from then
on is accepted. A name taken by an edit, or by a rename into
`ou=applications`, is recorded as registered again, as a create already did,
so the application's new tokens are not refused. If the end cannot be recorded,
the write is refused and nothing changes (`STS-REG-0391`).
An application's identifier is matched in any case, as the directory finds the
application, so an end reaches a token issued under any spelling of it. A client ID
listed beside it is matched exactly, so an edit that changes only its case gives it
up, and what was issued under it ends.
`applications.tokenEndsMax` now also bounds the records a write that a client or a
partner drives would add (an RFC 7592 update, an OpenID Federation refresh): at the
bound it is refused and changes nothing (`STS-REG-0392`). An administrator's edit and
a deletion are always taken; an administrator's edit over the bound is audited
(`STS-REG-0393`).
