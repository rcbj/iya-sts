---
title: "Overview's attribute edits are off by default and never reach what access decisions rest on"
kind: behaviour-change
issue: 2484
pr: 2492
---

The two Overview switches at Server configuration → Portal pages, **Update
core LDAP attributes** and **Update extended LDAP attributes**, are now off
by default, so a realm that changes nothing keeps the read-only Overview it
had in 1.1.0. An administrator who wants people to keep their own contact
details up to date turns one on.

Even with both on, Overview never offers an attribute that something decides
on, because a person who can write it can claim it about themselves:
employeeType, departmentNumber, ou, o, businessCategory, employeeNumber,
title, manager, secretary, seeAlso, x500UniqueIdentifier, the language (which
has its own card), and the birth names, place and date of birth, nationality
and other names. Nor does it offer an attribute that an access policy stored
in the realm names, or one behind a claim an identity-assurance verification
covers for that person. A custom attribute is editable only where its
definition says so; the switches no longer make a visible custom attribute
editable.

A change on Overview replaces the attribute's values in one write, and only
while they are still what the page showed. If they changed meanwhile the
Account API answers `POST /account-api/directory-attribute` with 409, nothing
is written, and the page asks the person to look again. The comparison is
made against `seen`, the token each editable row of
`GET /account-api/overview` carries, which the portal always sends back. It
is optional in the operation, so a 1.1 caller that leaves it out still has
its write made as before, the last write winning. See
[Hiding a portal page](user-facing-pages.md#hiding-a-portal-page).
