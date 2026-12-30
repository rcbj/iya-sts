---
title: "What this service issues and accepts goes by the person, after a rename and in every cell"
kind: security
issue: 3650
backport: "1.2.x, 1.1.x"
---

A person can be renamed, and somebody else can then be given the name they
had. And in a deployment of several cells, a person homed in one cell can be
held in another. What this service issues and accepts now goes by the person
in both cases:

* A session, an assertion, a stored grant, an approval and an LDAP connection
  belong to the person they were made for, by the name that person has now.
  Whoever has their old name gets nothing from them, and a sign-out of either
  leaves the other's alone.
* A cell asks a person's home before it issues anything about them: at the
  authorization endpoint, for an assertion or password grant, in a token
  exchange, for a wallet, in WS-Trust for the requester, the subject and a
  renewal, for a SAML query, at a policy enforcement point's route, and in the
  UMA grant.
* What cannot be read is answered "try again" (HTTP 503, or LDAP
  `unavailable`), and never as somebody unknown.

What an operator may notice:

* A SAML assertion now says, in its ID, whose it is. WS-Trust does not take
  one issued before the upgrade unless the sign-on session it names is still
  live, so a client asks for a new one.
* A sign-out that cannot read who an LDAP connection belongs to fails, and is
  asked for again.
* Upgrade every cell. An LDAP bind whose password another cell checks needs
  both cells to be on this release.
