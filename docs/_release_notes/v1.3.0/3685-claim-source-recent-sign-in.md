---
title: "Linking a claim source asks for a recent sign-in"
kind: security
issue: 3685
backport: "1.2.x, 1.1.x"
---
Linking a claim source on the portal now asks for a sign-in within
`account.recentAuthMinutes`; unlinking one does not.

In the 1.1.x backport, `/admin-api` and the console ask the same before a change of
roles, realms, certificate authorities, applications, federation, policies, settings, keys
and the other families 1.2.0 already asks it for. The answer is RFC 9470's, a 401 the
console handles by asking for the sign-in and sending the change again. A program is never
asked, and development mode asks nobody by default.
