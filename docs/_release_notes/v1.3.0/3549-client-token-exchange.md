---
title: "A token about a client is exchanged for a token about that client"
kind: security
issue: 3549
backport: "1.2.x, 1.1.x"
---

A token about a client, such as a client credentials token, is exchanged for a
token about that client: it carries no `username`, and its roles and the
decision to issue it are the application's own. The same holds for its
renewal, for a Kerberos ticket about an application, and for UserInfo, which
answers with the subject and the application's own claims.

**Upgrading.** There are two things to check. A client that requires
`ALL_AUTHENTICATED_USERS` cannot exchange a token that is about a client. To
allow it, give the client the token is about a role, and add that role to the
ones the exchanging client requires. Adding `ALL_AUTHENTICATED_APPLICATIONS`
also works, and admits every authenticated client of the realm. A token about
a client has no `username`, in either mode, so a resource server should read
`sub` or `client_id`.
