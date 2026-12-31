---
title: "A client acting as itself is issued no ID Token"
kind: behaviour-change
issue: 3705
backport: "1.2.x, 1.1.x"
---

An ID Token says that a person signed in (OpenID Connect Core 1.0 section 2),
so a token about a client and no person comes with none. The
`client_credentials` grant answers no `id_token` whatever scope is asked for,
`openid` included, in development and in product, and there is no setting for
it. The same holds for what is exchanged or refreshed from such a token, and
for an agent or a workload acting as itself. **A client that asked for
`openid` with `client_credentials` and read the `id_token` in the answer has
to stop**: its own identity is the `sub` and `client_id` of its access token.
The access token is unchanged, `openid` stays in its `scope` and in the
answer's, and UserInfo answers it with its `sub`. The grants with a person in
them issue an ID Token as before.
