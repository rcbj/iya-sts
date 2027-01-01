---
title: A token for an approved transaction is exchanged for that transaction
kind: behaviour-change
issue: 3546
---
An agent's token issued on a person's approval of one transaction can be
presented in a token exchange, and the token issued then is for that same
transaction: its one operation and its `authorization_details`, of the
scopes asked for those the token presented holds and the policy still
issues, its audience or the transaction's resource, no refresh token, and
no longer than the token presented. The exchange is decided on that
approval, so a request that names only the approved operation's scope is
issued it. One token is issued this way for each transaction. The same
exchange again, by the same client presenting the same token for the same
audience with the same DPoP key or client certificate, is answered that
token again, with the same `jti`, `iat`, `exp`, `cnf` and status-list
index, until it expires or is revoked, so a downstream delegation actor that
exchanges the token for each request it forwards gets the same token each time. While
the first exchange's response is still being written, the same exchange is
answered `temporarily_unavailable` (`STS-AGENT-0982`), and the client tries
again. Any other exchange for the transaction is refused with
`invalid_grant` (`STS-AGENT-0982`), a token with no `exp` or `jti` is not
exchanged (`STS-AGENT-0983`), and another audience is refused with
`invalid_target` (`STS-AGENT-0984`).

A scope that names an operation is decided by that operation's class,
wherever a token exchange issues it to an agent. A scope names an operation
when the delegation lists it as one, when the realm gives it a class in
`agents.operationClasses`, or when an application's permission maps it to
one, by the permission's whole identifier or by its name under the
audience's permission base. An operation with no class needs a person's
approval, so a scope that names one is issued only on an approval.

A token issued on an approval, at the token exchange, over CIBA and to an
agent alone, is for the service the transaction's resource is, or is
under: its other audiences are left off, one that asked for none is issued
for that service, and a request whose audiences are all elsewhere is
refused with `invalid_target` (`STS-AGENT-0985`). It keeps the scopes that
name no operation, those whose operation the realm classes only `read`, and
the approved operation's own: the permission of that name at the
transaction's service, or its bare name where every audience of the token
is that service. Another application's permission is left off, whatever
its operation, as it is when that token is exchanged again. Where the
realm's classes cannot be read, every scope is taken to name an operation,
so the token keeps only the approved operation's scope.

After upgrading, give a class in `agents.operationClasses` to every
application permission that agents are issued, and that runs without an
approval: for example `payroll.read=read`. A permission with no class is
issued to an agent only on a person's approval. Scopes that name no
operation, `openid` among them, are issued as before.
