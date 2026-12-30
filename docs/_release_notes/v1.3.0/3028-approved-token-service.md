---
title: A token for an approved transaction finds its service for a tool's name, and within 32 path segments
kind: changed
issue: 3028
---
A token issued on a person's approval of one transaction is for the
service the transaction's resource is, or is under: the nearest address
over the resource that an application names as its audience or its
permission base. A resource whose path has more than 32 segments is not
looked through: asked for with no audience, it gets a token for the
resource itself.

Such a token keeps the approved operation's scope by its bare name, or by
the permission's whole identifier where the permission's base is that
service. An application whose permission base is another address than the
one it serves does not have that identifier kept: it names the base as the
token's audience, and the token is for the transaction's service alone.
The token is still issued, with its operation and its transaction. A
permission is the operation of its own name: `orders.send` is kept on a
transaction approved for `orders.send`, not for `send`. Give an
application that agents are approved for a permission base under its
resource address
([What the token is for](agent-approvals.md#what-the-token-is-for)).

A transaction whose resource is a name, such as an MCP tool, is issued for
the one application the request names as its `resource`, where that
application's gateway rules name the tool for the transaction's operation,
with only that application's scopes. A request with no audience, several,
an address no application answers to, or an application whose rules do
not name the tool is refused with `invalid_target` (`STS-AGENT-0985`).
