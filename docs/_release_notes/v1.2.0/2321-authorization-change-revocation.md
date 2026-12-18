---
title: "Taking an authorization away revokes the tokens that carry it"
kind: behaviour-change
issue: 2321
pr: 2372
---
In product mode, taking an authorization away now revokes the outstanding
access and refresh tokens that carry it, at once, and only those (a token
whose roles or groups claim names what was taken, or whose scope holds the
permission, whose claims were read before the change or within a minute
after it; a rename revokes the tokens carrying the old name): a person or a group taken
off a role, a role deleted or renamed, a permission taken off a role, a
person leaving a group that a token carries or a role names, a delegated
permission revoked from a client, a permission removed from its resource, or
an allowed scope removed that the scope policy now refuses. Until now those
tokens kept what was taken until they expired (an hour by default), and a
refresh token went on minting more. The tokens are revoked as
`/oauth2/revoke` revokes one, so introspection answers `active: false`, the
refresh grant refuses, and UserInfo, `/admin-api`, `/account-api` and
`/report-api` refuse them; each change writes one audit row,
`oauth2.authorization-change-revoked`, with the count. They are found through
the token register's index, by person and by what a client's tokens carry,
never by a walk. `oauth2.maxRevokedJtis` no longer forgets an unexpired
revocation at its bound: the register grows past it instead
(`STS-OAUTH-1024`; `STS-OAUTH-0787` is retired). A refresh after a
delegated permission was withdrawn is narrowed: the permission is left off
the new tokens and the response's `scope`. A
change naming more than a hundred people revokes the first hundred at once and
writes the rest down; the new cluster job `oauth2.authorization-revocation`
finishes them a hundred at a time, on any node, and finishes a change a node
stopped part-way through (`STS-OAUTH-1023` when it cannot claim a slice). A JWT
access token a third party validates by its signature alone is not reached,
nor are GNAP's macaroon, Biscuit and zcap tokens or a token issued in another
cell; the CAEP `token-claims-change` is still sent. The new setting
`oauth2.revokeOnAuthorizationChange` (per realm) is `auto`: on in product
mode, off in development, where nothing changes; `on` and `off` force it. A
revocation that fails is logged as `STS-OAUTH-1022` and the change stands.
ASVS 5.0.0 8.3.2; see [When an authorization is taken
away](authorization.md#when-an-authorization-is-taken-away).
