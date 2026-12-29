---
title: "An application whose registration is withdrawn has to register again"
kind: security
issue: 3426
backport: "1.2.x, 1.1.x"
---
**Revoke registration** ends any registration a client made for itself: through
RFC 7591, or through an OpenID Federation, automatically or explicitly. The
entry stays, and in product mode the client is not a registered client until it
registers again. A federation client does that through its Trust Chain; the
answer of **Revoke registration** says how, and what keeps it out for good.

**A withdrawn or deleted application's tokens end**, in every mode. When its
registration is withdrawn (**Revoke registration**, or RFC 7592's delete) or its
entry is deleted, the grants it holds end with their refresh tokens, access
tokens and authorization codes. A refresh token or a code is refused
(`invalid_grant`), introspection answers `active: false`, and these endpoints
refuse the access token: UserInfo, the groups endpoint, SCIM, the OpenID4VCI
and VC API endpoints, Grant Management, the Shared Signals endpoints, UMA,
Transaction Tokens, the management API, the account API, the reports API,
AuthZEN, the remote PEP's endpoints and Envoy external authorization. A device
code, a CIBA request, a pushed request or an UMA persisted claims token made
before the end is refused as well. So is a token exchange or a Native SSO
exchange of a token issued before it, an ID Token included, and an ID Token
from before it presented as a GNAP subject assertion or an UMA claim token. An
ID Token for several audiences and no `azp` counts as ended when any of them
has ended. An AuthZEN access request's binding token or approval state for the
application, signed before the end, is not accepted. What a token exchange of a
client's own token, a device code or a CIBA request issues ends when what it
came from does. They stay ended when the client registers again under the same
client ID. A client ID that another application also lists ends too, whichever
application answers for it. The record of an end is removed
by the scheduler job **Ended application tokens sweep** 365 days and a minute
after the end: the longest that anything issued before it may be set to live,
which is the maximum of `uma.pctLifetimeS`. Tokens issued within a minute after
the end count as issued before it, unless the client has registered again since;
in development mode, which still serves a withdrawn client, that minute's tokens
are refused too. Renewing a registration ends nothing: an RFC 7592 update, a
Trust Chain registering a client that is still registered, or a later expiry.
A realm holds at most `applications.tokenEndsMax` records of ends (100000 by
default). While it holds that many, a registration a client makes for itself,
through RFC 7591 or an OpenID Federation, is refused with
`temporarily_unavailable` until the sweep removes some; a withdrawal or a
deletion is never refused, and no record is removed early.

A Trust Chain does not replace an
application that an administrator, an LDAP client or the seeding registered.
Where two applications list one client ID, an end covers that client ID
whichever of them answers for it: the end of either entry's tokens ends every
client ID it lists.

An application's client ID cannot be `urn:sts:oid4vci:anonymous-wallet`, the
name this service gives a wallet that redeems a pre-authorized code without
naming a client, or begin with `urn:sts:agent-platform:`. Creating an
application with one, or changing its client ID to one, is refused, and a
sighting of one files nothing.

**At an upgrade.** In product mode, introspection, device authorization and CIBA
answer only a registered client, as the token endpoint does. An application that
calls them and has no `appRegisteredBy` has to be registered.

Tokens issued to an application whose registration was withdrawn before the
upgrade end at their first use in product mode, without an upgrade script:
introspection answers `active: false` and the endpoints above refuse an access
token of a client that is not registered, and the token endpoint already refuses
such a client. Nothing records when an earlier withdrawal happened, so where a
client was withdrawn and registered again before the upgrade, its earlier tokens
run until they expire. Withdraw its registration again after the upgrade to end
them. A token issued with no client, to a wallet that redeemed an OpenID4VCI
pre-authorized code without naming one, is not affected. In development mode,
tokens of a client withdrawn before the upgrade run until they expire.

In product mode an application whose client ID differs from its identifier is
now served with its own redirect URIs, grant types and credentials, which it
was not before. Three settings now apply to such an application too, when an
OAuth 2.0 or OpenID Connect request names it by that client ID: the required
role (`appRequiredRole`), the authentication policy (`appAuthnPolicy`) and the
federation relationship (`appFederationRelationship`). A person without the
required role is told so at the sign-in screen, which names the role. In a
session that is already open the application is answered `access_denied`, and so
is a client that asks for a token for itself. A session on a mechanism the
policy does not allow is sent to sign in again.

A conditional access policy that names an application by its identifier now
applies to a request that presents its client ID, which it did not before.
[Conditional access](../v1.3.x/conditional-access.md) says which names a policy
may use.

Before the upgrade, list the applications that have a client ID, in each realm.
Bind as a person who holds Admin Read in that realm, or as an administrator of
the default realm. In product mode anyone else gets an empty answer, not an
error:

```
ldapsearch -H ldaps://<host> -D "<your DN>" -W \
  -b "ou=applications,<the realm's base>" \
  "(oauthClientId=*)" \
  appIdentifier oauthClientId appRequiredRole appAuthnPolicy \
  appFederationRelationship
```

The ones concerned have an `oauthClientId` that is not their `appIdentifier`.
Look through them for applications that should not be in use, and delete those.
Where one of the others requires a role, give the role to whoever needs it, or
remove the requirement.
