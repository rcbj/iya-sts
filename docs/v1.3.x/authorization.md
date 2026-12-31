---
title: Authorization overview
---

# Authorization overview

This service makes two kinds of authorization decision, and keeps them apart:

* **What it ISSUES.** Whether a session, a token, an assertion or a ticket is
  issued at all, which scopes and permissions it carries, and which RFC 9396
  `authorization_details` it carries. This service decides these itself,
  because it is the one issuing.
* **What a token's holder may DO at a resource.** That is the resource
  server's decision. This service can answer it on the resource server's
  behalf, as a Policy Decision Point. A resource server can ask per request
  (AuthZEN), or a remote PEP can pull the policies and decide them locally
  (XACML).

A token being issued is not a decision about the next access. A token can be
issued validly, and a later request to a particular resource can still be
refused.

Every decision on this page is asked of an **XACML 3.0 policy**. A built-in
policy decides unless an operator overrides it, so what is permitted can be
read, edited and tried on `/admin/xacml/decide`. No authorization rule here
lives in code that a policy cannot change.

## The pieces, and where each is documented

| Piece | What it decides | Where it is documented |
|---|---|---|
| **Roles** | Who holds what: realm roles, app roles, and the built-in roles held through directory groups | [Configuration: Roles](configuration.md#roles), [Admin console: Roles](admin-console.md#roles--adminroles) |
| **The issuance policy** (`role-issuance`) | Every kind of issuance, against the role an application requires; each requested scope; each RFC 9396 type; each GNAP right; each registered device | [XACML: the embedded PEPs](xacml.md#the-embedded-peps-this-services-own-issuance-and-access), [Require a role to use an application](configure-xacml.md#require-a-role-to-use-an-application), [GNAP access types](gnap.md#access-types-and-the-issuance-policy), [Devices](devices.md#the-issuance-policy) |
| **Scopes** | Which scopes a client may be issued, and which are gated by role | [OAuth 2.0: Scopes a client may be issued](oauth-oidc.md#scopes-a-client-may-be-issued) |
| **Delegated permission grants** | Which permissions on another application a client may use on a person's behalf, and which a client holds for itself through a role | [OAuth 2.0: Permissions on another application](oauth-oidc.md#permissions-on-another-application-delegated-or-the-applications-own), [Admin console: Delegated permissions](admin-console.md#delegated-permissions) |
| **Consent** | Whether the person agreed to what is issued on their behalf | [OAuth 2.0: Consent](oauth-oidc.md#consent) |
| **Rich authorization requests** (RFC 9396) | Which `authorization_details` types exist, who declares them, and how a request's details are checked and carried | [OAuth 2.0: Rich authorization requests](oauth-oidc.md#rich-authorization-requests-rfc-9396) |
| **Fine-grained authorization** | Each detail of an application's own types, decided by that application's own policy, at issuance and at access time | [Fine-grained authorization](fga.md) |
| **Who may act for whom** | Delegation and impersonation in a token exchange, S4U and WS-Trust | [Delegation and impersonation](delegation.md) |
| **The access policy** (`access-control`) | Who may reach the console, the management API, the portal, SCIM, the SPIRE Server API, the debugger, `/xacml` and the report API | [XACML: the embedded PEPs](xacml.md#the-embedded-peps-this-services-own-issuance-and-access) |
| **The engine and the repository** | XACML 3.0, written in XML, JSON or ALFA, in a repository kept per realm | [XACML 3.0 and ALFA](xacml.md), [Configuring XACML and ALFA](configure-xacml.md) |
| **Decisions for resource servers** | An AuthZEN Authorization API 1.0 evaluation endpoint, and a remote PEP that pulls the policies | [AuthZEN](authzen.md), [Remote PEP](remote-pep.md) |
| **Decisions for gateways** | Each HTTP request a gateway receives, asked by Envoy's external authorization protocol | [Envoy external authorization](external-authorization.md) |

## A gateway that speaks Envoy's protocol

Envoy, agentgateway and other gateways can ask an outside service whether a
request may go through. They ask by gRPC, with the method
`envoy.service.auth.v3.Authorization/Check`, and Iya-STS can be that service:

1. The gateway sends the request it received: its method, path, headers and
   body, with the caller's access token.
2. Iya-STS verifies the token and finds the
   [rule](external-authorization.md#gateway-rules) for the request. The rule
   says which action on which resource it is.
3. The realm's XACML policy decides, as it does for
   [AuthZEN](authzen.md). For an agent, its
   [delegation](agent-delegation.md) is asked too.
4. The gateway gets a yes, or a refusal to pass on to the caller.

A request that no rule is for is refused. It is off by default, for each realm
(`authzen.extAuthz`). [Envoy external authorization](external-authorization.md)
has the set-up for both gateways, the rules, the answers, and calls that need
a person's approval.

## How a request with `authorization_details` is decided

Using the [Fine-grained authorization](fga.md) page's example, a client asks
for a `document_access` detail on an application that enforces FGA. The
service asks, in order:

1. **Is the detail valid?** The type must be declared by a resource
   application, and the detail must meet its schema. If not, the answer is
   `invalid_authorization_details`, in every mode.
2. **Does the issuance policy allow the type for this client?** This is the
   `issue-authorization-detail` question, asked together with the scopes and
   the role the application requires.
3. **Does the application's own policy permit this detail?** This is the
   `grant-authorization-detail` question. The detail's actions, identifier,
   locations and mapped members are attributes of the request. A refusal is
   `access_denied` at the authorization endpoint and
   `invalid_authorization_details` at the token endpoint. A policy that cannot
   be evaluated is `server_error`, never a permit.
4. **Did the person consent?** The consent screen shows only the details that
   passed steps 1 to 3.

Afterwards, the resource server checks the token. It can ask about a specific
access through AuthZEN, which the application's policy decides while the
application enforces FGA.

## When an authorization is taken away

A token is a signed statement of what was authorized when it was issued.
When you take an authorization away, product mode revokes the outstanding
access and refresh tokens that carry it at once (ASVS 5.0.0 8.3.2). **Only
the tokens that carry what was taken are revoked**: a person's other tokens
keep working. These changes revoke tokens, through the console,
`/admin-api`, SCIM or LDAP:

| Change | Which tokens are revoked |
|---|---|
| A person taken off a role | That person's tokens whose `roles` claim names the role, or whose scope holds a permission the role authorized |
| A group taken off a role, or a role deleted or renamed | The same, for every person it named and every member of each group it named |
| A permission taken off a role | Every holder's tokens whose scope holds that permission |
| An application taken off a role | The application's own (`client_credentials`) tokens that carry the role |
| A client that no longer confers a role | The tokens people were issued through that client that carry the role |
| A person leaving a group, or a group deleted or renamed | The leavers' tokens whose groups claim names the group (by name or DN), or whose `roles` claim names a role that named it |
| A delegated permission revoked from a client | That client's tokens that carry the permission |
| A permission removed from its resource | The tokens carrying it, of every client that was granted it |
| An allowed scope removed that the scope policy now refuses | That client's tokens that carry the scope |

**A rename takes the old name away.** Renaming a role or a group revokes
every token that carries the old name, as deleting it would: nothing grants
that name any more. The next token carries the new name.

**Only tokens whose claims were read before the change, with a margin.** What
counts is when a token's claims were read (its `iat`), not when it was
finished, so a token being signed while the change is written is revoked
too. A token whose claims were read more than a minute after the change is
never revoked by it, however long the change takes to finish. The minute
covers a node whose copy of the directory had not yet caught up with the
change (a node waits at most 30 seconds for that before refusing a request,
`workers.readBarrierTimeoutMs`); its one cost is that a token carrying a
role or permission given back within that minute may be revoked, and the
application asks for another.

**A token whose roles or groups could not all be recorded** — more than 64
of them, or a groups claim too large for the token
(`groups.claimMaxBytes`), sent as a distributed claim instead — is treated
as carrying every role or every group when one of its holder's roles or
groups is taken away, and revoked. A client's change finds a token by the
first 64 roles and the first 64 scope values it carries.

**A refresh is narrowed too.** A refresh token the change did not reach (for
example one issued before this version) still cannot carry a delegated
permission past its withdrawal: the refresh grant leaves it off the new
access token, off the rotated refresh token and out of the response's
`scope`, as RFC 6749 section 6 allows. If the grant carried nothing else,
the refresh is refused with `invalid_scope` (`STS-OAUTH-1027`) rather than
answered with an empty scope. An allowed scope removed from a
client was already narrowed this way at every refresh.

**A refresh token carries no roles or groups claim**: the refresh grant
builds each new access token's claims from the directory as it stands. So a
role or a group taken away revokes the access tokens that carry it and keeps
the refresh token, whose next access token no longer carries it. A
permission or a scope is part of the refresh token's own grant, so for
those the refresh token is revoked too. A token that recorded nothing the
change could be matched against is kept rather than revoked on a guess:
that includes a token issued before this version, which recorded no roles or
groups and is not filed by what it carries. Such a token expires as before.

Giving a role, a membership or a permission revokes nothing: a token then
carries less than its holder may have, never more.

**What refuses a revoked token at once:** introspection answers
`active: false`, the refresh grant refuses the refresh token
(`invalid_grant`), and UserInfo, `/admin-api`, `/account-api` and
`/report-api` refuse the access token. The access-token status list marks it
revoked. The tokens are revoked exactly as `/oauth2/revoke` revokes one, and
each change writes one audit row, `oauth2.authorization-change-revoked`, with
the number of tokens revoked. The person's sign-on session is not ended: the
next token their application asks for carries what they hold now.

**What it cannot reach.**

* A resource server that validates a JWT access token by its signature
  alone, without introspection or the status list, accepts it until it
  expires. Such a server should subscribe to Shared Signals: the CAEP
  `token-claims-change` is still sent
  ([CAEP events](caep-events.md#token-claims-change)).
* GNAP's macaroon, Biscuit and zcap access tokens are not JWTs this service
  records, so a change does not find them: they keep their rights until they
  expire or their grant is revoked. GNAP's JWT access tokens are revoked like
  any other.
* A token issued in another cell (a session held away from its person's
  home cell) is recorded in that cell, and expires as before.

**Development mode keeps the earlier behaviour**: tokens carry what they were
issued with until they expire, and the CAEP event is the only reaction.
`oauth2.revokeOnAuthorizationChange` (per realm) is `auto` by default: on in
product mode, off in development. `on` and `off` force it in either mode.

The affected tokens are found through the token register's index: a
person's by the person, and a client's by what they carry (each token is
filed under its client with each role and each scope value it carries, at
most 64 of each). The cost of a change is the tokens that carry what was
taken, never every token a client was issued. A change that names many
people (a role held by a large group) revokes the first hundred people's
tokens before the console or the API answers, and writes the rest down in
the store, a hundred people to a row, so each later step writes only its
place in the list. The scheduler job
`oauth2.authorization-revocation` picks them up within a few seconds and
revokes them a hundred at a time, on whichever node runs it, while the
service goes on answering. Because the pending change is in the store, a node that stops
part-way leaves it for the next run on any node: each hundred is claimed
before it is revoked, and a claim a stopped node held lapses after two
minutes. Revoking a token twice is harmless. The audit row is written when
the last hundred is done, and `STS-OAUTH-1023` is logged when a run cannot
claim a hundred because the store cannot be asked (the next run tries again).
If the rest cannot be written down at all, the change is audited at once
with `STS-OAUTH-1025`: those people's tokens are not revoked and expire as
before, and whatever part of it was written is removed. Where the job itself
meets a store that refuses a write, the same code is on the change's audit
row, that hundred stays and is tried again, and the realm's other changes go
on. A part the job
finds missing is logged as `STS-OAUTH-1026` and named on the change's audit
row.

**A revocation is never forgotten while its token is valid.**
`oauth2.maxRevokedJtis` bounds the register of revoked tokens; at that bound
the revocations of tokens that have expired are dropped, and if there are
none the register grows past it, logged as `STS-OAUTH-1024`. A large
revocation therefore cannot make an earlier revoked token valid again.
The job appears on **Monitoring → Scheduler**, switched off in a realm with
nothing waiting.

## When a policy or an attribute narrows what is granted

A change to a policy, or to an attribute of a person that a policy reads,
takes nothing a token names, so there is nothing to match the token
against. In product mode (the same `oauth2.revokeOnAuthorizationChange`)
the live tokens the change governs are **decided again** against the policy
as it now stands, and the ones it now refuses are revoked. A token cannot be
narrowed, so a token any part of which is now refused is revoked; the
application asks again and is granted what the policy allows now.

| Change | Which tokens are decided again | When |
|---|---|---|
| The realm's issuance policy, its root or any document under `ou=policies` that is not one of the two below (this is also where the delegation rules live) | Every live access and refresh token in the realm | By the job, a page of the token register (500 records) at a time and at most 20 pages a run; several such changes waiting are one walk |
| A dynamic role's eligibility policy | The tokens whose `roles` claim names the role | By the job |
| An application's fine-grained authorization policy | The tokens carrying an RFC 9396 detail of a type the application declares | By the job |
| An attribute of a person that a policy in the realm reads | That person's tokens | Before the write answers |

**Every door through which a policy can be written is covered**: the
console, `/admin-api`, the XACML policy editor, an ALFA import and an
`ldapmodify` of an entry under `ou=policies` all pass the same point in the
directory. A write that changes nothing a policy decides — its description,
or the revision number this service stamps on it — decides nothing again. A
policy that only widens what is granted is decided again too, and revokes
nothing.

**Which attributes count** is read from the policies themselves: every
attribute designator in the access-subject category, `urn:sts:xacml:attribute:<name>`
or a bare directory attribute name, as the policy information point
resolves them. A change to any other attribute of a person costs nothing.

**What is asked again**, for each token, from what the token register keeps
of it — its subject, client, scope, grant, roles, groups, RFC 9396 details,
`acr` and `amr`, and the sign-on session it was issued on while that is
still held:

* the issuance policy, for an access token (`issue-access-token`) or a
  refresh token (`issue-refresh-token` and `issue-access-token`, both of
  which its next refresh asks);
* the fine-grained policy of each application declaring a type among its
  details, at the `refresh` stage;
* the eligibility policy of each dynamic role it carries.

The questions are asked as a preview: nothing is audited or counted per
token, and a person holding many tokens of one client costs one decision.
The issuance question is asked with the claims a refresh presents, without
the person's current risk standing and without the session's device-bound
binding state: those describe this moment rather than a narrowed policy,
and the next refresh decides them. Only a decision to refuse revokes: a
policy that cannot be evaluated, a hold, or a realm being removed does not.
For a dynamic role only the role's policy answering **Deny** revokes; a
policy that is missing (being re-added, or a directory copy that lags),
disabled, not the role's own, or that does not apply revokes nothing.

**A token whose RFC 9396 details were too large to keep** (more than 2 KiB)
keeps the details' types and their digest, and is not decided again by the
job or by a fine-grained policy change: its next refresh decides it, because
the refresh token carries the whole details and the refresh grant asks each
of them of the current fine-grained policy. A policy edit that does not
narrow such a grant therefore leaves it alone, and one that does narrow it
refuses its refresh. Its access token lives out its lifetime.

**A narrowed token stops working when the job reaches it or at its next
refresh, whichever comes first.** No endpoint decides a presented token
again: introspection, UserInfo and the gates of `/admin-api`,
`/account-api` and `/report-api` refuse it once it is revoked. The refresh
grant decides the issuance and fine-grained policies again at every
refresh, so a refresh token is refused at once.

**Each change writes one audit row**, `oauth2.authorization-change-revoked`,
with `change` `policy-changed` or `attribute-changed`, the number revoked,
and for a realm-wide change the number of token records decided again. An
attribute change that revoked nothing writes no row. Each grant revoked is
announced as CAEP `session-revoked`, as every revocation is.

**What this costs.** A change to a realm-wide policy reads every live token
record in the realm once, a page per step of the job, with one policy
evaluation per distinct question. A role's or an application's policy reads
only the tokens filed under it. An attribute change reads that person's
tokens. A realm-wide walk is at most 10 000 records a run of the job (every
5 seconds), so a large register is reached over several runs.

**What is not reached, said:**

* **A device rule**: the token register does not keep the device a token
  request proved, so the device question is left to the next refresh.
* **The token exchange's act** (who may act for whom): an exchanged token is
  decided again on the issuance question like any other, but the act is not
  asked again, because the register does not keep the subject token it was
  decided on.
* **A token issued before this version** keeps no RFC 9396 details, `acr`
  or `amr` and is not filed by role or detail type: a change to a role's
  eligibility policy or an application's fine-grained policy does not find
  it. A change to a realm-wide policy and an attribute change still decide
  its issuance question.
* GNAP's tokens, a token issued in another cell, and a JWT a resource
  server validates by its signature alone, for the reasons above.

A re-decision that fails is logged as `STS-OAUTH-1028` and the token
stands; a page of the register the job cannot read is `STS-OAUTH-1029`, and
the change waits for the next run.

## AI agents

An agent's call is decided on the same engine, with more records read. A
token for an agent is issued only on a live
[delegation](agent-delegation.md), and never for more than the delegator
holds now ([A delegator passes on what they
hold](agent-delegation.md#a-delegator-passes-on-what-they-hold)). The realm's
policy `agent-authorization` then decides for every agent, and can refuse what
a delegation covers ([The policy](agents.md#the-policy)). It reads the agent's
lifecycle, its [host](agents.md#agent-hosts) and its
[risk](agents.md#agent-risk) from the realm's own records, and a
[restriction hold](agents.md#restriction-holds) on the person's agents at
that host refuses the call.

By default, an operation that is consequential, or that nobody classified,
needs a person's [approval](agent-approvals.md) of that one action
([Operation classes](agent-governance.md#what-an-agent-may-do-alone)). A
tool, or a downstream delegation actor such as an MCP gateway or another
agent, asks over [AuthZEN](authzen.md) with the agent as the
subject ([What an agent may do](agents.md#what-an-agent-may-do)), and the
decision is about the current actor
([Which agent a decision is about](agent-authorization.md#which-agent-a-decision-is-about)).
A downstream delegation actor registered as an application must be named in
the agent's application's `oauthDownstreamDelegationActor`
([What every downstream delegation actor needs](downstream-delegation-actors.md#what-every-downstream-delegation-actor-needs-in-the-realm)),
and a gateway that asks by external authorization is held to its
[gateway rules](external-authorization.md#gateway-rules).
[Agent authorization, risk and signals](agent-authorization.md) has the
whole account, and [Supported protocols](agent-protocols.md#authorization)
lists the specifications.

## Related

* [Fine-grained authorization](fga.md)
* [XACML 3.0 and ALFA](xacml.md)
* [AuthZEN](authzen.md)
* [Remote PEP](remote-pep.md)
* [Delegation and impersonation](delegation.md)
* [Agent authorization, risk and signals](agent-authorization.md)
* [Error codes](error-codes.md): the `STS-XACML-*`, `STS-FGA-*` and
  `STS-AUTHZEN-*` codes
