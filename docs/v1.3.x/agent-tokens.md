---
title: "Agent sessions and tokens"
---

# Agent sessions and tokens

> **Draft for 1.3.0.** A heading marked *(planned)* is not in the service
> yet. [Agent identity](agent-identity.md#status) lists what is in place.

An agent gets a token through the protocols the realm already speaks. What
changes is what the realm reads first: the agent, its host, its delegation and
everything above it.

## Execution sessions

An execution session is one run of one agent under one delegation, for one
audience. An agent may have several at once. Ending one leaves the delegation
and the other sessions as they were.

`POST /admin-api/agent-sessions/open` takes `agentId`, `delegationId` and
`audience`. `terminate` takes the session's `id`, and
`GET /admin-api/agent-sessions` lists them. The delegation has to be live and
name that agent, and the agent has to be active.

**A token is always issued in a session.** A request can name one: the
`agent_session` parameter at the token endpoint and beside GNAP's
`existing_access_token`, and `AgentSession` in a WS-Trust request. Without a
name the agent's live session for that delegation and audience is used, and
one is opened when there is none. A session that has ended, or is another
agent's, is refused. An agent that presents a token issued in one session
stays in that session.

A session ends when it is terminated, when its delegation expires or is
revoked, and when its agent, or an agent above it on the chain, is suspended,
revoked or terminated. **It is over for every process and node at once, and resuming the
agent does not bring it back.** Its tokens then introspect as inactive, and
are neither renewed nor exchanged. A resource server that checks a JWT by
itself, without introspection, accepts it until it expires.

A delegation holds at most 100 live sessions. The next one ends the oldest.
Ended sessions do not count. They are kept for 30 days.

`GET /admin-api/agent-sessions?session=<id>` adds what the session's id ties
together: the person, the sponsor, the chain, and the tokens, approvals and
risk levels of the run. Every token issued in the session is there, and none
that was not. The record holds the newest 1000 of those events, and is kept
for 120 days.

## Token exchange

The agent authenticates as its own client and presents the person's token.

```
POST /oauth2/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<the person's access token>
subject_token_type=urn:ietf:params:oauth:token-type:access_token
resource=https://payroll.example.com
scope=payroll.read
```

The issued token holds the overlap of what was asked, what the delegation
allows and what the delegator still holds. It is addressed to one audience. If
nothing is left, the request is refused.

The delegation is the one made by whoever the presented token is about: a
person, or an application that presents its own client credentials token. A
person and an application of the same name are two parties, and neither's
delegation is used for the other's token.

An agent needs its delegation whether or not it sends an `actor_token`. An
`actor_token` that names anybody else is refused.

**The person's token is never passed to a tool.** The agent exchanges it for a
token addressed to that tool, and a tool refuses a token addressed to another.

A refresh token issued in an exchange stands on the same delegation. The
agent, its credential, the delegation and any hold are read again at each
refresh.

## When a person signs in to the agent

A person can sign in to an agent's own client: with the authorization code
flow, the device grant or CIBA. **Signing in and consenting are not
a delegation.** Without a live delegation from that person to that agent the
request is refused as soon as the person is known, before they are asked for
consent. The token endpoint asks again, and so does each refresh.

With a delegation the token is what an exchange of the person's token would
have been: the overlap, with the same claims.

`authorization_details` are refused, because a delegation has none. A
delegation with one audience needs no `resource` in the request. The
authorization endpoint issues an agent's client nothing but a code, and the
password and pre-authorized code grants are refused.

This is about an agent's client. A person still signs an
[agent host](agents.md) in by the device grant.

## GNAP and WS-Trust

The same delegation decides in both. An agent that presents a token to derive
another one with [GNAP](gnap.md) gets no more than the exchange would have
given it. A person who has not delegated to the agent is refused before the
approval page of its own GNAP request, and what they do approve is issued on
their delegation, or not at all. [WS-Trust](ws-trust.md)'s `ActAs` follows the
same rule. `OnBehalfOf` hides the actor, so it is refused for an agent.

In GNAP, each `action` of an access right, and a right written as a string, is
compared with the delegation's `scopes`, and each of its `locations` with its
`audiences` and `resources`. A right is granted only when all of them are
passed on. A delegation does not limit `type`, `identifier`, `datatypes` or
`privileges`.

A delegation that requires an approval cannot be used by WS-Trust. A SAML
assertion names its subject and does not say whether that is a person or an
application, so an agent that presents one for a name both have is refused.
Use a JWT there.

## What the token says

| Claim | Meaning |
|---|---|
| `sub` | The person, or the agent when it acts for its sponsor |
| `act` | The agents acting, the current one outermost |
| `situation` | `agent-for-person`, `agent-for-sponsor` or `agent-for-agent`. Absent on a person's own token |
| `relationshipId` | The delegation it was issued on |
| `sessionId` | The execution session |

In a GNAP token `act` names each client that derived it, an agent's client as
the agent.

Introspection returns the same members, and reads the agent, the delegation
and the session again. **It answers only the scopes the person still holds**:
one that needed a role they have since lost is left out. A token with no scope
left, or for an API the person may no longer use, is not active. `act`
describes the chain. It grants nothing to whoever presents it.

## Agents from an outside platform *(planned)*

A platform that runs agents can vouch for them with the
[Workload Authorization Grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/):
a short-lived JWT that names one agent, presented as an RFC 7523 assertion.

An administrator registers the platform's issuer once, with:

* how its keys are found;
* a sponsor for its agents;
* the most scopes and audiences those agents may have;
* the claim that tells its tenants apart, when one issuer serves several.

An agent is known by its issuer and its `sub` together, so two platforms can
use the same name without meeting. By default an agent the realm does not know
is refused. An option on the issuer creates the agent at its first request,
with a delegation from the sponsor and within those limits.

There is no refresh token. A long-running agent presents a new grant each
time, so retiring it at the platform takes effect within one grant's lifetime.
A refusal says who has to act: the realm's administrator or the platform.

## A person from an outside identity provider *(planned)*

With the
[Identity Assertion Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)
(ID-JAG), a person signs in at their company, and their assistant reaches a
tool in another domain. The assertion names the person and the client. The
realm finds the agent from the client it is bound to.

The person or an administrator has to have made the delegation beforehand.
Redeeming an assertion never makes one and never shows a consent screen. A
valid assertion with no delegation behind it is refused with `access_denied`.

## Transaction Tokens *(planned)*

One request to a gateway can become a dozen calls between services. A
[Transaction Token](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/)
is a signed, short-lived record of why those calls are happening. The gateway
asks for one with a token exchange:

```
requested_token_type=urn:ietf:params:oauth:token-type:txn_token
```

| Claim | Here |
|---|---|
| `txn` | A new id for this transaction. The audit log records it beside the session |
| `sub` | Who the transaction is for |
| `aud` | The realm. It is not one tool |
| `scope` | What the transaction is for, never more than the token it was made from |
| `req_wl` | The gateway or workload that asked |
| `tctx` | The session, delegation, approval and risk references, from the realm's own records |

Services pass it on unchanged in the `Txn-Token` header.

**It goes beside an access token and does not replace one.** Each tool still
gets an access token of its own. The Transaction Token is refused as an access
token and as a way to authenticate. What it adds is context every service can
check: a payment tool can refuse a payee other than the one in `tctx`.
