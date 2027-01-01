---
title: "Agent sessions and tokens"
---

# Agent sessions and tokens

> **Draft for 1.3.0**, which is not released yet, so details can still change.

An agent gets a token through the protocols the realm already speaks. What
changes is what the realm reads first: the agent, its host, its delegation and
everything above it.

## Agent sessions

An agent session is one run of one agent under one delegation, for one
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

**An agent session is not a sign-on session.** A person's sign-on session
belongs to them and to the application they signed in to. An agent session
belongs to the agent, the delegation and the audience. An identity assertion
is issued only while the sign-on session of the ID Token it was asked with is
live, but the assertion does not carry that session, and no token an agent
gets names it. So signing out ends the person's sign-on session and the
tokens issued on it, and it does not end an agent session or revoke an
agent's tokens. Those end with the session, the delegation or the agent, as
above. A token redeemed from an identity assertion lasts no longer than the
assertion, and one this realm issues lasts five minutes at most.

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

Where several agents share one host's client, each agent also proves which
agent it is with a credential of its own. The four proofs, and the actor
token an agent signs with its own key, are in
[How an agent proves which one it is](agents.md#how-an-agent-proves-which-one-it-is).

The issued token holds the overlap of what was asked, what the delegation
allows and what the delegator still holds. It is addressed to one audience. If
nothing is left, the request is refused.

The delegation is the one made by whoever the presented token is about: a
person, or an application that presents its own client credentials token. A
person and an application of the same name are two parties, and neither's
delegation is used for the other's token.

An agent needs its delegation whether or not it sends an `actor_token`. An
`actor_token` that names anybody else is refused.

**A client that is not an agent cannot exchange a token whose `act` names an
agent, unless the agent's application names it as a downstream delegation
actor.** The chain is a record and grants nothing, so presenting it is refused
as if it were the grant (`STS-AGENT-0110`), and nothing is issued. A
[downstream delegation actor](downstream-delegation-actors.md) is the party
the agent's delegation is presented through, acting downstream on it: a
product in front of tools, or another agent. Registered as an application,
list its client in `oauthDownstreamDelegationActor` on the application of the
agent's client. It can then exchange a token this realm issued to that
agent's client and addressed to the actor itself: the token's `aud` names the
actor's client, the actor client's application or one of that application's
`oauthAudience` values. Both applications are found
by client_id, and each must be the one registered application that lists it.
A client listed only in `appAllowedToDelegateTo` is not a downstream
delegation actor. The
exchange is decided as the agent's, on the
delegation the token was issued on: the same audiences, scopes, operations,
holds, approvals and expiry, and the agent's host. Nothing wider is issued, and
nobody delegates to the actor. The token it gets carries the actor in
`act`, above the agent (see
[Downstream delegation actors](downstream-delegation-actors.md#what-every-downstream-delegation-actor-needs-in-the-realm)).

That delegation may be one another agent handed on to this one: the token
the actor gets then names every agent in the chain, below the actor, and
a delegation suspended or revoked anywhere above refuses the exchange. It
may also be the one that lets the agent run with nobody present, for a token
the agent asked for with its own credential: that token is about the agent,
and the actor is the only party in its `act`. A token issued later from
the actor's token, an assertion over WS-Trust included, still names the
actor where it acted, as this service recorded it.

The downstream delegation actor is issued no refresh token on such an
exchange. To go on, it
exchanges the agent's token again, and each exchange is decided on the
delegation again. A token with nobody present names no actor, just like the
agent's own token: the actor appears only in `act`.

**The person's token is never passed to a tool.** The agent exchanges it for a
token addressed to that tool, and a tool refuses a token addressed to another.

**What the applications have to say.** The person's delegation to the agent
is one half. The other is the ordinary rule of [delegation](delegation.md)
between applications, which product mode enforces. For a person who signs in to
a web application, an agent, and a tool:

| On the entry of | Set | To |
|---|---|---|
| The tool | `oauthPermissionBaseUri` and `oauthPermission` | Its permissions |
| The tool | `appAllowedToActOnBehalfOf` | The agent's client |
| The web application | `appAllowedToDelegateTo` | The tool |
| The agent's client | `oauthAllowedScope` and `oauthDelegatedPermission` | The permissions' full identifiers |
| The agent's client | `oauthGrantType` | The token exchange grant type |

The person's token is one issued for the web application, and the request names
the tool's permission by its full identifier.

**An agent hands work to a second agent with a token for that agent's
client.** The first agent exchanges the person's token for one addressed to the
second agent's client, and the second exchanges that one for the tool. A token
already addressed to the tool cannot be exchanged for the same tool by another
client. The first agent's delegation then lists the second agent's audience too.

A refresh token issued in an exchange stands on the same delegation. The
agent, its credential, the delegation and any hold are read again at each
refresh.

**An approved transaction carries through the exchange.** A token issued on a
person's approval carries that one `agent_transaction` in
`authorization_details`. Exchanged again, by the agent it was approved for or
by a downstream delegation actor
[also registered as an agent](downstream-delegation-actors.md#a-downstream-delegation-actor-also-registered-as-an-agent)
directly below that agent, the issued token carries the same entry and the
approved operation's scope. The exchange does not have to name the
transaction. Only an `agent_transaction` entry is carried this way: no other
`authorization_details` type is carried from the subject token. Where the
agent exchanging is neither of the two, or `agents.approvalCarriesToDownstreamActor`
is off, the token is still issued, without the transaction, and the audit
row records `STS-AGENT-1023`.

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
passed on. An action that is a permission of the API at the right's location is
compared by the permission's full identifier. A delegation does not limit `type`, `identifier`, `datatypes` or
`privileges`.

A delegation that requires an approval cannot be used by WS-Trust, and nor can
a token with `sts_origin`. A SAML
assertion names its subject and does not say whether that is a person or an
application, so an agent that presents one for a name both have is refused.
Use a JWT there.

## What the token says

| Claim | Meaning |
|---|---|
| `sub` | The person, or the agent when it acts for its sponsor |
| `act` | Who acted, the current one outermost, back to the application the person signed in to ([below](#the-act-chain-with-agents)) |
| `situation` | `agent-for-person`, `agent-for-sponsor` or `agent-for-agent`. Absent on a person's own token |
| `relationshipId` | The delegation it was issued on |
| `relationshipAncestors` | The delegations that one was made under, the nearest first. Absent when there is none |
| `sessionId` | The agent session |
| `sts_origin` | For work that began at another issuer: that `iss` and its own `sub`, and the `tenant` where that issuer has several. It grants nothing |

In a GNAP token `act` names each client that derived it, an agent's client as
the agent.

Introspection returns the same members, and reads the agent, the delegation
and the session again. **It answers only the scopes the person still holds**:
one that needed a role they have since lost is left out. A token with no scope
left, or for an API the person may no longer use, is not active. `act`
describes the chain. It grants nothing to whoever presents it.

### The `act` chain with agents

`act` records every party a request for a person passed through, whether
those parties are applications, agents or both. The current actor is
outermost. Beneath it is each earlier party in turn, back to and including
the application the person signed in to. Every entry carries `iss`. This is
the rule for [token exchange](delegation.md) between applications, and it
holds when agents take part too.

**An example.** Alice signs in to a web application, `webapp`, and delegates
to her assistant, an agent with a client of its own. The assistant exchanges
her token for one of its own. Its `act` names the assistant, with `webapp`
beneath it:

```json
{
  "sub": "urn:uuid:<alice>",
  "client_id": "<the assistant's client>",
  "act": {
    "sub": "urn:uuid:<the assistant>",
    "iss": "https://sts.example.com/realm/acme",
    "act": {
      "sub": "urn:sts:client:webapp",
      "iss": "https://sts.example.com/realm/acme"
    }
  }
}
```

When the assistant calls a tool through a downstream delegation actor, such
as an MCP gateway, the actor exchanges that token. Registered as an
application, it is named by its client: `{actor, assistant, webapp}`.
Registered as an agent, it is named by its agent identifier:
`{actor's agent, assistant, webapp}`. If the assistant hands the task on to a
specialist agent, that agent is the downstream delegation actor, and its token
names `{specialist, assistant, webapp}`; an actor the specialist calls
through adds itself outermost. A refreshed token keeps its chain. A SAML
assertion over WS-Trust lists the same parties as delegates, least recent
first.

**A party is named once.** If Alice signs in to the assistant itself, its
own client is not a party of its own. The chain is then `{assistant}`, and
`{actor, assistant}` once a downstream delegation actor exchanges it.

**Who is named, and in what form.** An agent appears as its `urn:uuid:`. An
application appears as `urn:sts:client:<client_id>` in RFC 9700 mode, which
product mode implies, and as the bare client_id otherwise.

**Where the chain cannot be known.** The application the person signed in to
is named only when this realm signed and verified the token it was read
from. An agent whose first token came from another organization's assertion
has nothing from this realm beneath it. An identity assertion carries a
chain only with the
[actor profile](cross-domain-agents.md#which-agent-acts) turned on. Then an
assertion asked for with an access token issued to another application names
that application beneath the agent. A chain that would pass 64 entries is
kept as it was.

**The chain decides nothing.** `may_act`, the delegation policy, holds,
approvals and the delegation register read only the outermost actor. The
entries beneath it are a record, for audit, for troubleshooting and for a
resource server deciding on its own account. Introspection returns the chain
exactly as the token carries it.

## Agents from an outside platform

A platform that runs agents can vouch for them with the
[Workload Authorization Grant](https://datatracker.ietf.org/doc/draft-carleton-workload-authz-grant/):
a short-lived JWT that names one agent, presented as an RFC 7523 assertion.

A Security Administrator [registers the platform](agents.md#agent-platforms)
first. With none registered, no grant is accepted. Then a request needs:

* `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and the grant as
  the `assertion`. Its header has `typ` `oauth-wag+jwt`;
* `iss`, `sub`, `aud`, `iat`, `exp` and `jti` in the grant. `aud` is this
  realm's issuer identifier and nothing else, and the grant is good once;
* a DPoP proof or a client certificate. The token is bound to that key. A
  grant with a `cnf` names the key that has to be used. The registration's
  [binding](agents.md#agent-platforms) can require a `cnf`, or need no key;
* one `resource`, unless the grant or the registration names exactly one.

No client is needed, and with none the permissions the registration lists are
the ones the grant may ask for. A client that the request names has to
authenticate, and the request is also held to the permissions granted to that
client. An agent's own client may present a grant
about that agent and no other.

An agent is known by the issuer and the `sub` together, with the tenant where
the issuer has several. A `sub` that looks like a local name is nobody here.
An agent the realm does not know is refused, unless the registration creates
agents at their first use. One it creates gets a delegation from the sponsor,
within the registration's limits and what the sponsor holds. A grant that
would be refused makes no agent.

The token's scopes are those the request, the grant, the registration with its
[claim rules](agents.md#agent-platforms) and the delegation all allow. The realm's [policy](agents.md#what-an-agent-may-do)
decides last. A grant with no delegation behind it is refused, and so is one
whose delegation lists no operations.

There is no refresh token, and the token does not outlive the grant. A
long-running agent presents a new grant each time, so retiring it at the
platform takes effect within one grant's lifetime. A token exchanged from it
keeps `sts_origin` and does not outlive it either. A refusal says who has to
act: the realm's administrator or the platform.

An ordinary client's token, for another issuer's assertion about a person,
does not say `sts_origin`. An agent's token exchanged from it does, for as
long as the realm still has the record of that ordinary token.

### When a workload grant is refused

The refusal's `error_description` says what is wrong, and its `error_uri`
is this section. Who has to act:

| What is wrong | Who changes it |
|---|---|
| No platform is registered, or its keys do not verify the grant | This realm's Security Administrator, on the [registration](agents.md#agent-platforms) |
| A claim is missing, `aud` is not this realm's issuer, or the grant is expired or already used | The platform, which issues a new grant |
| The grant has no `cnf` and the registration requires one | The platform, or the Security Administrator, who can change the binding |
| No key is proved, or another than the one in `cnf` | The agent, which sends a DPoP proof or its client certificate |
| No claim rule holds for the agent | The Security Administrator, or the platform where a claim is missing |
| The agent is not known here, or nobody delegated to it | An administrator of this realm, and the sponsor |
| A scope or a resource is not allowed | The sponsor, whose delegation it is outside, or the Security Administrator |

### Issuing a workload grant for another service

An agent of this realm can get a workload grant of its own, to use at an
authorization server elsewhere that registered this realm as a platform. It
says who the agent is. What the agent may do there is the other server's
decision.

List that server's issuer identifier in `oauthWorkloadGrantAudience` on the
application of the agent's client. With nothing listed, none is issued. Then
the agent's client sends a [token exchange](#token-exchange):

```
POST /oauth2/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
requested_token_type=urn:ietf:params:oauth:token-type:wag
subject_token=<the agent's own access token>
subject_token_type=urn:ietf:params:oauth:token-type:access_token
audience=https://as.partner.example
resource=https://records.partner.example
scope=records.read
```

* The `subject_token` is the agent's own: an access token it got with
  `client_credentials`, or a JWT-SVID of its workload, sent as
  `urn:ietf:params:oauth:token-type:jwt`. A token about a person is refused,
  and so is an `actor_token`.
* `audience` is one listed server. `resource` and `scope` are optional, and
  the grant repeats what the policy allows of them.
* An agent that may [run with nobody present](agents.md) is held to that
  delegation, which has to cover the resource, or the audience when no
  resource is named. A delegation that needs an approval is refused.
* The grant's `sub` is the agent's `urn:uuid:` identifier, and `nickname` its
  display name. It does not say whom the agent belongs to. The other server
  sees that name, so leave a person's name out of it if that server should not
  learn it.
* It lasts at most five minutes, and never longer than the `subject_token`.
* A DPoP proof or a client certificate on the request puts that key in `cnf`,
  and only its holder can then use the grant. Send one.

The answer has the grant in `access_token`, with `token_type` `N_A` and
`issued_token_type` `urn:ietf:params:oauth:token-type:wag`. The agent presents
it to the other server as the `assertion` of a `jwt-bearer` request, with a
DPoP proof from the same key where the grant names one.

## A person from an outside identity provider

What is on this page is one assertion for one other authorization server. For
who acts, work that goes on to a third server, and which issuers to believe,
see [Cross-domain agent delegation](cross-domain-agents.md).

With the
[Identity Assertion Authorization Grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)
(ID-JAG), a person signs in at their company, and their assistant reaches a
tool in another domain. The assertion names the person and the client, and its
header has `typ` `oauth-id-jag+jwt`. The realm finds the agent from the client,
which has to be the `client_id` of the assertion.

The recommended deployment is two authorization servers. The realm's default
authorization server is the identity provider: it issues an identity
assertion. A named Resource Authorization Server redeems one. The subject
of that request is an ID Token or a refresh token this server issued to the
authenticated client. An access token is not an identity assertion. A
refresh token lets the client ask again without another sign-in. The answer
has `token_type` `N_A` and no refresh token. An assertion lives for at most
five minutes, and no longer than the token it was made from.

The client proves a key when it asks, with a DPoP proof or a client
certificate, and the assertion names that key in `cnf`. Only that key redeems
it. An assertion bound to a DPoP key is redeemed with
`grant_type=urn:ietf:params:oauth:grant-type:jwt-dpop` and a proof, and any
other with `urn:ietf:params:oauth:grant-type:jwt-bearer`; each is refused
under the other's name. The client's application lists the ones it uses.
Product mode refuses a request with no key; development mode issues an unbound
assertion. `oauth2.identityAssertionBinding` chooses.

### How it differs from an ordinary token exchange

Both are a token exchange (RFC 8693) at a token endpoint, with
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`. The ID-JAG
profile narrows it to one purpose: a grant to present at **another**
authorization server, not a token to use at once.

| | An ordinary token exchange | An ID-JAG exchange |
|---|---|---|
| **Asked of** | The authorization server the resource trusts | The person's identity provider: the realm's default authorization server |
| **`requested_token_type`** | Usually `urn:ietf:params:oauth:token-type:access_token` | `urn:ietf:params:oauth:token-type:id-jag` |
| **`subject_token`** | A token that server accepts, often an access token | An ID Token, a refresh token or a SAML assertion the identity provider issued to the client |
| **`audience`** | The resource, or what the server understands | One Resource Authorization Server's issuer |
| **`resource`, `scope`** | What the issued token is good for | What the Resource Authorization Server is asked to grant |
| **The answer** | A token used at once: `token_type` `Bearer` or `DPoP` | A signed JWT with header `typ` `oauth-id-jag+jwt`, `issued_token_type` `urn:ietf:params:oauth:token-type:id-jag` and `token_type` `N_A`. It is no access token, and comes with no refresh token |
| **Its claims** | The server's access token claims | `iss` (the identity provider), `sub`, `aud` (the Resource Authorization Server), `client_id` (the client's id **at that server**), `jti`, `iat`, `exp`, and where asked `resource`, `scope` and `authorization_details` |
| **Next** | Nothing: the token goes to the resource | It is **redeemed** at the Resource Authorization Server, which issues the access token: with `jwt-dpop` where it names a DPoP key, and with the JWT bearer grant (RFC 7523) otherwise |

In the [agentgateway tutorial](agentgateway-tutorial-video.md) the assistant
makes the ID-JAG exchange: its ID Token in, an identity assertion out,
redeemed at the payroll Resource Authorization Server for its own token. For
a payment its request also carries an `agent_transaction` in
`authorization_details` ([below](#an-assertion-that-carries-one-transaction)).
agentgateway, the downstream delegation actor there and an application, makes
an ordinary exchange: the assistant's token in as `subject_token`, a token for
the payroll service out.

**`authorization_pending` at a redemption is this service's own.** The draft
lets a server answer any OAuth error at either step and defines no wait.
Iya-STS answers `authorization_pending` while a person has not yet approved
the transaction an assertion carries, and the client presents the same
assertion again.

An ID Token used this way has to be an ID Token: an identity assertion, a
Logout Token or a signed UserInfo response is refused. It needs an `exp`,
is refused once revoked, needs a DPoP proof from its key when it is bound
to one, and is refused once the sign-on session it names has ended. A
refresh token is held to what the refresh grant would check: its client,
revocation, its DPoP key, its sign-on session, Grant Management, a
withdrawn consent, and an attested-instance or client certificate
binding. Each of those refusals keeps the refresh grant's code, and is
answered `invalid_request`, not the refresh grant's `invalid_grant`: here the
refresh token is a `subject_token`, and RFC 8693 section 2.2.2 and the
draft's section 4.3.4.3 make every refusal of one `invalid_request`. A
person homed in another cell is confirmed there first, as the refresh
grant confirms them. The request is a token exchange with
`requested_token_type=urn:ietf:params:oauth:token-type:id-jag`, the
subject token, and one `audience`: the Resource Authorization Server's
issuer. A client that does not authenticate is refused with
`invalid_client` (`STS-AGENT-0900`). No `audience`, or more than one value,
is `invalid_request` (`STS-AGENT-0901`, section 4.3.3). The same value sent
twice counts as two, because the draft counts the values sent. A subject token
that is not an ID Token or refresh token this server issued to that client is
`invalid_request` (`STS-AGENT-0902`). So is one about a person this service
never verified (`STS-AGENT-1076`): the result of a development-mode
[exchange of a token from elsewhere](delegation.md), or anything refreshed or
exchanged from it. A named Resource Authorization
Server does not issue one (`STS-AGENT-0603`). That issuance is not the
decision to allow the API. The assertion is redeemed at a **Resource
Authorization Server**, a
named authorization server
([several of them](oauth-oidc.md#multiple-authorization-servers--adminauthorization-servers))
whose issuer identifier is the assertion's `aud`. A redemption presented
anywhere else, including at the identity provider when `aud` names a
Resource Authorization Server, is refused. Several Resource Authorization
Servers may exist in one realm. Each has its own issuer, token endpoint and
policy. One's allow is not the other's.

Configure it on **Protocols → OAuth2 / OIDC → Authorization servers** with
the member `resource_authorization`: the identity-provider issuers it
trusts, the federation relationship that resolves each issuer's subject,
and the policy that narrows scopes or resources or refuses with
`access_denied` (`STS-AGENT-0904`). An assertion from an issuer the server
does not trust is `invalid_grant` (`STS-AGENT-0903`). An assertion whose
`resource` claim names a resource another authorization server governs is
`invalid_grant` (`STS-AGENT-0905`), and so is one whose claim names a resource
no registered application maps (`STS-AGENT-1053`). Section 4.4.1 requires
each one to be a resource this server governs. Neither is spent. A `resource`
the redemption request itself sends that maps elsewhere is still
`invalid_target` (`STS-AGENT-0905`). A client that does not authenticate is
refused with `invalid_client` (401, `STS-AGENT-0621`): section 4.4 says a
request with neither client authentication nor a sender-constrained ID-JAG
MUST be refused that way, and this server requires authentication either
way. An authenticated client the assertion was not issued to is
`invalid_grant`. See
[Resource Authorization Server](applications.md#resource-authorization-server).
That configuration is not published in the discovery
document. The Resource Authorization Server advertises the ID-JAG grant
profile and the JWT bearer grant. The identity provider advertises issuance
and does not advertise redemption unless that same server is also a
Resource Authorization Server.

`client_id` in the assertion is the client registered for the agent at the
Resource Authorization Server. It need not be the client the person used at
the identity provider. The subject is the one person linked to that `sub`
at that issuer, on the federation relationship the Resource Authorization
Server configured for the issuer. When the server is not a Resource
Authorization Server, and `aud` really is that server, the registration's
federation relationship is still the one that says which person that is. A
name or a mail address in the assertion links nobody. An `act` may only
name the agent that presents it.

The scopes, resources and authorization details in the assertion are
inputs. The Resource Authorization Server applies its own policy after the
realm's. It may narrow what it issues, and it may refuse even though the
identity provider issued the assertion and the assertion asked for more.
It does not inherit the identity provider's allow because both live in the
same realm.

An identity assertion is issued only for an authorization server the realm
knows, and only to a client allowed to ask for it. The client's application
lists, in `oauthIdentityAssertionAudience`, the issuer identifier of each
authorization server it may be issued an assertion for. `audience` must be
exactly one of them. A server of this service, in this realm or another,
must also be a Resource Authorization Server that trusts the issuing
server's issuer, by its own realm's configuration. A value is this
service's only at an origin it is known by: the request's own,
`global.publicBaseUrl`, a listener's advertised base, or a realm's pinned
`oauth2.issuer`, which is that realm's whatever its path. There, the path
says which realm a server is of. Set `global.publicBaseUrl` so that the
host name a request arrives by changes none of this. An outside server is
declared by being listed. Any other audience is refused, and nothing is
signed:

| Audience | Error | Code |
|---|---|---|
| A value holding a comma or white space (a list, so more than one value) | `invalid_request` | `STS-AGENT-0906` |
| A server of this service that does not trust this issuer | `invalid_target` | `STS-AGENT-0907` |
| Anything the client's application does not list, a client id or this realm's own issuer included | `invalid_target` | `STS-AGENT-0908` |

**A server this client may not use is `invalid_target`, not the draft's
`access_denied`.** Section 4.3.4.3 suggests `access_denied` for a known target
the client is not allowed, and says any OAuth error MAY be returned. Iya-STS
does not say whether a server it refuses is one it knows, so a client cannot
use the answer to find out which servers are configured.

A client with nothing listed is issued no identity assertion. A value is
listed in its one canonical spelling: an http(s) URL with no query, no
fragment and no user information, a lower-case host, no default port, no
dot segment and no slash alone at the root. Any other is refused when it
is written (`STS-REG-0384`). Changing the list needs Admin Write, in every
mode.

The person or an administrator has to have made the delegation beforehand.
Redeeming an assertion never makes one and never shows a consent screen. A
valid assertion with no delegation behind it, or with one that lists no
operations, is refused with `access_denied`. Identity is not authority.

**Other choices this profile makes, each with its reason:**

* **One resource per redeemed token.** An assertion that names several
  resources is refused with `invalid_target` (`STS-AGENT-0624`), not narrowed
  to some of them as section 4.4.1 allows. Each access token is addressed to
  one resource (RFC 8707), so the client asks once for each.
* **An identity assertion redeemed in its own realm is explicitly
  configured.** Section 9.4 forbids an identity provider to issue access
  tokens for an assertion it issued itself "unless explicitly configured to do
  so". The configuration is the Resource Authorization Server's trust row
  naming the realm's issuer. Without it the assertion is refused
  (`STS-AGENT-0907`), and with it the delegation decides what is issued, as it
  would for the same person and resource directly.
* **`authorization_details` on a redemption request is `invalid_request`
  (`STS-AGENT-0631`), not RFC 9396's `invalid_authorization_details`.** The
  draft's redemption request has no such parameter, so it is an unsupported
  parameter (RFC 6749 section 5.2), and what a person approves is only what
  the assertion carries.
* **A DPoP-bound access token is accepted as a `subject_token` without a DPoP
  proof of its key.** RFC 9449 binds a token at a resource and at the request
  that binds it, and says nothing of a token exchange's `subject_token`. That
  token is still addressed to the exchanging client, so only that client,
  authenticated, can exchange it. This is not a DPoP bypass.
* **An ID-JAG names neither `email` nor `aud_sub` unless the target's record
  asks for them.** Section 3.1 RECOMMENDS one of them. They are left out for
  privacy (section 9.9, and [below](#privacy-of-an-identity-assertion)), and
  the Resource Authorization Server finds the person by `iss` and `sub`.

### Claims in an issued identity assertion

An identity assertion this service issues always carries `iss`, `sub`,
`aud`, `client_id`, `iat`, `exp` and `jti`. `sub` is copied from the
subject token, unless the record of that authorization server
([Who may be asked for](cross-domain-agents.md#who-may-be-asked-for)) names
the application whose pairwise identifiers it knows people by. `client_id` is
the client that authenticated, or what the record says that server calls it. `jti` is a new identifier.
The header's `typ` is `oauth-id-jag+jwt`.

Of the draft's optional claims, these are the ones this service copies:

| Claim | Copied when |
|---|---|
| `auth_time` | The subject token's `auth_time` is a number |
| `amr` | The subject token's `amr` is a non-empty array |
| `scope` | The request asked. That value, not an entitlement |
| `resource` | The request named one. A string, or an array |
| `authorization_details` | An agent's client asked for one transaction its delegation covers ([below](#an-assertion-that-carries-one-transaction)) |

`acr` is copied as `auth_time` is, and `cnf` names the key the client proved.
Everything else is told only where it was turned on:

| Claim | Present when |
|---|---|
| `act` | `oauth2.actorProfile` is on and the request named an actor |
| `tenant`, `aud_tenant`, `aud_sub`, `email` | The record of that authorization server says so |
| `sub_id` | The record names a SAML service provider, whose name for the person it is |
| Mail, name and any other attribute | The record lists it in `claims` |

### The deployment section 4.1 assumes

[Section 4.1](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.html#section-4.1)
of the identity-assertion draft constrains the deployment. This service
already meets that constraint. No setting and no extra syntax were added
for it.

The client is a relying party of the identity provider: it authenticates,
and the subject token is an ID Token or a refresh token this server
issued to that same client, or a SAML 2.0 assertion it issued to that
client's application. An access token is not a subject.

For each identity provider a Resource Authorization Server trusts, that
server recognizes the issuer, resolves the assertion's `sub` to the one
person linked on the federation relationship configured for that issuer,
and associates the assertion with the client that presents it. That
client has to authenticate, has to be the assertion's `client_id`, and
has to be an agent's client. The server may trust more than one identity
provider. Resolving the subject does not create a person. A name or a
mail address links nobody.

The Resource Authorization Server does not ask for consent again when
the assertion is redeemed. It applies its own policy, and it may narrow
what it issues or refuse. A delegation has to exist already. Redeeming
an assertion never makes one.

The audience is one issuer identifier, as RFC 8414 section 2 defines it.
The draft permits an implementation-specific audience, such as a URN.
This service does not add that syntax.

### Where a spent identity assertion is remembered

No cache was added for the ID-JAG token type. A redeemed assertion is
recorded in the used-assertion history this service already keeps
(`common/used_assertions.js`, the cache `oauth2.used-assertions`). The
row's issuer is `agent-platform:` followed by the registration's id, a
space and the assertion's issuer, and the identifier is the assertion's
`jti`. Format, issuer and identifier are one key, shared with every
other use of that document.

| Store | Where the rows are | A cluster |
|---|---|---|
| `memory`, the default | This process; gone at a restart | Not shared |
| postgres | `sts_used_assertions`, one insert on its key | Shared |
| ldif | A file per realm, copied in this process | No |

On postgres the unique key is what the nodes agree on. The change log
is not.

A full history refuses the next assertion
(`oauth2.assertionReplayCacheSize`) rather than forgetting a live one.
A row lasts until the assertion expires. It records that the `jti` was
spent. It does not keep the assertion. A reservation becomes permanent
when the token response succeeds, and is released when it does not.

### Privacy of an identity assertion

[Section 10](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.html#section-10)
of the same draft is what this service acts on here.

The client can read the assertion. This service copies `sub`, copies
`auth_time` and `amr` when the subject token has them, and copies
`scope` and `resource` when the request asked. It does not copy mail,
name, `preferred_username` or `email`, unless the record of that
authorization server asks for them.

Redeeming an assertion does not provision an account. The person is the
one already linked. A name or a mail address in the assertion links
nobody.

Which identity providers a Resource Authorization Server trusts is not
published in its discovery document. A client that authenticates may ask
about itself, with `POST /oauth2/identity-assertion-issuer`.

A refusal is `invalid_grant`, `invalid_request`, `invalid_target` or
`access_denied`. The sentence does not add a mail address, a name, or
whether someone holds a license.

Issuing and accepting one are audit records
(`agent.identity-assertion.issued` and `agent.identity-assertion.accepted`),
which join on the `jti`. The used-assertion history keeps the spent
`jti` until the assertion expires and does not keep the assertion.
The person-to-agent delegation already has to exist. Retiring it is how the
access ends.

Alice's own sign-in is a different set of tokens. The application she
signed in to holds her access token, her ID token, her refresh token and
the session those belong to. The exchange does not give her the agent's
token, the downstream delegation actor's token, or the tool's token. Each of those is
addressed to the next party and stays there.

The assertion is good once. Its `jti` is reserved in the
[used-assertion history](jwt-assertions.md), one row the cluster shares when
the store is postgres, so a second presentation is `invalid_grant` on
every node. A token response spends the reservation. Any other response
releases it, and the same assertion can be presented again. An issuer
with one tenant sends no `tenant` claim, and the realm does not look for
one. The claim is there only when that issuer's registration says it has
several tenants, because the same `sub` is then a different person in
each.

The tool never sees the assertion. Redeeming it returns an access token,
and the tool is shown only that token. The one-time use is enforced on
the assertion's `jti` at the authorization server that accepts it, before
that token exists.

### An assertion that carries one transaction

An agent's own client may ask for an identity assertion that carries one
transaction a person has to approve, such as a payment. The token exchange
names it in `authorization_details`: one entry of type `agent_transaction`,
the same entry an [approval](agent-approvals.md) names. The realm puts it in
the assertion's `authorization_details` claim only where the person's
delegation to that agent covers the transaction's operation on its
resource. Nobody is asked then, and anything else is refused with
`invalid_authorization_details`, with nothing signed:

| Request | Code |
|---|---|
| Not exactly one `agent_transaction` entry | `STS-AGENT-0909` |
| From a client that is no agent's own | `STS-AGENT-0910` |
| A transaction the person's delegation does not cover | `STS-AGENT-0911` |

The operation's class can ask for the approval where the delegation does not.
A scope that names such an operation is then put in the assertion only where
the assertion carries a transaction that needs an approval, and only where it
names that transaction's operation at its resource's service, as at a token
exchange. Every other one is left out, and the rest is issued. Where nothing
asked for is left, or nobody may approve the operation
(`agents.neverOperations`), the request is refused with `access_denied`
(`STS-AGENT-0942`).

An agent that calls a service through a downstream delegation actor asks for
the actor's scope, while the transaction is at the service. The actor's scope
for that operation is carried when the actor's application lists the service's
application in `appAllowedToDelegateTo`, the transaction's resource is at that
service, and both applications define a permission with the operation's name.
The actor's other permissions are left out, reading ones too, except that a
scope asked for by its bare name is kept where the realm classes that operation
only as `read`. One approval is for one place: a request that names the scopes
of two such actors, or the service's own scope beside an actor's, is issued
no actor's scope for the operation.

**A downstream delegation actor must honour `authorization_details`.** Its scope names the
operation and not the service. Where two services behind it have an operation
of that name, only the transaction in `authorization_details` says which one
the person approved, on which resource and with what terms.

The person is asked when the Resource Authorization Server redeems the
assertion, because the approval is of the one token that server issues, in
the agent session. Until they answer, the redemption is refused
with `authorization_pending` and the assertion is not spent, so the client
presents it again. Once they approve, the token names that operation alone,
carries the entry, has no refresh token, and the approval is spent once. A
denial is `access_denied`. An assertion whose claim is not one transaction is
`invalid_grant` (`STS-AGENT-0912`). The redemption itself takes no
`authorization_details` (`STS-AGENT-0631`): what is approved is what was
signed.

## Transaction Tokens

One request to an agent or a downstream delegation actor can become a dozen
calls between services. A
[Transaction Token](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/)
is a signed, short-lived record of why those calls are happening. The agent or
a downstream delegation actor asks for one with a token exchange:

```
POST /oauth2/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
requested_token_type=urn:ietf:params:oauth:token-type:txn_token
audience=<the realm's issuer>
scope=<what the transaction needs>
subject_token=<the access token>
subject_token_type=urn:ietf:params:oauth:token-type:access_token
```

The answer has `token_type` `N_A`, and no refresh token.

| Claim | Here |
|---|---|
| `txn` | A new id for this transaction. The audit log records it beside the session |
| `sub` | Who the transaction is for |
| `aud` | The realm's issuer. It is not one tool |
| `scope` | What the transaction is for. A scope the subject token does not have is refused |
| `req_wl` | The client that asked. `req_wl_chain` lists every one since the first |
| `tctx` | The session, delegation, agent, host, approval and risk, from the realm's own records, and the action that was approved |
| `rctx` | The client the subject token was issued to |
| `sts_origin` | For work that began at another issuer: the access token's own, unchanged |

**It goes beside an access token and does not replace one.** Services pass it
on unchanged in the `Txn-Token` header, and each tool still gets an access
token of its own. A Transaction Token is refused wherever an access token, a
client assertion, an actor token or an ID Token hint is expected.

**Nobody is issued one until you say who may ask.** By default that is a client
bound to an [agent host](agents.md). The [policy](xacml.md)
`transaction-token-issuance` can name other clients, and says how often a token
may be replaced. A disabled policy refuses everybody. Where an agent acts, the
realm's `agent-authorization` policy has to permit it too, as it does an access
token.

`request_details` and `request_context` are JSON objects of at most 4096 bytes.
They are carried as `tctx.requested` and `rctx.requested`: the caller's word,
apart from what the realm knows. A credential in either is refused.

**Work that began at another issuer says so here too.** A Transaction Token
made from an access token with `sts_origin` carries it, as does every
replacement, and ends no later than that access token. No request parameter
sets or changes it, and a self-signed subject token that has one is refused.
The policy's `outsideIssuers` names the issuers whose work may have a
Transaction Token. `any`, the default, is every issuer the realm accepted an
assertion from, and `none` is none. An empty value is the default.

**With `oauth2.actorProfile` on, it names the actors.** A Transaction Token
made from an access token with `act` carries that chain with the service that
asked for it outermost, and a replacement adds the next. One made from a token
that names no actor names none.

### What a tool checks

1. The access token is for this tool.
2. The `Txn-Token` is signed by the realm, has the type `txntoken+jwt`, names
   the realm in `aud` and has not expired.
3. Both have the same `sub`, and the access token was issued on the
   Transaction Token's delegation or on one made under it: `tctx.delegation`
   is the access token's `relationshipId`, or is in its
   `relationshipAncestors`. A downstream delegation actor registered as an
   application that exchanges the token calls the tool on the caller's
   delegation. One registered as an agent calls on a delegation of its own,
   under the caller's. Do not compare `act` instead,
   because two delegations can name the same agents.
4. The action is the one in `tctx.transaction`: its operation, resource and
   details, and a payment's payee, amount and currency.

### Replacing one

A service can exchange a Transaction Token for another, for example to pass on
less. Send it as the `subject_token` with the type `txn_token`. The new one
keeps `txn`, `sub`, `aud` and the context, may only narrow the scope, and ends
no later than the one it replaces. One transaction can be replaced eight times,
unless the policy's `maximumReplacements` says otherwise.

A token lives for at most five minutes (`agents.transactionTokenLifetimeS`).
None is issued or replaced once the session or the delegation has ended, the
agent is suspended or held, or the access token behind it was revoked.
A delegation that lists no operations gets none either.

### A scheduled run

An agent that runs with nobody present, for a person, has no access token of
theirs to show. For access tokens see [An agent that runs with nobody present](agent-delegation.md#an-agent-that-runs-with-nobody-present). For a
Transaction Token it signs a JWT with a key its client registered (`oauthJwks`
or `oauthJwksUri`) and sends it as the `subject_token`, with the type
`urn:ietf:params:oauth:token-type:self_signed`. `authorization_details` names
the one action. In the JWT:

| Claim | Value |
|---|---|
| `iss` | The client |
| `aud` | The realm's issuer |
| `sub` | The person, as `urn:uuid:` and the id that the realm's access tokens carry |
| `iat`, `exp` | At most five minutes apart |

The JWT proves which client is asking, not that the person agreed. That comes
from a [standing approval](agent-approvals.md) the person gave this agent on
this host. An action it does not cover is refused, and nobody is asked. Each
new `transaction_id` uses one of the standing approval's runs. Asking again
with the same one does not.
