---
title: "Agent identity"
---

# Agent identity

> **Draft for 1.3.0**, which is not released yet, so details can still change.
> The table under [Status](#status) says which parts are in place.

An AI agent acts for somebody. It may act for a person, for the team that
runs it, or for another agent. It may run once, or every Friday for three
months. This section describes how a realm gives an agent an identity of its
own, how a person passes it a limited authority, and how that authority is
checked, narrowed, watched and withdrawn.

One rule holds the section together: **identity is not authority.** Knowing
which agent is asking says nothing about what it may do, whose authority it is
using, or whether this run is still allowed. Each of those is a separate
record, and each is read again when a token is issued.

## How the parts work together

One example shows the parts: Alice's assistant reads this week's payroll
exceptions, and may do nothing else.

[![An administrator registers the agent. Alice delegates reading payroll to it for one day and asks it for a summary. The agent calls the payroll tool through an MCP gateway, the downstream delegation actor in this example. Before anything is read, the gateway or the tool asks this service over AuthZEN whether it may, and the gateway gets a token for that tool only by OAuth 2.0 Token Exchange. Paying is refused, and so is every call after Alice takes the delegation back](agent-parts.svg)](agent-parts.svg)

Here the downstream delegation actor is an MCP gateway. This works with both
[tested products](downstream-delegation-actors.md#tested-products), unmodified. They differ
in one place: agentgateway asks for the decision itself, and with ContextForge
the tool asks. Both exchange the assistant's token for the tool's. With both,
Alice delegates to the assistant alone. agentgateway is an application of the
realm. ContextForge is registered as an agent as well: it sends a token about
itself as the actor token, and acts on a delegation the assistant hands it
below Alice's
([a downstream delegation actor also registered as an agent](downstream-delegation-actors.md#a-downstream-delegation-actor-also-registered-as-an-agent)).
The actor may as well be another AI agent the assistant hands part of its
task to; the realm decides its exchanges the same way.

Each arrow that crosses between parties is an open specification:

| Step | Specification |
|---|---|
| Alice signs in to the application | OAuth 2.0 authorization code ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)) with PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)) |
| The assistant gets its token | OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)). Where the tool has a Resource Authorization Server, an identity assertion ([ID-JAG](agent-tokens.md#a-person-from-an-outside-identity-provider), a draft) redeemed there with the JWT bearer grant ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)) |
| The gateway, as the downstream delegation actor, gets the tool's token | OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693)) of the assistant's token. Its `act` claim names who acts for whom |
| The tokens themselves | JWT access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)), checked with the realm's JWK Set ([RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)) |
| The calls to the gateway and the tool | [Model Context Protocol](https://modelcontextprotocol.io/specification) over HTTP, with a bearer token ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)), or a token bound to the agent's key with a DPoP proof ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) |
| "May it?" | [AuthZEN Authorization API 1.0](authzen.md), decided with [XACML 3.0](xacml.md) |

[Supported protocols](agent-protocols.md) lists every specification the
agent features use, with how much of each is supported.

No published standard covers registering an agent, or the delegation, the holds
and the reviews that go with it. Those are this service's own records.

Two of the boxes are easy to mix up. A **delegation** is given ahead of time
and covers a kind of work until a date. An **[approval](agent-approvals.md)**
is given at the moment and covers one action. **The approval belongs to the
agent's delegation, not to a downstream delegation actor.** The agent asks the
realm for a token that carries the one action, the person approves it in the
user portal, and the agent then calls through the actor with that token
([Agent approvals](agent-approvals.md#through-a-downstream-delegation-actor)). A gateway that asks by
[external authorization](external-authorization.md#a-call-that-waits) can
also have a call wait: with `authzen.extAuthzHoldCalls` on, Iya-STS asks the
person, and the agent sends the same call again with the `requestState` it
was given. The downstream delegation actor holds nothing either way.

## The pages

| Page | What it covers |
|---|---|
| [Supported protocols](agent-protocols.md) | Every specification the agent features use, with its support level |
| [Agent use cases](agent-use-cases.md) | Eleven things an agent is asked to do, each with what is issued, decided and refused |
| [Agents](agents.md) | The directory entry: registration, lifecycle, credentials, hosts and holds |
| [Agents that register themselves](agent-registration.md) | An extension of OAuth 2.0 Dynamic Client Registration, and its specification |
| [Agent delegation](agent-delegation.md) | What a person, an application or an agent passes on, and its limits |
| [Cross-domain agent delegation](cross-domain-agents.md) | Work that goes on to another authorization server |
| [Agent sessions and tokens](agent-tokens.md) | Execution sessions, token exchange, GNAP, WS-Trust, and the grants from outside the realm |
| [Agent approvals](agent-approvals.md) | Asking a person before an action, once or for a recurring activity |
| [Agent authorization, risk and signals](agent-authorization.md) | The policy decision, the risk facts, and telling others when something changes |
| [Model Context Protocol (MCP) authorization](mcp.md) | Iya-STS as the identity provider and authorization server for MCP clients and servers |
| [Downstream delegation actors](downstream-delegation-actors.md) | An MCP gateway in front of tools, with a worked example |
| [Governance of agents](agent-governance.md) | Who answers for an agent, what it never does, reviews, drills, and what can be shown afterwards |

## The records

| Record | What it says | What it never says |
|---|---|---|
| Agent | Which agent this is, who owns it and who sponsors it | What it may do |
| Credential | How the agent proves itself: an OAuth client, a certificate or a SPIFFE ID | Which agent it is, by itself, or what that agent may do |
| Delegation | What one party passed to one agent, until when | That a token has to be issued |
| Execution session | That one run of the agent is under way | That another run is allowed |
| Approval | That a person agreed to one action, or one recurring activity | Anything outside that action |
| Agent host | Where agents run, and the application an agent with no OAuth client of its own acts as | Which agent is asking, when several act as its application |

A client id is never an agent id. An agent can change its credentials and stay
the same agent, with the same delegations and the same history. **Set the
application on the agent's host and leave the agent's own OAuth client out**,
unless the agent needs an application of its own, for delegated permissions
the host's other agents do not have: [An agent names its
host](agents.md#an-agent-names-its-host).

## Who does what

| Role | May |
|---|---|
| Owner | Administer the agent, name its operators, change its sponsor |
| Sponsor | Stand behind the agent. When the sponsor is disabled, the delegations that name them are suspended |
| Operator | Run the agent day to day: suspend it, resume it, change its configuration. An operator cannot change the owner, the sponsor or the operators |
| Delegator | Pass on part of what they hold, and take it back |
| Realm administrator | All of the above in their realm, except the security administrator's policies |
| Security administrator | Decide whether standing approvals and required workload evidence apply in the realm |

One person may hold several of these roles. **An agent holds none of them over
itself.** It cannot register itself, change its owner, grant itself a
delegation or approve its own action.

## The four situations

A resource server has to be able to tell these apart. The token and its
[introspection](agent-tokens.md#what-the-token-says) say which one it is.

| Situation | Subject | Actor |
|---|---|---|
| A person acts directly | the person | none |
| An agent acts for a person | the person | the agent |
| An agent acts for its sponsor, with no person involved | the agent | none, or the sponsor |
| An agent acts for another agent | the original subject | each agent in the chain, nested |

## The kinds of agent delegation

Two questions tell one use of agent delegation from another: whose authority
the agent uses, and where it is used. These pages, the release notes and the
tickets use the names below. They are Iya-STS's names, not a standard's, and
none of them is sent in a request or a token.

**Whose authority.** Each delegation is one of these, and the token says which
in `situation`:

| Name | The agent uses | `situation` | Example |
|---|---|---|---|
| **Person-to-agent delegation** | Part of what a person holds | `agent-for-person` | Alice's assistant reads her payroll exceptions |
| **Sponsor-to-agent delegation** | Part of what its sponsor holds, for work that is about no person | `agent-for-sponsor` | An agent closes the ledger every night |
| **Agent-to-agent delegation** | Part of what another agent was given | `agent-for-agent` | Alice's assistant has a second agent look up one record |

**Where.** A domain here is one authorization server and the APIs that take its
tokens. Two authorization servers of one realm are two domains.

| Name | The work goes | Carried by |
|---|---|---|
| **Single-domain agent delegation** | Nowhere else: one authorization server issues every token | Token exchange, GNAP or WS-Trust |
| **Cross-domain agent delegation** | To another authorization server | One of the three below |
| &nbsp;&nbsp;**Direct** | To a server that trusts the person's identity provider too | An identity assertion (ID-JAG) |
| &nbsp;&nbsp;**Continued** | From that server on to a further one, under the same sign-in | An identity continuation assertion, and then a new ID-JAG |
| &nbsp;&nbsp;**Chained** | To a server that shares no identity provider with the first | The JWT authorization grant of RFC 10092 |

So Alice's assistant that uses a tool at another company is a person-to-agent
delegation, and a direct cross-domain one. When that tool calls a third
company's, the work is continued. See
[Agent delegation](agent-delegation.md) for the first table and
[Cross-domain agent delegation](cross-domain-agents.md) for the second.

These are something else, and keep their own names:

| Name | What it is |
|---|---|
| Unattended | A term of a delegation: the agent may run with nobody present. Only its sponsor can allow it |
| [Approval](agent-approvals.md) | A person's agreement to one action, or to one recurring activity. It passes on no authority |
| Agent from an outside platform | An agent whose identity another domain vouches for, with a Workload Authorization Grant. Its authority is a delegation made here |
| Delegated permission grant | An API permission an administrator gave to an application |
| [Delegation and impersonation](delegation.md) | One application acting for a user or another application, with no agent |

## What stops an agent

Any one of these stops the next token, whatever the others say:

* the agent is not active or restricted, or an agent above it is not;
* the delegation is suspended, revoked, expired or not yet started;
* the delegator no longer holds what they passed on;
* the credential the agent used is not active;
* the agent's host is not known, or a hold covers this person's agents there
  or at the host of an agent above it;
* an agent above it is marked as compromised;
* the delegation asks for an approval and there is none;
* a record needed for the decision cannot be read.

These checks are made in development mode and in product mode alike.

## Status

| Part | State |
|---|---|
| The agent entry, its lifecycle and credentials | In place |
| Delegations, made through the management API and in the console | In place |
| A delegator's roles checked at the grant and at each use | In place, for scopes, audiences and resources |
| A person making a delegation in the user portal | In place |
| Token exchange, GNAP and WS-Trust for an agent | In place |
| Execution sessions | In place |
| Agent hosts | In place |
| Restriction holds | In place: a hold covers every agent of one person on one host. The host's owners and operators may place and lift it, and the person and the realm's administrators are told |
| Approval of one transaction | In place for token exchange and GNAP, and for a call through external authorization (`authzen.extAuthzHoldCalls`, off by default) |
| Standing approvals | In place for token exchange, with the approval policy that allows them. Off by default |
| Authorization through AuthZEN and XACML | In place in this service |
| Risk facts and security events for agents | In place |
| Agent and host-session metrics | In place |
| Workload Authorization Grant and ID-JAG from an outside issuer | In place. Off until a Security Administrator registers a platform |
| Issuing an ID-JAG, and Resource Authorization Servers that redeem one | In place. A Resource Authorization Server is a named authorization server with `resource_authorization` set |
| An application mapped to one authorization server (`oauthResourceAuthorizationServer`) | In place. Empty is the realm's default authorization server |
| RFC 9728 protected resource metadata | In place, for this service's own APIs and for the resources an administrator configures on a Resource Authorization Server |
| [MCP authorization](mcp.md) (2026-07-28), as the identity provider and authorization server | In place. Clients that describe themselves are off by default |
| Transaction Tokens | In place |
| Quarantine, start dates, reviews, shutdown drills and the accountability record | In place |

## What this service does not do

It does not run agents, and it is not an MCP server, an A2A server or a
gateway for language models. It answers who the agent is, what it may do now,
and for whom. The parties that act on the delegation and the tools enforce
the answer.
