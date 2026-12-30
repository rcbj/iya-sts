---
title: "Token exchange: delegation versus impersonation, classic and agentic"
---

# Token exchange: delegation versus impersonation, classic and agentic

**The short version: impersonation hides who is acting, delegation names
them.** In an agentic exchange, Iya-STS hides nobody. The token names the
agent and the party doing the exchange whatever the semantics, and
impersonation is only a permission the agent's delegation has to give.

This page explains what the two semantics of an
[RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) token exchange mean for
the token a service receives: first in a classic exchange, where every party
is an application or a person, then in an agentic one, where an
[AI agent](agent-identity.md) acts for a person. It ends with the two forms
of the ContextForge run compared field by field.

* [Classic token exchange (RFC 8693)](#classic-token-exchange-rfc-8693)
* [Agentic token exchange](#agentic-token-exchange)
* [Whose tokens a token was built from: `sts_origin_clients`](#whose-tokens-a-token-was-built-from-sts_origin_clients)
* [The one-sentence version](#the-one-sentence-version)
* [The ContextForge run: the gateway as an application, and also as an agent](#the-contextforge-run-the-gateway-as-an-application-and-also-as-an-agent)
* [Related](#related)

## Classic token exchange (RFC 8693)

Alice signed in to an application, and X, another application, exchanges her
token for one addressed to a service.

| | Impersonation | Delegation |
|---|---|---|
| What the new token says | "This is Alice." The actor is not named. | "This is Alice, and X is acting for her." X is in `act`. |
| What the service sees | Alice alone. It cannot tell that a caller acted. | Alice and the whole chain of actors. |
| Audit and troubleshooting | The trail stops at the token. Who really called is only in the authorization server's records (in Iya-STS, **Monitoring → Delegation**). | The token itself carries every hop. |
| Runtime decisions | The service can only judge Alice. | The service can judge the actor too, for example by refusing a call that came through an unexpected party. |
| Revocation and control | Nothing to cut except Alice's token. | Who may act for Alice is decided apart from her own access: she can name the one party that may act for her (`may_act`), and the delegation policy decides which actors may act for whom, and with which semantics. |
| Typical use | One trusted hop where who carried it does not matter, like an internal service calling another. | Anywhere the path matters: gateways, enterprise service buses, chained services. |

In Iya-STS, an exchange with no actor token is a delegation unless something
asks otherwise: the request's `exchange_semantics`, the actor's or the
subject's default, then the realm's `delegation.defaultSemantics`, which is
delegation unless set. An actor may impersonate only when its application's
`appDelegationSemantics` lists `impersonation`
([the policy's order](delegation.md#delegation-impersonation-and-acting-for-yourself)).

**In Iya-STS classic exchanges, a first delegation also nests the application
the person signed in to.** On the first exchange of a token this realm issued
and verified, one that carries no `act` yet, the client it was issued to is
nested beneath the actor, unless that client is the actor. Every entry carries
the issuer's `iss`
([`act`: who acted](delegation.md#act-who-acted)).

**An impersonation starts no chain, but if the token already carries one it
keeps it**, so a delegated token is never laundered into a plain one.

## Agentic token exchange

**An agent's token always names the agent.** When it acts for a person, the
person is the subject and the agent is in `act`. When it
[runs with nobody present](agent-delegation.md#an-agent-that-runs-with-nobody-present),
the agent is the subject itself (`situation` `agent-for-sponsor`).

**Iya-STS writes an agent's `act` from the stored delegation, never from the
token presented**, so the semantics of the exchange do not change who it
names ([What the token says](agent-tokens.md#what-the-token-says)):

* **The agent itself exchanging.** Its token names it, and every agent above
  it on the delegation, either way. An impersonation is refused unless the
  delegation allows impersonation by name (`STS-AGENT-0112`).
* **A gateway the agent's application names in `oauthAgentGateway`**, which
  is an application. It stands in for the agent, and Iya-STS writes it
  outermost in `act`, as `urn:sts:client:<id>`, above the agent: "Alice,
  through her assistant, through the gateway". That holds whichever semantics
  it asks for, and an impersonation is again only what the delegation allows.
* **A gateway also registered as an agent.** It has its own delegation, from
  the assistant, beneath Alice's, and its token names it outermost by its
  agent `urn:uuid`. That delegation can be narrowed, put on hold or revoked
  by itself.
* **Any other client** presenting a token whose `act` names an agent is
  refused (`STS-AGENT-0110`): the chain it carries is not a grant.

| | Impersonation (agentic) | Delegation (agentic) |
|---|---|---|
| When it is allowed | Only when the delegation allows impersonation by name; otherwise refused (`STS-AGENT-0112`) | By default |
| Agent visible to the service | Yes, always | Yes, always |
| Gateway or exchanging party in `act` | Yes: an agent by its own delegation, a named gateway outermost as a client | Yes, the same |
| An exchanging client that is neither | Refused (`STS-AGENT-0110`) | Refused (`STS-AGENT-0110`) |
| Who the authorization decision is about | The outermost agent and its delegation, checked against every delegation above it. A named gateway that is an application is decided as the agent it stands in for. | The same |
| Control over the exchanging party | Its own delegation, when it is registered as an agent. Otherwise its client registration, and the agent's application naming it in `oauthAgentGateway`. | The same |

**The two columns are the same in every row but the first, and that is the
point.** An impersonation that leaves the exchanging party out of `act`, as in
a classic exchange, has no agentic counterpart in Iya-STS: the one kind of
client it could leave out, a client that is neither an agent nor the agent's
named gateway, is refused. Neither form of the ContextForge run below is an
impersonation.

## Whose tokens a token was built from: `sts_origin_clients`

**`act` says who acted. `sts_origin_clients` says whose tokens the new token
was built from.** It lists the clients whose tokens went into the exchange,
the subject token's and the actor token's, and every client those descend
from, each with a time. A token ends when one of them is withdrawn or deleted
([Applications](applications.md)). It is not a list of actors.

In the ContextForge run, the gateway registered as an agent first gets a token
of its own with the client credentials grant and sends it as the
`actor_token`, so its client is listed beside the assistant's. As an
application, the gateway presents the assistant's token alone, so only the
assistant's client is listed, although the gateway is in `act`. **Only the
agent form gives the gateway an entry in both.**

## The one-sentence version

**In classic exchange, impersonation erases the actor; in agentic exchange,
Iya-STS erases nobody, so impersonation is only a permission the delegation
has to give.** Delegation is what makes every party, applications and agents
alike, visible, auditable and separately controllable, and in a classic
exchange back to the application the person started from.

**In the ContextForge application form, the gateway exchanges the assistant's
token as its own client, with no `exchange_semantics`, so the realm's default,
delegation, applies.** The assistant's application names it in
`oauthAgentGateway`, so Iya-STS writes it into `act` as a client,
`urn:sts:client:<id>`, outermost. In practice, a gateway an agent's
application names never disappears from the chain.

## The ContextForge run: the gateway as an application, and also as an agent

The ContextForge run on [Agent gateways](agent-gateways.md#contextforge) is
recorded twice: with the gateway registered as an application, and with it
also [registered as an agent](agent-gateways.md#a-gateway-also-registered-as-an-agent).
Alice asks her assistant to list her unpaid invoices; the gateway exchanges
the assistant's token for one addressed to the payroll service. **In both
forms `act` holds two actors**: the gateway outermost, as a client or as its
agent, and the assistant beneath it.

### Token 3: for payroll, field by field

The token the payroll service receives, step 6 of each diagram, used at
step 7:

| Field | Gateway as an application | Gateway also an agent |
|---|---|---|
| outer `act.sub` | `urn:sts:client:` and the gateway's client ID | the gateway's agent `urn:uuid` |
| nested `act.sub` | the assistant | the assistant |
| `actor` | the assistant | the gateway's agent |
| `situation` | `agent-for-person` | `agent-for-agent` |
| `relationshipId` | Alice's delegation to the assistant | the gateway agent's own delegation |
| `relationshipAncestors` | none | Alice's delegation |
| `sts_origin_clients` | the assistant's client only: the gateway presents the assistant's token alone | the assistant's client and the gateway's, whose client credentials token was the `actor_token` |

**In the agent form the gateway first gets its own token by client
credentials and sends it as `actor_token`.** The payroll service's AuthZEN
question (step 7) is about the assistant in the application form and about
the gateway's agent in the agent form: its `subject` is the token's `actor`.
That follows RFC 8693 section 4.1, under which an access decision considers
the token's top-level claims and its current actor, the outermost `act`, and
never a nested one. In the agent form the current actor is the gateway's
agent, which is also the `actor`. In the application form the current actor
is the gateway's client, which is no agent, and the top-level `actor` claim
names the agent the person delegated to, the assistant. The gateway is still
checked there: it must be the token's client and the application the
assistant's application names as its gateway, or the call is refused.

The gateway as an application:

[![Token 3 for payroll with the gateway registered as an application: act names urn:sts:client:e2e-gateway-demo outermost and the assistant nested inside, situation agent-for-person, sts_origin_clients only the assistant's client; beside it the AuthZEN question, whose subject is the assistant](contextforge-token3-gateway-application.svg)](contextforge-token3-gateway-application.svg)

The gateway also registered as an agent:

[![Token 3 for payroll with the gateway also registered as an agent: act names the gateway's agent outermost and the assistant nested inside, situation agent-for-agent, relationshipAncestors naming Alice's delegation, sts_origin_clients the assistant's client and the gateway's; beside it the AuthZEN question, whose subject is the gateway's agent](contextforge-token3-gateway-agent.svg)](contextforge-token3-gateway-agent.svg)

The ids are from one demonstration run, with invented names and local
addresses.

### The ContextForge diagrams side by side

[Open the two diagrams side by side](contextforge-side-by-side.html), every
call of each run with each token decoded, scrolled and zoomed together. Each
also opens on its own:
[the gateway as an application](contextforge-gateway-application-tokens.svg)
and [the gateway also registered as an agent](contextforge-gateway-agent-tokens.svg).

## Related

* [Delegation and impersonation](delegation.md): the semantics, the policy,
  `act` and `may_act` for applications and people.
* [Agent delegation](agent-delegation.md): what a person delegates to an
  agent, and one agent delegating to another.
* [Agent sessions and tokens](agent-tokens.md): what an agent's token says.
* [Agent gateways](agent-gateways.md): the gateway as an application, and
  also as an agent.
