---
title: "Agent authorization, risk and signals"
---

# Agent authorization, risk and signals

> **Draft for 1.3.0**, which is not released yet, so details can still change.

A token says what an agent may ask for. Whether one tool call goes ahead is a
separate decision, made when the call arrives.

## Asking for a decision

An enforcement point asks the realm over [AuthZEN](authzen.md): a tool, a
[downstream delegation actor](downstream-delegation-actors.md) such as an MCP
gateway or another agent, or a gateway in front of an API. It sends
`POST /access/v1/evaluation`, or its batch form for a list of tools. The
[XACML](xacml.md) policy decision point answers, as it does for everything
else in the realm.

The caller says which agent, which action and which resource. **The realm
reads the rest from its own records:** the delegation, the session, the
agent's state, its host and the risk. A value the caller sends for one of
those does not replace the record.

* An explicit Deny wins over any Permit.
* A missing record is a refusal.
* A capability listed on the agent is a description. It permits nothing.
* Finding a tool and calling it are two decisions, so a tool can be hidden
  from an agent that may not use it.

## Which agent a decision is about

When the token carries an actor, **the decision is about the current actor,
the outermost `act`**, because RFC 8693 section 4.1 says the current actor
and the top-level claims are what an access decision considers. Where the
token also has a top-level `actor` claim, the decision is about that agent.

* **The downstream delegation actor is an agent.** The current actor is that
  agent, so the decision is about it, on the delegation to it.
* **The downstream delegation actor is an application.** The current actor
  is its client. The token's top-level `actor` names the agent the person delegated
  to, so the decision is about that agent, on the person's delegation to it.
  The actor is still checked: it must be the token's client, and the
  application of the agent's client must name it in
  `oauthDownstreamDelegationActor`. A
  token that arrives through any other client is refused
  (`STS-AGENT-1054`).
* **A nested `act` is never what a decision is about.** It records earlier
  hops, which were decided when each exchange was made. A hold, a suspension
  or a withdrawal on any party in the chain still refuses the call.

## What the decision combines

An agent may do what all of these allow at once:

1. the delegation its token was issued on, which is the most recent hop of
   the chain, and, where that delegation is from a person, a group or an
   application, what that delegator holds now;
2. the realm's agent policy, `agent-authorization`: one policy for every agent
   of the realm, not one for each agent. It also decides what the agent's
   level of risk means;
3. the policy that decides the same question for anyone else: the realm's
   ordinary policy, or the application's own where it has one.

**Every earlier delegation on the chain is checked only for whether it is
still live.** Each hop was decided in full when it was made, at the token
exchange or issuance that created it, so a call does not decide it again. A
call is refused when an earlier delegation is revoked, suspended or past its
expiry, when a hold is placed for the person at the host of an agent above,
when an agent above is suspended or marked as compromised, when the sponsor
of a delegation is no longer an enabled entry, or when the person the chain
begins with is disabled. What an earlier delegation lists (its scopes,
audiences, resources and operations), its never lists, whether it lets an
agent run with nobody present, and the operation classes of the agents and
hosts above are not read again at a call.

**Narrowing an earlier delegation takes effect at the next exchange.** The
token already issued keeps working, and introspection reports the scopes and
operations it was issued with, until the agent below exchanges again; that
exchange decides the whole chain against today's records and narrows or
refuses. Narrowing the delegation the token was issued on, or taking away a
role its delegator needs, takes effect at the next call.

## Risk

An agent has a risk level, from what this service sees of it and what an
administrator says ([agents](agents.md#what-a-level-does)). The risk engine
decides nothing. It supplies a level, worked out from the score and never
taken from the caller, and the policy decides what the level means: refuse the
agent, or end its sessions.

An agent with no risk history counts as low risk. A security administrator can
choose another level for the realm, or for one agent, or have such an agent
refused. When the risk records cannot be read, the request is always refused.

A low risk never turns a refusal into a permission.

## Security events

When an agent is suspended, a delegation is revoked or a session is ended, the
realm tells the parties that asked to know, over
[Shared Signals](agents.md#telling-others-shared-signals).

An event saves time. It is not what stops the agent. Each use reads the
records again, so a revoked delegation is refused even when the event was
lost.

## Audit

Each act on an agent, a delegation, a session, a host or a hold writes a row
to the [audit log](admin-console.md#audit-log--adminaudit), with who did it. A refusal writes one too, with
its [error code](error-codes.md). The caller is told what was wrong and is not
sent the code.
