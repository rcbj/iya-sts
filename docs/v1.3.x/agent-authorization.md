---
title: "Agent authorization, risk and signals"
---

# Agent authorization, risk and signals

> **Draft for 1.3.0**, which is not released yet, so details can still change.

A token says what an agent may ask for. Whether one tool call goes ahead is a
separate decision, made when the call arrives.

## Asking for a decision

A gateway or a tool asks the realm over [AuthZEN](authzen.md):
`POST /access/v1/evaluation`, or its batch form for a list of tools. The
[XACML](xacml.md) policy decision point answers, as it does for everything
else in the realm.

The gateway says which agent, which action and which resource. **The realm
reads the rest from its own records:** the delegation, the session, the
agent's state, its host and the risk. A value the gateway sends for one of
those does not replace the record.

* An explicit Deny wins over any Permit.
* A missing record is a refusal.
* A capability listed on the agent is a description. It permits nothing.
* Finding a tool and calling it are two decisions, so a tool can be hidden
  from an agent that may not use it.

## What the decision combines

An agent may do what all of these allow at once:

1. what the delegator holds now;
2. every delegation on the chain;
3. the realm's agent policy, `agent-authorization`: one policy for every agent
   of the realm, not one for each agent. It also decides what the agent's
   level of risk means;
4. the policy that decides the same question for anyone else: the realm's
   ordinary policy, or the application's own where it has one.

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

## Related

* [Authorization overview](authorization.md): when each authorization
  decision is made, who asks for it, and what decides it
* [Agent delegation](agent-delegation.md)
* [Agent approvals](agent-approvals.md)
* [AuthZEN](authzen.md)
