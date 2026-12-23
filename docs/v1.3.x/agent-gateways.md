---
title: "Agent gateways"
---

# Agent gateways

> **Draft for 1.3.0.** The parts of this page that a gateway relies on are
> partly in place. [Agent identity](agent-identity.md#status) lists the state
> of each one, and the example shows the complete flow the release is meant
> to support.

An MCP gateway sits between agents and tools. It is the place where a policy
can be enforced once for many tools. This service is what the gateway asks: it
identifies the agent, issues the token for each tool, and decides each call.

## What the gateway does

1. It authenticates the agent, and the person when there is one.
2. It asks for a decision before it lists tools, and again before it calls one.
3. It exchanges the token it received for one addressed to the tool.
4. It reports what happened, with the session's id.

**It never forwards the person's token.** A tool that receives a token
addressed to somebody else has to refuse it.

The gateway is an application in the realm, and it is also an
[agent host](agents.md#agent-hosts). An agent whose host is not known gets no
token.

## A worked example

Alice's assistant may read payroll. Paying somebody needs her approval.

| Step | What happens | If it fails |
|---|---|---|
| 1 | An administrator registers the agent, with Alice as owner and sponsor, and [activates it](agents.md#lifecycle) | A pending agent gets nothing |
| 2 | The agent's OAuth client is recorded as its credential, and its gateway as its host | An unknown host is refused |
| 3 | Alice [delegates](agent-delegation.md) `payroll.read` and `payroll.pay` for the payroll audience, with an end date and `approval` set to `ciba` | A scope she does not hold is refused |
| 4 | The gateway opens an [execution session](agent-tokens.md#execution-sessions) | A session is not a permission |
| 5 | The agent asks to pay. Alice [approves](agent-approvals.md) that payment on her phone | Without her answer, no token |
| 6 | The gateway [exchanges](agent-tokens.md#token-exchange) her token for one the payroll tool accepts | Another tool refuses it |
| 7 | The payroll tool asks for a [decision](agent-authorization.md) and pays | A Deny stops it |
| 8 | Alice revokes the delegation | The next request is refused |

The audit log ties the steps together: Alice, the agent, the delegation, the
session, the approval and the payment.

## Agents that come and go *(planned)*

A host may create and end many agents within one session, so counting the
agents in the directory does not show what ran. The realm will keep, for
itself and for each host session, how many different agents took part, how many
were present at once, and how many tokens, refusals, approvals and decisions
they caused. The figures will be on
[the metrics page](admin-console.md#metrics--adminmetrics) and `GET /admin-api/metrics`. An agent that
returns is counted once.

## Tested gateways *(planned)*

The release is to be tested with agentgateway, ContextForge, Obot and Bifrost
in front of tools, each configured against a realm of this service.
