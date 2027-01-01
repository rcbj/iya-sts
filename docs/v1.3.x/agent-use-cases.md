---
title: "Agent use cases"
---

# Agent use cases

> **Draft for 1.3.0**, which is not released yet, so details can still change.
> [Agent identity](agent-identity.md#status) lists the state of each part.

Each section below is one thing a person or an operator wants an AI agent to
do, and what Iya-STS issues, decides and refuses for it. Each one is run end
to end against the service, with an MCP gateway in front of the tools. The pages
in the right-hand column explain each part in full.

| Use case | What it shows | Page that explains it |
|---|---|---|
| [An agent that only reads](#an-agent-that-only-reads) | A delegation of one scope for one day, a token per tool, and every other call refused | [Agent delegation](agent-delegation.md) |
| [An action the person approves](#an-action-the-person-approves) | One transaction, put to the person, and one short token for it | [Agent approvals](agent-approvals.md) |
| [A recurring payment](#a-recurring-payment) | One approval for a series of runs, within limits | [A recurring activity](agent-approvals.md#a-recurring-activity) |
| [Finding the tools it may use](#finding-the-tools-it-may-use) | Seeing a tool and calling it are two decisions | [Agent authorization](agent-authorization.md) |
| [Handing part of the work on](#handing-part-of-the-work-on) | One agent passes a narrower part of its delegation to another | [One agent delegating to another](agent-delegation.md#one-agent-delegating-to-another) |
| [Reaching an older system](#reaching-an-older-system) | A SAML 2.0 assertion or a Kerberos ticket that names the person and the agents | [A back end that takes no token](downstream-delegation-actors.md#a-back-end-that-takes-no-token) |
| [An agent of another organization](#an-agent-of-another-organization) | An identity assertion from an outside issuer, and a delegation here | [A person from an outside identity provider](agent-tokens.md#a-person-from-an-outside-identity-provider) |
| [Retrieval from a document store](#retrieval-from-a-document-store) | The store sees the person, and the model sees no token | [Downstream delegation actors](downstream-delegation-actors.md) |
| [An agent with nobody present](#an-agent-with-nobody-present) | A scheduled agent acts for its sponsor on its own credential | [An agent that runs with nobody present](agent-delegation.md#an-agent-that-runs-with-nobody-present) |
| [Withdrawn while it works](#withdrawn-while-it-works) | Six ways to stop an agent, each taking effect at its next call | [What stops an agent](agent-identity.md#what-stops-an-agent) |
| [Proving its workload](#proving-its-workload) | A SPIFFE JWT-SVID required for operations that change something | [Credentials and workload bindings](agents.md#credentials-and-workload-bindings) |

In every section the examples are Alice, a person in the realm, and her
assistant, an agent registered with Alice as its owner and sponsor. An MCP
gateway stands between the agent and the tools: it is the
[downstream delegation actor](downstream-delegation-actors.md) of these
examples, the party the agent's delegation is presented through. **Here it is
registered as an application, not an agent.** A downstream delegation actor
may as well be another agent, as the specialist is in
[Handing part of the work on](#handing-part-of-the-work-on). Alice delegates
to the agent, never to the gateway. The gateway's token exchange is an
ordinary [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693) exchange, decided
on the agent's delegation. A scope that names an operation is that operation:
`payroll.read` reads payroll, and `payroll.pay` pays.

What every downstream delegation actor needs in the realm is the same in every
section, and is in
[What every downstream delegation actor needs in the realm](downstream-delegation-actors.md#what-every-downstream-delegation-actor-needs-in-the-realm).

## An agent that only reads

**What Alice wants.** Her assistant summarizes this week's payroll
exceptions, and does nothing else.

**Who takes part.** Alice, her assistant, the gateway, the payroll tool
server and Iya-STS.

**What Iya-STS issues and decides.**

1. An administrator registers the assistant, records its OAuth client as its
   credential, and activates it. These are Iya-STS's own records
   ([Agents](agents.md#lifecycle)).
2. Alice delegates `payroll.read` on the payroll audience for one day, in the
   user portal ([Agent delegation](agent-delegation.md#in-the-user-portal)).
3. Alice signs in to the assistant's application (OAuth 2.0 authorization
   code with PKCE, [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)). The
   assistant exchanges her token for one addressed to the gateway (RFC 8693).
   Its `sub` is Alice, and its `act` names the assistant.
4. The gateway asks Iya-STS whether the assistant may call the payroll tool
   ([AuthZEN](authzen.md)).
5. The gateway exchanges the assistant's token for one for the payroll tool
   alone (RFC 8693). The tool checks it, sees Alice and the assistant, and
   answers.

The model provider is called with the gateway's own key. It receives no token
of the realm's.

**What is refused.**

- Paying somebody: Alice did not delegate `payroll.pay`.
- An exchange for a scope outside the delegation, or for another audience.
- Every call while Alice has the delegation suspended. It works again once she
  resumes it.
- The next call after Alice revokes the delegation, even with the token the
  assistant already holds.

**What it needs.** The operations' classes, so that reading
[runs alone](agent-governance.md#what-an-agent-may-do-alone), and an
[AuthZEN caller](authzen.md) for whoever asks for the decision.

## An action the person approves

**What Alice wants.** Her assistant pays a correction of 1,200 USD, and only
after she has seen it and said yes.

**Who takes part.** Alice, her assistant, the gateway, the payroll tool
server, the user portal and Iya-STS.

**What Iya-STS issues and decides.**

1. Alice delegates `payroll.read` and `payroll.pay`. The realm classes
   `payroll.pay` as `consequential`, so each payment needs her approval.
2. The assistant asks to pay. The gateway asks Iya-STS (AuthZEN), and the
   answer is no, with an [obligation](agents.md#why-it-was-decided) that says
   a person can approve it.
3. The assistant asks for its own token for this one payment. It names the
   transaction in `authorization_details`
   ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)), type
   `agent_transaction`, with the payee, the amount and the currency. The
   answer is `authorization_pending`, and Alice is told by mail and in the
   portal.
4. Alice opens **Agents**, tab **Approvals**. She signs in again, with a
   passkey or any other MFA method the realm allows, and approves.
5. The assistant repeats its request and gets one short token that carries
   the transaction. Its scope keeps `payroll.pay`, the read-only
   `payroll.read`, and any scope that names no operation. The gateway makes
   its ordinary exchange, and the tool pays what Alice approved.

Over agentgateway the assistant asks for an identity assertion that carries
the transaction instead, and redeems it at the Resource Authorization Server
([Through a downstream delegation actor](agent-approvals.md#through-a-downstream-delegation-actor)).

**What is refused.**

- The assistant answering its own request. An agent cannot approve its own
  action.
- The same transaction a second time: an approval is spent once.
- A larger amount under the same transaction.
- A request nobody answered in time (`agents.approvalLifetimeS`).
- A second payment that Alice denies.
- A payment still waiting when Alice revokes the delegation: nothing is left
  to approve.

**What it needs.** `agents.operationClasses` with the operation's class
([What an agent may do alone](agent-governance.md#what-an-agent-may-do-alone)),
[mail](mail.md) for the notice, and a recent sign-in
(`agents.approvalAuthenticationAgeS`, five minutes). The approved token lives
at most `agents.approvedTokenLifetimeS`
([Approving one transaction](agents.md#approving-one-transaction)).

## A recurring payment

**What Alice wants.** Her assistant pays the same contractor every week, and
she approves the series once.

**Who takes part.** Alice, her assistant, the gateway, the payroll tool
server, the user portal and Iya-STS.

**What Iya-STS issues and decides.**

1. A security administrator allows standing approvals with the
   [`agent-approval`](agent-approvals.md#the-policy) policy. Until then every
   approval is for one time.
2. The assistant asks for the first payment, as in the section above. Alice
   approves it and ticks *Let this repeat*: up to 400 USD to this contractor,
   four times at the most, within 28 days.
3. The next week the assistant asks for a token for the next payment
   (RFC 8693 with an RFC 9396 transaction). It is inside what Alice approved,
   so she is not asked. Every run is still decided, and is counted once.
4. The gateway exchanges the token, and the tool is called with a token for
   this one run.

The portal's **Approvals** tab shows what agents may repeat, and how many runs
are used.

**What is refused, and put to Alice again.**

- Another payee, or a larger amount. A smaller amount is inside the limits.
- The same run a second time.
- A run after the last one the approval covers.
- Every run after Alice revokes the standing approval.

**What it needs.** The `agent-approval` policy, made from its template. Its
defaults are 90 days and 100 runs at the most
([A recurring activity](agent-approvals.md#a-recurring-activity)).

## Finding the tools it may use

**What an administrator wants.** An agent sees only the tools it works with,
and seeing a tool does not let it call one.

**Who takes part.** An administrator, Alice, her assistant, the gateway, two
tool servers with twenty tools each, and Iya-STS.

**What Iya-STS issues and decides.**

1. An administrator writes on the agent's page what it never works with, in
   `forbiddenResources`. One entry covers every resource below it, so all but
   three of the forty tools are closed
   ([What no agent may do](agent-governance.md#what-no-agent-may-do)).
2. Alice delegates reading in both services.
3. The gateway lists the tools. For each one it asks Iya-STS whether the agent
   may see it (AuthZEN), and leaves the others out of the list. The model is
   never offered them either.
4. The agent calls a listed tool. The gateway asks again, about calling it,
   and then exchanges the token for that tool server alone (RFC 8693).

**What is refused.**

- A tool that is listed and that Alice did not delegate: the agent sees it,
  and the call is refused.
- A tool the agent was told about elsewhere, which its list does not show.
- A tool an administrator closed after the agent had seen it. Opened again, it
  is listed and runs.

**What it needs.** A gateway that asks before it lists tools and before it
calls one ([Asking for a decision](agent-authorization.md#asking-for-a-decision)).
A gateway that asks by
[external authorization](downstream-delegation-actors.md#a-gateway-that-asks-by-external-authorization)
permits or refuses a listing as a whole.

## Handing part of the work on

**What Alice wants.** Her assistant asks a specialist agent to look for
anomalies in the payroll. The specialist may read, and nothing more.

**Who takes part.** Alice, her assistant, a specialist agent, a helper agent
Alice lets nobody use, a gateway in front of the agents (A2A), the MCP gateway, the payroll
tool server and Iya-STS.

**What Iya-STS issues and decides.**

1. Alice lets her assistant read and pay in payroll for one day, and pass it
   on to the specialist. Her delegation names the specialist in `delegates`
   and has a `depth` that allows a second agent.
2. A delegation is written below hers for the specialist, with her
   delegation as its `parent`: reading, and no paying. Alice sees it on the
   page of her delegation.
3. The assistant exchanges Alice's token for one addressed to the specialist
   (RFC 8693). Iya-STS checks that her delegation lets it ask that agent. The
   specialist is a downstream delegation actor that is itself an agent.
4. The specialist calls the payroll tool through the MCP gateway. The gateway
   asks Iya-STS (AuthZEN), and exchanges the specialist's token for one for
   payroll (RFC 8693). It names Alice as `sub`, and every agent of the chain
   in a nested `act`.

**What is refused.**

- A hand-off wider than Alice's delegation: another scope, operation or
  audience, a later end, an agent she did not name, or as many agents in a row
  as she allowed the first one.
- A hand-off back to an agent already on the chain.
- The specialist paying: the assistant may pay, and what it handed on does
  not.
- The specialist passing the task on to the helper.
- The specialist's next call once the hand-off is revoked or has run out.
- All of it once Alice revokes her own delegation, between two messages of
  one task.

**What it needs.** `agents.personDelegationDepth`, the most agents in a row a
person may allow in the portal. It is 2 by default, enough for one hand-off.
An MCP gateway registered as an application adds no agent to the chain
([An agent that hands on part of its task](downstream-delegation-actors.md#an-agent-that-hands-on-part-of-its-task)).

## Reaching an older system

**What Alice wants.** Her assistant reads from systems that take no OAuth
token: one takes a SAML 2.0 assertion, two take a Kerberos ticket.

**Who takes part.** Alice, her assistant, the gateway, a bridge in front of
each old system, and Iya-STS. **Each bridge is an MCP tool server and also an
agent**, with a delegation passed on from the assistant's.

**What Iya-STS issues and decides.**

1. The assistant calls a bridge's tool for Alice. The bridge receives a token
   that names both (RFC 8693).
2. The bridge asks Iya-STS for what its system takes:
   - a SAML 2.0 assertion, over [WS-Trust](ws-trust.md) with the token in
     `ActAs`. It names Alice as the subject and every agent as a delegate;
   - a Kerberos ticket, by a token exchange with a Kerberos
     `requested_token_type`, or over WS-Trust. The ticket's client is Alice,
     and its PAC lists each agent's application in `S4U_DELEGATION_INFO`
     ([Kerberos](kerberos.md)).
3. The old system takes the credential it has always taken, and sees Alice.
   No password and no shared account goes with the call.

**What is refused.**

- At each old system: a bearer token, or no credential at all.
- Paying somebody, which Alice did not delegate. The old system never hears of
  it.
- All three credentials at once, by one change of the realm's
  `agent-authorization` policy: it decides each of them as it decides a token.
- The next call after Alice revokes her delegation.

**What it needs.** Each system as an application with a `wstrustAppliesTo`,
or as a Kerberos service of the realm, and `oauth2.tokenExchangeKerberosOutput`
or `wstrust.issueKerberos` on
([A back end that takes no token](downstream-delegation-actors.md#a-back-end-that-takes-no-token)).

## An agent of another organization

**What Alice wants.** A supplier's procurement agent reads her open purchase
orders. Alice signs in at an identity provider that is not Iya-STS.

**Who takes part.** Alice, the supplier's agent, the supplier's identity
provider, a security administrator, the company's gateway, the orders tool
server and Iya-STS.

**What Iya-STS issues and decides.**

1. A security administrator registers the identity provider as an
   [agent platform](agents.md#agent-platforms) of the `id-jag` kind: its
   issuer, its keys, the federation relationship that says who its people
   are, and the scopes and audiences it may vouch for.
2. Alice signs in at her identity provider. The supplier's agent exchanges
   that sign-in there for an identity assertion addressed to this realm
   ([ID-JAG](agent-tokens.md#a-person-from-an-outside-identity-provider), a
   draft).
3. The agent redeems the assertion at Iya-STS with the JWT bearer grant
   ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)) and a DPoP proof
   ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)). The token is for
   Alice as this company knows her, bound to the agent's key. `sts_origin`
   says where the work began, and the token does not outlive the assertion.
4. The company's gateway asks Iya-STS (AuthZEN), and exchanges the token for
   one for the orders service (RFC 8693).

**What is refused.** Trusting the issuer says who Alice is, and nothing more.

- Any assertion until Alice is linked on the federation relationship.
- A good assertion before Alice has delegated to the agent.
- An assertion made for another agent, and a scope Alice did not delegate.
- An assertion that has expired, or is addressed to another authorization
  server.
- Every assertion while the security administrator has the platform
  suspended.
- At the gateway: Alice's identity token from the other issuer, and the
  assertion itself.
- The next call after Alice revokes her delegation, with the token and the key
  the agent already has.

**What it needs.** A gateway that takes a token of the realm's, and checks the
key or has Iya-STS check it
([An agent of another organization](downstream-delegation-actors.md#an-agent-of-another-organization)).

## Retrieval from a document store

**What Alice wants.** Her assistant answers a question from her own
documents.

**Who takes part.** Alice, Bob, her assistant, the gateway, a document store
that is an MCP tool server, the model provider and Iya-STS.

**What Iya-STS issues and decides.**

1. Alice lets her assistant read her documents for one day, and nothing else.
2. The assistant calls the store's tool. The gateway exchanges its token for
   one for the store alone (RFC 8693). Alice is its subject, and her
   assistant acts for her.
3. The store asks Iya-STS (AuthZEN), sees Alice, and returns her documents and
   none of Bob's.
4. The model is asked with the organization's own key, and given the text. The
   provider receives no token.

**What is refused.**

- One of Alice's documents tells the model to publish everything. The model
  tries, and the call is refused: Alice did not delegate publishing.
- Every read while Alice has the delegation suspended.
- The next read after she revokes it, while the assistant is working.

**What it needs.** A store that reads the subject of the token it receives,
and asks for a decision at each call ([Downstream delegation actors](downstream-delegation-actors.md)).

## An agent with nobody present

**What Alice wants.** An agent reconciles the ledger every night, and nobody
signs in for a run. Alice is its sponsor.

**Who takes part.** Alice, the nightly agent, the gateway, the ledger tool
server and Iya-STS.

**What Iya-STS issues and decides.**

1. Alice makes the agent a delegation with **May run with nobody present**
   ticked (`unattended`). Only the sponsor can.
2. At night the agent asks for a token with its own credential, by the client
   credentials grant with a `resource`
   ([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) section 4.4,
   [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)). The token's `sub` is
   the agent, and its `situation` is `agent-for-sponsor`. No person is named.
3. The gateway asks Iya-STS (AuthZEN), and exchanges the token for one for the
   ledger alone (RFC 8693), within Alice's delegation.

**What is refused.**

- Moving money, which Alice did not delegate.
- Closing the books, a `consequential` operation, until a person approves it:
  the request answers `authorization_pending`, and Alice is asked.
- The next call of a run while Alice has the delegation suspended.
- Every run once Alice leaves and her account is disabled: the agent and its
  delegations are suspended with her. Enabling her account again starts
  nothing by itself.
- A run after the delegation is revoked. The agent does not fall back to a
  token of its own.
- A run on a delegation that does not say `unattended`, and one after the
  delegation has run out.

**What it needs.** A known [agent host](agents.md#agent-hosts), and a role
for the agent's client for each permission it asks for
([An agent that runs with nobody present](agent-delegation.md#an-agent-that-runs-with-nobody-present),
[When a sponsor leaves](agent-governance.md#when-a-sponsor-leaves)).

## Withdrawn while it works

**What Alice and the administrators want.** An agent that has its token and
its tools stops at its next call, whoever takes its authority away.

**Who takes part.** Alice, an administrator, a security team, her assistant,
the gateway, the payroll tool server and Iya-STS.

**Each way is the same four moments.** The agent has begun and waits.
Somebody withdraws. The agent goes on and is refused. What can be given back
is given back, and it works again.

| Who | Does | Where |
|---|---|---|
| Alice | Suspends her delegation, and resumes it | The user portal ([Agent delegation](agent-delegation.md#withdrawing-it)) |
| An administrator | Holds Alice's agents on the host this one runs on, and lifts the hold | [Restriction holds](agents.md#restriction-holds) |
| An administrator | Suspends the agent, and resumes it with its credentials | The agent's page ([Lifecycle](agents.md#lifecycle)) |
| An administrator | Disables Alice's account, which suspends the agents and delegations she sponsors | The account's page ([When a sponsor leaves](agent-governance.md#when-a-sponsor-leaves)) |
| Alice | Revokes her delegation, and makes another | The user portal |
| The security team | Reports the agent's workload compromised | [A compromised agent](agents.md#a-compromised-agent) |

**What Iya-STS issues and decides.** Nothing new is issued. Each record is
read again at each use: the AuthZEN decision and introspection
([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) answer no from the
moment of the change, on every node. A gateway that subscribes to the realm's
[Shared Signals](agents.md#telling-others-shared-signals) is also told, with
`agent-delegation-changed`, `agent-hold-changed`, `agent-status-changed` or
`agent-runtime-compromised`, and the event names nobody's user name. When the
event is lost, the call is refused all the same, because the realm is asked.

**What is refused.** The agent's next call, each time, with the token it
already holds. A compromised agent gets nothing more, also for a new task.

**What it needs.** A gateway or tool that asks at each use. One that checks
only a token's signature accepts it until it expires, so keep the lifetime
short.

## Proving its workload

**What an administrator wants.** A tool that changes something is called only
by an agent that showed, in this run, the credential of the workload it runs
in.

**Who takes part.** Alice, an operator agent, another agent, the realm's
[SPIFFE](spiffe.md) Workload API, the gateway, a release tool server and
Iya-STS.

**What Iya-STS issues and decides.**

1. An administrator registers the agent and binds it to its workload's SPIFFE
   ID, as a credential of kind `spiffe`. The realm's `agent-authorization`
   policy names the classes that need workload evidence, in `evidenceClasses`.
2. The agent's workload asks the Workload API for a JWT-SVID
   ([the SPIFFE standards](https://github.com/spiffe/spiffe/tree/main/standards)).
3. The agent exchanges Alice's token for one for the gateway (RFC 8693), with
   the JWT-SVID as the `actor_token`. Iya-STS checks that it is this agent's,
   and the execution session records it.
4. The gateway exchanges that token for one for the release tool. It shows no
   credential of the agent's: its session goes on from the agent's.
5. The tool asks Iya-STS (AuthZEN), which finds the evidence in the run, and
   the release is deployed.

**What is refused.**

- A deployment with no SVID. A read, whose class needs none, goes through.
- Another agent's SVID, or one bound to nobody: nothing is issued.
- A deployment after the SVID ran out in the middle of a run.
- A deployment after an administrator suspended the credential in the middle
  of a run. Made active again, the next run deploys.
- A valid SVID with no delegation: it says which workload this is, and lets
  it do nothing.

**What it needs.** The Workload API, served to the agent's workload
([A caller over TCP](spiffe.md#a-caller-over-tcp)), and the policy made from
its template with `evidenceClasses` set. It is `none` at first
([Credentials and workload bindings](agents.md#credentials-and-workload-bindings)).

## Related

- [Agent identity](agent-identity.md): how the parts work together.
- [Downstream delegation actors](downstream-delegation-actors.md): what every downstream delegation actor needs, and the tested products.
- [Video: agentgateway, end to end](agentgateway-tutorial-video.md) and
  [Try the agentgateway tutorial yourself](agentgateway-tutorial-hands-on.md);
  [Videos: ContextForge registered as an agent](contextforge-videos.md) and
  [Try the ContextForge tutorial yourself](contextforge-tutorial-hands-on.md).
