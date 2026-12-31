---
title: "Downstream delegation actors"
---

# Downstream delegation actors

> **Draft for 1.3.0**, which is not released yet, so details can still change.

A **downstream delegation actor** is the party an agent's delegation is
presented through, acting downstream on that delegation. It receives a token
this realm issued for the agent and exchanges it, in the agent's place, for a
token addressed to the next party. It may be a product in front of tools,
such as an MCP gateway, a bridge to an older back end, or another AI agent.
Iya-STS is what it asks: the realm identifies the agent, issues the token for
each next party, and decides each call. How an MCP client gets a token with
nothing in between is on
[Model Context Protocol (MCP) authorization](mcp.md).

This page names products where it describes what was tested with them. What
it says about the role holds for any downstream delegation actor.

<a id="what-the-gateway-does"></a>

## What a downstream delegation actor does

1. It receives the agent's token, and is authenticated by its own client.
2. It exchanges that token for one addressed to the next party: a tool, a
   service, or another agent.
3. Where it is a product in front of tools, it may also ask for a decision
   before it lists tools, and again before it calls one.
4. It reports what happened, with the session's id.

**It never forwards the person's token.** A party that receives a token
addressed to somebody else has to refuse it.

The downstream delegation actor is one application in the realm. It may also
be registered as an agent, and it is still that one application. It acts for
the agent that called it, which the person delegated to. The application of
that agent's client names the actor's client in
`oauthDownstreamDelegationActor`. The actor may then exchange the agent's
token when the token is addressed to the actor itself: its `aud` names the
actor's client, the actor client's application or one of that application's
`oauthAudience` values. A token addressed to another downstream delegation
actor, even one listed beside it, is refused. The exchange is decided as the
agent's, on the person's delegation, with the agent's
[host](agents.md#agent-hosts). The token it gets names the person in `sub`
and, in `act`, the actor acting for the agent. A client the agent's
application does not name is refused (`STS-AGENT-0110`).

Where the downstream delegation actor is an MCP gateway, it speaks the
[Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28)
as JSON-RPC 2.0. A tool is not a URL path and a verb. The methods that
matter here are `tools/list` and `tools/call`. `tools/list` returns each
tool's name and the JSON Schema of its arguments. `tools/call` sends
that name and those arguments. The tool server publishes the schema.
This service does not.

## A worked example

Alice's assistant may read payroll. Paying somebody needs her approval. The
assistant calls its tools through an MCP gateway, which is the downstream
delegation actor here.

| Step | What happens | If it fails |
|---|---|---|
| 1 | An administrator registers the agent, with Alice as owner and sponsor, and [activates it](agents.md#lifecycle) | A pending agent gets nothing |
| 2 | The agent names the [host](agents.md#an-agent-names-its-host) it runs on, and the host names the application the agent signs in as. The agent's own OAuth client is left out unless it needs an application of its own | An unknown host is refused |
| 3 | Alice [delegates](agent-delegation.md) `payroll.read` and `payroll.pay` for the payroll audience, with an end date and `approval` set to `ciba` | A scope she does not hold is refused |
| 4 | The MCP gateway opens an [execution session](agent-tokens.md#execution-sessions) | A session is not a permission |
| 5 | The agent asks to pay, and is told that [a person has to approve it](agents.md#why-it-was-decided). The agent asks the realm for a token for that one payment, and Alice [approves](agent-approvals.md) it in the user portal | Without her answer, no token |
| 6 | The MCP gateway [exchanges](agent-tokens.md#token-exchange) the agent's token for one the payroll tool accepts, on Alice's delegation to the agent | Another tool refuses it |
| 7 | The payroll tool asks for a [decision](agent-authorization.md) and pays | A Deny stops it |
| 8 | Alice revokes the delegation | The next request is refused |

The audit log ties the steps together: Alice, the agent, the delegation, the
session, the approval and the payment.

### Run the example yourself

The agentgateway tutorial can be tried by hand, in a live environment on your
own machine. You need
a checkout of the repository and Docker. From the top of the checkout:

```bash
tests/agent-gateways/agentgateway-demo.sh up      # build, start, set up
tests/agent-gateways/agentgateway-demo.sh status  # what runs, and the URLs
tests/agent-gateways/agentgateway-demo.sh down    # remove all of it
```

`up` builds the service's tests image and starts Iya-STS (with postgres),
[agentgateway](https://agentgateway.dev) 1.8.1, Mailpit and a companion
container. The companion has the payroll service with its two tools and the
model the assistant asks. `up` then makes a realm with the tutorial's people,
agent, applications and payroll Resource Authorization Server. It does what
the administrator does in the video and prints what to do next:

- the realm's portal and console addresses, and Alice's and Dana's user names;
- the values Alice enters on the portal to delegate reading, and later
  reading and paying;
- the assistant's page, where Alice signs in and asks
  "Summarize this week's payroll exceptions." or "Pay Acme for invoice 1042.";
- Mailpit's page, where the hold notice and the approval request arrive.

Nothing more runs by itself: from there you do each step in your browser, and
[Try the agentgateway tutorial yourself](agentgateway-tutorial-hands-on.md)
takes you through them. The video's story is: the assistant reads through agentgateway,
paying is refused, Alice suspends and resumes, Dana holds the agent and
restores it, Alice revokes, and a payment she delegated waits until she
approves it.

**This is for local evaluation only.** The service runs in development mode:
it checks no password, and nobody needs a second factor. Every port is
published on `127.0.0.1`. The defaults are 8081 for the service (HTTPS, with a
certificate of its own that your browser warns about once), 9900 for the
assistant's page, 9700 for the companion, 8025 for Mailpit and 3000 and 3001
for agentgateway. `DEMO_PORT`, `DEMO_ASSISTANT_PORT`,
`DEMO_COMPANION_PORT`, `DEMO_MAILPIT_PORT`, `DEMO_GATEWAY_PORT` and
`DEMO_GATEWAY_AGENTS_PORT` change them. `DEMO_IMAGE` names a tests image you
have already built, and skips the build. The secrets of a run (the
`/admin-api` client secret, the database passwords and Mailpit's key) are
generated by `up`, kept in a temporary directory outside the checkout, and
deleted by `down`. The script's header lists every setting.

## Agents that come and go

A host may create and end many agents within one session, so counting the
agents in the directory does not show what ran. The realm keeps, for itself
and for each host session, how many different agents took part, how many were
present at once, and how many tokens, refusals, approvals and decisions they
caused. **Metrics → Agents** in the console and `GET /admin-api/metrics` have
[the figures](agents.md#agent-metrics). An agent that returns is counted
once.

<a id="tested-gateways"></a>

## Tested products

Three MCP gateways are run in front of tools as downstream delegation actors,
unmodified, with a realm of this service issuing every token and making every
decision. These are the versions that are tested:

| Product | Version | Who gets in | Where the tool's token comes from | Who asks for the decision |
|---|---|---|---|---|
| [agentgateway](https://agentgateway.dev) | 1.8.1 | a token of the realm, addressed to the gateway | token exchange, for each call | the gateway |
| [ContextForge](https://ibm.github.io/mcp-context-forge/) | 1.1.3 | a token of the realm, addressed to the gateway | token exchange, kept until the token expires | the tool |
| [ToolHive](https://github.com/stacklok/toolhive) Virtual MCP Server | 0.82.0 | a token of the realm, addressed to the gateway | token exchange, for each call | the tool |

With each of them:

- a tool is listed, and called, only when the realm says so, and those are two
  questions;
- the tool receives a token with itself as the only audience, never the
  person's token, the gateway's, or a key;
- a hold on the agent's host, or a revoked delegation, stops the next call,
  and a hold on the agent's host also stops a downstream delegation actor
  that is an agent itself, below the agent's delegation;
- when the realm cannot be reached, nothing runs.

**A person's approval belongs to the agent's delegation, not to the
downstream delegation actor.** The agent asks for it: it asks the realm for a token that carries
the one transaction, and calls through the gateway with that token once the
person has approved ([Agent approvals](agent-approvals.md#through-a-downstream-delegation-actor)).
The gateway then makes its ordinary exchange. Over agentgateway the assistant
asks for an identity assertion that carries the transaction, and redeems it at
the Resource Authorization Server.

A downstream delegation actor can also ask for the approval itself, as an
option: it names the transaction in its own token exchange, the person is
asked there, and it makes the call once they have approved. None of the
tested products does that. The agent lab's own MCP gateway in the test
companion can, with `gateway.approvals` set to `gateway`; it is off by
default.

**A gateway that asks by [external
authorization](external-authorization.md) instead can.** Iya-STS then asks the
person itself, and the agent sends
[the same call again](external-authorization.md#a-call-that-waits). That was
tested with agentgateway and Envoy, with an agent that speaks MCP 2026-07-28
and holds its own token for the tool server.

agentgateway and ContextForge also stand in front of other agents, and in front of a model provider.
What each does there, as tested:

| Product | Model provider | Who may use the model | Another agent, over A2A | Checks the token for that agent |
|---|---|---|---|---|
| agentgateway | yes, with its own key for the provider | a token of the realm | yes | yes, before the message goes on |
| ContextForge | yes, with its own key for the provider | a token of the realm | yes, with `AUTH_HEADER_NAME` set | no, the agent has to |

The provider receives the gateway's key and nothing of the person's.

**Have the tool introspect the token it receives, on every call.**
ContextForge keeps a token for some time. Introspection is what makes a hold
or a revocation take effect at once.

**At the model there is nobody to introspect.** Neither asks the realm
again before it passes a request to the model provider. An agent whose
delegation is suspended, or that is held, is refused at the next tool call and
can still ask the model with its token until that expires, so keep the gateway's
tokens short. As they are set up here, neither receives
[Shared Signals](agents.md#telling-others-shared-signals) that would tell it.

**A service that asks for the decision itself can wait for a person's
approval behind a downstream delegation actor.** It asks over
[AuthZEN](authzen.md) and sends the transaction its token carries. Iya-STS
finds the approval by that transaction when all of this holds:

* **The realm names the service for the downstream delegation actor.** The
  actor's application lists the service's application in
  `appAllowedToDelegateTo`. Without that,
  no approval is carried through, and the answer is that a person has to
  approve the call.
* **The approved resource is at that service.** An address belongs to the
  application registered for the nearest address above it. A tool's name
  belongs to the service whose gateway rules define it, or to the only
  service listed. Two services that define the same name are neither.
* **That service asks**: its own application, or an enforcement point that the
  realm lets ask about it. The downstream delegation actor's own question
  does not count. Do not give the actor's own process a credential in
  `AUTHZEN_PEPS` that is scoped to the services behind it: that credential
  would count as an enforcement point for those services.

**The approval is used up by the service's yes, and only by that.** A no from
any policy leaves it for the next question. A gateway that asks by external
authorization is answered yes once as well, and leaves the service's yes to
the service.

**Keep each `transaction_id`, and carry out each one once.** An answer to the
approved token itself, one that no downstream delegation actor exchanged, is
repeated until the
approval's lifetime ends. So a service that pays has to recognize a
`transaction_id` it has already carried out, and not pay again.

A downstream delegation actor
[also registered as an agent](#a-downstream-delegation-actor-also-registered-as-an-agent)
has a delegation of its own. The agent's approval counts for it too, while
`agents.approvalCarriesToDownstreamActor` is on, once the approval has been
spent by a token exchange. The service's yes then uses it up in the same way, once,
whichever of the two agents the question is about.

**After a stop, the agent works again by itself.** When the delegation is
resumed or the hold lifted, an agent that calls through agentgateway or ContextForge needs no
new sign-in of the person's.

<a id="a-gateway-also-registered-as-an-agent"></a>

### A downstream delegation actor also registered as an agent

**A downstream delegation actor is always registered as an application.**
That is enough for the set-up this page describes, and it is the simpler one.
It can also be registered as an [agent](agents.md), with a
[host](agents.md#agent-hosts) of its own and a delegation passed on from the
calling agent's. Another AI agent acting as one is registered that way. The
tests run each tested product both ways. The second works with all three, and
differs in this:

| | An application only | Also an agent |
|---|---|---|
| What lets it act | its client in `oauthDownstreamDelegationActor` on the agent's application | a delegation from the agent, below the person's |
| Whose session and host a tool's token is of | the agent's | the actor's |
| The depth the person's delegation needs | 1 | 2 |
| A hold on the agent's host | stops the next call | stops the next call, a token the actor has kept included |
| An approval of the agent's | is used by the actor | carries over (below) |

**Whom an access decision is about.** A tool's token carries `act.sub`, the
party presenting the token now, and the top-level `actor` claim, the agent the
delegation is held by. When the downstream delegation actor is also an agent,
the two are the same: the actor's agent. When it is only an application,
`act.sub` is the actor's client and `actor` is the agent it stands in for, so
an access decision about the agent reads `actor`. That is a top-level claim,
and RFC 8693 section 4.1 lets a decision consider those alongside the current
actor. A nested `act` names an earlier party only and is never what a
decision is about. The development companion's sample services read the
subject the same way, so the films and the shipped code ask about the same
agent.

**The approval carries over only to the downstream delegation actor directly
below the agent.** The actor's agent has to be on a delegation passed on by
that agent, and registered as its downstream delegation actor in
`oauthDownstreamDelegationActor`. The call has to be for the same
transaction, with every member the same, and for an audience the approval was
given for or the service its resource is under. The person who approved has
to be the one the delegation begins with, whatever either is called by then.
A member of a backup approver group who approved gives no carry-over
(`STS-AGENT-1020`), and the same `transaction_id` with any member changed is
refused (`STS-AGENT-1021`).

**Only a token exchange spends an approval, and the service's yes claims
it.** Until an exchange has spent the approval, by the agent or by the
actor's agent, AuthZEN, external authorization and a search still answer
that a person has to approve the call, however often they are asked. Once it
is spent, the service's yes is given once, by the same claim as for the agent
itself, whichever of the two agents the question is about. External
authorization does not use that yes up. A hold, a suspension, a revocation or
a compromise mark anywhere in the chain still refuses. The audit rows name
both agents. An agent further below, or one not named in
`oauthDownstreamDelegationActor`, needs an approval of its own.

**The downstream delegation actor is read when the approval is used, not when
it is given.** Changing `oauthDownstreamDelegationActor` on the agent's
application moves the carry-over to the actor it now names. Turning
`agents.approvalCarriesToDownstreamActor` off stops every carry-over at once,
but a token the actor's agent was already issued on a carried approval stays
good until it expires, at most `agents.approvedTokenLifetimeS` (300 seconds by
default).

Revoking the person's delegation stops the next call either way.

**A downstream delegation actor that asks for the
[identity assertion](agent-tokens.md) (ID-JAG) itself has to be registered as
an agent as well** in the domain of the tool. In that flow the person signs
in to the actor, the actor exchanges their ID Token for an assertion, and it
redeems that at the tool's authorization server. Iya-STS issues the assertion
to either, and redeems it only for the client of an agent (`STS-AGENT-0627`):
the assertion does not say which agent an actor that is an application only
stands in for. The tool's token then names the actor as the agent, and not
the assistant that called it. To keep the assistant in the token, let it
redeem the assertion itself and let the actor exchange the token.

### A back end that takes no token

A back end that is older than OAuth2 may take only a SAML assertion or a
Kerberos ticket. **Put a bridge in front of it**: a tool server of its own,
which is a downstream delegation actor registered as an agent, with a [delegation](agent-delegation.md) passed on
from the calling agent's. It exchanges the token it received for what its back end takes:

| The back end takes | The bridge asks for it at | The realm needs |
|---|---|---|
| a SAML 2.0 assertion | WS-Trust, with the token in [`ActAs`](ws-trust.md) | the back end as an application with a `wstrustAppliesTo` |
| a Kerberos ticket | the token endpoint, with a Kerberos [`requested_token_type`](configure-oauth2-grants.md), or WS-Trust | the back end as a [Kerberos service](kerberos.md) of the realm; `oauth2.tokenExchangeKerberosOutput` or `wstrust.issueKerberos` on |

The assertion and the ticket are about the person, and both name the agents
that act for them. The realm's `agent-authorization` policy decides each of
them as it decides a token, so one change of it closes all three. **The back
end must take nothing else**: no shared account for the bridge.

Product mode also asks whether the applications may delegate, for these as for
a token: name the bridge's client in `appAllowedToActOnBehalfOf` of the back
end. [Agent tokens](agent-tokens.md) has the whole table.

### A gateway that asks by external authorization

Envoy, agentgateway and other gateways can ask with
[Envoy external authorization](external-authorization.md) instead of AuthZEN.
It needs less configuration, and works for an MCP server and for any other
HTTP service. A listing is permitted or refused as a whole, so it can show a
tool that the agent may not call.

External authorization is only the question. The agent either holds a token
for each tool server itself, and then a call can
[wait for a person's approval](external-authorization.md#a-call-that-waits),
or the gateway also
[exchanges the token](external-authorization.md#with-token-exchange), as
agentgateway can.

### An agent that hands on part of its task

An agent can [pass part of its delegation](agent-delegation.md) to another
agent: fewer scopes, fewer operations, a shorter time. What holds the second
agent to that part is the tool's token. With agentgateway and ContextForge it
names the person and every agent of the chain. The second agent is refused what
it was not handed, and revoking the person's delegation ends the hand-off with
it.

A downstream delegation actor registered as an application only adds no
agent to the chain. It is an application named in
`oauthDownstreamDelegationActor`, and the depth of a delegation counts agents
only. One registered as an agent, such as the second agent here, counts. A
person who lets an assistant ask one other agent needs a delegation of two
agents in a row, which [`agents.personDelegationDepth`](configuration.md)
allows unless it was lowered.

### An agent of another organization

An outside agent [redeems an assertion](agent-tokens.md#a-person-from-an-outside-identity-provider) of its own issuer for
a token of the realm's, bound to a key the agent holds. Where it calls tools
through an MCP gateway, that product has to take a token of the realm's, so
agentgateway or ContextForge.

**Have the key checked.** agentgateway checks no key itself. With the
[set-up below](#agentgateway), Iya-STS checks it for agentgateway: a token bound
to a key is refused without a fresh proof of that key. ContextForge lets such a
token in without one, so there a copied token works for whoever has it until it
expires or the realm refuses it. Keep the lifetime of these tokens short.

<a id="what-every-gateway-needs-in-the-realm"></a>

### What every downstream delegation actor needs in the realm

1. An [application](applications.md) for the downstream delegation actor
   with a client secret and the token-exchange grant. **Do not give it the
   `refresh_token` grant.**
2. The actor's client in `oauthDownstreamDelegationActor` on the application
   of each agent's client whose delegation it acts on. The actor's audience,
   the address the agent's tokens for it are issued for, goes in
   `oauthAudience` on the actor client's own application. A client listed only
   in `appAllowedToDelegateTo`, where the agent's client may get a token for,
   is no downstream delegation actor because of it.
3. An application for each tool server or other next party, with its own
   `oauthAudience`.
4. The person's [delegation](agent-delegation.md) to the agent lists the tool
   servers' audiences, the resources and the operations, one of which is the
   operation a listing asks for. Give each operation the agent runs alone a
   [class](agent-governance.md#what-an-agent-may-do-alone): one the realm gave no
   class needs a person's approval every time. The person does not
   delegate to the downstream delegation actor. Where the actor is also an
   agent, the agent hands it a delegation below the person's.
5. Whoever asks for the decision, the actor or the tool server, as an
   [AuthZEN caller](authzen.md) on its own application, scoped to the
   application it asks about. Neither is given another application for it.
6. The service's Root certificate, where the actor reads its trusted
   authorities. Never turn verification off.

**An agent needs one token of its own for each tool server** it reaches
through a downstream delegation actor that exchanges tokens. This service
holds a token to the first audience it was exchanged for, and refuses to
exchange it for another. An actor that opens several tool servers for one
inbound token gets a token for the first, and is refused for the rest.

### One application for each party

**Each party is one application, and one party is never two.** A role a
party plays is a setting on its application, not another application.

| Party | Its one application |
|---|---|
| The assistant | The application Alice signs in to and the agent's client: the authorization-code grant and a redirect URI for her sign-in, and the token-exchange grant for the next token. It is the credential recorded on the agent |
| The downstream delegation actor (an MCP gateway here) | Its audience, the address a token for it is issued to, in `oauthAudience`. Its client, named in `oauthDownstreamDelegationActor` on the agent's application, exchanges that token for one addressed to a tool, and is not given `refresh_token`. Where it asks AuthZEN, it asks as this application: by a client certificate in `authzen-peps`, or by a token from `client_credentials` with the evaluate permission. It may also be registered as an [agent](agents.md), as ContextForge is in the [tutorial](contextforge-tutorial-hands-on.md), and it stays one application |
| The payroll service | Its audience and its permissions. Where the actor asks nobody, the service asks AuthZEN for itself, as this application, scoped to it |

A payroll demonstration therefore has three applications: the assistant's,
the downstream delegation actor's and the payroll service's. A grouping on the console would
only be a view of them.

### agentgateway

It does the whole flow itself. In its `mcp` configuration:

- `jwtAuth` with `mode: strict`, the issuer of the agent's tokens, the
  gateway's audience and that issuer's `jwks_uri`, and with
  `preserveToken: true`. The issuer is the realm's, or a Resource
  Authorization Server's where the gateway is mapped to one and the agent
  redeems an identity assertion there, as the
  [tutorial](agentgateway-tutorial-hands-on.md) does. agentgateway
  otherwise takes the token off the request before it asks for the decision,
  and the realm would not know who is calling. An agent whose token is bound
  to a key sends it as `Authorization: DPoP`, and agentgateway looks for
  `Bearer` alone. Name both in `location`:
  `expression: request.headers["authorization"].regexReplace("(?i)^(bearer|dpop) +", "")`;
- `extAuthz` with the realm's address, `protocol: grpc` and
  `failureMode: deny`, which is
  [Envoy external authorization](external-authorization.md#agentgateway).
  `backendTLS` carries the client certificate the realm knows the gateway by.
  The rules that say which tool is which operation are on the gateway's API in
  the realm, and there is nothing about them in the gateway;
- `backendAuth.oauthTokenExchange` for each tool server, with that server's
  audience and scope, and `cache.maxEntries: 0`, so that no exchanged token
  outlives its call. External authorization answers yes or no and exchanges
  nothing, so
  [the exchange works beside it](external-authorization.md#with-token-exchange);
- `failureMode: failClosed`;
- an entry of `endpoints` for each tool server, so that each has a path of its
  own and an agent uses the token it holds for that one.

**When an agent must not see the tools it may not call**, add one
[AuthZEN](authzen.md) question for the list. External authorization permits a
list or refuses it, and does not shorten it. Then `extAuthz` has two entries
under `conditional`: one with the condition `mcp.methodName == "tools/list"`,
which asks `/access/v1/evaluations` about every tool at once, and after it the
entry above, with no condition, for everything else. `mcpAuthorization` rules
show each tool that the answer permits. The gateway then has the names of the
tools in its own configuration, and a new tool stays hidden until it is there.

It refuses a whole JWK Set for one key of a type it does not know. In a realm
it reads keys from, set
[`keys.signingAlgorithms`](configuration.md) to `RS256,ES384`.

### ToolHive

Its Virtual MCP Server is one program and one configuration file.
[`tests/agent-gateways/toolhive.yaml`](https://github.com/rcbj/iya-sts/blob/develop/tests/agent-gateways/toolhive.yaml)
is the file the tests fill in.

- In `incomingAuth`, set `type: oidc` with the realm's issuer and the
  gateway's audience.
- In `outgoingAuth`, give each tool server `type: token_exchange` with the
  realm's token endpoint, the server's audience and
  `subjectTokenType: access_token`. It authenticates with
  `client_secret_basic`, so set that on the gateway's client.
- Run one for each tool server. The realm holds an agent's token to the first
  audience it is exchanged for, and one virtual server over two tool servers
  would exchange one token for both.
- Its image has no shell, and it reads its file only when it starts.
- Give the realm
  [`keys.signingAlgorithms`](configuration.md) of `RS256,ES256`, as tested.

It asks no AuthZEN decision point, so the tool has to. It takes a token as
`Authorization: Bearer` and checks no proof of a key. It was not tested in
front of a model provider or of another agent.

### ContextForge

Two films show ContextForge registered as an agent of the realm, sending a
token about itself as the actor token in each exchange. Each agent is on an
[agent host](agents.md#agent-hosts) of its own, and the host names the
agent's application.

[Iya-STS and ContextForge as an agent: an AI agent's delegation, call by call](https://www.youtube.com/watch?v=r1MwDgkMCbI)
(29 min 9 s) follows one run. Alice asks her assistant to summarize this
week's payroll exceptions, then to pay a bill from Acme. Each call that makes that happen is a step on one
large sequence diagram, with every token decoded beside it: her sign-in, the
identity assertion and its redemption, the token exchanges, the AuthZEN
decisions, her approval of the payment, and her taking the delegation back.
Iya-STS runs in product mode.

{% include video.html file="iya-sts-contextforge-as-agent-diagram-film-v2.mp4" length="29 min 9 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=r1MwDgkMCbI)

[Iya-STS and ContextForge, hands-on tutorial: the gateway registered as an agent](https://www.youtube.com/watch?v=bR_AA0ikItY)
(42 min 31 s) is the same story on the screens of the people in it: the
administrator's setup, Alice, Dana and ContextForge's own pages, in product
mode. [Try the ContextForge tutorial yourself](contextforge-tutorial-hands-on.md)
takes you through it on your own machine.

{% include video.html file="iya-sts-contextforge-as-agent-tutorial-v4.mp4" length="42 min 31 s" %}
[Watch on YouTube](https://www.youtube.com/watch?v=bR_AA0ikItY)

Both films, with their chapters, are on
[Iya-STS and ContextForge, in two videos](contextforge-videos.md). How they
were made is on
[How the videos are made](how-the-videos-are-made.md#contextforge-diagram-video).

- Add the realm as an SSO provider with `trusted_for_api_auth` and the
  gateway's audience as `api_audience`, and set
  `SSO_API_TOKEN_AUTH_ENABLED=true` and `MCP_REQUIRE_AUTH=true`. It knows a
  person by an address, and an agent's token carries none but the person's
  name in `username`. Set `email_claim` to `username` in the provider's
  `provider_metadata`, for people whose user names are addresses. It
  identifies every caller by that name, so an
  [agent that runs with nobody present](agent-delegation.md#an-agent-that-runs-with-nobody-present),
  whose token has none, is not let in: it is answered 401.
- Register each tool server with `oauth_config` set to
  `grant_type: token-exchange`, the realm's token endpoint, the server's
  audience as `target_audience`, `subject_token_type` set to the access
  token type, and `actor_token_source: client_credentials`.
- **Register ContextForge as an [agent](agents.md) too.** Make its
  [host](agents.md#agent-hosts) first, *Gateway server* in the films, and
  set ContextForge's application on the host. The agent names that host and
  has no client or credential of its own: it acts as the host's
  application. An agent given a client of its own uses that application
  instead of the host's. Give ContextForge's client the
  `client_credentials` grant. With
  `actor_token_source` set, ContextForge first gets a token about itself
  with client credentials, at the same token endpoint, and sends it as the
  actor token beside the agent's token. The realm names ContextForge's
  agent in the new token's `act`, acting for the calling agent, and decides
  the exchange on a delegation the calling agent hands ContextForge below
  the person's ([a downstream delegation actor also registered as an agent](#a-downstream-delegation-actor-also-registered-as-an-agent)).
  The calling agent's application names ContextForge's client in
  `oauthDownstreamDelegationActor` and in `appAllowedToDelegateTo`, and the
  person's delegation lets the agent pass it on to ContextForge, with two
  agents in a row. ContextForge can also be run as an application only,
  without the actor token, and its exchanges are still decided; registering
  it as an agent is the semantically accurate way, because every party that
  acted is named in the token and in the audit trail.
- List the addresses it may dial inside your network in
  `SSRF_ALLOWED_NETWORKS`, rather than turning that protection off.
- To put it in front of another agent, set `AUTH_HEADER_NAME` to a header of
  its own, with `ENABLE_HEADER_PASSTHROUGH` and
  `ENABLE_SENSITIVE_HEADER_PASSTHROUGH`, and give the agent
  `passthrough_headers: ["Authorization"]`. A caller sends the gateway's token
  in the header you named and the other agent's in `Authorization`. For a tool
  it sends the gateway's token in both.

It keeps an exchanged token until the token expires, for the inbound token it
came from, and calls with it without asking the realm again.

It asks no AuthZEN decision point, so the tool has to. **Its catalog is shared
by its callers**: it is filled by one caller's refresh and shows what the realm
let that caller see. A tool another caller may not use can be listed to them,
and is refused when they call it.

Its plugins can ask instead: an external plugin on its `tool_pre_invoke` hook
can call the realm's AuthZEN endpoint before each call, so the tool no longer
has to. [The decision at ContextForge](contextforge-tutorial-hands-on.md#design-note-the-decision-at-contextforge)
outlines it.

**Give every person one role, once.** Name a role in the provider's
`provider_metadata` as `default_role`, and ContextForge gives it to each
person the realm signs in on their first call, so nobody is set up in
ContextForge one by one. The tutorial's role, `agent-caller`, holds
`gateways.read`, `gateways.update`, `servers.read`, `servers.use`,
`tools.read` and `tools.execute`.

#### Run the ContextForge tutorial yourself

The ContextForge tutorial can be tried by hand too, in product mode, as in
the film
[Iya-STS and ContextForge, hands-on tutorial: the gateway registered as an agent](https://www.youtube.com/watch?v=bR_AA0ikItY).
From the top of the checkout:

```bash
tests/agent-gateways/contextforge-demo.sh up      # build, start, set up
tests/agent-gateways/contextforge-demo.sh status  # what runs, and the URLs
tests/agent-gateways/contextforge-demo.sh down    # remove all of it
```

`up` starts Iya-STS (with postgres) in product mode, ContextForge 1.1.3,
Mailpit and the companion, and sets up the realm and ContextForge as the
film's administrator did, with ContextForge registered as an agent and
sending an actor token. It prints each person's user name, password and
authenticator-app secret, all generated by that `up` and deleted by `down`.
[Try the ContextForge tutorial yourself](contextforge-tutorial-hands-on.md)
takes you through the story: Alice delegates, the assistant hands
ContextForge part of her delegation, the assistant reads through ContextForge
with an identity assertion, she revokes, and a payment waits
until she approves it. The defaults are 8081 for the service, 9900 for the
assistant's page, 9700 for the companion, 8025 for Mailpit and 4444 for
ContextForge, each published on `127.0.0.1`; the script's header lists the
settings that change them.
