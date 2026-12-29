---
title: "Agent gateways"
---

# Agent gateways

> **Draft for 1.3.0**, which is not released yet, so details can still change.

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

The gateway is an application in the realm, and not an agent. It acts for
the agent that called it, which the person delegated to. The application of
that agent's client names the gateway's client in `oauthAgentGateway`. The
gateway may then exchange the agent's token when the token is addressed to the
gateway itself: its `aud` names the gateway's client, the gateway client's
application or one of that application's `oauthAudience` values. A token
addressed to another gateway, even one listed beside it, is refused. The
exchange is decided
as the agent's, on the person's delegation, with the agent's
[host](agents.md#agent-hosts). The token it gets names the person in `sub`
and, in `act`, the gateway acting for the agent. A client the agent's
application does not name is refused (`STS-AGENT-0110`).

The gateway speaks the
[Model Context Protocol](https://modelcontextprotocol.io/specification/2025-11-25)
as JSON-RPC 2.0. A tool is not a URL path and a verb. The methods that
matter here are `tools/list` and `tools/call`. `tools/list` returns each
tool's name and the JSON Schema of its arguments. `tools/call` sends
that name and those arguments. The tool server publishes the schema.
This service does not.

## A worked example

Alice's assistant may read payroll. Paying somebody needs her approval.

| Step | What happens | If it fails |
|---|---|---|
| 1 | An administrator registers the agent, with Alice as owner and sponsor, and [activates it](agents.md#lifecycle) | A pending agent gets nothing |
| 2 | The agent's OAuth client is recorded as its credential, and the host it runs on as its host | An unknown host is refused |
| 3 | Alice [delegates](agent-delegation.md) `payroll.read` and `payroll.pay` for the payroll audience, with an end date and `approval` set to `ciba` | A scope she does not hold is refused |
| 4 | The gateway opens an [execution session](agent-tokens.md#execution-sessions) | A session is not a permission |
| 5 | The agent asks to pay, and is told that [a person has to approve it](agents.md#why-it-was-decided). The agent asks the realm for a token for that one payment, and Alice [approves](agent-approvals.md) it in the user portal | Without her answer, no token |
| 6 | The gateway [exchanges](agent-tokens.md#token-exchange) the agent's token for one the payroll tool accepts, on Alice's delegation to the agent | Another tool refuses it |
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

## Tested gateways

Four gateways are run in front of tools, unmodified, with a realm of this
service issuing every token and making every decision. These are the versions
that are tested:

| Gateway | Version | Who gets in | Where the tool's token comes from | Who asks for the decision |
|---|---|---|---|---|
| [agentgateway](https://agentgateway.dev) | 1.8.1 | a token of the realm, addressed to the gateway | token exchange, for each call | the gateway |
| [ContextForge](https://ibm.github.io/mcp-context-forge/) | 1.1.3 | a token of the realm, addressed to the gateway | token exchange, kept until the token expires | the tool |
| [Bifrost](https://docs.getbifrost.ai) (open source) | 2.9.2 | a virtual key of Bifrost's | the person signs in at the realm for each tool server | the tool |
| [Obot](https://docs.obot.ai) | 0.30.0 | an agent key of Obot's | one person signs in at the realm for each tool server | the tool |

With all four:

- a tool is listed, and called, only when the realm says so, and those are two
  questions;
- the tool receives a token with itself as the only audience, never the
  person's token, the gateway's, or a key;
- a hold on the agent's host, or a revoked delegation, stops the next call;
- when the realm cannot be reached, nothing runs.

**A person's approval belongs to the agent's delegation, not to the
gateway.** The agent asks for it: it asks the realm for a token that carries
the one transaction, and calls through the gateway with that token once the
person has approved ([Agent approvals](agent-approvals.md#through-a-gateway)).
The gateway then makes its ordinary exchange. Over agentgateway the assistant
asks for an identity assertion that carries the transaction, and redeems it at
the Resource Authorization Server.

A gateway can also ask for the approval itself, as an option: it names the
transaction in its own token exchange, the person is asked there, and it
makes the call once they have approved. None of the four does that. The
agent lab's own gateway in the test companion can, with
`gateway.approvals` set to `gateway`; it is off by default.

**A gateway that asks by [external
authorization](external-authorization.md) instead can.** Iya-STS then asks the
person itself, and the agent sends
[the same call again](external-authorization.md#a-call-that-waits). That was
tested with agentgateway and Envoy, with an agent that speaks MCP 2026-07-28
and holds its own token for the tool server.

Three of them also stand in front of other agents, and all four in front of a
model provider. What each does there, as tested:

| Gateway | Model provider | Who may use the model | Another agent, over A2A | Checks the token for that agent |
|---|---|---|---|---|
| agentgateway | yes, with its own key for the provider | a token of the realm | yes | yes, before the message goes on |
| ContextForge | yes, with its own key for the provider | a token of the realm | yes, with `AUTH_HEADER_NAME` set | no, the agent has to |
| Bifrost (open source) | yes, with its own key for the provider | a virtual key of Bifrost's | yes | no, the agent has to |
| Obot | yes, with its own key for the provider | an agent key of Obot's | no | |

The provider receives the gateway's key and nothing of the person's.

**Have the tool introspect the token it receives, on every call.** Three of
the four keep a token for some time. Introspection is what makes a hold or a
revocation take effect at once.

**At the model there is nobody to introspect.** None of the four asks the realm
again before it passes a request to the model provider. An agent whose
delegation is suspended, or that is held, is refused at the next tool call and
can still ask the model with what it has: a token until it expires, a
gateway's own key until it is taken away. Keep the gateway's tokens short,
and take the key away too. As they are set up here, none of the four receives
[Shared Signals](agents.md#telling-others-shared-signals) that would tell it.

**After a stop, two of the four want the person back.** When the delegation is
resumed or the hold lifted, an agent that calls through agentgateway or ContextForge works
again by itself. Obot has by then dropped the person's authorization and asks
them to sign in again. **Bifrost keeps the token the realm ended and lists it as
active**, and its `connect` tool answers that it is already connected. Its
administrator starts the sign-in with `POST /api/mcp/sessions/{id}/reauth`, and
the person follows the link in the answer.

### A back end that takes no token

A back end that is older than OAuth2 may take only a SAML assertion or a
Kerberos ticket. **Put a bridge in front of it**: a tool server of its own,
which is also an agent, with a [delegation](agent-delegation.md) passed on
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
agent to that part depends on the gateway in front of the tools:

- **With agentgateway and ContextForge** the tool's token names the person and
  every agent of the chain. The second agent is refused what it was not
  handed, and revoking the person's delegation ends the hand-off with it.
- **With Bifrost and Obot**, set up as [below](#bifrost), the gateway carries
  only model traffic. Each agent calls the tool servers itself, with a token
  of its own that names the person and every agent of the chain, so the
  second agent is held to its part in the same way. Neither gateway can carry
  those tool calls in its place: it does not accept a token of the Resource
  Authorization Server at its gate, and does not exchange one.

An exchanging gateway adds no agent to the chain. It is an application named
in `oauthAgentGateway`, and the depth of a delegation counts agents only. A
person who lets an assistant ask one other agent needs a delegation of two
agents in a row, which [`agents.personDelegationDepth`](configuration.md)
allows unless it was lowered.

### An agent of another organization

An outside agent [redeems an assertion](agent-tokens.md#a-person-from-an-outside-identity-provider) of its own issuer for
a token of the realm's, bound to a key the agent holds. It needs a gateway that
takes a token of the realm's, so agentgateway or ContextForge.

**Have the key checked.** agentgateway checks no key itself. With the
[set-up below](#agentgateway), Iya-STS checks it for agentgateway: a token bound
to a key is refused without a fresh proof of that key. ContextForge lets such a
token in without one, so there a copied token works for whoever has it until it
expires or the realm refuses it. Keep the lifetime of these tokens short.

### What every gateway needs in the realm

1. An [application](applications.md) for the gateway with a client secret and
   the token-exchange grant. **Do not give it the `refresh_token` grant.**
2. The gateway's client in `oauthAgentGateway` on the application of each
   agent's client that calls through it. The gateway's audience, the address
   the agent's tokens for it are issued for, goes in `oauthAudience` on the
   gateway client's own application. A client listed only in
   `appAllowedToDelegateTo`, where the agent's client may get a token for, is
   no gateway because of it.
3. An application for each tool server, with its own `oauthAudience`.
4. The person's [delegation](agent-delegation.md) to the agent lists the tool
   servers' audiences, the resources and the operations, one of which is the
   operation a listing asks for. Give each operation the agent runs alone a
   [class](agent-governance.md#what-an-agent-may-do-alone): one the realm gave no
   class needs a person's approval every time. Nobody delegates to the
   gateway.
5. Whoever asks for the decision, the gateway or the tool, as an
   [AuthZEN caller](authzen.md) scoped to the gateway's application.
6. The service's Root certificate, where the gateway reads its trusted
   authorities. Never turn verification off.

**An agent needs one token of its own for each tool server** it reaches
through a gateway that exchanges tokens. This service holds a token to the first audience it was
exchanged for, and refuses to exchange it for another. A gateway that opens
several tool servers for one inbound token gets a token for the first, and is
refused for the rest.

### Why the applications stay separate

The assistant in the worked example uses two applications.

The application the person signs in to has the authorization-code grant
and a redirect URI. It holds that person's session. The agent's client
has the token-exchange grant. It is the credential recorded on the agent,
and it is who asks for the next token. They stay two. One client would
let the browser client exchange tokens for tools, and would record the
sign-in client as the agent's credential.

A gateway adds three records, for three roles. This service asks for the
split. The tested gateways use the same three. They do not add another.

| Record | What it is |
|---|---|
| The gateway's audience | The application the inbound token is addressed to |
| The gateway's client | Named in `oauthAgentGateway` on the agent's client. It exchanges that token for one addressed to a tool. It is not given `refresh_token` |
| The decision caller | By default a client certificate in `authzen-peps`, scoped to the gateway's application. A caller that authenticates with a token is a third application, with `client_credentials` and the evaluate permission, and it is not the client that exchanges tokens |

The tool server is a further application, with its own audience. A
payroll demonstration therefore shows the person's sign-in application,
the agent's client, the three gateway records, and the payroll
application.

A grouping on the console would only be a view of those records.
Collapsing them into one application would mix who a token is for, who
asks for the next token, and who may ask for a decision.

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

### ContextForge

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
  audience as `target_audience`, and `subject_token_type` set to the access
  token type.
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

### Bifrost

- Register each tool server with `auth_type: per_user_oauth`,
  `per_user_discovery: true` and the gateway's client in `oauth_config`. Its
  callback is `/api/oauth/callback`.
- List the hosts of the realm and the tool servers in
  `mcp_oauth_private_allowlist` when they are inside your network.
- Set each tool server's `oauthAudience` to the server's address. Bifrost asks
  for a token by that address (RFC 8707).
- **Behind a proxy that ends TLS**, set `mcp_external_client_url` to the https
  address people use, and register the callback at that address. Product mode
  sends no answer to an `http` address. Bifrost sends the browser on from its
  callback to an `http` address of the same host, whatever
  `X-Forwarded-Proto` says, so let the proxy correct the `Location` header. In
  nginx that is `proxy_redirect http://$http_host/ https://$http_host/;`.

**Bifrost's open-source edition has no token exchange of its own**, and it
does not accept a token of the payroll Resource Authorization Server at its
gate. The settings above make Bifrost sign a person in at the realm with the
gateway's client, so the tool's token is the gateway's client's and does not
name the agent that called Bifrost, which Bifrost knows only by its virtual
key. To keep the agent named in every tool's token, set Bifrost up for the
agent's model traffic only:

- Give the agent a virtual key of Bifrost's, and give Bifrost the model
  provider's key. The provider receives Bifrost's key and nothing of the
  person's.
- The agent calls each tool server itself, with its own token for that
  server, redeemed at the Resource Authorization Server and bound to the
  agent's key, as over agentgateway.
- The person delegates to the agent alone. Bifrost is an application, and
  nobody delegates to it.

### Obot

- Register each tool server as a remote catalog entry that requires static
  OAuth, with the gateway's client as its credentials. Its callback is
  `/oauth/mcp/callback`.
- Add `offline_access` to `oauthAllowedScope` of the gateway's application,
  beside the scopes of the tools. Obot always asks for it, and product mode
  refuses the sign-in with `invalid_scope` when it is not listed. Without the
  `refresh_token` grant it still gets no refresh token.
- **Behind a proxy that ends TLS**, set `OBOT_SERVER_HOSTNAME` to the https
  address people use, and register the callback at that address.
- Set each tool server's `oauthAudience` to the server's address.
- Put the entries in a vMCP whose profile names the agent, and authorize each
  component. The person who signs in then is the person every call is made for.

Obot sends the token it stored on its server for each tool server, the same
one whoever calls, and that token does not name the agent that called Obot.
Obot does not accept a token of the payroll Resource Authorization Server at
its gate, and does not exchange one. To keep the agent named in every tool's
token, set it up as Bifrost is above: for the agent's model traffic only, with
the agent calling the tool servers itself, and with the person delegating to
the agent alone. Obot can also have each person sign in for
themselves, through its own approval pages; that is not tested. It needs a
Docker or Kubernetes endpoint to start, even when every tool server is remote.
