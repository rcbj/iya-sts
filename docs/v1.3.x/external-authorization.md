---
title: "Envoy external authorization"
---

# Envoy external authorization

A gateway can ask Iya-STS about each request it receives, in the form that
[Envoy](https://www.envoyproxy.io) defined and other gateways speak too: the
gRPC method `envoy.service.auth.v3.Authorization/Check`. The gateway needs a
few lines of configuration and no code.

It is a thin layer over [AuthZEN](authzen.md). Iya-STS reads the HTTP request
in the check, turns it into one AuthZEN question, and answers with the
decision of the realm's [XACML policy](policies.md). An
[agent's delegation](agent-delegation.md) is asked as well, and each decision
is in the audit log as any other. **The layer itself permits nothing.**

**It is off by default.** Turn it on for a realm with `authzen.extAuthz`.

## Setting it up for an MCP server

You need an application for the MCP server and one for the gateway. The
example names them `files-mcp` and `edge-gateway`, in the realm `acme`.

1. Set `authzen.extAuthz` to `true` in the realm.
2. **The MCP server** is an [application](applications.md) with its own
   `oauthAudience`. On its page, under *Fine-grained authorization*, use
   **Add the rules of an MCP server** and enter the server's path, or:

   ```
   POST /realm/acme/admin-api/applications/add-mcp-gateway-rules
   {"application": "files-mcp", "path": "/mcp"}
   ```

   All of the rules are added or none. When other requests change the same
   application at that moment, the answer can be an error that says so, or a
   503. Nothing was added then; send it again. Requests for one application are
   done one after the other, so an answer can take up to 15 seconds longer.

3. **The policy.** Create one from the template *MCP server behind a gateway*
   and name the tools that may be called:

   ```
   POST /realm/acme/admin-api/xacml/create-from-template
   {"template": "mcp-server", "name": "files-policy",
    "p_application": "files-mcp", "p_tools": "search,read_file"}
   ```

   It decides once it is part of the realm's policy. Reference it from the
   [root policy](policies.md), or make it the root where there is no other.
4. **The gateway** is an application too. Add it to the `authzen-peps` group,
   set `appAuthzenApplication` to `files-mcp`, and issue its TLS client
   certificate on the application's *Credentials* tab.
5. Configure the gateway with that certificate and the service's Root
   certificate, as below.

The gateway sends nothing that says which realm it means. **The realm is the
one that issued the client certificate.** A
[listener of the realm's own](listeners.md) also says it, and a gateway that
can put a prefix before the method's path may use
`/realm/acme/envoy.service.auth.v3.Authorization/Check`. With none of them,
the default realm answers.

This is the set-up where the MCP server receives the agent's own token. A
gateway that exchanges the token for the server is set up a little
differently: see [With token exchange](#with-token-exchange).

### Envoy

Tested with Envoy 1.40.2. The filter goes before the router:

```yaml
http_filters:
- name: envoy.filters.http.ext_authz
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    transport_api_version: V3
    failure_mode_allow: false
    grpc_service:
      envoy_grpc: { cluster_name: iya-sts, authority: "sts.example.com" }
      timeout: 5s
    with_request_body:
      max_request_bytes: 65536
      allow_partial_message: false
      pack_as_bytes: true
```

and the cluster it names:

```yaml
clusters:
- name: iya-sts
  type: STRICT_DNS
  typed_extension_protocol_options:
    envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
      "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
      explicit_http_config: { http2_protocol_options: {} }
  load_assignment:
    cluster_name: iya-sts
    endpoints:
    - lb_endpoints:
      - endpoint:
          address:
            socket_address: { address: sts.example.com, port_value: 443 }
  transport_socket:
    name: envoy.transport_sockets.tls
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
      sni: sts.example.com
      common_tls_context:
        alpn_protocols: ["h2"]
        tls_params: { tls_maximum_protocol_version: TLSv1_3 }
        tls_certificates:
        - certificate_chain: { filename: /etc/envoy/gateway.crt }
          private_key: { filename: /etc/envoy/gateway.key }
        validation_context:
          trusted_ca: { filename: /etc/envoy/iya-sts-root.pem }
          match_typed_subject_alt_names:
          - san_type: DNS
            matcher: { exact: sts.example.com }
```

### agentgateway

Tested with agentgateway 1.8.1. The MCP server is an ordinary `host` back end
here, because the policy is Iya-STS's:

```yaml
binds:
- port: 3000
  listeners:
  - routes:
    - policies:
        extAuthz:
          host: "sts.example.com:443"
          policies:
            backendTLS:
              root: /etc/agentgateway/iya-sts-root.pem
              cert: /etc/agentgateway/gateway.crt
              key: /etc/agentgateway/gateway.key
          protocol:
            grpc: {}
          failureMode: deny
          includeRequestBody:
            maxRequestBytes: 65536
            packAsBytes: true
      backends:
      - host: "files.internal:8080"
```

If the gateway reaches Iya-STS at another address than its public one, name
the public one in `policies`, beside `backendTLS`:

```yaml
            requestHeaderModifier:
              set:
                host: "sts.example.com"
            backendTLS:
              hostname: "sts.example.com"
```

**Do not set `cache`.** A kept answer outlives a revocation, and would let an
approved call through again.

### What the gateway must be told

- **Iya-STS's own address**, with its port if it is not 443. A token is good
  only at the address in its `iss`. Where
  [`global.publicBaseUrl`](configuration.md) is set, that is the address, and
  otherwise it is the one the gateway's request names. Envoy sends the name of
  the cluster unless `authority` says otherwise, and every token is then
  refused as `invalid_token`.
- **TLS 1.3.** Iya-STS accepts nothing older unless it is configured to, and
  Envoy offers TLS 1.2 at most unless `tls_maximum_protocol_version` is set.
- **Send the body, as bytes** (`pack_as_bytes`, `packAsBytes`), and refuse a
  body that is over the limit instead of sending a part of it. Without the
  body Iya-STS cannot know which tool a request calls, and refuses it.
- **Refuse when it cannot ask** (`failure_mode_allow: false`,
  `failureMode: deny`). The opposite setting lets every request through
  while Iya-STS cannot be reached. **A realm where `authzen.extAuthz` is off
  counts as that too**, and so does a gateway whose certificate has expired or
  was revoked. A problem with the request itself, such as a missing token, is
  a refusal under either setting, and so is a fault inside Iya-STS while it
  answers a check.
- Leave the path as the client sent it, or let the gateway normalize it
  before the check, so that both see the same one.

## The token

The request needs an access token of the realm in `Authorization`, addressed
to the application that has the rules: the MCP server's, or the gateway's
[with token exchange](#with-token-exchange). It is verified as a resource
server verifies one, and its standing is asked for each request: a revoked
token, delegation or session stops the next one.

**External authorization does not exchange the token.** It answers yes or no.
A gateway that does nothing more passes the request on as it received it, so
the MCP server receives the agent's own token. That token must have the MCP
server's audience, one of its application's `oauthAudience`, and not the
gateway's. Two things follow:

- The agent needs a token for each MCP server.
- The MCP server must still verify the token, and must accept no other
  audience.

**A gateway can do both: ask here, and exchange the token itself**, as the
agent's [downstream delegation actor](downstream-delegation-actors.md). Use
that when a tool should get a token that names the gateway in its chain, or
when the agent must not hold a token that a tool accepts.

### With token exchange

The agent sends a token addressed to the gateway. The gateway asks Iya-STS
about the request, and after a yes it exchanges the token (RFC 8693) for one
whose only audience is the MCP server. Tested with agentgateway 1.8.1.

The token is addressed to the gateway here, so the gateway's application is
what the realm is asked about. The gateway is the downstream delegation actor,
registered here as an application, not an agent: its exchange is decided on
the agent's delegation.

**The question is about the token's current actor**, the outermost `act`
(RFC 8693 section 4.1). Where that actor is the token's own client and the
token has a top-level `actor` claim, the question is about the agent `actor`
names, and the client must be that agent's own or a downstream delegation
actor its application names in `oauthDownstreamDelegationActor`. Otherwise the
request is denied.
A nested `act` is never the subject. See
[Which agent a decision is about](agent-authorization.md#which-agent-a-decision-is-about). Beside [what every downstream delegation actor needs](downstream-delegation-actors.md#what-every-downstream-delegation-actor-needs-in-the-realm):

- **Put the rules on the application whose `oauthAudience` is the gateway's
  audience**, not on the MCP server's. Name that application in the
  `appAuthzenApplication` of the application that asks.
- **Write one rule for each tool**, with the operation and the resource that
  the agents' [delegations](agent-delegation.md) name, and a rule for
  `initialize`, `notifications/initialized`, `ping` and `tools/list`:

  ```json
  {"path": "/payroll/mcp", "method": "POST", "rpc": "tools/call",
   "tool": "summary", "action": "read", "type": "tool",
   "id": "https://payroll.example.com/tools/summary"}
  ```

In agentgateway, both are policies of `mcp`:

```yaml
gateways:
  default:
    port: 3000
mcp:
  gateways: default
  statefulMode: stateless
  prefixMode: never
  failureMode: failClosed
  policies:
    jwtAuth:
      mode: strict
      issuer: "https://sts.example.com/realm/acme"
      audiences: ["https://gateway.example.com"]
      jwks:
        url: "https://sts.example.com/realm/acme/oauth2/jwks"
      preserveToken: true
    extAuthz:
      host: "sts.example.com:443"
      policies:
        backendTLS:
          root: /etc/agentgateway/iya-sts-root.pem
          cert: /etc/agentgateway/gateway.crt
          key: /etc/agentgateway/gateway.key
      protocol:
        grpc: {}
      failureMode: deny
      includeRequestBody:
        maxRequestBytes: 65536
        packAsBytes: true
  endpoints:
  - path: /payroll/mcp
    targets:
    - name: payroll
      mcp:
        host: "https://payroll.example.com/mcp"
      policies:
        backendAuth:
          oauthTokenExchange:
            host: "sts.example.com:443"
            path: /realm/acme/oauth2/token
            policies:
              backendTLS:
                root: /etc/agentgateway/iya-sts-root.pem
            subjectToken:
              source:
                expression: "jwt.rawToken.unredacted()"
            clientAuth:
              method: clientSecretPost
              clientId: edge-gateway-exchange
              clientSecret:
                file: /etc/agentgateway/client-secret
            audiences: ["https://payroll.example.com"]
            scopes: ["payroll.read"]
            cache:
              maxEntries: 0
```

- **`preserveToken: true` is needed.** agentgateway takes the token out of the
  request once `jwtAuth` has verified it. Iya-STS then sees no token, and
  refuses every request with `token_required`.
- **`cache.maxEntries: 0`** makes agentgateway exchange the token for each
  call. A token it kept would go on working at the tool after the delegation
  was revoked, unless the tool
  [introspects](oauth-oidc.md#introspection-and-revocation) it.
- **The realm's keys are fetched over TLS**, and `jwks` has no root of its own
  here. Start agentgateway with the environment variable `SSL_CERT_FILE`
  naming the service's Root certificate.
- It refuses a whole JWK Set for one key of a type it does not know. Set
  [`keys.signingAlgorithms`](configuration.md) in the realm to algorithms it
  does know, such as `RS256,ES384`.

**The list shows a tool that the agent may not call**, and the call is
refused. agentgateway can shorten the list when it asks by
[AuthZEN](downstream-delegation-actors.md#agentgateway) instead.

[A call that needs an approval](#a-call-that-needs-an-approval) is tested
where the agent's own token goes to the MCP server. It is not tested together
with an exchange.

**A token bound to a key needs its proof.** A DPoP proof is checked against
the method and the URL the gateway reports. It is accepted once here, and is
not spent for the MCP server, which checks it again. A token bound to a client
certificate needs the gateway to pass that certificate on
(`include_peer_certificate` in Envoy).

## Gateway rules

A rule says which question a request is. It is one JSON object, one value of
`appExtAuthzRule` on the application:

```json
{"path": "/invoices/{id}", "method": "GET",
 "action": "invoice.read", "type": "invoice", "id": "{id}"}
```

| Member | Meaning |
|---|---|
| `path` | The path. `{name}` is one segment, and `**` at the end is one or more |
| `method` | The HTTP method |
| `rpc` | The request is one JSON-RPC message with this method |
| `tool` | With `rpc` `tools/call`: the tool's name. Without it, any tool |
| `query` | `allow`: the request may have a query. The policy does not see it |
| `action` | The action the policy is asked about |
| `type`, `id` | The resource. `id` may repeat a name of the path, or `{tool}` |

**A request that no rule is for is refused**, `initialize` included. The most
specific rule applies, whatever the order. An application has at most 200.

The rules of an MCP server at `/mcp` ask these questions:

| Request | Action | Resource |
|---|---|---|
| `initialize`, the notifications, `ping`, and `GET` and `DELETE` of the session | `mcp.connect` | the application |
| `tools/list` | `mcp.list` | the application |
| `tools/call` | `mcp.call` | the tool's name |

An agent's delegation must allow these operations and resources, so it lists
`mcp.connect`, `mcp.list` and `mcp.call`, the application, and each tool. Give
each of the three a [class](agent-governance.md#what-an-agent-may-do-alone),
or an agent needs an approval for every one of them. For an operation of its
own for one tool, such as `payroll.pay`, add a rule that names that tool.

**`tools/list` is permitted or refused as a whole.** External authorization
cannot shorten the answer, so an agent may see a tool it may not call.

Whoever may change the application may change its rules: a console
administrator, or `/admin-api` with the permission its other fields need. Each
change is in the audit log. If one rule cannot be read, none is used and every
request is refused.

### What is refused before the policy is asked

- a path with an empty or dot segment, or with an escape of a character that
  needs none or that a server may take for a separator, and a request that
  differs from a more specific rule's in letter case only;
- two headers whose names differ in letter case only, and a header that names
  another method or URL, `X-Forwarded-Prefix`, `X-Forwarded-Uri` and
  `X-Forwarded-Method` included;
- an access token in the query or in a form, beside the one in
  `Authorization`. Iya-STS sees a form only when the gateway sends the body;
- where a rule reads the body: a body that is missing, cut short, compressed
  or not UTF-8, one with the same member twice, a batch, and anything that is
  not one JSON-RPC message.

Each of these could be read one way here and another way by the server.

## A call that needs an approval

When the policy or the delegation asks for
[a person's approval](agent-approvals.md), the answer is a refusal that says
so:

```
HTTP/1.1 403 Forbidden
Content-Type: application/json

{"error": "approval_required",
 "message": "A person has to approve this first. ...",
 "approval": {"actions": ["mcp.call"], "identifier": "pay"}}
```

The approval reaches the check **in the access token**:

1. The agent asks the token endpoint for a token for that call, with one
   `authorization_details` entry. It holds the action, the resource and the
   arguments. A payment's `payee`, `amount` and `currency` are members of the
   entry, and every other argument is in `details`. Its `resource` is the
   MCP server application's address, and the token is for that application
   alone ([What the token is for](agent-approvals.md#what-the-token-is-for)):

   ```json
   {"type": "agent_transaction", "transaction_id": "pay-inv-7",
    "actions": ["mcp.call"], "identifier": "pay",
    "payee": "Acme", "amount": "125.00", "currency": "EUR",
    "details": {"invoice": "inv-7"}}
   ```

2. The person sees all of it and approves it, and the agent gets a token that
   carries it.
3. The agent sends the call again with that token.

**That token permits the call once.** The arguments must be exactly the
approved ones: none changed, none missing and none added. A value that is not
text is compared as JSON, and an entry holds up to 10 of them, each up to 256
characters: a call with more cannot be approved this way. The next call with the same token is refused, also
when two arrive at once, or at two nodes. **A yes is spent when it is given**:
if the MCP server then fails, the call needs a new approval.

**An approval is good only under a rule for `tools/call`.** Under any other
rule Iya-STS does not compare what is sent with what the person was shown, so
a request that needs an approval there is refused with `access_denied`, and so
is one that has an approval. Give an operation that needs an approval a tool
of its own.

An agent whose delegation asks for an approval of everything has no token to
open an MCP session with. Use an approval by
[risk](agent-governance.md#what-an-agent-may-do-alone), or a delegation for
reading and another for the calls that need an approval.

### A call that waits

With `authzen.extAuthzHoldCalls` on, the agent does not have to ask for a
token first. It sends the call, the person is asked, and the agent sends the
same call again once they have answered. It is off by default.

**The gateway holds nothing.** It passes on what Iya-STS answers, and needs no
setting for this. The waiting is a retry by the agent's MCP client:

1. The agent calls the tool with its ordinary token, and the policy says that
   a person has to approve that call.
2. Iya-STS makes the request for the approval. The person is told
   [the way they always are](agent-approvals.md), and sees the operation, the
   tool and every argument.
3. The agent gets HTTP 200 with a result that is not the tool's:

   ```json
   {"jsonrpc": "2.0", "id": 7,
    "result": {"resultType": "input_required",
               "requestState": "sts-hold.kR3v..."}}
   ```

   Nothing has reached the MCP server.
4. The client sends the same call again with that `requestState`. While nobody
   has answered, it gets the same answer. Once the person has approved, the
   policy is asked again, and the call goes through, once. If they denied it,
   or it ran out, the answer is 403 `not_approved`.

**This is part of MCP.** The answer is an `InputRequiredResult` of the MCP
specification, version 2026-07-28, *Multi Round-Trip Requests*
(`basic/patterns/mrtr`). That version is the current one and not a draft. The
page relies on these sentences of it:

- "Servers **MUST** include at least one of `inputRequests` or `requestState`
  in every `InputRequiredResult` response." Iya-STS sends `requestState`
  alone: there is no question for the agent.
- Without `inputRequests`, "the client **MAY** retry the original request
  immediately". The specification names no interval, so a client that waits a
  few seconds between two tries is a better one.
- "If an `InputRequiredResult` contains the `requestState` field, the client
  **MUST** echo back the exact value of that field when retrying the original
  request."

**Only a client that says it speaks that version is answered this way.** It
says so twice, in the header `MCP-Protocol-Version` and in the body's `_meta`,
and both have to say `2026-07-28`. Any other client could take the answer for
the tool's result, so it gets `approval_required` as before. So does one whose
gateway drops the header.

What it holds to:

- **The approval is for that call.** The agent, its session, the delegation,
  the token's scopes and audiences, the operation, the tool and the exact
  arguments are what the person approved. Any other call is another request.
- **`requestState` permits nothing.** Iya-STS keeps a hash of it. Somebody who
  has it and is not the agent with the same call gets what a wrong value gets.
- **One call is one request**, however often it is sent and with whatever
  state, also at two nodes. Nobody is told twice. A call that was denied is not
  asked about again while its request is kept.
- **The token does not name the approved operation.** The `operations` claim of
  an agent's token lists what the agent runs without asking. After an approval
  it is the gateway that lets the call through, on Iya-STS's answer, and a
  token the gateway then exchanges has the same list as before. An MCP server
  that reads `operations` as the limit of what may be called refuses the
  approved call. Behind such a gateway, leave that question to the gateway,
  and take calls from the gateway only.
- The [limits on waiting requests](agent-approvals.md) apply.
- The realm's policy and the agent's delegation decide that a call waits, and
  they are asked again when the approval is used. A delegation that was revoked
  meanwhile stops the call.

Give the operation a [class](agent-governance.md#what-an-agent-may-do-alone)
of its own to have only some calls wait: a gateway rule that names the tool
`pay` with the action `payroll.pay`, and `payroll.pay=consequential`. The
agent's token then comes without waiting, and only that tool's calls ask
somebody.

A tool that answers `input_required` itself sends a state of its own. The next
round is then another call for Iya-STS, and needs another approval.

## Answers

| Status | `error` | When |
|---|---|---|
| 401 | `token_required` | no access token |
| 401 | `invalid_token` | the token is not good for this application, or no longer stands |
| 403 | `access_denied` | the policy or the delegation refused it, no rule is for that tool, or an approval was used or does not count here |
| 403 | `approval_required` | a person has to approve it first |
| 403 | `not_approved` | a call that waited was denied, ran out, was used, or is not the one that was approved |
| 403 | `request_refused` | no rule is for it, or it could be read in two ways |
| 429 | `too_many_requests` | the gateway was refused for asking too often; `retry-after` says how many seconds to wait |
| 503 | `temporarily_unavailable` | it could not be established; try again |

A tool that no rule is for is refused in the same words as one the policy
refuses, so an agent does not learn which tools there are that it may not use.
The audit log says which of the two it was.

A yes adds nothing to the request and removes nothing from it. A gateway that
may not ask gets a gRPC error, and never one of these: `UNAUTHENTICATED`,
`PERMISSION_DENIED`, `RESOURCE_EXHAUSTED`, `INVALID_ARGUMENT`, `UNAVAILABLE`,
or `UNIMPLEMENTED` where it is off. The audit log has the reason and an
[error code](error-codes.md) for each refusal.

A gateway for several applications has each of them in
`appAuthzenApplication`, and names the one it asks about in
`context_extensions`, under `application`. It can only choose from its own.
With only one there, it names none.

## Configuration

| Setting | Environment variable | Default | What it does |
|---|---|---|---|
| `authzen.extAuthz` | `STS_AUTHZEN_EXT_AUTHZ` | `false` | The gRPC method answers |
| `authzen.extAuthzHoldCalls` | `STS_AUTHZEN_EXT_AUTHZ_HOLD_CALLS` | `false` | [A call that waits](#a-call-that-waits) |
| `authzen.extAuthzMaxMessageBytes` | `STS_AUTHZEN_EXT_AUTHZ_MAX_MESSAGE_BYTES` | `1048576` | The largest check that is read (4096–5242880). Keep it above the gateway's own limit for the body |

The [AuthZEN settings](authzen.md#configuration) apply too:
`authzen.enabled`, and `authzen.callerAuthentication`, which has to accept a
client certificate.

## Not built

- The HTTP form of external authorization, and the older `v2` method.
- Headers added to a request that is let through.
- A shorter `tools/list` for one agent.
- A check of a response, or of what a tool returns.

## Related

[AuthZEN](authzen.md) · [Downstream delegation actors](downstream-delegation-actors.md) ·
[Agent delegation](agent-delegation.md) ·
[Agent approvals](agent-approvals.md) · [Policies](policies.md) ·
[Listeners](listeners.md)
