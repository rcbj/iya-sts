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
  a refusal under either setting.
- Leave the path as the client sent it, or let the gateway normalize it
  before the check, so that both see the same one.

## The token

The request needs an access token of the realm in `Authorization`, addressed
to the MCP server's application. It is verified as a resource server verifies
one, and its standing is asked for each request: a revoked token, delegation
or session stops the next one.

**External authorization does not exchange the token.** The gateway passes the
request on as it received it, so the MCP server receives the agent's own
token. That token must have the MCP server's audience, one of its
application's `oauthAudience`, and not the gateway's. Two things follow:

- The agent needs a token for each MCP server.
- The MCP server must still verify the token, and must accept no other
  audience.

Use [the AuthZEN form with token exchange](agent-gateways.md#agentgateway)
instead when the agent should hold one token for the gateway, when a tool
should get a token that names the gateway in its chain, or when the agent must
not hold a token that a tool accepts.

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
  another method or URL;
- where a rule reads the body: a body that is missing, cut short, compressed
  or not UTF-8, one with the same member twice, a batch, and anything that is
  not one JSON-RPC message.

Each of these could be read one way here and another way by the server.

## A call that needs an approval

When the policy or the delegation asks for [a person's
approval](agent-approvals.md), the answer is a refusal that says so:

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
   entry, and every other argument is in `details`:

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

For a rule without `rpc`, the action and the resource are compared, and the
body is not.

An agent whose delegation asks for an approval of everything has no token to
open an MCP session with. Use an approval by
[risk](agent-governance.md#what-an-agent-may-do-alone), or a delegation for
reading and another for the calls that need an approval.

## Answers

| Status | `error` | When |
|---|---|---|
| 401 | `token_required` | no access token |
| 401 | `invalid_token` | the token is not good for this application, or no longer stands |
| 403 | `access_denied` | the policy or the delegation refused it, or an approval was used |
| 403 | `approval_required` | a person has to approve it first |
| 403 | `request_refused` | no rule is for it, or it could be read in two ways |
| 503 | `temporarily_unavailable` | it could not be established; try again |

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

[AuthZEN](authzen.md) · [Agent gateways](agent-gateways.md) ·
[Agent delegation](agent-delegation.md) ·
[Agent approvals](agent-approvals.md) · [Policies](policies.md) ·
[Listeners](listeners.md)
