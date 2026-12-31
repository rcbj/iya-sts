---
title: "Model Context Protocol (MCP) authorization"
---

# Model Context Protocol (MCP) authorization

> **Draft for 1.3.0**, which is not released yet, so details can still change.

The [Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28)
(MCP) is how an AI application, the MCP client, calls tools on an MCP server.
Its [authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
says how the client gets a token for that server. It is OAuth 2.1 with a few
additions.

**Iya-STS is the identity provider and the authorization server.** It signs
the person in, asks for their consent, and issues a token that is good at one
MCP server. It supports revision **2026-07-28**.

| Role | Who has it |
|---|---|
| Authorization server | **Iya-STS** |
| Identity provider, of the person and, with Enterprise-Managed Authorization, of the company | **Iya-STS** |
| MCP client | The AI application |
| MCP server | The tool. It checks the token itself, with the realm's JWK Set |
| Gateway, if there is one | A product of your choice, which acts as the agent's downstream delegation actor; see [Downstream delegation actors](downstream-delegation-actors.md) |

Iya-STS is not an MCP client or an MCP server. No MCP message passes through
it.

## What happens

1. The MCP client calls the MCP server and gets a `401`. Its
   `WWW-Authenticate` header names the server's metadata document
   ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)).
2. That document names the realm as its authorization server. The client reads
   the realm's own metadata.
3. The client sends the person's browser to the realm, with its `client_id`,
   PKCE and the MCP server's address in `resource`.
4. The person signs in, sees who is asking and where the answer goes, and
   allows it.
5. The client exchanges the code for an access token. The token's `aud` is that
   MCP server and nothing else.

## What is supported

| MCP asks an authorization server for | Iya-STS |
|---|---|
| OAuth 2.1 with PKCE `S256` | Yes. Product mode requires it. In development mode, turn on `oauth2.oauth21` to require it |
| Discovery by RFC 8414 or OpenID Connect | Both, for every realm, in the path forms MCP clients try |
| `iss` in the authorization response (RFC 9207) | Yes, and advertised |
| `resource` (RFC 8707), and tokens for that server only | Yes. See [Name the MCP server](#name-the-mcp-server) |
| Client ID Metadata Documents | Yes, off by default. See [How a client is known](#how-a-client-is-known) |
| Clients registered beforehand | Yes |
| Dynamic Client Registration, which MCP has deprecated | Yes. Closed in product mode unless `oauth2.openRegistration` is on |
| Exact redirect URIs, and refresh tokens that rotate for public clients | Yes, required in product mode |
| The redirect host shown to the person, and a warning for an application on the person's own machine | Yes, on the consent page |
| Asking for more scopes later (step-up) | Yes. The client sends a new authorization request, and the person is asked for what is new |

The [authorization extensions](https://modelcontextprotocol.io/extensions/auth/overview):

| Extension | Iya-STS |
|---|---|
| **Enterprise-Managed Authorization** (`io.modelcontextprotocol/enterprise-managed-authorization`) | Yes, both parts. As the company's identity provider it issues the identity assertion (ID-JAG). As the MCP server's authorization server it redeems one, at a Resource Authorization Server you configure. See [A person from an outside identity provider](agent-tokens.md#a-person-from-an-outside-identity-provider) |
| **OAuth Client Credentials** (`io.modelcontextprotocol/oauth-client-credentials`) | Yes, with `private_key_jwt` or a client secret, for a client you registered or listed. The client needs [a role that has the permission](oauth-oidc.md#permissions-on-another-application-delegated-or-the-applications-own) |

Two more are still experimental in MCP. Iya-STS has what they build on:
[DPoP](oauth-security.md) (RFC 9449), and workload grants from a platform you
register ([Agents from an outside platform](agent-tokens.md#agents-from-an-outside-platform)).

## Setting it up

### Name the MCP server

Register the MCP server as an [application](applications.md) whose
`oauthAudience` is its address, for example `https://tools.example.com/mcp`.
A client sends that address as `resource`, and the token carries it as `aud`.

Define its scopes there too. Set `oauthPermissionBaseUri` to the same address,
exactly, and list the names in `oauthPermission`:

| | Example |
|---|---|
| `oauthAudience` | `https://tools.example.com/mcp` |
| `oauthPermissionBaseUri` | `https://tools.example.com/mcp` |
| `oauthPermission` | `files.read` |
| What a client asks for, and what the server lists in `scopes_supported` and in a step-up challenge | `https://tools.example.com/mcp/files.read` |
| What the token's `scope` says | `files.read` |

If the server already publishes its metadata document,
[import it](applications.md#importing-a-protected-resources-metadata-rfc-9728)
and all of this is filled in.

A client may write the address with capitals in the host name, or with the
default port. It still names your application, and the token carries the address
as you registered it. A different path is a different server, and so is one with
a slash added at its end.

The MCP server publishes its own metadata document, with the realm's issuer in
`authorization_servers`. If the server is on the same host as Iya-STS, the realm
can [publish it](oauth-oidc.md#protected-resource-metadata).

### How a client is known

An MCP client tries these in order:

1. **You registered it.** It has an application, and its user enters the
   `client_id`. This works with the defaults.
2. **It describes itself.** Its `client_id` is the address of a document about
   it. Turn on `oauth2.clientIdMetadataDocuments`, and then choose:
   * **Clients you know.** List their addresses in
     `oauth2.clientIdMetadataAllowed`. Do this wherever you can.
   * **Any client.** Turn on `oauth2.clientIdMetadataAnyPublisher`. Use this for
     an MCP server that is open to the public, when you cannot know the clients
     in advance.
3. **It registers itself** by Dynamic Client Registration. MCP keeps this for
   older deployments only.

**A client that nobody listed is held to less.** It can use the authorization
code flow and its refresh token, and no other grant. A person is asked every
time, even where consent is off for the realm, and even when the client names no
scope. The page says that nobody has checked the client. Until the person has
answered that page, an error is shown on this service's own error page and is
never sent to the client's redirect URI, because that address comes from the
client's own document. In the same way, a sign-out is not sent on to a
post-logout address from that document. This holds in every mode. Its document has to be
at a public address. To give one of these clients more, add its address to
`oauth2.clientIdMetadataAllowed`.

[Clients that describe themselves](oauth-oidc.md#clients-that-describe-themselves-client-id-metadata-documents)
has every rule for the document.

### Clients in product mode

Product mode asks more of a client than MCP does. A client you register can
usually meet these. A desktop tool that is a public client usually cannot:

| Setting | On in product, it requires |
|---|---|
| `oauth2.requirePushedAuthorizationRequests` | Pushed authorization requests (RFC 9126) |
| `oauth2.accessTokenRequireSenderConstraint` | A token bound to the client's key, by DPoP or mutual TLS |
| `oauth2.requirePublicKeyClientAuthentication` | A client that signs in with a key. It refuses public clients |

Turning one off weakens the whole realm. If you have to, use a separate
[realm](trust-realms.md) for the MCP servers whose clients need it.

### Clients in a browser

A web page can call the token endpoint only if its origin is allowed. For a
client you registered, list the origin in its
[`appCorsOrigin`](applications.md). A client that describes itself brings its
own: the origin of its `client_id`, and those of its redirect URIs.

## What the person sees

The consent page shows:

* the client's name, and the host its `client_id` is at. The page says that the
  name is unchecked, unless you listed the client in
  `oauth2.clientIdMetadataReviewed`;
* **the host the answer goes to**;
* a warning, when every redirect URI is on the person's own machine. Any program
  there could be the one asking, so the person should continue only if they just
  started it.

## Iya-STS's own APIs

An MCP server can be a front for this service's own APIs. Each of them is a
protected resource that a client can discover: the management, account, reporting,
AuthZEN, remote PEP and UMA protection APIs. Their `401` answers carry
`resource_metadata`, and the document is at, for example,
`/.well-known/oauth-protected-resource/admin-api`, or
`/.well-known/oauth-protected-resource/realm/<id>/admin-api` in a realm.

A client still needs a
delegated permission grant ([Applications](applications.md)) for those scopes, so one
that only found the document can do nothing.

## What it does not do

* It does not run an MCP server or client, or read an MCP message. To decide
  about each tool call, use an MCP gateway as a
  [downstream delegation actor](downstream-delegation-actors.md), or
  [external authorization](external-authorization.md).
* A client that nobody listed cannot use the two extensions, or the device flow.

## Related pages

* [Agent identity](agent-identity.md): an identity for the agent itself, and
  what a person passes to it
* [Downstream delegation actors](downstream-delegation-actors.md)
* [Agent sessions and tokens](agent-tokens.md)
* [OAuth 2.0 and OpenID Connect](oauth-oidc.md)
