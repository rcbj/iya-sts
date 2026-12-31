---
title: "The identity provider for Model Context Protocol clients and servers"
kind: added
issue: 3716
---
Iya-STS supports the authorization specification of the Model Context Protocol
(MCP), revision 2026-07-28, as the identity provider and the authorization
server. The new page *Model Context Protocol (MCP) authorization* says how to set
it up. What changed:

* **A realm can accept MCP clients it does not know in advance.** With
  `oauth2.clientIdMetadataAnyPublisher` on, a client that describes itself (OAuth
  Client ID Metadata Document) is accepted from any public address. It can use the
  authorization code flow only, and a person is asked every time. Until the
  person has answered, an error is shown on this service's own error page and is
  not sent to the client. The realm fetches at most
  `oauth2.clientIdMetadataUnlistedPerMinute` (600) of these clients' documents
  a minute. It is off by default, and the list in
  `oauth2.clientIdMetadataAllowed` works as before.
* **The consent page shows the host the answer goes to**, and warns when a client
  that describes itself answers only on the person's own machine. Such a client is
  now asked about even when it names no scope.
* **`resource` can be written with capitals in the host name or with the default
  port.** It names the registered resource, and the token carries the registered
  spelling.
* **An API whose address has no slash at its end can have permissions of its
  own.** A token for `https://tools.example.com/mcp` with the permission
  `https://tools.example.com/mcp/files.read` is issued. It was refused before.
* **A client that describes itself can run in a browser.** Its own origins are
  allowed, without a list in `appCorsOrigin`.
* **This service's own APIs publish protected resource metadata** (RFC 9728), and
  their `401` answers name it in `resource_metadata`.
