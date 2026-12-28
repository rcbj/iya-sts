---
title: "A Resource Authorization Server can publish protected resource metadata"
kind: added
issue: 3028
pr: 3488
---

A Resource Authorization Server publishes an
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) protected resource
metadata document for each resource an administrator configured on it.
Until that list is present, nothing is published, and a document is not
published for any other audience.

The document is at the URL the specification builds, with
`/.well-known/oauth-protected-resource` inserted before the resource path.
It names the resource and this authorization server, plus the scopes,
bearer methods, name, authorization-detail types and token-binding flags
that were set. Bearer methods are `header`, `body` or `query`. A realm's
resource is at `/.well-known/oauth-protected-resource/realm/<id>/…`, and a
realm with a listener of its own serves its resources there too. One
resource is published by one authorization server of the realm. The same resources are listed in `protected_resources` on
that server's discovery document. Which issuers the server trusts is still
not published. The server does not fetch a URL to build the document.

Set it with `POST /admin-api/authorization-servers/set`, `member`
`resource_authorization`, and `protectedResources` inside the value.
`null` clears the role. See
[OAuth 2.0 and OpenID Connect](oauth-oidc.md#protected-resource-metadata).
