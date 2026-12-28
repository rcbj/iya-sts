---
title: "A client can describe itself at its own client ID"
kind: added
issue: 3516
---
A `client_id` can be the `https` URL of a document that describes the client
([OAuth Client ID Metadata Document](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html),
revision 03), so a client does not have to be registered first. It is off by
default. For each realm, `oauth2.clientIdMetadataDocuments` turns it on, and
`oauth2.clientIdMetadataAllowed` lists the URLs or origins you accept. The
document identifies a client and authorizes nothing: permissions, consent and
an agent's registration stay with the administrator. You can also register a
client from its document once, and publish a document for a client that is still
being built. See
[Clients that describe themselves](../v1.3.x/oauth-oidc.md#clients-that-describe-themselves-client-id-metadata-documents).
