---
title: "The outbound SCIM client sends the realm's custom attributes"
kind: added
issue: 2732
pr: 2734
---
The outbound SCIM client now sends a realm's custom attributes in the
`urn:ietf:params:scim:schemas:extension:iya-sts:2.0:CustomAttributes`
extension, to a service provider whose `/ResourceTypes` lists that
extension for User. It reads the extension's schema from `/Schemas` with
the rest of discovery and sends only the members the provider defines,
each in the type the provider declares; a replace clears the ones a person
no longer holds. A provider that does not list the extension gets the same
User as before. The client's page names the custom attributes the provider
does not define. When the provider is another iya-sts realm, that realm
must define the same custom attributes to accept them. See
[What the client sends](scim.md#what-the-client-sends-rfc-7643-and-rfc-7644).
