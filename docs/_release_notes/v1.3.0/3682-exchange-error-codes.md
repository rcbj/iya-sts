---
title: "Token exchange and identity assertion refusals answer the errors RFC 8693 and the ID-JAG draft name"
kind: behaviour-change
issue: 3682
---
A token exchange that refuses its `subject_token` or `actor_token` answers
`invalid_request`, as RFC 8693 section 2.2.2 requires, where some refusals
answered `invalid_grant`. An identity assertion grant (ID-JAG) answers
`invalid_request` for no audience or more than one, `invalid_grant` for a
`resource` this server does not govern, and `invalid_client` (HTTP 401) where
the client did not authenticate. Every error code recorded in the audit log is
unchanged, and one is new, `STS-AGENT-1053`. Every answer of the token endpoint
carries `Pragma: no-cache` beside `Cache-Control: no-store`. A
`client_credentials` token that asks for no audience, from a client that
declares none, is now addressed to `urn:sts:client:<client_id>` instead of the
bare client id, as RFC 9068 requires an absolute URI; this service accepts both
forms wherever it reads that audience. A resource server that compares `aud`
with the bare client id should accept the new form too.
