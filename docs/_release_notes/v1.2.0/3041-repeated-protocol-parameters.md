---
title: "A repeated SAML, WS-Federation or federation parameter is refused in product mode"
kind: security
issue: 3041
backport: "none — 1.1.x already refuses a repeat in the query string, and one given in both the query and the body, at /saml2, /saml11 and /wsfed; what this adds (a repeat inside a form body, the /federation doors, each protocol's own error page) is a hardening for the owner to schedule there if wanted"
---
In product mode a parameter given more than once at a SAML 2.0, SAML 1.1,
WS-Federation or federation door — repeated in the query string, repeated
in a form body, or given in both — is refused with HTTP 400
(`STS-CORE-0173`), answered the way that door answers any malformed
request: the protocol's error page, recorded on the relationship at a
federation door, and `invalid_request` at the back-channel logout endpoint.
Until now a repeat inside a form body was never seen, because the body was
read keeping the last value, the `/federation` doors were not covered, and
the refusal was plain text. None of these bindings defines a repeated
parameter, so which value counted was an accident of the parsing (ASVS 5.0.0
15.3.7).

Development is unchanged: the values are merged, the body winning over the
query. `/admin/mode` lists the requirement as
`repeated-protocol-parameters`; see
[Product security](product-security.md#clients-and-grants).

**Upgrading.** Nothing to run. A product client that sends a parameter twice
to these doors is now refused, and should send each once.
