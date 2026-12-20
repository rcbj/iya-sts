---
title: "A repeated parameter is refused on every SAML and WS-Federation path again, metadata and SOAP included"
kind: security
issue: 3077
pr: 3079
backport: "1.1.x"
---
In product mode a parameter given more than once — repeated in the query
string, repeated in a form body, or given in both — is refused with HTTP
400 (`STS-CORE-0173`) on every path under `/saml2`, `/saml11` and
`/wsfed` once more, not only at the sign-in and sign-out endpoints. The
change for #3041 moved the refusal into those endpoints, so that each
answers in its protocol's own error page, and left the other paths
unchecked: the metadata documents, the SOAP endpoints (artifact
resolution, the attribute authority, the SAML 1.1 responder), the scripts
and the description pages. Those paths refuse a repeat again, as plain
text, and the sign-in and sign-out endpoints keep their own error pages.
The `/federation` endpoints are as #3041 left them.

Development is unchanged: the values are merged, the body winning over the
query. See [Product security](product-security.md#clients-and-grants).

**Upgrading.** Nothing to run. A product client that sends a parameter twice
to any of these paths is refused, and should send each once.
