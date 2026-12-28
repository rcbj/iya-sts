---
title: "An identity assertion is issued only for an authorization server the realm knows"
kind: changed
issue: 3028
---
A token exchange that asks for an identity assertion (ID-JAG) names its
audience, and each client's application now lists the authorization servers
it may be issued one for, in `oauthIdentityAssertionAudience`. A server of
this realm must also be a Resource Authorization Server that trusts the
issuing server. Any other audience, or a value holding a list, is refused with
`invalid_target` and nothing is issued (`STS-AGENT-0906` to `STS-AGENT-0908`).
A client with nothing listed is issued no identity assertion. See
[Identity assertions](agent-tokens.md).
