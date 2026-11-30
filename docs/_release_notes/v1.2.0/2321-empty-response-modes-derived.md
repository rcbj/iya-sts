---
title: "An empty response-mode list stands for what the response types need, in product"
kind: behaviour-change
issue: 2321
---

In product mode, an OAuth client whose `oauthResponseMode` lists nothing —
every client stored before 1.2.0 — is now held at the authorization endpoint
(and for a pushed authorization request) to the response modes its response
types need, derived when it asks, exactly as a new client's list is written:
`query`, `form_post` and the JARM modes for a `code` client, `fragment`,
`form_post` and the JARM modes for an implicit or hybrid one, and `code`'s
where the client declares no response type. Nothing stored changes. A `code`
client asking for `response_mode=fragment` is refused `unauthorized_client`
(`STS-OAUTH-1016`); every refusal that came before keeps its answer. The
console, portal and reports application keep the modes they use. The
console's OAuth block says "derived from the response types" and names the
modes. `oauth2.emptyResponseModesMeanAny` (per realm, off) restores "empty
means any" while a deployment writes its lists; development mode is unchanged
(ASVS 5.0.0 10.4.12).
