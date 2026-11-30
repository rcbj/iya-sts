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
console, portal and reports application keep the modes they use: where one
of them was seeded before its list existed, its empty list is filled once,
at start, with the modes it signs in with (a list you wrote is never
changed). The
console's OAuth block says "derived from the response types" and names the
modes. `oauth2.emptyResponseModesMeanAny` (per realm, off) restores "empty
means any" while a deployment writes its lists; development mode is unchanged
(ASVS 5.0.0 10.4.12).

**Check your clients before upgrading a product deployment.** A client that
declares no response types is judged as a `code` client, even where it
declared the `implicit` grant or `oauth2.allowUndeclaredGrants` is on. Such a
client asking for `id_token`, `token` or a hybrid response (all answered in
the fragment) is now refused `unauthorized_client`. For every client that
relies on implicit or hybrid responses without declaring them, declare its
response types, or write an explicit `oauthResponseMode` list:

* **On the console**: Applications, open the application, and on its
  **Configuration → OAuth 2.0 / OpenID Connect** sub-tab tick the response
  types it uses under `oauthResponseType` (or the modes it uses under
  `oauthResponseMode`), then save.
* **Through `/admin-api`**: `POST /admin-api/applications/add` with
  `{"application": "<identifier>", "attribute": "oauthResponseType",
  "value": "id_token token"}`, once per response type (or with
  `"attribute": "oauthResponseMode"` and a mode such as `"fragment"`).

A list written by hand is kept as written. While a deployment updates its
clients, `oauth2.emptyResponseModesMeanAny` lets an empty list mean any mode
again.

