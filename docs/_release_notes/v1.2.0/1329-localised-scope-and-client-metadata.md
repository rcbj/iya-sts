---
title: "Scope descriptions and client metadata follow the page's language"
kind: added
issue: 1329
pr: 2427
---

A scope's description, and what the sign-in and consent screens show about
a client, follow the page's language.

`oauthLocalizedDescription` holds a translation of a permission, a scope or
an RFC 9396 access type (`kind key tag text`). The six built-in OpenID
Connect scopes already have a sentence in each base catalog; a translation
you add for the same tag replaces that sentence. The consent screen, the
portal's consents page and a GNAP approval page show the sentence that
matches the page.

OpenID Connect Registration section 2.1's language-tagged members
(`client_name#fr`, `logo_uri#fr`, `policy_uri#fr`, `tos_uri#fr`) are stored
as `oauthLocalizedClientMetadata` and drawn the same way. The page's
`img-src` names every https origin of the untagged logo and of every tagged
logo. An RFC 7592 update replaces that set. See
[what the sign-in and consent screens show about the client](configure-oidc-flows.md#what-the-sign-in-and-consent-screens-show-about-the-client).
