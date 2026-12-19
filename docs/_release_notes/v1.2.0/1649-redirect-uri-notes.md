---
title: "The application form says what each return address is for"
kind: added
issue: 1649
pr: 3048
---
On an application's form, under each return address, the console now says
what that address is used for. `oauthRedirectUri` is where the browser
comes back after authorization, with the code, the tokens or the error
(OAuth 2.0, OpenID Connect and OpenID4VCI `redirect_uri`).
`samlAssertionConsumerService` is where the SAML response is posted, for
SAML 2.0 and SAML 1.1. `wsfedReplyUrl` is WS-Federation's `wreply`.
`gnapFinishUri` is GNAP's interaction finish URI. The same line covers
`oauthPostLogoutRedirectUri`, UMA's `oauthClaimsRedirectUri`, and the two
logout endpoints `samlSingleLogoutService` and `wsfedSignOutUri`, which
the note distinguishes from the sign-in return. The sentence is on the
page, beside the field name, on the create form, the edit form and the
entry's attribute table.
See [Applications](applications.md#adminapplicationsnew).
