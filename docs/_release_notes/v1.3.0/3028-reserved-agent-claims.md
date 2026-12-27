---
title: "Seven claim names on access tokens and ID Tokens are the service's own"
kind: behaviour-change
issue: 3028
---

`sts_agent`, `relationshipId`, `relationshipAncestors`, `sessionId`,
`situation`, `operations` and `sts_origin` say what this service decided about
an agent. They can no longer be configured as custom claims of a token or as a
claim of an API's permission, and are not copied from an assertion of another
issuer onto the token issued for it.

**If you configured one of them, it is left off every access token, ID Token
and GNAP token after the upgrade.** The rest of that claim set is unchanged.
The same is true of a groups claim that has one of these names. Give the claim
another name under the realm's claims or on the application. Saving a claim set
that still holds one of them is refused, and says which. The UserInfo response
and SAML and WS-Federation assertions are not affected.
