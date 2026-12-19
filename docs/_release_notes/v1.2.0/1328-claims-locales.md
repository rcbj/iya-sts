---
title: "Language-tagged claim values"
kind: added
issue: 1328
pr: 2426
---

An authorization request's **claims_locales** parameter (OpenID Connect
Core 1.0 section 5.2) now selects a stored language of **name**,
**given_name**, **family_name**, **middle_name**, **nickname**,
**address**, **profile** and **website**. The values are one JSON
attribute, **stsLocalizedClaims**. One requested language that is stored
replaces the untagged claim. Several also return **claim#tag**. A tag that
is not well-formed or not stored is skipped, and is not an error. The same
selection is applied to the ID Token and to UserInfo. A UserInfo
**claims_locales** parameter overrides the one from the authorization
request. **ui_locales** stays the language of the sign-in and consent
screens.

The signed-in person edits their languages at **/portal/claim-languages**.
The console's person page has the same control, and
**POST /admin-api/users/set-localized-claims** and
**GET** and **POST /account-api/localized-claims** are the same doors.
Discovery's **claims_locales_supported** stays **en-US** until a realm
offers more or a person stores a tag. A bad write is recorded as
**STS-ADMIN-1100** or **STS-ADMIN-1101** on the console, **STS-ACCOUNT-0100**
or **STS-ACCOUNT-0101** on the account API, and **STS-LDAP-0300**,
**STS-LDAP-0301** or **STS-LDAP-0302** when the stored document cannot be
read or written. See [Claims languages](oauth-oidc.md#claims-languages).
