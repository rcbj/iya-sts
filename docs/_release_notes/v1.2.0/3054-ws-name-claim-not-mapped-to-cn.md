---
title: "Federation no longer maps the AD FS name claim onto cn"
kind: changed
issue: 3054
pr: 3055
---

A federation relationship no longer maps
`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` onto `cn` by
default. AD FS, and this service's own SAML 2.0, SAML 1.1 and WS-Federation
identity providers, put the account name in that claim, so a federated
sign-in wrote the username as the person's full name: `cn: alice` where the
OpenID Connect sign-in gives `Alice Demo`. The claim is now listed as
unmapped like any other name the default table does not know.

**Upgrading.** Nothing to run. Entries already written keep their `cn`. A
relationship whose partner really sends a display name in that claim keeps
the old behaviour with one `fedAttributeMap` line,
`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name=cn`. See
[Federation](federation.md).
