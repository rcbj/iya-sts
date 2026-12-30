---
title: Encrypt where an identity assertion came from, per application
kind: added
issue: 3587
---
An identity assertion lists the client IDs of the applications it came from,
and the authorization server that receives it can read them. **Set
`oauthSealOriginClients` to `TRUE` on an application to encrypt that list for
servers outside the realm.** It covers assertions issued to the application and
those that list it, at every step of continued work. The default does not
change, and `oauth2.sealOriginClients` still encrypts the list for the whole
realm. See
[Cross-domain agent delegation](../v1.3.x/cross-domain-agents.md#work-that-goes-on).
