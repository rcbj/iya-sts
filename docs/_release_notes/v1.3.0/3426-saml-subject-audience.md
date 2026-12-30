---
title: "An identity assertion's SAML subject ends with the application it was issued to"
kind: changed
issue: 3426
---
A SAML 2.0 assertion exchanged for an identity assertion (ID-JAG), or for the
refresh token one is issued from, is now also held to the SAML entity ID it
was addressed to. Once the application it was issued to is deleted or its
registration withdrawn, it is refused with `invalid_request`, logged as
`STS-OAUTH-1060`, whichever application has that entity ID since. One issued
to the new application is exchanged.
