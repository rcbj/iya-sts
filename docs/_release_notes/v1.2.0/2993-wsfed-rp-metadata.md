---
title: "A WS-Federation relying party can be configured from its own metadata"
kind: added
issue: 2993
pr: 2997
---

An administrator can consume a WS-Federation relying party's WS-Federation
1.2 metadata on its application, in the console's WS-Federation tab or with
`POST /admin-api/wsfed/upload-metadata`. The service reads the
`fed:ApplicationServiceType` role. Its `use="encryption"` key, or a key with
no `use`, becomes `samlEncryptionCertificate`, so the token is encrypted to
it; a signing-only key is never used. Its `PassiveRequestorEndpoint` becomes
the reply URL when the application has none.

The document's `entityID` must be the application's wtrealm. An expired
document, an unusable encryption key, or a signature that does not verify
against a configured metadata trust anchor is refused, and nothing changes
(`STS-WSFED-0035` to `STS-WSFED-0042`). The document is pasted or uploaded,
never fetched. This service's own WS-Federation relying party metadata is
consumed this way in its tests. See
[Configure WS-Federation](configure-ws-federation.md#from-the-relying-partys-metadata).
