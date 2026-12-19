---
title: "The verifier reads the status of its own realm's mdoc locally"
kind: fixed
issue: 2716
pr: 2720
---
When the OpenID4VP verifier checked an mdoc that its own realm had issued, it
fetched the mdoc's Status List Token from the realm's own public URL. As a
result, the realm refused its own mdoc whenever the service did not trust its
own listener certificate, or could not reach its own public name.

The verifier now reads that status from the realm's own status entries. It
already did this for the realm's own SD-JWT VC, `jwt_vc_json` and `ldp_vc`
credentials. An mdoc counts as the realm's own when it chains to one of the
Issuing Authority CAs the realm minted. An mdoc from any other issuer still
has its Status List Token fetched and verified.
