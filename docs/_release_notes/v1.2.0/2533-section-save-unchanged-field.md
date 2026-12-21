---
title: "A console section saves when a field nobody touched falls outside the signing list"
kind: fixed
issue: 2533
pr: 2534
---
Saving a section of the console posts every field in it. Once a realm's
`keys.signingAlgorithms` left out a field's default — `ML-DSA-65,RS256` and
`oauth2.httpSignatureResponseAlg`'s ES256, for example — every Save of OAuth
2.0 / OIDC → Global settings was refused for that field, though nobody had
changed it. A field posted back as it already stands is no longer judged
against the other settings; a field that is changed still is.
