---
title: "Approving a device or a CIBA sign-in says to try again when the cluster store is unreachable"
kind: fixed
issue: 2845
pr: 2940
---

On a cluster, when the store every node shares could not be reached, an
approval or denial of a device sign-in or a CIBA request on `/portal` was
refused as if the code had been wrong (HTTP 400). Nothing was recorded, so
trying again works, but the answer did not say so. It is now HTTP 503 with
`Retry-After`, under `STS-OAUTH-1033`, on `POST /account-api/device` and
`POST /account-api/ciba`. No setting, no upgrade step.
