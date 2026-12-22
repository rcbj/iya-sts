---
title: "The bundled database and secret store certificates are RSA-3072"
kind: fixed
issue: 2597
pr: 2608
---

`postgres/generate-tls.sh` and `openbao/generate-tls.js` now make RSA-3072
keys, and so does the certificate authority `openbao/seed.js` builds inside
OpenBao for this service's client certificate. They made RSA-2048 keys, and
under [paranoid PKI mode](pki.md#paranoid-pki-mode) in product the service
holds the database's certificate to `keys.peerRsaMinBits` (3072 bits), so it
refused its own bundled database. The database connection is not exempt
from that floor. **An existing install keeps its 2048-bit pair**, because
the generators do not replace a pair the volume already holds. With
paranoid PKI mode on in product, delete the pair and restart the container
that makes it, as
[Persistence](persistence.md#the-compose-database-is-tls-and-the-service-verifies-it)
describes. Until you do, the service refuses the database (`STS-PKI-0242`
in the log, `STS-STORE-0002` on the failed write). Or lower
`keys.peerRsaMinBits` to 2048. OpenBao issues 3072-bit client certificates
from its next seed. A store CA made by an earlier release is kept.
