---
title: "The cryptography pages no longer call key establishment entirely classical"
kind: fixed
issue: 2662
pr: 2664
---
`/admin/crypto-metadata` and the description of `GET /admin-api/crypto`
said the key establishment was entirely classical, which stopped being true
when TLS gained ML-KEM hybrid groups and JWE and XML Encryption gained ML-KEM.
Both now say it is post-quantum where it is in force and classical elsewhere;
the page's key-establishment rows say which, surface by surface.
