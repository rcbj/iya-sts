---
title: "Relayed JWKs and OpenAPI documents are checked against their specifications, and a mismatch is logged"
kind: added
issue: 2672
pr: 2680
---

The management, account, sign-in and report APIs relay some values whose
shape belongs to another specification, and two kinds of them are now held
to that specification's own schema. A JWK, meaning an object with `kty` such
as a device's key or a key in a partner's JWK Set, is held to an RFC 7517
public-key schema for its key type: RSA, EC, OKP, or AKP, which covers
ML-DSA and the composite ML-DSA keys. A piece of an OpenAPI document is held
to the OpenAPI 3.1 meta-schema, iteration 2025-09-15, of which a copy is
kept with the service.

A mismatch is never refused. The answer is sent as it was, and the log
records `STS-API-0151` once per operation and place, naming keys and schema
keywords and never a value. See [the management
API](management-api.md#every-answer-matches-the-document).
