---
title: "Refresh-token encryption defaults follow CNSA 1.0, and a named authorization server can choose its own"
kind: behaviour-change
issue: 2712
pr: 2719
---
Every refresh token is a signed JWT encrypted as a JWE to its own realm.
Its encryption defaults now follow the NSA's CNSA 1.0 minimums for classical
algorithms, in every mode:

* `oauth2.refreshTokenEncryptionKeyBits` is **3072** everywhere. It was 2048
  in development and 3072 in product.
* `oauth2.refreshTokenEncryptionCurve` is **P-384**. It was P-256.
* `oauth2.refreshTokenEncryptionAlg` and `oauth2.refreshTokenEncryptionEnc`
  stay **A256KW** and **A256GCM**, which are AES-256 and already met CNSA 1.0.

The RSA key and the EC key matter only when an operator picks RSA-OAEP or
ECDH-ES. 2048 and P-256 can still be chosen, and the settings say they are
below CNSA 1.0. ML-KEM and HPKE stay selectable; no post-quantum or hybrid
algorithm is the default.

**No refresh token already issued is stranded.** A realm keeps the keys it
has until they are rotated. A rotation retires the old set, which still
opens every token it sealed through the rotation's grace. A development
realm makes new keys at every start, as before.

A named authorization server now has `refresh_token_encryption_alg` and
`refresh_token_encryption_enc` beside `refresh_token_signing_alg`. They are
set on `/admin/authorization-servers` and through
`POST /admin-api/authorization-servers/set`. Each is held to its realm
setting's list: a value outside it is refused, recorded as `STS-ADMIN-1130`
or `STS-ADMIN-1131`. Without them the server follows its realm. A token
opens whatever sealed it, because the refresh grant reads the algorithm
each token names.
