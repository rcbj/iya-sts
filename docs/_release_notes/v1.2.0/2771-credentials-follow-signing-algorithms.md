---
title: "Verifiable credentials: never signed with an algorithm `keys.signingAlgorithms` leaves out"
kind: behaviour-change
issue: 2771
---

A realm that sets `keys.signingAlgorithms` signed its `dc+sd-jwt` and
`jwt_vc_json` credentials with `oid4vci.credentialSigningAlgorithm` even when
the list left that algorithm out. The issuer metadata did not name the
algorithm, and `/oauth2/jwks` did not publish the key. Now nothing is signed:

- a credential request is answered `credential_request_denied`
  (`STS-KEYS-0166`);
- the status lists signed with that algorithm are not served, so a verifier
  cannot check credentials already issued;
- `/.well-known/did-configuration.json` answers 404, and the DID document no
  longer lists the key;
- `/portal/wallet` offers only listed algorithms.

**Who is affected:** a realm that issues these credentials, sets
`keys.signingAlgorithms`, and does not list its credential algorithm. The
default is `ES384`, so a list such as `RS256,PS256` is enough. So is a
product-mode realm that signs credentials with `ES256K` and does not list it.

**What to do:** set `oid4vci.credentialSigningAlgorithm` to a listed algorithm,
or add its algorithm to the list. A realm with an empty list is otherwise not
affected, and neither are `ldp_vc` and `mso_mdoc` credentials.

See [OpenID4VCI](configure-oid4vci.md).
