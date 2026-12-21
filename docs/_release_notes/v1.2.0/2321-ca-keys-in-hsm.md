---
title: "The certificate authority keys are made in the HSM when one is configured"
kind: security
issue: 2321
pr: 2351
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
When a hardware security module is configured (`keys.signingKeyToken`
names a token and the keystore persists), every new Root, Intermediate and
Issuing CA key is made in it, non-extractable and sign only. These keys
also sign the CRLs and OCSP answers, off the event loop. The new setting
`pki.caKeysInHsm` is `auto` by default: with no HSM nothing changes, `on`
refuses to build a CA without one (`STS-PKI-0313`) and `off` keeps
software. A CA key already held stays where it is; **Re-key into the HSM**
on `/admin/pki` and `POST /admin-api/pki/rekey-ca-into-hsm` give one CA a
new key in the HSM through its ordinary re-key (`STS-PKI-0315`,
`STS-PKI-0316` when refused). `GET /admin-api/pki` reports where each CA
key lives in `tree.caKeys`. With a token in use, every cluster node needs
the token, because the CA keys also sign the CRLs and OCSP answers.
Superseded key objects are not destroyed in the token. See [The CA keys in a hardware security
module](pki.md#the-ca-keys-in-a-hardware-security-module) (ASVS 5.0.0
13.3.3).
