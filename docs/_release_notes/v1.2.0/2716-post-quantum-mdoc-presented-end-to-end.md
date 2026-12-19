---
title: "A post-quantum mdoc issued and presented end to end in the test suite"
kind: added
issue: 2716
pr: 2720
---
A new protocol test, `sts_oid4vp_mdoc_pq.js`, drives a post-quantum mdoc
through both protocols over the wire. Its wallet, `mdoc_wallet_kit.js`, holds
ES256, ML-DSA and composite ML-DSA device keys and uses no code from the
service. In a realm of its own, the test:

* sets `oid4vci.mdocSigningAlgorithm` to ML-DSA-65, then to ML-DSA-87-ES384;
* obtains an `mso_mdoc` through OpenID4VCI, with a proof of possession by a
  device key of the same algorithm;
* checks the Mobile Security Object's signature and its `x5chain` to the
  ML-DSA-87 IACA with `@noble/post-quantum`;
* presents the mdoc through OpenID4VP with a DeviceAuth in that algorithm,
  and the verifier accepts it;
* checks that issuing and presenting are refused under wallet compatibility
  mode and with `keys.postQuantumSigning` off;
* runs the ES256 default before and after, unchanged.

The OpenID Foundation's HAIP verifier plan cannot run against a post-quantum
mdoc, because in that plan the wallet and the mdoc's issuer are both the
suite's, and both sign with ES256 only. See
[OpenID4VP, post-quantum support](oid4vp.md#post-quantum-support).
