---
title: "A composite passkey-evidence timestamp is chained from its own signer"
kind: security
issue: 2737
pr: 2739
backport: "none — the feature is new in 1.2.0"
---

A time-stamp token signed with a composite ML-DSA algorithm had its chain
checked for the last certificate the token carried rather than for the
certificate that signed it. A token signed under a certificate no configured
anchor issued, carrying an anchored certificate after it, was accepted, so
the time it asserted could be forged. The signer's certificate is now the one
chained to `webauthn.attestationEvidenceTsaTrustAnchors`.
