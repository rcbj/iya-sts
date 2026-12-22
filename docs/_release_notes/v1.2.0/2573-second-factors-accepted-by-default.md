---
title: "Every second factor accepted before 1.2.0 is still accepted by default"
kind: changed
issue: 2573
pr: 2574
---
`authn.allowOptionalAttestedHardware` is on by default, so a product
install accepts the second factors it accepted before 1.2.0: a TOTP code
from an authenticator app, a recovery code, an emailed sign-in link or
code, as the authentication policy allows them. The phishing-resistant
hardware requirement (#2547, ASVS 5.0.0 6.3.3 Level 3) is opt-in: turn the
setting off to require a passkey, security key or smart card of every
browser sign-in. Level 3 is met only with the setting off, or where the
authentication policy requires attested hardware. An install that set the
setting explicitly keeps its value. See
[Second factors without hardware](product-security.md#second-factors-without-hardware).
