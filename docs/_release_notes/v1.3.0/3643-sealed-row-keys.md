---
title: "Every private key kept with a certificate authority is sealed in memory"
kind: security
issue: 3643
pr: 3644
backport: "1.2.x"
---
The SSH user certificate authorities' keys, an imported signer's key and the
Certificate Workbench's key pairs are held in memory the way the X.509
authorities' keys are: sealed, and opened for a signature. `keys.caKeyIdleS`
applies to them too. Stored data is unchanged. A certificate authority renewed
with its existing key is stored with that key, so it signs after a restart. An
authority renewed that way before this release may have been stored without it:
if it cannot sign after a restart (`STS-PKI-0024`), renew it with a new key.
