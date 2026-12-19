---
title: "Product mode can ask for a phishing-resistant hardware factor"
kind: security
issue: 2547
pr: 2552
backport: "none — the feature is new in 1.2.0"
---
With `authn.allowOptionalAttestedHardware` off, a browser sign-in in
product mode needs a passkey, a security key or a smart card the person
acts on (ASVS 5.0.0 6.3.3, Level 3). Somebody who holds none enrols a
security key at the sign-in screen. A federated sign-in, the built-in
administrator, an exempt service account and a program session are not
asked. Plain Kerberos and SPNEGO are refused unless the ticket is PKINIT
with a smart card, and a generic certificate is refused. The setting is on
by default (#2573), which leaves the decision to the authentication
policy, as before. The policy's own `requireAttestedHardware` is
unchanged. See
[Attested hardware for everybody](authentication.md#attested-hardware-for-everybody).
