---
title: "Kerberos OTP pre-authentication refuses a request that cannot succeed before deriving the PIN"
kind: security
issue: 2488
pr: 2498
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
A PA-OTP-REQUEST inside FAST carries the person's password as the PIN, and
the KDC checks it by deriving the Kerberos key, a PBKDF2 at
`krb5.s2kIterations` (600,000 in product). Two requests that cannot succeed
are now refused before that derivation: one for a person who holds no
one-time code (the KDC offers OTP only to a person who does), and one whose
code is not six to ten digits or a YubiKey OTP (`STS-KRB-0267`). Neither
check depends on the password. Both answer `KDC_ERR_PREAUTH_FAILED` as
before and count toward the per-principal and per-source limit on failed
pre-authentication.

**Upgrading.** Nothing to do.
