---
title: "A person's Kerberos keys are derived with 210,000 PBKDF2 iterations in product"
kind: security
issue: 2404
---
A person's Kerberos keys for the RFC 8009 enctypes
(aes128-cts-hmac-sha256-128 and aes256-cts-hmac-sha384-192) are derived with
`krb5.s2kIterations` PBKDF2 iterations: 210,000 in product, RFC 8009's 32,768
in development (ASVS 5.0.0 11.4.2, 11.4.4). The KDC advertises a count other
than the default in ETYPE-INFO2's `s2kparams`, whatever `krb5.s2kparams`
says, so MIT Kerberos and Heimdal clients derive the same key. Keys already
stored keep their count and keep working; each is derived again, at the next
key version, the next time the person's password is set or verified here.
The RFC 3962 enctypes keep 4,096. See
[Kerberos keys derived from a password](key-management.md#kerberos-keys-derived-from-a-password).
