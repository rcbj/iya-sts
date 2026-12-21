---
title: "In product, old-count Kerberos keys are refused after a grace, and trust keys are generated"
kind: behaviour-change
issue: 2618
pr: 2624
---

In product mode, a person's Kerberos key for the AES-SHA2 enctypes (19, 20)
that was derived with fewer PBKDF2 iterations than `krb5.s2kIterations`
(600,000) is refused once `krb5.s2kIterationsGraceDays` (90 by default) have
passed since the realm first started 1.2.0. `kinit` is answered
`KDC_ERR_KEY_EXPIRED` (`STS-KRB-0268`) with a message telling the person to
sign in once on the web with their password, which derives the key again.
The grace's start is recorded once per realm by the `krb5.s2k-grace` job,
only where minted state persists; inside the grace the job logs a daily count
and **Protocols → Kerberos → Principals** shows who is still below the count.
AES-SHA1 keys, service keys, krbtgt keys, PKINIT and development mode are not
affected.

A Kerberos trust given no key source now gets a generated key, and in product
mode a trust key from a shared password is refused (`STS-KRB-0270`) unless
`krb5.allowPasswordTrustKeys` is on. Trusts that already hold a
password-derived key keep working.
