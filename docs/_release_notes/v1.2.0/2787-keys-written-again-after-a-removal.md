---
title: "A second OpenPGP key, and a certificate put back, are kept"
kind: fixed
issue: 2787
pr: 2789
---

With a database store in product mode, or on several nodes, two things a
person did a second time were lost within seven days
(`persistence.mintedRetention`) of the first:

- **Registering another OpenPGP key.** The new challenge was issued, and the
  signed answer was refused as if there were no challenge. The same happened
  to a second S/MIME ML-KEM challenge.
- **Putting back a certificate that had been taken off.** The certificate
  itself was kept, but the person got no reminder before it expired.

Both now work. A challenge can still be used only once, at any node.

**Who is affected:** only an install running an earlier 1.2.0 build. Neither
feature is in 1.1.0.

**What to do:** nothing. A certificate put back on an earlier build is
followed again when the person's entry next changes one of its certificates,
once seven days have passed since it was taken off.
