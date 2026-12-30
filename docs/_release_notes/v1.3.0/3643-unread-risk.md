---
title: "A sign-in is not issued anything while its risk cannot be read"
kind: security
issue: 3643
pr: 3644
backport: "1.2.x, 1.1.x"
---
Where `risk.assessSignIns` is on in product mode and the store or a risk
dataset cannot be read, what the sign-in would be issued is refused
(`STS-XACML-0363`) until it can be. This holds for Kerberos tickets too, for up
to thirty seconds after the store last failed. An assessment that was made and
could not be recorded is decided on its score. Development mode is unchanged.
