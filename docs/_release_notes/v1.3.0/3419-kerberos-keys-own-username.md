---
title: "Kerberos keys are kept only under a person's own username"
kind: security
issue: 3419
backport: "1.2.x, 1.1.x"
---
Kerberos keys are kept only under a person's own username, as the directory
spells it.

While the directory cannot be read, the KDC answers that the service is
unavailable. An enterprise name asked while the directory cannot be read is
answered as unavailable.
