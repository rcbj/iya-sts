---
title: "Request workers report the TLS certificate algorithm they really present"
kind: fixed
issue: 2737
pr: 2742
---

With `tls.certificateAlgorithms` listing ML-DSA first on a runtime that
cannot build ML-DSA, a request worker reported the certificate it was handed
as ML-DSA and made an extra RSA certificate of its own. It now takes the
handed-in certificate for the first algorithm the runtime can build.
