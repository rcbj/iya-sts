---
title: "An assigned truststore is the only trust"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
The kubelet, the Kubernetes API server and the external AuthZEN PDP are refused
when the truststores assigned to them cannot be read or hold no certificate
(`STS-PKI-0336`). The connection was made over other anchors. With nothing
assigned, the `k8s` workload attestor also refuses when
`spiffe.k8sKubeletCaFile`, or the service account's `ca.crt` where that is
empty, is missing or holds no certificate.
