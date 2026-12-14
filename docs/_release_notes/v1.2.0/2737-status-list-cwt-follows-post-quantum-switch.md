---
title: "A post-quantum status list is refused while post-quantum signing is off"
kind: behaviour-change
issue: 2737
---

With `keys.postQuantumSigning` off, a fetched Token Status List in CWT form
signed with ML-DSA was still accepted, while the mdoc that pointed at it was
refused for the same algorithm. A status list signed with ML-DSA or a
composite algorithm is now accepted only while the setting is on, as every
other post-quantum signature is.
