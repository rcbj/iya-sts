---
title: "A post-quantum status list is refused while post-quantum signing is off"
kind: behaviour-change
issue: 2737
pr: 2742
---

With `keys.postQuantumSigning` off, a fetched Token Status List in CWT form
signed with ML-DSA was still accepted, while the mdoc that pointed at it was
refused for the same algorithm. A status list signed with ML-DSA or a
composite algorithm is now accepted only while the setting is on, as every
other post-quantum signature is.

**Who this affects.** Only a realm that has turned `keys.postQuantumSigning`
off (it is on by default) and verifies mdocs from an issuer whose CWT status
list is signed with ML-DSA. Its status list can no longer be read
there, so a presentation of that credential is refused, whatever
`oid4vp.requireStatusReference` says: that setting is about a credential
that names no status list at all.

**What to do.** To keep accepting such an issuer, turn
`keys.postQuantumSigning` back on in that realm. Otherwise there is nothing
to change: a status list signed with a classical algorithm is read as before.
