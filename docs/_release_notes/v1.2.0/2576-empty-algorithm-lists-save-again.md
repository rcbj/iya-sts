---
title: "A settings section holding an algorithm list saves again when the list is empty"
kind: fixed
issue: 2576
pr: 2577
---

The algorithm pickers introduced in 1.2.0 refused a list with nothing
ticked, including on rows whose default is empty, such as
`keys.signingAlgorithms`, `keys.encryptionKemAlgs` and the signature
algorithm lists. On a default installation no setting in Key material or
Signing algorithms could be saved without first choosing algorithms. Now
nothing ticked saves such a list empty, as the text box it replaced did,
and the picker says so. A list whose default is not empty, such as
`webauthn.algorithms`, still asks for at least one. In a section with two
pickers, each now shows its own note, and a Save that is held says which
list holds it.
