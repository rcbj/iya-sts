---
title: "Superseded certificate authority keys are destroyed in the HSM after a grace period"
kind: added
issue: 2354
pr: 2950
---
A certificate authority key made in an HSM used to stay in the token for ever
once its CA stopped using it, so a token with a small object store, such as a
YubiHSM 2, filled up. The new daily `pki.hsm-key-destroy` job destroys such a
key, both halves of the pair, once no CA holds it, the grace period in the new
setting `pki.hsmKeyDestroyGraceDays` (30 days) has passed, and the last
certificate over the key has expired. A key a CA holds is never destroyed
(`STS-PKI-0332`). Each destruction is audited as `pki.ca.hsm-key-destroy`, and
one that fails is kept and tried again at the next run (`STS-PKI-0331`). The
PKI page and `GET /admin-api/pki` (`tree.caKeys.pendingDestruction`) list the
keys waiting and when each may go. Set the grace to `0` to keep every
superseded key, as before. Realm signing keys are not touched. See [Removing
old key objects](hsm.md#removing-old-key-objects).
