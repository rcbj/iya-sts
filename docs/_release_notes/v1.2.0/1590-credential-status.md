---
title: A revoked credential stays revoked
kind: security
issue: 1590
pr: 2827
backport: "1.1.x"
---
A revoked verifiable credential now reads revoked in the status lists for as
long as it is valid. Four things could undo a revocation before:

* **An entry shorter than its credential.** A credential's status entry
  lasted `oid4vci.credentialLifetimeS` (30 days by default) whatever its
  format. An mdoc is valid for `oid4vci.mdocValidityDays` (365), and a
  JWT-based credential up to an hour past its entry. Once the entry was gone,
  the lists said the credential was valid. This happened on a single node.
  Each entry now lasts as long as its credential. A credential issued
  through the VC API with no `validUntil` never expires, so its entry is now
  kept for good instead of for a year. Each such credential holds one of the
  131,072 indexes of its realm's list for good, and a list with no free index
  refuses to issue (`STS-VC-0075`). The VC API's register of issued
  credentials still holds at most 4,096 per realm, oldest forgotten first,
  so once it is full of such credentials the oldest can no longer be revoked
  through the VC API (`404`). Revoke one by its index under
  **Monitoring → Verifiable Credentials** instead.
* **A suspension over a revocation in the issued register.** A credential
  revoked from the issued credentials page and also suspended was published as
  suspended, not revoked. A revocation now always comes first, and a revoked
  credential can be neither suspended nor reinstated.
* **Two nodes at once.** Where several nodes share one database, suspending
  or reinstating a credential at another node at the same moment could undo a
  revocation. The revocation now always stands, and of a suspension and a
  reinstatement made at the same moment one is answered `409`.
* **One index for two credentials.** Two cells, or nodes of two versions,
  could give one status-list index to two credentials. While the revoked one
  is valid, the index now reads revoked for both, and `STS-VC-0199` is logged.
  Allocating an index now needs the claim store of the global tier.

Revoking a credential that is already revoked now succeeds.

**What the upgrade cannot repair.** An entry still held at the upgrade is
given its credential's own expiry. An mdoc revoked more than
`oid4vci.credentialLifetimeS` before the upgrade may have lost its entry
already. This service's own verifier still refuses it, but a verifier
elsewhere reads its index as valid, and the index may now belong to another
credential. To find them:

1. Search every node's service log for `is now INVALID`. Each line names a
   status-list index: `vc_status: status-list index 1234 is now INVALID`.
2. Look the index up under **Monitoring → Verifiable Credentials**
   (`GET /admin-api/vc-status`). If it is not listed, or is listed with an
   allocation later than that line's time, the revoked credential lost its
   entry. Nothing here can mark it revoked again for other verifiers: tell
   them it is revoked, or ask its holder to replace it.
3. If the index is listed as `VALID` or `SUSPENDED` with an allocation
   before that line's time, revoke it again.

**While upgrading:**

* Finish upgrading every node before day 30 of any mdoc already issued. A
  node still on the older version removes an entry made before the upgrade
  at its stored 30 days, and that removal reaches every node.
* Don't lower `oid4vci.mdocValidityDays` until the mdocs issued before the
  upgrade have expired. For those entries the lifetime is read from that
  setting, so lowering it would end their entries early.

The audit log records that a revocation was requested, but not for which
index. A verifier may keep the list it already has for
`oid4vci.statusListTtlS` seconds, 300 by default.
