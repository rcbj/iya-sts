---
title: "A Kerberos key rotation or CA renewal that fails leaves nothing half-done"
kind: fixed
issue: 1590
pr: 2766
---

Scheduled jobs that take several steps now undo a failed step's earlier
writes. This covers the krbtgt rotation, each Kerberos service key rotation
and each CA certificate renewal. For example, a krbtgt rotation that created
its directory entry but could not store the key no longer leaves the entry
behind. One item that fails still affects only itself, and the job goes on
to the next.

The rotations of a trust realm's own keys (signing, credential signing and
request decryption) are not job items: each builds its new key set whole
and replaces the old one once, so one that fails changes nothing (#2781).
The service-account rotation is unchanged too, because its new password has
already been pushed to its destination before it is committed.
