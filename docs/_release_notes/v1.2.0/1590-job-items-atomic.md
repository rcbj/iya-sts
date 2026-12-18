---
title: "A key rotation or CA renewal that fails leaves nothing half-done"
kind: fixed
issue: 1590
pr: 2766
---

Scheduled jobs that take several steps now undo a failed step's earlier
writes. This covers the krbtgt rotation, each Kerberos service key
rotation, each CA certificate renewal, and the credential-signer and
request-decryption key rotations. For example, a krbtgt rotation that
created its directory entry but could not store the key no longer leaves
the entry behind. One item that fails still affects only itself, and the
job goes on to the next. The service-account rotation is unchanged,
because its new password has already been pushed to its destination before
it is committed. The signing-key rotation is unchanged too: a published key
generation cannot yet be taken back.
