---
title: "a key rotation or CA renewal that fails leaves nothing half-done"
kind: fixed
issue: 1590
---

Scheduled jobs that take several steps now undo a failed step's earlier
writes. This covers the krbtgt rotation, each Kerberos service key
rotation, each CA certificate renewal, the credential-signer and
request-decryption key rotations, and the signing-key rotation. For
example, a krbtgt rotation that created its directory entry but could not
store the key no longer leaves the entry behind. A signing rotation that
moved the refresh-token keys but was refused for a signing key no longer
leaves the refresh-token keys moved. One item that fails still affects only
itself, and the job goes on to the next. An emergency rotation's
revocations and ended sessions always stand. The service-account rotation
is unchanged, because its new password has already been pushed to its
destination before it is committed.
