---
title: "Paths in log lines, conferred roles, and owners of service accounts"
kind: security
issue: 3372
backport: "1.2.x, 1.1.x"
---
Every log line that names a request writes its path by one rule: without the
query, and with the id of a pending sign-in replaced by `(redacted)`, in
whatever case the path is written. A dynamic selectable role is conferred by no
client. A service account that holds a built-in role through a group a setting
names (`REMOTE_PEPS`, `XACML_USER`, `AUTHZEN_PEPS`, `PIV_KEY_RECOVERY`) is
closed to its owners. The 1.1.x line has only the log lines; it has neither of
the two roles.
