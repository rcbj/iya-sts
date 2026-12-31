---
title: "Audit export files stay under two directories by default in product mode"
kind: security
issue: 3685
backport: "none — a changed default"
---
In product mode `auditExport.fileRoots` now defaults to `/usr/src/sts/data/audit-export` and
`/var/log`. A file destination saved before
the upgrade keeps working wherever it writes, and is named in one log line. To save a new
destination elsewhere, name its directory in the setting. A setting you already gave a value
is unchanged. `/` can now be named as a directory.
