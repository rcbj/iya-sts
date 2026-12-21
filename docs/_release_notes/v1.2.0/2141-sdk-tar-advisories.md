---
title: "The optional SDKs' lockfile no longer carries a vulnerable tar"
kind: security
issue: 2141
pr: 2972
backport: "1.1.x"
---

`sdk/package-lock.json` held tar 7.5.23, which has 23 published advisories,
most of them high: path traversal and symlink escapes during extraction,
and an extraction that never completes. It was reached only through
dbus-next's optional native socket and its build tool, node-gyp, and no
image ran it: the SDKs install with install scripts off, and dbus-next is
installed only when `STS_CLOUD_SDKS` names it. The lockfile now holds
node-gyp 13.2.0 and tar 8.1.10, and `npm audit` on `sdk/` reports nothing.
No SDK's own version changes.
