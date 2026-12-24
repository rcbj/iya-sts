---
title: "An attribute source is never sent a secret of this service"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
An attribute source whose password location was empty, or was the
key-encryption key's file, was read the key itself, which then went to the
database host the source names. Such a source is refused now
(`STS-KEYS-0049`): a location that holds one of this service's own secrets
serves a source only a field of its own in a JSON object. In product mode a
source's password file is held to `security.fileRoots`, as its CA file is.
**If a source was ever configured without a password location, replace the
key-encryption key.**

`test-source` and `refresh-person` no longer answer with an error code in the
text.
