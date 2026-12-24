---
title: "A stored registration no longer holds its credentials"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
The stored RFC 7591 registration of an application no longer contains its client
secret or its registration access token, and the directory views and LDAP
withhold the attribute. A registration stored before this keeps them until it is
next written, and they are withheld from every view.
