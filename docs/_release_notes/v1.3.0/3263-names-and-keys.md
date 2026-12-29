---
title: "Application names, and private keys over LDAP"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
Nobody can register themselves under the name of an application. An LDAP add or
modify that writes a private key into an application attribute others can read is
refused (`STS-REG-0382`), as the console refuses it.
