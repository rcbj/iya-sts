---
title: "Two bulk imports of the same people report them as present"
kind: fixed
issue: 3429
backport: "1.2.x, 1.1.x"
---
When two bulk imports of files that share people ran at the same time, an
import could report a person the other had just imported as a username
somebody else holds (`STS-LDAP-0160`) and exit with 3. It now counts that
person as already present, as the documentation says.
