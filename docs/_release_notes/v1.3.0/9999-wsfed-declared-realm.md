---
title: "WS-Federation finds an application by its declared realm"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
An application registered under another name that lists the `wtrealm` in
`wsfedRealm` is now found by it: its reply address, encryption certificate,
settings, consent and required role apply. Before, product mode refused it, and
development signed people in without the role it requires. A realm that two
applications declare belongs to neither (`STS-REG-0383`).
