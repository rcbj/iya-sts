---
title: "Glob, minimatch, the TypeSpec compiler, dnspython and the remote PEP's rsa are raised past their advisories"
kind: security
issue: 3475
pr: 3480
backport: "1.2.x, 1.1.x"
---
The remote PEP's relying-party crate `oidc-caep-risc` is 0.3.2, so the
`rsa` crate it uses is 0.10. Version 0.9.10 is the Marvin timing attack
(GHSA-c38w-74pg-36hr). Rebuild the remote PEP image.

`glob` 13 is overridden to 14.0.9 and `minimatch` 10 and 11 to 11.0.28.
`glob` 7 and 15, and `minimatch` 3, are unchanged. The override names a
range that includes the version it selects, so a later install keeps it.
Both packages are build and test tooling, and the API reference's
TypeDoc uses the same `minimatch`. The TypeSpec compiler the model test
compiles with is 1.18.1, which depends on `tar` 8. `dnspython` in the
SCIM conformance image is 2.9.2. None of those four is in the service
image.

`tar` 7.5.24 remains in the root lock, only under the ldapjs submodule's
devDependency `tap`. No published `pacote` accepts `tar` 8, and `pacote`
calls `tar.x()`, which `tar` 8 removed. The service image omits dev
dependencies, so that copy is not in it.
