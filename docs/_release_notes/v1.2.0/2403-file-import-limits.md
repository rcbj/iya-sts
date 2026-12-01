---
title: "file imports have limits of their own"
kind: security
issue: 2403
---
Four imports that were bounded only by the 5 MB request body now refuse a
larger file before reading it: a person's LDIF over 1 MiB
(`STS-LDAP-0229`), a remote PEP's certificate request over 32768 characters
(`STS-XACML-0353`), a remote PEP's reverse-proxy configuration over 1 MiB
(`STS-XACML-0354`), and the `piv.attestationAnchors` and
`piv.externalIssuers` PEM lists over 262144 characters. See
[File uploads](file-uploads.md).
