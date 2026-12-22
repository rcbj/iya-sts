---
title: "Encryption algorithm lists in the console are chosen, never typed"
kind: changed
issue: 2546
pr: 2548
---

The console's lists of encryption algorithms are drawn like its signing
algorithm lists: a box per algorithm and a number for its place, 1 first.
That covers the Kerberos encryption types (`krb5.enctypes`), which are now
shown with their names beside their RFC 3961 numbers, and the OpenID4VCI
content encryption lists (`oid4vci.requestEncryptionEncValues` and
`oid4vci.responseEncryptionEncValues`). The stored values and the
management API are unchanged. The TLS 1.2 cipher suites (`tls.ciphers`)
and key-exchange groups (`tls.groups`) are drawn the same way. They still
take any OpenSSL string, and a value holding a keyword, an exclusion or
group tuples is shown as set under the boxes.
