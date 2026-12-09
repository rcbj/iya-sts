---
title: "encryption algorithm lists in the console are chosen, never typed"
kind: changed
issue: 2546
---

The console's lists of encryption algorithms are drawn like its signing
algorithm lists: a box per algorithm and a number for its place, 1 first.
That covers the Kerberos encryption types (`krb5.enctypes`), which are now
shown with their names beside their RFC 3961 numbers, and the OpenID4VCI
content encryption lists (`oid4vci.requestEncryptionEncValues` and
`oid4vci.responseEncryptionEncValues`). The stored values and the
management API are unchanged. `tls.ciphers` and `tls.groups` stay text,
because an OpenSSL cipher string and its group tuples cannot be expressed
as a list of boxes.
