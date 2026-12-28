---
title: "The mode report names three more differences, and a refused Kerberos key says why"
kind: fixed
issue: 3028
---

The mode report (`/admin/mode` and `GET /admin-api/mode`) now lists the
defaults of `transactions.enforce` and `security.protocolLeavingNotice` in
each mode. Its introspection row now also says that an authenticated caller is
told only of tokens meant for it.

A trust realm in product mode, inside a service that was started in
development mode, cannot store a Kerberos key, because that service holds no
key-encryption key. The refusal said only that the key could not be encrypted.
It now names the cause and the settings that end it, for a service principal's
key, the realm's `krbtgt` key and a trust.
