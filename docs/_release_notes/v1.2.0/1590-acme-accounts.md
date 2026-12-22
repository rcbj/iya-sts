---
title: An ACME account's deactivation and key change hold on every node
kind: security
issue: 1590
pr: 2811
backport: "1.1.x"
---
In a service of several nodes, an ACME account that is deactivated, by its
client or by an administrator, is deactivated on every node, and no
certificate is issued for it once the change has reached every node. A key an
account has replaced signs for nothing on any node, and the key an account
was opened with opens no other account. This holds once every node runs this
version, and the last part for accounts opened by it.

**After upgrading a service of several nodes**, check that no account
deactivated earlier is still live: an upgrade does not end one. Compare the
audit log's `enrollment.acme.account.deactivate` records with the accounts the
console lists under *ACME* (`GET /admin-api/acme`), and deactivate again any
whose status is `valid`.
