---
title: "The end of a bound LDAP connection is audited"
kind: added
issue: 2603
pr: 2605
---

A bound LDAP connection is that person's directory session, and its end is
now an audit row as its start already was: `directory.unbind` when the
client sends an Unbind, and `directory.disconnect` when the connection
closes without one, with the reason — the client closed it, a sign-out
closed it, the message size guard closed it, or a connection error. The row
names the identity bound at the end as its actor, with the bind mechanism
(including SASL EXTERNAL), LDAP or LDAPS and the port, the client's address
and how long it was bound. A connection never bound as anybody writes no
row. See [LDAP](ldap.md#every-operation-is-audited).
