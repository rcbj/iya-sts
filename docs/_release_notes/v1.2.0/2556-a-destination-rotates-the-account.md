---
title: "A service account that names a destination rotates"
kind: behaviour-change
issue: 2556
pr: 2557
---

The hourly `service-accounts.rotate` job rotates every service account that
names a push destination, on that account's own profile interval, whether or
not the profile's `rotationEnabled` switch is on. The switch stays off by
default, so a realm with nowhere to push does not claim that rotation is
configured. Turning the switch on still needs a destination in the realm.
Clearing an account's destination stops its rotation, and a password can be
set by hand again. See [Service accounts](service-accounts.md#rotation).

**Upgrading.** An account that already names a destination is rotated on the
next hourly run once its interval has passed, and at once if it has never
been rotated. To keep a password that was set by hand, clear the destination
before that run. Mail transport secrets, audit-export tokens,
secret-destination credentials, and a key-encryption key read from a file or
a PKCS#11 token are unchanged. The database login is unchanged.
