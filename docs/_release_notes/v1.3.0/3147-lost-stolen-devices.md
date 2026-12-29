---
title: "A lost or stolen security key is blocked in its realm"
kind: added
issue: 3147
pr: 3161
---

Reporting a security key or smart card lost, or now **stolen**, blocks it in
the realm. Every credential on it is retired, including one another person
registered, and nobody can register the device, or a key that was on it, for
any application: passkeys, PIV, SSH, one-time codes, YubiKey OTP or OpenPGP. A
person can also report the device of a single passkey, for a device that gives
no serial number.

An administrator can unblock a device that was found, with a reason that is
kept on the audit log (`POST /admin-api/hardware-tokens/unblock`). The device
can then be registered again. Its old credentials stay revoked.

**Behavior change: a device reported lost before this release is blocked too.**
Earlier releases let it be registered again without an administrator. After the
upgrade, a scheduler job (`hardware-tokens.block-old-losses`) blocks each such
device and the keys that were on it, once in each realm. An administrator
unblocks one that was found, as for a new report. If a device is reported lost
at a node still on the earlier release during the upgrade, run
`hardware-tokens.block-old-losses-again` once every node is upgraded.

**In product mode, a node that cannot hear the other nodes refuses these
credentials.** A node that has read none of the others' changes for a minute
cannot tell which devices were reported lost there, so it refuses sign-ins with
passkeys, client certificates and imported code tokens until it can. The
Hardware tokens page says when that is so. Development mode does not refuse.
