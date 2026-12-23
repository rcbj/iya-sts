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

**A device reported lost before this release is refused too.** Earlier releases
let it be registered again without an administrator.
