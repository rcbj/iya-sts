---
title: "A hardware device holds one person's credentials"
kind: behaviour-change
issue: 3168
pr: 3194
---

In product mode, a security key or smart card that holds one person's
credential is refused to anybody else in the realm, for a passkey, a
certificate, an SSH or OpenPGP key or a code token. The refusal does not say
who holds it. A device is recognized only where its attestation names its
serial number.

Devices that several people already hold keep working for them and take no new
holder. A device is free for the next person once its last holder has no
credential left on it, or is deleted. **Directory → Hardware tokens** marks
the shared ones and can list them alone.

To let people share devices, turn on **Allow one hardware device to be shared
between people** (`allowSharedDevices`) in the realm's `default` passkey policy.
Development mode refuses nobody.
