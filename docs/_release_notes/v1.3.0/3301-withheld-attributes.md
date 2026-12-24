---
title: "The self-service export carries no attribute the directory withholds"
kind: security
issue: 3301
pr: 3302
backport: "1.2.x"
---

The export a person downloads from the self-service page
(`selfService.enabled`, off by default) leaves out every attribute the
directory withholds from its readers, by the directory's own list. The HOTP
and the YubiKey OTP credential are on that list, so a directory reader and the
console's page of a person are no longer shown their values either. The LDIF
export of a person carries them as it did.
