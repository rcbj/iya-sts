---
title: "The self-service export carries no attribute the directory withholds"
kind: security
issue: 3301
pr: PRNUM
backport: "1.2.x"
---

The export a person downloads from the self-service page
(`selfService.enabled`, off by default) leaves out every attribute the
directory withholds from its readers, by the directory's own list. The HOTP
and the YubiKey OTP credential are on that list. The LDIF export of a person
carries them as it did.
