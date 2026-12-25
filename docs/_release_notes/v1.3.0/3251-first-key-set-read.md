---
title: "The first read of a new realm's signing keys no longer waits for certificates"
kind: fixed
issue: 3251
pr: 3281
---

The first request for a new realm's JWKS waited until a certificate had been
issued for each standby key, which could take longer than a client waits. It is
now answered as soon as the keys exist. Until its certificate is issued, a
standby key can appear there without its `x5c` or `x5u`. A token signed with a
key made a moment ago still waits for its certificate, for up to five seconds.

Creating a realm in product mode delays requests to other realms less: the new
realm's keys are generated beside the requests being served. Such a request can
still wait for a moment, about 0.3 seconds in our measurement.
