---
title: "A Shared Signals discovery of a relationship removed meanwhile is refused"
kind: fixed
issue: 2890
pr: 2924
backport: "1.1.x"
---
A discovery of a federation partner's Shared Signals configuration that was
under way when the relationship was removed on the same node kept nothing,
but was still recorded on the audit log and answered as having worked. It
is now refused (`STS-SSF-0113`), as creating or changing a stream already
was in the same case, and is not audited. Discovering again makes the
relationship anew. No setting, no upgrade step. 1.1.x has the same fix.
