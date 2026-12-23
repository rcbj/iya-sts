---
title: "A relationship holds only web addresses and whole patterns"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
`fedSsoUrl` and `fedSloUrl` take an absolute `http` or `https` URL and nothing
else (`STS-FED-0275`), and a discovery document whose authorization endpoint is
not one is refused. A `fedSubjectPattern`, or an XACML regular expression,
whose brackets are unbalanced is refused rather than matching part of a value.
